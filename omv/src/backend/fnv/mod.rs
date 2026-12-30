//! Fallout New Vegas scene-input backend.
//!
//! This module owns executable-specific camera/environment reads and OMV's
//! native depth resolver. [`depth_resolve_provider`] is the interoperability
//! boundary for the optional Depth Resolve plugin; it owns discovery and
//! shared-texture identity, while this module owns retained snapshots and
//! projection metadata. All render-facing state is either atomic or protected
//! by `try_lock`-only owners so native render callbacks never block.
//!
//! Physical OMV copies are cached only by the complete native contract:
//! provider-owned device generation, render epoch, semantic stage, depth slot,
//! source surface, and dimensions. Pre-alpha world depth, coherent world
//! depth, and first-person depth remain distinct even within one epoch.
//! Water-render publications take precedence, but their optional producer may
//! skip a live world frame. In that case current cell/camera reads establish
//! the native underwater predicate without reusing a previous classification.

mod resolve;
#[cfg(test)]
use resolve::{DepthResolveRouteKind, NvapiDepthResolve};
use resolve::{
    ExternalDepthResolve, FnvDepthResolve, FnvDepthResolveError, log_depth_resolve_skip,
};

use core::{ffi::c_void, fmt, mem::size_of};
use std::sync::{
    LazyLock, OnceLock,
    atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
};

use super::{
    AlphaCoverageMode, CameraFrame, CameraTransformFrame, DepthAccess, DepthFrame, DepthImageFrame,
    DepthProjectionFrame, DepthProvider, DepthResolveOutcome, DepthResolveSlot, DepthResolveStage,
    DepthTexture, EnvironmentFrame, InitialDepthActivation, MaterialStateFrame, NativeSkyFrame,
    SunFrame, UnderwaterFrame, choose_initial_depth_provider,
};
use libpsycho::ffi::fnptr::FnPtr;
use libpsycho::os::windows::{
    directx9::{
        D3DFMT_D15S1, D3DFMT_D16, D3DFMT_D24FS8, D3DFMT_D24S8, D3DFMT_D24X4S4, D3DFMT_D24X8,
        D3DFMT_D32, D3DFMT_D32F_LOCKABLE, D3DFMT_INTZ, D3DFORMAT, D3DPT_POINTLIST,
        D3DRESZ_POINT_SIZE, D3DRS_COLORWRITEENABLE, D3DRS_POINTSIZE, D3DRS_ZENABLE, D3DRS_ZFUNC,
        D3DRS_ZWRITEENABLE, D3DSURFACE_DESC, D3DTEXF_NONE, Device9, Device9Ref,
        Direct3DError as WindowsError, Direct3DResult, PositionVertex, Surface9, Texture9,
    },
    memory::{validate_memory_access, validate_memory_range_for_epoch},
    winapi::{HModule, get_module_handle_a, get_proc_address, load_library_a},
};
use parking_lot::Mutex;

mod depth_adoption;
mod depth_resolve_provider;
mod depth_snapshot;
pub(crate) mod owned_depth;
pub(super) mod sun_disk;

#[cfg(test)]
mod owned_depth_tests;

#[cfg(test)]
mod logging_tests {
    use super::*;

    #[test]
    fn depth_contract_logging_is_opt_in_and_preserves_its_budget() {
        let Some(_workspace) = crate::test_workspace::isolated(
            "backend::fnv::logging_tests::depth_contract_logging_is_opt_in_and_preserves_its_budget",
        ) else {
            return;
        };
        libpsycho::logger::Logger::new()
            .with_file_rotating("depth-log.log")
            .with_level(log::LevelFilter::Debug)
            .init()
            .unwrap();
        log::set_max_level(log::LevelFilter::Info);
        let mut resolver = FnvDepthResolve::default();
        for _ in 0..10 {
            resolver.log_success(
                DepthResolveSlot::World,
                DepthResolveStage::CoherentWorld,
                "offline logging boundary",
                "retained world depth",
                &D3DSURFACE_DESC::default(),
                DepthProjectionFrame::default(),
            );
        }
        assert_eq!(
            resolver.success_logs, 0,
            "disabled logging consumed the diagnostic budget"
        );
        log::set_max_level(log::LevelFilter::Debug);
        resolver.log_success(
            DepthResolveSlot::World,
            DepthResolveStage::CoherentWorld,
            "offline logging boundary",
            "retained world depth",
            &D3DSURFACE_DESC::default(),
            DepthProjectionFrame::default(),
        );
        libpsycho::logger::Logger::shutdown();
        let text = std::fs::read_to_string("depth-log.log").unwrap();
        assert_eq!(text.matches("Depth contract:").count(), 1, "{text}");
    }
}

pub(crate) type ProviderMarkerCounters = depth_resolve_provider::MarkerCounters;

const NIDX9_RENDERER_SINGLETON_PTR: usize = 0x011C73B4;
const NIDX9_RENDERER_DEVICE_OFFSET: usize = 0x288;
const NIDX9_RENDERER_RENDER_STATE_OFFSET: usize = 0x8B8;
const NIDX9_RENDERER_Z_CLEAR_OFFSET: usize = 0x5E4;
const BSSHADERMANAGER_CAMERA_PTR: usize = 0x011F917C;
// Main retains the SceneGraph named "World" here. The shader-manager camera is
// phase-mutable and cannot be paired reliably with the resolved world depth.
const WORLD_SCENE_GRAPH_PTR: usize = 0x011DEB7C;
const BSSHADERMANAGER_CURRENT_RENDER_TARGET_PTR: usize = 0x011F9438;
const BSSHADERMANAGER_SCENE_GRAPH_INDEX: usize = 0x011F91C4;
const BSSHADERMANAGER_ALPHA_COVERAGE_MODE: usize = 0x011F94B8;
const BSSHADERMANAGER_SHADOW_SCENE_NODE_ARRAY: usize = 0x011F91C8;
const BSSHADERMANAGER_SHADOW_SCENE_NODE_COUNT: usize = 4;
const PLAYER_CHARACTER_PTR: usize = 0x011DEA3C;
const PLAYER_PROCESS_OFFSET: usize = 0x68;
const PROCESS_IS_AIMING_VTABLE_OFFSET: usize = 0x404;
const HUD_MAIN_MENU_PTR: usize = 0x011D96C0;
const HUD_SCOPE_VISIBLE_OFFSET: usize = 0x1FC;
const SKY_SINGLETON_PTR: usize = 0x011DEA20;
const TIME_GLOBALS_BASE: usize = 0x011DE7B8;
const TIME_GLOBALS_GAME_HOUR_OFFSET: usize = 0x0C;
const SKY_CLIMATE_OFFSET: usize = 0x0C;
const SKY_SUN_OFFSET: usize = 0x28;
const SKY_OBJECT_ROOT_NODE_OFFSET: usize = 0x04;
const SKY_GAME_HOUR_OFFSET: usize = 0xEC;
const SKY_UPPER_COLOR_OFFSET: usize = 0x3C;
const SKY_SUN_DIRECTIONAL_COLOR_OFFSET: usize = 0x6C;
const SKY_SUN_DISK_COLOR_OFFSET: usize = 0x78;
const SKY_LOWER_COLOR_OFFSET: usize = 0x90;
const SKY_HORIZON_COLOR_OFFSET: usize = 0x9C;
const CLIMATE_SUN_TIME_BYTES_OFFSET: usize = 0x50;
const CLIMATE_SUN_TIME_BYTES_LEN: usize = 4;
const CACHED_SUNRISE_BEGIN: usize = 0x011CA9E8;
const CACHED_SUNRISE_END: usize = 0x011CA9EC;
const CACHED_SUNSET_BEGIN: usize = 0x011CA9F0;
const CACHED_SUNSET_END: usize = 0x011CA9F4;
const SKY_SUN_TIME_DIVISOR: usize = 0x01034208;
const NATIVE_SUN_SCREEN_X_ADDR: usize = 0x012023F4;
const NATIVE_SUN_SCREEN_Y_ADDR: usize = 0x012023F8;

const NIAVOBJECT_LOCAL_TRANSLATION_OFFSET: usize = 0x58;
const NIAVOBJECT_WORLD_ROTATION_OFFSET: usize = 0x68;
const NIAVOBJECT_WORLD_TRANSLATION_OFFSET: usize = 0x8C;
const NIAVOBJECT_WORLD_SCALE_OFFSET: usize = 0x98;
const SCENE_GRAPH_CAMERA_OFFSET: usize = 0xAC;
const NICAMERA_FRUSTUM_LEFT_OFFSET: usize = 0xDC;
const NICAMERA_FRUSTUM_RIGHT_OFFSET: usize = 0xE0;
const NICAMERA_FRUSTUM_TOP_OFFSET: usize = 0xE4;
const NICAMERA_FRUSTUM_BOTTOM_OFFSET: usize = 0xE8;
const NICAMERA_FRUSTUM_NEAR_OFFSET: usize = 0xEC;
const NICAMERA_FRUSTUM_FAR_OFFSET: usize = 0xF0;
const BSRENDEREDTEXTURE_SIZE: usize = 0x40;
const NIRENDERTARGETGROUP_SIZE: usize = 0x28;
const NIRENDERTARGETGROUP_BUFFER0_OFFSET: usize = 0x0C;
const NIRENDERTARGETGROUP_BUFFER_COUNT_OFFSET: usize = 0x1C;
const NIRENDERTARGETGROUP_DEPTH_BUFFER_OFFSET: usize = 0x20;
const NI2DBUFFER_SIZE: usize = 0x14;
const NI2DBUFFER_RENDERER_DATA_OFFSET: usize = 0x10;
const NIDX9_TEXTURE_BUFFER_DATA_SURFACE_OFFSET: usize = 0x14;
const NIDX9_BUFFER_DATA_MSAA_SURFACE_OFFSET: usize = 0x18;
const SHADOW_SCENE_NODE_FOG_PROPERTY_OFFSET: usize = 0x134;
const BSFOGPROPERTY_VTABLE: usize = 0x010B9E38;
const BSFOGPROPERTY_SIZE: usize = 0x64;
const BSFOGPROPERTY_COLOR_OFFSET: usize = 0x20;
const BSFOGPROPERTY_START_DISTANCE_OFFSET: usize = 0x2C;
const BSFOGPROPERTY_END_DISTANCE_OFFSET: usize = 0x30;
const BSFOGPROPERTY_POWER_OFFSET: usize = 0x60;
const TESOBJECTREFR_PARENT_CELL_OFFSET: usize = 0x40;
const PLAYER_IS_THIRD_PERSON_OFFSET: usize = 0x64C;
const TESOBJECTCELL_FLAGS0_OFFSET: usize = 0x24;
const TESOBJECTCELL_WORLDSPACE_OFFSET: usize = 0xC0;
const TESOBJECTCELL_FLAGS0_INTERIOR: u8 = 1 << 0;
const TESOBJECTCELL_FLAGS0_HAS_WATER: u8 = 1 << 1;
const TESOBJECTCELL_WATER_HEIGHT_OFFSET: usize = 0x50;
const TESWORLDSPACE_WATER_HEIGHT_OFFSET: usize = 0xCC;
const FORCE_UNDERWATER_ADDR: usize = 0x011C7A58;
const NATIVE_SKY_READ_SIZE: usize = SKY_GAME_HOUR_OFFSET + size_of::<f32>();
const NATIVE_SUN_READ_SIZE: usize = SKY_OBJECT_ROOT_NODE_OFFSET + size_of::<usize>();
const NATIVE_SUN_ROOT_READ_SIZE: usize = NIAVOBJECT_LOCAL_TRANSLATION_OFFSET + 3 * size_of::<f32>();
const CACHED_DAYLIGHT_TIMES_SIZE: usize =
    CACHED_SUNSET_END + size_of::<f32>() - CACHED_SUNRISE_BEGIN;
const MAX_DEPTH_RESOLVE_LOGS: u32 = 16;
const FRAME_CONTRACT_LOG_INTERVAL: u32 = 120;
const MAX_FRAME_CONTRACT_LOGS: u32 = 32;
const D3DERR_NOTAVAILABLE_CODE: i32 = 0x8876_086Au32 as i32;
const NVAPI_OK: i32 = 0;
const NVAPI_UNREGISTERED_RESOURCE: i32 = -170;
const NVAPI_INITIALIZE_ID: u32 = 0x0150_E828;
const NVAPI_D3D9_REGISTER_RESOURCE_ID: u32 = 0xA064_BDFC;
const NVAPI_D3D9_UNREGISTER_RESOURCE_ID: u32 = 0xBB2B_17AA;
const NVAPI_D3D9_ALIAS_SURFACE_AS_TEXTURE_ID: u32 = 0xE5CE_AE41;
const NVAPI_D3D9_STRETCH_RECT_EX_ID: u32 = 0x22DE_03AA;

static DEPTH_RESOLVE_LOGS: AtomicU32 = AtomicU32::new(0);
static PRE_ALPHA_PHYSICAL_COPIES: AtomicU32 = AtomicU32::new(0);
static COHERENT_WORLD_PHYSICAL_COPIES: AtomicU32 = AtomicU32::new(0);
static FIRST_PERSON_PHYSICAL_COPIES: AtomicU32 = AtomicU32::new(0);
static EXACT_DEPTH_CACHE_HITS: AtomicU32 = AtomicU32::new(0);
static NVAPI_REGISTER_CALLS: AtomicU32 = AtomicU32::new(0);
static NVAPI_ALIAS_CREATIONS: AtomicU32 = AtomicU32::new(0);
static NVAPI_ALIAS_FALLBACKS: AtomicU32 = AtomicU32::new(0);
static NVAPI_STRETCH_CALLS: AtomicU32 = AtomicU32::new(0);
static NVAPI_STRETCH_RETRIES: AtomicU32 = AtomicU32::new(0);
static ALPHA_COVERAGE_MODE: OnceLock<AlphaCoverageMode> = OnceLock::new();
static SUN_FRAME_CALLS: AtomicU32 = AtomicU32::new(0);
static SUN_FRAME_LOGS: AtomicU32 = AtomicU32::new(0);
static FIRST_PERSON_RENDER_EPOCH: AtomicU32 = AtomicU32::new(0);
static UNDERWATER_EPOCH: AtomicU32 = AtomicU32::new(0);
static UNDERWATER_VALUE: AtomicBool = AtomicBool::new(false);
static PUBLISHED_DEVICE_PTR: AtomicUsize = AtomicUsize::new(0);
static PUBLISHED_DEVICE_OWNER: LazyLock<Mutex<Option<Device9>>> =
    LazyLock::new(|| Mutex::new(None));
static DEPTH_RESOLVE: LazyLock<Mutex<FnvDepthResolve>> =
    LazyLock::new(|| Mutex::new(FnvDepthResolve::default()));
static EXTERNAL_DEPTH_RESOLVE: LazyLock<Mutex<ExternalDepthResolve>> =
    LazyLock::new(|| Mutex::new(ExternalDepthResolve::default()));

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum DepthResolveRouteStatus {
    #[default]
    Unprobed,
    Resz,
    Nvapi,
    Owned,
    Preparing,
    Unavailable,
}

/// Fixed-size counters for physical OMV depth copies and exact-stage reuse.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct DepthCopyCounters {
    pub(crate) pre_alpha_physical: u32,
    pub(crate) coherent_world_physical: u32,
    pub(crate) first_person_physical: u32,
    pub(crate) snapshot_draws: u32,
    pub(crate) exact_cache_hits: u32,
    pub(crate) nvapi_register_calls: u32,
    pub(crate) nvapi_alias_creations: u32,
    pub(crate) nvapi_alias_fallbacks: u32,
    pub(crate) nvapi_stretch_calls: u32,
    pub(crate) nvapi_stretch_retries: u32,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct DepthResolveStatus {
    pub(crate) route: DepthResolveRouteStatus,
    pub(crate) reason: &'static str,
}

pub(crate) fn depth_resolve_status() -> DepthResolveStatus {
    let Some(resolve) = DEPTH_RESOLVE.try_lock() else {
        return DepthResolveStatus {
            route: DepthResolveRouteStatus::Unprobed,
            reason: "depth resolver is busy",
        };
    };
    if depth_snapshot::is_current() {
        return DepthResolveStatus {
            route: DepthResolveRouteStatus::Owned,
            reason: "Sampleable depth with raw R32F snapshots; single sample",
        };
    }
    if owned_depth::preparing() {
        return DepthResolveStatus {
            route: DepthResolveRouteStatus::Preparing,
            reason: "Waiting for native depth and sample policy admission",
        };
    }
    resolve.route.status()
}

/// Report the readiness and physical route of borrowed Depth Resolve depth.
pub(crate) fn external_depth_resolve_status() -> DepthResolveStatus {
    if !depth_resolve_provider::available() {
        return DepthResolveStatus {
            route: DepthResolveRouteStatus::Unavailable,
            reason: "Depth Resolve is not loaded or its provider exports are unavailable",
        };
    }
    let Some(resolve) = EXTERNAL_DEPTH_RESOLVE.try_lock() else {
        return DepthResolveStatus {
            route: DepthResolveRouteStatus::Unprobed,
            reason: "external depth snapshot owner is busy",
        };
    };
    if resolve.texture.is_some() {
        let (route, reason) = match depth_resolve_provider::external_copy_route() {
            depth_resolve_provider::ExternalCopyRoute::Resz => (
                DepthResolveRouteStatus::Resz,
                "Depth Resolve shared INTZ world depth",
            ),
            depth_resolve_provider::ExternalCopyRoute::Nvapi => (
                DepthResolveRouteStatus::Nvapi,
                "Depth Resolve shared INTZ world depth",
            ),
            depth_resolve_provider::ExternalCopyRoute::Unprobed => (
                DepthResolveRouteStatus::Unprobed,
                "Depth Resolve shared INTZ world depth; physical copy route is unverified",
            ),
        };
        DepthResolveStatus { route, reason }
    } else {
        DepthResolveStatus {
            route: DepthResolveRouteStatus::Unprobed,
            reason: "waiting for the first current Depth Resolve world snapshot",
        }
    }
}

/// Select one safe initial producer without making depth a plugin startup gate.
pub(super) fn select_initial_depth_provider(provider: DepthProvider) -> InitialDepthActivation {
    let external_available = depth_resolve_provider::available();
    let external_resz = if external_available && provider != DepthProvider::None {
        match active_device_supports_resz() {
            Ok(supported) => Some(supported),
            Err(reason) => {
                log::warn!("[FNV] Active-device RESZ capability query failed: {reason}");
                None
            }
        }
    } else {
        None
    };
    depth_resolve_provider::set_external_copy_route(external_resz);
    choose_initial_depth_provider(provider, external_available)
}

/// Validate a live provider and retain its current shared identity when needed.
pub(super) fn validate_depth_provider(provider: DepthProvider) -> Result<(), &'static str> {
    validate_depth_provider_capabilities(provider)?;
    if provider == DepthProvider::DepthResolve {
        depth_resolve_provider::shared_texture(None)?;
    }
    Ok(())
}

fn validate_depth_provider_capabilities(provider: DepthProvider) -> Result<(), &'static str> {
    if depth_resolve_provider::available() && provider != DepthProvider::None {
        match active_device_supports_resz() {
            Ok(supported) => depth_resolve_provider::set_external_copy_route(Some(supported)),
            Err(reason) => {
                log::warn!("[FNV] Active-device RESZ capability query failed: {reason}");
                depth_resolve_provider::set_external_copy_route(None);
            }
        }
    }
    Ok(())
}

fn active_device_supports_resz() -> Result<bool, &'static str> {
    let device_ptr = d3d_device_ptr().ok_or("D3D9 device is unavailable")?;
    let device =
        unsafe { Device9Ref::from_raw_void(device_ptr) }.ok_or("D3D9 device pointer is invalid")?;
    device.supports_resz().map_err(|error| {
        log::warn!("[FNV] Active D3D9 device RESZ query failed: {error}");
        "could not query RESZ support for the active D3D9 device"
    })
}

/// Return nonblocking producer-marker diagnostics.
pub(super) fn provider_marker_counters() -> ProviderMarkerCounters {
    depth_resolve_provider::marker_counters()
}

/// Return cumulative physical-copy and exact-cache telemetry.
pub(super) fn depth_copy_counters() -> DepthCopyCounters {
    DepthCopyCounters {
        pre_alpha_physical: PRE_ALPHA_PHYSICAL_COPIES.load(Ordering::Relaxed),
        coherent_world_physical: COHERENT_WORLD_PHYSICAL_COPIES.load(Ordering::Relaxed),
        first_person_physical: FIRST_PERSON_PHYSICAL_COPIES.load(Ordering::Relaxed),
        snapshot_draws: depth_snapshot::capture_count(),
        exact_cache_hits: EXACT_DEPTH_CACHE_HITS.load(Ordering::Relaxed),
        nvapi_register_calls: NVAPI_REGISTER_CALLS.load(Ordering::Relaxed),
        nvapi_alias_creations: NVAPI_ALIAS_CREATIONS.load(Ordering::Relaxed),
        nvapi_alias_fallbacks: NVAPI_ALIAS_FALLBACKS.load(Ordering::Relaxed),
        nvapi_stretch_calls: NVAPI_STRETCH_CALLS.load(Ordering::Relaxed),
        nvapi_stretch_retries: NVAPI_STRETCH_RETRIES.load(Ordering::Relaxed),
    }
}

fn record_physical_depth_copy(stage: DepthResolveStage) {
    crate::graphics_diagnostics::add(crate::graphics_diagnostics::Counter::DepthCopy, 1);
    match stage {
        DepthResolveStage::PreAlphaWorld => {
            PRE_ALPHA_PHYSICAL_COPIES.fetch_add(1, Ordering::Relaxed);
        }
        DepthResolveStage::CoherentWorld => {
            COHERENT_WORLD_PHYSICAL_COPIES.fetch_add(1, Ordering::Relaxed);
        }
        DepthResolveStage::FirstPerson => {
            FIRST_PERSON_PHYSICAL_COPIES.fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub(super) fn d3d_device_ptr() -> Option<*mut c_void> {
    let identity = PUBLISHED_DEVICE_PTR.load(Ordering::Acquire);
    (identity != 0).then_some(identity as *mut c_void)
}

/// Resolve the live `NiDX9Renderer` object during DeferredInit setup.
pub(super) fn renderer_ptr() -> Result<*mut c_void, &'static str> {
    unsafe {
        read_ptr(NIDX9_RENDERER_SINGLETON_PTR)
            .filter(|renderer| !renderer.is_null())
            .map(|renderer| renderer.cast::<c_void>())
            .ok_or("NiDX9Renderer singleton is unavailable")
    }
}

/// Read the native image-space destination rectangle on the render thread.
/// This is called only after DeferredInit at an image-space/Present boundary.
/// C03D80 selects ImageSpaceManager+308 for its main texture, or 11AD840
/// for the default group with letterboxing enabled. E6CF40 converts that
/// NiRect (left,right,top,bottom) to integer pixels using truncation.
/// No D3D or engine state is changed; unreadable/invalid metadata is rejected.
pub(super) fn image_space_viewport(
    target: *mut c_void,
    desc: &D3DSURFACE_DESC,
) -> Result<libpsycho::os::windows::directx9::D3DVIEWPORT9, &'static str> {
    use libpsycho::os::windows::directx9::D3DVIEWPORT9;
    let mut view = D3DVIEWPORT9 {
        X: 0,
        Y: 0,
        Width: desc.Width,
        Height: desc.Height,
        MinZ: 0.0,
        MaxZ: 1.0,
    };
    // SAFETY: all reads validate their exact ranges; engine owners live for
    // this serialized callback. Surface pointers are compared, not retained.
    unsafe {
        let renderer = renderer_ptr()?;
        let default = read_ptr_checked(renderer as usize + 0x884, "missing default image group")?;
        let mut rectangle = None;
        if read_group_color_surface(default)? == target {
            if read_u8(0x011F9426).ok_or("unreadable letterbox flag")? != 0 {
                rectangle = Some(0x011AD840);
            }
        } else {
            let manager = read_ptr_checked(0x011F91AC, "missing image-space manager")?;
            let main = read_ptr_checked(manager as usize, "missing main image texture")?;
            if !main.is_null() && read_rendered_texture_color_surface(main.cast())? == target {
                rectangle = Some(manager as usize + 0x308);
            }
        }
        if let Some(address) = rectangle {
            validate_memory_range_for_epoch(read_validation_epoch(), address as *const c_void, 16)
                .map_err(|_| "unreadable native image rectangle")?;
            let rect = (address as *const [f32; 4]).read();
            let [left, right, top, bottom] = rect.map(f64::from);
            if !rect.iter().all(|v| v.is_finite())
                || left < 0.0
                || right > 1.0
                || bottom < 0.0
                || top > 1.0
                || left >= right
                || bottom >= top
            {
                return Err("invalid native image rectangle");
            }
            // Match native x87 arithmetic before integer truncation, rather
            // than rounding intermediate products to f32 or rounding pixels.
            view.X = (left * f64::from(desc.Width)) as u32;
            view.Y = ((1.0 - top) * f64::from(desc.Height)) as u32;
            view.Width = ((right - left) * f64::from(desc.Width)) as u32;
            view.Height = ((top - bottom) * f64::from(desc.Height)) as u32;
            if view.Width == 0 || view.Height == 0 {
                return Err("empty native image rectangle");
            }
        }
    }
    Ok(view)
}

/// Resolve the live engine-owned render-state object during `DeferredInit`.
///
/// Unlike the device pointer, this identity is needed only once to prepare the
/// resident `SetTexture` vtable slot. Keeping it as a checked singleton walk
/// avoids another render-time global and makes reset semantics explicit: the
/// installed slot belongs to the render-state class vtable, not to a retained
/// COM object or an ENB-owned `IDirect3DDevice9` vtable.
pub(super) fn render_state_ptr() -> Result<*mut c_void, &'static str> {
    unsafe {
        let renderer = renderer_ptr()?;
        read_ptr(renderer as usize + NIDX9_RENDERER_RENDER_STATE_OFFSET)
            .filter(|render_state| !render_state.is_null())
            .map(|render_state| render_state.cast::<c_void>())
            .ok_or("NiDX9Renderer render-state object is unavailable")
    }
}

/// Return the generation of the lifecycle-published D3D device.

/// Discover and publish the renderer's current device during `DeferredInit`.
///
/// This is the only checked singleton walk used for initial publication.
/// Render callbacks consume [`d3d_device_ptr`] and never repeat its memory
/// queries.
pub(super) fn publish_initial_d3d_device() -> Result<u32, &'static str> {
    let device = unsafe {
        let renderer = read_ptr(NIDX9_RENDERER_SINGLETON_PTR)
            .ok_or("NiDX9Renderer singleton is unavailable")?;
        if renderer.is_null() {
            return Err("NiDX9Renderer singleton is null");
        }
        read_ptr(renderer as usize + NIDX9_RENDERER_DEVICE_OFFSET)
            .filter(|device| !device.is_null())
            .ok_or("NiDX9Renderer device is unavailable")?
            .cast::<c_void>()
    };
    unsafe { publish_d3d_device(device) }
}

/// Retain and publish a device supplied by a proven renderer lifecycle entry.
///
/// Re-publishing the same identity is generation-stable. A replacement first
/// removes the fast-path pointer, then replaces the balanced owner, and only
/// then publishes the new pointer with release ordering.
///
/// # Safety
///
/// `device` must be the live `IDirect3DDevice9*` owned by the active
/// `NiDX9Renderer` invocation.
pub(super) unsafe fn publish_d3d_device(device: *mut c_void) -> Result<u32, &'static str> {
    if device.is_null() {
        return Err("cannot publish a null D3D9 device");
    }
    if PUBLISHED_DEVICE_PTR.load(Ordering::Acquire) == device as usize {
        return Ok(crate::lifecycle::d3d_device_generation());
    }

    let retained = unsafe { Device9::retain_raw(device) }
        .map_err(|_| "renderer device did not expose IDirect3DDevice9")?;
    // This API is called from the xNVSE presentation boundary and Recreate.
    // Even though FNV serializes those routes, use a nonblocking acquisition
    // so accidental cross-thread publication cannot stall a render callback.
    let mut owner = PUBLISHED_DEVICE_OWNER
        .try_lock()
        .ok_or("D3D9 device publication owner is busy")?;
    if owner
        .as_ref()
        .is_some_and(|current| current.as_raw() == device)
    {
        PUBLISHED_DEVICE_PTR.store(device as usize, Ordering::Release);
        return Ok(crate::lifecycle::d3d_device_generation());
    }

    PUBLISHED_DEVICE_PTR.store(0, Ordering::Release);
    *owner = Some(retained);
    let generation = crate::lifecycle::next_device_generation();
    PUBLISHED_DEVICE_PTR.store(device as usize, Ordering::Release);
    Ok(generation)
}

/// Clear the render fast path and release OMV's balanced device reference.
///
/// This must run after OMV default-pool resources are released and before the
/// native renderer enters `Recreate`. A busy owner fails without clearing the
/// pointer so the caller can abort native recreation and retry safely.
pub(super) fn clear_d3d_device() -> Result<u32, &'static str> {
    let mut owner = PUBLISHED_DEVICE_OWNER
        .try_lock()
        .ok_or("D3D9 device publication owner is busy")?;
    let previous = PUBLISHED_DEVICE_PTR.swap(0, Ordering::AcqRel);
    if previous == 0 {
        return Ok(crate::lifecycle::d3d_device_generation());
    }
    *owner = None;
    Ok(crate::lifecycle::next_device_generation())
}

pub(super) fn camera_frame(desc: &D3DSURFACE_DESC) -> CameraFrame {
    unsafe { read_camera_frame(desc).unwrap_or_else(|| CameraFrame::fallback(desc)) }
}

pub(super) fn environment_frame() -> EnvironmentFrame {
    unsafe { read_environment_frame().unwrap_or_default() }
}

pub(super) fn sun_frame() -> SunFrame {
    unsafe { read_sun_frame().unwrap_or_default() }
}

pub(super) fn material_state_frame() -> MaterialStateFrame {
    unsafe { read_material_state_frame().unwrap_or_default() }
}

pub(super) fn native_sky_frame() -> Option<NativeSkyFrame> {
    unsafe { read_native_sky_frame() }
}

pub(super) fn alpha_coverage_mode() -> AlphaCoverageMode {
    *ALPHA_COVERAGE_MODE.get_or_init(|| {
        unsafe { read_u32(BSSHADERMANAGER_ALPHA_COVERAGE_MODE) }
            .map(alpha_coverage_mode_from_raw)
            .unwrap_or_default()
    })
}

fn alpha_coverage_mode_from_raw(raw: u32) -> AlphaCoverageMode {
    match raw {
        1 => AlphaCoverageMode::Nvidia,
        2 => AlphaCoverageMode::Amd,
        _ => AlphaCoverageMode::None,
    }
}

pub(super) fn publish_underwater_classification(underwater: bool) {
    let render_epoch = crate::lifecycle::render_epoch();
    UNDERWATER_VALUE.store(underwater, Ordering::Relaxed);
    UNDERWATER_EPOCH.store(render_epoch, Ordering::Release);
}

pub(super) fn publish_first_person_rendered() {
    FIRST_PERSON_RENDER_EPOCH.store(crate::lifecycle::render_epoch(), Ordering::Release);
}

pub(super) fn first_person_rendered() -> bool {
    FIRST_PERSON_RENDER_EPOCH.load(Ordering::Acquire) == crate::lifecycle::render_epoch()
}

pub(super) fn third_person_view() -> Option<bool> {
    unsafe { read_native_player_third_person_view() }
}

/// Read the native aiming or scoped-view state for the current render.
///
/// # Safety
/// The caller must be inside the main scene's serialized post-image-space
/// callback. The player, process and HUD are borrowed only during this call.
pub(super) unsafe fn first_person_aiming() -> Option<bool> {
    type ProcessIsAiming = unsafe extern "thiscall" fn(*mut u8) -> u8;

    let hud = unsafe { read_ptr(HUD_MAIN_MENU_PTR)? };
    if !hud.is_null() && unsafe { read_u8(hud as usize + HUD_SCOPE_VISIBLE_OFFSET)? } != 0 {
        return Some(true);
    }

    let player = unsafe { read_ptr(PLAYER_CHARACTER_PTR)? };
    if player.is_null() {
        return None;
    }
    let process = unsafe { read_ptr(player as usize + PLAYER_PROCESS_OFFSET)? };
    if process.is_null() {
        return None;
    }
    let vtable = unsafe { read_ptr(process as usize)? };
    if vtable.is_null() {
        return None;
    }
    let target = unsafe { read_ptr(vtable as usize + PROCESS_IS_AIMING_VTABLE_OFFSET)? };
    validate_memory_access(target.cast()).ok()?;
    // SAFETY: 0x008BBC10 dispatches this live process slot with ECX = process,
    // no stack arguments and its Boolean result in AL. No pointer is retained.
    let is_aiming = unsafe { FnPtr::<ProcessIsAiming>::from_raw(target.cast()).ok()? };
    Some(unsafe { (is_aiming.as_fn())(process) } != 0)
}

pub(super) fn world_camera_frame(width: u32, height: u32) -> Option<CameraFrame> {
    let desc = D3DSURFACE_DESC {
        Width: width,
        Height: height,
        ..D3DSURFACE_DESC::default()
    };
    unsafe { read_world_camera_frame(&desc) }
}

/// Copy the world camera directly inside a proven serialized render callback.
///
/// # Safety
///
/// The caller must be executing inside the main world renderer while the
/// scene-graph and camera objects are live. This path intentionally avoids the
/// checked pointer discovery used by asynchronous/UI consumers.
pub(super) unsafe fn world_camera_frame_fast(width: u32, height: u32) -> Option<CameraFrame> {
    const MIN_ENGINE_PTR: usize = 0x1_0000;

    let scene_graph = unsafe { (WORLD_SCENE_GRAPH_PTR as *const *mut u8).read() };
    if (scene_graph as usize) < MIN_ENGINE_PTR {
        return None;
    }
    let camera = unsafe {
        scene_graph
            .add(SCENE_GRAPH_CAMERA_OFFSET)
            .cast::<*mut u8>()
            .read()
    };
    if (camera as usize) < MIN_ENGINE_PTR {
        return None;
    }
    let desc = D3DSURFACE_DESC {
        Width: width,
        Height: height,
        ..D3DSURFACE_DESC::default()
    };
    unsafe { read_camera_frame_from_ptr_unchecked(camera, &desc) }
}

pub(crate) struct WorldCameraJitter {
    camera: *mut u8,
    frustum: [f32; 4],
    projection: CameraFrame,
    unjittered_projection: CameraFrame,
}

impl WorldCameraJitter {
    pub(crate) fn projection(&self) -> CameraFrame {
        self.projection
    }

    pub(crate) fn unjittered_projection(&self) -> CameraFrame {
        self.unjittered_projection
    }
}

impl Drop for WorldCameraJitter {
    fn drop(&mut self) {
        unsafe {
            self.camera
                .add(NICAMERA_FRUSTUM_LEFT_OFFSET)
                .cast::<f32>()
                .write(self.frustum[0]);
            self.camera
                .add(NICAMERA_FRUSTUM_RIGHT_OFFSET)
                .cast::<f32>()
                .write(self.frustum[1]);
            self.camera
                .add(NICAMERA_FRUSTUM_TOP_OFFSET)
                .cast::<f32>()
                .write(self.frustum[2]);
            self.camera
                .add(NICAMERA_FRUSTUM_BOTTOM_OFFSET)
                .cast::<f32>()
                .write(self.frustum[3]);
        }
    }
}

pub(super) unsafe fn jitter_world_camera(
    jitter_pixels: [f32; 2],
    width: u32,
    height: u32,
) -> Option<WorldCameraJitter> {
    if width == 0 || height == 0 || !jitter_pixels.iter().all(|value| value.is_finite()) {
        return None;
    }

    let scene_graph = unsafe { read_ptr(WORLD_SCENE_GRAPH_PTR)? };
    if scene_graph.is_null() {
        return None;
    }
    let camera = unsafe { read_ptr(scene_graph as usize + SCENE_GRAPH_CAMERA_OFFSET)? };
    if camera.is_null() {
        return None;
    }
    validate_memory_range_for_epoch(
        read_validation_epoch(),
        unsafe { camera.add(NICAMERA_FRUSTUM_LEFT_OFFSET) }.cast::<c_void>(),
        NICAMERA_FRUSTUM_BOTTOM_OFFSET + size_of::<f32>() - NICAMERA_FRUSTUM_LEFT_OFFSET,
    )
    .ok()?;

    let desc = D3DSURFACE_DESC {
        Width: width,
        Height: height,
        ..D3DSURFACE_DESC::default()
    };
    let original = unsafe { read_camera_frame_from_ptr(camera, &desc)? };
    let projection = original.with_pixel_jitter(jitter_pixels, width, height)?;
    let frustum = [
        original.frustum_left,
        original.frustum_right,
        original.frustum_top,
        original.frustum_bottom,
    ];
    unsafe {
        camera
            .add(NICAMERA_FRUSTUM_LEFT_OFFSET)
            .cast::<f32>()
            .write(projection.frustum_left);
        camera
            .add(NICAMERA_FRUSTUM_RIGHT_OFFSET)
            .cast::<f32>()
            .write(projection.frustum_right);
        camera
            .add(NICAMERA_FRUSTUM_TOP_OFFSET)
            .cast::<f32>()
            .write(projection.frustum_top);
        camera
            .add(NICAMERA_FRUSTUM_BOTTOM_OFFSET)
            .cast::<f32>()
            .write(projection.frustum_bottom);
    }

    Some(WorldCameraJitter {
        camera,
        frustum,
        projection,
        unjittered_projection: original,
    })
}

pub(super) fn rendered_texture_color_surface(rendered_texture: *mut c_void) -> Option<*mut c_void> {
    unsafe { read_rendered_texture_color_surface(rendered_texture).ok() }
}

pub(super) fn rendered_texture_draw_surface(rendered_texture: *mut c_void) -> Option<*mut c_void> {
    unsafe {
        let group = read_rendered_texture_group(rendered_texture).ok()?;
        read_group_draw_surface(group).ok()
    }
}

pub(super) unsafe fn current_world_rendered_texture() -> Option<*mut c_void> {
    // Null is the native world selector's default-group branch, distinct from
    // an unreadable global. Only world-scoped callers may interpret it so.
    unsafe { read_ptr(BSSHADERMANAGER_CURRENT_RENDER_TARGET_PTR).map(|p| p.cast()) }
}

pub(super) unsafe fn rendered_texture_depth_surface(
    rendered_texture: *mut c_void,
) -> Option<*mut c_void> {
    unsafe { read_world_depth_surface(rendered_texture).ok() }
}

pub(super) unsafe fn resolve_scene_depth(
    device_ptr: *mut c_void,
    source_rendered_texture: Option<*mut c_void>,
    slot: DepthResolveSlot,
    stage: DepthResolveStage,
    world_projection_override: Option<CameraFrame>,
    reason: &'static str,
    render_epoch: u32,
) -> DepthResolveOutcome {
    let Some(mut resolve) = DEPTH_RESOLVE.try_lock() else {
        return DepthResolveOutcome::Busy;
    };
    resolve.begin_epoch(render_epoch);
    match unsafe {
        resolve.resolve(
            device_ptr,
            source_rendered_texture,
            slot,
            stage,
            world_projection_override,
            reason,
        )
    } {
        Ok(()) => DepthResolveOutcome::Resolved {
            depth: resolve.depth_frame_at_stage(stage),
            underwater: underwater_frame(resolve.frame_epoch),
        },
        Err(err) => {
            resolve.invalidate_capture(slot);
            if matches!(
                err,
                FnvDepthResolveError::Unavailable(_) | FnvDepthResolveError::Nvapi(_, _)
            ) {
                owned_depth::depth_route_unavailable();
            }
            log_depth_resolve_skip(slot, reason, &err);
            DepthResolveOutcome::Rejected
        }
    }
}

pub(super) fn try_depth_frame(render_epoch: u32) -> DepthAccess<DepthFrame> {
    let Some(mut resolve) = DEPTH_RESOLVE.try_lock() else {
        return DepthAccess::Busy;
    };
    resolve.begin_epoch(render_epoch);
    DepthAccess::Ready(resolve.depth_frame())
}

pub(super) fn try_temporal_depth_epoch(
    device_ptr: *mut c_void,
    width: u32,
    height: u32,
    render_epoch: u32,
) -> DepthAccess<Option<u64>> {
    let Some(mut resolve) = DEPTH_RESOLVE.try_lock() else {
        return DepthAccess::Busy;
    };
    resolve.begin_epoch(render_epoch);
    DepthAccess::Ready(resolve.temporal_depth_epoch(device_ptr, width, height))
}

/// Publish and return a world-only snapshot at the requested native boundary.
///
/// Depth Resolve owns the physical pre-water and post-water copies. OMV reads
/// the live source surface only to attach exact projection, source identity,
/// stage, and epoch metadata to the provider's already-existing INTZ texture.
/// This is the external implementation of the same common API used by OMV's
/// resolver; it never issues RESZ or NvAPI work itself.
///
/// # Safety
///
/// `device_ptr` must be the live render-thread device. A supplied rendered
/// texture must own the depth surface for `stage` throughout this call.
pub(super) unsafe fn external_depth_outcome(
    device_ptr: *mut c_void,
    source_rendered_texture: Option<*mut c_void>,
    slot: DepthResolveSlot,
    stage: DepthResolveStage,
    world_projection_override: Option<CameraFrame>,
    reason: &'static str,
    render_epoch: u32,
) -> DepthResolveOutcome {
    if slot == DepthResolveSlot::FirstPerson || stage.slot() != slot {
        // Depth Resolve 1.31 publishes world depth only. Supplementing this
        // with OMV's first-person resolver would violate exclusive provider
        // selection and recreate the duplicate producer problem.
        return DepthResolveOutcome::Rejected;
    }
    let Some(mut resolve) = EXTERNAL_DEPTH_RESOLVE.try_lock() else {
        return DepthResolveOutcome::Busy;
    };
    if let Err(err) = unsafe {
        resolve.publish_boundary(
            device_ptr,
            source_rendered_texture,
            stage,
            world_projection_override,
            render_epoch,
        )
    } {
        resolve.invalidate();
        log_depth_resolve_skip(slot, reason, &FnvDepthResolveError::Static(err));
        return DepthResolveOutcome::Rejected;
    }
    let depth = resolve.depth_frame_at_stage(stage);
    DepthResolveOutcome::Resolved {
        depth,
        underwater: underwater_frame(resolve.frame_epoch),
    }
}

/// Borrow the current external depth frame without blocking its publisher.
pub(super) fn try_external_depth_frame(render_epoch: u32) -> DepthAccess<DepthFrame> {
    let Some(mut resolve) = EXTERNAL_DEPTH_RESOLVE.try_lock() else {
        return DepthAccess::Busy;
    };
    resolve.begin_epoch(render_epoch);
    DepthAccess::Ready(resolve.depth_frame())
}

/// Return the temporal epoch only when external depth matches this target.
pub(super) fn try_external_temporal_depth_epoch(
    device_ptr: *mut c_void,
    width: u32,
    height: u32,
    render_epoch: u32,
) -> DepthAccess<Option<u64>> {
    let Some(mut resolve) = EXTERNAL_DEPTH_RESOLVE.try_lock() else {
        return DepthAccess::Busy;
    };
    resolve.begin_epoch(render_epoch);
    DepthAccess::Ready(resolve.temporal_depth_epoch(device_ptr, width, height))
}

/// Publish the already-resolved external world texture at the proven post-world boundary.
///
/// This function reads metadata only. Depth Resolve has completed both its
/// pre-water and post-water captures before `RenderWorldSceneGraph` returns,
/// so publishing here never emits another D3D copy.
pub(super) unsafe fn publish_external_depth_after_world(
    device_ptr: *mut c_void,
    render_epoch: u32,
) {
    let Some(mut resolve) = EXTERNAL_DEPTH_RESOLVE.try_lock() else {
        return;
    };
    if let Err(err) = unsafe {
        resolve.publish_boundary(
            device_ptr,
            None,
            DepthResolveStage::CoherentWorld,
            None,
            render_epoch,
        )
    } {
        resolve.invalidate();
        log_depth_resolve_skip(
            DepthResolveSlot::World,
            "Depth Resolve post-world publication",
            &FnvDepthResolveError::Static(err),
        );
    }
}

pub(super) fn try_reset_depth_resources() -> bool {
    let Some(mut resolve) = DEPTH_RESOLVE.try_lock() else {
        return false;
    };
    let Some(mut external) = EXTERNAL_DEPTH_RESOLVE.try_lock() else {
        return false;
    };
    if !depth_snapshot::release() {
        return false;
    }
    resolve.release();
    external.release();
    depth_resolve_provider::reset_device_state();
    UNDERWATER_EPOCH.store(0, Ordering::Release);
    true
}

pub(super) fn underwater_frame(frame_epoch: u64) -> UnderwaterFrame {
    let published_epoch = UNDERWATER_EPOCH.load(Ordering::Acquire);
    let frame = underwater_frame_for_publication(
        frame_epoch,
        u64::from(published_epoch),
        UNDERWATER_VALUE.load(Ordering::Relaxed),
        crate::lifecycle::underwater_publication_hook_ready(),
    );
    if frame.known || !frame.hook_available || frame_epoch != u64::from(read_validation_epoch()) {
        return frame;
    }

    // RenderReflections can return before all three water-state callsites.
    // Absence of that optional draw is not absence of the current camera/cell.
    // SAFETY: These are serialized world-render reads. Every pointer/field is
    // range-validated and borrowed only for this call; no native state changes.
    let Some(underwater) = (unsafe { read_current_underwater_classification() }) else {
        return frame;
    };
    UnderwaterFrame {
        frame_epoch,
        known: true,
        underwater,
        ..frame
    }
}

/// Read the predicate used at 0x004E1D33..0x004E1DBD independently of the
/// optional reflection pass. Its camera is World->camera, not the mutable
/// shader-manager camera. Unknown native input remains unknown.
unsafe fn read_current_underwater_classification() -> Option<bool> {
    let player = unsafe { read_ptr(PLAYER_CHARACTER_PTR)? };
    if player.is_null() {
        return None;
    }
    let cell = unsafe { read_ptr(player as usize + TESOBJECTREFR_PARENT_CELL_OFFSET)? };
    if cell.is_null() {
        return None;
    }
    if unsafe { read_u8(FORCE_UNDERWATER_ADDR)? } != 0 {
        return Some(true);
    }
    let scene_graph = unsafe { read_ptr(WORLD_SCENE_GRAPH_PTR)? };
    if scene_graph.is_null() {
        return None;
    }
    let camera = unsafe { read_ptr(scene_graph as usize + SCENE_GRAPH_CAMERA_OFFSET)? };
    if camera.is_null() {
        return None;
    }
    let camera_z = unsafe {
        read_f32(camera as usize + NIAVOBJECT_WORLD_TRANSLATION_OFFSET + 2 * size_of::<f32>())?
    };
    let water_height = unsafe { read_cell_water_height(cell)? };
    (camera_z.is_finite() && water_height.is_finite()).then_some(camera_z < water_height)
}

/// Exact read-only 0x005471E0 contract: dry/interior cells return -FLT_MAX;
/// FLT_MAX in an exterior cell selects its worldspace's height, or zero when
/// that worldspace is absent. Both sentinel bit patterns are binary-verified.
unsafe fn read_cell_water_height(cell: *mut u8) -> Option<f32> {
    let flags = unsafe { read_u8(cell as usize + TESOBJECTCELL_FLAGS0_OFFSET)? };
    if flags & TESOBJECTCELL_FLAGS0_HAS_WATER == 0 || flags & TESOBJECTCELL_FLAGS0_INTERIOR != 0 {
        return Some(-f32::MAX);
    }
    let height = unsafe { read_f32(cell as usize + TESOBJECTCELL_WATER_HEIGHT_OFFSET)? };
    if height != f32::MAX {
        return Some(height);
    }
    let worldspace = unsafe { read_ptr(cell as usize + TESOBJECTCELL_WORLDSPACE_OFFSET)? };
    if worldspace.is_null() {
        Some(0.0)
    } else {
        unsafe { read_f32(worldspace as usize + TESWORLDSPACE_WATER_HEIGHT_OFFSET) }
    }
}

fn underwater_frame_for_publication(
    frame_epoch: u64,
    published_epoch: u64,
    underwater: bool,
    hook_available: bool,
) -> UnderwaterFrame {
    UnderwaterFrame {
        frame_epoch: published_epoch,
        hook_available,
        known: published_epoch == frame_epoch,
        underwater,
    }
}

/// Current render epoch used as the engine-read validation cache domain.
///
/// All per-frame engine reads share the serialized render epoch: a structure
/// validated earlier in the same epoch needs no repeated `VirtualQuery`
/// syscall, while an epoch change revalidates every range.
#[inline]
fn read_validation_epoch() -> u32 {
    crate::lifecycle::render_epoch()
}

unsafe fn read_ptr(address: usize) -> Option<*mut u8> {
    unsafe { read_ptr_checked(address, "unreadable pointer").ok() }
}

unsafe fn read_ptr_checked(address: usize, cause: &'static str) -> Result<*mut u8, &'static str> {
    let slot = address as *const c_void;
    validate_memory_range_for_epoch(read_validation_epoch(), slot, size_of::<*mut u8>())
        .map_err(|_| cause)?;
    Ok(unsafe { (address as *const *mut u8).read() })
}

unsafe fn read_f32(address: usize) -> Option<f32> {
    let slot = address as *const c_void;
    validate_memory_range_for_epoch(read_validation_epoch(), slot, size_of::<f32>()).ok()?;
    Some(unsafe { (address as *const f32).read() })
}

unsafe fn read_f64(address: usize) -> Option<f64> {
    let slot = address as *const c_void;
    validate_memory_range_for_epoch(read_validation_epoch(), slot, size_of::<f64>()).ok()?;
    Some(unsafe { (address as *const f64).read() })
}

unsafe fn read_u8(address: usize) -> Option<u8> {
    let slot = address as *const c_void;
    validate_memory_range_for_epoch(read_validation_epoch(), slot, size_of::<u8>()).ok()?;
    Some(unsafe { (address as *const u8).read() })
}

unsafe fn read_u32(address: usize) -> Option<u32> {
    let slot = address as *const c_void;
    validate_memory_range_for_epoch(read_validation_epoch(), slot, size_of::<u32>()).ok()?;
    Some(unsafe { (address as *const u32).read() })
}

unsafe fn read_camera_frame(desc: &D3DSURFACE_DESC) -> Option<CameraFrame> {
    let camera = unsafe { read_ptr(BSSHADERMANAGER_CAMERA_PTR)? };
    unsafe { read_camera_frame_from_ptr(camera, desc) }
}

unsafe fn read_world_camera_frame(desc: &D3DSURFACE_DESC) -> Option<CameraFrame> {
    let scene_graph = unsafe { read_ptr(WORLD_SCENE_GRAPH_PTR)? };
    unsafe { read_scene_graph_camera_frame(scene_graph.cast(), desc) }
}

unsafe fn read_scene_graph_camera_frame(
    scene_graph: *mut c_void,
    desc: &D3DSURFACE_DESC,
) -> Option<CameraFrame> {
    if scene_graph.is_null() {
        return None;
    }

    let camera = unsafe { read_ptr(scene_graph as usize + SCENE_GRAPH_CAMERA_OFFSET)? };
    unsafe { read_camera_frame_from_ptr(camera, desc) }
}

unsafe fn read_camera_frame_from_ptr(
    camera: *mut u8,
    desc: &D3DSURFACE_DESC,
) -> Option<CameraFrame> {
    if camera.is_null() {
        return None;
    }

    validate_memory_range_for_epoch(
        read_validation_epoch(),
        unsafe { camera.add(NIAVOBJECT_WORLD_ROTATION_OFFSET) }.cast::<c_void>(),
        NICAMERA_FRUSTUM_FAR_OFFSET + size_of::<f32>() - NIAVOBJECT_WORLD_ROTATION_OFFSET,
    )
    .ok()?;

    unsafe { read_camera_frame_from_ptr_unchecked(camera, desc) }
}

unsafe fn read_camera_frame_from_ptr_unchecked(
    camera: *mut u8,
    desc: &D3DSURFACE_DESC,
) -> Option<CameraFrame> {
    let read_camera_f32 = |offset| unsafe { camera.add(offset).cast::<f32>().read() };
    let near_z = read_camera_f32(NICAMERA_FRUSTUM_NEAR_OFFSET);
    let far_z = read_camera_f32(NICAMERA_FRUSTUM_FAR_OFFSET);
    let frustum_left = read_camera_f32(NICAMERA_FRUSTUM_LEFT_OFFSET);
    let frustum_right = read_camera_f32(NICAMERA_FRUSTUM_RIGHT_OFFSET);
    let frustum_top = read_camera_f32(NICAMERA_FRUSTUM_TOP_OFFSET);
    let frustum_bottom = read_camera_f32(NICAMERA_FRUSTUM_BOTTOM_OFFSET);
    if !near_z.is_finite()
        || !far_z.is_finite()
        || !frustum_left.is_finite()
        || !frustum_right.is_finite()
        || !frustum_top.is_finite()
        || !frustum_bottom.is_finite()
        || near_z <= 0.0
        || far_z <= near_z
        || frustum_right <= frustum_left
        || frustum_top <= frustum_bottom
    {
        return None;
    }

    let aspect_ratio = if desc.Height > 0 {
        desc.Width as f32 / desc.Height as f32
    } else {
        1.0
    };
    let world_transform = unsafe { read_camera_world_transform_unchecked(camera) };
    Some(CameraFrame {
        near_z,
        far_z,
        aspect_ratio,
        frustum_left,
        frustum_right,
        frustum_bottom,
        frustum_top,
        world_transform,
        available: true,
    })
}

fn projection_matches_surface(camera: CameraFrame, desc: &D3DSURFACE_DESC) -> bool {
    if !camera.available || desc.Width == 0 || desc.Height == 0 {
        return false;
    }
    let expected_aspect = desc.Width as f32 / desc.Height as f32;
    let aspect_tolerance = expected_aspect.abs().max(1.0) * 0.001;
    camera.near_z.is_finite()
        && camera.far_z.is_finite()
        && camera.near_z > 0.0
        && camera.far_z > camera.near_z
        && camera.aspect_ratio.is_finite()
        && (camera.aspect_ratio - expected_aspect).abs() <= aspect_tolerance
        && camera.frustum_left.is_finite()
        && camera.frustum_right.is_finite()
        && camera.frustum_bottom.is_finite()
        && camera.frustum_top.is_finite()
        && camera.frustum_right > camera.frustum_left
        && camera.frustum_top > camera.frustum_bottom
}

unsafe fn read_camera_world_transform_unchecked(camera: *mut u8) -> CameraTransformFrame {
    let rotation_address = camera as usize + NIAVOBJECT_WORLD_ROTATION_OFFSET;
    let rotation = [
        unsafe { read_vec3_unchecked(rotation_address) },
        unsafe { read_vec3_unchecked(rotation_address + 3 * size_of::<f32>()) },
        unsafe { read_vec3_unchecked(rotation_address + 6 * size_of::<f32>()) },
    ];
    let translation =
        unsafe { read_vec3_unchecked(camera as usize + NIAVOBJECT_WORLD_TRANSLATION_OFFSET) };
    let scale = unsafe {
        camera
            .add(NIAVOBJECT_WORLD_SCALE_OFFSET)
            .cast::<f32>()
            .read()
    };
    if !rotation
        .iter()
        .flatten()
        .chain(translation.iter())
        .all(|component| component.is_finite())
        || !scale.is_finite()
        || scale.abs() <= f32::EPSILON
    {
        return CameraTransformFrame::default();
    }

    CameraTransformFrame {
        rotation,
        translation,
        scale,
        available: true,
    }
}

unsafe fn read_rendered_texture_color_surface(
    rendered_texture: *mut c_void,
) -> Result<*mut c_void, &'static str> {
    let group = unsafe { read_rendered_texture_group(rendered_texture)? };

    unsafe { read_group_color_surface(group) }
}

// During drawing the native target can be a separate multisampled surface.
// Image-space consumers read the texture level after EndUsing resolves to it.
unsafe fn read_group_draw_surface(group: *mut u8) -> Result<*mut c_void, &'static str> {
    let buffer = unsafe { read_group_color_buffer(group)? };
    unsafe { read_ni_buffer_surface(buffer, BufferSurface::Draw) }
}

unsafe fn read_group_color_surface(group: *mut u8) -> Result<*mut c_void, &'static str> {
    let buffer = unsafe { read_group_color_buffer(group)? };
    unsafe { read_ni_buffer_surface(buffer, BufferSurface::Resolved) }
}

unsafe fn read_group_color_buffer(group: *mut u8) -> Result<*mut u8, &'static str> {
    let buffer_count =
        unsafe { read_u32(group as usize + NIRENDERTARGETGROUP_BUFFER_COUNT_OFFSET) }
            .ok_or("unreadable render target buffer count")?;
    if buffer_count == 0 {
        return Err("render target group has no color buffers");
    }

    unsafe {
        read_ptr_checked(
            group as usize + NIRENDERTARGETGROUP_BUFFER0_OFFSET,
            "missing render target color buffer",
        )
    }
}

unsafe fn read_group_depth_surface(group: *mut u8) -> Result<*mut c_void, &'static str> {
    let buffer = unsafe {
        read_ptr_checked(
            group as usize + NIRENDERTARGETGROUP_DEPTH_BUFFER_OFFSET,
            "missing render target depth buffer",
        )?
    };
    unsafe { read_ni_buffer_surface(buffer, BufferSurface::Depth) }
}

unsafe fn read_world_depth_surface(
    rendered_texture: *mut c_void,
) -> Result<*mut c_void, &'static str> {
    let group = unsafe { read_world_group(rendered_texture)? };
    unsafe { read_group_depth_surface(group) }
}

unsafe fn read_world_group(rendered_texture: *mut c_void) -> Result<*mut u8, &'static str> {
    if !rendered_texture.is_null() {
        return unsafe { read_rendered_texture_group(rendered_texture) };
    }
    let renderer = renderer_ptr()?;
    // Native world selection at 0x872F50 explicitly uses renderer +0x884 when
    // its BSRenderedTexture is null. Do not substitute an arbitrary current
    // device surface, which could belong to a later offscreen/first-person pass.
    let group =
        unsafe { read_ptr_checked(renderer as usize + 0x884, "missing default world group")? };
    validate_memory_range_for_epoch(
        read_validation_epoch(),
        group.cast(),
        NIRENDERTARGETGROUP_SIZE,
    )
    .map_err(|_| "unreadable default world group")?;
    Ok(group)
}

unsafe fn read_rendered_texture_group(
    rendered_texture: *mut c_void,
) -> Result<*mut u8, &'static str> {
    if rendered_texture.is_null() {
        return Err("missing rendered texture");
    }
    validate_memory_range_for_epoch(
        read_validation_epoch(),
        rendered_texture.cast_const(),
        BSRENDEREDTEXTURE_SIZE,
    )
    .map_err(|_| "unreadable rendered texture")?;

    // The native getter accounts for the active cube face. Hardcoding group
    // zero selects the wrong native depth identity for the other five faces.
    type GetGroup = unsafe extern "thiscall" fn(*mut c_void) -> *mut u8;
    let getter = unsafe { FnPtr::<GetGroup>::from_raw(0x00B6B260 as *mut c_void) }
        .map_err(|_| "native group getter is unavailable")?;
    let group = unsafe { getter.as_fn()(rendered_texture) };
    if group.is_null() {
        return Err("missing render target group");
    }
    validate_memory_range_for_epoch(
        read_validation_epoch(),
        group as *const c_void,
        NIRENDERTARGETGROUP_SIZE,
    )
    .map_err(|_| "unreadable render target group")?;

    Ok(group)
}

enum BufferSurface {
    Draw,
    Resolved,
    Depth,
}

unsafe fn read_ni_buffer_surface(
    buffer: *mut u8,
    usage: BufferSurface,
) -> Result<*mut c_void, &'static str> {
    if buffer.is_null() {
        return Err(match usage {
            BufferSurface::Depth => "missing render target depth buffer",
            _ => "missing render target color buffer",
        });
    }
    validate_memory_range_for_epoch(
        read_validation_epoch(),
        buffer as *const c_void,
        NI2DBUFFER_SIZE,
    )
    .map_err(|_| match usage {
        BufferSurface::Depth => "unreadable render target depth buffer",
        _ => "unreadable render target color buffer",
    })?;

    let renderer_data = unsafe {
        read_ptr_checked(
            buffer as usize + NI2DBUFFER_RENDERER_DATA_OFFSET,
            match usage {
                BufferSurface::Depth => "missing depth buffer renderer data",
                _ => "missing color buffer renderer data",
            },
        )?
    };
    if renderer_data.is_null() {
        return Err(match usage {
            BufferSurface::Depth => "missing depth buffer renderer data",
            _ => "missing color buffer renderer data",
        });
    }

    let surface = unsafe {
        read_ptr_checked(
            renderer_data as usize + NIDX9_TEXTURE_BUFFER_DATA_SURFACE_OFFSET,
            match usage {
                BufferSurface::Depth => "missing depth buffer D3D surface",
                _ => "missing color buffer D3D surface",
            },
        )?
    };
    if surface.is_null() {
        return Err(match usage {
            BufferSurface::Depth => "missing depth buffer D3D surface",
            _ => "missing color buffer D3D surface",
        });
    }
    // NiDX92DBufferData::SetRenderTarget (E7CD50) requires +14, then
    // prefers +18 if present. The group holds both through this callback.
    let surface = if matches!(usage, BufferSurface::Draw) {
        let auxiliary = unsafe {
            read_ptr_checked(
                renderer_data as usize + NIDX9_BUFFER_DATA_MSAA_SURFACE_OFFSET,
                "unreadable MSAA color surface",
            )?
        };
        if auxiliary.is_null() {
            surface
        } else {
            auxiliary
        }
    } else {
        surface
    };
    validate_memory_range_for_epoch(
        read_validation_epoch(),
        surface as *const c_void,
        size_of::<*mut c_void>(),
    )
    .map_err(|_| match usage {
        BufferSurface::Depth => "unreadable depth buffer D3D surface",
        _ => "unreadable color buffer D3D surface",
    })?;

    Ok(surface.cast::<c_void>())
}

unsafe fn read_environment_frame() -> Option<EnvironmentFrame> {
    let scene_index = unsafe { read_u8(BSSHADERMANAGER_SCENE_GRAPH_INDEX)? } as usize;
    if scene_index >= BSSHADERMANAGER_SHADOW_SCENE_NODE_COUNT {
        return None;
    }

    let scene_node = unsafe {
        read_ptr(BSSHADERMANAGER_SHADOW_SCENE_NODE_ARRAY + scene_index * size_of::<usize>())?
    };
    if scene_node.is_null() {
        return None;
    }

    let fog_property =
        unsafe { read_ptr(scene_node as usize + SHADOW_SCENE_NODE_FOG_PROPERTY_OFFSET)? };
    if fog_property.is_null() {
        return None;
    }
    validate_memory_range_for_epoch(
        read_validation_epoch(),
        fog_property as *const c_void,
        BSFOGPROPERTY_SIZE,
    )
    .ok()?;

    let vtable = unsafe { read_ptr(fog_property as usize)? } as usize;
    if vtable != BSFOGPROPERTY_VTABLE {
        return None;
    }

    let fog_color = unsafe { read_vec3(fog_property as usize + BSFOGPROPERTY_COLOR_OFFSET)? };
    let fog_start =
        unsafe { read_f32(fog_property as usize + BSFOGPROPERTY_START_DISTANCE_OFFSET)? };
    let fog_end = unsafe { read_f32(fog_property as usize + BSFOGPROPERTY_END_DISTANCE_OFFSET)? };
    let fog_power = unsafe { read_f32(fog_property as usize + BSFOGPROPERTY_POWER_OFFSET)? };

    if !fog_color
        .iter()
        .all(|component| (-0.01..=16.0).contains(component))
        || !fog_start.is_finite()
        || !fog_end.is_finite()
        || !fog_power.is_finite()
        || fog_end <= fog_start
        || fog_end <= 0.0
    {
        return None;
    }

    Some(EnvironmentFrame {
        fog_color: fog_color.map(|component| component.max(0.0)),
        fog_start,
        fog_end,
        fog_power: fog_power.max(0.001),
        fog_available: true,
    })
}

unsafe fn read_sun_frame() -> Option<SunFrame> {
    let call = SUN_FRAME_CALLS.fetch_add(1, Ordering::Relaxed);
    let sky = unsafe { read_ptr(SKY_SINGLETON_PTR)? };
    if sky.is_null() {
        return None;
    }

    let daylight = unsafe { read_daylight_strength(sky)? };
    if daylight <= 0.001 {
        return None;
    }

    let sun = unsafe { read_ptr(sky as usize + SKY_SUN_OFFSET)? };
    if sun.is_null() {
        return None;
    }

    let sun_root = unsafe { read_ptr(sun as usize + SKY_OBJECT_ROOT_NODE_OFFSET)? };
    let camera = unsafe { read_ptr(BSSHADERMANAGER_CAMERA_PTR)? };
    if sun_root.is_null() || camera.is_null() {
        return None;
    }

    let screen = unsafe { project_sun_to_screen(sun_root, camera) };
    let Some([screen_x, screen_y, facing]) = screen else {
        if log::log_enabled!(log::Level::Debug)
            && call % FRAME_CONTRACT_LOG_INTERVAL == 0
            && SUN_FRAME_LOGS.fetch_add(1, Ordering::Relaxed) < MAX_FRAME_CONTRACT_LOGS
        {
            log::debug!("[FNV] Sun is behind the camera or its projection is unavailable");
        }
        return None;
    };

    if log::log_enabled!(log::Level::Debug)
        && call % FRAME_CONTRACT_LOG_INTERVAL == 0
        && SUN_FRAME_LOGS.fetch_add(1, Ordering::Relaxed) < MAX_FRAME_CONTRACT_LOGS
    {
        let native_x = unsafe { read_f32(NATIVE_SUN_SCREEN_X_ADDR) }.unwrap_or(f32::NAN);
        let native_y = unsafe { read_f32(NATIVE_SUN_SCREEN_Y_ADDR) }.unwrap_or(f32::NAN);
        log::debug!(
            "[FNV] Sun contract: screen=({screen_x:.5},{screen_y:.5}), facing={facing:.4}, source=nvr_direction_projection, native=({native_x:.5},{native_y:.5}), daylight={daylight:.4}"
        );
    }

    Some(SunFrame {
        screen_x,
        screen_y,
        available: true,
        daylight,
    })
}

unsafe fn read_native_sky_frame() -> Option<NativeSkyFrame> {
    let sky = unsafe { read_ptr(SKY_SINGLETON_PTR)? };
    unsafe { validate_object(sky, NATIVE_SKY_READ_SIZE)? };

    let sun = unsafe { read_prevalidated_ptr(sky, SKY_SUN_OFFSET) };
    unsafe { validate_object(sun, NATIVE_SUN_READ_SIZE)? };
    let sun_root = unsafe { read_prevalidated_ptr(sun, SKY_OBJECT_ROOT_NODE_OFFSET) };
    unsafe { validate_object(sun_root, NATIVE_SUN_ROOT_READ_SIZE)? };

    let sun_direction = normalize3(unsafe {
        read_prevalidated_vec3(sun_root, NIAVOBJECT_LOCAL_TRANSLATION_OFFSET)
    })?;
    let sky_game_hour = unsafe { read_prevalidated::<f32>(sky, SKY_GAME_HOUR_OFFSET) };
    let game_hour = if is_valid_day_hour(sky_game_hour) {
        sky_game_hour
    } else {
        unsafe { read_global_game_hour()? }
    };
    let daylight = unsafe { read_native_daylight_strength(sky, game_hour)? };
    let sky_upper = unsafe { read_prevalidated_vec3(sky, SKY_UPPER_COLOR_OFFSET) };
    let sky_lower = unsafe { read_prevalidated_vec3(sky, SKY_LOWER_COLOR_OFFSET) };
    let horizon = unsafe { read_prevalidated_vec3(sky, SKY_HORIZON_COLOR_OFFSET) };
    let sun_light = unsafe { read_prevalidated_vec3(sky, SKY_SUN_DIRECTIONAL_COLOR_OFFSET) };
    let sun_disk = unsafe { read_prevalidated_vec3(sky, SKY_SUN_DISK_COLOR_OFFSET) };
    // Share the exact exterior read used by `material_state`. The previous
    // strict duplicate could fail during a cell/streaming transition while the
    // atmosphere's own exterior state still succeeded, which removed only the
    // directional contribution for the duration of the transition.
    let exterior = unsafe { read_player_is_exterior()? };
    let renderer = unsafe { read_ptr(NIDX9_RENDERER_SINGLETON_PTR)? };
    let z_clear = unsafe { read_f32(renderer as usize + NIDX9_RENDERER_Z_CLEAR_OFFSET)? };
    if !z_clear.is_finite() || !(0.0..=1.0).contains(&z_clear) {
        return None;
    }

    // Color fields are not all authoritative. The directional and disk sun
    // values are Reloaded-derived candidates and can be transiently
    // uninitialized during cell, weather, or time transitions. Rejecting the
    // whole frame for them removed the directional light until the next
    // update. Sanitize each field and let `resolved_exterior_sun_color` apply
    // its documented fallbacks instead.
    Some(NativeSkyFrame {
        sky_upper: sanitize_native_color(sky_upper),
        sky_lower: sanitize_native_color(sky_lower),
        horizon: sanitize_native_color(horizon),
        sun_light: sanitize_native_color(sun_light),
        sun_disk: sanitize_native_color(sun_disk),
        sun_direction,
        daylight: daylight.clamp(0.0, 1.0),
        game_hour,
        is_exterior: exterior,
        reversed_depth: z_clear < 1.0,
    })
}

/// Clamp one native sky color to a finite, physically bounded value.
///
/// Invalid optional values are neutralized instead of rejecting the complete
/// sky frame. The mandatory direction, daylight, exterior, and depth state
/// remain strict.
fn sanitize_native_color(color: [f32; 3]) -> [f32; 3] {
    color.map(|component| {
        if component.is_finite() {
            component.clamp(0.0, 16.0)
        } else {
            0.0
        }
    })
}

unsafe fn validate_object(object: *mut u8, size: usize) -> Option<()> {
    if object.is_null() {
        return None;
    }
    validate_memory_range_for_epoch(read_validation_epoch(), object.cast::<c_void>(), size).ok()
}

unsafe fn read_prevalidated<T: Copy>(object: *mut u8, offset: usize) -> T {
    unsafe { object.add(offset).cast::<T>().read_unaligned() }
}

unsafe fn read_prevalidated_ptr(object: *mut u8, offset: usize) -> *mut u8 {
    unsafe { read_prevalidated::<*mut u8>(object, offset) }
}

unsafe fn read_prevalidated_vec3(object: *mut u8, offset: usize) -> [f32; 3] {
    [
        unsafe { read_prevalidated::<f32>(object, offset) },
        unsafe { read_prevalidated::<f32>(object, offset + size_of::<f32>()) },
        unsafe { read_prevalidated::<f32>(object, offset + 2 * size_of::<f32>()) },
    ]
}

unsafe fn read_native_daylight_strength(sky: *mut u8, game_hour: f32) -> Option<f32> {
    let times = unsafe { read_cached_daylight_times_contiguous() }
        .or_else(|| unsafe { read_prevalidated_climate_daylight_times(sky) })?;
    Some(times.daylight_at(game_hour))
}

unsafe fn read_cached_daylight_times_contiguous() -> Option<DaylightTimes> {
    validate_memory_range_for_epoch(
        read_validation_epoch(),
        CACHED_SUNRISE_BEGIN as *const c_void,
        CACHED_DAYLIGHT_TIMES_SIZE,
    )
    .ok()?;
    let base = CACHED_SUNRISE_BEGIN as *mut u8;
    DaylightTimes::new(
        unsafe { read_prevalidated::<f32>(base, 0) },
        unsafe { read_prevalidated::<f32>(base, CACHED_SUNRISE_END - CACHED_SUNRISE_BEGIN) },
        unsafe { read_prevalidated::<f32>(base, CACHED_SUNSET_BEGIN - CACHED_SUNRISE_BEGIN) },
        unsafe { read_prevalidated::<f32>(base, CACHED_SUNSET_END - CACHED_SUNRISE_BEGIN) },
    )
}

unsafe fn read_prevalidated_climate_daylight_times(sky: *mut u8) -> Option<DaylightTimes> {
    let climate = unsafe { read_prevalidated_ptr(sky, SKY_CLIMATE_OFFSET) };
    if climate.is_null() {
        return None;
    }
    validate_memory_range_for_epoch(
        read_validation_epoch(),
        unsafe { climate.add(CLIMATE_SUN_TIME_BYTES_OFFSET) }.cast::<c_void>(),
        CLIMATE_SUN_TIME_BYTES_LEN,
    )
    .ok()?;

    let divisor = unsafe { read_f64(SKY_SUN_TIME_DIVISOR)? } as f32;
    if !divisor.is_finite() || divisor <= 0.0 {
        return None;
    }
    DaylightTimes::new(
        unsafe { read_prevalidated::<u8>(climate, CLIMATE_SUN_TIME_BYTES_OFFSET) } as f32 / divisor,
        unsafe { read_prevalidated::<u8>(climate, CLIMATE_SUN_TIME_BYTES_OFFSET + 1) } as f32
            / divisor,
        unsafe { read_prevalidated::<u8>(climate, CLIMATE_SUN_TIME_BYTES_OFFSET + 2) } as f32
            / divisor,
        unsafe { read_prevalidated::<u8>(climate, CLIMATE_SUN_TIME_BYTES_OFFSET + 3) } as f32
            / divisor,
    )
}

unsafe fn read_native_player_third_person_view() -> Option<bool> {
    let player = unsafe { read_ptr(PLAYER_CHARACTER_PTR)? };
    if player.is_null() {
        return None;
    }
    let raw = unsafe { read_u8(player as usize + PLAYER_IS_THIRD_PERSON_OFFSET)? };
    decode_third_person_view(raw)
}

fn decode_third_person_view(raw: u8) -> Option<bool> {
    match raw {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

unsafe fn project_sun_to_screen(sun_root: *mut u8, camera: *mut u8) -> Option<[f32; 3]> {
    let sun_direction =
        normalize3(unsafe { read_vec3(sun_root as usize + NIAVOBJECT_LOCAL_TRANSLATION_OFFSET)? })?;
    let camera_forward =
        unsafe { read_matrix_column3(camera as usize + NIAVOBJECT_WORLD_ROTATION_OFFSET, 0)? };
    let camera_up =
        unsafe { read_matrix_column3(camera as usize + NIAVOBJECT_WORLD_ROTATION_OFFSET, 1)? };
    let camera_right =
        unsafe { read_matrix_column3(camera as usize + NIAVOBJECT_WORLD_ROTATION_OFFSET, 2)? };
    let view_x = dot3(sun_direction, camera_right);
    let view_y = dot3(sun_direction, camera_up);
    let facing = dot3(sun_direction, camera_forward);
    if !facing.is_finite() || facing <= 0.001 {
        return None;
    }

    let frustum_left = unsafe { read_f32(camera as usize + NICAMERA_FRUSTUM_LEFT_OFFSET)? };
    let frustum_right = unsafe { read_f32(camera as usize + NICAMERA_FRUSTUM_RIGHT_OFFSET)? };
    let frustum_top = unsafe { read_f32(camera as usize + NICAMERA_FRUSTUM_TOP_OFFSET)? };
    let frustum_bottom = unsafe { read_f32(camera as usize + NICAMERA_FRUSTUM_BOTTOM_OFFSET)? };
    let frustum_width = frustum_right - frustum_left;
    let frustum_height = frustum_top - frustum_bottom;
    if !frustum_width.is_finite()
        || !frustum_height.is_finite()
        || frustum_width <= f32::EPSILON
        || frustum_height <= f32::EPSILON
    {
        return None;
    }

    let ndc_x = (2.0 * view_x / facing - (frustum_right + frustum_left)) / frustum_width;
    let ndc_y = (2.0 * view_y / facing - (frustum_top + frustum_bottom)) / frustum_height;
    let screen_x = ndc_x.mul_add(0.5, 0.5);
    let screen_y = ndc_y.mul_add(-0.5, 0.5);
    if !screen_x.is_finite() || !screen_y.is_finite() {
        return None;
    }

    Some([screen_x, screen_y, facing])
}

unsafe fn read_vec3(address: usize) -> Option<[f32; 3]> {
    let value = [
        unsafe { read_f32(address)? },
        unsafe { read_f32(address + size_of::<f32>())? },
        unsafe { read_f32(address + size_of::<f32>() * 2)? },
    ];
    value
        .iter()
        .all(|component| component.is_finite())
        .then_some(value)
}

unsafe fn read_vec3_unchecked(address: usize) -> [f32; 3] {
    [
        unsafe { (address as *const f32).read() },
        unsafe { ((address + size_of::<f32>()) as *const f32).read() },
        unsafe { ((address + size_of::<f32>() * 2) as *const f32).read() },
    ]
}

unsafe fn read_matrix_column3(address: usize, column: usize) -> Option<[f32; 3]> {
    let value = [
        unsafe { read_f32(address + column * size_of::<f32>())? },
        unsafe { read_f32(address + (3 + column) * size_of::<f32>())? },
        unsafe { read_f32(address + (6 + column) * size_of::<f32>())? },
    ];
    value
        .iter()
        .all(|component| component.is_finite())
        .then_some(value)
}

fn dot3(left: [f32; 3], right: [f32; 3]) -> f32 {
    left[0].mul_add(right[0], left[1].mul_add(right[1], left[2] * right[2]))
}

fn normalize3(value: [f32; 3]) -> Option<[f32; 3]> {
    let length_squared = dot3(value, value);
    if !length_squared.is_finite() || length_squared <= f32::EPSILON {
        return None;
    }

    let inverse_length = length_squared.sqrt().recip();
    Some([
        value[0] * inverse_length,
        value[1] * inverse_length,
        value[2] * inverse_length,
    ])
}

unsafe fn read_material_state_frame() -> Option<MaterialStateFrame> {
    let exterior = unsafe { read_player_is_exterior() };

    Some(MaterialStateFrame {
        exterior_known: exterior.is_some(),
        is_exterior: exterior.unwrap_or(true),
    })
}

unsafe fn read_player_is_exterior() -> Option<bool> {
    let player = unsafe { read_ptr(PLAYER_CHARACTER_PTR)? };
    if player.is_null() {
        return None;
    }

    let cell = unsafe { read_ptr(player as usize + TESOBJECTREFR_PARENT_CELL_OFFSET)? };
    if cell.is_null() {
        return None;
    }

    if let Some(flags) = unsafe { read_u8(cell as usize + TESOBJECTCELL_FLAGS0_OFFSET) } {
        return Some((flags & TESOBJECTCELL_FLAGS0_INTERIOR) == 0);
    }

    let worldspace = unsafe { read_ptr(cell as usize + TESOBJECTCELL_WORLDSPACE_OFFSET)? };
    Some(!worldspace.is_null())
}

unsafe fn read_daylight_strength(sky: *mut u8) -> Option<f32> {
    let game_hour =
        unsafe { read_sky_game_hour(sky) }.or_else(|| unsafe { read_global_game_hour() })?;

    let times = unsafe { read_cached_daylight_times() }
        .or_else(|| unsafe { read_climate_daylight_times(sky) })?;
    Some(times.daylight_at(game_hour))
}

unsafe fn read_sky_game_hour(sky: *mut u8) -> Option<f32> {
    let game_hour = unsafe { read_f32(sky as usize + SKY_GAME_HOUR_OFFSET)? };
    is_valid_day_hour(game_hour).then_some(game_hour)
}

unsafe fn read_global_game_hour() -> Option<f32> {
    let game_hour = unsafe { read_f32(TIME_GLOBALS_BASE + TIME_GLOBALS_GAME_HOUR_OFFSET)? };
    is_valid_day_hour(game_hour).then_some(game_hour)
}

unsafe fn read_cached_daylight_times() -> Option<DaylightTimes> {
    DaylightTimes::new(
        unsafe { read_f32(CACHED_SUNRISE_BEGIN)? },
        unsafe { read_f32(CACHED_SUNRISE_END)? },
        unsafe { read_f32(CACHED_SUNSET_BEGIN)? },
        unsafe { read_f32(CACHED_SUNSET_END)? },
    )
}

unsafe fn read_climate_daylight_times(sky: *mut u8) -> Option<DaylightTimes> {
    let climate = unsafe { read_ptr(sky as usize + SKY_CLIMATE_OFFSET)? };
    if climate.is_null() {
        return None;
    }
    validate_memory_range_for_epoch(
        read_validation_epoch(),
        unsafe { climate.add(CLIMATE_SUN_TIME_BYTES_OFFSET) }.cast::<c_void>(),
        CLIMATE_SUN_TIME_BYTES_LEN,
    )
    .ok()?;

    let base = climate as usize + CLIMATE_SUN_TIME_BYTES_OFFSET;
    let divisor = unsafe { read_f64(SKY_SUN_TIME_DIVISOR)? } as f32;
    if !divisor.is_finite() || divisor <= 0.0 {
        return None;
    }
    DaylightTimes::new(
        unsafe { read_u8(base)? } as f32 / divisor,
        unsafe { read_u8(base + 1)? } as f32 / divisor,
        unsafe { read_u8(base + 2)? } as f32 / divisor,
        unsafe { read_u8(base + 3)? } as f32 / divisor,
    )
}

#[derive(Clone, Copy)]
struct DaylightTimes {
    sunrise_begin: f32,
    sunrise_end: f32,
    sunset_begin: f32,
    sunset_end: f32,
}

impl DaylightTimes {
    fn new(
        sunrise_begin: f32,
        sunrise_end: f32,
        sunset_begin: f32,
        sunset_end: f32,
    ) -> Option<Self> {
        let times = Self {
            sunrise_begin,
            sunrise_end,
            sunset_begin,
            sunset_end,
        };
        times.is_valid().then_some(times)
    }

    fn is_valid(self) -> bool {
        is_valid_day_hour(self.sunrise_begin)
            && is_valid_day_hour(self.sunrise_end)
            && is_valid_day_hour(self.sunset_begin)
            && is_valid_day_hour(self.sunset_end)
            && self.sunrise_begin < self.sunrise_end
            && self.sunrise_end < self.sunset_begin
            && self.sunset_begin < self.sunset_end
    }

    fn daylight_at(self, day_time: f32) -> f32 {
        if day_time < self.sunrise_begin || day_time >= self.sunset_end {
            return 0.0;
        }
        if day_time < self.sunrise_end {
            return smooth01(
                (day_time - self.sunrise_begin) / (self.sunrise_end - self.sunrise_begin),
            );
        }
        if day_time < self.sunset_begin {
            return 1.0;
        }

        1.0 - smooth01((day_time - self.sunset_begin) / (self.sunset_end - self.sunset_begin))
    }
}

fn is_valid_day_hour(value: f32) -> bool {
    value.is_finite() && (0.0..=24.1).contains(&value)
}

fn smooth01(value: f32) -> f32 {
    let value = value.clamp(0.0, 1.0);
    value * value * (3.0 - 2.0 * value)
}
