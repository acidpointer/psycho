//! Native depth capture, retained snapshots, and NVAPI/RESZ device resources.
//! The backend supplies live engine state and owns admission to each resolve route.

use super::*;

pub(super) fn log_depth_resolve_skip(
    slot: DepthResolveSlot,
    reason: &'static str,
    err: &FnvDepthResolveError,
) {
    if matches!(err, FnvDepthResolveError::Unavailable(_)) {
        return;
    }
    if DEPTH_RESOLVE_LOGS.fetch_add(1, Ordering::AcqRel) < MAX_DEPTH_RESOLVE_LOGS {
        log::warn!(
            "[FNV] D3D depth resolve skipped: slot={}, reason={reason}, err={err}",
            slot.label()
        );
    }
}

type NvapiQueryInterfaceFn = unsafe extern "C" fn(u32) -> *mut c_void;
type NvapiInitializeFn = unsafe extern "C" fn() -> i32;
type NvapiResourceFn = unsafe extern "C" fn(*mut c_void) -> i32;
type NvapiAliasSurfaceAsTextureFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *mut *mut c_void, u32) -> i32;
type NvapiStretchRectExFn = unsafe extern "C" fn(
    *mut c_void,
    *mut c_void,
    *const c_void,
    *mut c_void,
    *const c_void,
    u32,
) -> i32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DepthResolveRouteKind {
    Unprobed,
    Resz,
    Nvapi,
    Unavailable,
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn select_depth_resolve_route(
    resz_available: bool,
    nvapi_available: bool,
) -> DepthResolveRouteKind {
    if nvapi_available {
        DepthResolveRouteKind::Nvapi
    } else if resz_available {
        DepthResolveRouteKind::Resz
    } else {
        DepthResolveRouteKind::Unavailable
    }
}

pub(super) fn nvapi_stage_uses_alias(stage: DepthResolveStage) -> bool {
    matches!(
        stage,
        DepthResolveStage::PreAlphaWorld | DepthResolveStage::FirstPerson
    )
}

pub(super) fn resz_failure_requires_fallback(route: DepthResolveRouteKind, hresult: i32) -> bool {
    route == DepthResolveRouteKind::Resz && hresult == D3DERR_NOTAVAILABLE_CODE
}

pub(super) fn nvapi_depth_copy_needs_registration(status: i32) -> bool {
    status == NVAPI_UNREGISTERED_RESOURCE
}

pub(super) enum DepthResolveRoute {
    Unprobed,
    Resz,
    Nvapi(NvapiDepthResolve),
    Unavailable(&'static str),
}

impl Default for DepthResolveRoute {
    fn default() -> Self {
        Self::Unprobed
    }
}

impl DepthResolveRoute {
    pub(super) fn kind(&self) -> DepthResolveRouteKind {
        match self {
            Self::Unprobed => DepthResolveRouteKind::Unprobed,
            Self::Resz => DepthResolveRouteKind::Resz,
            Self::Nvapi(_) => DepthResolveRouteKind::Nvapi,
            Self::Unavailable(_) => DepthResolveRouteKind::Unavailable,
        }
    }

    pub(super) fn status(&self) -> DepthResolveStatus {
        match self {
            Self::Unprobed => DepthResolveStatus {
                route: DepthResolveRouteStatus::Unprobed,
                reason: "waiting for the first valid D3D9 device",
            },
            Self::Resz => DepthResolveStatus {
                route: DepthResolveRouteStatus::Resz,
                reason: "RESZ depth resolve",
            },
            Self::Nvapi(_) => DepthResolveStatus {
                route: DepthResolveRouteStatus::Nvapi,
                reason: "NVIDIA NvAPI persistent depth alias with one coherent-world snapshot",
            },
            Self::Unavailable(reason) => DepthResolveStatus {
                route: DepthResolveRouteStatus::Unavailable,
                reason,
            },
        }
    }
}

pub(super) struct NvapiDepthResolve {
    _module: HModule,
    register_resource: FnPtr<NvapiResourceFn>,
    unregister_resource: FnPtr<NvapiResourceFn>,
    alias_surface_as_texture: Option<FnPtr<NvapiAliasSurfaceAsTextureFn>>,
    stretch_rect_ex: FnPtr<NvapiStretchRectExFn>,
    registered_source_surface: usize,
    registered_source: Option<Surface9>,
    source_alias: Option<Texture9>,
    alias_disabled_for_source: bool,
}

impl NvapiDepthResolve {
    pub(super) fn load() -> Result<Self, FnvDepthResolveError> {
        let module = get_module_handle_a(Some("nvapi.dll"))
            .or_else(|_| load_library_a("nvapi.dll"))
            .map_err(|err| FnvDepthResolveError::Owned(format!("NvAPI is unavailable: {err}")))?;
        let query = get_proc_address(module, "nvapi_QueryInterface")
            .or_else(|_| get_proc_address(module, "NvAPI_QueryInterface"))
            .map_err(|err| {
                FnvDepthResolveError::Owned(format!("NvAPI query interface is unavailable: {err}"))
            })?;
        let query = unsafe { FnPtr::<NvapiQueryInterfaceFn>::from_raw(query) }
            .map_err(|err| FnvDepthResolveError::Owned(err.to_string()))?;

        let initialize =
            unsafe { FnPtr::<NvapiInitializeFn>::from_raw((query.as_fn())(NVAPI_INITIALIZE_ID)) }
                .map_err(|_| {
                FnvDepthResolveError::Static("NvAPI initialize function is unavailable")
            })?;
        let register_resource = unsafe {
            FnPtr::<NvapiResourceFn>::from_raw((query.as_fn())(NVAPI_D3D9_REGISTER_RESOURCE_ID))
        }
        .map_err(|_| FnvDepthResolveError::Static("NvAPI D3D9 registration is unavailable"))?;
        let unregister_resource = unsafe {
            FnPtr::<NvapiResourceFn>::from_raw((query.as_fn())(NVAPI_D3D9_UNREGISTER_RESOURCE_ID))
        }
        .map_err(|_| FnvDepthResolveError::Static("NvAPI D3D9 unregistration is unavailable"))?;
        let alias_surface_as_texture = unsafe {
            FnPtr::<NvapiAliasSurfaceAsTextureFn>::from_raw((query.as_fn())(
                NVAPI_D3D9_ALIAS_SURFACE_AS_TEXTURE_ID,
            ))
        }
        .ok();
        let stretch_rect_ex = unsafe {
            FnPtr::<NvapiStretchRectExFn>::from_raw((query.as_fn())(NVAPI_D3D9_STRETCH_RECT_EX_ID))
        }
        .map_err(|_| FnvDepthResolveError::Static("NvAPI D3D9 depth copy is unavailable"))?;

        let status = unsafe { (initialize.as_fn())() };
        if status != NVAPI_OK {
            return Err(FnvDepthResolveError::Nvapi("initialize", status));
        }

        Ok(Self {
            _module: module,
            register_resource,
            unregister_resource,
            alias_surface_as_texture,
            stretch_rect_ex,
            registered_source_surface: 0,
            registered_source: None,
            source_alias: None,
            alias_disabled_for_source: false,
        })
    }

    pub(super) fn register(&self, resource: *mut c_void) -> Result<(), FnvDepthResolveError> {
        NVAPI_REGISTER_CALLS.fetch_add(1, Ordering::Relaxed);
        let status = unsafe { (self.register_resource.as_fn())(resource) };
        if status == NVAPI_OK {
            Ok(())
        } else {
            Err(FnvDepthResolveError::Nvapi("register resource", status))
        }
    }

    fn unregister(&self, resource: *mut c_void) {
        if !resource.is_null() {
            let _ = unsafe { (self.unregister_resource.as_fn())(resource) };
        }
    }

    fn unregister_source(&mut self) {
        // NVIDIA requires every alias to be unbound before the source is
        // rendered again and destroyed before its source registration ends.
        // OMV state blocks restore all sampler bindings at each consuming
        // boundary; dropping the owned alias here closes the resource lifetime.
        self.source_alias = None;
        self.alias_disabled_for_source = false;
        if let Some(source) = self.registered_source.take() {
            self.unregister(source.as_raw());
        }
        self.registered_source_surface = 0;
    }

    fn ensure_source(
        &mut self,
        source_surface: *mut c_void,
    ) -> Result<*mut c_void, FnvDepthResolveError> {
        if self.registered_source_surface != source_surface as usize {
            self.unregister_source();
            let surface = unsafe { Surface9::retain_raw(source_surface)? };
            // AliasSurfaceAsTexture explicitly requires the surface itself to
            // be registered. Registering an INTZ texture container instead is
            // valid for StretchRectEx but leaves the alias API unregistered.
            self.register(surface.as_raw())?;
            self.registered_source_surface = source_surface as usize;
            self.registered_source = Some(surface);
        }
        self.registered_source
            .as_ref()
            .map(Surface9::as_raw)
            .ok_or(FnvDepthResolveError::Static(
                "NvAPI source resource lost ownership",
            ))
    }

    /// Return the persistent texture alias for the current source surface.
    ///
    /// Creating this object is a control-plane operation performed only when
    /// the engine changes the depth surface. Sampling it at pre-alpha and
    /// after first-person rendering therefore emits no OMV copy command.
    pub(super) fn alias(
        &mut self,
        device: *mut c_void,
        source_surface: *mut c_void,
    ) -> Result<Option<*mut c_void>, FnvDepthResolveError> {
        let source = self.ensure_source(source_surface)?;
        if self.alias_disabled_for_source {
            return Ok(None);
        }
        if self.source_alias.is_none() {
            let Some(alias_surface_as_texture) = self.alias_surface_as_texture.as_ref() else {
                let err = FnvDepthResolveError::Static("NvAPI D3D9 depth alias is unavailable");
                self.disable_alias_for_source(&err);
                return Ok(None);
            };
            let mut texture = core::ptr::null_mut();
            let mut status =
                unsafe { (alias_surface_as_texture.as_fn())(device, source, &mut texture, 0) };
            if nvapi_depth_copy_needs_registration(status) {
                match self.register(source) {
                    Ok(()) => {
                        status = unsafe {
                            (alias_surface_as_texture.as_fn())(device, source, &mut texture, 0)
                        };
                    }
                    Err(err) => {
                        self.disable_alias_for_source(&err);
                        return Ok(None);
                    }
                }
            }
            if status != NVAPI_OK {
                let err = FnvDepthResolveError::Nvapi("depth alias", status);
                self.disable_alias_for_source(&err);
                return Ok(None);
            }
            let alias = match unsafe { Texture9::adopt_raw(texture) } {
                Ok(alias) => alias,
                Err(err) => {
                    let err = FnvDepthResolveError::D3d(err);
                    self.disable_alias_for_source(&err);
                    return Ok(None);
                }
            };
            NVAPI_ALIAS_CREATIONS.fetch_add(1, Ordering::Relaxed);
            self.source_alias = Some(alias);
        }
        self.source_alias
            .as_ref()
            .map(Texture9::as_raw_base_texture)
            .map(Some)
            .ok_or(FnvDepthResolveError::Static(
                "NvAPI depth alias lost ownership",
            ))
    }

    fn disable_alias_for_source(&mut self, reason: &FnvDepthResolveError) {
        if self.alias_disabled_for_source {
            return;
        }
        self.alias_disabled_for_source = true;
        self.source_alias = None;
        NVAPI_ALIAS_FALLBACKS.fetch_add(1, Ordering::Relaxed);
        log::warn!(
            "[FNV] NvAPI depth alias unavailable for source 0x{:08X}: {reason}; using the persistent registered-copy route for this surface",
            self.registered_source_surface,
        );
    }

    pub(super) fn copy(
        &mut self,
        device: *mut c_void,
        source_surface: *mut c_void,
        destination: *mut c_void,
    ) -> Result<(), FnvDepthResolveError> {
        let source = self.ensure_source(source_surface)?;

        NVAPI_STRETCH_CALLS.fetch_add(1, Ordering::Relaxed);
        let mut status = unsafe {
            (self.stretch_rect_ex.as_fn())(
                device,
                source,
                core::ptr::null(),
                destination,
                core::ptr::null(),
                D3DTEXF_NONE.0 as u32,
            )
        };
        if nvapi_depth_copy_needs_registration(status) {
            // Some NvAPI implementations report the resource as unregistered
            // even after a successful registration. Re-register both sides as
            // a recovery hint, then let the single retry's result decide.
            let _ = self.register(source);
            let _ = self.register(destination);
            NVAPI_STRETCH_RETRIES.fetch_add(1, Ordering::Relaxed);
            NVAPI_STRETCH_CALLS.fetch_add(1, Ordering::Relaxed);
            status = unsafe {
                (self.stretch_rect_ex.as_fn())(
                    device,
                    source,
                    core::ptr::null(),
                    destination,
                    core::ptr::null(),
                    D3DTEXF_NONE.0 as u32,
                )
            };
        }
        if status == NVAPI_OK {
            Ok(())
        } else {
            Err(FnvDepthResolveError::Nvapi("depth copy", status))
        }
    }
}

#[derive(Default)]
pub(super) struct FnvDepthResolve {
    pub(super) device_ptr: usize,
    pub(super) route: DepthResolveRoute,
    pub(super) world_target: Option<FnvDepthTarget>,
    first_person_target: Option<FnvDepthTarget>,
    pub(super) success_logs: u32,
    pub(super) frame_epoch: u64,
    pub(super) temporal_depth_proven: bool,
    // Last successfully captured image domain. Pixel publication expires at
    // epoch rollover; this allocation proof survives only with its targets.
    temporal_image: DepthImageFrame,
    pub(super) world_capture: ResolvedDepthCapture,
    pub(super) first_person_capture: ResolvedDepthCapture,
}

/// Borrowed-snapshot state for Depth Resolve's world-only provider.
///
/// The retained texture is an ownership guard, not a private render target.
/// Freshness is published at the exact native pre-alpha or post-world boundary
/// whose external physical copy has already completed for this render epoch.
#[derive(Default)]
pub(super) struct ExternalDepthResolve {
    pub(super) device_ptr: usize,
    pub(super) frame_epoch: u64,
    pub(super) texture: Option<Texture9>,
    pub(super) world_capture: ResolvedDepthCapture,
    pub(super) temporal_depth_proven: bool,
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct ResolvedDepthCapture {
    pub(super) texture_ptr: usize,
    pub(super) projection: DepthProjectionFrame,
    pub(super) frame_epoch: u64,
    pub(super) stage: DepthResolveStage,
    pub(super) width: u32,
    pub(super) height: u32,
}

impl ResolvedDepthCapture {
    pub(super) fn matches_physical_source(
        self,
        frame_epoch: u64,
        stage: DepthResolveStage,
        source_surface: usize,
        width: u32,
        height: u32,
    ) -> bool {
        self.texture_ptr != 0
            && self.frame_epoch == frame_epoch
            && self.stage == stage
            && self.projection.source_surface == source_surface
            && self.width == width
            && self.height == height
    }

    pub(super) fn matches_complete_source(
        self,
        frame_epoch: u64,
        stage: DepthResolveStage,
        source_surface: usize,
        width: u32,
        height: u32,
        expected_projection: DepthProjectionFrame,
    ) -> bool {
        self.matches_physical_source(frame_epoch, stage, source_surface, width, height)
            && depth_projection_matches(self.projection, expected_projection)
    }
}

fn depth_image_viewport(
    device: &Device9Ref<'_>,
    color_surface: *mut c_void,
    desc: &D3DSURFACE_DESC,
) -> [u16; 4] {
    let Ok(active) = device.render_target(0) else {
        return [0; 4];
    };
    if active.as_raw().cast::<c_void>() != color_surface {
        // The live viewport only describes the bound target.
        return [0; 4];
    }
    let Ok(view) = device.viewport() else {
        return [0; 4];
    };
    if view.Width == 0
        || view.Height == 0
        || view
            .X
            .checked_add(view.Width)
            .is_none_or(|x| x > desc.Width)
        || view
            .Y
            .checked_add(view.Height)
            .is_none_or(|y| y > desc.Height)
    {
        return [0; 4];
    }
    let rect = [view.X, view.Y, view.Width, view.Height];
    if rect.into_iter().any(|value| value > u16::MAX.into()) {
        return [0; 4];
    }
    rect.map(|value| value as u16)
}

fn depth_projection_matches(left: DepthProjectionFrame, right: DepthProjectionFrame) -> bool {
    left.image == right.image
        && left.reversed_depth == right.reversed_depth
        && left.depth_function == right.depth_function
        && left.source_surface == right.source_surface
        && left.sampled_depth_bits == right.sampled_depth_bits
        && left.camera.available == right.camera.available
        && left.camera.near_z.to_bits() == right.camera.near_z.to_bits()
        && left.camera.far_z.to_bits() == right.camera.far_z.to_bits()
        && left.camera.frustum_left.to_bits() == right.camera.frustum_left.to_bits()
        && left.camera.frustum_right.to_bits() == right.camera.frustum_right.to_bits()
        && left.camera.frustum_bottom.to_bits() == right.camera.frustum_bottom.to_bits()
        && left.camera.frustum_top.to_bits() == right.camera.frustum_top.to_bits()
        && left
            .camera
            .world_transform
            .rotation
            .map(|row| row.map(f32::to_bits))
            == right
                .camera
                .world_transform
                .rotation
                .map(|row| row.map(f32::to_bits))
        && left.camera.world_transform.translation.map(f32::to_bits)
            == right.camera.world_transform.translation.map(f32::to_bits)
        && left.camera.world_transform.scale.to_bits()
            == right.camera.world_transform.scale.to_bits()
        && left.camera.world_transform.available == right.camera.world_transform.available
}

impl ExternalDepthResolve {
    pub(super) fn begin_epoch(&mut self, render_epoch: u32) {
        let render_epoch = u64::from(render_epoch);
        if self.frame_epoch == render_epoch {
            return;
        }
        self.frame_epoch = render_epoch;
        self.world_capture = ResolvedDepthCapture::default();
    }

    pub(super) unsafe fn publish_boundary(
        &mut self,
        device_ptr: *mut c_void,
        source_rendered_texture: Option<*mut c_void>,
        stage: DepthResolveStage,
        world_projection_override: Option<CameraFrame>,
        render_epoch: u32,
    ) -> Result<(), &'static str> {
        if stage.slot() != DepthResolveSlot::World {
            return Err("external depth boundary is not a world stage");
        }
        self.begin_epoch(render_epoch);
        if self.device_ptr != 0 && self.device_ptr != device_ptr as usize {
            self.release();
            self.begin_epoch(render_epoch);
        }
        let Some(device) = (unsafe { Device9Ref::from_raw_void(device_ptr) }) else {
            return Err("null D3D device");
        };
        self.device_ptr = device_ptr as usize;

        let rendered_texture = match source_rendered_texture {
            Some(rendered_texture) => rendered_texture,
            None => unsafe { current_world_rendered_texture() }.ok_or("unreadable world target")?,
        };
        let group = unsafe { read_world_group(rendered_texture)? };
        let source_surface = unsafe { read_group_depth_surface(group)? };
        let color_surface = unsafe { read_group_draw_surface(group)? };
        let color_desc =
            unsafe { Surface9::raw_desc(color_surface) }.map_err(|_| "unreadable world color")?;
        let desc =
            unsafe { Surface9::raw_desc(source_surface) }.map_err(|_| "unreadable world depth")?;
        if desc.Width == 0 || desc.Height == 0 {
            return Err("empty world depth surface");
        }

        let depth_function = device.render_state(D3DRS_ZFUNC).ok();
        let camera = match world_projection_override {
            Some(camera) if projection_matches_surface(camera, &color_desc) => camera,
            Some(_) => return Err("invalid world camera projection override"),
            None => unsafe { read_world_camera_frame(&color_desc) }
                .ok_or("missing persistent world camera projection")?,
        };
        let projection = DepthProjectionFrame {
            camera,
            reversed_depth: depth_convention(depth_function),
            depth_function,
            source_surface: source_surface as usize,
            sampled_depth_bits: sampled_depth_bits(desc.Format),
            image: DepthImageFrame {
                color_surface: color_surface as usize,
                allocation_extent: [desc.Width, desc.Height],
                sampled_extent: [color_desc.Width, color_desc.Height],
                viewport: depth_image_viewport(&device, color_surface, &color_desc),
            },
        };

        if self.world_capture.matches_complete_source(
            self.frame_epoch,
            stage,
            source_surface as usize,
            desc.Width,
            desc.Height,
            projection,
        ) {
            EXACT_DEPTH_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }

        let texture = depth_resolve_provider::shared_texture(Some(&color_desc))?;
        self.world_capture = ResolvedDepthCapture {
            texture_ptr: texture.as_raw_base_texture() as usize,
            projection,
            frame_epoch: self.frame_epoch,
            stage,
            width: desc.Width,
            height: desc.Height,
        };
        self.temporal_depth_proven =
            projection.reversed_depth.is_some() && projection.camera.world_transform.available;
        self.texture = Some(texture);
        depth_resolve_provider::record_external_publication();
        Ok(())
    }

    pub(super) fn temporal_depth_epoch(
        &self,
        device_ptr: *mut c_void,
        width: u32,
        height: u32,
    ) -> Option<u64> {
        (self.temporal_depth_proven
            && self.device_ptr == device_ptr as usize
            && self.texture.as_ref().is_some_and(|texture| {
                texture
                    .surface_level(0)
                    .and_then(|surface| surface.desc())
                    .is_ok_and(|desc| desc.Width == width && desc.Height == height)
            }))
        .then_some(self.frame_epoch)
    }

    /// Late readers require a coherent world publication. Pre-alpha is only
    /// available synchronously from its explicitly requested boundary.
    pub(super) fn depth_frame(&self) -> DepthFrame {
        self.depth_frame_at_stage(DepthResolveStage::CoherentWorld)
    }

    pub(super) fn depth_frame_at_stage(&self, stage: DepthResolveStage) -> DepthFrame {
        let capture = (self.world_capture.texture_ptr != 0
            && self.world_capture.frame_epoch == self.frame_epoch
            && self.world_capture.stage
                == if stage == DepthResolveStage::PreAlphaWorld {
                    DepthResolveStage::PreAlphaWorld
                } else {
                    DepthResolveStage::CoherentWorld
                })
        .then_some(self.world_capture);
        let texture =
            capture.and_then(|capture| DepthTexture::new(capture.texture_ptr as *mut c_void));
        DepthFrame::from_textures(
            DepthProvider::DepthResolve,
            texture,
            None,
            texture
                .and_then(|_| capture.map(|capture| capture.projection))
                .unwrap_or_default(),
            DepthProjectionFrame::default(),
            self.frame_epoch,
        )
    }

    pub(super) fn invalidate(&mut self) {
        self.world_capture = ResolvedDepthCapture::default();
        self.temporal_depth_proven = false;
    }

    pub(super) fn release(&mut self) {
        self.device_ptr = 0;
        self.frame_epoch = 0;
        self.texture = None;
        self.invalidate();
    }
}

impl FnvDepthResolve {
    pub(super) fn begin_epoch(&mut self, render_epoch: u32) {
        let render_epoch = u64::from(render_epoch);
        if self.frame_epoch == render_epoch {
            return;
        }

        self.frame_epoch = render_epoch;
        self.world_capture = ResolvedDepthCapture::default();
        self.first_person_capture = ResolvedDepthCapture::default();
    }

    pub(super) unsafe fn resolve(
        &mut self,
        device_ptr: *mut c_void,
        source_rendered_texture: Option<*mut c_void>,
        slot: DepthResolveSlot,
        stage: DepthResolveStage,
        world_projection_override: Option<CameraFrame>,
        reason: &'static str,
    ) -> Result<(), FnvDepthResolveError> {
        let Some(device) = (unsafe { Device9Ref::from_raw_void(device_ptr) }) else {
            return Err(FnvDepthResolveError::Static("null D3D device"));
        };
        if self.device_ptr != 0 && self.device_ptr != device_ptr as usize {
            self.release();
        }
        self.device_ptr = device_ptr as usize;

        let (rendered_texture, source_label) = match source_rendered_texture {
            Some(rendered_texture) => (rendered_texture, "explicit rendered texture"),
            None => {
                let rendered_texture =
                    unsafe { current_world_rendered_texture() }.ok_or("unreadable world target")?;
                (
                    rendered_texture.cast::<c_void>(),
                    "world current render target",
                )
            }
        };
        let group = if slot == DepthResolveSlot::World {
            unsafe { read_world_group(rendered_texture)? }
        } else {
            unsafe { read_rendered_texture_group(rendered_texture)? }
        };
        let source_surface = unsafe { read_group_depth_surface(group)? };
        let color_surface = unsafe { read_group_draw_surface(group)? };

        unsafe {
            self.resolve_from_surface(
                &device,
                device_ptr,
                source_surface,
                color_surface,
                slot,
                stage,
                world_projection_override,
                reason,
                source_label,
            )
        }
    }

    pub(super) unsafe fn resolve_from_surface(
        &mut self,
        device: &Device9Ref<'_>,
        device_ptr: *mut c_void,
        source_surface: *mut c_void,
        color_surface: *mut c_void,
        slot: DepthResolveSlot,
        stage: DepthResolveStage,
        world_projection_override: Option<CameraFrame>,
        reason: &'static str,
        source_label: &'static str,
    ) -> Result<(), FnvDepthResolveError> {
        if source_surface.is_null() {
            return Err(FnvDepthResolveError::Static("missing D3D depth surface"));
        }
        if stage.slot() != slot {
            return Err(FnvDepthResolveError::Static(
                "depth resolve stage does not match its destination slot",
            ));
        }

        let desc =
            unsafe { depth_snapshot::describe_surface(device, source_surface, slot, false)? };
        let color_desc =
            unsafe { depth_snapshot::describe_surface(device, color_surface, slot, true)? };
        if desc.Width == 0 || desc.Height == 0 {
            return Err(FnvDepthResolveError::Static("empty depth surface"));
        }
        if desc.MultiSampleType != color_desc.MultiSampleType
            || desc.MultiSampleQuality != color_desc.MultiSampleQuality
        {
            return Err(FnvDepthResolveError::Static(
                "mismatched depth/color samples",
            ));
        }
        if color_desc.Width == 0
            || color_desc.Height == 0
            || color_desc.Width > desc.Width
            || color_desc.Height > desc.Height
        {
            return Err(FnvDepthResolveError::Static(
                "invalid depth/color attachment extents",
            ));
        }
        let depth_function = device.render_state(D3DRS_ZFUNC).ok();
        let camera = match (slot, world_projection_override) {
            (DepthResolveSlot::World, Some(camera)) => {
                if !projection_matches_surface(camera, &color_desc) {
                    return Err(FnvDepthResolveError::Static(
                        "invalid world camera projection override",
                    ));
                }
                camera
            }
            (DepthResolveSlot::World, None) => unsafe { read_world_camera_frame(&color_desc) }
                .ok_or(FnvDepthResolveError::Static(
                    "missing persistent world camera projection",
                ))?,
            (DepthResolveSlot::FirstPerson, _) => unsafe { read_camera_frame(&color_desc) }.ok_or(
                FnvDepthResolveError::Static("missing first-person camera projection"),
            )?,
        };
        let projection = DepthProjectionFrame {
            camera,
            reversed_depth: depth_convention(depth_function),
            depth_function,
            source_surface: source_surface as usize,
            sampled_depth_bits: sampled_depth_bits(desc.Format),
            image: DepthImageFrame {
                color_surface: color_surface as usize,
                allocation_extent: [desc.Width, desc.Height],
                sampled_extent: [color_desc.Width, color_desc.Height],
                viewport: depth_image_viewport(device, color_surface, &color_desc),
            },
        };

        if self.capture_mut(slot).matches_complete_source(
            self.frame_epoch,
            stage,
            source_surface as usize,
            desc.Width,
            desc.Height,
            projection,
        ) {
            EXACT_DEPTH_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }

        let texture_ptr = if desc.Format == D3DFMT_INTZ
            && desc.MultiSampleType == libpsycho::os::windows::directx9::D3DMULTISAMPLE_NONE
        {
            // The actual texture container owns the sampled pixels. This route
            // is admitted before any RESZ/NvAPI query or resource registration.
            let source = unsafe { Surface9::retain_raw(source_surface)? };
            let snapshot = depth_snapshot::capture(
                device,
                &source,
                slot,
                [color_desc.Width, color_desc.Height],
            )?;
            record_physical_depth_copy(stage);
            snapshot
        } else {
            depth_snapshot::mark_unused();
            self.ensure_route(device)?;
            // A larger native allocation needs an INTZ copy followed by the
            // same image crop as owned depth. An alias's vendor format is not
            // an authority for an INTZ snapshot, so use the registered-copy
            // route for that case; equal-sized alias support is unchanged.
            let use_alias = self.route.kind() == DepthResolveRouteKind::Nvapi
                && nvapi_stage_uses_alias(stage)
                && desc.Width == color_desc.Width
                && desc.Height == color_desc.Height;
            if !use_alias {
                self.ensure_resources(device, &desc, slot)?;
            }

            let resolved = match self.route.kind() {
                DepthResolveRouteKind::Resz => {
                    if let Err(err) = unsafe { self.resolve_resz(device, source_surface, slot) } {
                        let requests_fallback = matches!(
                            &err,
                            FnvDepthResolveError::D3d(d3d_err)
                                if resz_failure_requires_fallback(
                                    self.route.kind(),
                                    d3d_err.code().0
                                )
                        );
                        if !requests_fallback {
                            return Err(err);
                        }

                        self.fallback_from_rejected_resz(&err)?;
                        self.ensure_resources(device, &desc, slot)?;
                        self.resolve_nvapi_copy(device_ptr, source_surface, slot)?;
                    }
                    record_physical_depth_copy(stage);
                    self.target_texture_ptr(slot)?
                }
                DepthResolveRouteKind::Nvapi => {
                    if use_alias {
                        match self.resolve_nvapi_alias(device_ptr, source_surface)? {
                            Some(alias) => alias as usize,
                            None => {
                                // Alias rejection is cached for this exact source,
                                // so later frames enter this bounded registered-copy
                                // fallback without repeating setup or error traffic.
                                self.ensure_resources(device, &desc, slot)?;
                                self.resolve_nvapi_copy(device_ptr, source_surface, slot)?;
                                record_physical_depth_copy(stage);
                                self.target_texture_ptr(slot)?
                            }
                        }
                    } else {
                        self.resolve_nvapi_copy(device_ptr, source_surface, slot)?;
                        record_physical_depth_copy(stage);
                        self.target_texture_ptr(slot)?
                    }
                }
                DepthResolveRouteKind::Unavailable => {
                    return Err(FnvDepthResolveError::Static(
                        "depth resolve is unavailable for this D3D device",
                    ));
                }
                DepthResolveRouteKind::Unprobed => {
                    return Err(FnvDepthResolveError::Static(
                        "depth resolve route was not initialized",
                    ));
                }
            };
            if desc.Width != color_desc.Width || desc.Height != color_desc.Height {
                let texture = unsafe { Texture9::retain_raw(resolved as *mut c_void)? };
                let source = texture.surface_level(0)?;
                let snapshot = depth_snapshot::capture(
                    device,
                    &source,
                    slot,
                    [color_desc.Width, color_desc.Height],
                )?;
                // The crop uses the snapshot shader, but RESZ/NvAPI supplied
                // the pixels. Keep the physical transport visible in Diagnostics.
                depth_snapshot::mark_unused();
                record_physical_depth_copy(stage);
                snapshot
            } else {
                resolved
            }
        };
        *self.capture_mut(slot) = ResolvedDepthCapture {
            texture_ptr,
            projection,
            frame_epoch: self.frame_epoch,
            stage,
            width: desc.Width,
            height: desc.Height,
        };
        if slot == DepthResolveSlot::World {
            self.temporal_image = projection.image;
            self.temporal_depth_proven =
                projection.reversed_depth.is_some() && projection.camera.world_transform.available;
        }
        self.log_success(slot, stage, reason, source_label, &desc, projection);
        Ok(())
    }

    unsafe fn resolve_resz(
        &self,
        device: &Device9Ref<'_>,
        source_surface: *mut c_void,
        slot: DepthResolveSlot,
    ) -> Result<(), FnvDepthResolveError> {
        let target = self
            .target(slot)
            .as_ref()
            .ok_or(FnvDepthResolveError::Static("missing INTZ target"))?;

        let state = device.capture_resz_state()?;
        let original_depth = device.depth_stencil_surface()?;
        let draw_result = (|| -> Direct3DResult<()> {
            unsafe { device.set_raw_depth_stencil_surface(source_surface)? };
            target.resolve(device)
        })();
        let restore_result = state.restore_render_states(device);
        let resz_result = device.set_render_state(D3DRS_POINTSIZE, D3DRESZ_POINT_SIZE);
        let binding_restore_result = state.restore_bindings(device);
        let depth_restore_result = device.set_depth_stencil_surface(original_depth.as_ref());

        draw_result?;
        restore_result?;
        resz_result?;
        binding_restore_result?;
        depth_restore_result?;
        Ok(())
    }

    fn resolve_nvapi_alias(
        &mut self,
        device_ptr: *mut c_void,
        source_surface: *mut c_void,
    ) -> Result<Option<*mut c_void>, FnvDepthResolveError> {
        let DepthResolveRoute::Nvapi(nvapi) = &mut self.route else {
            return Err(FnvDepthResolveError::Static(
                "NvAPI depth route lost ownership",
            ));
        };
        nvapi.alias(device_ptr, source_surface)
    }

    fn resolve_nvapi_copy(
        &mut self,
        device_ptr: *mut c_void,
        source_surface: *mut c_void,
        slot: DepthResolveSlot,
    ) -> Result<(), FnvDepthResolveError> {
        let destination = self
            .target(slot)
            .as_ref()
            .map(|target| target.texture.as_raw())
            .ok_or(FnvDepthResolveError::Static("missing INTZ target"))?;
        let DepthResolveRoute::Nvapi(nvapi) = &mut self.route else {
            return Err(FnvDepthResolveError::Static(
                "NvAPI depth route lost ownership",
            ));
        };
        nvapi.copy(device_ptr, source_surface, destination)
    }

    fn target_texture_ptr(&self, slot: DepthResolveSlot) -> Result<usize, FnvDepthResolveError> {
        self.target(slot)
            .as_ref()
            .map(|target| target.texture.as_raw_base_texture() as usize)
            .ok_or(FnvDepthResolveError::Static("missing INTZ target"))
    }

    fn fallback_from_rejected_resz(
        &mut self,
        rejection: &FnvDepthResolveError,
    ) -> Result<(), FnvDepthResolveError> {
        self.release_target(DepthResolveSlot::World);
        self.release_target(DepthResolveSlot::FirstPerson);
        self.world_capture = ResolvedDepthCapture::default();
        self.first_person_capture = ResolvedDepthCapture::default();
        self.temporal_depth_proven = false;

        match NvapiDepthResolve::load() {
            Ok(nvapi) => {
                log::warn!(
                    "[FNV] RESZ was advertised but rejected the depth transaction ({rejection}); switching this device to native NVIDIA NvAPI"
                );
                self.route = DepthResolveRoute::Nvapi(nvapi);
                Ok(())
            }
            Err(nvapi_err) => {
                log::warn!(
                    "[FNV] Depth resolve disabled for this device: RESZ rejected the depth transaction ({rejection}) and native NVIDIA NvAPI is unavailable: {nvapi_err}"
                );
                let reason = "RESZ rejected the depth transaction and the native NVIDIA NvAPI D3D9 route is unavailable";
                self.route = DepthResolveRoute::Unavailable(reason);
                Err(FnvDepthResolveError::Unavailable(reason))
            }
        }
    }

    fn ensure_resources(
        &mut self,
        device: &Device9Ref<'_>,
        desc: &D3DSURFACE_DESC,
        slot: DepthResolveSlot,
    ) -> Result<(), FnvDepthResolveError> {
        let needs_target = self
            .target(slot)
            .as_ref()
            .is_none_or(|target| !target.matches(desc));

        if needs_target {
            self.release_target(slot);
            *self.capture_mut(slot) = ResolvedDepthCapture::default();
            if slot == DepthResolveSlot::World {
                self.temporal_depth_proven = false;
            }
            let target = FnvDepthTarget::create(device, desc)?;
            if let DepthResolveRoute::Nvapi(nvapi) = &self.route {
                nvapi.register(target.texture.as_raw())?;
            }
            *self.target_mut(slot) = Some(target);
            log::debug!(
                "[FNV] INTZ depth target: slot={}, size={}x{}",
                slot.label(),
                desc.Width,
                desc.Height
            );
        }

        Ok(())
    }

    /// Select the device-owned hardware transport before the first MSAA
    /// capture. The native source is registered only when actually consumed.
    pub(super) fn prepare_msaa_depth(
        &mut self,
        device: &Device9Ref<'_>,
    ) -> Result<(), FnvDepthResolveError> {
        if self.device_ptr != 0 && self.device_ptr != device.as_raw() as usize {
            self.release();
        }
        self.device_ptr = device.as_raw() as usize;
        self.ensure_route(device)
    }

    fn ensure_route(&mut self, device: &Device9Ref<'_>) -> Result<(), FnvDepthResolveError> {
        if self.route.kind() != DepthResolveRouteKind::Unprobed {
            return match &self.route {
                DepthResolveRoute::Unavailable(reason) => {
                    Err(FnvDepthResolveError::Unavailable(*reason))
                }
                _ => Ok(()),
            };
        }

        // Probe NvAPI first. NVIDIA drivers may also advertise RESZ, but its
        // point-size transaction forces a full depth resolve at every logical
        // stage. The NvAPI route can alias the immediately-consumed stages and
        // reserves StretchRectEx for the one snapshot that must survive later
        // writes to the engine's shared depth surface.
        let nvapi_error = match NvapiDepthResolve::load() {
            Ok(nvapi) => {
                self.route = DepthResolveRoute::Nvapi(nvapi);
                log::info!("[FNV] Depth resolve route: NVIDIA NvAPI persistent alias");
                return Ok(());
            }
            Err(err) => err,
        };

        match device.supports_resz() {
            Ok(true) => {
                self.route = DepthResolveRoute::Resz;
                log::info!("[FNV] Depth resolve route: RESZ");
                Ok(())
            }
            Ok(false) => {
                let reason =
                    "RESZ is not exposed and the native NVIDIA NvAPI D3D9 route is unavailable";
                log::warn!("[FNV] Depth resolve unavailable: {reason}: {nvapi_error}");
                self.route = DepthResolveRoute::Unavailable(reason);
                Err(FnvDepthResolveError::Unavailable(reason))
            }
            Err(err) => {
                let reason = "the active-device RESZ query failed and the native NVIDIA NvAPI D3D9 route is unavailable";
                log::warn!(
                    "[FNV] Depth resolve unavailable: {reason}: RESZ={err}; NvAPI={nvapi_error}"
                );
                self.route = DepthResolveRoute::Unavailable(reason);
                Err(FnvDepthResolveError::Unavailable(reason))
            }
        }
    }

    pub(super) fn target(&self, slot: DepthResolveSlot) -> &Option<FnvDepthTarget> {
        match slot {
            DepthResolveSlot::World => &self.world_target,
            DepthResolveSlot::FirstPerson => &self.first_person_target,
        }
    }

    fn target_mut(&mut self, slot: DepthResolveSlot) -> &mut Option<FnvDepthTarget> {
        match slot {
            DepthResolveSlot::World => &mut self.world_target,
            DepthResolveSlot::FirstPerson => &mut self.first_person_target,
        }
    }

    fn release_target(&mut self, slot: DepthResolveSlot) {
        let resource = self
            .target(slot)
            .as_ref()
            .map(|target| target.texture.as_raw());
        if let (Some(resource), DepthResolveRoute::Nvapi(nvapi)) = (resource, &self.route) {
            nvapi.unregister(resource);
        }
        *self.target_mut(slot) = None;
    }

    fn capture_mut(&mut self, slot: DepthResolveSlot) -> &mut ResolvedDepthCapture {
        match slot {
            DepthResolveSlot::World => &mut self.world_capture,
            DepthResolveSlot::FirstPerson => &mut self.first_person_capture,
        }
    }

    pub(super) fn invalidate_capture(&mut self, slot: DepthResolveSlot) {
        *self.capture_mut(slot) = ResolvedDepthCapture::default();
        if slot == DepthResolveSlot::World {
            self.temporal_depth_proven = false;
        }
    }

    pub(super) fn temporal_depth_epoch(
        &self,
        device_ptr: *mut c_void,
        width: u32,
        height: u32,
    ) -> Option<u64> {
        let copied_image_matches = self.temporal_image.sampled_extent == [width, height]
            && self.world_target.as_ref().is_some_and(|target| {
                [target.width, target.height] == self.temporal_image.allocation_extent
            });
        let persistent_target_matches = self
            .world_target
            .as_ref()
            .is_some_and(|target| target.width == width && target.height == height)
            || (depth_snapshot::world_target_matches(device_ptr as usize, width, height)
                && (copied_image_matches
                    || owned_depth::world_source_ready(device_ptr as usize, width, height)));
        let current_capture_matches = self.world_capture.texture_ptr != 0
            && self.world_capture.frame_epoch == self.frame_epoch
            && self.world_capture.projection.image.sampled_extent == [width, height];

        // Epoch rollover invalidates captured pixels. An owned snapshot requires
        // its live native backing as well as a persistent destination. The RESZ or
        // NvAPI-copy target remains the proven destination for the next world
        // resolve. An exact current capture independently covers the NvAPI
        // alias path, which may not allocate a private target.
        (self.temporal_depth_proven
            && self.device_ptr == device_ptr as usize
            && (persistent_target_matches || current_capture_matches))
            .then_some(self.frame_epoch)
    }

    /// Late readers require a coherent world publication. Pre-alpha is only
    /// available synchronously from its explicitly requested boundary.
    pub(super) fn depth_frame(&self) -> DepthFrame {
        self.depth_frame_at_stage(DepthResolveStage::CoherentWorld)
    }

    pub(super) fn depth_frame_at_stage(&self, stage: DepthResolveStage) -> DepthFrame {
        let world_capture = (self.world_capture.texture_ptr != 0
            && self.world_capture.frame_epoch == self.frame_epoch
            && self.world_capture.stage
                == if stage == DepthResolveStage::PreAlphaWorld {
                    DepthResolveStage::PreAlphaWorld
                } else {
                    DepthResolveStage::CoherentWorld
                })
        .then_some(self.world_capture);
        let texture =
            world_capture.and_then(|capture| DepthTexture::new(capture.texture_ptr as *mut c_void));
        let first_person_matches_world = world_capture.is_none_or(|world| {
            self.first_person_capture.width == world.width
                && self.first_person_capture.height == world.height
        });
        let first_person_capture = (self.first_person_capture.texture_ptr != 0
            && self.first_person_capture.frame_epoch == self.frame_epoch
            && first_person_matches_world)
            .then_some(self.first_person_capture);
        let first_person_texture = first_person_capture
            .and_then(|capture| DepthTexture::new(capture.texture_ptr as *mut c_void));
        let first_person_projection = first_person_texture
            .and_then(|_| first_person_capture.map(|capture| capture.projection))
            .unwrap_or_default();

        DepthFrame::from_textures(
            DepthProvider::FalloutNewVegas,
            texture,
            first_person_texture,
            texture
                .and_then(|_| world_capture.map(|capture| capture.projection))
                .unwrap_or_default(),
            first_person_projection,
            self.frame_epoch,
        )
    }

    pub(super) fn log_success(
        &mut self,
        slot: DepthResolveSlot,
        stage: DepthResolveStage,
        reason: &'static str,
        source_label: &'static str,
        desc: &D3DSURFACE_DESC,
        projection: DepthProjectionFrame,
    ) {
        if !log::log_enabled!(log::Level::Debug) {
            return;
        }
        let log_index = self.success_logs;
        self.success_logs = self.success_logs.saturating_add(1);
        if log_index % FRAME_CONTRACT_LOG_INTERVAL < 2
            && log_index / FRAME_CONTRACT_LOG_INTERVAL < MAX_FRAME_CONTRACT_LOGS
        {
            log::debug!(
                "[FNV] Depth contract: slot={}, stage={stage:?}, source={source_label}, reason={reason}, surface=0x{:08X}, size={}x{}, zfunc={:?}, reversed={:?}, near={:.4}, far={:.2}, frustum=({:.5},{:.5},{:.5},{:.5}), transform={}, position=({:.2},{:.2},{:.2}), scale={:.4}",
                slot.label(),
                projection.source_surface,
                desc.Width,
                desc.Height,
                projection.depth_function,
                projection.reversed_depth,
                projection.camera.near_z,
                projection.camera.far_z,
                projection.camera.frustum_left,
                projection.camera.frustum_right,
                projection.camera.frustum_bottom,
                projection.camera.frustum_top,
                projection.camera.world_transform.available,
                projection.camera.world_transform.translation[0],
                projection.camera.world_transform.translation[1],
                projection.camera.world_transform.translation[2],
                projection.camera.world_transform.scale,
            );
        }
    }

    /// Retire source-specific registrations and proof of coverage at frame
    /// teardown. The resolve destinations are single-sample in every mode.
    pub(super) fn invalidate_source(&mut self) {
        self.invalidate_capture(DepthResolveSlot::World);
        self.invalidate_capture(DepthResolveSlot::FirstPerson);
        if let DepthResolveRoute::Nvapi(nvapi) = &mut self.route {
            nvapi.unregister_source();
        }
    }

    pub(super) fn release(&mut self) {
        self.invalidate_source();
        self.release_target(DepthResolveSlot::World);
        self.release_target(DepthResolveSlot::FirstPerson);
        self.device_ptr = 0;
        self.route = DepthResolveRoute::Unprobed;
    }
}

#[cfg(test)]
#[path = "depth_capture_tests.rs"]
mod depth_capture_tests;

fn depth_convention(depth_function: Option<u32>) -> Option<bool> {
    match depth_function? {
        5 | 7 => Some(true),
        2 | 4 => Some(false),
        _ => None,
    }
}

pub(super) fn sampled_depth_bits(format: D3DFORMAT) -> u8 {
    if format == D3DFMT_D15S1 {
        15
    } else if format == D3DFMT_D16 {
        16
    } else if matches!(
        format,
        D3DFMT_D24S8
            | D3DFMT_D24X8
            | D3DFMT_D24X4S4
            | D3DFMT_D24FS8
            | D3DFMT_D32
            | D3DFMT_D32F_LOCKABLE
    ) {
        24
    } else {
        24
    }
}

pub(super) struct FnvDepthTarget {
    pub(super) width: u32,
    pub(super) height: u32,
    pub(super) texture: Texture9,
}

impl FnvDepthTarget {
    pub(super) fn create(
        device: &Device9Ref<'_>,
        desc: &D3DSURFACE_DESC,
    ) -> Result<Self, FnvDepthResolveError> {
        let texture = device.create_depth_stencil_texture(desc.Width, desc.Height, D3DFMT_INTZ)?;

        Ok(Self {
            width: desc.Width,
            height: desc.Height,
            texture,
        })
    }

    pub(super) fn matches(&self, desc: &D3DSURFACE_DESC) -> bool {
        self.width == desc.Width && self.height == desc.Height
    }

    pub(super) fn resolve(&self, device: &Device9Ref<'_>) -> Direct3DResult<()> {
        device.set_texture(0, &self.texture)?;
        device.clear_vertex_shader()?;
        device.clear_pixel_shader()?;
        device.set_fvf(PositionVertex::FVF)?;
        device.set_render_state(D3DRS_ZENABLE, 0)?;
        device.set_render_state(D3DRS_ZWRITEENABLE, 0)?;
        device.set_render_state(D3DRS_COLORWRITEENABLE, 0)?;

        let point = [PositionVertex::origin()];
        unsafe {
            device.draw_primitive_up(D3DPT_POINTLIST, 1, &point)?;
        }

        Ok(())
    }
}

#[derive(Debug)]
pub(super) enum FnvDepthResolveError {
    Static(&'static str),
    Unavailable(&'static str),
    Owned(String),
    Nvapi(&'static str, i32),
    D3d(WindowsError),
}

impl fmt::Display for FnvDepthResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Static(message) => f.write_str(message),
            Self::Unavailable(message) => f.write_str(message),
            Self::Owned(message) => f.write_str(message),
            Self::Nvapi(operation, status) => {
                write!(f, "NvAPI {operation} failed with status {status}")
            }
            Self::D3d(err) => write!(f, "{err}"),
        }
    }
}

impl From<WindowsError> for FnvDepthResolveError {
    fn from(value: WindowsError) -> Self {
        Self::D3d(value)
    }
}

impl From<&'static str> for FnvDepthResolveError {
    fn from(value: &'static str) -> Self {
        Self::Static(value)
    }
}
