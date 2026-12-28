//! Traverse bounded caster trees and submit geometry with the transaction scratch journal.

use super::*;

/// Only transmitting or luminous parts of the fixture can be its light shell.
/// Ordinary cutout supports and opaque cages retain their projected shadows.
pub(super) fn source_surface(flags: u16, emission: [f32; 3], multiplier: f32) -> bool {
    flags & ALPHA_BLEND != 0
        || (multiplier.is_finite()
            && multiplier > 0.0
            && emission.into_iter().all(f32::is_finite)
            && emission.into_iter().any(|value| value > 0.0))
}

/// Read only the source reference's properties. This decision cannot enter
/// the classification cache shared by other lights.
///
/// # Safety
/// The live geometry, its properties and any external emission color must
/// belong to the current serialized scene traversal.
unsafe fn fixture_surface(geometry: *mut u8) -> bool {
    let flags = unsafe { alpha_flags(geometry) };
    let material = unsafe { read::<*mut u8>(geometry, NativeLayout::NI_PROPERTY_MATERIAL) };
    if material.is_null() {
        return flags & ALPHA_BLEND != 0;
    }
    let external =
        unsafe { read::<*mut u8>(material, NativeLayout::NI_MATERIAL_EXTERNAL_EMISSION) };
    let emission = if external.is_null() {
        unsafe { read(material, NativeLayout::NI_MATERIAL_EMISSION) }
    } else {
        unsafe { read(external, 0) }
    };
    let multiplier = unsafe { read(material, NativeLayout::NI_MATERIAL_EMIT_MULT) };
    source_surface(flags, emission, multiplier)
}

enum PointObject {
    Node,
    Geometry { source_surface: bool },
}

/// Return the cube faces one object's bound can touch, intersected with the
/// inherited admissible mask.
///
/// Preserve admission for missing bounds and the light-volume gate.
/// Only leaves can refine a conservative mask without changing traversal.
fn object_face_mask(
    context: DrawContext<'_>,
    bound: Option<Sphere>,
    inherited: u8,
    object: PointObject,
) -> u8 {
    let Some(bound) = bound else {
        return inherited;
    };
    if !context.is_land && bound.radius < context.minimum_radius {
        return 0;
    }
    let (Some(center), Some(radius)) = (context.cube_center, context.cube_radius) else {
        return inherited;
    };
    if !sphere_intersects_point_light(bound.center, bound.radius, center, radius) {
        return 0;
    }
    if let PointObject::Geometry { source_surface } = object {
        point_leaf_faces(bound, center, inherited, source_surface)
    } else {
        // Ancestor masks own traversal budget, even for invisible siblings.
        let offset = std::array::from_fn(|axis| bound.center[axis] - center[axis]);
        cube_face_mask(offset, bound.radius) & inherited
    }
}

impl TraversalScratch {
    /// Resolve a geometry's classification and world matrix without submitting it.
    ///
    /// # Safety
    ///
    /// `geometry` and its engine chain must belong to the active transaction.
    unsafe fn prepare_geometry(
        &mut self,
        context: DrawContext<'_>,
        geometry: *mut u8,
        face_mask: u8,
        point_bound_radius: Option<f32>,
    ) -> Direct3DResult<Option<PreparedCaster>> {
        if geometry.is_null() {
            return Ok(None);
        }
        // Retained static work rejects skins from non-actor roots. Actor-root work
        // admits both rigid equipment and skins; root admission, rather than the
        // skin pointer, owns that presentation family.
        let skinned =
            !unsafe { read::<*mut u8>(geometry, NativeLayout::NI_GEOMETRY_SKIN) }.is_null();
        if !context.subset.admits(skinned) {
            return Ok(None);
        }
        // Point traversal already tested its bound. For cascades, read it
        // after skin admission and share that exact sample with classification.
        let bound_radius = if context.projection.is_some() {
            let bound = unsafe { object_bound(geometry, context.camera_translation) };
            if !object_bound_within(context, bound) {
                return Ok(None);
            }
            bound.map(|b| b.radius)
        } else {
            point_bound_radius
        };
        let index = self.caster_geometry_index(geometry as usize);
        let Some(classification) = (unsafe {
            self.caster_classification(context, geometry, index, bound_radius, skinned)
        })?
        else {
            return Ok(None);
        };
        debug_assert_eq!(classification.skinned, skinned);
        let Some(world) = (unsafe { geometry_world_matrix(geometry, context.camera_translation) })
        else {
            // Non-finite transforms belong to this caster, not to the D3D
            // transaction. Skipping it preserves every compatible shadow while
            // preventing invalid constants from reaching the device.
            return Ok(None);
        };
        Ok(Some(PreparedCaster {
            geometry: geometry as usize,
            classification,
            world,
            face_mask,
            preparation: index.and_then(|i| core::num::NonZeroU16::new((i + 1) as u16)),
        }))
    }

    pub(super) unsafe fn traverse_root(
        &mut self,
        context: DrawContext<'_>,
        root: *mut u8,
    ) -> Direct3DResult<()> {
        self.nodes.clear();
        if !root.is_null() && !push_traversal_node(&mut self.nodes, root as usize) {
            return Err(direct3d_failure());
        }
        let mut budget = TraversalBudget::new(MAX_NODE_VISITS);
        while let Some(identity) = self.nodes.pop() {
            if !budget.claim() {
                // A cycle or exceptionally deep mod hierarchy is caster-local.
                // Stop this root without letting it erase maps produced from every
                // independent compatible root in the same transaction.
                return Ok(());
            }
            let object = identity as *mut u8;
            if !presentation_object_is_visible(
                context.subset.owns_presentation_visibility() || context.actor_overlay,
                unsafe { read::<u32>(object, NativeLayout::NI_AV_OBJECT_FLAGS) },
            ) {
                // Dynamic roots are rebuilt from the current presentation pose.
                // Honoring culling at every hierarchy level prevents hidden head,
                // equipment, or LOD alternatives from being projected together.
                continue;
            }
            // These moments outlive the native camera-cull epoch. NVR could honor
            // APP_CULLED because it rebuilt its maps every frame; doing so in a
            // retained map permanently removes a caster which happened to be
            // behind the camera at generation time. Shadow-frustum, light-volume,
            // form, fade, and multibound tests below remain the authoritative
            // bounded admission policy.
            let geometry = unsafe { self.caster_virtual_cast(object, NI_OBJECT_IS_GEOMETRY_SLOT) };
            if !geometry.is_null() {
                if let Some(caster) = unsafe { self.prepare_geometry(context, geometry, 0, None)? }
                {
                    unsafe { submit_caster_geometry(context, &caster, self)? };
                }
                continue;
            }
            let node = unsafe { self.caster_virtual_cast(object, NI_OBJECT_IS_NODE_SLOT) };
            if node.is_null()
                || !object_bound_within(context, unsafe {
                    object_bound(node, context.camera_translation)
                })
            {
                continue;
            }
            let fade = unsafe { self.caster_virtual_cast(node, NI_OBJECT_IS_FADE_NODE_SLOT) };
            if !fade.is_null()
                && unsafe { read::<f32>(fade, BS_FADE_ALPHA) }.is_finite()
                && unsafe { read::<f32>(fade, BS_FADE_ALPHA) } < 0.75
            {
                continue;
            }
            let multibound =
                unsafe { self.caster_virtual_cast(node, NI_OBJECT_IS_MULTIBOUND_NODE_SLOT) };
            if !multibound.is_null() && !unsafe { multibound_within(context, multibound) } {
                continue;
            }

            let children = unsafe { node.add(NativeLayout::NI_NODE_CHILDREN) };
            let Some(end) = complete_bounded_count(
                unsafe { read::<u16>(children, NI_TARRAY_END) } as usize,
                MAX_NODE_CHILDREN,
            ) else {
                continue;
            };
            let data = unsafe { read::<*mut *mut u8>(children, NI_TARRAY_DATA) };
            if data.is_null() {
                continue;
            }
            if unsafe { self.caster_is_switch(node) } {
                let active = unsafe { read::<i32>(node, NI_SWITCH_ACTIVE_INDEX) };
                if let Some(active) = switch_active_child_index(active, end) {
                    let child = unsafe { read_unaligned(data.add(active)) };
                    if !child.is_null() {
                        push_traversal_node(&mut self.nodes, child as usize);
                    }
                }
                continue;
            }
            let children = (0..end).map(|i| unsafe { read_unaligned(data.add(i)) } as usize);
            push_children(&mut self.nodes, children);
        }
        Ok(())
    }

    /// Collect every admitted point caster under one root into per-face records.
    ///
    /// One traversal computes each object's touched-face mask from the same
    /// predicate the per-face path applies, so the union of the collected records at
    /// each face follows its original traversal order. The inherited mask
    /// propagates each node's admission to its children. Optional static
    /// scissors remove disjoint leaf draws after that traversal admission.
    ///
    /// # Safety
    ///
    /// `root` and every node beneath it must belong to the active transaction.
    /// Each supplied scissor must match the face's later raster state.
    pub(super) unsafe fn collect_point_subtree(
        &mut self,
        context: DrawContext<'_>,
        root: *mut u8,
        owns_source: bool,
        out: &mut PointCasterBatch,
        requested_faces: u8,
        scissors: Option<&[Option<PointFaceScissor>; 6]>,
    ) -> Direct3DResult<()> {
        let all = super::super::contract::ALL_CUBE_FACES;
        self.nodes.clear();
        self.collect_masks.clear();
        if root.is_null() {
            return Ok(());
        }
        if !push_traversal_node(&mut self.nodes, root as usize) {
            return Err(direct3d_failure());
        }
        self.collect_masks.push(all);
        let mut budget = TraversalBudget::new(MAX_NODE_VISITS);
        while let Some(identity) = self.nodes.pop() {
            let inherited = self.collect_masks.pop().unwrap_or(all);
            if !budget.claim() {
                return Ok(());
            }
            let object = identity as *mut u8;
            if !presentation_object_is_visible(
                context.subset.owns_presentation_visibility() || context.actor_overlay,
                unsafe { read::<u32>(object, NativeLayout::NI_AV_OBJECT_FLAGS) },
            ) {
                continue;
            }
            let geometry = unsafe { self.caster_virtual_cast(object, NI_OBJECT_IS_GEOMETRY_SLOT) };
            if !geometry.is_null() {
                if inherited & requested_faces == 0 {
                    continue;
                }
                let bound = unsafe { object_bound(geometry, context.camera_translation) };
                let mut mask = object_face_mask(
                    context,
                    bound,
                    inherited & requested_faces,
                    PointObject::Geometry {
                        source_surface: owns_source && unsafe { fixture_surface(geometry) },
                    },
                );
                if mask == 0 {
                    continue;
                }
                // Trim only the leaf's submission mask. Changing ancestor
                // pruning would change which nodes can use the visit budget.
                if let (Some(scissors), Some(bound)) = (scissors, bound) {
                    for (face, scissor) in scissors.iter().enumerate() {
                        let bit = 1 << face;
                        if mask & bit != 0 && scissor.as_ref().is_some_and(|s| s.excludes(bound)) {
                            mask &= !bit;
                        }
                    }
                    if mask == 0 {
                        continue;
                    }
                }
                // Only live leaves need skin admission, material classification
                // and the camera-relative world matrix.
                if let Some(caster) = unsafe {
                    self.prepare_geometry(context, geometry, mask, bound.map(|b| b.radius))?
                } {
                    out.push(caster);
                }
                continue;
            }
            let node = unsafe { self.caster_virtual_cast(object, NI_OBJECT_IS_NODE_SLOT) };
            if node.is_null() {
                continue;
            }
            let bound = unsafe { object_bound(node, context.camera_translation) };
            // A disjoint sphere cannot regain faces through a multibound.
            // Keep ancestor admission independent of the requested face set.
            let node_mask = object_face_mask(context, bound, inherited, PointObject::Node);
            if node_mask == 0 {
                continue;
            }
            let node_mask = node_mask
                & multibound_face_mask(
                    self,
                    node,
                    context.camera_translation,
                    context.cube_center,
                    context.cube_radius,
                );
            if node_mask == 0 {
                continue;
            }
            // The entire root (or last pending branch) can finish early when
            // no descendant can contribute. Never free visits for a sibling.
            if self.nodes.is_empty() && node_mask & requested_faces == 0 {
                return Ok(());
            }
            let fade = unsafe { self.caster_virtual_cast(node, NI_OBJECT_IS_FADE_NODE_SLOT) };
            if !fade.is_null()
                && unsafe { read::<f32>(fade, BS_FADE_ALPHA) }.is_finite()
                && unsafe { read::<f32>(fade, BS_FADE_ALPHA) } < 0.75
            {
                continue;
            }
            let children = unsafe { node.add(NativeLayout::NI_NODE_CHILDREN) };
            let Some(end) = complete_bounded_count(
                unsafe { read::<u16>(children, NI_TARRAY_END) } as usize,
                MAX_NODE_CHILDREN,
            ) else {
                continue;
            };
            let data = unsafe { read::<*mut *mut u8>(children, NI_TARRAY_DATA) };
            if data.is_null() {
                continue;
            }
            if unsafe { self.caster_is_switch(node) } {
                let active = unsafe { read::<i32>(node, NI_SWITCH_ACTIVE_INDEX) };
                if let Some(active) = switch_active_child_index(active, end) {
                    let child = unsafe { read_unaligned(data.add(active)) };
                    if !child.is_null() && push_traversal_node(&mut self.nodes, child as usize) {
                        self.collect_masks.push(node_mask);
                    }
                }
                continue;
            }
            let children = (0..end).map(|i| unsafe { read_unaligned(data.add(i)) } as usize);
            if push_children(&mut self.nodes, children) {
                self.collect_masks.resize(self.nodes.len(), node_mask);
            }
        }
        Ok(())
    }

    pub(super) unsafe fn draw_skinned(
        &mut self,
        context: DrawContext<'_>,
        geometry: *mut u8,
        fallback_world: [[f32; 4]; 4],
        preparation: Option<usize>,
    ) -> Direct3DResult<()> {
        let skin = unsafe { read::<*mut u8>(geometry, NativeLayout::NI_GEOMETRY_SKIN) };
        let partition = unsafe { read::<*mut u8>(skin, NativeLayout::NI_SKIN_PARTITION) };
        if partition.is_null() {
            return Ok(());
        }
        let dismember = unsafe { rtti_is_kind_of(skin, BS_DISMEMBER_SKIN_RTTI) };
        let dismember_renderable =
            !dismember || unsafe { read::<u8>(skin, NativeLayout::DISMEMBER_RENDERABLE) } != 0;
        if !dismember_partition_is_renderable(dismember_renderable, None) {
            return Ok(());
        }
        let Some(count) = complete_bounded_count(
            unsafe { read::<u32>(partition, SKIN_PARTITION_COUNT) } as usize,
            MAX_SKIN_PARTITIONS,
        ) else {
            return Ok(());
        };
        let partitions = unsafe { read::<*mut u8>(partition, SKIN_PARTITION_ARRAY) };
        let bone_rows =
            unsafe { read::<*const [f32; 4]>(skin, NativeLayout::NI_SKIN_BONE_MATRICES) };
        if count == 0 {
            return Ok(());
        }
        if partitions.is_null() || bone_rows.is_null() {
            return Ok(());
        }
        let dismember_entries = if dismember {
            unsafe { read::<*mut u8>(skin, NativeLayout::DISMEMBER_PARTITIONS) }
        } else {
            core::ptr::null_mut()
        };
        let dismember_count = if dismember {
            (unsafe { read::<u32>(skin, NativeLayout::DISMEMBER_PARTITION_COUNT) }) as usize
        } else {
            0
        };

        let partition_is_validated = preparation.is_some_and(|index| {
            self.caster_geometry[index].validated_partition == partition as usize
        });
        // Native drawing owns buffers and skin calculation state; it does not
        // mutate partition topology inside this serialized journal. Revalidate
        // on uncached/overflow paths, and publish only after the complete caster.
        if !partition_is_validated {
            // Validate the complete caster before the first partition draw. A modded
            // skin may use a wider bone window or a nonstandard native buffer. Drawing
            // the supported prefix and discovering the incompatibility later would
            // publish a body with holes; reject this geometry locally as one unit.
            for index in 0..count {
                let partition_enabled = (!dismember_entries.is_null() && index < dismember_count)
                    .then(|| unsafe { read::<u8>(dismember_entries, index * 4) } != 0);
                if !dismember_partition_is_renderable(dismember_renderable, partition_enabled) {
                    continue;
                }
                let entry =
                    unsafe { partitions.add(index * NativeLayout::NI_SKIN_PARTITION_ENTRY_SIZE) };
                let bones = unsafe { read::<u16>(entry, PARTITION_BONES) } as usize;
                if !skinned_partition_bones_are_supported(bones) {
                    return Ok(());
                }
                if bones == 0 {
                    continue;
                }
                let buffer = unsafe { read::<*mut u8>(entry, PARTITION_BUFFER) };
                if !skinned_submission_is_available(false, !buffer.is_null()) {
                    continue;
                }
                if !unsafe { geometry_buffer_layout_is_supported(buffer) } {
                    return Ok(());
                }
            }

            if let Some(index) = preparation {
                self.caster_geometry[index].validated_partition = partition as usize;
            }
        }

        let world_transform = unsafe {
            read_unaligned(
                geometry
                    .add(NativeLayout::NI_AV_OBJECT_WORLD_TRANSFORM)
                    .cast::<[u32; 13]>(),
            )
        };
        let native_camera_translation =
            unsafe { read_unaligned(CAMERA_WORLD_TRANSLATION as *const [f32; 3]) };
        if !native_camera_translation.into_iter().all(f32::is_finite) {
            return Err(direct3d_failure());
        }
        let key = SkinCalculationKey {
            skin: skin as usize,
            partition: partition as usize,
            world_transform,
            native_origin: native_camera_translation.map(f32::to_bits),
            shadow_origin: context.camera_translation.map(f32::to_bits),
        };
        // An unchanged native owner already takes the helper's cheap cache hit.
        // Keep that path, avoiding a second full partition-readiness walk unless
        // another geometry displaced the skin or a previous copied hit withdrew
        // OMV's native-owner bookkeeping.
        let requires_calculation = self.skin_state_index(skin as usize).is_some_and(|index| {
            let snapshot = &self.skin_states[index];
            !snapshot.calculation_initialized || snapshot.world_transform != world_transform
        });
        let copied = preparation
            .filter(|_| requires_calculation)
            .and_then(|index| self.caster_geometry[index].copied_skin)
            .filter(|copied| copied.key == key)
            .filter(|copied| unsafe {
                // Native draw helpers do not mutate partition topology or bone
                // inputs inside this journal. Still require every currently
                // enabled partition's complete copied block before bypassing the
                // mutable native cache. An unfinished/full table takes the exact
                // original calculation/gather path.
                copied_skin_partitions_ready(
                    self,
                    *copied,
                    partitions,
                    count,
                    dismember_entries,
                    dismember_count,
                    dismember_renderable,
                )
            });
        let reused = copied.is_some();
        let calculation = if let Some(copied) = copied {
            // CalculateBoneMatrices ends with exactly this renderer-owned byte
            // write (0x00E70118 -> 0x00E88AD0). Replay the captured result without
            // publishing a fake native matrix stamp or touching its allocation.
            let state = self.render_state.ok_or_else(direct3d_failure)?;
            unsafe {
                write(
                    state.state as *mut u8,
                    NativeLayout::NIDX9_RENDER_STATE_INTERNAL_NORMALIZE_NORMALS,
                    copied.normalize_normals,
                );
            }
            // Copied output does not become the native matrix allocation's owner.
            // Any later uncached submission must establish its own calculation,
            // including its normalize result, instead of trusting the prior owner.
            let state_index = self
                .skin_state_index(skin as usize)
                .ok_or_else(direct3d_failure)?;
            let snapshot = &mut self.skin_states[state_index];
            snapshot.calculation_initialized = false;
            snapshot.calculation_replay =
                (snapshot.world_transform != world_transform).then_some(SkinCalculationReplay {
                    renderer: context.renderer as usize,
                    world_transform,
                });
            copied
        } else {
            if !unsafe { self.prepare_skin_calculation(skin, world_transform)? } {
                return Ok(());
            }
            let calculate: CalculateBoneMatrices =
                unsafe { transmute(ShadowGenerationAbi::CALCULATE_BONE_MATRICES) };
            unsafe {
                calculate(
                    context.renderer,
                    skin,
                    geometry.add(NativeLayout::NI_AV_OBJECT_WORLD_TRANSFORM),
                    0,
                    SHADOW_BONE_REGISTERS as i32,
                    1,
                )
            };
            // The helper can free/grow matrix storage. Capture its new identity;
            // copied hits never dereference that allocation on a later geometry.
            let bone_rows =
                unsafe { read::<*const [f32; 4]>(skin, NativeLayout::NI_SKIN_BONE_MATRICES) };
            if bone_rows.is_null() {
                return Ok(());
            }
            let native_camera_translation =
                unsafe { read_unaligned(CAMERA_WORLD_TRANSLATION as *const [f32; 3]) };
            if !native_camera_translation.into_iter().all(f32::is_finite) {
                return Err(direct3d_failure());
            }
            let skin_world =
                unsafe { read::<*mut [[f32; 4]; 4]>(skin, NativeLayout::NI_SKIN_TO_WORLD) };
            let world = if skin_world.is_null() {
                fallback_world
            } else {
                unsafe { read_unaligned(skin_world) }
            };
            let state_index = self
                .skin_state_index(skin as usize)
                .ok_or_else(direct3d_failure)?;
            let state = self.render_state.ok_or_else(direct3d_failure)?;
            let calculation = CopiedSkinCalculation {
                key: SkinCalculationKey {
                    native_origin: native_camera_translation.map(f32::to_bits),
                    ..key
                },
                world,
                matrix_revision: self.skin_states[state_index].matrix_revision,
                matrix_storage: bone_rows as usize,
                normalize_normals: unsafe {
                    read::<u8>(
                        state.state as *mut u8,
                        NativeLayout::NIDX9_RENDER_STATE_INTERNAL_NORMALIZE_NORMALS,
                    )
                },
            };
            if let Some(index) = preparation {
                // Publication here is provisional: reuse admission above checks
                // every enabled copied block, including ones not yet gathered.
                let previous = self.caster_geometry[index].copied_skin;
                if previous.is_none_or(|previous| {
                    previous.key != calculation.key
                        || previous.matrix_revision != calculation.matrix_revision
                        || previous.matrix_storage != calculation.matrix_storage
                }) {
                    self.caster_geometry[index].copied_skin = Some(calculation);
                }
            }
            calculation
        };
        context
            .device
            .set_vertex_shader_constant_f(0, &calculation.world)?;

        let draw: DrawSkinnedGeometry =
            unsafe { transmute(GeometryKind::Skinned.render_address()) };
        for index in 0..count {
            let partition_enabled = (!dismember_entries.is_null() && index < dismember_count)
                .then(|| unsafe { read::<u8>(dismember_entries, index * 4) } != 0);
            if !dismember_partition_is_renderable(dismember_renderable, partition_enabled) {
                continue;
            }
            let entry =
                unsafe { partitions.add(index * NativeLayout::NI_SKIN_PARTITION_ENTRY_SIZE) };
            let bones = unsafe { read::<u16>(entry, PARTITION_BONES) } as usize;
            if bones == 0 {
                continue;
            }
            debug_assert!(skinned_partition_bones_are_supported(bones));
            let indices = unsafe { read::<*const u16>(entry, PARTITION_BONE_INDICES) };
            let buffer = unsafe { read::<*mut u8>(entry, PARTITION_BUFFER) };
            if !skinned_submission_is_available(false, !buffer.is_null()) {
                continue;
            }
            let upload_key = calculation.partition_key(entry as usize, bones * 3);
            let upload = if reused {
                self.ready_bone_upload_index(upload_key)
            } else {
                self.bone_upload_index(upload_key)
            };
            if let Some(rows) = upload.and_then(|index| {
                self.bone_uploads[index].copied_rows(upload_key, self.skin_lookup_generation)
            }) {
                // D3D consumes the constants synchronously. Borrow the journal
                // block until the call returns instead of staging a second copy.
                upload_skin_bone_rows(context.device, rows)?;
            } else {
                // A reused result owns copied rows only. Never fall through to
                // its scalar native-storage key after another skin calculation.
                if reused {
                    return Err(direct3d_failure());
                }
                let mut fallback;
                let upload_rows = if let Some(index) = upload {
                    &mut self.bone_uploads[index].rows
                } else {
                    fallback = [[0.0; 4]; MAX_BONES_PER_PARTITION * 3];
                    &mut fallback
                };
                let bone_rows = calculation.matrix_storage as *const [f32; 4];
                let native_camera_translation = calculation.key.native_origin.map(f32::from_bits);
                for bone in 0..bones {
                    let source = if indices.is_null() {
                        bone
                    } else {
                        (unsafe { read_unaligned(indices.add(bone)) }) as usize
                    };
                    let mut rows: [[f32; 4]; 3] = unsafe {
                        read_unaligned(bone_rows.add(source * 3).cast::<[[f32; 4]; 3]>())
                    };
                    // Static casters are explicitly camera-relative before upload.
                    // Apply the exact equivalent correction to native skin matrices;
                    // otherwise only actors are displaced whenever the engine global
                    // camera belongs to an earlier or alternate render view.
                    let Some(rebased) = rebase_bone_rows(
                        rows,
                        native_camera_translation,
                        context.camera_translation,
                    ) else {
                        return Ok(());
                    };
                    rows = rebased;
                    upload_rows[bone * 3..bone * 3 + 3].copy_from_slice(&rows);
                }

                upload_skin_bone_rows(context.device, &upload_rows[..bones * 3])?;
                if let Some(index) = upload {
                    self.bone_uploads[index].ready = true;
                }
            }
            if !unsafe { bind_geometry_buffer(context.device, buffer)? } {
                return Ok(());
            }
            let Some(encoding) = (unsafe { self.skin_index_encoding(context.device, buffer)? })
            else {
                return Ok(());
            };
            let encoding = encoding.shader_index();
            let vertex = if context.cube_radius.is_some() {
                &context.programs.cube_vertex[encoding]
            } else {
                &context.programs.directional_vertex[encoding]
            };
            context.device.set_vertex_shader(vertex)?;
            unsafe { draw(context.renderer, buffer, entry, core::ptr::null_mut()) };
        }
        Ok(())
    }
}

/// Add an ordinary node's live children in reverse DFS order as one unit.
pub(super) fn push_children(
    nodes: &mut Vec<usize>,
    children: impl DoubleEndedIterator<Item = usize>,
) -> bool {
    // The current branch cannot consume a sibling's visits on overflow.
    // Roll back just the new entries, including when the array has holes.
    let start = nodes.len();
    for child in children.rev() {
        if child != 0 && !push_traversal_node(nodes, child) {
            nodes.truncate(start);
            return false;
        }
    }
    true
}

/// Follow the first live child directly. Its stack slot must still fit
/// under the original limit or the caller folds the truncation sentinel.
pub(super) fn pose_children(
    nodes: &mut Vec<usize>,
    mut children: impl DoubleEndedIterator<Item = usize>,
) -> Result<Option<usize>, ()> {
    let Some(first) = children.find(|&child| child != 0) else {
        return Ok(None);
    };
    if !push_children(nodes, children) || nodes.len() == nodes.capacity() {
        return Err(());
    }
    Ok(Some(first))
}
