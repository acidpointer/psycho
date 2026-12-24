//! Native geometry traversal and submission for shadow-map generation.
//!
//! The engine remains the owner of vertex/index buffers and skin matrices.
//! OMV binds those already-prepared buffers to dedicated shadow shaders, calls
//! the original renderer submissions, and restores the geometry dirty flags
//! that the native helpers clear. Actor overlays memoize invariant native
//! type/material/partition preparation and copied bone blocks only within the
//! skin journal. Full caches use the original path without dropping casters.
//! A complete copied skin result also avoids recalculating a shared skin after
//! another geometry has overwritten its native matrix cache in that journal.
//! Bone constants retain their register ABI but upload once per partition.
//! All object pointers are borrowed only for
//! the common shadow transaction. Unfamiliar per-caster layouts are omitted
//! without invalidating compatible casters; actual D3D, resource, hook-route,
//! and transaction failures still abort publication.

mod geometry_inputs;
pub(super) use geometry_inputs::configure_alpha_sampler;
#[cfg(test)]
pub(super) use geometry_inputs::mapped_cull_mode;
#[cfg(test)]
use geometry_inputs::point_multibound_sphere_within;
use geometry_inputs::{
    bind_geometry_buffer, diffuse_texture, faded_by_parent, geometry_buffer_layout_is_supported,
    geometry_world_matrix, multibound_within, object_bound, object_bound_within, read,
    rtti_is_kind_of, set_geometry_cull_mode, upload_speedtree_constants, upload_terrain_constants,
    virtual_cast, virtual_function, write,
};

mod submission;

use core::{ffi::c_void, mem::transmute, ptr::read_unaligned};

use libpsycho::os::windows::directx9::{
    D3DCMP_ALWAYS, D3DCMP_LESSEQUAL, D3DCULL_CCW, D3DCULL_CW, D3DCULL_NONE, D3DRS_ADAPTIVETESS_Y,
    D3DRS_ALPHABLENDENABLE, D3DRS_ALPHAFUNC, D3DRS_ALPHAREF, D3DRS_ALPHATESTENABLE,
    D3DRS_COLORWRITEENABLE, D3DRS_CULLMODE, D3DRS_DEPTHBIAS, D3DRS_MULTISAMPLEANTIALIAS,
    D3DRS_MULTISAMPLEMASK, D3DRS_POINTSIZE, D3DRS_SLOPESCALEDEPTHBIAS, D3DRS_STENCILENABLE,
    D3DRS_ZENABLE, D3DRS_ZFUNC, D3DRS_ZWRITEENABLE, D3DSAMP_ADDRESSU, D3DSAMP_ADDRESSV,
    D3DSAMP_MAGFILTER, D3DSAMP_MINFILTER, D3DSAMP_MIPFILTER, D3DSAMP_SRGBTEXTURE, D3DTADDRESS_WRAP,
    D3DTEXF_NONE, D3DTEXF_POINT, Device9Ref, Direct3DResult, PixelShader9, VertexShader9,
    direct3d_failure,
};

use super::{
    contract::{
        AlphaCasterMode, CasterAdmission, CasterPolicy, SkinIndexEncoding, TraversalBudget,
        alpha_caster_mode, complete_bounded_count, cube_face_mask,
        dismember_partition_is_renderable, first_person_caster_is_excluded,
        skinned_submission_is_available, sphere_intersects_cube_face,
        sphere_intersects_point_light,
    },
    engine::{GeometryKind, NativeBound, NativeLayout, ShadowGenerationAbi, read_world_bound},
    math::{CascadeProjection, PointFaceScissor, Sphere, camera_relative_world_matrix},
    shaders::{PointSpecializations, ShadowBytecode},
};

const MAX_NODE_VISITS: usize = 32_768;
const MAX_NODE_CHILDREN: usize = 16_384;
const MAX_SKIN_PARTITIONS: usize = 64;
const MAX_BONES_PER_PARTITION: usize = 18;
const MAX_PARENT_VISITS: usize = 128;
const MAX_SKIN_STATE_SNAPSHOTS: usize = 2_048;
const SKIN_LOOKUP_CAPACITY: usize = MAX_SKIN_STATE_SNAPSHOTS * 2;
const NI_AV_OBJECT_APP_CULLED: u32 = 1 << 0;
const SHADOW_BONE_REGISTERS: u32 = 3;
const INVALID_BONE_REGISTERS: u32 = u32::MAX;
const AMD_ALPHA_TO_COVERAGE_OFF: u32 = u32::from_le_bytes(*b"A2M0");

/// Return whether one native skin partition fits the fixed shader ABI.
///
/// Zero-bone partitions are inert. Larger mod-provided partitions cannot be
/// indexed safely by OMV's three-register-per-bone shader window and must be
/// omitted as one caster instead of failing the complete shadow transaction.
const fn skinned_partition_bones_are_supported(bones: usize) -> bool {
    bones <= MAX_BONES_PER_PARTITION
}

const NI_OBJECT_IS_NODE_SLOT: usize = 0x03;
const NI_OBJECT_IS_FADE_NODE_SLOT: usize = 0x04;
const NI_OBJECT_IS_MULTIBOUND_NODE_SLOT: usize = 0x05;
const NI_OBJECT_IS_GEOMETRY_SLOT: usize = 0x06;
const NI_OBJECT_IS_TRI_STRIPS_SLOT: usize = 0x08;
const NI_OBJECT_GET_RTTI_SLOT: usize = 0x02;
const MULTIBOUND_SHAPE_GET_BOUND_SLOT: usize = 0x29;

const NI_TARRAY_DATA: usize = 0x04;
const NI_TARRAY_END: usize = 0x0A;
const NI_SWITCH_NODE_RTTI: usize = 0x011F_5EB4;
const NI_SWITCH_ACTIVE_INDEX: usize = 0xB0;
const BS_DISMEMBER_SKIN_RTTI: usize = 0x011F_49D8;
const BS_MULTIBOUND: usize = 0xAC;
const BS_MULTIBOUND_SHAPE: usize = 0x0C;
const BS_FADE_ALPHA: usize = 0xB8;

const SHADE_FIRST_PERSON: u16 = 1 << 1;
const SHADER_REFRACTION: u32 = 0x0000_8000;
const SHADER_FIRE_REFRACTION: u32 = 0x0001_0000;
const SHADER_DECAL: u32 = 0x0400_0000;
const SHADER_DYNAMIC_DECAL: u32 = 0x0800_0000;
const SHADER_LOD_LANDSCAPE: u32 = 1 << 1;
const ALPHA_BLEND: u16 = 0x0001;
const ALPHA_TEST: u16 = 0x0200;

const SHADE_FLAGS: usize = 0x18;
const SHADE_TYPE: usize = 0x1C;
const SHADER_FLAGS_1: usize = 0x20;
const SHADER_FLAGS_2: usize = 0x24;
const SHADER_DEFINITION_INDEX: usize = 0x58;
const SHADOW_LIGHT_SHADER: u32 = 0x01;
const PARALLAX_SHADER: u32 = 0x0F;
const GEOMETRY_DECAL_SHADER: u32 = 0x10;
const LIGHTING_30_SHADER: u32 = 0x1D;
const ALPHA_FLAGS: usize = 0x18;
const STENCIL_FLAGS: usize = 0x18;
const PPLIGHTING_TEXTURE_ZERO: usize = 0xAC;
const SPEEDTREE_LEAF_DATA: usize = 0x88;
const SPEEDTREE_LEAF_ROWS: usize = 0x08;
const TREE_MODEL: usize = 0xE4;
const TREE_LEAF_TEXTURE: usize = 0x30;
const NI_TEXTURE_RENDERER_DATA: usize = 0x24;
const DX9_TEXTURE: usize = 0x64;

const GEOMETRY_BUFFER_FVF: usize = 0x0C;
const GEOMETRY_BUFFER_DECLARATION: usize = 0x10;
const GEOMETRY_BUFFER_VERTEX_COUNT: usize = 0x18;
const GEOMETRY_BUFFER_STREAM_COUNT: usize = 0x20;
const GEOMETRY_BUFFER_STRIDES: usize = 0x24;
const GEOMETRY_BUFFER_CHIPS: usize = 0x28;
const GEOMETRY_BUFFER_INDEX_BUFFER: usize = 0x34;
const VERTEX_CHIP_BUFFER: usize = 0x08;

const SKIN_PARTITION_COUNT: usize = 0x08;
const SKIN_PARTITION_ARRAY: usize = 0x0C;
const PARTITION_BONES: usize = 0x20;
const PARTITION_BONE_INDICES: usize = 0x04;
const PARTITION_BUFFER: usize = 0x28;
// `NiDX9Renderer::CalculateBoneMatrices` subtracts this engine camera origin
// from the translation column of every output 3x4 matrix. NVR synchronizes the
// global in `SetupSceneCamera`; OMV instead keeps engine state untouched and
// rebases the copied rows into its coherent captured-camera domain.
const CAMERA_WORLD_TRANSLATION: usize = 0x011F_474C;

const SPEEDTREE_ROCK_PARAMS: usize = 0x0120_0658;
const SPEEDTREE_RUSTLE_PARAMS: usize = 0x0120_0668;
const SPEEDTREE_WIND_ROWS: usize = 0x0120_0688;
const TERRAIN_LOADED_RANGE: usize = 0x011F_95F4;
const TERRAIN_LOD_DROP: usize = 0x011A_D808;
const PPLIGHTING_MORPH_DISTANCE: usize = 0x80;

type VirtualCast = unsafe extern "thiscall" fn(*mut u8) -> *mut u8;
type GetRtti = unsafe extern "thiscall" fn(*mut u8) -> *const NativeRtti;
type GetMultiBound = unsafe extern "thiscall" fn(*mut u8, *mut NativeBound);
type CalculateBoneMatrices =
    unsafe extern "thiscall" fn(*mut c_void, *mut u8, *mut u8, u8, i32, u8);
type DrawSkinnedGeometry = unsafe extern "thiscall" fn(*mut c_void, *mut u8, *mut u8, *mut c_void);

#[repr(C)]
struct NativeRtti {
    _name: *const u8,
    parent: *const NativeRtti,
}

/// Device shader objects shared by every shadow-map generation pass.
pub(super) struct GenerationPrograms {
    /// Directional vertex programs for D3DCOLOR, UBYTE4N, and UBYTE4 skins.
    pub(super) directional_vertex: [VertexShader9; 3],
    /// EVSM4 caster pixel program.
    pub(super) directional_pixel: PixelShader9,
    /// Coverage-weighted actor-depth caster pixel program.
    pub(super) actor_depth_pixel: PixelShader9,
    /// Point-cube vertex programs for D3DCOLOR, UBYTE4N, and UBYTE4 skins.
    pub(super) cube_vertex: [VertexShader9; 3],
    /// Radial-depth cube pixel program.
    pub(super) cube_pixel: PixelShader9,
    /// Direct radial-depth specialization where available on this device.
    pub(super) cube_direct_pixel: Option<PixelShader9>,
    /// All-or-none pairs with compatible vertex and pixel interpolators.
    pub(super) point_specializations: Option<PointSpecializations<VertexShader9, PixelShader9>>,
}

impl GenerationPrograms {
    /// Create one device generation. A failed optional family drops all
    /// partial objects and leaves the general programs available.
    pub(super) fn create(
        device: &Device9Ref<'_>,
        bytecode: &ShadowBytecode,
    ) -> Direct3DResult<Self> {
        let point_specializations = bytecode.point_specializations.as_ref().and_then(|p| {
            let create = || -> Direct3DResult<_> {
                Ok(PointSpecializations {
                    rigid_uv: device.create_vertex_shader(&p.rigid_uv)?,
                    opaque_direct: device.create_pixel_shader(&p.opaque_direct)?,
                    opaque_merge: device.create_pixel_shader(&p.opaque_merge)?,
                })
            };
            create().inspect_err(|error| {
                log::warn!("[SHADOWS] Point specialization unavailable, retaining general programs: {error}");
            }).ok()
        });
        let cube_direct_pixel = bytecode.cube_direct_pixel.as_deref().and_then(|code| {
            device.create_pixel_shader(code).inspect_err(|error| {
                log::warn!("[SHADOWS] Direct cube shader unavailable on this device; using shared cube shader: {error}");
            }).ok()
        });
        Ok(Self {
            directional_vertex: [
                device.create_vertex_shader(&bytecode.directional_vertex[0])?,
                device.create_vertex_shader(&bytecode.directional_vertex[1])?,
                device.create_vertex_shader(&bytecode.directional_vertex[2])?,
            ],
            directional_pixel: device.create_pixel_shader(&bytecode.directional_pixel)?,
            actor_depth_pixel: device.create_pixel_shader(&bytecode.actor_depth_pixel)?,
            cube_vertex: [
                device.create_vertex_shader(&bytecode.cube_vertex[0])?,
                device.create_vertex_shader(&bytecode.cube_vertex[1])?,
                device.create_vertex_shader(&bytecode.cube_vertex[2])?,
            ],
            cube_pixel: device.create_pixel_shader(&bytecode.cube_pixel)?,
            point_specializations,
            cube_direct_pixel,
        })
    }
}

/// Geometry ownership selected for one shadow-map submission.
///
/// Retained point cubes keep non-actor geometry in a backing cube and refresh
/// actor-owned rigid and skinned geometry in the visible cube faces. A moved
/// light instead rebuilds both root families directly. Directional traversal
/// uses `All` because its static/actor split happens at root admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CasterSubset {
    All,
    Static,
    DynamicMerge,
    DynamicDirect,
}

impl CasterSubset {
    const fn admits(self, skinned: bool) -> bool {
        match self {
            Self::All => true,
            Self::Static => !skinned,
            // Actor-owned roots can contain rigid equipment beside skinned
            // body geometry. Both belong to the current presentation pose.
            Self::DynamicMerge | Self::DynamicDirect => true,
        }
    }

    const fn owns_presentation_visibility(self) -> bool {
        matches!(self, Self::DynamicMerge | Self::DynamicDirect)
    }

    const fn merges_static_depth(self) -> bool {
        matches!(self, Self::DynamicMerge)
    }
}

/// Return whether this traversal may submit the object's presented branch.
///
/// Retained static maps intentionally ignore camera-epoch application culling,
/// but same-frame actors and actor overlays must honor it at every hierarchy
/// level. Otherwise hidden head, equipment, or LOD alternatives can be drawn
/// together as one deformed shadow.
const fn presentation_object_is_visible(owns_presentation_visibility: bool, flags: u32) -> bool {
    !owns_presentation_visibility || flags & NI_AV_OBJECT_APP_CULLED == 0
}

/// Select the one presented child owned by an engine switch node.
///
/// A negative or stale index presents no child. Falling back to ordinary child
/// traversal in either case would project mutually exclusive fixture, armor,
/// or LOD meshes together.
const fn switch_active_child_index(active: i32, child_count: usize) -> Option<usize> {
    if active >= 0 && (active as usize) < child_count {
        Some(active as usize)
    } else {
        None
    }
}

/// Push one borrowed node identity without growing the render-thread stack.
///
/// The visit limit bounds popped nodes, not siblings waiting on the depth-first
/// stack. A broad hierarchy can therefore exhaust reserved storage before the
/// visit limit is reached. Returning `false` lets the transactional producer
/// use native fallback without allocating or publishing a partial map.
fn push_traversal_node(nodes: &mut Vec<usize>, identity: usize) -> bool {
    if nodes.len() == nodes.capacity() {
        return false;
    }
    nodes.push(identity);
    true
}

/// Return whether one node's complete child set fits the fixed DFS stack.
///
/// Checking before the first push makes an oversized mod subtree an atomic
/// local omission instead of traversing a partial sibling prefix.
fn traversal_stack_has_room(nodes: &[usize], additional: usize, capacity: usize) -> bool {
    additional <= capacity.saturating_sub(nodes.len())
}

/// Mutable allocation-free traversal state retained with device resources.
pub(super) struct TraversalScratch {
    nodes: Vec<usize>,
    /// Parallel stack to `nodes` holding the inherited admissible cube-face
    /// mask for the multi-face collection traversal. Unused by the per-face
    /// traversal. Empty outside a collection.
    collect_masks: Vec<u8>,
    skin_states: Vec<SkinStateSnapshot>,
    skin_lookup: Vec<SkinLookupSlot>,
    skin_lookup_generation: u32,
    declarations: Vec<VertexDeclarationEncoding>,
    render_state: Option<RenderStateSnapshot>,
    // Native submissions mutate buffer/skin caches, not hierarchy or material
    // ownership. These borrowed identities are admitted only by this journal.
    caster_preparation: Vec<CasterPreparationSlot>,
    caster_preparation_count: usize,
    last_caster: (usize, Option<usize>),
    caster_geometry: Vec<CasterGeometryPreparation>,
    #[cfg(test)]
    caster_probes: usize,
    bone_uploads: Vec<BoneUploadSlot>,
    bone_upload_count: usize,
}

/// A copied bone block is valid only for one native matrix revision and both
/// exact camera origins. No native matrix pointer is dereferenced on a hit.
#[derive(Clone, Copy, Eq, PartialEq)]
struct BoneUploadKey {
    partition_entry: usize,
    skin: usize,
    matrix_revision: u32,
    matrix_storage: usize,
    native_origin: [u32; 3],
    shadow_origin: [u32; 3],
    row_count: usize,
}

#[derive(Clone)]
struct BoneUploadSlot {
    generation: u32,
    key: Option<BoneUploadKey>,
    ready: bool,
    rows: [[f32; 4]; MAX_BONES_PER_PARTITION * 3],
}

impl Default for BoneUploadSlot {
    fn default() -> Self {
        Self {
            generation: 0,
            key: None,
            ready: false,
            rows: [[0.0; 4]; MAX_BONES_PER_PARTITION * 3],
        }
    }
}

impl BoneUploadSlot {
    /// Read owned constants only for the exact completed journal/key pair.
    /// Native storage in the key is an identity and is never dereferenced.
    fn copied_rows(&self, key: BoneUploadKey, generation: u32) -> Option<&[[f32; 4]]> {
        (self.generation == generation && self.key == Some(key) && self.ready)
            .then(|| self.rows.get(..key.row_count))
            .flatten()
    }
}

/// Optional transaction-local memoization. Full storage takes the original
/// uncached path; it never omits geometry or allocates during submission.
#[derive(Clone, Copy, Default)]
struct CasterPreparationSlot {
    generation: u32,
    object: usize,
    geometry: Option<usize>,
    node: Option<usize>,
    fade: Option<usize>,
    multibound: Option<usize>,
    switch: Option<bool>,
    details: Option<usize>,
}

/// Dense journal entries for geometry only. A node type probe never has to
/// initialize or fetch a material, partition or copied skin calculation.
#[derive(Default)]
struct CasterGeometryPreparation {
    classification: Option<Option<GeometryClassification>>,
    classification_policy: Option<ClassificationPolicy>,
    validated_partition: usize,
    copied_skin: Option<CopiedSkinCalculation>,
}

/// Input identity for a geometry's copied result, confined to one journal.
/// Bone/partition inputs are stable during native shadow submission. The live
/// geometry transform and both origins still have to match exactly on a hit.
#[derive(Clone, Copy, Eq, PartialEq)]
struct SkinCalculationKey {
    skin: usize,
    partition: usize,
    world_transform: [u32; 13],
    native_origin: [u32; 3],
    shadow_origin: [u32; 3],
}

/// Owned output of one native calculation. Matrix storage is a scalar key;
/// reuse reads only copied partition rows, never that possibly replaced cache.
#[derive(Clone, Copy)]
struct CopiedSkinCalculation {
    key: SkinCalculationKey,
    world: [[f32; 4]; 4],
    matrix_revision: u32,
    matrix_storage: usize,
    normalize_normals: u8,
}

// The supported 32-bit target adds at most 656 KiB to the existing device-only
// 4096-entry table. Inline journal/pipeline owners and table capacities stay fixed.
const _: () = assert!(std::mem::size_of::<Option<CopiedSkinCalculation>>() <= 164);

impl CopiedSkinCalculation {
    /// Preserve the original partition cache's exact calculation provenance.
    /// No current native stamp or storage contents replace this owned result.
    fn partition_key(self, entry: usize, row_count: usize) -> BoneUploadKey {
        BoneUploadKey {
            partition_entry: entry,
            skin: self.key.skin,
            matrix_revision: self.matrix_revision,
            matrix_storage: self.matrix_storage,
            native_origin: self.key.native_origin,
            shadow_origin: self.key.shadow_origin,
            row_count,
        }
    }
}

/// Material admission inputs which differ between retained maps and cubes.
/// Frustum, face and presentation visibility are evaluated before cache lookup.
#[derive(Clone, Copy, PartialEq, Eq)]
struct ClassificationPolicy {
    cube: bool,
    land: bool,
    lod: bool,
    minimum_radius: u32,
    first_person_root: usize,
    origin: [u32; 3],
}

#[derive(Clone, Copy)]
struct SkinStateSnapshot {
    skin: usize,
    frame_id: u32,
    bone_registers: u32,
    world_transform: [u32; 13],
    calculation_initialized: bool,
    matrix_revision: u32,
    calculation_replay: Option<SkinCalculationReplay>,
}

/// Final copied draw's input when the native allocation still contains another
/// geometry's matrices. Journal closure recalculates this one owner so restoring
/// the original stamps leaves the same native output as sequential submission.
#[derive(Clone, Copy)]
struct SkinCalculationReplay {
    renderer: usize,
    world_transform: [u32; 13],
}

const _: () = assert!(std::mem::size_of::<Option<SkinCalculationReplay>>() <= 60);

#[derive(Clone, Copy, Default)]
struct SkinLookupSlot {
    generation: u32,
    skin: usize,
    state_index: u16,
}

#[derive(Clone, Copy)]
struct VertexDeclarationEncoding {
    declaration: usize,
    encoding: SkinIndexEncoding,
}

#[derive(Clone, Copy)]
struct RenderStateSnapshot {
    state: usize,
    internal_normalize_normals: u8,
}

impl TraversalScratch {
    /// Preallocate bounded traversal, skin journals and optional actor caches.
    /// Device resources call this after DeferredInit; routine submissions do
    /// not allocate. Full optional caches take the uncached production path.
    pub(super) fn with_capacity() -> Self {
        Self {
            nodes: Vec::with_capacity(MAX_NODE_VISITS),
            collect_masks: Vec::with_capacity(MAX_NODE_VISITS),
            skin_states: Vec::with_capacity(MAX_SKIN_STATE_SNAPSHOTS),
            // A load factor of at most one half bounds probe chains while the
            // generation stamp resets logical ownership without clearing the
            // table in every producer transaction.
            skin_lookup: vec![SkinLookupSlot::default(); SKIN_LOOKUP_CAPACITY],
            skin_lookup_generation: 0,
            declarations: Vec::with_capacity(64),
            render_state: None,
            caster_preparation: vec![CasterPreparationSlot::default(); SKIN_LOOKUP_CAPACITY],
            caster_preparation_count: 0,
            last_caster: (0, None),
            caster_geometry: Vec::with_capacity(MAX_SKIN_STATE_SNAPSHOTS),
            #[cfg(test)]
            caster_probes: 0,
            bone_uploads: vec![BoneUploadSlot::default(); SKIN_LOOKUP_CAPACITY],
            bone_upload_count: 0,
        }
    }

    /// Begin one engine-state journal around all native skinned submissions.
    ///
    /// D3D state blocks do not own `NiSkinInstance` calculation stamps or the
    /// CPU-side `NiDX9RenderState::InternalNormalizeNormals` byte. The native
    /// bone helper writes both. Capturing them once per producer lets repeated
    /// cascade/cube submissions reuse the calculated matrices, then restores
    /// the renderer value and a cache-coherent skin stamp before the later
    /// native body pass.
    ///
    /// # Safety
    ///
    /// `renderer` and its render-state object must remain engine-owned for the
    /// complete serialized common-shadow transaction.
    pub(super) unsafe fn begin_native_state_journal(
        &mut self,
        renderer: *mut c_void,
    ) -> Direct3DResult<()> {
        if renderer.is_null() || self.render_state.is_some() || !self.skin_states.is_empty() {
            return Err(direct3d_failure());
        }
        let state =
            unsafe { read::<*mut u8>(renderer.cast(), NativeLayout::NIDX9_RENDERER_RENDER_STATE) };
        if state.is_null() {
            return Err(direct3d_failure());
        }
        self.render_state = Some(RenderStateSnapshot {
            state: state as usize,
            internal_normalize_normals: unsafe {
                read::<u8>(
                    state,
                    NativeLayout::NIDX9_RENDER_STATE_INTERNAL_NORMALIZE_NORMALS,
                )
            },
        });
        // Declaration COM identities are borrowed from engine buffers. Keep
        // the cache inside this serialized transaction so a later engine
        // destruction/reuse cannot alias an old encoding entry.
        self.declarations.clear();
        self.begin_skin_lookup_generation();
        self.bone_upload_count = 0;
        Ok(())
    }

    /// Restore or coherently invalidate engine-owned skin calculation state.
    ///
    /// The bone allocation and matrix storage deliberately remain live: the
    /// helper may have grown that engine-owned cache after freeing its former
    /// allocation. Restoring those pointers would create a use-after-free.
    /// A skin previously calculated with OMV's same three-register mode keeps
    /// its exact stamp. A different original mode cannot be restored beside
    /// the newly written mode-three matrices; its mode is instead invalidated
    /// so the next native calculation cannot take a false cache hit.
    ///
    /// # Safety
    ///
    /// All journaled objects must still belong to the active common-shadow
    /// transaction. This method must run before control reaches the native
    /// tail, including every producer failure path.
    pub(super) unsafe fn restore_native_state_journal(&mut self) -> Direct3DResult<()> {
        let Some(render_state) = self.render_state.take() else {
            return Err(direct3d_failure());
        };
        self.last_caster = (0, None);
        self.caster_geometry.clear();
        for snapshot in self.skin_states.drain(..) {
            let skin = snapshot.skin as *mut u8;
            if let Some(mut replay) = snapshot.calculation_replay {
                // A copied GPU block did not rewrite the native matrix cache.
                // Match the last submitted geometry before restoring stamps;
                // an original current-frame mode-three stamp must never name
                // another geometry's output. The copied 13-word transform is
                // the exact NiTransform input consumed at 0x00E6FF4B. Mode
                // three needs no GPU constants and the already-sized native
                // allocation retains its engine ownership.
                let calculate: CalculateBoneMatrices =
                    unsafe { transmute(ShadowGenerationAbi::CALCULATE_BONE_MATRICES) };
                unsafe {
                    write(skin, NativeLayout::NI_SKIN_FRAME_ID, u32::MAX);
                    write(
                        skin,
                        NativeLayout::NI_SKIN_BONE_REGISTERS,
                        INVALID_BONE_REGISTERS,
                    );
                    calculate(
                        replay.renderer as *mut c_void,
                        skin,
                        replay.world_transform.as_mut_ptr().cast(),
                        0,
                        SHADOW_BONE_REGISTERS as i32,
                        1,
                    );
                }
            }
            unsafe {
                write(skin, NativeLayout::NI_SKIN_FRAME_ID, snapshot.frame_id);
                let restored_mode = if snapshot.bone_registers == SHADOW_BONE_REGISTERS {
                    snapshot.bone_registers
                } else {
                    INVALID_BONE_REGISTERS
                };
                write(skin, NativeLayout::NI_SKIN_BONE_REGISTERS, restored_mode);
            }
        }
        self.declarations.clear();
        unsafe {
            write(
                render_state.state as *mut u8,
                NativeLayout::NIDX9_RENDER_STATE_INTERNAL_NORMALIZE_NORMALS,
                render_state.internal_normalize_normals,
            );
        }
        Ok(())
    }

    /// Advance the allocation-free skin lookup to a logically empty epoch.
    fn begin_skin_lookup_generation(&mut self) {
        self.caster_preparation_count = 0;
        self.last_caster = (0, None);
        self.skin_lookup_generation = self.skin_lookup_generation.wrapping_add(1);
        if self.skin_lookup_generation == 0 {
            // Wrapping once requires billions of successful producer
            // transactions. Pay one bounded reset instead of allowing stale
            // slots to alias the new generation.
            self.skin_lookup.fill(SkinLookupSlot::default());
            self.caster_preparation
                .fill(CasterPreparationSlot::default());
            self.bone_uploads.fill(BoneUploadSlot::default());
            self.skin_lookup_generation = 1;
        }
    }

    fn skin_lookup_start(skin: usize) -> usize {
        debug_assert!(SKIN_LOOKUP_CAPACITY.is_power_of_two());
        let mut hash = skin >> 2;
        hash ^= hash >> 16;
        hash = hash.wrapping_mul(0x7FEB_352D);
        hash ^= hash >> 15;
        hash & (SKIN_LOOKUP_CAPACITY - 1)
    }

    /// Resolve a borrowed caster object only while its native journal is live.
    /// Generation invalidation makes retained scalar keys inaccessible after
    /// restore. A half-full fixed table bounds routine probing; overflow uses
    /// native preparation directly with unchanged caster coverage.
    fn caster_preparation_index(&mut self, object: usize) -> Option<usize> {
        if self.render_state.is_none() || object == 0 {
            return None;
        }
        // Type queries, classification and skin submission often operate on
        // the same address. Adjusted cast pointers must resolve their own slot.
        // Slots never move or become available again within this generation.
        if self.last_caster.0 == object {
            return self.last_caster.1;
        }
        let index = self.probe_caster(object);
        self.last_caster = (object, index);
        index
    }

    fn probe_caster(&mut self, object: usize) -> Option<usize> {
        #[cfg(test)]
        {
            self.caster_probes += 1;
        }
        let start = Self::skin_lookup_start(object);
        for probe in 0..SKIN_LOOKUP_CAPACITY {
            let index = (start + probe) & (SKIN_LOOKUP_CAPACITY - 1);
            let slot = &mut self.caster_preparation[index];
            if slot.generation != self.skin_lookup_generation {
                if self.caster_preparation_count >= MAX_SKIN_STATE_SNAPSHOTS {
                    return None;
                }
                *slot = CasterPreparationSlot {
                    generation: self.skin_lookup_generation,
                    object,
                    ..Default::default()
                };
                self.caster_preparation_count += 1;
                return Some(index);
            }
            if slot.object == object {
                return Some(index);
            }
        }
        None
    }

    fn caster_geometry_index(&mut self, geometry: usize) -> Option<usize> {
        let index = self.caster_preparation_index(geometry)?;
        let slot = &mut self.caster_preparation[index];
        if let Some(details) = slot.details {
            return Some(details);
        }
        let details = self.caster_geometry.len();
        if details == self.caster_geometry.capacity() {
            return None;
        }
        self.caster_geometry
            .push(CasterGeometryPreparation::default());
        slot.details = Some(details);
        Some(details)
    }

    // The caller supplies the live node returned by the native node cast.
    unsafe fn caster_is_switch(&mut self, node: *mut u8) -> bool {
        let index = self.caster_preparation_index(node as usize);
        if let Some(value) = index.and_then(|i| self.caster_preparation[i].switch) {
            return value;
        }
        let value = unsafe { rtti_is_kind_of(node, NI_SWITCH_NODE_RTTI) };
        if let Some(i) = index {
            self.caster_preparation[i].switch = Some(value);
        }
        value
    }

    /// Reuse native type queries across all needed shadow maps. The caller holds the
    /// serialized scene owner and supplies a live object for this transaction.
    unsafe fn caster_virtual_cast(&mut self, object: *mut u8, slot: usize) -> *mut u8 {
        let Some(index) = self.caster_preparation_index(object as usize) else {
            return unsafe { virtual_cast(object, slot) };
        };
        let entry = &mut self.caster_preparation[index];
        let value = match slot {
            NI_OBJECT_IS_GEOMETRY_SLOT => &mut entry.geometry,
            NI_OBJECT_IS_NODE_SLOT => &mut entry.node,
            NI_OBJECT_IS_FADE_NODE_SLOT => &mut entry.fade,
            NI_OBJECT_IS_MULTIBOUND_NODE_SLOT => &mut entry.multibound,
            _ => return unsafe { virtual_cast(object, slot) },
        };
        if let Some(identity) = *value {
            return identity as *mut u8;
        }
        let result = unsafe { virtual_cast(object, slot) };
        *value = Some(result as usize);
        result
    }

    /// Classification depends on material/hierarchy ownership, which the
    /// native buffer submissions do not mutate. Shadow-frustum admission is
    /// deliberately repeated before memoization for every cascade/origin.
    unsafe fn caster_classification(
        &mut self,
        context: DrawContext<'_>,
        geometry: *mut u8,
    ) -> Direct3DResult<Option<GeometryClassification>> {
        // Point collection already applied the same minimum and light sphere
        // in object_face_mask. Directional traversal still needs its frustum.
        if context.projection.is_some() && !unsafe { object_bound_within(context, geometry) } {
            return Ok(None);
        }
        let policy = ClassificationPolicy {
            cube: context.cube_radius.is_some(),
            land: context.is_land,
            lod: context.is_lod,
            minimum_radius: context.minimum_radius.to_bits(),
            first_person_root: context.first_person_root as usize,
            origin: context.camera_translation.map(f32::to_bits),
        };
        let index = self.caster_geometry_index(geometry as usize);
        if let Some(index) = index {
            if self.caster_geometry[index].classification_policy == Some(policy)
                && let Some(value) = self.caster_geometry[index].classification
            {
                return Ok(value);
            }
        }
        let value = unsafe { classify_geometry(context, geometry) }?;
        if let Some(index) = index {
            self.caster_geometry[index].classification = Some(value);
            self.caster_geometry[index].classification_policy = Some(policy);
        }
        Ok(value)
    }

    /// Cache copied partition constants without extending native ownership.
    /// Keys are valid only in the active journal and include the matrix
    /// revision established by prepare_skin_calculation. Capacity exhaustion
    /// falls back to gathering the same rows on this submission.
    fn bone_upload_index(&mut self, key: BoneUploadKey) -> Option<usize> {
        if self.render_state.is_none() {
            return None;
        }
        let start = Self::skin_lookup_start(key.partition_entry ^ key.skin);
        for probe in 0..SKIN_LOOKUP_CAPACITY {
            let index = (start + probe) & (SKIN_LOOKUP_CAPACITY - 1);
            let slot = &mut self.bone_uploads[index];
            if slot.generation != self.skin_lookup_generation {
                if self.bone_upload_count >= MAX_SKIN_STATE_SNAPSHOTS {
                    return None;
                }
                slot.generation = self.skin_lookup_generation;
                slot.key = Some(key);
                slot.ready = false;
                self.bone_upload_count += 1;
                return Some(index);
            }
            if slot.key == Some(key) {
                return Some(index);
            }
        }
        None
    }

    /// Find a complete copied block without reserving a slot or changing it.
    /// An ended/new journal, missing key or unfinished block forces calculation.
    fn ready_bone_upload_index(&self, key: BoneUploadKey) -> Option<usize> {
        self.render_state?;
        let start = Self::skin_lookup_start(key.partition_entry ^ key.skin);
        for probe in 0..SKIN_LOOKUP_CAPACITY {
            let index = (start + probe) & (SKIN_LOOKUP_CAPACITY - 1);
            let slot = &self.bone_uploads[index];
            if slot.generation != self.skin_lookup_generation {
                return None;
            }
            if slot.key == Some(key) {
                return slot
                    .copied_rows(key, self.skin_lookup_generation)
                    .map(|_| index);
            }
        }
        None
    }

    /// Find one journaled skin through the current fixed-capacity hash epoch.
    fn skin_state_index(&self, skin: usize) -> Option<usize> {
        let start = Self::skin_lookup_start(skin);
        for probe in 0..SKIN_LOOKUP_CAPACITY {
            let slot = self.skin_lookup[(start + probe) & (SKIN_LOOKUP_CAPACITY - 1)];
            if slot.generation != self.skin_lookup_generation {
                return None;
            }
            if slot.skin == skin {
                return Some(usize::from(slot.state_index));
            }
        }
        None
    }

    /// Insert a unique skin/index pair without allocation or replacement.
    fn insert_skin_state(&mut self, skin: usize, state_index: usize) -> bool {
        let Ok(state_index) = u16::try_from(state_index) else {
            return false;
        };
        let start = Self::skin_lookup_start(skin);
        for probe in 0..SKIN_LOOKUP_CAPACITY {
            let slot = &mut self.skin_lookup[(start + probe) & (SKIN_LOOKUP_CAPACITY - 1)];
            if slot.generation != self.skin_lookup_generation {
                *slot = SkinLookupSlot {
                    generation: self.skin_lookup_generation,
                    skin,
                    state_index,
                };
                return true;
            }
            if slot.skin == skin {
                return usize::from(slot.state_index) == usize::from(state_index);
            }
        }
        false
    }

    /// Journal one skin and return its stable transaction-local state index.
    ///
    /// `Ok(None)` omits a caster which exceeds the fixed journal without
    /// allocating or changing the validity of other submitted geometry.
    unsafe fn capture_skin_state(&mut self, skin: *mut u8) -> Direct3DResult<Option<usize>> {
        if self.render_state.is_none() {
            return Err(direct3d_failure());
        }
        if skin.is_null() {
            return Ok(None);
        }
        if let Some(index) = self.skin_state_index(skin as usize) {
            return Ok(Some(index));
        }
        // An unfamiliar scene may legitimately exceed OMV's fixed journal.
        // Never allocate in the render hook and never let one excess caster
        // discard otherwise complete point cubes; omit only that caster.
        if self.skin_states.len() >= MAX_SKIN_STATE_SNAPSHOTS {
            return Ok(None);
        }
        let index = self.skin_states.len();
        self.skin_states.push(SkinStateSnapshot {
            skin: skin as usize,
            frame_id: unsafe { read::<u32>(skin, NativeLayout::NI_SKIN_FRAME_ID) },
            bone_registers: unsafe { read::<u32>(skin, NativeLayout::NI_SKIN_BONE_REGISTERS) },
            world_transform: [0; 13],
            calculation_initialized: false,
            matrix_revision: 0,
            calculation_replay: None,
        });
        if !self.insert_skin_state(skin as usize, index) {
            self.skin_states.pop();
            return Ok(None);
        }
        Ok(Some(index))
    }

    /// Prepare the native matrix cache for one skin/transform pair.
    ///
    /// `Ok(false)` means this caster exceeded the fixed compatibility journal.
    ///
    /// Attachments may share one `NiSkinInstance` while using distinct world
    /// transforms. FNV's native helper keys its fast path by frame and register
    /// mode only; without this additional key a later child can reuse matrices
    /// calculated for a different geometry, producing detached heads or gear.
    unsafe fn prepare_skin_calculation(
        &mut self,
        skin: *mut u8,
        world_transform: [u32; 13],
    ) -> Direct3DResult<bool> {
        let Some(index) = (unsafe { self.capture_skin_state(skin)? }) else {
            return Ok(false);
        };
        let snapshot = self
            .skin_states
            .get_mut(index)
            .ok_or_else(direct3d_failure)?;
        // The caller immediately performs the original native calculation,
        // making it the latest submitted allocation owner again.
        snapshot.calculation_replay = None;
        if snapshot.calculation_initialized {
            if snapshot.world_transform != world_transform {
                unsafe {
                    write(skin, NativeLayout::NI_SKIN_FRAME_ID, u32::MAX);
                    write(
                        skin,
                        NativeLayout::NI_SKIN_BONE_REGISTERS,
                        INVALID_BONE_REGISTERS,
                    );
                }
                snapshot.world_transform = world_transform;
                // This is a transaction-local matrix ownership revision,
                // not an animation generation or a cross-frame reuse signal.
                snapshot.matrix_revision = snapshot.matrix_revision.wrapping_add(1);
            }
            return Ok(true);
        }
        // The native cache may have been populated earlier in this frame by a
        // different geometry sharing the skin. Its frame/mode stamp does not
        // record that transform, so the first OMV use must establish a known
        // matrix owner before same-transform shadow draws may reuse it.
        unsafe {
            write(skin, NativeLayout::NI_SKIN_FRAME_ID, u32::MAX);
            write(
                skin,
                NativeLayout::NI_SKIN_BONE_REGISTERS,
                INVALID_BONE_REGISTERS,
            );
        }
        snapshot.world_transform = world_transform;
        snapshot.calculation_initialized = true;
        snapshot.matrix_revision = snapshot.matrix_revision.wrapping_add(1);
        Ok(true)
    }

    /// Resolve and cache the blend-index interpretation of a bound buffer.
    ///
    /// `Ok(None)` identifies a caster-local declaration which OMV cannot index
    /// through its bounded shader family. D3D query failures remain errors.
    ///
    /// The native buffer fields are the same ownership source used by
    /// [`bind_geometry_buffer`]. Looking up their declaration pointer before
    /// querying D3D makes the common cached path CPU-only; a declaration
    /// snapshot is needed only once per distinct engine declaration in the
    /// serialized transaction.
    ///
    /// # Safety
    ///
    /// `buffer` must remain an engine-owned geometry buffer for the complete
    /// call and must already be bound through [`bind_geometry_buffer`].
    unsafe fn skin_index_encoding(
        &mut self,
        device: &Device9Ref<'_>,
        buffer: *mut u8,
    ) -> Direct3DResult<Option<SkinIndexEncoding>> {
        // Skinned FNV geometry uses declarations. Treating an unexpected FVF
        // as a known byte layout could index outside the uploaded bone rows.
        if buffer.is_null() || unsafe { read::<u32>(buffer, GEOMETRY_BUFFER_FVF) } != 0 {
            return Ok(None);
        }
        let declaration = unsafe { read::<*mut c_void>(buffer, GEOMETRY_BUFFER_DECLARATION) };
        if declaration.is_null() {
            return Ok(None);
        }
        if let Some(cached) = self
            .declarations
            .iter()
            .find(|cached| cached.declaration == declaration as usize)
        {
            return Ok(Some(cached.encoding));
        }
        let snapshot = device.vertex_declaration_snapshot()?;
        // `bind_geometry_buffer` and this query are adjacent. A mismatch means
        // this geometry does not own the declaration that its native buffer
        // advertises. Omit the caster instead of caching the wrong encoding or
        // invalidating every unrelated point shadow.
        if snapshot.handle != declaration {
            return Ok(None);
        }
        let encoding = snapshot.elements[..snapshot.element_count as usize]
            .iter()
            .find_map(|element| {
                SkinIndexEncoding::from_declaration_element(
                    element.Type,
                    element.Usage,
                    element.UsageIndex,
                )
            });
        let Some(encoding) = encoding else {
            return Ok(None);
        };
        if self.declarations.len() >= self.declarations.capacity() {
            return Ok(None);
        }
        self.declarations.push(VertexDeclarationEncoding {
            declaration: declaration as usize,
            encoding,
        });
        Ok(Some(encoding))
    }
}

/// Configure generation render state common to cascades and cube faces.
pub(super) fn configure_generation_state(device: &Device9Ref<'_>) -> Direct3DResult<()> {
    device.set_render_state(D3DRS_ZENABLE, 1)?;
    device.set_render_state(D3DRS_ZWRITEENABLE, 1)?;
    device.set_render_state(D3DRS_ZFUNC, D3DCMP_LESSEQUAL.0 as u32)?;
    device.set_render_state(D3DRS_CULLMODE, D3DCULL_NONE.0 as u32)?;
    device.set_render_state(D3DRS_ALPHABLENDENABLE, 0)?;
    device.set_render_state(D3DRS_ALPHATESTENABLE, 0)?;
    device.set_render_state(D3DRS_ALPHAREF, 0)?;
    device.set_render_state(D3DRS_ALPHAFUNC, D3DCMP_ALWAYS.0 as u32)?;
    device.set_render_state(D3DRS_STENCILENABLE, 0)?;
    device.set_render_state(D3DRS_COLORWRITEENABLE, 0xF)?;
    device.set_render_state(D3DRS_MULTISAMPLEANTIALIAS, 1)?;
    device.set_render_state(D3DRS_MULTISAMPLEMASK, u32::MAX)?;
    // Native foliage paths use vendor-specific alpha-to-coverage toggles.
    // Shadow-map shaders perform their own explicit alpha clip, so inheriting
    // those toggles would discard or partially cover opaque EVSM/cube writes.
    match crate::backend::fnv_alpha_coverage_mode() {
        crate::backend::AlphaCoverageMode::None => {}
        crate::backend::AlphaCoverageMode::Nvidia => {
            device.set_render_state(D3DRS_ADAPTIVETESS_Y, 0)?;
        }
        crate::backend::AlphaCoverageMode::Amd => {
            device.set_render_state(D3DRS_POINTSIZE, AMD_ALPHA_TO_COVERAGE_OFF)?;
        }
    }
    device.set_render_state(D3DRS_DEPTHBIAS, 0)?;
    device.set_render_state(D3DRS_SLOPESCALEDEPTHBIAS, 0)
}

/// Bind one directional map transform before traversing all admitted roots.
pub(super) fn begin_directional_map(
    device: &Device9Ref<'_>,
    programs: &GenerationPrograms,
    world_to_shadow: [[f32; 4]; 4],
    actor_overlay: bool,
) -> Direct3DResult<()> {
    device.set_vertex_shader(&programs.directional_vertex[0])?;
    let pixel = if actor_overlay {
        &programs.actor_depth_pixel
    } else {
        &programs.directional_pixel
    };
    device.set_pixel_shader(pixel)?;
    device.set_vertex_shader_constant_f(4, &world_to_shadow)
}

/// Bind one point-light face transform and radial-depth constants.
pub(super) fn begin_point_face(
    device: &Device9Ref<'_>,
    programs: &GenerationPrograms,
    world_to_shadow: [[f32; 4]; 4],
    light_position_radius: [f32; 4],
    subset: CasterSubset,
    cutout: bool,
) -> Direct3DResult<()> {
    // Static admission excludes skins. Actor batches can mix equipment with
    // skinned partitions, whose declaration selects its own vertex program.
    let special = programs.point_specializations.as_ref();
    let vertex = match (special, subset) {
        (Some(p), CasterSubset::Static) => &p.rigid_uv,
        _ => &programs.cube_vertex[0],
    };
    device.set_vertex_shader(vertex)?;
    let pixel = if let Some(p) = special
        && !cutout
    {
        if subset.merges_static_depth() {
            &p.opaque_merge
        } else {
            &p.opaque_direct
        }
    } else if subset.merges_static_depth() {
        &programs.cube_pixel
    } else {
        programs
            .cube_direct_pixel
            .as_ref()
            .unwrap_or(&programs.cube_pixel)
    };
    device.set_pixel_shader(pixel)?;
    device.set_vertex_shader_constant_f(4, &world_to_shadow)?;
    device.set_vertex_shader_constant_f(63, &[light_position_radius])
}

/// Traverse one scene root and submit every admitted caster.
///
/// # Safety
///
/// All engine pointers must belong to the current common-shadow transaction.
pub(super) unsafe fn draw_directional_root(
    device: &Device9Ref<'_>,
    programs: &GenerationPrograms,
    renderer: *mut c_void,
    projection: CascadeProjection,
    camera_translation: [f32; 3],
    first_person_root: *mut u8,
    root: *mut u8,
    is_land: bool,
    is_lod: bool,
    minimum_radius: f32,
    actor_overlay: bool,
    scratch: &mut TraversalScratch,
) -> Direct3DResult<()> {
    let context = DrawContext {
        device,
        programs,
        renderer,
        projection: Some(projection),
        camera_translation,
        first_person_root,
        cube_center: None,
        cube_radius: None,
        cube_face: None,
        is_land,
        is_lod,
        minimum_radius,
        subset: CasterSubset::All,
        actor_overlay,
    };
    unsafe { scratch.traverse_root(context, root) }
}

#[derive(Clone, Copy)]
struct DrawContext<'a> {
    device: &'a Device9Ref<'a>,
    programs: &'a GenerationPrograms,
    renderer: *mut c_void,
    projection: Option<CascadeProjection>,
    camera_translation: [f32; 3],
    first_person_root: *mut u8,
    cube_center: Option<[f32; 3]>,
    cube_radius: Option<f32>,
    cube_face: Option<usize>,
    is_land: bool,
    is_lod: bool,
    minimum_radius: f32,
    subset: CasterSubset,
    actor_overlay: bool,
}

/// Hash the exact rendered pose of one actor root without submitting geometry.
///
/// The traversal deliberately visits every child, a conservative superset of the
/// culled draw set, so a pose change can never be missed. Each geometry identity
/// and world transform, plus every skinned bone node's world transform, is
/// folded. The engine updates bone world transforms each frame, so an identical
/// fingerprint means the producer would submit identical geometry, while a
/// different fingerprint always forces a redraw. A truncated or corrupt
/// traversal folds a sentinel so it is never mistaken for unchanged.
///
/// `nodes` is caller-owned scratch reused as the traversal stack.
pub(super) unsafe fn actor_pose_fingerprint(root: *mut u8, nodes: &mut Vec<usize>) -> u64 {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
    const SENTINEL: u64 = 0xdead_beef_dead_beef;
    const MAX_FINGERPRINT_BONES: u32 = 256;

    fn fold(hash: u64, value: u64) -> u64 {
        (hash ^ value).wrapping_mul(FNV_PRIME)
    }
    fn fold_bits(hash: u64, bits: u32) -> u64 {
        (hash ^ u64::from(bits)).wrapping_mul(FNV_PRIME)
    }

    nodes.clear();
    if root.is_null() {
        return fold(FNV_OFFSET, 0);
    }
    if !push_traversal_node(nodes, root as usize) {
        return fold(FNV_OFFSET, SENTINEL);
    }
    let mut hash = FNV_OFFSET;
    let mut budget = TraversalBudget::new(MAX_NODE_VISITS);
    while let Some(identity) = nodes.pop() {
        if !budget.claim() {
            return fold(hash, SENTINEL);
        }
        let object = identity as *mut u8;
        let geometry = unsafe { virtual_cast(object, NI_OBJECT_IS_GEOMETRY_SLOT) };
        if !geometry.is_null() {
            hash = fold(hash, geometry as u64);
            let transform = unsafe {
                read_unaligned::<[f32; 13]>(
                    geometry
                        .add(NativeLayout::NI_AV_OBJECT_WORLD_TRANSFORM)
                        .cast(),
                )
            };
            for value in transform {
                hash = fold_bits(hash, value.to_bits());
            }
            let skin = unsafe { read::<*mut u8>(geometry, NativeLayout::NI_GEOMETRY_SKIN) };
            if !skin.is_null() {
                hash = fold(hash, skin as u64);
                let bones =
                    unsafe { read::<*mut *mut u8>(skin, NativeLayout::NI_SKIN_BONE_OBJECTS) };
                let count = unsafe { read::<u32>(skin, NativeLayout::NI_SKIN_BONES) }
                    .min(MAX_FINGERPRINT_BONES);
                hash = fold_bits(hash, count);
                if !bones.is_null() {
                    for index in 0..count as usize {
                        let bone = unsafe { read_unaligned(bones.add(index)) };
                        if bone.is_null() {
                            hash = fold(hash, 0);
                            continue;
                        }
                        let bone_transform = unsafe {
                            read_unaligned::<[f32; 13]>(
                                bone.add(NativeLayout::NI_AV_OBJECT_WORLD_TRANSFORM).cast(),
                            )
                        };
                        for value in bone_transform {
                            hash = fold_bits(hash, value.to_bits());
                        }
                    }
                }
            }
            continue;
        }
        let node = unsafe { virtual_cast(object, NI_OBJECT_IS_NODE_SLOT) };
        if node.is_null() {
            continue;
        }
        let children = unsafe { node.add(NativeLayout::NI_NODE_CHILDREN) };
        let Some(end) = complete_bounded_count(
            unsafe { read::<u16>(children, NI_TARRAY_END) } as usize,
            MAX_NODE_CHILDREN,
        ) else {
            return fold(hash, SENTINEL);
        };
        let data = unsafe { read::<*mut *mut u8>(children, NI_TARRAY_DATA) };
        if data.is_null() {
            continue;
        }
        for index in (0..end).rev() {
            let child = unsafe { read_unaligned(data.add(index)) };
            if !child.is_null() && !push_traversal_node(nodes, child as usize) {
                return fold(hash, SENTINEL);
            }
        }
    }
    hash
}

/// One admitted point caster retained for cross-face amortization.
///
/// Produced once per light by [`collect_point_casters`] after the hierarchy and
/// bound checks, so a face submission can skip re-walking the subtree. Fields
/// are opaque to the caller; it only holds the vector.
struct PointCasterRecord {
    /// Borrowed geometry identity kept as an integer so the record stays `Send`
    /// beside the device resources; it is only dereferenced on the render thread
    /// during the transaction that produced it.
    geometry: usize,
    classification: GeometryClassification,
    world: [[f32; 4]; 4],
    /// Cube faces this exact caster could touch under the same predicate the
    /// per-face traversal applies.
    face_mask: u8,
}

/// One light's ordered caster records and a compact index for each face.
/// Each group of 32 records needs six words. Oversized collections retain
/// the ordinary mask scan for the unindexed suffix without dropping draws.
pub(super) struct PointCasterBatch {
    records: Vec<PointCasterRecord>,
    blocks: Vec<[u32; 6]>,
    coverage: u8,
    // Union over all records, including any unindexed suffix.
    cutouts: u8,
}

impl PointCasterBatch {
    /// Reserve one traversal budget of index storage with the device.
    pub(super) fn new() -> Self {
        // A zero-capacity index routes the complete list to the mask scan.
        let mut blocks = Vec::new();
        let _ = blocks.try_reserve_exact(MAX_NODE_VISITS / 32);
        Self {
            records: Vec::new(),
            blocks,
            coverage: 0,
            cutouts: 0,
        }
    }

    /// Discard the previous collection while retaining the allocations.
    pub(super) fn clear(&mut self) {
        self.records.clear();
        self.blocks.clear();
        self.coverage = 0;
        self.cutouts = 0;
    }

    /// Faces with at least one prepared submission in this collection.
    pub(super) fn coverage(&self) -> u8 {
        self.coverage
    }

    fn push(&mut self, record: PointCasterRecord) {
        let index = self.records.len();
        let mut faces = record.face_mask;
        self.coverage |= faces;
        if record.classification.alpha {
            self.cutouts |= faces;
        }
        if index < MAX_NODE_VISITS && index / 32 < self.blocks.capacity() {
            if index.is_multiple_of(32) {
                self.blocks.push([0; 6]);
            }
            let block = &mut self.blocks[index / 32];
            while faces != 0 {
                block[faces.trailing_zeros() as usize] |= 1 << (index % 32);
                faces &= faces - 1;
            }
        }
        self.records.push(record);
    }

    /// Visit in original traversal order. Every set bit was inserted with
    /// its record. The last partial block has no bits beyond the slice.
    fn for_face(&self, face: usize) -> impl Iterator<Item = &PointCasterRecord> {
        let records = self.records.as_slice();
        let indexed = self
            .blocks
            .iter()
            .enumerate()
            .flat_map(move |(group, block)| {
                let mut bits = block[face];
                std::iter::from_fn(move || {
                    if bits == 0 {
                        return None;
                    }
                    let offset = bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    Some(&records[group * 32 + offset])
                })
            });
        let tail = (self.blocks.len() * 32).min(records.len());
        indexed.chain(
            records[tail..]
                .iter()
                .filter(move |record| record.face_mask & (1 << face) != 0),
        )
    }
}

/// Resolve a geometry's classification and world matrix without submitting it.
///
/// # Safety
///
/// `geometry` and its engine chain must belong to the active transaction.
unsafe fn prepare_geometry(
    context: DrawContext<'_>,
    geometry: *mut u8,
    scratch: &mut TraversalScratch,
) -> Direct3DResult<Option<(GeometryClassification, [[f32; 4]; 4])>> {
    if geometry.is_null() {
        return Ok(None);
    }
    // Retained static work rejects skins from non-actor roots. Actor-root work
    // admits both rigid equipment and skins; root admission, rather than the
    // skin pointer, owns that presentation family.
    let skinned = !unsafe { read::<*mut u8>(geometry, NativeLayout::NI_GEOMETRY_SKIN) }.is_null();
    if !context.subset.admits(skinned) {
        return Ok(None);
    }
    let Some(classification) = (unsafe { scratch.caster_classification(context, geometry) })?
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
    Ok(Some((classification, world)))
}

/// Submit one prepared caster into the currently bound point-cube face.
///
/// # Safety
///
/// `geometry`, `classification`, and `world` must come from `prepare_geometry`
/// (or an equivalent bound/classification check) in this transaction.
unsafe fn submit_caster_geometry(
    context: DrawContext<'_>,
    geometry: *mut u8,
    classification: GeometryClassification,
    world: [[f32; 4]; 4],
    scratch: &mut TraversalScratch,
) -> Direct3DResult<()> {
    let mut geometry_data = [classification.geometry_kind, 0.0, 0.0, 0.0];
    if let Some(radius) = context.cube_radius {
        geometry_data[2] = radius;
        // A retained-projection actor pass samples the immutable static cube
        // in s1 and publishes the nearer radial depth. A direct moved-source
        // rebuild instead shares hardware depth with its preceding static
        // pass and must not sample the old backing cube.
        geometry_data[3] = if context.subset.merges_static_depth() {
            1.0
        } else {
            0.0
        };
    }

    if classification.alpha {
        // A missing cutout texture cannot be approximated by a solid caster:
        // that turns fences and foliage into large opaque blocks. Skip the
        // geometry when its engine texture chain is incomplete.
        let Some(texture) = (unsafe { diffuse_texture(geometry, classification.speedtree) }) else {
            return Ok(());
        };
        geometry_data[1] = 1.0;
        unsafe { context.device.set_raw_base_texture(0, texture.cast())? };
        configure_alpha_sampler(context.device)?;
    }

    // The native bone helper consumes CPU transforms, not c0. Skinned
    // submission publishes its actual skin/world c0 after that helper below.
    if !classification.skinned {
        context.device.set_vertex_shader_constant_f(0, &world)?;
    }
    // The rigid vertex program compiles out c8 entirely. All other
    // programs retain the original per-caster register contract.
    if context.subset != CasterSubset::Static || context.programs.point_specializations.is_none() {
        context
            .device
            .set_vertex_shader_constant_f(8, &[geometry_data])?;
    }
    context
        .device
        .set_pixel_shader_constant_f(0, &[geometry_data])?;
    if context.cube_radius.is_none() {
        // Directional cascades inherit the native material's handedness-mapped
        // cull mode per geometry. Cube faces already own D3DCULL_NONE from the
        // face baseline (`configure_generation_state`), so re-setting it for
        // every cube geometry only repeated a redundant render-state call.
        unsafe { set_geometry_cull_mode(context.device, context.renderer.cast(), geometry)? };
    }

    if classification.skinned {
        return unsafe { scratch.draw_skinned(context, geometry, world) };
    }
    if classification.speedtree {
        unsafe { upload_speedtree_constants(context, geometry)? };
    } else if classification.terrain_lod {
        unsafe { upload_terrain_constants(context, geometry, world)? };
    }

    let model = unsafe { read::<*mut u8>(geometry, NativeLayout::NI_GEOMETRY_DATA) };
    let buffer = unsafe { read::<*mut u8>(model, NativeLayout::NI_GEOMETRY_DATA_BUFFER) };
    if !unsafe { bind_geometry_buffer(context.device, buffer)? } {
        return Ok(());
    }
    let dirty = unsafe { read::<u16>(model, NativeLayout::NI_GEOMETRY_DATA_DIRTY_FLAGS) };
    let strips = !unsafe { virtual_cast(geometry, NI_OBJECT_IS_TRI_STRIPS_SLOT) }.is_null();
    let submitted = unsafe {
        crate::geometry_dispatch::submit_shadow_geometry(context.renderer, geometry.cast(), strips)
    };
    unsafe { write::<u16>(model, NativeLayout::NI_GEOMETRY_DATA_DIRTY_FLAGS, dirty) };
    // A missing resident trampoline is a route failure, not an asset
    // compatibility decision. Keep it transactional so OMV never claims a
    // complete map without executing the proven native submission helper.
    submitted.then_some(()).ok_or_else(direct3d_failure)
}

unsafe fn draw_geometry(
    context: DrawContext<'_>,
    geometry: *mut u8,
    scratch: &mut TraversalScratch,
) -> Direct3DResult<()> {
    let Some((classification, world)) = (unsafe { prepare_geometry(context, geometry, scratch)? })
    else {
        return Ok(());
    };
    unsafe { submit_caster_geometry(context, geometry, classification, world, scratch) }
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
    leaf: bool,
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
    if leaf {
        point_leaf_faces(bound, center, inherited)
    } else {
        // Ancestor masks own traversal budget, even for invisible siblings.
        let offset = std::array::from_fn(|axis| bound.center[axis] - center[axis]);
        cube_face_mask(offset, bound.radius) & inherited
    }
}

/// Trim diagonal misses from geometry crossing several cube face planes.
/// A visible point satisfies |a| + |b| <= 2 * forward. Each of the four
/// signed sums has normal length sqrt(6). Their sphere support therefore
/// rejects corner misses that pass both independent side-plane tests.
pub(super) fn point_leaf_faces(bound: Sphere, light: [f32; 3], inherited: u8) -> u8 {
    let offset = std::array::from_fn(|i| bound.center[i] - light[i]);
    let faces = cube_face_mask(offset, bound.radius);
    let requested = faces & inherited;
    if requested == 0 || faces.is_power_of_two() {
        return requested;
    }
    let [x, y, z] = offset;
    let [a, b, c] = offset.map(f32::abs);
    // Include the pre-cancellation terms of the camera-relative clip
    // products, the cube projection scale and the summed plane evaluation.
    let magnitude = light[0].abs() + light[1].abs() + light[2].abs() + a + b + c + bound.radius;
    let extent = 6.0_f32.sqrt() * bound.radius + magnitude * (32. * f32::EPSILON);
    if !extent.is_finite() {
        return requested;
    }
    let pair = |forward: f32, sides: f32| {
        u8::from(sides - 2. * forward <= extent) | (u8::from(sides + 2. * forward <= extent) << 1)
    };
    requested & (pair(x, b + c) | (pair(y, a + c) << 2) | (pair(-z, a + b) << 4))
}

/// Face mask of the multibound owned by `object`, or every cube face when it
/// owns none, matching `point_multibound_sphere_within` as a disjunction over the
/// six faces.
///
/// Ownership is resolved through the engine's multibound-node virtual before the
/// `BS_MULTIBOUND` field is read. That field holds a `BSMultiBound` pointer only
/// on a node the virtual confirms; on every other node it is an unrelated value,
/// and treating that value as a bound pointer faults. Absent/invalid shapes admit
/// every face.
fn multibound_face_mask(
    scratch: &mut TraversalScratch,
    object: *mut u8,
    camera_translation: [f32; 3],
    cube_center: Option<[f32; 3]>,
    cube_radius: Option<f32>,
) -> u8 {
    let all = super::contract::ALL_CUBE_FACES;
    if unsafe { scratch.caster_virtual_cast(object, NI_OBJECT_IS_MULTIBOUND_NODE_SLOT) }.is_null() {
        return all;
    }
    let multibound = unsafe { read::<*mut u8>(object, BS_MULTIBOUND) };
    if multibound.is_null() {
        return all;
    }
    let shape = unsafe { read::<*mut u8>(multibound, BS_MULTIBOUND_SHAPE) };
    if shape.is_null() {
        return all;
    }
    let Some(function) = (unsafe { virtual_function(shape, MULTIBOUND_SHAPE_GET_BOUND_SLOT) })
    else {
        return all;
    };
    let get_bound: GetMultiBound = unsafe { transmute(function) };
    let mut bound = NativeBound {
        center: [0.0; 3],
        radius: 0.0,
    };
    unsafe { get_bound(shape, &mut bound) };
    let sphere = Sphere {
        center: std::array::from_fn(|index| bound.center[index] - camera_translation[index]),
        radius: bound.radius,
    };
    if !sphere.center.into_iter().all(f32::is_finite)
        || !sphere.radius.is_finite()
        || sphere.radius < 0.0
    {
        return all;
    }
    let (Some(center), Some(radius)) = (cube_center, cube_radius) else {
        return all;
    };
    if !sphere_intersects_point_light(sphere.center, sphere.radius, center, radius) {
        return 0;
    }
    let center_from_light = std::array::from_fn(|axis| sphere.center[axis] - center[axis]);
    cube_face_mask(center_from_light, sphere.radius)
}

/// Collect point casters under one root for cross-face reuse.
/// Only requested faces consume records. Scissors further narrow the leaf
/// masks on faces with a scoped static refresh.
///
/// # Safety
///
/// `root` and its hierarchy must belong to the active transaction.
/// Each supplied scissor must match the rectangle and projection that will be
/// used when submitting that face.
#[allow(clippy::too_many_arguments)]
pub(super) unsafe fn collect_point_casters(
    device: &Device9Ref<'_>,
    programs: &GenerationPrograms,
    renderer: *mut c_void,
    camera_translation: [f32; 3],
    first_person_root: *mut u8,
    light_position: [f32; 3],
    radius: f32,
    minimum_radius: f32,
    root: *mut u8,
    is_land: bool,
    is_lod: bool,
    subset: CasterSubset,
    scratch: &mut TraversalScratch,
    out: &mut PointCasterBatch,
    requested_faces: u8,
    scissors: Option<&[Option<PointFaceScissor>; 6]>,
) -> Direct3DResult<()> {
    let context = DrawContext {
        device,
        programs,
        renderer,
        projection: None,
        camera_translation,
        first_person_root,
        cube_center: Some(light_position),
        cube_radius: Some(radius),
        cube_face: None,
        is_land,
        is_lod,
        minimum_radius,
        subset,
        actor_overlay: false,
    };
    unsafe { scratch.collect_point_subtree(context, root, out, requested_faces, scissors) }
}

/// Submit the collected records whose mask covers `face`.
///
/// # Safety
///
/// Every record must come from `collect_point_casters` in this transaction, and
/// the face's target, depth, viewport and any backing sampler must be bound.
#[allow(clippy::too_many_arguments)]
pub(super) unsafe fn submit_point_casters(
    device: &Device9Ref<'_>,
    programs: &GenerationPrograms,
    renderer: *mut c_void,
    camera_translation: [f32; 3],
    first_person_root: *mut u8,
    light_position: [f32; 3],
    radius: f32,
    face: usize,
    subset: CasterSubset,
    scratch: &mut TraversalScratch,
    records: &PointCasterBatch,
    world_to_shadow: [[f32; 4]; 4],
) -> Direct3DResult<()> {
    configure_generation_state(device)?;
    let [x, y, z] = light_position;
    begin_point_face(
        device,
        programs,
        world_to_shadow,
        [x, y, z, radius],
        subset,
        records.cutouts & (1 << face) != 0,
    )?;
    let context = DrawContext {
        device,
        programs,
        renderer,
        projection: None,
        camera_translation,
        first_person_root,
        cube_center: Some(light_position),
        cube_radius: Some(radius),
        cube_face: Some(face),
        is_land: false,
        is_lod: false,
        minimum_radius: CasterPolicy::quality_default().minimum_radius,
        subset,
        actor_overlay: false,
    };
    for record in records.for_face(face) {
        unsafe {
            submit_caster_geometry(
                context,
                record.geometry as *mut u8,
                record.classification,
                record.world,
                scratch,
            )?
        };
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct GeometryClassification {
    geometry_kind: f32,
    alpha: bool,
    skinned: bool,
    speedtree: bool,
    terrain_lod: bool,
}

unsafe fn classify_geometry(
    context: DrawContext<'_>,
    geometry: *mut u8,
) -> Direct3DResult<Option<GeometryClassification>> {
    if geometry.is_null()
        || unsafe { read::<*mut u8>(geometry, NativeLayout::NI_GEOMETRY_SHADER) }.is_null()
        || unsafe { faded_by_parent(geometry) }
    {
        return Ok(None);
    }
    let model = unsafe { read::<*mut u8>(geometry, NativeLayout::NI_GEOMETRY_DATA) };
    if model.is_null() {
        return Ok(None);
    }
    let shade = unsafe { read::<*mut u8>(geometry, NativeLayout::NI_PROPERTY_SHADE) };
    if shade.is_null() {
        return Ok(None);
    }
    let shader_type = unsafe { read::<u32>(shade, SHADE_TYPE) };
    let shader_definition = unsafe { read::<u32>(shade, SHADER_DEFINITION_INDEX) };
    let shader_flags = unsafe { read::<u32>(shade, SHADER_FLAGS_1) };
    let first_person = unsafe { read::<u16>(shade, SHADE_FLAGS) } & SHADE_FIRST_PERSON != 0;
    let material = unsafe { read::<*mut u8>(geometry, NativeLayout::NI_PROPERTY_MATERIAL) };
    let material_alpha = if material.is_null() {
        1.0
    } else {
        unsafe { read::<f32>(material, NativeLayout::NI_MATERIAL_ALPHA) }
    };
    if !material_alpha.is_finite() || material_alpha < 0.05 {
        return Ok(None);
    }
    let Some(bound) = (unsafe { object_bound(geometry, context.camera_translation) }) else {
        return Ok(None);
    };
    let admission = CasterAdmission {
        form_casts_shadows: true,
        app_culled: false,
        refraction: shader_flags & SHADER_REFRACTION != 0,
        fire_refraction: shader_flags & SHADER_FIRE_REFRACTION != 0,
        // BB4080 sets definition 0x10 without setting either decal flag.
        // Dedicated GDECALS uses skinning, so exclude it before skinned
        // priority can bypass the ordinary lighting-property filter.
        decal: shader_flags & SHADER_DECAL != 0 || shader_definition == GEOMETRY_DECAL_SHADER,
        dynamic_decal: shader_flags & SHADER_DYNAMIC_DECAL != 0,
        // Parent fade nodes own the 0.75 admission threshold. Material alpha
        // instead follows NVR's much smaller 0.05 rejection threshold so a
        // translucent alpha-tested leaf still contributes its cutout shape.
        fade_alpha: 1.0,
        bound_radius: bound.radius,
        within_frustum: true,
        within_multibound: true,
    };
    let Some(policy) = CasterPolicy::quality_default().with_minimum_radius(context.minimum_radius)
    else {
        return Ok(None);
    };
    let under_first_person_root =
        unsafe { object_is_beneath_root(geometry, context.first_person_root) }?;
    if first_person_caster_is_excluded(first_person, under_first_person_root)
        || policy.admit(admission).is_err()
    {
        return Ok(None);
    }

    let skin = unsafe { read::<*mut u8>(geometry, NativeLayout::NI_GEOMETRY_SKIN) };
    let skinned = !skin.is_null();
    if !skinned {
        let buffer = unsafe { read::<*mut u8>(model, NativeLayout::NI_GEOMETRY_DATA_BUFFER) };
        if buffer.is_null() || unsafe { read::<u32>(buffer, GEOMETRY_BUFFER_VERTEX_COUNT) } == 0 {
            return Ok(None);
        }
    }
    // NVR's cube vertex shader stores the point-light position in c63, then
    // its SpeedTree path overwrites c63-c139. That silently generates invalid
    // radial depth. Point maps therefore reject that unsupported route while
    // directional cascades retain the complete SpeedTree caster path.
    if context.cube_radius.is_some() && shader_type == 6 {
        return Ok(None);
    }
    let speedtree = !skinned && shader_type == 6;
    let lighting = is_lighting_shader_definition(shader_definition);
    let terrain_lod = !skinned
        && !speedtree
        && lighting
        && context.is_land
        && context.is_lod
        && unsafe { read::<u32>(shade, SHADER_FLAGS_2) } & SHADER_LOD_LANDSCAPE != 0;
    // NVR's pass order is semantic. Skinned actors and SpeedTree leaves claim
    // geometry before the ordinary lighting-property test. Applying that test
    // first drops HairShader actor partitions and produces incomplete bodies.
    if !skinned && !speedtree && !lighting {
        return Ok(None);
    }
    let alpha_property = unsafe { read::<*mut u8>(geometry, NativeLayout::NI_PROPERTY_ALPHA) };
    let alpha_mode = if alpha_property.is_null() {
        AlphaCasterMode::Opaque
    } else {
        let flags = unsafe { read::<u16>(alpha_property, ALPHA_FLAGS) };
        alpha_caster_mode(flags & ALPHA_BLEND != 0, flags & ALPHA_TEST != 0)
    };
    // Skinned and terrain passes precede NVR's alpha pass. SpeedTree leaves
    // always use their tree-model diffuse alpha, independent of NiAlphaProperty.
    // Ordinary blend-only geometry is a translucent color contribution, not
    // a binary occluder. In particular, rejecting source-near lamp glow cards
    // prevents their triangles from filling a point-cube face with shallow
    // depth and projecting as a giant square.
    if !skinned && !speedtree && !terrain_lod && alpha_mode == AlphaCasterMode::Translucent {
        return Ok(None);
    }
    let alpha = speedtree || (!skinned && !terrain_lod && alpha_mode == AlphaCasterMode::Cutout);
    Ok(Some(GeometryClassification {
        geometry_kind: if skinned {
            1.0
        } else if speedtree {
            2.0
        } else if terrain_lod {
            3.0
        } else {
            0.0
        },
        alpha,
        skinned,
        speedtree,
        terrain_lod,
    }))
}

/// Check explicit scene-graph ownership without retaining or mutating engine
/// flags. The bound prevents a corrupt parent cycle from stalling the render
/// thread; a valid FNV view-model hierarchy is far shallower than this limit.
unsafe fn object_is_beneath_root(mut object: *mut u8, root: *mut u8) -> Direct3DResult<bool> {
    if root.is_null() {
        return Ok(false);
    }
    let mut budget = TraversalBudget::new(MAX_PARENT_VISITS);
    while budget.claim() {
        if object.is_null() {
            return Ok(false);
        }
        if object == root {
            return Ok(true);
        }
        object = unsafe { read::<*mut u8>(object, NativeLayout::NI_AV_OBJECT_PARENT) };
    }
    // Unknown ancestry is not equivalent to world ownership. Exclude this one
    // caster, but do not turn a mod-provided deep or cyclic attachment into a
    // fatal point-map failure which erases every unrelated local shadow.
    Ok(true)
}

fn is_lighting_shader_definition(shader_definition: u32) -> bool {
    matches!(
        shader_definition,
        SHADOW_LIGHT_SHADER | PARALLAX_SHADER | LIGHTING_30_SHADER
    )
}

/// Require copied constants for every admitted partition before native reuse.
///
/// # Safety
///
/// The arrays/counts must be the validated live skin partition and dismember
/// inputs of draw_skinned, borrowed inside the same native journal. This
/// reads topology only; it never reads a cached native matrix allocation.
unsafe fn copied_skin_partitions_ready(
    scratch: &TraversalScratch,
    calculation: CopiedSkinCalculation,
    partitions: *mut u8,
    count: usize,
    dismember_entries: *mut u8,
    dismember_count: usize,
    dismember_renderable: bool,
) -> bool {
    for index in 0..count {
        let enabled = (!dismember_entries.is_null() && index < dismember_count)
            .then(|| unsafe { read::<u8>(dismember_entries, index * 4) } != 0);
        if !dismember_partition_is_renderable(dismember_renderable, enabled) {
            continue;
        }
        let entry = unsafe { partitions.add(index * NativeLayout::NI_SKIN_PARTITION_ENTRY_SIZE) };
        let bones = unsafe { read::<u16>(entry, PARTITION_BONES) } as usize;
        let buffer = unsafe { read::<*mut u8>(entry, PARTITION_BUFFER) };
        if bones == 0 || !skinned_submission_is_available(false, !buffer.is_null()) {
            continue;
        }
        if !skinned_partition_bones_are_supported(bones)
            || scratch
                .ready_bone_upload_index(calculation.partition_key(entry as usize, bones * 3))
                .is_none()
        {
            return false;
        }
    }
    true
}

/// Upload one validated skin partition's contiguous c9 bone window.
/// Rows retain native partition order and camera rebasing. Caller supplies a
/// nonempty multiple of three rows within the supported 18-bone ABI. D3D
/// failures abort the existing transaction; no allocation or native mutation.
fn upload_skin_bone_rows(device: &Device9Ref<'_>, rows: &[[f32; 4]]) -> Direct3DResult<()> {
    device.set_vertex_shader_constant_f(9, rows)
}

/// Rebase one native 3x4 skin matrix into OMV's captured-camera domain.
///
/// Fallout stores each translation component in the fourth value of the
/// corresponding axis row. The native bone builder has already subtracted
/// `native_camera_translation`; adding the origin delta makes its output
/// equivalent to subtracting `shadow_camera_translation` in the first place.
pub(super) fn rebase_bone_rows(
    mut rows: [[f32; 4]; 3],
    native_camera_translation: [f32; 3],
    shadow_camera_translation: [f32; 3],
) -> Option<[[f32; 4]; 3]> {
    if !rows.iter().flatten().all(|value| value.is_finite())
        || !native_camera_translation.into_iter().all(f32::is_finite)
        || !shadow_camera_translation.into_iter().all(f32::is_finite)
    {
        return None;
    }
    let camera_delta: [f32; 3] = std::array::from_fn(|axis| {
        native_camera_translation[axis] - shadow_camera_translation[axis]
    });
    for axis in 0..3 {
        rows[axis][3] += camera_delta[axis];
    }
    rows.iter()
        .flatten()
        .all(|value| value.is_finite())
        .then_some(rows)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod bone_upload_behavior;

impl TraversalScratch {}
