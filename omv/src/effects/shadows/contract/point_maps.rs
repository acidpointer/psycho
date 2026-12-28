//! Plan cube face updates and keep static backing paired with the sampled cube.

use super::*;

/// Map-defining point-light values paired with one cube-map slot.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(in crate::effects::shadows) struct PointMapSignature {
    /// Stable native `NiPointLight*` identity.
    pub(in crate::effects::shadows) identity: usize,
    /// Canonical static reference carrying the light, or zero for a detached source.
    /// This is an equality key only, never a retained engine pointer.
    pub(in crate::effects::shadows) fixture_root: usize,
    /// Absolute world position used when the six faces were rendered.
    pub(in crate::effects::shadows) position: [f32; 3],
    /// Effective finite influence radius used by generation and sampling.
    pub(in crate::effects::shadows) radius: f32,
    /// Order-independent signature of caster identities, transforms, and bounds.
    pub(in crate::effects::shadows) caster_signature: u64,
}

impl PointMapSignature {
    /// Empty signature used for an unowned cube slot.
    pub(in crate::effects::shadows) const EMPTY: Self = Self {
        identity: 0,
        fixture_root: 0,
        position: [0.0; 3],
        radius: 0.0,
        caster_signature: 0,
    };

    fn projection_matches(self, current: Self) -> bool {
        if self.identity == 0
            || self.identity != current.identity
            || self.fixture_root != current.fixture_root
            || !self.position.into_iter().all(f32::is_finite)
            || !current.position.into_iter().all(f32::is_finite)
            || !self.radius.is_finite()
            || !current.radius.is_finite()
        {
            return false;
        }
        self.has_exact_projection(current)
    }

    fn materially_matches(self, current: Self) -> bool {
        self.projection_matches(current)
            && current.caster_signature != u64::MAX
            && self.caster_signature == current.caster_signature
    }

    fn has_exact_projection(self, current: Self) -> bool {
        self.position.map(f32::to_bits) == current.position.map(f32::to_bits)
            && self.radius.to_bits() == current.radius.to_bits()
    }
}

/// Face-local immutable caster identities retained beside post-Deferred maps.
///
/// These signatures describe device-owned immutable pixels and are allocated
/// only with `ShadowResources`. Both resource and logical caches remain behind
/// the released pipeline's boxed owner; its loader-visible wrapper is unchanged.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::effects::shadows) struct PointStaticFaceCache {
    signatures: [[u64; 6]; POINT_LIGHT_CAPACITY],
    root_signatures: [Option<u64>; POINT_LIGHT_CAPACITY],
    // An actor-free face may hold the only current static depth in the sampled
    // cube. Its backup must be seeded before the first animated write.
    sampled_only: [u8; POINT_LIGHT_CAPACITY],
    valid_faces: [u8; POINT_LIGHT_CAPACITY],
}

impl PointStaticFaceCache {
    /// Whether the static pixels in this physical slot share the previous
    /// scene snapshot. Deferred slots may still own an older root epoch.
    pub(in crate::effects::shadows) fn owns_root_epoch(
        &self,
        slot: usize,
        roots: Option<u64>,
    ) -> bool {
        roots.is_some() && self.root_signatures[slot] == roots
    }

    fn dirty_faces(self, slot: usize, current: [u64; 6]) -> u8 {
        (0..6).fold(ALL_CUBE_FACES & !self.valid_faces[slot], |mask, face| {
            mask | (u8::from(self.signatures[slot][face] != current[face]) << face)
        })
    }

    fn publish(&mut self, slot: usize, current: [u64; 6], valid: u8, sampled_only: u8) {
        self.signatures[slot] = current;
        self.valid_faces[slot] = valid;
        self.sampled_only[slot] = sampled_only;
    }
}

/// Transactional cache for the configured six-face point-map capacity.
#[derive(Clone, Copy, Debug)]
pub(in crate::effects::shadows) struct PointMapCache {
    signatures: [PointMapSignature; POINT_LIGHT_CAPACITY],
    /// Faces whose pixels match the retained projection and caster metadata.
    valid_faces: [u8; POINT_LIGHT_CAPACITY],
    // The previous dynamic footprint is retained for one transaction. When a
    // moving actor crosses a cube edge, both its old and new faces must be
    // cleared and regenerated or the abandoned face keeps a ghost silhouette.
    dynamic_faces: [u8; POINT_LIGHT_CAPACITY],
}

impl Default for PointMapCache {
    fn default() -> Self {
        Self {
            signatures: [PointMapSignature::EMPTY; POINT_LIGHT_CAPACITY],
            valid_faces: [0; POINT_LIGHT_CAPACITY],
            dynamic_faces: [0; POINT_LIGHT_CAPACITY],
        }
    }
}

/// Point-map work and metadata which must commit as one D3D transaction.
#[derive(Clone, Copy, Debug)]
pub(in crate::effects::shadows) struct PointMapPlan<const N: usize> {
    /// Face bits regenerated for each cube during this transaction.
    pub(in crate::effects::shadows) render_faces: [u8; N],
    /// Faces whose immutable geometry is resubmitted.
    pub(in crate::effects::shadows) static_faces: [u8; N],
    /// Faces rebuilt directly in the sampled cube from one current projection.
    pub(in crate::effects::shadows) direct_faces: [u8; N],
    /// Sampled faces to preserve in the backup before the first actor merge.
    save_static_faces: [u8; N],
    /// Previously current faces eligible for a single-frame regional refresh.
    pub(in crate::effects::shadows) scoped_static_faces: [u8; N],
    /// Previous sampled faces and their backing both match this projection.
    backed_sampled_faces: [u8; N],
    /// Faces receiving current animated geometry after static restoration.
    pub(in crate::effects::shadows) dynamic_draw_faces: [u8; N],
    /// Map-paired values safe for the consumer to sample.
    pub(in crate::effects::shadows) published: [PointMapSignature; N],
    /// Current nearest-order entry assigned to each stable physical cube.
    source_indices: [u8; N],
    /// Cache state committed only after draw, EndScene, and restoration pass.
    pub(in crate::effects::shadows) next: PointMapCache,
    /// Face-local state committed beside `next` after the same transaction.
    pub(in crate::effects::shadows) next_static_faces: PointStaticFaceCache,
}

/// One ordered operation required to publish a point-cube face.
///
/// A retained-projection dirty face restores immutable depth before merging
/// presentation geometry. A moved projection instead rebuilds both subsets
/// directly in the sampled cube, because copying the old static face would
/// publish a current light beside stale shadow depth.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::effects::shadows) enum PointFaceOperation {
    /// Rebuild the sampled face directly from current static and animated casters.
    RebuildPublished,
    /// Rebuild the retained immutable face before publication.
    RefreshStatic,
    /// Render static geometry directly to the actor-free sampled face.
    RefreshSampledStatic,
    /// Preserve the complete static-only sampled face before adding actors.
    SaveStaticBacking,
    /// Seed the sampled face with the retained immutable depth.
    PublishStatic,
    /// Merge current animated casters by nearest radial depth.
    MergeAnimated,
}

impl<const N: usize> PointMapPlan<N> {
    /// Construct an unassigned work transcript without running cache planning.
    ///
    /// Preparation replaces this value with one complete plan before either
    /// publication or generation consumes it. No slot owns a sampled map.
    pub(in crate::effects::shadows) fn empty() -> Self {
        Self {
            render_faces: [0; N],
            static_faces: [0; N],
            direct_faces: [0; N],
            save_static_faces: [0; N],
            scoped_static_faces: [0; N],
            backed_sampled_faces: [0; N],
            dynamic_draw_faces: [0; N],
            published: [PointMapSignature::EMPTY; N],
            source_indices: [u8::MAX; N],
            next: PointMapCache::default(),
            next_static_faces: PointStaticFaceCache::default(),
        }
    }

    /// Whether the transaction must update at least one physical cube.
    pub(in crate::effects::shadows) fn requires_draw(&self) -> bool {
        self.render_faces.iter().any(|&faces| faces != 0)
    }

    /// Whether this cube has any pending face work.
    pub(in crate::effects::shadows) fn cube_needs_draw(&self, slot: usize) -> bool {
        self.render_faces[slot] != 0
    }

    /// Whether this cube needs direct generation from a new projection.
    pub(in crate::effects::shadows) fn cube_moves(&self, slot: usize) -> bool {
        self.direct_faces[slot] != 0
    }

    /// Faces that consume static caster records, including direct rebuilds.
    pub(in crate::effects::shadows) fn static_caster_faces(&self, slot: usize) -> u8 {
        self.static_faces[slot] | self.direct_faces[slot]
    }

    /// Faces that consume actor records, excluding unchanged actor coverage.
    pub(in crate::effects::shadows) fn animated_caster_faces(&self, slot: usize) -> u8 {
        self.dynamic_draw_faces[slot] & self.render_faces[slot]
    }

    /// Refine the pending publication after collecting all requested actor
    /// leaves. A broad root can touch faces that receive no actor geometry.
    /// Keep the logical pose footprint for future movement and departures.
    pub(in crate::effects::shadows) fn refine_actor_coverage(&mut self, slot: usize, coverage: u8) {
        let empty = self.animated_caster_faces(slot) & !coverage;
        if empty == 0 {
            return;
        }
        if self.cube_moves(slot) {
            if self.published[slot].caster_signature != u64::MAX {
                // Direct generation writes all scenery at the new origin.
                // Recheck these actors once if the light stops, just as a
                // first arrival, without resubmitting the same scenery.
                self.next_static_faces.valid_faces[slot] |= empty;
                self.next_static_faces.sampled_only[slot] |= empty;
                self.next.dynamic_faces[slot] &= !empty;
            }
            return;
        }
        // A sampled-only face has no old silhouette. A complete static
        // refresh overwrites any old silhouette. A partial backing refresh
        // must still restore old pixels outside its changed rectangle.
        let complete = self.static_faces[slot] & !self.scoped_static_faces[slot];
        let keep_sampled = empty & (self.save_static_faces[slot] | complete);
        self.next_static_faces.sampled_only[slot] |= keep_sampled;
        self.save_static_faces[slot] &= !keep_sampled;
    }

    /// Whether generation must visit this face.
    pub(in crate::effects::shadows) fn face_needs_draw(&self, slot: usize, face: usize) -> bool {
        self.render_faces[slot] & (1 << face) != 0
    }

    /// Whether this face refreshes static geometry.
    pub(in crate::effects::shadows) fn face_refreshes_static(
        &self,
        slot: usize,
        face: usize,
    ) -> bool {
        self.static_faces[slot] & (1 << face) != 0
    }

    /// Whether this face can safely limit static redraw to changed geometry.
    pub(in crate::effects::shadows) fn face_can_scope_static_refresh(
        &self,
        slot: usize,
        face: usize,
    ) -> bool {
        self.scoped_static_faces[slot] & (1 << face) != 0
    }

    /// Whether pixels outside the old actor footprint and static refresh
    /// region already contain the backing depth.
    pub(in crate::effects::shadows) fn face_can_reuse_static_pixels(
        &self,
        slot: usize,
        face: usize,
    ) -> bool {
        self.backed_sampled_faces[slot] & (1 << face) != 0
    }

    /// Return the metadata paired with the sampled cube in this slot.
    pub(in crate::effects::shadows) fn published_map(&self, slot: usize) -> PointMapSignature {
        self.published[slot]
    }

    /// Return the current selected-light index owned by one physical cube.
    pub(in crate::effects::shadows) fn source_index(&self, slot: usize) -> Option<usize> {
        let index = *self.source_indices.get(slot)?;
        (index != u8::MAX).then_some(index as usize)
    }

    /// Defer only sources proven invisible to every consumer camera.
    /// Logical slot ownership advances independently of physical validity.
    /// Retained backup signatures and old actor faces stay paired with their
    /// actual pixels; the next visible plan must publish every pending face.
    pub(in crate::effects::shadows) fn defer_unobserved(
        &mut self,
        demanded: [bool; N],
        previous: PointMapCache,
        previous_static: PointStaticFaceCache,
    ) {
        for slot in 0..N.min(POINT_LIGHT_CAPACITY) {
            let Some(source) = self.source_index(slot) else {
                continue;
            };
            if demanded[source] {
                continue;
            }
            let same_projection =
                previous.signatures[slot].projection_matches(self.published[slot]);
            self.next.valid_faces[slot] = if same_projection {
                previous.valid_faces[slot] & !self.render_faces[slot]
            } else {
                0
            };
            self.next.dynamic_faces[slot] = if same_projection {
                previous.dynamic_faces[slot]
            } else {
                0
            };
            self.next_static_faces.signatures[slot] = previous_static.signatures[slot];
            self.next_static_faces.root_signatures[slot] = previous_static.root_signatures[slot];
            self.next_static_faces.valid_faces[slot] = if same_projection {
                previous_static.valid_faces[slot]
            } else {
                0
            };
            self.next_static_faces.sampled_only[slot] = if same_projection {
                previous_static.sampled_only[slot]
            } else {
                0
            };
            self.save_static_faces[slot] = 0;
            self.scoped_static_faces[slot] = 0;
            self.backed_sampled_faces[slot] = 0;
            self.render_faces[slot] = 0;
            self.static_faces[slot] = 0;
            self.direct_faces[slot] = 0;
            self.dynamic_draw_faces[slot] = 0;
        }
    }

    /// Pair actually generated immutable faces with the scanned root epoch.
    pub(in crate::effects::shadows) fn tag_static_roots(&mut self, roots: Option<u64>) {
        for slot in 0..N.min(POINT_LIGHT_CAPACITY) {
            if self.next_static_faces.valid_faces[slot] == ALL_CUBE_FACES {
                self.next_static_faces.root_signatures[slot] = roots;
            }
        }
    }

    /// Whether a logical source owns six current sampled faces.
    pub(in crate::effects::shadows) fn map_is_valid(&self, slot: usize) -> bool {
        self.next.valid_faces.get(slot) == Some(&ALL_CUBE_FACES)
    }

    /// Return the complete ordered update transcript for one physical face.
    ///
    /// Invalid slots/faces and retained faces return an empty transcript. A
    /// dirty face always publishes static depth; dynamic work is an optional
    /// nearest-depth merge after that publication, never an alternative map
    /// owner.
    pub(in crate::effects::shadows) fn face_operations(
        &self,
        slot: usize,
        face: usize,
    ) -> [Option<PointFaceOperation>; 3] {
        if face >= 6 {
            return [None; 3];
        }
        let mask = 1_u8 << face;
        let Some(&render_faces) = self.render_faces.get(slot) else {
            return [None; 3];
        };
        if render_faces & mask == 0 {
            return [None; 3];
        }
        if self.direct_faces[slot] & mask != 0 {
            return [Some(PointFaceOperation::RebuildPublished), None, None];
        }
        let save_static = self.save_static_faces[slot] & mask != 0;
        if self.next_static_faces.sampled_only[slot] & mask != 0 || save_static {
            return [
                (self.static_faces[slot] & mask != 0)
                    .then_some(PointFaceOperation::RefreshSampledStatic),
                save_static.then_some(PointFaceOperation::SaveStaticBacking),
                save_static.then_some(PointFaceOperation::MergeAnimated),
            ];
        }
        [
            (self.static_faces[slot] & mask != 0).then_some(PointFaceOperation::RefreshStatic),
            Some(PointFaceOperation::PublishStatic),
            (self.dynamic_draw_faces[slot] & mask != 0)
                .then_some(PointFaceOperation::MergeAnimated),
        ]
    }
}

impl PointMapCache {
    /// Return stable light identities currently owning physical cube slots.
    pub(in crate::effects::shadows) fn identities(self) -> [usize; POINT_LIGHT_CAPACITY] {
        self.signatures.map(|signature| signature.identity)
    }

    /// Return the retained projection signature for a stable light identity.
    ///
    /// Used only by the opt-in moving-light diagnostic to classify a projection
    /// change as a position or radius change.
    pub(in crate::effects::shadows) fn retained_signature(
        self,
        identity: usize,
    ) -> Option<PointMapSignature> {
        self.signatures
            .iter()
            .copied()
            .find(|signature| signature.identity != 0 && signature.identity == identity)
    }

    /// Reuse face-local caster identities when the complete static root set is
    /// unchanged and this light still samples its retained projection.
    ///
    /// The caller owns the scene-wide root-set comparison. This method closes
    /// the remaining identity/projection boundary: a new, replaced, or
    /// projection-changed light must perform the regional root scan, while a
    /// stable light can reuse the signatures already paired with its physical
    /// cube. Input order is irrelevant because lookup follows native identity.
    pub(in crate::effects::shadows) fn retained_static_signatures(
        self,
        faces: PointStaticFaceCache,
        current: PointMapSignature,
    ) -> Option<(u64, [u64; 6])> {
        self.signatures
            .iter()
            .copied()
            .enumerate()
            .find_map(|(slot, retained)| {
                (retained.projection_matches(current) && faces.valid_faces[slot] == ALL_CUBE_FACES)
                    .then_some((retained.caster_signature, faces.signatures[slot]))
            })
    }

    /// Require the exact root epoch which generated this slot's static faces.
    /// Deferred slots cannot borrow a newer scene-wide root signature.
    pub(in crate::effects::shadows) fn static_roots_match(
        self,
        faces: PointStaticFaceCache,
        current: PointMapSignature,
        roots: Option<u64>,
    ) -> bool {
        roots.is_some()
            && self
                .signatures
                .iter()
                .copied()
                .enumerate()
                .any(|(slot, retained)| {
                    retained.projection_matches(current) && faces.owns_root_epoch(slot, roots)
                })
    }

    /// Bound cube work while retaining complete spatial quality per map.
    ///
    /// New, replaced, or projection-changed lights update all six faces
    /// synchronously. An unchanged static light retains its immutable cube.
    /// Moving actor-owned casters update only cube faces touched by their
    /// current or immediately previous bounds, which removes abandoned
    /// silhouettes at face crossings without paying six traversals for every
    /// affected light.
    pub(in crate::effects::shadows) fn plan<const N: usize>(
        self,
        current: [PointMapSignature; N],
        dynamic_faces: [u8; N],
        count: usize,
    ) -> PointMapPlan<N> {
        self.plan_internal(current, dynamic_faces, dynamic_faces, count, None, true)
    }

    /// Plan point-map work using face-local immutable caster signatures.
    ///
    /// The signature arrays are source-ordered while the retained cache is
    /// physical-slot ordered. Slot reconciliation therefore occurs inside the
    /// same stable identity mapping as map ownership. A static change may
    /// update selected faces only when light position and radius exactly match
    /// the retained projection; otherwise every face is rebuilt so one cube
    /// never mixes projections from two light transforms.
    pub(in crate::effects::shadows) fn plan_with_static_faces<const N: usize>(
        self,
        previous_static_faces: PointStaticFaceCache,
        current: [PointMapSignature; N],
        current_static_faces: [[u64; 6]; N],
        dynamic_faces: [u8; N],
        count: usize,
    ) -> PointMapPlan<N> {
        self.plan_internal(
            current,
            dynamic_faces,
            dynamic_faces,
            count,
            Some((previous_static_faces, current_static_faces)),
            true,
        )
    }

    /// Plan point-map work with an explicit dynamic-coverage delta.
    ///
    /// `dynamic_faces` is the complete current actor footprint and drives which
    /// faces submit actor geometry. `dynamic_dirty_faces` is the subset whose
    /// dynamic content actually changed since the retained publication and
    /// drives `render_faces`. Separating them lets a stationary, unanimated
    /// actor keep its retained faces without re-rendering every frame while a
    /// moved or newly posed actor still refreshes exactly the faces it left or
    /// now covers.
    pub(in crate::effects::shadows) fn plan_with_static_faces_and_delta<const N: usize>(
        self,
        previous_static_faces: PointStaticFaceCache,
        current: [PointMapSignature; N],
        current_static_faces: [[u64; 6]; N],
        dynamic_faces: [u8; N],
        dynamic_dirty_faces: [u8; N],
        count: usize,
    ) -> PointMapPlan<N> {
        self.plan_internal(
            current,
            dynamic_faces,
            dynamic_dirty_faces,
            count,
            Some((previous_static_faces, current_static_faces)),
            false,
        )
    }

    fn plan_internal<const N: usize>(
        self,
        current: [PointMapSignature; N],
        dynamic_faces: [u8; N],
        dynamic_dirty_faces: [u8; N],
        count: usize,
        static_face_signatures: Option<(PointStaticFaceCache, [[u64; 6]; N])>,
        union_previous_dynamic: bool,
    ) -> PointMapPlan<N> {
        let count = count.min(N).min(POINT_LIGHT_CAPACITY);
        let mut next = PointMapCache::default();
        let mut next_static_faces = PointStaticFaceCache::default();
        let mut render_faces = [0; N];
        let mut static_faces = [0; N];
        let mut direct_faces = [0; N];
        let mut save_static_faces = [0; N];
        let mut scoped_static_faces = [0; N];
        let mut backed_sampled_faces = [0; N];
        let mut dynamic_draw_faces = [0; N];
        let mut published = [PointMapSignature::EMPTY; N];
        let mut source_indices = [u8::MAX; N];
        let mut source_claimed = [false; N];

        // Preserve every still-selected identity in its existing physical
        // slot. Camera distance changes may reorder the input array, but they
        // do not alter the cube's contents or ownership.
        for slot in 0..count {
            let identity = self.signatures[slot].identity;
            if identity == 0 {
                continue;
            }
            if let Some(source) =
                current[..count]
                    .iter()
                    .enumerate()
                    .find_map(|(source, signature)| {
                        (!source_claimed[source] && signature.identity == identity)
                            .then_some(source)
                    })
            {
                source_indices[slot] = source as u8;
                source_claimed[source] = true;
            }
        }
        // Fill vacated slots in nearest-first input order. Replacing one light
        // invalidates one cube instead of shifting every later map.
        for source in 0..count {
            if source_claimed[source] || current[source].identity == 0 {
                continue;
            }
            let Some(slot) = source_indices[..count]
                .iter()
                .position(|index| *index == u8::MAX)
            else {
                break;
            };
            source_indices[slot] = source as u8;
            source_claimed[source] = true;
        }

        for slot in 0..count {
            let Some(source) =
                (source_indices[slot] != u8::MAX).then_some(source_indices[slot] as usize)
            else {
                continue;
            };
            let retained = self.signatures[slot];
            let same_identity =
                retained.identity != 0 && retained.identity == current[source].identity;
            let projection_matches = retained.projection_matches(current[source]);
            let materially_matches = if static_face_signatures.is_some() {
                projection_matches
            } else {
                retained.materially_matches(current[source])
            };
            if same_identity && !projection_matches {
                // Movement changes every ray. Reattachment can also change
                // source-shell admission on every face. Reusing
                // or copying any old backing face would pair current native
                // light energy with a previous shadow. Rebuild the sampled
                // cube directly. Actor-free faces then have current static
                // depth in the sampled cube alone. The backing stays invalid.
                render_faces[slot] = ALL_CUBE_FACES;
                direct_faces[slot] = ALL_CUBE_FACES;
                next.signatures[slot] = current[source];
                if let Some((_, faces)) = static_face_signatures
                    && current[source].caster_signature != u64::MAX
                {
                    let actor_free = ALL_CUBE_FACES & !dynamic_faces[source];
                    next_static_faces.publish(slot, faces[source], actor_free, actor_free);
                }
            } else if !materially_matches {
                render_faces[slot] = ALL_CUBE_FACES;
                static_faces[slot] = ALL_CUBE_FACES;
                next.signatures[slot] = current[source];
            } else {
                let previous_dynamic_faces = if union_previous_dynamic {
                    self.dynamic_faces[slot]
                } else {
                    0
                };
                let changed_static_faces = static_face_signatures.map_or(0, |(previous, faces)| {
                    previous.dirty_faces(slot, faces[source])
                });
                render_faces[slot] = (changed_static_faces
                    | previous_dynamic_faces
                    | dynamic_dirty_faces[source]
                    | !self.valid_faces[slot])
                    & ALL_CUBE_FACES;
                static_faces[slot] = changed_static_faces;
                // Retain exact map-defining metadata until a projection
                // change causes this physical cube to be regenerated.
                next.signatures[slot] = retained;
                // Face-local comparisons replace only caster invalidation.
                // Publishing the current aggregate prevents the compatibility
                // identity from remaining stale after all changed faces commit.
                next.signatures[slot].caster_signature = current[source].caster_signature;
            }
            if direct_faces[slot] == 0
                && let Some((previous, faces)) = static_face_signatures
            {
                let (was_sampled_only, old_actors) = if projection_matches {
                    let valid_contents = self.valid_faces[slot] & previous.valid_faces[slot];
                    backed_sampled_faces[slot] = valid_contents & !previous.sampled_only[slot];
                    // Independent local changes can reach all six faces. A
                    // full set may be scoped only over six current surfaces.
                    // Generation also checks the slot's physical root epoch.
                    if static_faces[slot] != ALL_CUBE_FACES || valid_contents == ALL_CUBE_FACES {
                        scoped_static_faces[slot] = static_faces[slot] & valid_contents;
                    }
                    (previous.sampled_only[slot], self.dynamic_faces[slot])
                } else {
                    (0, 0)
                };
                // An actor departure can leave a silhouette outside the static
                // dirty region. Restore that face through its existing backup.
                let static_only_refresh =
                    static_faces[slot] & !(old_actors | dynamic_faces[source]);
                // Pose deltas arrive in selection order. Compare coverage in
                // physical slot order too, so a reorder cannot retain an
                // abandoned silhouette or omit a first actor write.
                render_faces[slot] |= (old_actors ^ dynamic_faces[source]) & ALL_CUBE_FACES;
                // A retained pose may cover a sampled-only face without
                // having written it. Never claim an unexecuted backup.
                let save = was_sampled_only & dynamic_faces[source] & render_faces[slot];
                save_static_faces[slot] = save;
                let sampled_only = (was_sampled_only & !save) | static_only_refresh;
                next_static_faces.publish(slot, faces[source], ALL_CUBE_FACES, sampled_only);
            }
            next.dynamic_faces[slot] = dynamic_faces[source] & ALL_CUBE_FACES;
            dynamic_draw_faces[slot] = next.dynamic_faces[slot];
            next.valid_faces[slot] = ALL_CUBE_FACES;
            published[slot] = next.signatures[slot];
        }
        PointMapPlan {
            render_faces,
            static_faces,
            direct_faces,
            save_static_faces,
            scoped_static_faces,
            backed_sampled_faces,
            dynamic_draw_faces,
            published,
            source_indices,
            next,
            next_static_faces,
        }
    }
}
