//! Deterministic third-person ownership epochs.
//!
//! The machine is deliberately independent of native pointers and hooks. A
//! caller first reduces the live engine state to [`OwnershipInput`], then the
//! machine decides whether Atom may write. `Acquire` observes one complete
//! stable native frame without writing; `Release` revokes permission in the
//! first frame that another owner appears.

/// Current owner and locomotion policy for third-person output.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum OwnershipState {
    /// FNV or another provider owns all outputs.
    #[default]
    Native,
    /// Atom is seeding state from one stable native frame and cannot write.
    Acquire,
    /// Atom may emit each enabled capability and uses movement-facing policy.
    Explore,
    /// Atom may emit each enabled capability and uses view-facing policy.
    Combat,
    /// Atom revoked all output and is discarding temporal history.
    Release,
}

impl OwnershipState {
    /// Return whether this epoch permits capability-specific Atom output.
    ///
    /// Individual configuration and native-hook gates remain authoritative;
    /// an owned epoch never implies that every optional output is enabled.
    pub const fn is_owned(self) -> bool {
        matches!(self, Self::Explore | Self::Combat)
    }
}

/// Pointer-free facts used to classify one player update.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnershipInput {
    enabled: bool,
    stable_third_person: bool,
    native_owner: bool,
    world_ready: bool,
    combat: bool,
    cell: u32,
}

impl OwnershipInput {
    /// Construct one ownership sample.
    ///
    /// `native_owner` combines VATS, TFC, menus, disabled controls, furniture,
    /// scripted animation, death/ragdoll, and explicit external ownership.
    /// `cell` is a stable process-local token; zero is never world-ready.
    pub const fn new(
        enabled: bool,
        stable_third_person: bool,
        native_owner: bool,
        world_ready: bool,
        combat: bool,
        cell: u32,
    ) -> Self {
        Self {
            enabled,
            stable_third_person,
            native_owner,
            world_ready,
            combat,
            cell,
        }
    }

    fn eligible(self) -> bool {
        self.enabled
            && self.stable_third_person
            && !self.native_owner
            && self.world_ready
            && self.cell != 0
    }
}

/// Observable result of advancing one ownership sample.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnershipTransition {
    previous: OwnershipState,
    current: OwnershipState,
    epoch: u32,
}

impl OwnershipTransition {
    /// Return the state before this sample.
    pub const fn previous(self) -> OwnershipState {
        self.previous
    }

    /// Return the state selected for this sample.
    pub const fn current(self) -> OwnershipState {
        self.current
    }

    /// Return the wrapping ownership epoch after this sample.
    pub const fn epoch(self) -> u32 {
        self.epoch
    }

    /// Return whether this sample starts a fresh native-state seed.
    pub fn begins_acquire(self) -> bool {
        self.current == OwnershipState::Acquire && self.previous != OwnershipState::Acquire
    }
}

/// Fixed-size ownership classifier with explicit acquire/release frames.
#[derive(Clone, Copy, Debug, Default)]
pub struct OwnershipMachine {
    state: OwnershipState,
    epoch: u32,
    cell: u32,
}

impl OwnershipMachine {
    /// Construct a native-owned machine with no retained world token.
    pub const fn new() -> Self {
        Self {
            state: OwnershipState::Native,
            epoch: 0,
            cell: 0,
        }
    }

    /// Return the current ownership state.
    pub const fn state(self) -> OwnershipState {
        self.state
    }

    /// Return the current wrapping ownership epoch.
    pub const fn epoch(self) -> u32 {
        self.epoch
    }

    /// Advance one complete engine-state sample.
    ///
    /// A cell change while Atom is acquiring or owned enters `Release` in the
    /// same sample. Reacquisition always passes through a new `Acquire` frame,
    /// ensuring old spring, recenter, aim, and facing data cannot be reused.
    pub fn advance(&mut self, input: OwnershipInput) -> OwnershipTransition {
        let previous = self.state;
        let cell_changed = self.cell != 0 && input.cell != 0 && self.cell != input.cell;
        let current = if !input.eligible() || cell_changed {
            match previous {
                OwnershipState::Native | OwnershipState::Release => OwnershipState::Native,
                _ => OwnershipState::Release,
            }
        } else {
            match previous {
                OwnershipState::Native | OwnershipState::Release => OwnershipState::Acquire,
                OwnershipState::Acquire | OwnershipState::Explore | OwnershipState::Combat => {
                    if input.combat {
                        OwnershipState::Combat
                    } else {
                        OwnershipState::Explore
                    }
                }
            }
        };

        let ownership_boundary = matches!(
            (previous.is_owned(), current.is_owned()),
            (false, true) | (true, false)
        ) || (current == OwnershipState::Acquire
            && previous != OwnershipState::Acquire);
        if ownership_boundary {
            self.epoch = self.epoch.wrapping_add(1).max(1);
        }
        self.cell = if input.eligible() { input.cell } else { 0 };
        self.state = current;
        OwnershipTransition {
            previous,
            current,
            epoch: self.epoch,
        }
    }

    /// Adopt a new parent-cell token without an ownership boundary.
    ///
    /// Continuous exterior-grid crossings swap the parent cell while every
    /// owner predicate stays clear. Recording the new token here keeps the
    /// classifier's cell-change comparison from treating the next sample as a
    /// load-scale discontinuity. Ownership, epoch, and state are untouched.
    pub fn adopt_cell(&mut self, cell: u32) {
        if cell != 0 && (self.state.is_owned() || self.state == OwnershipState::Acquire) {
            self.cell = cell;
        }
    }

    /// Revoke ownership and discard the current cell token immediately.
    pub fn force_release(&mut self) -> OwnershipTransition {
        let previous = self.state;
        self.state = if previous == OwnershipState::Native {
            OwnershipState::Native
        } else {
            OwnershipState::Release
        };
        self.cell = 0;
        if previous.is_owned() {
            self.epoch = self.epoch.wrapping_add(1).max(1);
        }
        OwnershipTransition {
            previous,
            current: self.state,
            epoch: self.epoch,
        }
    }
}

/// Maximum interval integrated from a single native frame.
pub(super) const MAX_DT: f32 = 0.1;
const NATIVE_HANDOFF_SETTLE_SECONDS: f32 = 0.15;

/// World-validity gaps shorter than this never release an owned epoch.
///
/// Rough terrain transiently removes the mover, collision owner, controller,
/// or active 3D for isolated frames while nothing observable takes the
/// third-person view. Releasing on the first such frame discarded the whole
/// spatial composition and snapped the camera by the current axial follow
/// delta; the retained-scope machinery already publishes that composition
/// across gap frames, so ownership only needs to survive with it.
pub(super) const WORLD_GAP_RELEASE_SECONDS: f32 = 0.25;

pub(super) fn bounded_delta(dt: f32) -> f32 {
    if dt.is_finite() && dt > 0.0 {
        dt.min(MAX_DT)
    } else {
        0.0
    }
}

/// Consecutive-normal-state gate for returning from a native camera owner.
///
/// FNV's Pip-Boy close path starts its player animation before clearing the UI
/// owner byte, so one nominally normal sample does not prove that presentation
/// has settled. This fixed, allocation-free timer resets on every interrupted
/// sample and admits Atom only after a short continuous gameplay interval.
#[derive(Clone, Copy, Debug, Default)]
pub struct NativeHandoffGuard {
    stable_seconds: f32,
}

impl NativeHandoffGuard {
    /// Construct a handoff that initially leaves camera ownership native.
    pub const fn new() -> Self {
        Self {
            stable_seconds: 0.0,
        }
    }

    /// Discard all accumulated normal-state time.
    pub fn reset(&mut self) {
        self.stable_seconds = 0.0;
    }

    /// Observe one native state and return whether Atom may begin acquisition.
    ///
    /// `normal_state` must already combine every hard owner and world-validity
    /// predicate. Invalid or negative time is fail-native. Zero time preserves
    /// an already-complete handoff but cannot advance an incomplete one.
    pub fn advance(&mut self, normal_state: bool, delta_seconds: f32) -> bool {
        if !normal_state || !delta_seconds.is_finite() || delta_seconds < 0.0 {
            self.reset();
            return false;
        }
        let bounded_delta = if delta_seconds <= MAX_DT {
            delta_seconds
        } else {
            0.0
        };
        self.stable_seconds =
            (self.stable_seconds + bounded_delta).min(NATIVE_HANDOFF_SETTLE_SECONDS);
        self.stable_seconds >= NATIVE_HANDOFF_SETTLE_SECONDS
    }
}

/// Result of one world-validity observation while an epoch is owned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorldGapDecision {
    /// This frame was fully valid; no gap is accumulating.
    Clear,
    /// The frame was invalid but the gap has not outlived its budget; keep
    /// the epoch and publish last-complete spatial output.
    Hold,
    /// The gap outlived [`WORLD_GAP_RELEASE_SECONDS`]; release the epoch.
    ReleasePersisted,
}

/// Persistence gate for world-validity gaps during an owned epoch.
///
/// Genuine visible owners (VATS, menus, TFC, death, external tokens) are
/// decided before this guard runs and release immediately regardless of its
/// state. This guard accumulates only capability-input gaps such as a missing
/// mover, process, collision owner, active 3D, or action frame, or non-finite
/// sampled values.
#[derive(Clone, Copy, Debug, Default)]
pub struct WorldGapGuard {
    held_seconds: f32,
}

impl WorldGapGuard {
    /// Construct a guard with no accumulated gap time.
    pub const fn new() -> Self {
        Self { held_seconds: 0.0 }
    }

    /// Discard all accumulated gap time.
    pub fn reset(&mut self) {
        self.held_seconds = 0.0;
    }

    /// Classify one owned-epoch frame against the world-gap budget.
    ///
    /// `owner_active` short-circuits to a clean state: genuine owners decide
    /// the epoch elsewhere and must never inherit stale accumulation. Time
    /// advances only on fresh input frames so repeated native callers within
    /// one input frame cannot double-count.
    pub fn advance(
        &mut self,
        owned: bool,
        owner_active: bool,
        world_valid: bool,
        delta_seconds: f32,
    ) -> WorldGapDecision {
        if !owned
            || owner_active
            || world_valid
            || !delta_seconds.is_finite()
            || delta_seconds < 0.0
        {
            self.reset();
            return WorldGapDecision::Clear;
        }
        let bounded_delta = bounded_delta(delta_seconds);
        self.held_seconds = (self.held_seconds + bounded_delta).min(WORLD_GAP_RELEASE_SECONDS);
        if self.held_seconds >= WORLD_GAP_RELEASE_SECONDS {
            WorldGapDecision::ReleasePersisted
        } else {
            WorldGapDecision::Hold
        }
    }
}

/// Decision for one observed parent-cell token change.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CellObservation {
    /// The swap is a continuous exterior-grid crossing or equivalent
    /// relocation of the same player under clear ownership; adopt the token
    /// and keep the epoch, springs, and retained composition alive.
    Adopt(u32),
    /// Anything else (load, player swap, owner takeover, zero token): revoke
    /// exactly as before.
    Revoke,
}

/// Decide whether an observed parent-cell change preserves ownership.
///
/// Walking across an exterior grid boundary swaps the player's parent-cell
/// pointer continuously. Revoking on that swap discarded the follow solver
/// mid-stride and snapped the camera at every border crossing, so adoption
/// requires the full continuity contract instead: same player, stable third
/// person, every owner predicate clear, and both tokens non-zero.
pub fn resolve_cell_observation(
    previous_cell: u32,
    observed_cell: u32,
    owned_or_acquiring: bool,
    stable_third_person: bool,
    owner_clear: bool,
    player_unchanged: bool,
) -> CellObservation {
    let different = previous_cell != 0 && observed_cell != 0 && previous_cell != observed_cell;
    if different && owned_or_acquiring && stable_third_person && owner_clear && player_unchanged {
        CellObservation::Adopt(observed_cell)
    } else {
        CellObservation::Revoke
    }
}
