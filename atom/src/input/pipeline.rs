//! Post-xNVSE sample processing and publication order.
//!
//! One capture assigns a frame identity, publishes the processed device state,
//! and resolves logical actions using the same native sample and event batch.
//! The capture path uses fixed storage, without allocating or blocking.

use core::sync::atomic::{AtomicU32, Ordering};

use super::actions::{ActionFrame, ActionFrameHeader, ActionId, ActionResolver, ActionState};
use super::buffered::KeyboardEventBatch;
use super::controller::{ControllerProcessor, ControllerSettings};
use super::frame::{FrameStore, InputFrame, NativeInputState};

/// Allocation-free processor and coherent publication store.
pub struct InputPipeline {
    next_frame_id: AtomicU32,
    controller: ControllerProcessor,
    actions: ActionResolver,
    store: FrameStore,
}

impl InputPipeline {
    /// Construct a neutral pipeline.
    pub const fn new() -> Self {
        Self {
            next_frame_id: AtomicU32::new(0),
            controller: ControllerProcessor::new(),
            actions: ActionResolver::new(),
            store: FrameStore::new(),
        }
    }

    /// Process and publish one post-xNVSE native sample.
    pub fn capture(
        &self,
        native: NativeInputState,
        controller_settings: ControllerSettings,
    ) -> InputFrame {
        self.capture_with_keyboard_events(native, controller_settings, KeyboardEventBatch::EMPTY)
    }

    /// Process one native sample plus its ordered keyboard event batch.
    pub fn capture_with_keyboard_events(
        &self,
        native: NativeInputState,
        controller_settings: ControllerSettings,
        keyboard_events: KeyboardEventBatch,
    ) -> InputFrame {
        let frame_id = self
            .next_frame_id
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        let controller = self
            .controller
            .process(native.controller_current(), controller_settings);
        let frame = InputFrame::from_native(frame_id, &native, controller);
        self.store.publish(frame);
        let keyboard_events = keyboard_events.with_frame_id(frame_id);
        self.actions
            .resolve_with_keyboard_events(&native, frame, keyboard_events);
        frame
    }

    /// Load one coherent copy of the most recently published frame.
    pub fn latest(&self) -> InputFrame {
        self.store.load()
    }

    /// Load the coherent logical actions resolved from the latest frame.
    pub fn latest_actions(&self) -> ActionFrame {
        self.actions.latest()
    }

    /// Load only coherent action-frame identity and context.
    pub(crate) fn latest_action_header(&self) -> ActionFrameHeader {
        self.actions.latest_header()
    }

    /// Load one action and its header from the same publication.
    pub(crate) fn latest_action(&self, action: ActionId) -> (ActionFrameHeader, ActionState) {
        self.actions.latest_action(action)
    }

    /// Clear controller hysteresis for a neutral handoff.
    pub fn reset_controller_state(&self) {
        self.controller.reset();
    }
}

impl Default for InputPipeline {
    fn default() -> Self {
        Self::new()
    }
}
