//! Core-owned engine lifecycle vocabulary.
//!
//! `crate::mods::lifecycle` derives every event from native engine boundaries
//! that this DLL hooks itself, so no core behavior depends on xNVSE or the
//! helper. Subsystems receive events through their `observe_event` routers.
//! Handlers must stay bounded and must not block on engine locks:
//! `WorldFrame` runs once per main-loop frame.

/// One engine lifecycle event, in the order the engine can produce them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EngineEvent {
    /// Emitted once, on the main thread, before the first `WorldFrame`.
    ///
    /// This is the first main-loop frame. When xNVSE is installed, its
    /// `DeferredInit` dispatch has already completed by then, so late plugin
    /// hooks are in place.
    Ready,
    /// A completed main-loop frame on the main thread. `Main::Swap` (render,
    /// UI and the rendering task-thread join) has returned, and the post-swap
    /// world update has not started yet.
    WorldFrame,
    /// A menu rendered and presented outside a world frame, such as a loading
    /// screen. It can run on any thread.
    StandaloneMenuFrame,
    /// The loaded world is about to be replaced (save load) or released
    /// (game reset to the main menu). Emitted on the main thread.
    WorldUnload,
}
