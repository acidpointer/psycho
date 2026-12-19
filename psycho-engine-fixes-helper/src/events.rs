//! xNVSE message routing for the helper's own dashboard.
//!
//! The core DLL sources its engine lifecycle from native hooks and receives
//! nothing from here. Only the helper's log forwarding, the dashboard's late
//! setup, and per-frame drawing follow xNVSE messages.

use libnvse::api::messaging::{NVSEMessage, NVSEMessageType};

use crate::{dashboard, logging};

pub(crate) fn route_message(msg: &NVSEMessage) {
    match msg.get_type() {
        NVSEMessageType::DeferredInit => {
            logging::install();
            dashboard::deferred_init();
        }
        NVSEMessageType::OnFramePresent => dashboard::on_frame_present(),
        _ => {}
    }
}
