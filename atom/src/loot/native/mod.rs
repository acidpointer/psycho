//! Native source adapters, installed only after DeferredInit.
//! Hooks share guarded memory and item classification. The manager keeps
//! the save lifecycle and decisions outside this module.

mod authored;
mod container;
mod fixed;
mod inventory;
mod item;
mod leveled;
mod menu;
mod mine;
mod pickup;
mod refill;
mod report;
mod reset_scope;
mod variety;

const QUEST_OR_PERSISTENT: u32 = 0x0000_0400;
const DELETED: u32 = 0x0000_0020;
const NO_AI_ACQUIRE: u32 = 0x0200_0000;
const PROTECTED_REFERENCE_EXTRAS: [u8; 11] = [
    0x0C, 0x0D, 0x0E, 0x21, 0x2B, 0x37, 0x38, 0x51, 0x52, 0x53, 0x54,
];

/// Check the menu observation capability at a save or load boundary.
pub(super) fn menu_available() -> bool {
    menu::available()
}

/// Install each native path independently on the gameplay thread.
pub(super) fn install() {
    match container::install() {
        Ok(()) => {
            log::info!(target: "LOOT", "Ready to adjust newly rolled loot in containers and placed corpses.")
        }
        Err(error) => {
            log::warn!(target: "LOOT", "ATOM cannot adjust newly rolled loot in containers or placed corpses. {error}");
        }
    }
    match authored::install() {
        Ok(()) => {
            log::info!(target: "LOOT", "Ready to adjust the condition of directly placed gear in inventories.")
        }
        Err(error) => {
            log::warn!(target: "LOOT", "Directly placed gear keeps its original condition. {error}")
        }
    }
    match mine::install() {
        Ok(()) => log::info!(target: "LOOT", "Ready to roll for breakage when a mine is disarmed."),
        Err(error) => log::warn!(target: "LOOT", "ATOM cannot break mines after disarm. {error}"),
    }
    match pickup::install() {
        Ok(()) => {
            log::info!(target: "LOOT", "Director can use verified loose ammo pickups to adjust container ammo.")
        }
        Err(error) => {
            log::warn!(target: "LOOT", "Director cannot track loose ammo pickups. Container ammo uses the base loss rate. {error}")
        }
    }
    match menu::install() {
        Ok(()) => {
            log::info!(target: "LOOT", "Director can track original ammo in ordinary loot menus.")
        }
        Err(error) => {
            log::warn!(target: "LOOT", "Director cannot track ordinary loot menus. {error}")
        }
    }
    fixed::install();
}

/// Start a new observation interval after a load or settings change.
pub(super) fn reset_progress() {
    authored::reset_progress();
    container::reset_progress();
    fixed::reset_progress();
    mine::reset_progress();
    pickup::reset_progress();
    menu::reset_progress();
}

/// Report and clear the interval at the save event outside native processing.
pub(super) fn report_progress() {
    let activity = [
        container::report_progress(),
        authored::report_progress(),
        fixed::report_progress(),
        mine::report_progress(),
        pickup::report_progress(),
        menu::report_progress(),
    ];
    if !activity.contains(&true) {
        log::info!(target: "LOOT", "Save. No loot activity observed since the last report.");
    }
}
