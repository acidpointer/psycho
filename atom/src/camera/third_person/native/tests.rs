use core::ffi::c_void;

use super::{
    NativeRejection, ProcessState, classify_rejection, framing_restoration_value,
    menu_mode_from_fields,
};

#[test]
fn framing_release_restores_only_values_still_owned_by_atom() {
    assert_eq!(framing_restoration_value(240.0, 120.0, 240.0), Some(120.0));
    assert_eq!(
        framing_restoration_value(300.0, 120.0, 240.0),
        None,
        "a newer native or mod owner must not be overwritten",
    );
    assert_eq!(
        framing_restoration_value(-0.0, 10.0, 0.0),
        None,
        "ownership comparison is bit-exact",
    );
}

#[test]
fn menu_ownership_matches_the_native_interface_manager_policy() {
    assert!(!menu_mode_from_fields(0, 0));
    assert!(!menu_mode_from_fields(1, 1));
    assert!(menu_mode_from_fields(1, 0));
    assert!(menu_mode_from_fields(1, 2));
}

#[test]
fn normal_body_state_is_not_mistaken_for_an_active_ragdoll() {
    let pointer = 0x1_0000_usize as *mut c_void;
    let process = ProcessState {
        knocked: 0,
        furniture: 0,
        scripted: false,
        weapon_out: false,
    };
    assert_eq!(
        classify_rejection(
            true,
            pointer,
            pointer,
            pointer,
            pointer,
            pointer,
            false,
            false,
            false,
            false,
            false,
            false,
            Some(process),
            false,
            true,
        ),
        NativeRejection::Accepted,
    );

    assert_eq!(
        classify_rejection(
            true,
            pointer,
            pointer,
            pointer,
            pointer,
            pointer,
            false,
            false,
            false,
            false,
            false,
            false,
            Some(ProcessState {
                knocked: 1,
                ..process
            }),
            false,
            true,
        ),
        NativeRejection::Knocked,
    );
}
