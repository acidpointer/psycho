//! Native SetVolume arithmetic, owned by the voice update setting.
//! Keep manager, predicates, x87 conversion and both buffer calls in place.
//! No stored sound pointer or new work on the mixer thread. The two
//! windows install together at the serialized pre-CRT barrier.

use anyhow::Result;
use libpsycho::os::windows::{
    hook::transaction::ModificationTransaction,
    patch::{CodeSignature, OwnedCodePatch},
};

static SITES: [OwnedCodePatch; 2] = windows(0);

const fn windows(delta: usize) -> [OwnedCodePatch; 2] {
    const ORIGINAL: &[u8; 154] = include_bytes!("volume_original.bin");
    const CODE: &[u8; 154] = include_bytes!("volume.bin");
    let (primary, secondary) = ORIGINAL.split_at(0x39);
    let (first, second) = CODE.split_at(primary.len());
    [
        OwnedCodePatch::new("Primary attenuation", 0xaed805 + delta, primary, first),
        OwnedCodePatch::new("Secondary attenuation", 0xaed85f + delta, secondary, second),
    ]
}

/// Apply both level clamps or leave the existing volume path intact.
pub(super) fn install() -> Result<()> {
    apply(&SITES)
}

/// Report full coverage only when both windows remain in place.
pub(super) fn is_live() -> bool {
    SITES.iter().all(|site| site.is_applied())
}

fn apply(sites: &'static [OwnedCodePatch; 2]) -> Result<()> {
    let delta = sites[0].address().wrapping_sub(0xaed805);
    // Check the native owner, rounded input and scale conversion. No
    // absolute image operands in these signatures or in the replacements.
    for (address, bytes) in [
        (
            0xaed660,
            &[0x55, 0x8b, 0xec, 0x83, 0xec, 0x50, 0x89, 0x4d, 0xe4][..],
        ),
        (0xaed7fd, &[0x8b, 0x55, 0xf8, 0x2b, 0xd1, 0x89, 0x55, 0xf8]),
        (0xaed83e, &[0xd9, 0x45, 0xfc, 0xdc, 0x0d]),
        (0xaed859, &[0xdf, 0x7d, 0xb8, 0xd9, 0x6d, 0xc6]),
        (0xaed989, &[0x8b, 0xe5, 0x5d, 0xc2, 0x04, 0x00]),
    ] {
        CodeSignature::new("Sound volume frame", address + delta, bytes).verify()?;
    }
    for site in sites {
        site.verify()?;
    }
    let mut tx = ModificationTransaction::new();
    for site in sites {
        tx.apply_patch(site)?;
    }
    tx.commit();
    Ok(())
}

#[cfg(test)]
pub(super) fn install_in_image(delta: usize) -> Result<()> {
    apply(Box::leak(Box::new(windows(delta))))
}
