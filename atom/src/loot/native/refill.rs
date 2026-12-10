//! Admit scripted refill stock from a reviewed live activation program.
//!
//! Data providers declare the program and its quest links. A matching live
//! container can use native stock publication regardless of its identity.

use crate::loot::native_memory::{at_word, has_extra, read, word};
use crate::loot::protection::{MAX_REFILL_BYTECODE, RefillProgram, refill_programs};

const EXTRA_SCRIPT: u8 = 0x0D;

/// Check the winning activation program on a respawning container.
pub(super) fn stock_source(reference: &[u8; 0x68], base: &[u8; 0x9C]) -> bool {
    matches_stock(reference, base) == Some(true)
}

fn matches_stock(reference: &[u8; 0x68], base: &[u8; 0x9C]) -> Option<bool> {
    if base[0x98] & 2 == 0 {
        return Some(false);
    }
    let script = at_word(base, 0x6C)? as usize;
    let presence = reference.get(0x4C..0x61)?;
    if has_extra(presence, EXTRA_SCRIPT)
        && attached_script(at_word(reference, 0x48)? as usize)? != script
    {
        return Some(false);
    }
    verified_activation(script)
}

fn attached_script(mut node: usize) -> Option<usize> {
    for _ in 0..168 {
        let header = read::<12>(node, 0)?;
        if header[4] == EXTRA_SCRIPT {
            return Some(word(node, 0x0C)? as usize);
        }
        node = at_word(&header, 8)? as usize;
    }
    None
}

fn verified_activation(script: usize) -> Option<bool> {
    let header = read::<0x4C>(script, 0)?;
    let programs = refill_programs();
    let len = at_word(&header, 0x20)? as usize;
    let link_count = at_word(&header, 0x1C)? as usize;
    let matches_shape = |program: &RefillProgram| {
        program.bytecode_size == len && program.quests.len() == link_count
    };
    if header[4] != 0x11 || !programs.iter().any(matches_shape) {
        return Some(false);
    }
    let mut bytes = [0; MAX_REFILL_BYTECODE];
    let bytes = bytes.get_mut(..len)?;
    libpsycho::os::windows::guarded_memory::read_current_process_memory(
        at_word(&header, 0x30)? as usize,
        bytes,
    )
    .ok()?;
    let fingerprint = bytes.iter().fold(0xCBF2_9CE4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01B3)
    });
    Some(programs.iter().any(|program| {
        matches_shape(program)
            && program.fingerprint == fingerprint
            && matches_quests(script, &program.quests) == Some(true)
    }))
}

fn matches_quests(script: usize, quests: &[u32]) -> Option<bool> {
    let mut node = script.checked_add(0x44)?;
    for &expected in quests {
        let link = read::<8>(node, 0)?;
        let quest = word(at_word(&link, 0)? as usize, 8)? as usize;
        if word(quest, 0x0C)? != expected {
            return Some(false);
        }
        node = at_word(&link, 4)? as usize;
    }
    Some(node == 0)
}
