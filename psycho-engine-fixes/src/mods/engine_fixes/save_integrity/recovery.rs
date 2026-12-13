//! Preserve the disk image before a later save can rotate away missing content.
//! Only the serialized load owner calls this, while its input is still open.
//! Read locks span comparison and copying. Publish the main file last so an
//! interruption cannot turn a partial pair into a completed generation.

use std::ffi::{CStr, CString};

use anyhow::{Context, Result, anyhow, ensure};
use libpsycho::os::windows::winapi::{
    DurableFile, copy_file_new, delete_file_if_exists, file_exists, get_last_error_code,
    move_file_write_through, open_existing_file_for_flush, set_last_error,
};

use super::super::list_validation::{Access, RegionReader};
use super::{BSFILE_PATH_OFFSET, MAX_ENGINE_PATH, SAVE_FILE_BSFILE_OFFSET, SAVE_MAGIC};

/// Recovery failure must never change the native load decision or LastError.
pub(super) fn preserve_loaded_save(file: usize) {
    let last_error = get_last_error_code();
    let result = loaded_path(file).and_then(|path| {
        preserve(&path).with_context(|| format!("preserve {}", path.to_string_lossy()))
    });
    match result {
        Ok(path) => log::info!(
            "[SAVE] Missing-content recovery copy at {}",
            path.to_string_lossy()
        ),
        Err(error) => log::error!(
            "[SAVE] Recovery copy unavailable, load continues. Back up the original before saving again. {error:#}"
        ),
    }
    set_last_error(last_error);
}

fn loaded_path(file: usize) -> Result<CString> {
    // The caller can only close the load file after this hook at 0x8508F8.
    let mut reader = RegionReader::default();
    ensure!(file != 0, "missing load file");
    let slot = file
        .checked_add(SAVE_FILE_BSFILE_OFFSET)
        .context("invalid load file")?;
    let pointer = reader
        .copy::<4>(slot, Access::Read)
        .map_err(|e| anyhow!("{e}"))?;
    let bsfile = u32::from_le_bytes(pointer) as usize;
    ensure!(bsfile != 0, "missing load stream");
    let address = bsfile
        .checked_add(BSFILE_PATH_OFFSET)
        .context("invalid load stream")?;
    let bytes = reader
        .copy::<MAX_ENGINE_PATH>(address, Access::Read)
        .map_err(|e| anyhow!("{e}"))?;
    Ok(CStr::from_bytes_until_nul(&bytes)?.to_owned())
}

fn append(path: &[u8], suffix: &[u8]) -> Result<CString> {
    ensure!(
        path.len() + suffix.len() < MAX_ENGINE_PATH,
        "recovery path too long"
    );
    Ok(CString::new([path, suffix].concat())?)
}

fn preserve(path: &CStr) -> Result<CString> {
    let bytes = path.to_bytes();
    let stem = bytes
        .len()
        .checked_sub(4)
        .context("missing save extension")?;
    // xNVSE ConvertSaveFileName treats the first ".bak" specially. Decline
    // ambiguous inputs instead of pairing one with a different co-save.
    ensure!(
        bytes[stem..].eq_ignore_ascii_case(b".fos")
            && !bytes.windows(4).any(|part| part == b".bak")
            && !matches!(bytes[..stem].last(), None | Some(b'/' | b'\\')),
        "unsupported save path"
    );
    let side_path = append(&bytes[..stem], b".nvse")?;
    let mut main = DurableFile::open_read_only(path)?;
    let mut magic = [0; SAVE_MAGIC.len()];
    ensure!(
        main.read_prefix(&mut magic)? == magic.len() && &magic == SAVE_MAGIC,
        "invalid save signature"
    );
    let mut side = file_exists(&side_path)?
        .then(|| DurableFile::open_read_only(&side_path))
        .transpose()?;

    if side.is_none() {
        log::warn!("[SAVE] No adjacent .nvse file found, preserving main save only");
    }

    // A deleted generation leaves a gap. Keep looking for an exact match
    // before filling that gap. Never evict an older recovery point.
    let mut vacant = None;
    for number in 1..=32 {
        let suffix = format!(".psycho-{number}");
        let save = append(bytes, suffix.as_bytes())?;
        let cosave = append(side_path.to_bytes(), suffix.as_bytes())?;
        let has_side = file_exists(&cosave)?;
        if !file_exists(&save)? {
            if vacant.is_none() && !has_side {
                let stage = append(save.to_bytes(), b".part")?;
                if !file_exists(&stage)? {
                    vacant = Some((save, cosave, stage));
                }
            }
            continue;
        }
        if has_side != side.is_some()
            || !main.same_contents(&mut DurableFile::open_read_only(&save)?)?
        {
            continue;
        }
        if let Some(source) = &mut side
            && !source.same_contents(&mut DurableFile::open_read_only(&cosave)?)?
        {
            continue;
        }
        return Ok(save);
    }
    let (save, cosave, stage) =
        vacant.context("all 32 recovery generations occupied for this save")?;
    // Reserve this generation before publishing either file. Only remove
    // our own staging copy, never a pre-existing file or an orphaned side.
    copy_file_new(path, &stage)?;
    if let Err(error) = publish(&stage, &save, &cosave, &side_path, side.is_some()) {
        delete_file_if_exists(&stage).context("remove incomplete recovery stage")?;
        return Err(error);
    }
    Ok(save)
}

fn publish(
    stage: &CStr,
    save: &CStr,
    cosave: &CStr,
    side_path: &CStr,
    has_side: bool,
) -> Result<()> {
    open_existing_file_for_flush(stage)?.flush()?;
    if has_side {
        copy_file_new(side_path, cosave)?;
        let copy = open_existing_file_for_flush(cosave)?;
        copy.flush()?;
        // Hold the co-save against replacement through main-file publication.
        move_file_write_through(stage, save)?;
    } else {
        ensure!(!file_exists(side_path)?, "co-save appeared during recovery");
        ensure!(!file_exists(cosave)?, "recovery co-save collision");
        move_file_write_through(stage, save)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
