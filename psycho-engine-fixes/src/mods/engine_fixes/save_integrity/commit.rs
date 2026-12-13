//! Durable save promotion after the native owner has closed the output file.
//!
//! The physical header uses the save buffer's per-write spacer framing. Every
//! scalar write is followed by `|`. A string is encoded as a `u16` length
//! write and, only when that length is nonzero, a separate payload write.
//! Consequently an empty string has one spacer while a nonempty string has
//! two. One parser primitive owns that framing rule so individual fields
//! cannot accidentally disagree. Commit validation first reads the fixed
//! header lead, derives the exact current-format header length, and then reads
//! that complete bounded envelope from a handle that excludes writers and
//! deletion. This avoids both guessed prefix limits and path-based races while
//! the completed file is being validated.
//!
//! Promotion uses a separately flushed copy of the old final as its rollback
//! image, followed by one same-volume `MoveFileEx` replacement. If a
//! compatibility layer rejects destination replacement while leaving the
//! final intact, promotion falls back to the engine's two
//! vacant-destination rename shape. It does not use `ReplaceFile`: that API
//! adds a metadata-merge/delete transaction which is absent from the engine
//! and fails under the reporter's Proton/MO2 path. `.txn` is always the
//! transient rollback copy; after success it is either deleted or renamed to
//! `.bak`. A later save first restores it if an interrupted promotion left the
//! final name absent.

use super::{
    BSFILE_PATH_OFFSET, FAILURE_DURABLE_FLUSH, FAILURE_STRUCTURE, MAX_ENGINE_PATH, SAVE_MAGIC,
    STRUCTURE_REJECTIONS, latch_save_failure,
};
use anyhow::{Context, anyhow, ensure};
use libpsycho::{
    ffi::fnptr::FnPtr,
    os::windows::{
        memory::validate_memory_range,
        winapi::{
            DurableFile, copy_file_new, delete_file_if_exists, file_exists,
            move_file_replace_write_through, move_file_write_through, open_existing_file_for_flush,
        },
    },
};
use std::{
    ffi::{CStr, CString, c_void},
    mem::size_of,
    ptr,
    sync::atomic::Ordering,
};

const SAVE_BACKUP_SETTING: usize = 0x011D_E2C8;
const SETTING_VALUE_ADDR: usize = 0x0043_D4D0;
type SettingValueFn = unsafe extern "thiscall" fn(*mut c_void) -> *const i32;

const SAVE_HEADER_LEAD_SIZE: usize = SAVE_MAGIC.len() + size_of::<u32>();
const CURRENT_SAVE_VERSION: u32 = 0x30;
const HEADER_U32_FIELD_COUNT: usize = 5;
const HEADER_STRING_FIELD_COUNT: usize = 4;
const FRAMED_U32_SIZE: usize = size_of::<u32>() + 1;
const FRAMED_LANGUAGE_SIZE: usize = 64 + 1;
const MAX_FRAMED_STRING_SIZE: usize = size_of::<u16>() + 1 + u16::MAX as usize + 1;
// Version 0x30 has five framed u32 values, one optional language block, and
// four u16-length strings. This is the exact largest header its reader can
// consume, so it bounds cold-path allocation without rejecting a valid field.
const MAX_CURRENT_SAVE_HEADER_SIZE: usize = HEADER_U32_FIELD_COUNT * FRAMED_U32_SIZE
    + FRAMED_LANGUAGE_SIZE
    + HEADER_STRING_FIELD_COUNT * MAX_FRAMED_STRING_SIZE;

/// Paths captured before native file destruction, used through commit or abort.
pub(super) struct SavePaths {
    pub(super) temp: CString,
    pub(super) final_path: CString,
}

/// Capture both promotion paths while the owner still holds its live BSFile.
///
/// # Safety
/// The non-null BSFile must remain live with a stable initialized path.
pub(super) unsafe fn save_paths(bsfile: *mut c_void) -> anyhow::Result<SavePaths> {
    ensure!(!bsfile.is_null(), "missing BSFile");
    let address = unsafe { (bsfile as *const u8).add(BSFILE_PATH_OFFSET) };
    validate_memory_range(address.cast(), MAX_ENGINE_PATH)?;
    let bytes = unsafe { std::slice::from_raw_parts(address, MAX_ENGINE_PATH) };
    let Some(length) = bytes.iter().position(|byte| *byte == 0) else {
        return Err(anyhow!("BSFile path is not terminated"));
    };
    let temp_bytes = &bytes[..length];
    ensure!(
        temp_bytes.ends_with(b".tmp"),
        "save path does not end in .tmp"
    );
    ensure!(temp_bytes.len() > 4, "empty final save path");

    let temp = CString::new(temp_bytes).context("temporary save path contains NUL")?;
    let final_path = CString::new(&temp_bytes[..temp_bytes.len() - 4])
        .context("final save path contains NUL")?;
    Ok(SavePaths { temp, final_path })
}

struct HeaderCursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> HeaderCursor<'a> {
    fn at(bytes: &'a [u8], position: usize) -> anyhow::Result<Self> {
        ensure!(
            position <= bytes.len(),
            "save header cursor begins beyond captured envelope"
        );
        Ok(Self { bytes, position })
    }

    fn take_unframed(&mut self, length: usize) -> anyhow::Result<&'a [u8]> {
        let end = self
            .position
            .checked_add(length)
            .context("save header offset overflow")?;
        ensure!(end <= self.bytes.len(), "truncated save header");
        let value = &self.bytes[self.position..end];
        self.position = end;
        Ok(value)
    }

    /// Consume one complete low-level read from the physical save buffer.
    ///
    /// `0x00864820` advances over the requested payload and exactly one
    /// trailing spacer for every read operation. Keeping both actions in this
    /// primitive prevents scalar, block, and string parsing from acquiring
    /// subtly different framing rules.
    fn framed(&mut self, length: usize, field: &'static str) -> anyhow::Result<&'a [u8]> {
        let payload_offset = self.position;
        let value = self
            .take_unframed(length)
            .with_context(|| format!("read {field} payload at offset {payload_offset}"))?;
        let offset = self.position;
        let found = self
            .take_unframed(1)
            .with_context(|| format!("read separator after {field} at offset {offset}"))?[0];
        ensure!(
            found == b'|',
            "save header separator mismatch after {field} at offset {offset}: expected 0x7C, found 0x{found:02X}"
        );
        Ok(value)
    }

    fn framed_u16(&mut self, field: &'static str) -> anyhow::Result<u16> {
        let bytes: [u8; 2] = self
            .framed(size_of::<u16>(), field)?
            .try_into()
            .expect("fixed-size read");
        Ok(u16::from_le_bytes(bytes))
    }

    fn framed_u32(&mut self, field: &'static str) -> anyhow::Result<u32> {
        let bytes: [u8; 4] = self
            .framed(size_of::<u32>(), field)?
            .try_into()
            .expect("fixed-size read");
        Ok(u32::from_le_bytes(bytes))
    }

    fn spacer_follows(&self, length: usize, field: &'static str) -> anyhow::Result<bool> {
        let offset = self
            .position
            .checked_add(length)
            .context("save header lookahead overflow")?;
        let found = self
            .bytes
            .get(offset)
            .with_context(|| format!("truncated save header while locating {field} separator"))?;
        Ok(*found == b'|')
    }

    /// Consume one string using the engine's compound buffer encoding.
    ///
    /// The length and payload are separate buffered writes, and each performed
    /// write owns one trailing spacer. Both `0x00865E70` (writer) and
    /// `0x008649A0` (reader) skip the payload operation when the encoded length
    /// is zero, so an empty string must not consume a second spacer.
    fn string(&mut self, field: &'static str) -> anyhow::Result<()> {
        let length = usize::from(self.framed_u16(field)?);
        if length == 0 {
            return Ok(());
        }
        self.framed(length, field)?;
        Ok(())
    }
}

fn current_save_header_end(prefix: &[u8], file_length: u64) -> anyhow::Result<usize> {
    ensure!(
        prefix.len() >= SAVE_HEADER_LEAD_SIZE,
        "truncated save header lead"
    );
    ensure!(
        &prefix[..SAVE_MAGIC.len()] == SAVE_MAGIC,
        "invalid save magic"
    );
    let header_size = u32::from_le_bytes(
        prefix[SAVE_MAGIC.len()..SAVE_HEADER_LEAD_SIZE]
            .try_into()
            .expect("fixed-size header lead"),
    ) as usize;
    ensure!(
        header_size <= MAX_CURRENT_SAVE_HEADER_SIZE,
        "save header length {header_size} exceeds current-format maximum {MAX_CURRENT_SAVE_HEADER_SIZE}"
    );
    let header_end = SAVE_HEADER_LEAD_SIZE
        .checked_add(header_size)
        .context("save header end overflow")?;
    ensure!(
        header_end as u64 <= file_length,
        "save header extends beyond physical file"
    );
    Ok(header_end)
}

fn validate_save_envelope(header: &[u8], file_length: u64) -> anyhow::Result<()> {
    let header_end = current_save_header_end(header, file_length)?;
    ensure!(
        header_end <= header.len(),
        "save header exceeds captured envelope"
    );
    // Do not let malformed length-prefixed fields consume screenshot bytes
    // merely because the captured prefix extends beyond the encoded header.
    let mut cursor = HeaderCursor::at(&header[..header_end], SAVE_HEADER_LEAD_SIZE)?;

    ensure!(
        cursor.framed_u32("format version")? == CURRENT_SAVE_VERSION,
        "unexpected save format version"
    );

    // FalloutNV.exe's two physical-file readers at 0x0084D8C0 and 0x0084DAB0
    // use this exact version-0x30 discriminator. If the next u32 is followed by
    // a separator, it is screenshot width and the optional 64-byte language
    // block is absent; otherwise the readers consume that block and one more
    // separator first. The omitted form defaults to ENGLISH. Mirror the
    // accepting reader contract rather than assuming every compatible writer
    // emits the language block.
    if !cursor.spacer_follows(size_of::<u32>(), "screenshot width")? {
        cursor.framed(64, "language block")?;
    }

    let width = cursor.framed_u32("screenshot width")?;
    let height = cursor.framed_u32("screenshot height")?;
    cursor.framed_u32("save index")?;
    cursor.string("player name")?;
    cursor.string("player karma")?;
    cursor.framed_u32("player level")?;
    cursor.string("player location")?;
    cursor.string("play time")?;

    ensure!(
        cursor.position == header_end,
        "save header size does not match encoded fields"
    );
    ensure!(
        width != 0 && height != 0,
        "empty save screenshot dimensions"
    );
    // The physical reader multiplies these u32 values in 32-bit registers
    // before advancing over the RGB image (0x0084DA34-0x0084DA45). Reject
    // arithmetic that would wrap the consumer to an earlier body boundary.
    // There is intentionally no policy-sized cap: high-resolution screenshots
    // are valid when their exact 32-bit size fits inside the physical file.
    let screenshot_size = width
        .checked_mul(height)
        .and_then(|pixels| pixels.checked_mul(3))
        .context("save screenshot size overflow")?;
    let body_start = u64::try_from(header_end)
        .context("save header position overflow")?
        .checked_add(u64::from(screenshot_size))
        .context("save body position overflow")?;
    ensure!(
        file_length > body_start,
        "save ends before its changed-record body"
    );
    Ok(())
}

fn read_completed_save_envelope(
    temp: &mut DurableFile,
    file_length: u64,
) -> anyhow::Result<Vec<u8>> {
    let mut lead = [0; SAVE_HEADER_LEAD_SIZE];
    let lead_length = temp
        .read_prefix(&mut lead)
        .context("read temporary save header lead")?;
    ensure!(
        lead_length == lead.len(),
        "truncated save header lead: read {lead_length} of {} bytes",
        lead.len()
    );

    let header_end = current_save_header_end(&lead, file_length)?;
    let mut envelope = vec![0; header_end];
    let envelope_length = temp
        .read_prefix(&mut envelope)
        .context("read complete temporary save header")?;
    ensure!(
        envelope_length == envelope.len(),
        "truncated save header: read {envelope_length} of {} bytes",
        envelope.len()
    );
    Ok(envelope)
}

/// Recover interrupted promotion, validate and flush the closed temporary
/// file, then promote it with the engine's configured backup policy.
pub(super) fn commit_save(paths: &SavePaths) -> anyhow::Result<()> {
    let backup_count = save_backup_count(paths.final_path.as_bytes().len());
    let transaction_backup = transaction_backup_path(&paths.final_path);

    // A process can stop after replacement starts but before the transient
    // rollback copy is cleaned up. Recover a missing final before validating
    // the next temporary file: even a malformed new save must not prevent
    // restoration of the previously flushed good save.
    //
    // A maximum-length first-save path may have no room for ".txn". No prior
    // rollback copy can exist in that case, and promotion does not need one
    // until a final exists, so defer that path-length error to preparation.
    if let Ok(recovery) = transaction_backup.as_deref() {
        let mut filesystem = WindowsSavePromotionFileSystem;
        reconcile_transaction_recovery(&mut filesystem, &paths.final_path, recovery)?;
    }

    {
        let mut temp =
            open_existing_file_for_flush(&paths.temp).context("open completed temporary save")?;
        let file_length = temp.len().context("read temporary save length")?;
        let validation = (|| {
            ensure!(file_length != 0, "temporary save is empty");
            let envelope = read_completed_save_envelope(&mut temp, file_length)?;
            validate_save_envelope(&envelope, file_length)
        })();
        if let Err(error) = validation {
            STRUCTURE_REJECTIONS.fetch_add(1, Ordering::Relaxed);
            latch_save_failure(FAILURE_STRUCTURE);
            return Err(error).context("validate completed save envelope");
        }
        temp.flush().map_err(|error| {
            latch_save_failure(FAILURE_DURABLE_FLUSH);
            anyhow!(error)
        })?;
    }

    let mut filesystem = WindowsSavePromotionFileSystem;
    promote_save(&mut filesystem, paths, backup_count, transaction_backup)
}

trait SavePromotionFileSystem {
    fn exists(&mut self, path: &CStr) -> anyhow::Result<bool>;
    fn delete_if_exists(&mut self, path: &CStr) -> anyhow::Result<()>;
    fn move_new_write_through(&mut self, source: &CStr, destination: &CStr) -> anyhow::Result<()>;
    fn move_replace_write_through(
        &mut self,
        source: &CStr,
        destination: &CStr,
    ) -> anyhow::Result<()>;
    fn copy_and_flush(&mut self, source: &CStr, destination: &CStr) -> anyhow::Result<()>;
}

struct WindowsSavePromotionFileSystem;

impl SavePromotionFileSystem for WindowsSavePromotionFileSystem {
    fn exists(&mut self, path: &CStr) -> anyhow::Result<bool> {
        file_exists(path).map_err(Into::into)
    }

    fn delete_if_exists(&mut self, path: &CStr) -> anyhow::Result<()> {
        delete_file_if_exists(path).map_err(Into::into)
    }

    fn move_new_write_through(&mut self, source: &CStr, destination: &CStr) -> anyhow::Result<()> {
        move_file_write_through(source, destination).map_err(Into::into)
    }

    fn move_replace_write_through(
        &mut self,
        source: &CStr,
        destination: &CStr,
    ) -> anyhow::Result<()> {
        move_file_replace_write_through(source, destination).map_err(Into::into)
    }

    fn copy_and_flush(&mut self, source: &CStr, destination: &CStr) -> anyhow::Result<()> {
        copy_file_new(source, destination).context("copy old final to recovery path")?;
        let recovery =
            open_existing_file_for_flush(destination).context("open copied save recovery image")?;
        recovery.flush().context("flush copied save recovery image")
    }
}

fn reconcile_transaction_recovery<F: SavePromotionFileSystem>(
    filesystem: &mut F,
    final_path: &CStr,
    recovery: &CStr,
) -> anyhow::Result<()> {
    let final_exists = filesystem.exists(final_path)?;
    if !filesystem.exists(recovery)? {
        return Ok(());
    }

    if final_exists {
        // If replacement committed, final is the new save; if it did not, final
        // is still the old save. Either image is complete. A transient copy
        // alongside it is stale, not authoritative.
        filesystem
            .delete_if_exists(recovery)
            .context("remove stale transaction recovery file")
    } else {
        filesystem
            .move_new_write_through(recovery, final_path)
            .context("restore final save from interrupted transaction")
    }
}

fn promote_save<F: SavePromotionFileSystem>(
    filesystem: &mut F,
    paths: &SavePaths,
    backup_count: usize,
    transaction_backup: anyhow::Result<CString>,
) -> anyhow::Result<()> {
    if !filesystem.exists(&paths.final_path)? {
        filesystem
            .move_new_write_through(&paths.temp, &paths.final_path)
            .context("promote first save")?;
        return Ok(());
    }

    let recovery = transaction_backup?;
    filesystem
        .delete_if_exists(&recovery)
        .context("remove stale transaction recovery file")?;

    if backup_count != 0 {
        let oldest = backup_path(&paths.final_path, backup_count)?;
        filesystem
            .delete_if_exists(&oldest)
            .context("remove oldest save backup")?;

        for index in (1..backup_count).rev() {
            let source = backup_path(&paths.final_path, index)?;
            if filesystem.exists(&source)? {
                let destination = backup_path(&paths.final_path, index + 1)?;
                filesystem
                    .move_new_write_through(&source, &destination)
                    .with_context(|| format!("rotate save backup {index}"))?;
            }
        }
    }

    // Copying, reopening, and flushing the old final before replacement makes
    // the rollback image independent from rename behavior. This is the key
    // distinction from ReplaceFileA: promotion performs only the ordinary
    // same-volume rename family used by the engine and leaves an
    // already-durable old image outside that operation.
    if let Err(error) = filesystem.copy_and_flush(&paths.final_path, &recovery) {
        let cleanup = filesystem.delete_if_exists(&recovery);
        return match cleanup {
            Ok(()) => Err(error).context("prepare durable save recovery image"),
            Err(cleanup_error) => Err(anyhow!(
                "prepare durable save recovery image: {error:#}; partial recovery cleanup also failed: {cleanup_error:#}"
            )),
        };
    }

    if let Err(replacement_error) =
        filesystem.move_replace_write_through(&paths.temp, &paths.final_path)
    {
        if filesystem.exists(&paths.final_path)? {
            if !filesystem.exists(&paths.temp)? {
                // A consumed source plus an extant destination is the
                // postcondition of a committed rename, even if a compatibility
                // layer reports an error afterward. Do not run the fallback:
                // it would move the newly committed final out of place while
                // looking for a temporary source that no longer exists.
                log::warn!(
                    "[SAVE] Replacement reported failure after consuming the temporary file; treating the extant final as committed: {replacement_error:#}"
                );
            } else {
                // Some compatibility layers implement the engine's ordinary
                // rename path but not destination replacement. Once the direct
                // atomic form proves unavailable, fall back to the exact two
                // vacant-destination rename shape used by 0x00850100. The
                // already flushed `.txn` bounds its crash window: after the
                // first rename, the old save remains recoverable at that path.
                if let Err(fallback_error) =
                    promote_with_vacant_destination(filesystem, paths, &recovery)
                {
                    if let Err(recovery_error) =
                        recover_failed_promotion(filesystem, &paths.final_path, &recovery)
                    {
                        return Err(anyhow!(
                            "direct replacement failed: {replacement_error:#}; compatible rename fallback failed: {fallback_error:#}; recovery also failed: {recovery_error:#}"
                        ));
                    }
                    return Err(anyhow!(
                        "direct replacement failed: {replacement_error:#}; compatible rename fallback failed: {fallback_error:#}"
                    ));
                }
                log::warn!(
                    "[SAVE] Direct replacement was unavailable; committed through the recoverable engine-compatible rename sequence: {replacement_error:#}"
                );
            }
        } else {
            if let Err(recovery_error) =
                recover_failed_promotion(filesystem, &paths.final_path, &recovery)
            {
                return Err(anyhow!(
                    "save replacement failed: {replacement_error:#}; recovery also failed: {recovery_error:#}"
                ));
            }
            return Err(replacement_error).context("replace final save");
        }
    }

    let recovery_cleanup = if backup_count == 0 {
        filesystem.delete_if_exists(&recovery)
    } else {
        let first_backup = backup_path(&paths.final_path, 1)?;
        filesystem.move_new_write_through(&recovery, &first_backup)
    };
    if let Err(error) = recovery_cleanup {
        // The commit point is the successful temporary-to-final replacement.
        // Failing the later backup-name cleanup must not report Save Failed
        // after a new final has already been published. The durable `.txn`
        // remains recoverable and will be reconciled on the next transaction.
        log::warn!(
            "[SAVE] Final save committed but its recovery backup could not be finalized: {error:#}"
        );
    }
    Ok(())
}

fn promote_with_vacant_destination<F: SavePromotionFileSystem>(
    filesystem: &mut F,
    paths: &SavePaths,
    recovery: &CStr,
) -> anyhow::Result<()> {
    filesystem
        .delete_if_exists(recovery)
        .context("clear copied recovery before compatible rename")?;
    filesystem
        .move_new_write_through(&paths.final_path, recovery)
        .context("move old final to transaction recovery path")?;

    if let Err(promotion_error) = filesystem.move_new_write_through(&paths.temp, &paths.final_path)
    {
        if let Err(recovery_error) =
            recover_failed_promotion(filesystem, &paths.final_path, recovery)
        {
            return Err(anyhow!(
                "move temporary save to vacant final path: {promotion_error:#}; recovery also failed: {recovery_error:#}"
            ));
        }
        return Err(promotion_error).context("move temporary save to vacant final path");
    }
    Ok(())
}

fn recover_failed_promotion<F: SavePromotionFileSystem>(
    filesystem: &mut F,
    final_path: &CStr,
    recovery: &CStr,
) -> anyhow::Result<()> {
    if filesystem.exists(final_path)? || !filesystem.exists(recovery)? {
        return Ok(());
    }
    filesystem
        .move_new_write_through(recovery, final_path)
        .context("move durable recovery image back to final path")
}

fn save_backup_count(final_path_length: usize) -> usize {
    let getter = unsafe { FnPtr::<SettingValueFn>::from_address_unchecked(SETTING_VALUE_ADDR) };
    let value = unsafe { getter.as_fn()(SAVE_BACKUP_SETTING as *mut c_void) };
    let configured = if !value.is_null() && validate_memory_range(value.cast(), 4).is_ok() {
        unsafe { ptr::read_unaligned(value) }.max(0) as usize
    } else {
        1
    };
    configured.min((MAX_ENGINE_PATH.saturating_sub(1 + final_path_length)) / 4)
}

fn backup_path(final_path: &CStr, index: usize) -> anyhow::Result<CString> {
    ensure!(index != 0, "backup index must be positive");
    let suffix_length = index
        .checked_mul(4)
        .ok_or_else(|| anyhow!("backup suffix overflow"))?;
    let total = final_path
        .to_bytes()
        .len()
        .checked_add(suffix_length)
        .ok_or_else(|| anyhow!("backup path overflow"))?;
    ensure!(total < MAX_ENGINE_PATH, "backup path exceeds engine limit");

    let mut bytes = Vec::with_capacity(total);
    bytes.extend_from_slice(final_path.to_bytes());
    for _ in 0..index {
        bytes.extend_from_slice(b".bak");
    }
    CString::new(bytes).context("backup path contains NUL")
}

fn transaction_backup_path(final_path: &CStr) -> anyhow::Result<CString> {
    let mut bytes = Vec::with_capacity(final_path.to_bytes().len() + 4);
    bytes.extend_from_slice(final_path.to_bytes());
    bytes.extend_from_slice(b".txn");
    ensure!(
        bytes.len() < MAX_ENGINE_PATH,
        "transaction backup path exceeds engine limit"
    );
    CString::new(bytes).context("transaction backup path contains NUL")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[derive(Default)]
    struct MockPromotionFileSystem {
        files: HashMap<Vec<u8>, Vec<u8>>,
        fail_copy: bool,
        fail_atomic_replacement_preserving_final: bool,
        fail_atomic_replacement_after_commit: bool,
        fail_promotion_after_removing_final: bool,
    }

    impl MockPromotionFileSystem {
        fn key(path: &CStr) -> Vec<u8> {
            path.to_bytes().to_vec()
        }

        fn put(&mut self, path: &CStr, contents: &[u8]) {
            self.files.insert(Self::key(path), contents.to_vec());
        }

        fn contents(&self, path: &CStr) -> Option<&[u8]> {
            self.files.get(&Self::key(path)).map(Vec::as_slice)
        }

        fn move_file(&mut self, source: &CStr, destination: &CStr) -> anyhow::Result<()> {
            let contents = self
                .files
                .remove(&Self::key(source))
                .context("mock move source is missing")?;
            self.files.insert(Self::key(destination), contents);
            Ok(())
        }
    }

    impl SavePromotionFileSystem for MockPromotionFileSystem {
        fn exists(&mut self, path: &CStr) -> anyhow::Result<bool> {
            Ok(self.files.contains_key(&Self::key(path)))
        }

        fn delete_if_exists(&mut self, path: &CStr) -> anyhow::Result<()> {
            self.files.remove(&Self::key(path));
            Ok(())
        }

        fn move_new_write_through(
            &mut self,
            source: &CStr,
            destination: &CStr,
        ) -> anyhow::Result<()> {
            ensure!(
                !self.files.contains_key(&Self::key(destination)),
                "mock vacant-destination move found an existing destination"
            );
            self.move_file(source, destination)
        }

        fn move_replace_write_through(
            &mut self,
            source: &CStr,
            destination: &CStr,
        ) -> anyhow::Result<()> {
            if self.fail_atomic_replacement_after_commit {
                self.move_file(source, destination)?;
                return Err(anyhow!("injected post-commit replacement error"));
            }
            if self.fail_atomic_replacement_preserving_final {
                return Err(anyhow!("injected unsupported atomic replacement"));
            }
            if self.fail_promotion_after_removing_final
                && source.to_bytes().ends_with(b".tmp")
                && !destination.to_bytes().ends_with(b".tmp")
            {
                // Use a deliberately pessimistic failure model: the primitive
                // has removed the destination but returns failure before
                // consuming the source. Recovery must republish the old copy
                // even if a compatibility layer violates normal rename
                // failure expectations.
                self.files.remove(&Self::key(destination));
                return Err(anyhow!("injected promotion failure"));
            }

            self.move_file(source, destination)
        }

        fn copy_and_flush(&mut self, source: &CStr, destination: &CStr) -> anyhow::Result<()> {
            if self.fail_copy {
                return Err(anyhow!("injected recovery-copy failure"));
            }
            ensure!(
                !self.files.contains_key(&Self::key(destination)),
                "mock copy destination already exists"
            );
            let contents = self
                .files
                .get(&Self::key(source))
                .context("mock copy source is missing")?
                .clone();
            self.files.insert(Self::key(destination), contents);
            Ok(())
        }
    }

    fn mock_save_paths() -> SavePaths {
        SavePaths {
            temp: CString::new("quicksave.fos.tmp").unwrap(),
            final_path: CString::new("quicksave.fos").unwrap(),
        }
    }

    #[test]
    fn interrupted_transaction_restores_old_final_before_next_commit() {
        let paths = mock_save_paths();
        let recovery = transaction_backup_path(&paths.final_path).unwrap();
        let mut filesystem = MockPromotionFileSystem::default();
        filesystem.put(&recovery, b"old-good-save");

        reconcile_transaction_recovery(&mut filesystem, &paths.final_path, &recovery).unwrap();

        assert_eq!(
            filesystem.contents(&paths.final_path),
            Some(b"old-good-save".as_slice())
        );
        assert_eq!(filesystem.contents(&recovery), None);
    }

    #[test]
    fn completed_transaction_discards_stale_recovery_when_final_exists() {
        let paths = mock_save_paths();
        let recovery = transaction_backup_path(&paths.final_path).unwrap();
        let mut filesystem = MockPromotionFileSystem::default();
        filesystem.put(&paths.final_path, b"new-save");
        filesystem.put(&recovery, b"old-good-save");

        reconcile_transaction_recovery(&mut filesystem, &paths.final_path, &recovery).unwrap();

        assert_eq!(
            filesystem.contents(&paths.final_path),
            Some(b"new-save".as_slice())
        );
        assert_eq!(filesystem.contents(&recovery), None);
    }

    #[test]
    fn promotion_flushes_old_final_to_configured_backup_before_replacement() {
        let paths = mock_save_paths();
        let backup = backup_path(&paths.final_path, 1).unwrap();
        let mut filesystem = MockPromotionFileSystem::default();
        filesystem.put(&paths.temp, b"new-save");
        filesystem.put(&paths.final_path, b"old-good-save");
        filesystem.put(&backup, b"older-save");

        promote_save(
            &mut filesystem,
            &paths,
            1,
            transaction_backup_path(&paths.final_path),
        )
        .unwrap();

        assert_eq!(
            filesystem.contents(&paths.final_path),
            Some(b"new-save".as_slice())
        );
        assert_eq!(
            filesystem.contents(&backup),
            Some(b"old-good-save".as_slice())
        );
    }

    #[test]
    fn first_save_does_not_require_a_transaction_backup_path() {
        let paths = mock_save_paths();
        let mut filesystem = MockPromotionFileSystem::default();
        filesystem.put(&paths.temp, b"first-save");

        promote_save(
            &mut filesystem,
            &paths,
            0,
            Err(anyhow!("path has no room for transaction suffix")),
        )
        .unwrap();

        assert_eq!(
            filesystem.contents(&paths.final_path),
            Some(b"first-save".as_slice())
        );
        assert_eq!(filesystem.contents(&paths.temp), None);
    }

    #[test]
    fn configured_backup_rotation_preserves_every_available_generation() {
        let paths = mock_save_paths();
        let first_backup = backup_path(&paths.final_path, 1).unwrap();
        let second_backup = backup_path(&paths.final_path, 2).unwrap();
        let mut filesystem = MockPromotionFileSystem::default();
        filesystem.put(&paths.temp, b"new-save");
        filesystem.put(&paths.final_path, b"old-good-save");
        filesystem.put(&first_backup, b"older-save");
        filesystem.put(&second_backup, b"oldest-save");

        promote_save(
            &mut filesystem,
            &paths,
            2,
            transaction_backup_path(&paths.final_path),
        )
        .unwrap();

        assert_eq!(
            filesystem.contents(&paths.final_path),
            Some(b"new-save".as_slice())
        );
        assert_eq!(
            filesystem.contents(&first_backup),
            Some(b"old-good-save".as_slice())
        );
        assert_eq!(
            filesystem.contents(&second_backup),
            Some(b"older-save".as_slice())
        );
    }

    #[test]
    fn promotion_failure_recovers_when_final_name_disappears() {
        let paths = mock_save_paths();
        let recovery = transaction_backup_path(&paths.final_path).unwrap();
        let mut filesystem = MockPromotionFileSystem {
            fail_promotion_after_removing_final: true,
            ..Default::default()
        };
        filesystem.put(&paths.temp, b"new-save");
        filesystem.put(&paths.final_path, b"old-good-save");

        let error = promote_save(&mut filesystem, &paths, 0, Ok(recovery.clone()))
            .expect_err("injected replacement failure must abort the transaction")
            .to_string();

        assert!(error.contains("replace final save"));
        assert_eq!(
            filesystem.contents(&paths.final_path),
            Some(b"old-good-save".as_slice())
        );
        assert_eq!(
            filesystem.contents(&paths.temp),
            Some(b"new-save".as_slice())
        );
        assert_eq!(filesystem.contents(&recovery), None);
    }

    #[test]
    fn unavailable_atomic_replacement_uses_recoverable_engine_rename_sequence() {
        let paths = mock_save_paths();
        let recovery = transaction_backup_path(&paths.final_path).unwrap();
        let mut filesystem = MockPromotionFileSystem {
            fail_atomic_replacement_preserving_final: true,
            ..Default::default()
        };
        filesystem.put(&paths.temp, b"new-save");
        filesystem.put(&paths.final_path, b"old-good-save");

        promote_save(&mut filesystem, &paths, 0, Ok(recovery.clone())).unwrap();

        assert_eq!(
            filesystem.contents(&paths.final_path),
            Some(b"new-save".as_slice())
        );
        assert_eq!(filesystem.contents(&paths.temp), None);
        assert_eq!(filesystem.contents(&recovery), None);
    }

    #[test]
    fn post_commit_error_does_not_move_new_final_back_out_of_place() {
        let paths = mock_save_paths();
        let recovery = transaction_backup_path(&paths.final_path).unwrap();
        let mut filesystem = MockPromotionFileSystem {
            fail_atomic_replacement_after_commit: true,
            ..Default::default()
        };
        filesystem.put(&paths.temp, b"new-save");
        filesystem.put(&paths.final_path, b"old-good-save");

        promote_save(&mut filesystem, &paths, 0, Ok(recovery.clone())).unwrap();

        assert_eq!(
            filesystem.contents(&paths.final_path),
            Some(b"new-save".as_slice())
        );
        assert_eq!(filesystem.contents(&paths.temp), None);
        assert_eq!(filesystem.contents(&recovery), None);
    }

    #[test]
    fn recovery_copy_failure_cannot_remove_existing_final() {
        let paths = mock_save_paths();
        let mut filesystem = MockPromotionFileSystem {
            fail_copy: true,
            ..Default::default()
        };
        filesystem.put(&paths.temp, b"new-save");
        filesystem.put(&paths.final_path, b"old-good-save");

        promote_save(
            &mut filesystem,
            &paths,
            0,
            transaction_backup_path(&paths.final_path),
        )
        .expect_err("a missing durable rollback image must abort promotion");

        assert_eq!(
            filesystem.contents(&paths.final_path),
            Some(b"old-good-save".as_slice())
        );
        assert_eq!(
            filesystem.contents(&paths.temp),
            Some(b"new-save".as_slice())
        );
    }

    fn push_string(fields: &mut Vec<u8>, value: &[u8]) {
        fields.extend_from_slice(&(value.len() as u16).to_le_bytes());
        fields.push(b'|');
        if !value.is_empty() {
            fields.extend_from_slice(value);
            fields.push(b'|');
        }
    }

    fn current_header_with_strings(
        width: u32,
        height: u32,
        language_block: bool,
        strings: [&[u8]; 4],
    ) -> Vec<u8> {
        let mut fields = Vec::new();
        fields.extend_from_slice(&CURRENT_SAVE_VERSION.to_le_bytes());
        fields.push(b'|');
        if language_block {
            fields.extend_from_slice(&[0; 64]);
            fields.push(b'|');
        }
        fields.extend_from_slice(&width.to_le_bytes());
        fields.push(b'|');
        fields.extend_from_slice(&height.to_le_bytes());
        fields.push(b'|');
        fields.extend_from_slice(&7u32.to_le_bytes());
        fields.push(b'|');
        push_string(&mut fields, strings[0]);
        push_string(&mut fields, strings[1]);
        fields.extend_from_slice(&20u32.to_le_bytes());
        fields.push(b'|');
        push_string(&mut fields, strings[2]);
        push_string(&mut fields, strings[3]);

        let mut header = Vec::new();
        header.extend_from_slice(SAVE_MAGIC);
        header.extend_from_slice(&(fields.len() as u32).to_le_bytes());
        header.extend_from_slice(&fields);
        header
    }

    fn current_header(width: u32, height: u32, language_block: bool) -> Vec<u8> {
        current_header_with_strings(
            width,
            height,
            language_block,
            [b"Courier", b"Mojave", b"Goodsprings", b"00.10.00"],
        )
    }

    #[test]
    fn current_save_envelope_accepts_both_engine_header_layouts() {
        for language_block in [true, false] {
            let header = current_header(320, 180, language_block);
            let file_length = header.len() as u64 + 320 * 180 * 3 + 1;
            validate_save_envelope(&header, file_length).unwrap();
        }
    }

    #[test]
    fn current_save_envelope_accepts_empty_engine_string_fields() {
        let defaults: [&[u8]; 4] = [b"Courier", b"Neutral", b"Goodsprings", b"00.10.00"];
        for language_block in [true, false] {
            for empty_mask in 0..(1 << defaults.len()) {
                let mut strings = defaults;
                for (index, string) in strings.iter_mut().enumerate() {
                    if empty_mask & (1 << index) != 0 {
                        *string = b"";
                    }
                }
                let header = current_header_with_strings(320, 180, language_block, strings);
                let file_length = header.len() as u64 + 320 * 180 * 3 + 1;

                if language_block && empty_mask == 1 {
                    assert_eq!(&header[100..106], &[0, 0, b'|', 7, 0, b'|']);
                }
                validate_save_envelope(&header, file_length).unwrap();
            }
        }
    }

    #[test]
    fn header_cursor_matches_independent_engine_string_branch_fixtures() {
        // These literal byte fixtures deliberately do not use push_string.
        // They keep the parser test independent from the convenience builder
        // used by the full-envelope tests.
        let empty_then_scalar = [0, 0, b'|', 7, 0, 0, 0, b'|'];
        let mut cursor = HeaderCursor::at(&empty_then_scalar, 0).unwrap();
        cursor.string("empty string").unwrap();
        assert_eq!(cursor.position, 3);
        assert_eq!(cursor.framed_u32("following scalar").unwrap(), 7);
        assert_eq!(cursor.position, empty_then_scalar.len());

        let nonempty_then_empty = [3, 0, b'|', b'a', b'b', b'c', b'|', 0, 0, b'|'];
        let mut cursor = HeaderCursor::at(&nonempty_then_empty, 0).unwrap();
        cursor.string("nonempty string").unwrap();
        assert_eq!(cursor.position, 7);
        cursor.string("following empty string").unwrap();
        assert_eq!(cursor.position, nonempty_then_empty.len());
    }

    #[test]
    fn current_save_envelope_accepts_metadata_larger_than_legacy_prefix() {
        let large_name = vec![b'X'; 4096];
        let header = current_header_with_strings(
            320,
            180,
            true,
            [
                large_name.as_slice(),
                b"Neutral",
                b"Goodsprings",
                b"00.10.00",
            ],
        );
        let file_length = header.len() as u64 + 320 * 180 * 3 + 1;

        assert!(header.len() > 2048);
        assert_eq!(
            current_save_header_end(&header[..SAVE_HEADER_LEAD_SIZE], file_length).unwrap(),
            header.len()
        );
        validate_save_envelope(&header, file_length).unwrap();
    }

    #[test]
    fn current_save_header_bound_matches_schema_and_rejects_larger_claims() {
        assert_eq!(MAX_CURRENT_SAVE_HEADER_SIZE, 262_246);
        let maximum_string = vec![b'X'; u16::MAX as usize];
        let maximum_header = current_header_with_strings(
            1,
            1,
            true,
            [
                maximum_string.as_slice(),
                maximum_string.as_slice(),
                maximum_string.as_slice(),
                maximum_string.as_slice(),
            ],
        );
        assert_eq!(
            maximum_header.len(),
            SAVE_HEADER_LEAD_SIZE + MAX_CURRENT_SAVE_HEADER_SIZE
        );
        validate_save_envelope(&maximum_header, maximum_header.len() as u64 + 4).unwrap();

        let mut lead = SAVE_MAGIC.to_vec();
        lead.extend_from_slice(&((MAX_CURRENT_SAVE_HEADER_SIZE + 1) as u32).to_le_bytes());

        let error = current_save_header_end(&lead, u64::MAX)
            .expect_err("a header larger than every current-format field must be rejected")
            .to_string();
        assert!(error.contains("exceeds current-format maximum"));
    }

    #[test]
    fn save_envelope_uses_engine_screenshot_arithmetic_not_policy_cap() {
        let header = current_header(8192, 4096, true);
        let screenshot_size = 8192u64 * 4096 * 3;
        assert!(screenshot_size > 64 * 1024 * 1024);
        validate_save_envelope(&header, header.len() as u64 + screenshot_size + 1).unwrap();

        let overflowing = current_header(u32::MAX, u32::MAX, true);
        let error = validate_save_envelope(&overflowing, u64::MAX)
            .expect_err("dimensions that wrap the engine's u32 RGB size must be rejected")
            .to_string();
        assert!(error.contains("screenshot size overflow"));
    }

    #[test]
    fn save_envelope_rejects_missing_nonempty_string_payload_separator() {
        let mut header = current_header(320, 180, true);
        let separator = header
            .windows(b"Courier|".len())
            .position(|window| window == b"Courier|")
            .expect("player name must be present in the test header")
            + b"Courier".len();
        header[separator] = 0;

        let error = validate_save_envelope(&header, u64::MAX)
            .expect_err("nonempty string without a trailing separator must be rejected")
            .to_string();
        assert!(error.contains("player name"));
    }

    #[test]
    fn save_envelope_rejects_bad_magic() {
        let mut header = current_header(320, 180, true);
        header[0] = b'X';
        assert!(validate_save_envelope(&header, u64::MAX).is_err());
    }

    #[test]
    fn save_envelope_rejects_inconsistent_header_size() {
        let mut header = current_header(320, 180, true);
        let encoded = u32::from_le_bytes(header[11..15].try_into().unwrap());
        header[11..15].copy_from_slice(&(encoded + 1).to_le_bytes());
        header.push(0);
        assert!(validate_save_envelope(&header, u64::MAX).is_err());
    }

    #[test]
    fn save_envelope_separator_error_identifies_field_and_offset() {
        let mut header = current_header(320, 180, false);
        let height_separator = SAVE_MAGIC.len() + size_of::<u32>() * 4 + 2;
        header[height_separator] = 0;

        let error = validate_save_envelope(&header, u64::MAX)
            .expect_err("invalid height separator must reject the envelope")
            .to_string();
        assert!(error.contains("screenshot height"));
        assert!(error.contains(&format!("offset {height_separator}")));
        assert!(error.contains("found 0x00"));
    }

    #[test]
    fn save_envelope_rejects_missing_changed_record_body() {
        let header = current_header(320, 180, true);
        let screenshot_end = header.len() as u64 + 320 * 180 * 3;
        assert!(validate_save_envelope(&header, screenshot_end).is_err());
    }
}
