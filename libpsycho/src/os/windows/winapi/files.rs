//! Existing-file validation and durable file operations.

use super::*;

/// An owned handle to an existing disk file opened for validation and durable
/// flushing. The handle is always closed when this value is dropped.
#[derive(Debug)]
pub struct DurableFile {
    handle: Option<Handle>,
}

impl DurableFile {
    /// Keep the existing file stable while other readers (including the game)
    /// retain their handles. No write access is requested or shared.
    pub fn open_read_only(path: &CStr) -> WinapiResult<Self> {
        Self::open(path, FILE_GENERIC_READ.0)
    }

    fn open(path: &CStr, access: u32) -> WinapiResult<Self> {
        let handle = unsafe {
            CreateFileA(
                PCSTR(path.as_ptr().cast()),
                access,
                FILE_SHARE_READ,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )?
        };
        Ok(Self {
            handle: Some(handle.try_into()?),
        })
    }

    fn raw_handle(&self) -> WinapiResult<HANDLE> {
        let Some(handle) = self.handle.as_ref() else {
            return Err(WinapiError::InputNullPtr());
        };
        Ok(HANDLE(handle.as_ptr()))
    }

    /// Return the current physical file length.
    pub fn len(&self) -> WinapiResult<u64> {
        let mut size = 0i64;
        unsafe { GetFileSizeEx(self.raw_handle()?, &mut size)? };
        if size < 0 {
            return Err(WinapiError::NegativeFileSize(size));
        }
        Ok(size as u64)
    }

    /// Return whether the file contains no bytes.
    pub fn is_empty(&self) -> WinapiResult<bool> {
        Ok(self.len()? == 0)
    }

    /// Read up to `buffer.len()` bytes from the start of the file.
    ///
    /// Every call seeks back to offset zero and continues across short reads
    /// until the buffer is full or the file reaches EOF. The exclusive borrow
    /// prevents another reader from racing the shared Win32 file pointer
    /// between the seek and reads.
    pub fn read_prefix(&mut self, buffer: &mut [u8]) -> WinapiResult<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }

        let handle = self.raw_handle()?;
        unsafe { SetFilePointerEx(handle, 0, None, FILE_BEGIN)? };

        self.read_chunk(buffer)
    }

    fn read_chunk(&mut self, buffer: &mut [u8]) -> WinapiResult<usize> {
        let handle = self.raw_handle()?;
        let mut total = 0;
        while total < buffer.len() {
            let mut bytes_read = 0;
            unsafe {
                ReadFile(
                    handle,
                    Some(&mut buffer[total..]),
                    Some(&mut bytes_read),
                    None,
                )?
            };
            if bytes_read == 0 {
                break;
            }
            total += bytes_read as usize;
        }
        Ok(total)
    }

    /// Compare two stable files from offset zero with bounded working storage.
    /// Neither cursor is preserved. A short read cannot establish equality.
    pub fn same_contents(&mut self, other: &mut Self) -> WinapiResult<bool> {
        let mut remaining = self.len()?;
        if remaining != other.len()? {
            return Ok(false);
        }
        unsafe {
            SetFilePointerEx(self.raw_handle()?, 0, None, FILE_BEGIN)?;
            SetFilePointerEx(other.raw_handle()?, 0, None, FILE_BEGIN)?;
        }
        let mut storage = vec![0; 128 * 1024];
        let (left, right) = storage.split_at_mut(64 * 1024);
        while remaining != 0 {
            let n = remaining.min(left.len() as u64) as usize;
            if self.read_chunk(&mut left[..n])? != n
                || other.read_chunk(&mut right[..n])? != n
                || left[..n] != right[..n]
            {
                return Ok(false);
            }
            remaining -= n as u64;
        }
        Ok(true)
    }

    /// Force cached file contents and metadata associated with this handle to
    /// stable storage before the temporary file is promoted.
    pub fn flush(&self) -> WinapiResult<()> {
        unsafe { FlushFileBuffers(self.raw_handle()?)? };
        Ok(())
    }
}

impl Drop for DurableFile {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take()
            && let Err(error) = close_handle(handle)
        {
            log::error!("Failed to close durable file handle: {error}");
        }
    }
}

/// Open an existing file without truncation for stable validation and flushing.
///
/// The owned handle permits other readers but denies new writers and delete
/// access until it is dropped. Callers can therefore validate and flush one
/// stable file image before performing a later rename or replacement.
pub fn open_existing_file_for_flush(path: &CStr) -> WinapiResult<DurableFile> {
    DurableFile::open(path, FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0)
}

/// Return whether a filesystem path currently exists.
pub fn file_exists(path: &CStr) -> WinapiResult<bool> {
    let attributes = unsafe { GetFileAttributesA(PCSTR(path.as_ptr().cast())) };
    if attributes != INVALID_FILE_ATTRIBUTES {
        return Ok(true);
    }

    let error = unsafe { GetLastError() };
    if error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND {
        return Ok(false);
    }
    Err(windows::core::Error::from_win32().into())
}

/// Delete an existing file. Missing paths are accepted so cleanup and backup
/// rotation remain idempotent after an interrupted save.
pub fn delete_file_if_exists(path: &CStr) -> WinapiResult<()> {
    match file_exists(path)? {
        true => unsafe { DeleteFileA(PCSTR(path.as_ptr().cast()))? },
        false => return Ok(()),
    }
    Ok(())
}

/// Copy one existing file to a new path without overwriting that path.
///
/// This wrapper deliberately exposes the fail-if-exists behavior. Transaction
/// callers can then distinguish an unexpected stale destination from the
/// source image they intended to preserve.
pub fn copy_file_new(source: &CStr, destination: &CStr) -> WinapiResult<()> {
    unsafe {
        CopyFileA(
            PCSTR(source.as_ptr().cast()),
            PCSTR(destination.as_ptr().cast()),
            true,
        )?
    };
    Ok(())
}

/// Move a file to an unoccupied destination and wait for the move to reach
/// storage.
///
/// Unlike [`move_file_replace_write_through`], this fails if the destination
/// already exists. It is suitable for engine-compatible rename sequences that
/// have explicitly established a vacant destination.
pub fn move_file_write_through(source: &CStr, destination: &CStr) -> WinapiResult<()> {
    unsafe {
        MoveFileExA(
            PCSTR(source.as_ptr().cast()),
            PCSTR(destination.as_ptr().cast()),
            MOVEFILE_WRITE_THROUGH,
        )?
    };
    Ok(())
}

/// Move a file and replace an existing destination only after the source is
/// ready. `MOVEFILE_WRITE_THROUGH` keeps the rename in the durable commit path.
pub fn move_file_replace_write_through(source: &CStr, destination: &CStr) -> WinapiResult<()> {
    unsafe {
        MoveFileExA(
            PCSTR(source.as_ptr().cast()),
            PCSTR(destination.as_ptr().cast()),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )?
    };
    Ok(())
}

/// Wide-path equivalent of [`move_file_write_through`].
///
/// This preserves non-ANSI user paths while retaining fail-if-exists and
/// write-through publication semantics.
pub fn move_file_write_through_wide(source: &OsStr, destination: &OsStr) -> WinapiResult<()> {
    let mut source_wide: Vec<u16> = source.encode_wide().collect();
    let mut destination_wide: Vec<u16> = destination.encode_wide().collect();
    source_wide.push(0);
    destination_wide.push(0);
    unsafe {
        MoveFileExW(
            PCWSTR(source_wide.as_ptr()),
            PCWSTR(destination_wide.as_ptr()),
            MOVEFILE_WRITE_THROUGH,
        )?
    };
    Ok(())
}

/// Wide-path equivalent of [`move_file_replace_write_through`].
///
/// This preserves non-ANSI user paths while retaining replacement and
/// write-through publication semantics.
pub fn move_file_replace_write_through_wide(
    source: &OsStr,
    destination: &OsStr,
) -> WinapiResult<()> {
    let mut source_wide: Vec<u16> = source.encode_wide().collect();
    let mut destination_wide: Vec<u16> = destination.encode_wide().collect();
    source_wide.push(0);
    destination_wide.push(0);
    unsafe {
        MoveFileExW(
            PCWSTR(source_wide.as_ptr()),
            PCWSTR(destination_wide.as_ptr()),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )?
    };
    Ok(())
}
