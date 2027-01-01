//! Qualify a dedicated Windows client endpoint before handing it to Tokio.
//! Inherited stdio can be synchronous. Duplicating a handle cannot change its
//! mode, and a synchronous handle must never be registered for overlapped I/O.
use anyhow::{ensure, Result};
use std::os::windows::io::{AsRawHandle, BorrowedHandle};
use windows_sys::{
    Wdk::Storage::FileSystem::{
        FileAccessInformation, FileModeInformation, NtQueryInformationFile,
        FILE_SYNCHRONOUS_IO_ALERT, FILE_SYNCHRONOUS_IO_NONALERT,
    },
    Win32::{
        Storage::FileSystem::{GetFileType, FILE_READ_DATA, FILE_TYPE_PIPE, FILE_WRITE_DATA},
        System::{
            Pipes::{GetNamedPipeInfo, PIPE_SERVER_END, PIPE_TYPE_MESSAGE},
            IO::IO_STATUS_BLOCK,
        },
    },
};

/// The caller holds this handle open, with no issued reads or writes. Both file
/// object metadata queries return a single ULONG. Never infer the mode from
/// a command-line option or from the endpoint's name.
pub fn is_overlapped(handle: BorrowedHandle<'_>, write: bool) -> Result<bool> {
    let handle = handle.as_raw_handle();
    let mut flags = 0;
    // SAFETY: both APIs inspect the supplied handle without taking ownership.
    let valid = unsafe {
        GetFileType(handle) == FILE_TYPE_PIPE
            && GetNamedPipeInfo(
                handle,
                &mut flags,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ) != 0
    };
    ensure!(
        valid && flags & (PIPE_SERVER_END | PIPE_TYPE_MESSAGE) == 0,
        "expected a client byte pipe"
    );
    let query = |class: i32| -> Result<u32> {
        let mut value = 0u32;
        // SAFETY: these two file-object queries return a ULONG directly.
        // No buffers or file data are submitted to the peer.
        let mut status: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            NtQueryInformationFile(
                handle,
                &mut status,
                (&mut value as *mut u32).cast(),
                4,
                class,
            )
        };
        ensure!(
            rc == 0 && status.Information == 4,
            "cannot inspect inherited pipe"
        );
        Ok(value)
    };
    let access = query(FileAccessInformation)?;
    let expected = if write {
        FILE_WRITE_DATA
    } else {
        FILE_READ_DATA
    };
    ensure!(
        access & (FILE_READ_DATA | FILE_WRITE_DATA) == expected,
        "unexpected inherited pipe direction"
    );
    let mode = query(FileModeInformation)?;
    Ok(mode & (FILE_SYNCHRONOUS_IO_ALERT | FILE_SYNCHRONOUS_IO_NONALERT) == 0)
}
