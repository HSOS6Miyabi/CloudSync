//! The v1 shared-memory response layout used by DocumentIndexer.
//! Four 8 MiB slots, each beginning with a cache-line-aligned publication word.
use anyhow::{ensure, Context, Result};
use std::{
    ptr::{self, NonNull},
    sync::atomic::{AtomicU64, Ordering},
};

pub(crate) const ENV: &str = "CLOUDSYNC_DOCUMENT_INDEXER_SHM_V1";
pub(crate) const SLOTS: usize = 4;
pub(crate) const STRIDE: usize = 8 * 1024 * 1024;
pub(crate) const HEADER: usize = 64;
pub(crate) const CAPACITY: usize = STRIDE - HEADER;
pub(crate) const THRESHOLD: usize = 64 * 1024;
const LENGTH: usize = SLOTS * STRIDE;

pub(crate) struct Reader {
    address: NonNull<u8>,
}

// Only the pipe reader thread accesses the mapping. The writer publishes with
// release ordering and waits for the slot to be released before reusing it.
unsafe impl Send for Reader {}

impl Reader {
    pub(crate) fn from_env() -> Option<Self> {
        let name = std::env::var_os(ENV)?;
        let result = name.to_str().context("invalid shared memory name").and_then(Self::open);
        match result {
            Ok(reader) => Some(reader),
            Err(error) => {
                eprintln!("DocumentIndexer shared memory unavailable; using pipes: {error:#}");
                None
            }
        }
    }

    #[cfg(unix)]
    fn open(name: &str) -> Result<Self> {
        use std::{ffi::CString, fs::File, os::{fd::{AsRawFd, FromRawFd}, unix::fs::MetadataExt}};
        let suffix = name.strip_prefix("/di-").context("invalid shared memory name")?;
        ensure!(suffix.len() == 24 && suffix.bytes().all(|b| b.is_ascii_hexdigit()), "invalid shared memory name");
        let name = CString::new(name)?;
        // The inherited name identifies a private object created by the parent.
        let fd = unsafe { libc::shm_open(name.as_ptr(), libc::O_RDWR, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let metadata = file.metadata()?;
        ensure!(metadata.len() == LENGTH as u64
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o077 == 0,
            "invalid shared memory size or permissions");
        let address = unsafe {
            libc::mmap(ptr::null_mut(), LENGTH, libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED, file.as_raw_fd(), 0)
        };
        if address == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error().into());
        }
        let reader = Self { address: NonNull::new(address.cast()).context("invalid mapping address")? };
        // Both mappings remain live after unlinking; no persistent name or data
        // is left behind when either process exits unexpectedly.
        if unsafe { libc::shm_unlink(name.as_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(reader)
    }

    #[cfg(windows)]
    fn open(name: &str) -> Result<Self> {
        use windows_sys::Win32::{
            Foundation::CloseHandle,
            System::Memory::{OpenFileMappingW, MapViewOfFile, FILE_MAP_READ, FILE_MAP_WRITE},
        };
        let suffix = name.strip_prefix("Local\\di-").context("invalid shared memory name")?;
        ensure!(suffix.len() == 32 && suffix.bytes().all(|b| b.is_ascii_hexdigit()), "invalid shared memory name");
        let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let handle = unsafe { OpenFileMappingW(FILE_MAP_READ | FILE_MAP_WRITE, 0, name.as_ptr()) };
        if handle.is_null() {
            return Err(std::io::Error::last_os_error().into());
        }
        let view = unsafe { MapViewOfFile(handle, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, LENGTH) };
        let address = NonNull::new(view.Value.cast());
        let error = std::io::Error::last_os_error();
        unsafe { CloseHandle(handle) };
        Ok(Self { address: address.ok_or(error)? })
    }

    #[cfg(not(any(unix, windows)))]
    fn open(_: &str) -> Result<Self> {
        anyhow::bail!("shared memory is unsupported on this platform")
    }

    pub(crate) fn consume(&mut self, slot: usize, id: u64, length: usize) -> Result<Vec<u8>> {
        ensure!(slot < SLOTS && id != 0 && id != u64::MAX
            && (THRESHOLD..=CAPACITY).contains(&length), "invalid shared memory descriptor");
        // SAFETY: the region is page aligned and the slot stride is a multiple
        // of 64. The protocol reserves this slot until consumption completes.
        let start = unsafe { self.address.as_ptr().add(slot * STRIDE) };
        let publication = unsafe { AtomicU64::from_ptr(start.cast::<u64>()) };
        ensure!(publication.load(Ordering::Acquire) == id, "shared memory publication mismatch");
        let mut bytes = vec![0u8; length];
        // The parent cannot write again until we release this publication word
        // and the request reservation. No Rust slice aliases mapped memory.
        unsafe { ptr::copy_nonoverlapping(start.add(HEADER), bytes.as_mut_ptr(), length) };
        publication.store(0, Ordering::Release);
        Ok(bytes)
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        #[cfg(unix)]
        unsafe { libc::munmap(self.address.as_ptr().cast(), LENGTH) };
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::System::Memory::{UnmapViewOfFile, MEMORY_MAPPED_VIEW_ADDRESS};
            UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS { Value: self.address.as_ptr().cast() });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_descriptors_before_access() {
        // This test uses a local buffer with the same aligned publication word.
        let word = AtomicU64::new(1);
        let mut reader = std::mem::ManuallyDrop::new(Reader {
            address: NonNull::from(&word).cast(),
        });
        assert!(reader.consume(SLOTS, 1, THRESHOLD).is_err());
        assert!(reader.consume(0, 0, THRESHOLD).is_err());
        assert!(reader.consume(0, 1, CAPACITY + 1).is_err());
        assert!(reader.consume(0, 2, THRESHOLD).is_err());
        assert_eq!(word.load(Ordering::Relaxed), 1);
    }
}
