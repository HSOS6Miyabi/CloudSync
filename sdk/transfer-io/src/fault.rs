//! Disk faults for tests, on real files: everything below one folder fails in
//! the chosen way until the guard is dropped. Exists in debug builds only.
use std::{
    fs::File,
    io,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
};

#[derive(Clone, Copy, Debug)]
pub enum Fault {
    /// The disk is full once this many payload bytes were written.
    Full(u64),
    /// Every write stores half of its bytes, at least one. Nothing is lost if
    /// the caller continues.
    Short,
    /// The system reports success for zero bytes.
    NoProgress,
    /// The data cannot be made durable.
    Sync,
}

struct Rule {
    below: PathBuf,
    fault: Fault,
    written: AtomicU64,
    hits: AtomicUsize,
}
static ACTIVE: AtomicUsize = AtomicUsize::new(0);
static RULES: Mutex<Vec<Arc<Rule>>> = Mutex::new(Vec::new());

/// Keeps the fault active. A test must check `hits`, or it may prove nothing.
pub struct Armed(Arc<Rule>);

pub fn arm(below: &Path, fault: Fault) -> Armed {
    let below = below.canonicalize().expect("fault folder");
    let rule = Arc::new(Rule { below, fault, written: AtomicU64::new(0), hits: AtomicUsize::new(0) });
    RULES.lock().unwrap().push(rule.clone());
    ACTIVE.fetch_add(1, Ordering::SeqCst);
    Armed(rule)
}
impl Armed {
    pub fn hits(&self) -> usize {
        self.0.hits.load(Ordering::SeqCst)
    }
}
impl Drop for Armed {
    fn drop(&mut self) {
        RULES.lock().unwrap().retain(|rule| !Arc::ptr_eq(rule, &self.0));
        ACTIVE.fetch_sub(1, Ordering::SeqCst);
    }
}

fn rule(file: &File) -> Option<Arc<Rule>> {
    if ACTIVE.load(Ordering::SeqCst) == 0 {
        return None;
    }
    let path = path(file).ok()?;
    RULES.lock().unwrap().iter().find(|rule| path.starts_with(&rule.below)).cloned()
}

/// How many of `len` bytes the disk takes now.
pub(crate) fn write(file: &File, len: usize) -> io::Result<Option<usize>> {
    let Some(rule) = rule(file) else { return Ok(None) };
    let take = match rule.fault {
        Fault::Full(limit) => {
            let left = limit.saturating_sub(rule.written.load(Ordering::SeqCst)) as usize;
            if left == 0 {
                rule.hits.fetch_add(1, Ordering::SeqCst);
                return Err(io::Error::from_raw_os_error(DISK_FULL));
            }
            len.min(left)
        }
        Fault::Short => {
            rule.hits.fetch_add(1, Ordering::SeqCst);
            len.div_ceil(2)
        }
        Fault::NoProgress => {
            rule.hits.fetch_add(1, Ordering::SeqCst);
            0
        }
        Fault::Sync => len,
    };
    rule.written.fetch_add(take as u64, Ordering::SeqCst);
    Ok(Some(take))
}
pub(crate) fn sync(file: &File) -> io::Result<()> {
    if let Some(rule) = rule(file).filter(|rule| matches!(rule.fault, Fault::Sync)) {
        rule.hits.fetch_add(1, Ordering::SeqCst);
        return Err(io::Error::from_raw_os_error(IO_ERROR));
    }
    Ok(())
}

#[cfg(unix)]
const DISK_FULL: i32 = libc::ENOSPC;
#[cfg(unix)]
const IO_ERROR: i32 = libc::EIO;
#[cfg(windows)]
const DISK_FULL: i32 = 112;
#[cfg(windows)]
const IO_ERROR: i32 = 1117;

#[cfg(target_os = "linux")]
fn path(file: &File) -> io::Result<PathBuf> {
    use std::os::fd::AsRawFd;
    std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
}
#[cfg(target_os = "macos")]
fn path(file: &File) -> io::Result<PathBuf> {
    use std::os::{fd::AsRawFd, unix::ffi::OsStrExt};
    let mut name = [0u8; libc::PATH_MAX as usize];
    // SAFETY: F_GETPATH writes at most PATH_MAX bytes, ended by a zero.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETPATH, name.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
    Ok(PathBuf::from(std::ffi::OsStr::from_bytes(&name[..end])))
}
#[cfg(windows)]
fn path(file: &File) -> io::Result<PathBuf> {
    use std::os::windows::{ffi::OsStringExt, io::AsRawHandle};
    let mut name = [0u16; 32768];
    // SAFETY: a live handle and the real length of the buffer.
    let n = unsafe {
        windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW(
            file.as_raw_handle(), name.as_mut_ptr(), name.len() as u32, 0)
    } as usize;
    if n == 0 || n >= name.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(PathBuf::from(std::ffi::OsString::from_wide(&name[..n])))
}

/// Another program that reads a file and lets nobody replace it, until dropped.
#[cfg(windows)]
pub struct HeldOpen(std::process::Child);

#[cfg(windows)]
pub fn hold_open(path: &Path) -> io::Result<HeldOpen> {
    use std::{io::BufRead, os::windows::process::CommandExt, process::{Command, Stdio}};
    // cmd opens the file for reading and shares reading and writing, not deletion.
    // It starts in a few milliseconds, PowerShell needs seconds on a busy machine.
    let mut held = HeldOpen(Command::new("cmd.exe")
        .raw_arg(r#"/d /c "(echo held&set /p x=)3<"%CLOUDSYNC_HELD_FILE%"""#)
        .env("CLOUDSYNC_HELD_FILE", path)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?);
    let mut line = String::new();
    io::BufReader::new(held.0.stdout.take().expect("piped output")).read_line(&mut line)?;
    if line.trim() != "held" {
        return Err(io::Error::other("the other program could not open the file"));
    }
    Ok(held)
}

#[cfg(windows)]
impl Drop for HeldOpen {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file::{self, Writer};
    use std::io::Write;

    #[test]
    fn faults_reach_only_their_folder_and_end_with_the_guard() -> io::Result<()> {
        let (sick, healthy) = (tempfile::tempdir()?, tempfile::tempdir()?);
        let data = vec![7u8; 300_000];
        let store = |folder: &Path| -> io::Result<PathBuf> {
            let path = folder.join("file");
            let file = File::create(&path)?;
            Writer::new(&file, 0)?.write_all(&data)?;
            file::sync(&file)?;
            Ok(path)
        };
        for (fault, kind) in [
            (Fault::Full(200_000), io::ErrorKind::StorageFull),
            (Fault::NoProgress, io::ErrorKind::WriteZero),
            (Fault::Sync, io::Error::from_raw_os_error(IO_ERROR).kind()),
        ] {
            let armed = arm(sick.path(), fault);
            assert_eq!(store(sick.path()).unwrap_err().kind(), kind, "{fault:?}");
            assert!(armed.hits() > 0);
            store(healthy.path())?;
        }
        let armed = arm(sick.path(), Fault::Short);
        assert!(std::fs::read(store(sick.path())?)? == data);
        assert!(armed.hits() > 2);
        drop(armed);
        assert!(std::fs::read(store(sick.path())?)? == data);
        Ok(())
    }
}
