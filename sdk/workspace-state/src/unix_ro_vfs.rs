//! Unix non-creating, read-only SQLite VFS and pinned directory authority
//! observer (OUT-18).
//!
//! # Problem solved
//! On Unix, closing any file descriptor to an inode drops every POSIX `fcntl`
//! byte-range lock held by the current process on that inode. Previously, live
//! WAL inspection avoided opening `state.db` and relied on `symlink_metadata`
//! pre/post checks around SQLite's default `"unix"` VFS. That left a TOCTOU
//! window between precheck and SQLite's internal opens:
//! 1. `sqlite3WalOpen` ALWAYS calls `xOpen` with `SQLITE_OPEN_READWRITE |
//!    SQLITE_OPEN_CREATE | SQLITE_OPEN_WAL`, even on a `SQLITE_OPEN_READONLY`
//!    connection — so if `state.db-wal` disappeared in the window, default
//!    `"unix"` VFS would create a brand-new `state.db-wal`.
//! 2. `unixOpenSharedMemory` opens `state.db-shm` with `O_RDWR | O_CREAT |
//!    O_NOFOLLOW` unless URI `readonly_shm=1` is set — so if `state.db-shm`
//!    disappeared in the window, default `"unix"` VFS would create a brand-new
//!    `state.db-shm`, and for a killed owner it would `ftruncate(hShm, 3)` and
//!    rewrite `-shm` on disk during WAL recovery.
//!
//! # Architecture & invariants
//! - Registers a non-default wrapper VFS (`"cs_unix_ro_nocreate"`) delegating
//!   to SQLite's `"unix"` VFS so same-process connections still share
//!   `os_unix.c`'s per-inode `unixInodeInfo` / `unixShmNode` deferred-close
//!   lock tracking (preventing POSIX `fcntl` lock drops when a writer is open
//!   in the same process).
//! - Pins the state directory via an `O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
//!   O_CLOEXEC` descriptor (`PinnedDir`) and verifies exact `(st_dev, st_ino)`,
//!   regular-file type, `st_nlink == 1`, and path-to-inode binding before,
//!   during, and after SQLite access (refusing symlinks, hardlinks, and root
//!   directory substitution).
//! - Live WAL/SHM mode opens `file:///<canon>?mode=ro&readonly_shm=1` via
//!   `"cs_unix_ro_nocreate"`:
//!   - `xOpen(MAIN_DB)` forces `SQLITE_OPEN_READONLY | SQLITE_OPEN_NOFOLLOW`
//!     (no `O_CREAT`).
//!   - `xOpen(WAL)` strips `SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
//!     SQLITE_OPEN_EXCLUSIVE | SQLITE_OPEN_DELETEONCLOSE` and forces
//!     `SQLITE_OPEN_READONLY | SQLITE_OPEN_WAL | SQLITE_OPEN_NOFOLLOW`
//!     (kernel `open()` never receives `O_CREAT`).
//!   - `xOpen` refuses rollback journals, temp files, and any path outside the
//!     pinned canonical leaf set.
//!   - `xShmMap` rejects `bExtend != 0`, verifies pinned `-shm` identity,
//!     relies on `readonly_shm=1` so `unixOpenSharedMemory` ONLY calls
//!     `open(..., O_RDONLY | O_NOFOLLOW)` (zero `O_CREAT`, zero `ftruncate`,
//!     `PROT_READ` mmap only; killed-owner reads use SQLite's private heap-only
//!     `WAL_HEAPMEMORY_MODE` without writing a single byte to disk), and forces
//!     `SQLITE_READONLY` even when reusing an in-process writer's `unixShmNode`.
//!   - `xWrite`, `xTruncate`, `xSync`, `xDelete`, `xLock(>SHARED)`, and
//!     `xShmLock(EXCLUSIVE)` unconditionally return `SQLITE_READONLY`.
//!   - `xShmUnmap` unconditionally forces `deleteFlag = 0`.
//! - Checkpointed `immutable=1` mode is used ONLY when `-wal`, `-shm`, and
//!   `-journal` are absent, the 100-byte SQLite header proves `APPLICATION_ID`
//!   and WAL format (`header[18] == 2 && header[19] == 2`), `fcntl(F_GETLK)`
//!   and non-blocking `flock(LOCK_SH | LOCK_NB)` prove no active writer lock,
//!   and the `"cs_unix_ro_nocreate"` VFS enforces `CheckpointedImmutable`
//!   (forbidding any WAL/SHM/journal/write/create/delete).

use super::{check_identity, AuthoritySeal, LocalExcludedScope, APPLICATION_ID, DATABASE_FILE};
use anyhow::{bail, ensure, Context, Result};
use rusqlite::{ffi, Connection, OpenFlags, Transaction, TransactionBehavior};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::raw::{c_char, c_int, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::{Arc, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;

const UNIX_RO_VFS_NAME: &str = "cs_unix_ro_nocreate";
const UNIX_RO_VFS_NAME_C: &[u8] = b"cs_unix_ro_nocreate\0";
const PARENT_UNIX_VFS_C: &[u8] = b"unix\0";

const MAIN_LEAF: &[u8] = b"state.db\0";
const WAL_LEAF: &[u8] = b"state.db-wal\0";
const SHM_LEAF: &[u8] = b"state.db-shm\0";
const JOURNAL_LEAF: &[u8] = b"state.db-journal\0";
const WITNESS_LEAF: &[u8] = b".cloudsync-state-v1\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct UnixId {
    dev: u64,
    ino: u64,
}

impl UnixId {
    fn from_stat(st: &libc::stat) -> Self {
        Self {
            dev: st.st_dev as u64,
            ino: st.st_ino as u64,
        }
    }

    fn format(self) -> String {
        format!("unix:{}:{}", self.dev, self.ino)
    }
}

fn cstr_from_bytes(bytes: &'static [u8]) -> &'static CStr {
    // All static leaf/VFS byte slices above are NUL-terminated ASCII constants.
    CStr::from_bytes_with_nul(bytes).expect("static NUL-terminated C string")
}

fn path_to_cstring(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes()).context("Unix state path contains interior NUL")
}

fn fstat_fd(fd: c_int) -> io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat(fd, &mut st) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st)
}

fn lstat_path(path: &Path) -> Result<libc::stat> {
    let c_path = path_to_cstring(path)?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::lstat(c_path.as_ptr(), &mut st) };
    if rc != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(st)
}

struct PinnedDir {
    fd: OwnedFd,
    id: UnixId,
    canon_dir: PathBuf,
}

impl PinnedDir {
    fn open(dir: &Path) -> Result<Self> {
        let c_dir = path_to_cstring(dir)?;
        let raw_fd = unsafe {
            libc::open(
                c_dir.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("failed to pin state directory {}", dir.display()));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let st = fstat_fd(fd.as_raw_fd())?;
        ensure!(
            (st.st_mode & libc::S_IFMT) == libc::S_IFDIR,
            "workspace state directory is not ordinary"
        );
        let id = UnixId::from_stat(&st);
        let canon_dir = dir.canonicalize()?;
        let canon_st = lstat_path(&canon_dir)?;
        ensure!(
            (canon_st.st_mode & libc::S_IFMT) == libc::S_IFDIR
                && UnixId::from_stat(&canon_st) == id,
            "workspace state directory canonical identity mismatch; HOLD"
        );
        Ok(Self { fd, id, canon_dir })
    }

    fn stat_leaf(&self, leaf: &'static [u8]) -> Result<Option<libc::stat>> {
        let c_leaf = cstr_from_bytes(leaf);
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::fstatat(
                self.fd.as_raw_fd(),
                c_leaf.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(err.into());
        }
        Ok(Some(st))
    }

    fn ordinary_regular(&self, leaf: &'static [u8]) -> Result<(UnixId, libc::stat)> {
        let st = self
            .stat_leaf(leaf)?
            .context("expected workspace state artifact absent")?;
        ensure!(
            (st.st_mode & libc::S_IFMT) == libc::S_IFREG && st.st_nlink == 1,
            "nonordinary state identity"
        );
        Ok((UnixId::from_stat(&st), st))
    }

    fn open_leaf_readonly(&self, leaf: &'static [u8]) -> Result<(File, UnixId, libc::stat)> {
        let c_leaf = cstr_from_bytes(leaf);
        let raw_fd = unsafe {
            libc::openat(
                self.fd.as_raw_fd(),
                c_leaf.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let file = unsafe { File::from_raw_fd(raw_fd) };
        let st = fstat_fd(file.as_raw_fd())?;
        ensure!(
            (st.st_mode & libc::S_IFMT) == libc::S_IFREG && st.st_nlink == 1,
            "nonordinary state identity"
        );
        Ok((file, UnixId::from_stat(&st), st))
    }

    fn verify_still_at_path(&self, dir: &Path) -> Result<()> {
        let held_st = fstat_fd(self.fd.as_raw_fd())?;
        ensure!(
            (held_st.st_mode & libc::S_IFMT) == libc::S_IFDIR
                && UnixId::from_stat(&held_st) == self.id,
            "pinned workspace state directory identity changed; HOLD"
        );
        let c_dir = path_to_cstring(dir)?;
        let raw_fd = unsafe {
            libc::open(
                c_dir.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error())
                .context("workspace state directory substituted or removed; HOLD");
        }
        let recheck_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let recheck_st = fstat_fd(recheck_fd.as_raw_fd())?;
        ensure!(
            (recheck_st.st_mode & libc::S_IFMT) == libc::S_IFDIR
                && UnixId::from_stat(&recheck_st) == self.id,
            "workspace state root directory substituted; HOLD"
        );
        let canon_st = lstat_path(&self.canon_dir)?;
        ensure!(
            (canon_st.st_mode & libc::S_IFMT) == libc::S_IFDIR
                && UnixId::from_stat(&canon_st) == self.id,
            "workspace state canonical root substituted; HOLD"
        );
        Ok(())
    }

    /// Verify `.cloudsync-state-v1` directly via `dir_fd` (`openat` with
    /// `O_NOFOLLOW`). SQLite never opens the witness file, so closing this fd
    /// cannot disturb SQLite POSIX `fcntl` locks.
    fn read_witness_verified(&self) -> Result<UnixId> {
        let (f, key, _) = self
            .open_leaf_readonly(WITNESS_LEAF)
            .context("state authority witness absent or nonordinary")?;
        let mut bytes = Vec::new();
        (&f).take(257).read_to_end(&mut bytes)?;
        let expected = format!("CSST-WITNESS-V1\n{}\n", self.id.format()).into_bytes();
        ensure!(
            bytes == expected,
            "workspace state authority witness binding/corruption"
        );
        let (recheck_key, _) = self.ordinary_regular(WITNESS_LEAF)?;
        ensure!(recheck_key == key, "authority witness replaced");
        Ok(key)
    }
}

#[derive(Debug, PartialEq, Eq)]
struct CheckpointedProof {
    id: UnixId,
    size: i64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
    header: [u8; 100],
}

/// Strictly prove that `state.db` is checkpointed and has no active writer
/// before admitting `immutable=1` URI inspection:
/// - Zero `-wal`, `-shm`, or `-journal` sidecars in `dir_fd`.
/// - Ordinary regular `state.db` (`O_NOFOLLOW`, `nlink == 1`).
/// - Valid 100-byte SQLite header with `APPLICATION_ID` AND WAL format
///   (`header[18] == 2 && header[19] == 2`).
/// - `fcntl(F_GETLK, F_WRLCK)` over the entire file reports `F_UNLCK` (no
///   cross-process SQLite POSIX lock).
/// - Non-blocking `flock(LOCK_SH | LOCK_NB)` succeeds (no active exclusive
///   `flock` writer).
/// - Post-read recheck confirms no sidecars appeared and `dev:ino` is unchanged.
fn prove_checkpointed_main(pinned: &PinnedDir) -> Result<CheckpointedProof> {
    for sidecar in [WAL_LEAF, SHM_LEAF, JOURNAL_LEAF] {
        ensure!(
            pinned.stat_leaf(sidecar)?.is_none(),
            "state main not checkpointed or actively open; HOLD"
        );
    }
    let (mut file, id, st) = pinned.open_leaf_readonly(MAIN_LEAF)?;
    let mut header = [0u8; 100];
    file.read_exact(&mut header)?;
    ensure!(
        &header[..16] == b"SQLite format 3\0"
            && header[18] == 2
            && header[19] == 2
            && i64::from(u32::from_be_bytes(header[68..72].try_into()?)) == APPLICATION_ID,
        "foreign, non-WAL, or corrupt state main header; HOLD"
    );

    // Cross-process SQLite POSIX lock check (F_GETLK does not acquire or drop locks).
    let mut fl: libc::flock = unsafe { std::mem::zeroed() };
    fl.l_type = libc::F_WRLCK as _;
    fl.l_whence = libc::SEEK_SET as _;
    fl.l_start = 0;
    fl.l_len = 0;
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &mut fl) } != 0 {
        return Err(io::Error::last_os_error())
            .context("unable to verify no active POSIX lock on checkpointed state.db; HOLD");
    }
    ensure!(
        fl.l_type == libc::F_UNLCK as libc::c_short,
        "active POSIX lock detected on state.db; refuse immutable=1; HOLD"
    );

    // Non-blocking shared BSD flock probe to detect any exclusive flock writer.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0 {
        let err = io::Error::last_os_error();
        bail!("active flock writer or unavailable lock proof on state.db ({err}); HOLD");
    }
    let _ = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
    drop(file);

    for sidecar in [WAL_LEAF, SHM_LEAF, JOURNAL_LEAF] {
        ensure!(
            pinned.stat_leaf(sidecar)?.is_none(),
            "sidecar appeared during checkpointed proof; HOLD"
        );
    }
    let (recheck_id, _) = pinned.ordinary_regular(MAIN_LEAF)?;
    ensure!(recheck_id == id, "checkpointed state replaced");

    Ok(CheckpointedProof {
        id,
        size: st.st_size as i64,
        mtime_sec: st.st_mtime as i64,
        mtime_nsec: st.st_mtime_nsec as i64,
        ctime_sec: st.st_ctime as i64,
        ctime_nsec: st.st_ctime_nsec as i64,
        header,
    })
}

pub(super) fn build_file_uri(canon_main: &Path, query: &str) -> Result<String> {
    let bytes = canon_main.as_os_str().as_bytes();
    ensure!(
        bytes.starts_with(b"/") && !bytes.starts_with(b"//") && !bytes.contains(&0),
        "Unix SQLite state inspection requires local absolute path"
    );
    let mut encoded = String::with_capacity(bytes.len() + query.len() + 16);
    encoded.push_str("file:///");
    for &b in &bytes[1..] {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~') {
            encoded.push(char::from(b));
        } else {
            use std::fmt::Write;
            let _ = write!(&mut encoded, "%{b:02X}");
        }
    }
    encoded.push('?');
    encoded.push_str(query);
    Ok(encoded)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PinMode {
    CheckpointedImmutable,
    LiveWal { wal_id: UnixId, shm_id: UnixId },
}

struct LivePinScope {
    dir_path: PathBuf,
    pinned: PinnedDir,
    canon_main: Vec<u8>,
    canon_wal: Vec<u8>,
    canon_shm: Vec<u8>,
    canon_journal: Vec<u8>,
    main_id: UnixId,
    mode: PinMode,
}

impl LivePinScope {
    fn new(dir: &Path, pinned: PinnedDir, main_id: UnixId, mode: PinMode) -> Result<Arc<Self>> {
        let canon_main = pinned.canon_dir.join(DATABASE_FILE);
        let canon_wal = pinned.canon_dir.join("state.db-wal");
        let canon_shm = pinned.canon_dir.join("state.db-shm");
        let canon_journal = pinned.canon_dir.join("state.db-journal");
        Ok(Arc::new(Self {
            dir_path: dir.to_path_buf(),
            pinned,
            canon_main: canon_main.as_os_str().as_bytes().to_vec(),
            canon_wal: canon_wal.as_os_str().as_bytes().to_vec(),
            canon_shm: canon_shm.as_os_str().as_bytes().to_vec(),
            canon_journal: canon_journal.as_os_str().as_bytes().to_vec(),
            main_id,
            mode,
        }))
    }

    fn verify_dir(&self) -> bool {
        self.pinned.verify_still_at_path(&self.dir_path).is_ok()
    }

    fn verify_leaf(&self, leaf: &'static [u8], expected: UnixId) -> Result<bool> {
        match self.pinned.stat_leaf(leaf)? {
            None => Ok(false),
            Some(st) => {
                ensure!(
                    (st.st_mode & libc::S_IFMT) == libc::S_IFREG
                        && st.st_nlink == 1
                        && UnixId::from_stat(&st) == expected,
                    "pinned state artifact substituted or nonordinary"
                );
                Ok(true)
            }
        }
    }
}

thread_local! {
    static CURRENT_SCOPE: RefCell<Option<Arc<LivePinScope>>> = const { RefCell::new(None) };
}

struct ScopeGuard {
    previous: Option<Arc<LivePinScope>>,
}

impl ScopeGuard {
    fn enter(scope: Arc<LivePinScope>) -> Self {
        let previous = CURRENT_SCOPE.with(|slot| slot.borrow_mut().replace(scope));
        Self { previous }
    }
}

impl Drop for ScopeGuard {
    fn drop(&mut self) {
        let prev = self.previous.take();
        CURRENT_SCOPE.with(|slot| {
            *slot.borrow_mut() = prev;
        });
    }
}

fn current_scope() -> Option<Arc<LivePinScope>> {
    CURRENT_SCOPE.with(|slot| slot.borrow().clone())
}

/// Observations hold this shared, a connection for writing holds it exclusively while
/// it opens.
///
/// All connections of a process to one database share one mapping of `-shm`, and the
/// first of them decides its mode. If that is an observer (`readonly_shm=1`), a writer
/// that joins gets `SQLITE_READONLY` for every change until it is closed. A writer that
/// is already open has a writable mapping, which observers can share, so neither waits
/// for the other.
static OPENING: RwLock<()> = RwLock::new(());

thread_local! {
    static OBSERVATIONS: Cell<usize> = const { Cell::new(0) };
}

/// One observation of this thread. Only the outermost holds the lock: a second
/// request would wait for a writer that waits for the first one.
struct Observing {
    _lock: Option<RwLockReadGuard<'static, ()>>,
}

impl Observing {
    fn enter() -> Self {
        let outer = OBSERVATIONS.get();
        let _lock =
            (outer == 0).then(|| OPENING.read().unwrap_or_else(PoisonError::into_inner));
        OBSERVATIONS.set(outer + 1);
        Self { _lock }
    }
}

impl Drop for Observing {
    fn drop(&mut self) {
        OBSERVATIONS.set(OBSERVATIONS.get() - 1);
    }
}

/// Keep the guard until the new connection has read the database once.
pub(super) fn opening_for_writing() -> Result<RwLockWriteGuard<'static, ()>> {
    // This thread would wait for itself.
    ensure!(
        OBSERVATIONS.get() == 0,
        "workspace state opened for writing during its own observation; HOLD"
    );
    Ok(OPENING.write().unwrap_or_else(PoisonError::into_inner))
}

#[cfg(test)]
mod test_hooks {
    use std::cell::RefCell;

    pub type Hook = Box<dyn FnMut()>;

    #[derive(Default)]
    struct Hooks {
        before_connect: Option<Hook>,
        before_kernel_wal_open: Option<Hook>,
        before_kernel_shm_map: Option<Hook>,
    }

    thread_local! {
        static HOOKS: RefCell<Hooks> = RefCell::new(Hooks::default());
    }

    pub struct HookGuard;

    impl Drop for HookGuard {
        fn drop(&mut self) {
            HOOKS.with(|h| {
                *h.borrow_mut() = Hooks::default();
            });
        }
    }

    pub fn install(
        before_connect: Option<Hook>,
        before_kernel_wal_open: Option<Hook>,
        before_kernel_shm_map: Option<Hook>,
    ) -> HookGuard {
        HOOKS.with(|h| {
            *h.borrow_mut() = Hooks {
                before_connect,
                before_kernel_wal_open,
                before_kernel_shm_map,
            };
        });
        HookGuard
    }

    pub fn fire_before_connect() {
        HOOKS.with(|h| {
            if let Some(cb) = h.borrow_mut().before_connect.as_mut() {
                cb();
            }
        });
    }

    pub fn fire_before_kernel_wal_open() {
        HOOKS.with(|h| {
            if let Some(cb) = h.borrow_mut().before_kernel_wal_open.as_mut() {
                cb();
            }
        });
    }

    pub fn fire_before_kernel_shm_map() {
        HOOKS.with(|h| {
            if let Some(cb) = h.borrow_mut().before_kernel_shm_map.as_mut() {
                cb();
            }
        });
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum FileKind {
    MainDb = 1,
    Wal = 2,
}

#[repr(C)]
struct WrapperFile {
    base: ffi::sqlite3_file,
    scope: *const LivePinScope,
    kind: FileKind,
}

const INNER_OFFSET: usize = (std::mem::size_of::<WrapperFile>() + 15) & !15;

#[inline]
unsafe fn inner_file(p_file: *mut ffi::sqlite3_file) -> *mut ffi::sqlite3_file {
    (p_file as *mut u8).add(INNER_OFFSET) as *mut ffi::sqlite3_file
}

#[inline]
unsafe fn wrapper_scope<'a>(p_file: *mut ffi::sqlite3_file) -> Option<&'a LivePinScope> {
    let wf = p_file as *const WrapperFile;
    if wf.is_null() || (*wf).scope.is_null() {
        None
    } else {
        Some(&*(*wf).scope)
    }
}

unsafe fn close_inner_file(inner: *mut ffi::sqlite3_file) -> c_int {
    if inner.is_null() || (*inner).pMethods.is_null() {
        return ffi::SQLITE_OK;
    }
    let methods = (*inner).pMethods;
    if let Some(close_fn) = (*methods).xClose {
        close_fn(inner)
    } else {
        ffi::SQLITE_OK
    }
}

unsafe extern "C" fn file_x_close(p_file: *mut ffi::sqlite3_file) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if p_file.is_null() {
            return ffi::SQLITE_OK;
        }
        let inner = inner_file(p_file);
        let rc = close_inner_file(inner);
        let wf = p_file as *mut WrapperFile;
        if !(*wf).scope.is_null() {
            drop(Arc::from_raw((*wf).scope));
            (*wf).scope = ptr::null();
        }
        (*p_file).pMethods = ptr::null();
        rc
    }))
    .unwrap_or(ffi::SQLITE_IOERR_CLOSE)
}

unsafe extern "C" fn file_x_read(
    p_file: *mut ffi::sqlite3_file,
    buf: *mut c_void,
    i_amt: c_int,
    i_ofst: ffi::sqlite3_int64,
) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let inner = inner_file(p_file);
        match (*(*inner).pMethods).xRead {
            Some(f) => f(inner, buf, i_amt, i_ofst),
            None => ffi::SQLITE_IOERR_READ,
        }
    }))
    .unwrap_or(ffi::SQLITE_IOERR_READ)
}

unsafe extern "C" fn file_x_write(
    _p_file: *mut ffi::sqlite3_file,
    _buf: *const c_void,
    _i_amt: c_int,
    _i_ofst: ffi::sqlite3_int64,
) -> c_int {
    ffi::SQLITE_READONLY
}

unsafe extern "C" fn file_x_truncate(
    _p_file: *mut ffi::sqlite3_file,
    _size: ffi::sqlite3_int64,
) -> c_int {
    ffi::SQLITE_READONLY
}

unsafe extern "C" fn file_x_sync(_p_file: *mut ffi::sqlite3_file, _flags: c_int) -> c_int {
    ffi::SQLITE_READONLY
}

unsafe extern "C" fn file_x_file_size(
    p_file: *mut ffi::sqlite3_file,
    p_size: *mut ffi::sqlite3_int64,
) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let inner = inner_file(p_file);
        match (*(*inner).pMethods).xFileSize {
            Some(f) => f(inner, p_size),
            None => ffi::SQLITE_IOERR_FSTAT,
        }
    }))
    .unwrap_or(ffi::SQLITE_IOERR_FSTAT)
}

unsafe extern "C" fn file_x_lock(p_file: *mut ffi::sqlite3_file, level: c_int) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // Never allow RESERVED/PENDING/EXCLUSIVE locks from a read-only observer;
        // this also guarantees sqlite3WalClose can never acquire EXCLUSIVE to
        // auto-checkpoint or unlink WAL/SHM.
        if level > ffi::SQLITE_LOCK_SHARED {
            return ffi::SQLITE_READONLY;
        }
        let inner = inner_file(p_file);
        match (*(*inner).pMethods).xLock {
            Some(f) => f(inner, level),
            None => ffi::SQLITE_IOERR_LOCK,
        }
    }))
    .unwrap_or(ffi::SQLITE_IOERR_LOCK)
}

unsafe extern "C" fn file_x_unlock(p_file: *mut ffi::sqlite3_file, level: c_int) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let inner = inner_file(p_file);
        match (*(*inner).pMethods).xUnlock {
            Some(f) => f(inner, level),
            None => ffi::SQLITE_IOERR_UNLOCK,
        }
    }))
    .unwrap_or(ffi::SQLITE_IOERR_UNLOCK)
}

unsafe extern "C" fn file_x_check_reserved_lock(
    p_file: *mut ffi::sqlite3_file,
    p_res_out: *mut c_int,
) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let inner = inner_file(p_file);
        match (*(*inner).pMethods).xCheckReservedLock {
            Some(f) => f(inner, p_res_out),
            None => ffi::SQLITE_IOERR_CHECKRESERVEDLOCK,
        }
    }))
    .unwrap_or(ffi::SQLITE_IOERR_CHECKRESERVEDLOCK)
}

unsafe extern "C" fn file_x_file_control(
    p_file: *mut ffi::sqlite3_file,
    op: c_int,
    p_arg: *mut c_void,
) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        match op {
            ffi::SQLITE_FCNTL_FILE_POINTER => {
                if !p_arg.is_null() {
                    *(p_arg as *mut *mut ffi::sqlite3_file) = p_file;
                }
                return ffi::SQLITE_OK;
            }
            ffi::SQLITE_FCNTL_MMAP_SIZE => {
                if !p_arg.is_null() {
                    *(p_arg as *mut ffi::sqlite3_int64) = 0;
                }
                return ffi::SQLITE_OK;
            }
            ffi::SQLITE_FCNTL_PERSIST_WAL => {
                // Report persistent WAL to prevent any close-time unlink attempt.
                if !p_arg.is_null() && *(p_arg as *const c_int) < 0 {
                    *(p_arg as *mut c_int) = 1;
                }
                return ffi::SQLITE_OK;
            }
            ffi::SQLITE_FCNTL_SIZE_HINT
            | ffi::SQLITE_FCNTL_CHUNK_SIZE
            | ffi::SQLITE_FCNTL_OVERWRITE
            | ffi::SQLITE_FCNTL_SYNC
            | ffi::SQLITE_FCNTL_COMMIT_PHASETWO
            | ffi::SQLITE_FCNTL_BEGIN_ATOMIC_WRITE
            | ffi::SQLITE_FCNTL_COMMIT_ATOMIC_WRITE
            | ffi::SQLITE_FCNTL_ROLLBACK_ATOMIC_WRITE
            | ffi::SQLITE_FCNTL_RESERVE_BYTES => {
                return ffi::SQLITE_NOTFOUND;
            }
            _ => {}
        }
        let inner = inner_file(p_file);
        match (*(*inner).pMethods).xFileControl {
            Some(f) => f(inner, op, p_arg),
            None => ffi::SQLITE_NOTFOUND,
        }
    }))
    .unwrap_or(ffi::SQLITE_ERROR)
}

unsafe extern "C" fn file_x_sector_size(p_file: *mut ffi::sqlite3_file) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let inner = inner_file(p_file);
        match (*(*inner).pMethods).xSectorSize {
            Some(f) => f(inner),
            None => 4096,
        }
    }))
    .unwrap_or(4096)
}

unsafe extern "C" fn file_x_device_characteristics(p_file: *mut ffi::sqlite3_file) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let inner = inner_file(p_file);
        match (*(*inner).pMethods).xDeviceCharacteristics {
            Some(f) => f(inner),
            None => 0,
        }
    }))
    .unwrap_or(0)
}

unsafe extern "C" fn file_x_shm_map(
    p_file: *mut ffi::sqlite3_file,
    i_pg: c_int,
    pgsz: c_int,
    b_extend: c_int,
    pp: *mut *mut c_void,
) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if !pp.is_null() {
            *pp = ptr::null_mut();
        }
        let wf = p_file as *const WrapperFile;
        if (*wf).kind != FileKind::MainDb {
            return ffi::SQLITE_READONLY;
        }
        // Never extend or write to -shm.
        if b_extend != 0 {
            return ffi::SQLITE_READONLY;
        }
        let Some(scope) = wrapper_scope(p_file) else {
            return ffi::SQLITE_CANTOPEN;
        };
        let PinMode::LiveWal { shm_id, .. } = scope.mode else {
            return ffi::SQLITE_READONLY;
        };
        if !scope.verify_dir() {
            return ffi::SQLITE_CANTOPEN;
        }
        match scope.verify_leaf(SHM_LEAF, shm_id) {
            Ok(true) => {}
            _ => return ffi::SQLITE_CANTOPEN,
        }

        // Test hook positioned AFTER our fstatat precheck and BEFORE SQLite's
        // unixOpenSharedMemory -> open(O_RDONLY|O_NOFOLLOW), proving that even
        // a 1-ns disappearance race creates ZERO -shm files.
        #[cfg(test)]
        test_hooks::fire_before_kernel_shm_map();

        let inner = inner_file(p_file);
        let Some(inner_shm_map) = (*(*inner).pMethods).xShmMap else {
            return ffi::SQLITE_CANTOPEN;
        };
        let rc = inner_shm_map(inner, i_pg, pgsz, 0, pp);

        // Re-verify pinned -shm identity after open/map.
        if !scope.verify_dir() || !matches!(scope.verify_leaf(SHM_LEAF, shm_id), Ok(true)) {
            if !pp.is_null() {
                *pp = ptr::null_mut();
            }
            return ffi::SQLITE_CANTOPEN;
        }

        if rc == ffi::SQLITE_OK {
            // Even when sharing an in-process writer's unixShmNode (which was
            // opened O_RDWR), force WAL_SHM_RDONLY so this observer never
            // writes to aReadMark[] or acquires exclusive SHM locks.
            if pp.is_null() || (*pp).is_null() {
                if i_pg == 0 {
                    ffi::SQLITE_READONLY
                } else {
                    ffi::SQLITE_IOERR_SHMSIZE
                }
            } else {
                ffi::SQLITE_READONLY
            }
        } else {
            rc
        }
    }))
    .unwrap_or(ffi::SQLITE_IOERR_SHMMAP)
}

unsafe extern "C" fn file_x_shm_lock(
    p_file: *mut ffi::sqlite3_file,
    offset: c_int,
    n: c_int,
    flags: c_int,
) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let wf = p_file as *const WrapperFile;
        if (*wf).kind != FileKind::MainDb {
            return ffi::SQLITE_READONLY;
        }
        let Some(scope) = wrapper_scope(p_file) else {
            return ffi::SQLITE_IOERR_SHMLOCK;
        };
        if !matches!(scope.mode, PinMode::LiveWal { .. }) {
            return ffi::SQLITE_READONLY;
        }
        if (flags & ffi::SQLITE_SHM_LOCK) != 0 && (flags & ffi::SQLITE_SHM_EXCLUSIVE) != 0 {
            return ffi::SQLITE_READONLY;
        }
        let inner = inner_file(p_file);
        match (*(*inner).pMethods).xShmLock {
            Some(f) => f(inner, offset, n, flags),
            None => ffi::SQLITE_IOERR_SHMLOCK,
        }
    }))
    .unwrap_or(ffi::SQLITE_IOERR_SHMLOCK)
}

unsafe extern "C" fn file_x_shm_barrier(p_file: *mut ffi::sqlite3_file) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let inner = inner_file(p_file);
        if let Some(f) = (*(*inner).pMethods).xShmBarrier {
            f(inner);
        }
    }));
}

unsafe extern "C" fn file_x_shm_unmap(p_file: *mut ffi::sqlite3_file, _delete_flag: c_int) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let inner = inner_file(p_file);
        match (*(*inner).pMethods).xShmUnmap {
            // NEVER pass deleteFlag = 1 from a read-only observer.
            Some(f) => f(inner, 0),
            None => ffi::SQLITE_OK,
        }
    }))
    .unwrap_or(ffi::SQLITE_OK)
}

static WRAPPER_IO_METHODS: ffi::sqlite3_io_methods = ffi::sqlite3_io_methods {
    iVersion: 2,
    xClose: Some(file_x_close),
    xRead: Some(file_x_read),
    xWrite: Some(file_x_write),
    xTruncate: Some(file_x_truncate),
    xSync: Some(file_x_sync),
    xFileSize: Some(file_x_file_size),
    xLock: Some(file_x_lock),
    xUnlock: Some(file_x_unlock),
    xCheckReservedLock: Some(file_x_check_reserved_lock),
    xFileControl: Some(file_x_file_control),
    xSectorSize: Some(file_x_sector_size),
    xDeviceCharacteristics: Some(file_x_device_characteristics),
    xShmMap: Some(file_x_shm_map),
    xShmLock: Some(file_x_shm_lock),
    xShmBarrier: Some(file_x_shm_barrier),
    xShmUnmap: Some(file_x_shm_unmap),
    xFetch: None,
    xUnfetch: None,
};

unsafe fn parent_vfs(p_vfs: *mut ffi::sqlite3_vfs) -> Option<*mut ffi::sqlite3_vfs> {
    if p_vfs.is_null() || (*p_vfs).pAppData.is_null() {
        None
    } else {
        Some((*p_vfs).pAppData as *mut ffi::sqlite3_vfs)
    }
}

unsafe extern "C" fn vfs_x_open(
    p_vfs: *mut ffi::sqlite3_vfs,
    z_name: ffi::sqlite3_filename,
    p_file: *mut ffi::sqlite3_file,
    flags: c_int,
    p_out_flags: *mut c_int,
) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if p_file.is_null() {
            return ffi::SQLITE_CANTOPEN;
        }
        (*p_file).pMethods = ptr::null();

        if z_name.is_null() {
            // Refuse anonymous temp files.
            return ffi::SQLITE_CANTOPEN;
        }
        let Some(parent) = parent_vfs(p_vfs) else {
            return ffi::SQLITE_CANTOPEN;
        };
        let Some(parent_open) = (*parent).xOpen else {
            return ffi::SQLITE_CANTOPEN;
        };
        let Some(scope) = current_scope() else {
            return ffi::SQLITE_CANTOPEN;
        };
        if !scope.verify_dir() {
            return ffi::SQLITE_CANTOPEN;
        }

        let z_bytes = CStr::from_ptr(z_name).to_bytes();
        let file_type = flags & 0x000F_FF00;

        let (kind, leaf, expected_id, open_flags) = match file_type {
            ffi::SQLITE_OPEN_MAIN_DB => {
                if z_bytes != scope.canon_main.as_slice() {
                    return ffi::SQLITE_CANTOPEN;
                }
                if (flags & ffi::SQLITE_OPEN_READONLY) == 0
                    || (flags
                        & (ffi::SQLITE_OPEN_READWRITE
                            | ffi::SQLITE_OPEN_CREATE
                            | ffi::SQLITE_OPEN_EXCLUSIVE
                            | ffi::SQLITE_OPEN_DELETEONCLOSE))
                        != 0
                {
                    return ffi::SQLITE_READONLY;
                }
                (
                    FileKind::MainDb,
                    MAIN_LEAF,
                    scope.main_id,
                    (flags & ffi::SQLITE_OPEN_URI)
                        | ffi::SQLITE_OPEN_READONLY
                        | ffi::SQLITE_OPEN_MAIN_DB
                        | ffi::SQLITE_OPEN_NOFOLLOW,
                )
            }
            ffi::SQLITE_OPEN_WAL => {
                let PinMode::LiveWal { wal_id, .. } = scope.mode else {
                    return ffi::SQLITE_CANTOPEN;
                };
                if z_bytes != scope.canon_wal.as_slice() {
                    return ffi::SQLITE_CANTOPEN;
                }
                // sqlite3WalOpen always requests READWRITE|CREATE|WAL. Strip
                // all create/write flags so unixOpen passes O_RDONLY|O_NOFOLLOW
                // to the kernel and can NEVER create a -wal file.
                (
                    FileKind::Wal,
                    WAL_LEAF,
                    wal_id,
                    ffi::SQLITE_OPEN_READONLY | ffi::SQLITE_OPEN_WAL | ffi::SQLITE_OPEN_NOFOLLOW,
                )
            }
            _ => {
                // Refuse rollback journals, super-journals, subjournals, temp DBs.
                return ffi::SQLITE_CANTOPEN;
            }
        };

        if !matches!(scope.verify_leaf(leaf, expected_id), Ok(true)) {
            return ffi::SQLITE_CANTOPEN;
        }

        // Test hook positioned AFTER our fstatat precheck and BEFORE unixOpen
        // invokes open(O_RDONLY|O_NOFOLLOW), proving that even a 1-ns -wal
        // disappearance race creates ZERO -wal files.
        #[cfg(test)]
        if kind == FileKind::Wal {
            test_hooks::fire_before_kernel_wal_open();
        }

        let inner = inner_file(p_file);
        ptr::write_bytes(inner as *mut u8, 0, (*parent).szOsFile as usize);
        let mut child_out_flags: c_int = 0;
        let rc = parent_open(parent, z_name, inner, open_flags, &mut child_out_flags);
        if rc != ffi::SQLITE_OK {
            return rc;
        }

        // Re-verify pinned directory and exact file identity after open.
        if !scope.verify_dir() || !matches!(scope.verify_leaf(leaf, expected_id), Ok(true)) {
            let _ = close_inner_file(inner);
            (*p_file).pMethods = ptr::null();
            return ffi::SQLITE_CANTOPEN;
        }

        if !p_out_flags.is_null() {
            *p_out_flags = (child_out_flags
                & !(ffi::SQLITE_OPEN_READWRITE
                    | ffi::SQLITE_OPEN_CREATE
                    | ffi::SQLITE_OPEN_EXCLUSIVE
                    | ffi::SQLITE_OPEN_DELETEONCLOSE))
                | ffi::SQLITE_OPEN_READONLY;
        }

        let wf = p_file as *mut WrapperFile;
        (*wf).scope = Arc::into_raw(scope);
        (*wf).kind = kind;
        (*wf).base.pMethods = &WRAPPER_IO_METHODS;
        ffi::SQLITE_OK
    }))
    .unwrap_or(ffi::SQLITE_CANTOPEN)
}

unsafe extern "C" fn vfs_x_delete(
    _p_vfs: *mut ffi::sqlite3_vfs,
    _z_name: *const c_char,
    _sync_dir: c_int,
) -> c_int {
    ffi::SQLITE_READONLY
}

unsafe extern "C" fn vfs_x_access(
    _p_vfs: *mut ffi::sqlite3_vfs,
    z_name: *const c_char,
    flags: c_int,
    p_res_out: *mut c_int,
) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if p_res_out.is_null() || z_name.is_null() {
            return ffi::SQLITE_IOERR_ACCESS;
        }
        *p_res_out = 0;
        if flags == ffi::SQLITE_ACCESS_READWRITE {
            return ffi::SQLITE_OK;
        }
        let Some(scope) = current_scope() else {
            return ffi::SQLITE_IOERR_ACCESS;
        };
        if !scope.verify_dir() {
            return ffi::SQLITE_IOERR_ACCESS;
        }
        let z_bytes = CStr::from_ptr(z_name).to_bytes();
        if z_bytes == scope.canon_main.as_slice() {
            return match scope.verify_leaf(MAIN_LEAF, scope.main_id) {
                Ok(present) => {
                    *p_res_out = c_int::from(present);
                    ffi::SQLITE_OK
                }
                Err(_) => ffi::SQLITE_IOERR_ACCESS,
            };
        }
        if z_bytes == scope.canon_wal.as_slice() {
            return match scope.mode {
                PinMode::LiveWal { wal_id, .. } => match scope.verify_leaf(WAL_LEAF, wal_id) {
                    Ok(present) => {
                        *p_res_out = c_int::from(present);
                        ffi::SQLITE_OK
                    }
                    Err(_) => ffi::SQLITE_IOERR_ACCESS,
                },
                PinMode::CheckpointedImmutable => match scope.pinned.stat_leaf(WAL_LEAF) {
                    Ok(None) => ffi::SQLITE_OK,
                    _ => ffi::SQLITE_IOERR_ACCESS,
                },
            };
        }
        if z_bytes == scope.canon_shm.as_slice() {
            return match scope.mode {
                PinMode::LiveWal { shm_id, .. } => match scope.verify_leaf(SHM_LEAF, shm_id) {
                    Ok(present) => {
                        *p_res_out = c_int::from(present);
                        ffi::SQLITE_OK
                    }
                    Err(_) => ffi::SQLITE_IOERR_ACCESS,
                },
                PinMode::CheckpointedImmutable => match scope.pinned.stat_leaf(SHM_LEAF) {
                    Ok(None) => ffi::SQLITE_OK,
                    _ => ffi::SQLITE_IOERR_ACCESS,
                },
            };
        }
        if z_bytes == scope.canon_journal.as_slice() {
            return match scope.pinned.stat_leaf(JOURNAL_LEAF) {
                Ok(None) => ffi::SQLITE_OK,
                Ok(Some(_)) => {
                    *p_res_out = 1;
                    ffi::SQLITE_IOERR_ACCESS
                }
                Err(_) => ffi::SQLITE_IOERR_ACCESS,
            };
        }
        ffi::SQLITE_OK
    }))
    .unwrap_or(ffi::SQLITE_IOERR_ACCESS)
}

unsafe extern "C" fn vfs_x_full_pathname(
    p_vfs: *mut ffi::sqlite3_vfs,
    z_name: *const c_char,
    n_out: c_int,
    z_out: *mut c_char,
) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(parent) = parent_vfs(p_vfs) else {
            return ffi::SQLITE_CANTOPEN;
        };
        match (*parent).xFullPathname {
            Some(f) => f(parent, z_name, n_out, z_out),
            None => ffi::SQLITE_CANTOPEN,
        }
    }))
    .unwrap_or(ffi::SQLITE_CANTOPEN)
}

unsafe extern "C" fn vfs_x_randomness(
    p_vfs: *mut ffi::sqlite3_vfs,
    n_byte: c_int,
    z_out: *mut c_char,
) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(parent) = parent_vfs(p_vfs) else {
            return 0;
        };
        match (*parent).xRandomness {
            Some(f) => f(parent, n_byte, z_out),
            None => 0,
        }
    }))
    .unwrap_or(0)
}

unsafe extern "C" fn vfs_x_sleep(p_vfs: *mut ffi::sqlite3_vfs, microseconds: c_int) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(parent) = parent_vfs(p_vfs) else {
            return 0;
        };
        match (*parent).xSleep {
            Some(f) => f(parent, microseconds),
            None => 0,
        }
    }))
    .unwrap_or(0)
}

unsafe extern "C" fn vfs_x_current_time(p_vfs: *mut ffi::sqlite3_vfs, out: *mut f64) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(parent) = parent_vfs(p_vfs) else {
            return ffi::SQLITE_ERROR;
        };
        match (*parent).xCurrentTime {
            Some(f) => f(parent, out),
            None => ffi::SQLITE_ERROR,
        }
    }))
    .unwrap_or(ffi::SQLITE_ERROR)
}

unsafe extern "C" fn vfs_x_get_last_error(
    p_vfs: *mut ffi::sqlite3_vfs,
    n_buf: c_int,
    z_buf: *mut c_char,
) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(parent) = parent_vfs(p_vfs) else {
            return 0;
        };
        match (*parent).xGetLastError {
            Some(f) => f(parent, n_buf, z_buf),
            None => 0,
        }
    }))
    .unwrap_or(0)
}

unsafe extern "C" fn vfs_x_current_time_int64(
    p_vfs: *mut ffi::sqlite3_vfs,
    out: *mut ffi::sqlite3_int64,
) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(parent) = parent_vfs(p_vfs) else {
            return ffi::SQLITE_ERROR;
        };
        match (*parent).xCurrentTimeInt64 {
            Some(f) => f(parent, out),
            None => ffi::SQLITE_ERROR,
        }
    }))
    .unwrap_or(ffi::SQLITE_ERROR)
}

fn ensure_vfs_registered() -> Result<()> {
    static REGISTERED: OnceLock<std::result::Result<(), String>> = OnceLock::new();
    let res = REGISTERED.get_or_init(|| {
        let init_rc = unsafe { ffi::sqlite3_initialize() };
        if init_rc != ffi::SQLITE_OK {
            return Err(format!("sqlite3_initialize failed with code {init_rc}"));
        }
        let parent = unsafe { ffi::sqlite3_vfs_find(PARENT_UNIX_VFS_C.as_ptr() as *const c_char) };
        if parent.is_null() {
            return Err("SQLite default 'unix' VFS not found".to_owned());
        }
        let (parent_sz_os_file, parent_mx_pathname, has_time64) = unsafe {
            (
                (*parent).szOsFile,
                (*parent).mxPathname,
                (*parent).iVersion >= 2 && (*parent).xCurrentTimeInt64.is_some(),
            )
        };
        if parent_sz_os_file <= 0 {
            return Err(format!("invalid parent unix szOsFile={parent_sz_os_file}"));
        }
        let Some(sz_os_file) = (INNER_OFFSET as c_int).checked_add(parent_sz_os_file) else {
            return Err("wrapper szOsFile overflow".to_owned());
        };
        let vfs = Box::new(ffi::sqlite3_vfs {
            iVersion: if has_time64 { 2 } else { 1 },
            szOsFile: sz_os_file,
            mxPathname: parent_mx_pathname,
            pNext: ptr::null_mut(),
            zName: UNIX_RO_VFS_NAME_C.as_ptr() as *const c_char,
            pAppData: parent as *mut c_void,
            xOpen: Some(vfs_x_open),
            xDelete: Some(vfs_x_delete),
            xAccess: Some(vfs_x_access),
            xFullPathname: Some(vfs_x_full_pathname),
            xDlOpen: None,
            xDlError: None,
            xDlSym: None,
            xDlClose: None,
            xRandomness: Some(vfs_x_randomness),
            xSleep: Some(vfs_x_sleep),
            xCurrentTime: Some(vfs_x_current_time),
            xGetLastError: Some(vfs_x_get_last_error),
            xCurrentTimeInt64: if has_time64 {
                Some(vfs_x_current_time_int64)
            } else {
                None
            },
            xSetSystemCall: None,
            xGetSystemCall: None,
            xNextSystemCall: None,
        });
        let raw = Box::into_raw(vfs);
        let rc = unsafe { ffi::sqlite3_vfs_register(raw, 0) };
        if rc != ffi::SQLITE_OK {
            unsafe { drop(Box::from_raw(raw)) };
            return Err(format!(
                "sqlite3_vfs_register({UNIX_RO_VFS_NAME}) failed with code {rc}"
            ));
        }
        Ok(())
    });
    res.as_ref().map(|_| ()).map_err(|e| anyhow::anyhow!("{e}"))
}

fn read_schema_modules(tx: &Transaction<'_>) -> Result<BTreeMap<String, i64>> {
    let mut schema_modules = BTreeMap::new();
    let mut q = tx.prepare("SELECT module,version FROM schema_versions ORDER BY module")?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let module: String = row.get(0)?;
        let version: i64 = row.get(1)?;
        ensure!(
            !module.is_empty()
                && module.len() <= 64
                && module
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                && version > 0
                && schema_modules.insert(module, version).is_none(),
            "invalid state component registry"
        );
    }
    Ok(schema_modules)
}

pub(super) fn inspect_checkpointed_authority<T>(
    dir: &Path,
    scope: Option<&LocalExcludedScope<'_>>,
    qualify: impl FnOnce(&Transaction<'_>, &AuthoritySeal) -> Result<T>,
) -> Result<(AuthoritySeal, T)> {
    if let Some(sc) = scope {
        ensure!(sc.state_dir == dir, "scope root mismatch");
    }
    let _observing = Observing::enter();
    let pinned = PinnedDir::open(dir)?;
    inspect_checkpointed_pinned(dir, pinned, qualify)
}

fn inspect_checkpointed_pinned<T>(
    dir: &Path,
    pinned: PinnedDir,
    qualify: impl FnOnce(&Transaction<'_>, &AuthoritySeal) -> Result<T>,
) -> Result<(AuthoritySeal, T)> {
    ensure_vfs_registered()?;
    let directory_id = pinned.id.format();
    let witness_id = pinned.read_witness_verified()?;
    let before = prove_checkpointed_main(&pinned)?;
    let main_id = before.id;
    let uri = build_file_uri(
        &pinned.canon_dir.join(DATABASE_FILE),
        "mode=ro&immutable=1",
    )?;

    let pin_scope = LivePinScope::new(dir, pinned, main_id, PinMode::CheckpointedImmutable)?;
    let _guard = ScopeGuard::enter(Arc::clone(&pin_scope));

    #[cfg(test)]
    test_hooks::fire_before_connect();

    let mut db = Connection::open_with_flags_and_vfs(
        Path::new(&uri),
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_URI,
        UNIX_RO_VFS_NAME,
    )?;
    db.busy_timeout(Duration::from_millis(500))?;
    db.pragma_update(None, "query_only", true)?;
    db.pragma_update(None, "trusted_schema", false)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Deferred)?;
    check_identity(&tx)?;
    let schema_modules = read_schema_modules(&tx)?;
    let seal = AuthoritySeal {
        directory_id,
        main_id: main_id.format(),
        witness_id: witness_id.format(),
        schema_modules,
    };
    let result = qualify(&tx, &seal)?;
    tx.commit()?;
    drop(db);

    pin_scope.pinned.verify_still_at_path(dir)?;
    ensure!(
        pin_scope.pinned.read_witness_verified()? == witness_id
            && prove_checkpointed_main(&pin_scope.pinned)? == before,
        "state authority changed during read"
    );
    Ok((seal, result))
}

pub(super) fn inspect_live_or_checkpointed_authority<T>(
    dir: &Path,
    scope: Option<&LocalExcludedScope<'_>>,
    qualify: impl FnOnce(&Transaction<'_>, &AuthoritySeal) -> Result<T>,
) -> Result<(AuthoritySeal, T)> {
    if let Some(sc) = scope {
        ensure!(sc.state_dir == dir, "scope root mismatch");
    }
    let _observing = Observing::enter();
    let pinned = PinnedDir::open(dir)?;
    ensure!(
        pinned.stat_leaf(JOURNAL_LEAF)?.is_none(),
        "unexpected rollback journal; HOLD"
    );
    let have_wal = pinned.stat_leaf(WAL_LEAF)?.is_some();
    let have_shm = pinned.stat_leaf(SHM_LEAF)?.is_some();
    if !have_wal && !have_shm {
        return inspect_checkpointed_pinned(dir, pinned, qualify);
    }
    ensure!(have_wal && have_shm, "incomplete active WAL pair; HOLD");

    ensure_vfs_registered()?;
    let directory_id = pinned.id.format();
    let witness_id = pinned.read_witness_verified()?;
    // Stat via dir_fd only: never open/close state.db or state.db-shm here so
    // any POSIX fcntl locks held by a same-process SQLite writer stay intact.
    let (main_id, _) = pinned.ordinary_regular(MAIN_LEAF)?;
    let (wal_id, _) = pinned.ordinary_regular(WAL_LEAF)?;
    let (shm_id, _) = pinned.ordinary_regular(SHM_LEAF)?;

    let uri = build_file_uri(
        &pinned.canon_dir.join(DATABASE_FILE),
        "mode=ro&readonly_shm=1",
    )?;
    let pin_scope = LivePinScope::new(
        dir,
        pinned,
        main_id,
        PinMode::LiveWal { wal_id, shm_id },
    )?;
    let _guard = ScopeGuard::enter(Arc::clone(&pin_scope));

    #[cfg(test)]
    test_hooks::fire_before_connect();

    let mut db = Connection::open_with_flags_and_vfs(
        Path::new(&uri),
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_URI,
        UNIX_RO_VFS_NAME,
    )?;
    db.busy_timeout(Duration::from_millis(500))?;
    db.pragma_update(None, "query_only", true)?;
    db.pragma_update(None, "trusted_schema", false)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Deferred)?;
    check_identity(&tx)?;
    let mode: String = tx.pragma_query_value(None, "journal_mode", |r| r.get(0))?;
    ensure!(mode.eq_ignore_ascii_case("wal"), "live state not WAL mode");
    let schema_modules = read_schema_modules(&tx)?;
    let seal = AuthoritySeal {
        directory_id,
        main_id: main_id.format(),
        witness_id: witness_id.format(),
        schema_modules,
    };
    let result = qualify(&tx, &seal)?;
    tx.commit()?;
    drop(db);

    pin_scope.pinned.verify_still_at_path(dir)?;
    ensure!(
        pin_scope.pinned.read_witness_verified()? == witness_id
            && pin_scope.pinned.ordinary_regular(MAIN_LEAF)?.0 == main_id
            && pin_scope.pinned.ordinary_regular(WAL_LEAF)?.0 == wal_id
            && pin_scope.pinned.ordinary_regular(SHM_LEAF)?.0 == shm_id
            && pin_scope.pinned.stat_leaf(JOURNAL_LEAF)?.is_none(),
        "live state scope changed during snapshot"
    );
    Ok((seal, result))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::allocation_retry;
    use crate::transfer_intent::{
        has_pending_evidence, PendingTransferOverlap, TransferIntentJournal, TransferPhase,
        TransportObservation,
    };
    use crate::{
        ensure_schema, inspect_live_or_checkpointed_authority_scoped,
        inspect_qualified_authority_scoped, open, open_existing, present, AUTHORITY_WITNESS,
    };
    use std::collections::BTreeSet;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn dir_census(dir: &Path) -> Result<BTreeSet<String>> {
        let mut names = BTreeSet::new();
        for entry in fs::read_dir(dir)? {
            names.insert(entry?.file_name().to_string_lossy().into_owned());
        }
        Ok(names)
    }

    fn sidecar_names(entries: &BTreeSet<String>) -> Vec<&String> {
        entries
            .iter()
            .filter(|n| {
                n.ends_with("-wal")
                    || n.ends_with("-shm")
                    || n.ends_with("-journal")
                    || n.starts_with(".cloudsync-state-init-")
                    || n.starts_with(".cloudsync-state-witness-stage-")
            })
            .collect()
    }

    #[test]
    fn unix_concurrent_reader_and_writer_progress_zero_sidecar_artifacts() -> Result<()> {
        let d = tempfile::tempdir()?;
        let mut writer = open(d.path())?;
        ensure_schema(&mut writer, "fixture", 1, |tx| {
            tx.execute_batch(
                "CREATE TABLE fixture(id INTEGER PRIMARY KEY, v INTEGER); INSERT INTO fixture VALUES(1, 10);",
            )?;
            Ok(())
        })?;
        assert!(present(&d.path().join("state.db-wal"))? && present(&d.path().join("state.db-shm"))?);
        let before = dir_census(d.path())?;

        // Snapshot isolation while active writer commits concurrently in the same process.
        let (_, observed) = inspect_live_or_checkpointed_authority_scoped(d.path(), None, |tx, _| {
            let v1: i64 = tx.query_row("SELECT v FROM fixture WHERE id=1", [], |r| r.get(0))?;
            assert_eq!(v1, 10);
            // Observer must be strictly read-only.
            assert!(tx.execute("UPDATE fixture SET v=999 WHERE id=1", []).is_err());
            // Writer must make forward progress without blocking on observer.
            writer.execute("UPDATE fixture SET v=20 WHERE id=1", [])?;
            writer.execute("INSERT INTO fixture VALUES(2, 21)", [])?;
            // Observer's snapshot remains consistent at v=10.
            let v_still: i64 = tx.query_row("SELECT v FROM fixture WHERE id=1", [], |r| r.get(0))?;
            assert_eq!(v_still, 10);
            Ok(v1)
        })?;
        assert_eq!(observed, 10);
        assert_eq!(dir_census(d.path())?, before);

        // Next observation sees the committed writer progress.
        let (_, (v1, v2)) =
            inspect_live_or_checkpointed_authority_scoped(d.path(), None, |tx, _| {
                Ok((
                    tx.query_row("SELECT v FROM fixture WHERE id=1", [], |r| r.get::<_, i64>(0))?,
                    tx.query_row("SELECT v FROM fixture WHERE id=2", [], |r| r.get::<_, i64>(0))?,
                ))
            })?;
        assert_eq!((v1, v2), (20, 21));

        // Clean writer close checkpoints and removes sidecars; observer transitions
        // cleanly to checkpointed immutable=1 without creating any sidecars.
        drop(writer);
        let checkpointed = dir_census(d.path())?;
        assert!(sidecar_names(&checkpointed).is_empty());
        let (_, v_after_close) =
            inspect_live_or_checkpointed_authority_scoped(d.path(), None, |tx, _| {
                Ok(tx.query_row("SELECT v FROM fixture WHERE id=1", [], |r| r.get::<_, i64>(0))?)
            })?;
        assert_eq!(v_after_close, 20);
        assert_eq!(dir_census(d.path())?, checkpointed);
        Ok(())
    }

    #[test]
    fn unix_killed_owner_worker() -> Result<()> {
        let Some(dir) = std::env::var_os("CS_UNIX_OUT18_KILLED_OWNER") else {
            return Ok(());
        };
        let dir = PathBuf::from(dir);
        let mut owner = open(&dir.join("state"))?;
        ensure_schema(&mut owner, "fixture", 1, |tx| {
            tx.execute_batch(
                "CREATE TABLE fixture(id INTEGER PRIMARY KEY, v INTEGER); INSERT INTO fixture VALUES(1, 42);",
            )?;
            Ok(())
        })?;
        fs::write(dir.join("owner-ready"), b"committed")?;
        loop {
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    #[test]
    fn unix_killed_owner_readonly_leaves_all_files_byte_identical_then_reopens() -> Result<()> {
        let d = tempfile::tempdir()?;
        let state = d.path().join("state");
        fs::create_dir(&state)?;
        let mut child = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "unix_ro_vfs::tests::unix_killed_owner_worker",
                "--nocapture",
            ])
            .env("CS_UNIX_OUT18_KILLED_OWNER", d.path())
            .spawn()?;
        let start = std::time::Instant::now();
        while !d.path().join("owner-ready").exists()
            && start.elapsed() < Duration::from_secs(10)
            && child.try_wait()?.is_none()
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        child.kill()?;
        child.wait()?;
        ensure!(d.path().join("owner-ready").exists(), "owner did not commit");

        let main = state.join(DATABASE_FILE);
        let wal = state.join("state.db-wal");
        let shm = state.join("state.db-shm");
        assert!(present(&wal)? && present(&shm)?);

        // Snapshot exact directory entries AND exact bytes of main, -wal, AND -shm!
        let before_entries = dir_census(&state)?;
        let before_bytes = (fs::read(&main)?, fs::read(&wal)?, fs::read(&shm)?);

        // Read twice via readonly_shm=1 + cs_unix_ro_nocreate: SQLite runs
        // WAL_HEAPMEMORY_MODE without ftruncate/write on -shm, -wal, or main.
        for _ in 0..2 {
            let (_, v) = inspect_live_or_checkpointed_authority_scoped(&state, None, |tx, _| {
                Ok(tx.query_row("SELECT v FROM fixture WHERE id=1", [], |r| r.get::<_, i64>(0))?)
            })?;
            assert_eq!(v, 42);
            assert_eq!(dir_census(&state)?, before_entries);
            assert_eq!(
                (fs::read(&main)?, fs::read(&wal)?, fs::read(&shm)?),
                before_bytes,
                "killed-owner read-only inspection must not mutate main, -wal, or -shm"
            );
        }

        // Subsequent real open_existing recovers cleanly and accepts writes.
        let reopened = open_existing(&state)?;
        reopened.execute("UPDATE fixture SET v=43 WHERE id=1", [])?;
        drop(reopened);
        let (_, v_after) = inspect_live_or_checkpointed_authority_scoped(&state, None, |tx, _| {
            Ok(tx.query_row("SELECT v FROM fixture WHERE id=1", [], |r| r.get::<_, i64>(0))?)
        })?;
        assert_eq!(v_after, 43);
        Ok(())
    }

    #[test]
    fn unix_sidecar_disappearance_race_before_connect_creates_zero_files() -> Result<()> {
        for remove_which in ["wal", "shm", "both"] {
            let d = tempfile::tempdir()?;
            let mut writer = open(d.path())?;
            ensure_schema(&mut writer, "fixture", 1, |tx| {
                tx.execute_batch("CREATE TABLE fixture(v INTEGER); INSERT INTO fixture VALUES(1);")?;
                Ok(())
            })?;
            // Close via a killed-like detachment? Better: keep writer open for single
            // sidecar removal, or close cleanly for "both".
            let wal = d.path().join("state.db-wal");
            let shm = d.path().join("state.db-shm");
            assert!(present(&wal)? && present(&shm)?);

            let wal_c = wal.clone();
            let shm_c = shm.clone();
            let mut writer_opt = Some(writer);
            let _hook = test_hooks::install(
                Some(Box::new(move || match remove_which {
                    "wal" => {
                        let _ = fs::remove_file(&wal_c);
                    }
                    "shm" => {
                        let _ = fs::remove_file(&shm_c);
                    }
                    "both" => {
                        // Simulate clean writer close right between precheck and open.
                        drop(writer_opt.take());
                    }
                    _ => unreachable!(),
                })),
                None,
                None,
            );

            let res = inspect_live_or_checkpointed_authority_scoped(d.path(), None, |tx, _| {
                Ok(tx.query_row("SELECT v FROM fixture", [], |r| r.get::<_, i64>(0))?)
            });
            assert!(
                res.is_err(),
                "disappearance race ({remove_which}) must HOLD"
            );

            let after = dir_census(d.path())?;
            match remove_which {
                "wal" => assert!(
                    !after.contains("state.db-wal"),
                    "must create 0 state.db-wal files on wal disappearance race: {after:?}"
                ),
                "shm" => assert!(
                    !after.contains("state.db-shm"),
                    "must create 0 state.db-shm files on shm disappearance race: {after:?}"
                ),
                "both" => assert!(
                    !after.contains("state.db-wal")
                        && !after.contains("state.db-shm")
                        && !after.contains("state.db-journal"),
                    "must create 0 sidecar files after writer closed in TOCTOU window: {after:?}"
                ),
                _ => unreachable!(),
            }
        }
        Ok(())
    }

    #[test]
    fn unix_sidecar_disappearance_race_after_vfs_stat_before_kernel_open_creates_zero_files(
    ) -> Result<()> {
        // Case A: -wal disappears AFTER wrapper fstatat and BEFORE unixOpen calls kernel open().
        {
            let d = tempfile::tempdir()?;
            let mut writer = open(d.path())?;
            ensure_schema(&mut writer, "fixture", 1, |tx| {
                tx.execute_batch("CREATE TABLE fixture(v INTEGER); INSERT INTO fixture VALUES(5);")?;
                Ok(())
            })?;
            let wal = d.path().join("state.db-wal");
            assert!(present(&wal)?);
            let wal_c = wal.clone();
            let _hook = test_hooks::install(
                None,
                Some(Box::new(move || {
                    let _ = fs::remove_file(&wal_c);
                })),
                None,
            );
            let res = inspect_live_or_checkpointed_authority_scoped(d.path(), None, |tx, _| {
                Ok(tx.query_row("SELECT v FROM fixture", [], |r| r.get::<_, i64>(0))?)
            });
            assert!(res.is_err(), "kernel-window -wal disappearance must HOLD");
            let after = dir_census(d.path())?;
            assert!(
                !after.contains("state.db-wal"),
                "kernel open(O_RDONLY|O_NOFOLLOW) must create 0 state.db-wal files: {after:?}"
            );
            drop(writer);
        }

        // Case B: -shm disappears AFTER wrapper fstatat and BEFORE unixOpenSharedMemory
        // calls kernel open(O_RDONLY|O_NOFOLLOW) (cross-process / no in-process pShmNode!).
        {
            let d = tempfile::tempdir()?;
            let state = d.path().join("state");
            fs::create_dir(&state)?;
            let mut child = std::process::Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "unix_ro_vfs::tests::unix_killed_owner_worker",
                    "--nocapture",
                ])
                .env("CS_UNIX_OUT18_KILLED_OWNER", d.path())
                .spawn()?;
            let start = std::time::Instant::now();
            while !d.path().join("owner-ready").exists()
                && start.elapsed() < Duration::from_secs(10)
                && child.try_wait()?.is_none()
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            child.kill()?;
            child.wait()?;
            ensure!(d.path().join("owner-ready").exists(), "owner did not commit");

            let shm = state.join("state.db-shm");
            assert!(present(&shm)?);
            let shm_c = shm.clone();
            let _hook = test_hooks::install(
                None,
                None,
                Some(Box::new(move || {
                    let _ = fs::remove_file(&shm_c);
                })),
            );
            let res = inspect_live_or_checkpointed_authority_scoped(&state, None, |tx, _| {
                Ok(tx.query_row("SELECT v FROM fixture WHERE id=1", [], |r| r.get::<_, i64>(0))?)
            });
            assert!(res.is_err(), "kernel-window -shm disappearance must HOLD");
            let after = dir_census(&state)?;
            assert!(
                !after.contains("state.db-shm"),
                "readonly_shm=1 kernel open must create 0 state.db-shm files: {after:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn unix_concurrent_writer_open_close_churn_creates_zero_orphan_sidecars() -> Result<()> {
        let d = tempfile::tempdir()?;
        let mut init_conn = open(d.path())?;
        ensure_schema(&mut init_conn, "churn", 1, |tx| {
            tx.execute_batch("CREATE TABLE churn(v INTEGER); INSERT INTO churn VALUES(0);")?;
            Ok(())
        })?;
        drop(init_conn);

        let done = Arc::new(AtomicBool::new(false));
        let done_reader = Arc::clone(&done);
        let dir_reader = d.path().to_path_buf();
        let reader = std::thread::spawn(move || -> Result<usize> {
            let mut successes = 0usize;
            while !done_reader.load(Ordering::Relaxed) {
                match inspect_live_or_checkpointed_authority_scoped(&dir_reader, None, |tx, _| {
                    Ok(tx.query_row("SELECT v FROM churn", [], |r| r.get::<_, i64>(0))?)
                }) {
                    Ok((_, v)) => {
                        ensure!(v >= 0, "corrupt snapshot value");
                        successes += 1;
                    }
                    Err(_) => {
                        // HOLD on transient sidecar disappearance/transition is expected.
                    }
                }
            }
            Ok(successes)
        });

        for step in 1..=25i64 {
            let conn = open_existing(d.path())?;
            conn.execute("UPDATE churn SET v=?1", [step])?;
            std::thread::sleep(Duration::from_millis(2));
            drop(conn);
            std::thread::sleep(Duration::from_millis(2));
        }
        done.store(true, Ordering::Relaxed);
        let _ = reader.join().unwrap()?;

        // A writer cannot remove the sidecars while it is observed, the next one does.
        drop(open_existing(d.path())?);
        // After writer closed cleanly and reader exited, zero sidecars may exist.
        let final_entries = dir_census(d.path())?;
        assert!(
            sidecar_names(&final_entries).is_empty(),
            "concurrent observer left orphan sidecars: {final_entries:?}"
        );
        let (_, final_v) =
            inspect_live_or_checkpointed_authority_scoped(d.path(), None, |tx, _| {
                Ok(tx.query_row("SELECT v FROM churn", [], |r| r.get::<_, i64>(0))?)
            })?;
        assert_eq!(final_v, 25);
        assert_eq!(dir_census(d.path())?, final_entries);
        Ok(())
    }

    #[test]
    fn unix_writer_opened_during_an_observation_can_write() -> Result<()> {
        let d = tempfile::tempdir()?;
        let dir = d.path();
        let observe = || {
            inspect_live_or_checkpointed_authority_scoped(dir, None, |tx, _| {
                Ok(tx.query_row("SELECT v FROM fixture", [], |r| r.get::<_, i64>(0))?)
            })
        };
        let mut writer = open(dir)?;
        ensure_schema(&mut writer, "fixture", 1, |tx| {
            tx.execute_batch("CREATE TABLE fixture(v INTEGER); INSERT INTO fixture VALUES(1);")?;
            Ok(())
        })?;
        // A writer that closes during an observation leaves both sidecars.
        inspect_live_or_checkpointed_authority_scoped(dir, None, |_, _| {
            drop(writer);
            Ok(())
        })?;
        assert!(present(&dir.join("state.db-wal"))? && present(&dir.join("state.db-shm"))?);

        // So this observation is the first connection that maps -shm.
        let path = dir.to_path_buf();
        let (_, opening) = inspect_live_or_checkpointed_authority_scoped(dir, None, |tx, _| {
            let opening = std::thread::spawn(move || -> Result<()> {
                open_existing(&path)?.execute("UPDATE fixture SET v=2", [])?;
                Ok(())
            });
            // Time to open in the middle of the observation if nothing prevents it.
            std::thread::sleep(Duration::from_millis(200));
            assert!(open_existing(dir).is_err(), "must refuse instead of waiting for itself");
            assert_eq!(tx.query_row("SELECT v FROM fixture", [], |r| r.get::<_, i64>(0))?, 1);
            Ok(opening)
        })?;
        opening.join().unwrap()?;
        assert_eq!(observe()?.1, 2);
        assert!(sidecar_names(&dir_census(dir)?).is_empty());
        Ok(())
    }

    /// The second process of the test below: one normal opening and closing.
    #[test]
    fn unix_second_process_worker() -> Result<()> {
        let Some(dir) = std::env::var_os("CS_UNIX_SECOND_PROCESS") else {
            return Ok(());
        };
        let conn = open_existing(Path::new(&dir))?;
        let rows: i64 = conn.query_row("SELECT count(*) FROM fixture", [], |r| r.get(0))?;
        println!("ROWS {rows}");
        Ok(())
    }

    /// Closing any descriptor of a file drops all POSIX locks of the process on it. A
    /// second process then takes itself for the last one and removes the WAL in use.
    #[test]
    fn unix_opening_again_keeps_the_locks_of_an_open_connection() -> Result<()> {
        let d = tempfile::tempdir()?;
        let rows_elsewhere = || -> Result<String> {
            let out = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", "unix_ro_vfs::tests::unix_second_process_worker", "--nocapture"])
                .env("CS_UNIX_SECOND_PROCESS", d.path())
                .output()?;
            ensure!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            let text = String::from_utf8(out.stdout)?;
            let rows = text.split("ROWS ").nth(1).context("no row count")?;
            Ok(rows.lines().next().unwrap_or_default().to_owned())
        };
        let mut conn = open(d.path())?;
        ensure_schema(&mut conn, "fixture", 1, |tx| {
            tx.execute_batch("CREATE TABLE fixture(v INTEGER); INSERT INTO fixture VALUES(1);")?;
            Ok(())
        })?;
        drop(open_existing(d.path())?);
        assert_eq!(rows_elsewhere()?, "1");
        conn.execute("INSERT INTO fixture VALUES(2)", [])?;
        assert_eq!(rows_elsewhere()?, "2");
        Ok(())
    }

    /// A deadlock here would also stop the other tests of this process, so the cases
    /// run in a process of their own.
    #[test]
    fn unix_observation_lock_worker() -> Result<()> {
        let Some(case) = std::env::var_os("CS_UNIX_OBSERVATION_LOCK") else {
            return Ok(());
        };
        let d = tempfile::tempdir()?;
        let dir = d.path();
        drop(open(dir)?);
        if case == "open" {
            inspect_qualified_authority_scoped(dir, None, |_, _| {
                assert!(open_existing(dir).is_err());
                Ok(())
            })?;
            let panicked = std::panic::catch_unwind(|| {
                inspect_qualified_authority_scoped(dir, None, |_, _| -> Result<()> {
                    panic!("expected by this test")
                })
            });
            assert!(panicked.is_err());
            drop(open_existing(dir)?);
            return Ok(());
        }
        let path = dir.to_path_buf();
        let (_, opening) = inspect_qualified_authority_scoped(dir, None, |_, _| {
            let opening = std::thread::spawn(move || open_existing(&path).map(drop));
            std::thread::sleep(Duration::from_millis(200));
            assert!(!opening.is_finished(), "the writer must wait");
            inspect_qualified_authority_scoped(dir, None, |_, _| Ok(()))?;
            inspect_live_or_checkpointed_authority_scoped(dir, None, |_, _| Ok(()))?;
            Ok(opening)
        })?;
        opening.join().unwrap()
    }

    fn observation_lock_case_ends(case: &str) -> Result<()> {
        let mut child = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "unix_ro_vfs::tests::unix_observation_lock_worker",
                "--nocapture",
            ])
            .env("CS_UNIX_OBSERVATION_LOCK", case)
            .stdout(std::process::Stdio::null())
            .spawn()?;
        let start = std::time::Instant::now();
        loop {
            if let Some(status) = child.try_wait()? {
                ensure!(status.success(), "case {case} failed: {status}");
                return Ok(());
            }
            if start.elapsed() > Duration::from_secs(20) {
                child.kill()?;
                child.wait()?;
                bail!("case {case} waits for itself");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn unix_opening_for_writing_inside_a_checkpointed_observation_is_refused() -> Result<()> {
        observation_lock_case_ends("open")
    }

    #[test]
    fn unix_nested_observation_ends_while_a_writer_waits() -> Result<()> {
        observation_lock_case_ends("nested")
    }

    #[test]
    fn unix_symlink_hardlink_and_root_substitution_refused() -> Result<()> {
        // 1. Linked parent directory is permitted, but state_dir leaf symlink is refused.
        let tmp = tempfile::tempdir()?;
        let real = tmp.path().join("real");
        let state = real.join("state");
        fs::create_dir_all(&state)?;
        let parent_link = tmp.path().join("parent-link");
        symlink(&real, &parent_link)?;
        let mut conn = open(&state)?;
        ensure_schema(&mut conn, "fixture", 1, |tx| {
            tx.execute_batch("CREATE TABLE fixture(v INTEGER); INSERT INTO fixture VALUES(9);")?;
            Ok(())
        })?;
        let (_, v) =
            inspect_live_or_checkpointed_authority_scoped(&parent_link.join("state"), None, |tx, _| {
                Ok(tx.query_row("SELECT v FROM fixture", [], |r| r.get::<_, i64>(0))?)
            })?;
        assert_eq!(v, 9);
        drop(conn);

        let leaf_link = tmp.path().join("state-leaf-link");
        symlink(&state, &leaf_link)?;
        assert!(inspect_live_or_checkpointed_authority_scoped(&leaf_link, None, |_, _| Ok(())).is_err());

        // 2. Hardlink alias on state.db is refused (nlink > 1) with zero sidecar creation.
        let hard_alias = tmp.path().join("state-hardlink.db");
        fs::hard_link(state.join(DATABASE_FILE), &hard_alias)?;
        let before = dir_census(&state)?;
        assert!(inspect_live_or_checkpointed_authority_scoped(&state, None, |_, _| Ok(())).is_err());
        assert_eq!(dir_census(&state)?, before);
        fs::remove_file(&hard_alias)?;

        // 3. Symlink state.db-wal or state.db-shm is refused with zero sidecar creation.
        let decoy = tmp.path().join("decoy");
        fs::write(&decoy, b"decoy")?;
        symlink(&decoy, state.join("state.db-wal"))?;
        symlink(&decoy, state.join("state.db-shm"))?;
        assert!(inspect_live_or_checkpointed_authority_scoped(&state, None, |_, _| Ok(())).is_err());
        fs::remove_file(state.join("state.db-wal"))?;
        fs::remove_file(state.join("state.db-shm"))?;

        // 4. Mid-snapshot root directory substitution is refused (HOLD).
        let swap_root = tempfile::tempdir()?;
        let dir_a = swap_root.path().join("active");
        let dir_b = swap_root.path().join("replacement");
        let dir_old = swap_root.path().join("old");
        fs::create_dir(&dir_a)?;
        fs::create_dir(&dir_b)?;
        drop(open(&dir_a)?);
        drop(open(&dir_b)?);

        let dir_a_c = dir_a.clone();
        let dir_b_c = dir_b.clone();
        let dir_old_c = dir_old.clone();
        let substituted = inspect_qualified_authority_scoped(&dir_a, None, |_, _| {
            fs::rename(&dir_a_c, &dir_old_c)?;
            fs::rename(&dir_b_c, &dir_a_c)?;
            Ok(())
        });
        assert!(
            substituted.is_err(),
            "root directory substitution during inspection must HOLD"
        );

        // 5. Foreign copied witness + state.db in another directory is refused.
        let foreign_dir = tempfile::tempdir()?;
        fs::copy(
            dir_old.join(AUTHORITY_WITNESS),
            foreign_dir.path().join(AUTHORITY_WITNESS),
        )?;
        fs::copy(
            dir_old.join(DATABASE_FILE),
            foreign_dir.path().join(DATABASE_FILE),
        )?;
        let foreign_before = dir_census(foreign_dir.path())?;
        assert!(
            inspect_live_or_checkpointed_authority_scoped(foreign_dir.path(), None, |_, _| Ok(()))
                .is_err()
        );
        assert_eq!(dir_census(foreign_dir.path())?, foreign_before);

        // 6. Active exclusive flock on checkpointed state.db refuses immutable=1.
        let lock_dir = tempfile::tempdir()?;
        drop(open(lock_dir.path())?);
        let lock_file = File::open(lock_dir.path().join(DATABASE_FILE))?;
        assert_eq!(
            unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        let before_lock = dir_census(lock_dir.path())?;
        assert!(
            inspect_qualified_authority_scoped(lock_dir.path(), None, |_, _| Ok(())).is_err(),
            "exclusive flock writer must block checkpointed immutable=1"
        );
        assert_eq!(dir_census(lock_dir.path())?, before_lock);
        drop(lock_file);
        Ok(())
    }

    #[test]
    fn unix_unknown_receipt_no_replay_hold_across_live_observe_and_reopen() -> Result<()> {
        let d = tempfile::tempdir()?;
        let scope = "a".repeat(64);
        let op = "1".repeat(32);
        let slot = "b".repeat(64);
        let obj = "c".repeat(64);

        // Record an armed transfer intent with unknown transport outcome AND
        // an uncertain allocation retry attempt.
        let mut conn = open(d.path())?;
        allocation_retry::init(&mut conn)?;
        {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            allocation_retry::arm(&tx, "wps", "docs/report.bin", "attempt-1", Some((&scope, 1024)), 1000)?;
            allocation_retry::uncertain(&tx, "wps", "docs/report.bin", "attempt-1")?;
            tx.commit()?;
        }
        let mut journal = TransferIntentJournal::open(conn, &scope)?;
        let src = "src-v1";
        let wire_outcome = "wire-timeout";
        journal.prepare(&op, "docs/report.bin", &slot, Some(&obj), &src)?;
        journal.arm(&op, &src)?;
        journal.record_outcome(&op, &src, &wire_outcome, TransportObservation::Unknown)?;

        // Live WAL/SHM read-only observation sees pending/unknown evidence cleanly
        // without creating artifacts or modifying any receipt, and qualification
        // gate HOLDs rather than treating workspace as pristine/replayable.
        let before_entries = dir_census(d.path())?;
        let (_, pending) =
            inspect_live_or_checkpointed_authority_scoped(d.path(), None, |tx, _| {
                assert!(has_pending_evidence(tx)?);
                let phase: i64 = tx.query_row(
                    "SELECT phase FROM transfer_intent WHERE scope=?1 AND op=?2",
                    rusqlite::params![&scope, &op],
                    |r| r.get(0),
                )?;
                assert_eq!(phase, TransferPhase::Unknown as i64);
                let alloc_err = allocation_retry::check(tx, "wps", "docs/report.bin", 9_999_999);
                assert!(alloc_err.is_err(), "unknown allocation must HOLD without time replay");
                Ok(true)
            })?;
        assert!(pending);
        assert_eq!(dir_census(d.path())?, before_entries);

        // Fresh/pristine gate callback MUST fail closed (HOLD) on unknown receipt.
        let gate = inspect_live_or_checkpointed_authority_scoped(d.path(), None, |tx, _| {
            ensure!(!has_pending_evidence(tx)?, "unresolved unknown receipt; HOLD");
            Ok(())
        });
        assert!(gate.is_err());

        // Close and reopen: unknown receipt persists and refuses replay on same target/slot/object.
        drop(journal);
        let reopened = open_existing(d.path())?;
        let mut journal2 = TransferIntentJournal::open(reopened, &scope)?;
        let replay_err = journal2
            .prepare(&"2".repeat(32), "docs/report.bin", &"d".repeat(64), Some(&obj), &"src-v1")
            .unwrap_err();
        assert!(replay_err.is::<PendingTransferOverlap>());
        Ok(())
    }
}
