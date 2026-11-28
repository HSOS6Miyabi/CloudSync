use anyhow::{ensure, Result};
use std::path::PathBuf;

#[derive(Clone, Debug)]
pub struct ListenOptions {
    pub tcp: Option<String>,
    pub unix: Option<PathBuf>,
    pub unix_mode: u32,
}
impl ListenOptions {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.tcp.is_some() || self.unix.is_some(), "no listener configured");
        ensure!(self.unix_mode <= 0o777, "invalid socket permissions");
        #[cfg(not(unix))]
        ensure!(self.unix.is_none(), "Unix domain sockets require a Unix-like server");
        Ok(())
    }
}
pub fn parse_mode(value: &str) -> Result<u32, String> {
    let n = u32::from_str_radix(value.strip_prefix("0o").unwrap_or(value), 8)
        .map_err(|_| "socket mode must be octal (for example 0660)".to_string())?;
    if n > 0o777 { return Err("socket mode must not exceed 0777".into()); }
    Ok(n)
}

#[cfg(unix)]
mod unix {
    use anyhow::{bail, ensure, Context, Result};
    use std::{fs::{self, File, OpenOptions}, io::ErrorKind, os::{fd::AsRawFd, unix::{fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt}, net::UnixStream}}, path::{Path, PathBuf}};
    use tokio::net::UnixListener;

    // The lock is retained while the listener is active. It prevents cooperating
    // instances from racing to remove a stale socket after an abrupt shutdown.
    pub struct SocketGuard {
        path: PathBuf,
        dev: u64,
        ino: u64,
        _lock: File,
    }
    impl Drop for SocketGuard {
        fn drop(&mut self) {
            if let Ok(m) = fs::symlink_metadata(&self.path) {
                if m.file_type().is_socket() && m.dev() == self.dev && m.ino() == self.ino {
                    let _ = fs::remove_file(&self.path);
                }
            }
        }
    }
    pub fn bind_socket(path: &Path, mode: u32, workspace: &Path) -> Result<(UnixListener, SocketGuard)> {
        ensure!(path.is_absolute(), "Unix socket path must be absolute");
        ensure!(mode <= 0o777, "invalid socket permissions");
        let parent = path.parent().context("missing socket parent")?.canonicalize()
            .context("socket parent directory must exist")?;
        let workspace = workspace.canonicalize().context("canonicalize workspace")?;
        ensure!(parent.is_dir() && !parent.starts_with(&workspace), "socket must be outside the synchronized directory");
        let name = path.file_name().context("missing socket filename")?;
        let path = parent.join(name);
        let uid = unsafe { libc::geteuid() };
        let mut lockname = name.to_os_string(); lockname.push(".lock");
        let lockpath = parent.join(lockname);
        let lock = OpenOptions::new().read(true).write(true).create(true).truncate(false)
            .mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&lockpath)
            .context("open Unix socket ownership lock")?;
        let meta = lock.metadata()?;
        ensure!(meta.is_file() && meta.uid() == uid && meta.nlink() == 1, "unsafe Unix socket lock file");
        let rc = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        ensure!(rc == 0, "socket is owned by another CloudSync process");
        match fs::symlink_metadata(&path) {
            Ok(old) => {
                ensure!(old.file_type().is_socket() && old.uid() == uid, "refusing to replace a non-socket or another user's socket");
                match UnixStream::connect(&path) {
                    Ok(_) => bail!("Unix socket is already accepting connections"),
                    Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                        let current = fs::symlink_metadata(&path)?;
                        ensure!(current.dev() == old.dev() && current.ino() == old.ino(), "socket changed during startup");
                        fs::remove_file(&path)?;
                    }
                    Err(e) => return Err(e).context("cannot establish whether the existing socket is stale"),
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let listener = UnixListener::bind(&path).context("bind Unix socket")?;
        let m = fs::symlink_metadata(&path)?;
        let guard = SocketGuard { path: path.clone(), dev: m.dev(), ino: m.ino(), _lock: lock };
        fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
        Ok((listener, guard))
    }
}
#[cfg(unix)]
pub use unix::bind_socket;

pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        if let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
