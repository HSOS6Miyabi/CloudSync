use anyhow::{ensure, Result};
use std::path::PathBuf;

pub const MEDIA_PIPE_PREFIX: &str = r"\\.\pipe\cloudsync-media-";

#[derive(Clone, Debug)]
pub struct ListenOptions {
    pub tcp: Option<String>,
    pub unix: Option<PathBuf>,
    pub unix_mode: u32,
    pub pipe: Option<String>,
}

/// Send every response at once. Headers and body are separate writes, and
/// without this the body of a small response waits about 40 ms for the client
/// to acknowledge the headers.
pub fn low_latency(
    listener: tokio::net::TcpListener,
) -> impl axum::serve::Listener<Io = tokio::net::TcpStream, Addr = std::net::SocketAddr> {
    axum::serve::ListenerExt::tap_io(listener, |stream| {
        // Only a speed setting: the connection also works without it.
        let _ = stream.set_nodelay(true);
    })
}

pub fn validate_media_pipe_name(name: &str) -> Result<()> {
    ensure!(
        name.starts_with(MEDIA_PIPE_PREFIX),
        "named pipe must start with {MEDIA_PIPE_PREFIX}"
    );
    let suffix = &name[MEDIA_PIPE_PREFIX.len()..];
    ensure!(
        !suffix.is_empty() && suffix.len() <= 128,
        "named pipe suffix has invalid length"
    );
    ensure!(
        suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "named pipe suffix must contain only ASCII alphanumeric, '-' or '_'"
    );
    Ok(())
}

impl ListenOptions {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.tcp.is_some() || self.unix.is_some() || self.pipe.is_some(),
            "no listener configured"
        );
        ensure!(self.unix_mode <= 0o777, "invalid socket permissions");
        #[cfg(not(unix))]
        ensure!(self.unix.is_none(), "Unix domain sockets require a Unix-like server");
        #[cfg(not(windows))]
        ensure!(self.pipe.is_none(), "Windows named pipes require a Windows server");
        if let Some(pipe) = &self.pipe {
            validate_media_pipe_name(pipe)?;
        }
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

#[cfg(windows)]
mod windows_pipe {
    use super::validate_media_pipe_name;
    use anyhow::{ensure, Context, Result};
    use std::{ffi::c_void, ptr::null_mut, time::Duration};
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, LocalFree, HANDLE},
        Security::{
            Authorization::{
                ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
                SDDL_REVISION_1,
            },
            GetTokenInformation, IsValidSid, TokenUser, SECURITY_ATTRIBUTES, TOKEN_QUERY,
            TOKEN_USER,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalGuard(*mut c_void);
    impl Drop for LocalGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    fn current_user_sid_string() -> Result<String> {
        unsafe {
            let mut token: HANDLE = null_mut();
            ensure!(
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) != 0
                    && !token.is_null(),
                "cannot open process token for pipe ACL"
            );
            let token = HandleGuard(token);
            let mut size = 0u32;
            GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut size);
            ensure!(size > 0 && size <= 65536, "invalid process token SID size");
            let words = (size as usize + std::mem::size_of::<usize>() - 1)
                / std::mem::size_of::<usize>();
            let mut buf = vec![0usize; words];
            ensure!(
                GetTokenInformation(token.0, TokenUser, buf.as_mut_ptr().cast(), size, &mut size)
                    != 0,
                "cannot read process token user SID"
            );
            let sid = (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid;
            ensure!(!sid.is_null() && IsValidSid(sid) != 0, "invalid user SID");
            let mut ptr = null_mut();
            ensure!(
                ConvertSidToStringSidW(sid, &mut ptr) != 0 && !ptr.is_null(),
                "cannot format user SID"
            );
            let _free = LocalGuard(ptr.cast());
            let mut len = 0usize;
            while len < 512 && *ptr.add(len) != 0 {
                len += 1;
            }
            ensure!(len < 512, "invalid user SID string");
            let s = String::from_utf16(std::slice::from_raw_parts(ptr, len))?;
            ensure!(
                s.starts_with("S-")
                    && s.bytes()
                        .all(|b| b.is_ascii_digit() || b == b'S' || b == b'-'),
                "invalid user SID string"
            );
            Ok(s)
        }
    }

    fn build_pipe_sddl_wide() -> Result<Vec<u16>> {
        let user_sid = current_user_sid_string()?;
        // Protected DACL granting full access ONLY to current user SID and
        // NT AUTHORITY\SYSTEM, plus Low mandatory label so low-integrity COM
        // surrogates (dllhost.exe) running as the same user can connect.
        let sddl = format!("D:P(A;;GA;;;{user_sid})(A;;GA;;;SY)S:(ML;;NW;;;LW)");
        Ok(sddl.encode_utf16().chain(std::iter::once(0)).collect())
    }

    fn create_pipe_instance(
        pipe_name: &str,
        sddl_wide: &[u16],
        first: bool,
    ) -> std::io::Result<NamedPipeServer> {
        unsafe {
            let mut sd: *mut c_void = null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            ) == 0
                || sd.is_null()
            {
                return Err(std::io::Error::last_os_error());
            }
            let _sd_guard = LocalGuard(sd);
            let mut sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };
            ServerOptions::new()
                .first_pipe_instance(first)
                .reject_remote_clients(true)
                .max_instances(32)
                .create_with_security_attributes_raw(
                    pipe_name,
                    (&mut sa as *mut SECURITY_ATTRIBUTES).cast(),
                )
        }
    }

    pub struct NamedPipeListener {
        pipe_name: String,
        sddl_wide: Vec<u16>,
        next: Option<NamedPipeServer>,
    }

    pub fn bind_pipe(pipe_name: &str) -> Result<NamedPipeListener> {
        validate_media_pipe_name(pipe_name)?;
        let sddl_wide = build_pipe_sddl_wide()?;
        let first = create_pipe_instance(pipe_name, &sddl_wide, true)
            .with_context(|| format!("bind Windows named pipe {pipe_name}"))?;
        Ok(NamedPipeListener {
            pipe_name: pipe_name.to_owned(),
            sddl_wide,
            next: Some(first),
        })
    }

    impl axum::serve::Listener for NamedPipeListener {
        type Io = NamedPipeServer;
        type Addr = String;

        async fn accept(&mut self) -> (Self::Io, Self::Addr) {
            loop {
                let server = match self.next.take() {
                    Some(s) => s,
                    None => match create_pipe_instance(&self.pipe_name, &self.sddl_wide, false) {
                        Ok(s) => s,
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    },
                };
                match server.connect().await {
                    Ok(()) => {
                        self.next =
                            create_pipe_instance(&self.pipe_name, &self.sddl_wide, false).ok();
                        return (server, self.pipe_name.clone());
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            }
        }

        fn local_addr(&self) -> std::io::Result<Self::Addr> {
            Ok(self.pipe_name.clone())
        }
    }
}

#[cfg(windows)]
pub use windows_pipe::{bind_pipe, NamedPipeListener};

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_media_pipe_name_checks_prefix_and_chars() {
        assert!(validate_media_pipe_name(r"\\.\pipe\cloudsync-media-0123456789abcdef0123456789abcdef").is_ok());
        assert!(validate_media_pipe_name(r"\\.\pipe\cloudsync-media-test_1-2").is_ok());
        assert!(validate_media_pipe_name(r"\\.\pipe\cloudsync-media-").is_err());
        assert!(validate_media_pipe_name(r"\\.\pipe\other-1234").is_err());
        assert!(validate_media_pipe_name(r"\\.\pipe\cloudsync-media-..\escape").is_err());
        assert!(validate_media_pipe_name(r"\\.\pipe\cloudsync-media-a\b").is_err());
        assert!(validate_media_pipe_name(r"\\.\pipe\cloudsync-media-a..b").is_err());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_named_pipe_serves_axum_http_get() -> Result<()> {
        use axum::{routing::get, Router};
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::windows::named_pipe::ClientOptions,
            sync::watch,
        };

        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let pipe_name = format!(r"\\.\pipe\cloudsync-media-{suffix}");
        let opts = ListenOptions {
            tcp: None,
            unix: None,
            unix_mode: 0o660,
            pipe: Some(pipe_name.clone()),
        };
        opts.validate()?;

        let listener = bind_pipe(&pipe_name)?;
        // First-instance exclusivity: binding the same pipe name again must fail.
        assert!(bind_pipe(&pipe_name).is_err());

        let app = Router::new().route("/v1/ping", get(|| async { "pong-over-pipe" }));
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = stop_rx.wait_for(|v| *v).await;
                })
                .await
        });

        let fetch = |pipe: String| async move {
            let mut client = loop {
                match ClientOptions::new().open(&pipe) {
                    Ok(c) => break c,
                    Err(e) if e.raw_os_error() == Some(231) => {
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                    Err(e) => return Err(e.into()),
                }
            };
            client
                .write_all(b"GET /v1/ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await?;
            let mut response = Vec::new();
            client.read_to_end(&mut response).await?;
            Ok::<String, anyhow::Error>(String::from_utf8(response)?)
        };

        let (r1, r2) = tokio::join!(fetch(pipe_name.clone()), fetch(pipe_name.clone()));
        let r1 = r1?;
        let r2 = r2?;
        assert!(r1.starts_with("HTTP/1.1 200 OK\r\n"), "unexpected r1: {r1:?}");
        assert!(r1.ends_with("pong-over-pipe"), "unexpected r1 body: {r1:?}");
        assert!(r2.starts_with("HTTP/1.1 200 OK\r\n"), "unexpected r2: {r2:?}");
        assert!(r2.ends_with("pong-over-pipe"), "unexpected r2 body: {r2:?}");

        stop_tx.send_replace(true);
        tokio::time::timeout(std::time::Duration::from_secs(5), server_task).await???;
        Ok(())
    }
}
