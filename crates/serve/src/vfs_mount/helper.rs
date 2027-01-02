//! Locate and supervise the bundled native WinFsp helper executable.

use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub const HELPER_NAME: &str = "cloudsync-mount-helper.exe";
pub const HELPER_VERSION: &str = "1.0.0";

/// Find the native helper. Search order:
/// 1. `CLOUDSYNC_MOUNT_HELPER` (explicit path)
/// 2. beside `cloudsync.exe` (installed layout, where both are shipped together)
/// 3. `<exe-dir>/mount-helper/`, then `<exe-dir>/../mount-helper/` (development/dist layout)
/// 4. Debug builds only: `mount-helper/` of the checkout, then its `bin/` subdirectory
/// 5. `PATH`
pub fn find_helper() -> Result<PathBuf> {
    if let Ok(p) = std::env::var("CLOUDSYNC_MOUNT_HELPER") {
        let p = PathBuf::from(p.trim());
        if p.is_file() {
            return Ok(p);
        }
        bail!("CLOUDSYNC_MOUNT_HELPER={} does not exist", p.display());
    }
    let exe = std::env::current_exe().ok();
    for c in helper_candidates(exe.as_deref(), std::env::var_os("PATH").as_deref()) {
        if c.is_file() {
            return Ok(c);
        }
    }
    bail!(
        "native WinFsp helper `{HELPER_NAME}` was not found. It is normally shipped beside cloudsync.exe; \
         for a source checkout build it with `cd mount-helper && go build -o cloudsync-mount-helper.exe ./cmd/cloudsync-mount-helper` \
         or set CLOUDSYNC_MOUNT_HELPER to its path"
    );
}

/// Only the explicit owned-write route probes the bundled helper before
/// enrollment or launch. An older helper must never accept the mount then
/// silently use its legacy local spool.
pub fn require_owned_write_helper(path:&Path)->Result<()>{
    let mut cmd=Command::new(path);cmd.arg("--owned-write-version").stdin(Stdio::null()).stderr(Stdio::null());
    #[cfg(windows)]{
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let output=cmd.output().context("probe bundled owned-write helper")?;
    anyhow::ensure!(output.status.success()&&(output.stdout.as_slice()==b"cloudsync-owned-write-v1\n"||output.stdout.as_slice()==b"cloudsync-owned-write-v1\r\n"),"mount helper does not affirm owned-write protocol v1; use the matching bundled build");
    Ok(())
}

fn helper_candidates(exe: Option<&Path>, paths: Option<&std::ffi::OsStr>) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(dir) = exe.and_then(Path::parent) {
        candidates.push(dir.join(HELPER_NAME));
        candidates.push(dir.join("mount-helper").join(HELPER_NAME));
        candidates.push(dir.join("..").join("mount-helper").join(HELPER_NAME));
    }
    #[cfg(debug_assertions)]
    {
        let checkout = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../mount-helper");
        candidates.push(checkout.join(HELPER_NAME));
        candidates.push(checkout.join("bin").join(HELPER_NAME));
    }
    if let Some(paths) = paths {
        for dir in std::env::split_paths(paths) {
            candidates.push(dir.join(HELPER_NAME));
        }
    }
    candidates
}

#[test]
fn helper_candidates_only_search_checkout_in_debug_builds() {
    let exe = Path::new("installed/cloudsync.exe");
    let candidates = helper_candidates(Some(exe), Some(std::ffi::OsStr::new("tools")));
    let mut expected = vec![
        Path::new("installed").join(HELPER_NAME),
        Path::new("installed/mount-helper").join(HELPER_NAME),
        Path::new("installed/../mount-helper").join(HELPER_NAME),
    ];
    #[cfg(debug_assertions)]
    {
        let checkout = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../mount-helper");
        expected.push(checkout.join(HELPER_NAME));
        expected.push(checkout.join("bin").join(HELPER_NAME));
    }
    expected.push(Path::new("tools").join(HELPER_NAME));
    assert_eq!(candidates, expected);
}

/// Configuration handed to the helper over stdin. Field names match
/// `mount-helper/main.go` exactly.
#[derive(serde::Serialize)]
pub struct HelperConfig<'a> {
    pub backend: &'a str,
    pub root: &'a str,
    pub endpoint: &'a str,
    pub token: &'a str,
    pub remote_path: &'a str,
    pub owned_random_writes:bool,
    pub backend_name: &'a str,
    pub backend_label: &'a str,
    pub backend_read_only: bool,
    pub mount_point: &'a str,
    pub network_mode: bool,
    pub volname: &'a str,
    pub read_only: bool,
    pub debug: bool,
    pub ready_file: &'a str,
    pub state_dir: &'a str,
    pub mount_id: &'a str,
    pub effective: serde_json::Value,
}

fn log_file(path: &Path) -> Result<File> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    Ok(OpenOptions::new().create(true).append(true).open(path).with_context(|| format!("open mount helper log {}", path.display()))?)
}

/// Spawn the helper with its configuration on stdin. stdout/stderr go to the
/// per-mount log file; readiness is reported through a separate atomic file so
/// the helper survives the parent exiting (background mode).
pub fn spawn_helper(helper: &Path, config: &HelperConfig<'_>, log_path: &Path, detached: bool) -> Result<Child> {
    let mut cmd = Command::new(helper);
    cmd.arg("--run");
    cmd.stdin(Stdio::piped());
    let stdout = log_file(log_path)?;
    let stderr = stdout.try_clone().context("duplicate mount helper log handle")?;
    cmd.stdout(Stdio::from(stdout));
    cmd.stderr(Stdio::from(stderr));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // For background mounts the daemon itself is detached; the helper it
        // spawns should not create a console window either.
        if detached {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
    }
    #[cfg(not(windows))]
    let _ = detached;
    let mut child = cmd.spawn().with_context(|| format!("start WinFsp helper {}", helper.display()))?;
    let payload = serde_json::to_vec(config)?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&payload).context("send configuration to mount helper")?;
        let _ = stdin.flush();
        // Closing stdin is fine: the helper reads one JSON document and then
        // serves until unmounted.
    }
    Ok(child)
}

/// Spawn this same `cloudsync` binary as a detached daemon child for
/// `--background`. The daemon hosts the storage bridge (if any) and the helper,
/// writes readiness into `<state>/<id>.ready`, and cleans up after unmount.
pub fn spawn_daemon(exe: &Path, args: &[std::ffi::OsString], log_path: &Path) -> Result<Child> {
    let mut cmd = Command::new(exe);
    cmd.args(args);
    cmd.stdin(Stdio::null());
    let stdout = log_file(log_path)?;
    let stderr = stdout.try_clone()?;
    cmd.stdout(Stdio::from(stdout));
    cmd.stderr(Stdio::from(stderr));
    cmd.env("CLOUDSYNC_MOUNT_DAEMON_CHILD", "1");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
        // Windows inherits every inheritable handle into the child. Without
        // this guard the long-lived daemon keeps the caller's stdout/stderr
        // pipes open, so a parent capturing our output (GUI run_agent, shell
        // pipelines) would wait for EOF until the mount is unmounted.
        let guard = NonInheritableStdHandles::new();
        let child = cmd.spawn().with_context(|| format!("start background mount daemon {}", exe.display()));
        drop(guard);
        return child;
    }
    #[cfg(not(windows))]
    cmd.spawn().with_context(|| format!("start background mount daemon {}", exe.display()))
}

/// Temporarily clear HANDLE_FLAG_INHERIT on the current process's std handles
/// so a detached child does not keep the caller's pipes open. Restores the
/// flags on drop.
#[cfg(windows)]
struct NonInheritableStdHandles {
    handles: Vec<(windows_sys::Win32::Foundation::HANDLE, u32)>,
}

#[cfg(windows)]
impl NonInheritableStdHandles {
    fn new() -> Self {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::{GetHandleInformation, SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT};
        let mut handles = Vec::new();
        for raw in [std::io::stdin().as_raw_handle(), std::io::stdout().as_raw_handle(), std::io::stderr().as_raw_handle()] {
            let handle = raw as HANDLE;
            if handle.is_null() {
                continue;
            }
            let mut flags: u32 = 0;
            unsafe {
                if GetHandleInformation(handle, &mut flags) != 0 {
                    if flags & HANDLE_FLAG_INHERIT != 0 && SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) != 0 {
                        handles.push((handle, flags));
                    }
                }
            }
        }
        Self { handles }
    }
}

#[cfg(windows)]
impl Drop for NonInheritableStdHandles {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::{SetHandleInformation, HANDLE_FLAG_INHERIT};
        for (handle, flags) in &self.handles {
            unsafe {
                SetHandleInformation(*handle, HANDLE_FLAG_INHERIT, *flags);
            }
        }
    }
}

/// Wait for the helper's atomic ready file or for it to exit. On timeout the
/// child is killed so no half-mounted state is left behind.
pub fn wait_ready(ready_file: &Path, child: &mut Child, timeout: Duration) -> Result<Value> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(data) = fs::read(ready_file) {
            if let Ok(value) = serde_json::from_slice::<Value>(&data) {
                return Ok(value);
            }
        }
        if let Ok(Some(status)) = child.try_wait() {
            // One last read in case the ready file was written just before exit.
            if let Ok(data) = fs::read(ready_file) {
                if let Ok(value) = serde_json::from_slice::<Value>(&data) {
                    return Ok(value);
                }
            }
            bail!("WinFsp helper exited before reporting readiness ({status})");
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!("WinFsp helper did not become ready within {}s", timeout.as_secs());
        }
        cloudsync_transfer_io::sleep(Duration::from_millis(25));
    }
}

pub fn read_ready(ready_file: &Path) -> Option<Value> {
    fs::read(ready_file).ok().and_then(|data| serde_json::from_slice(&data).ok())
}

/// Send an authenticated POST to the helper's loopback control endpoint.
pub fn control_post(port: u16, token: &str, path: &str, timeout: Duration) -> Result<Value> {
    use cloudsync_transfer_io::http::RequestIo;
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(timeout)
        .build()
        .context("create control HTTP client")?;
    let url = format!("http://127.0.0.1:{port}{path}");
    let response = client
        .post(&url)
        .header("X-CloudSync-Control", token)
        .send_io()
        .with_context(|| format!("contact mount helper at {url}"))?;
    let status = response.status();
    let bytes = response.bytes().unwrap_or_default();
    let value: Value = serde_json::from_slice(&bytes).with_context(|| format!("decode mount helper response (HTTP {status})"))?;
    Ok(value)
}

/// Bounded, non-redirecting loopback probe.
#[allow(dead_code)]
pub fn tcp_get_ok(port: u16, token: &str) -> bool {
    use cloudsync_transfer_io::http::RequestIo;
    let Ok(client)=reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_millis(400)).timeout(Duration::from_millis(1100)).build()
        else{return false};
    client.get(format!("http://127.0.0.1:{port}/health")).header("X-CloudSync-Control",token)
        .send_io().is_ok_and(|response|response.status()==reqwest::StatusCode::OK)
}
