//! Persistent mount registry, live status reconciliation and unmount lookup.
//!
//! State lives in `%LOCALAPPDATA%\CloudSync\mounts` (overridable through
//! `CLOUDSYNC_MOUNT_STATE_DIR`): one `<mount-id>.json` record per mount plus
//! the aggregate `state.json` consumed by the shell extension and the desktop
//! UI. Stale records (helper process gone) are reported separately and never
//! presented as live mounts.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const STATE_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MountRecord {
    pub mountpoint: String,
    pub remote: String,
    pub backend: String,
    pub state: String,
    pub pid: u32,
    pub network_mode: bool,
    pub drive_type: Option<u32>,
    pub volname: String,
    pub read_only: bool,
    pub profile: String,
    pub cache_mode: String,
    pub cache_dir: String,
    pub cache_max_size: String,
    pub cache_max_age: String,
    pub read_ahead: String,
    pub read_chunk_size: String,
    pub dir_cache_time: String,
    pub attr_timeout: String,
    pub started_at: u64,
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StateFile {
    pub version: u32,
    pub mounts: Vec<MountRecord>,
    pub stale: Vec<MountRecord>,
    pub updated_at: u64,
}

pub fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

pub fn state_dir() -> PathBuf {
    if let Ok(v) = std::env::var("CLOUDSYNC_MOUNT_STATE_DIR") {
        if !v.trim().is_empty() {
            return PathBuf::from(v);
        }
    }
    if let Ok(v) = std::env::var("LOCALAPPDATA") {
        if !v.trim().is_empty() {
            return PathBuf::from(v).join("CloudSync").join("mounts");
        }
    }
    if let Ok(v) = std::env::var("XDG_STATE_HOME") {
        if !v.trim().is_empty() {
            return PathBuf::from(v).join("cloudsync").join("mounts");
        }
    }
    std::env::temp_dir().join("cloudsync-mounts")
}

/// Normalize a mount point to the exact form used by WinFsp and the registry:
/// drive letters become upper-case `X:`; directory mount points are absolute.
/// Returns `(normalized, is_drive_letter)`.
pub fn normalize_mountpoint(raw: &str) -> Result<(String, bool)> {
    let s = raw.trim();
    anyhow::ensure!(!s.is_empty(), "mount point is empty; pass a free drive letter such as R: or a directory path");
    // Preserve the UNC marker when removing verbatim spelling, so an
    // unsupported network mount point cannot become an unrelated cwd path.
    let stripped = cloudsync_base::workspace_paths::strip_verbatim_prefix(Path::new(s));
    let s = stripped.to_str().context("mount point is not representable")?;
    let b = s.as_bytes();
    if b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic() {
        let rest = &s[2..];
        if rest.is_empty() || rest.trim_matches(|c| c == '\\' || c == '/').is_empty() {
            return Ok((format!("{}:", (b[0] as char).to_ascii_uppercase()), true));
        }
        if !rest.starts_with('\\') && !rest.starts_with('/') {
            anyhow::bail!("{raw:?} is a drive-relative path; use a drive letter such as R: or an absolute directory path");
        }
    }
    if s.starts_with(r"\\") || s.starts_with("//") {
        anyhow::bail!("{raw:?} is a UNC path; WinFsp mounts need a free drive letter (for example R:) or a local directory path");
    }
    let mut path = PathBuf::from(s);
    if !path.is_absolute() {
        path = std::env::current_dir().context("resolve mount point")?.join(path);
    }
    // Canonicalize the parent when possible so ".", ".." and short names are
    // resolved without requiring the mount point itself to exist yet.
    let cleaned = if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        match fs::canonicalize(parent) {
            Ok(p) => p.join(name),
            Err(_) => path,
        }
    } else {
        path
    };
    let raw_text = cleaned.to_string_lossy();
    let stripped = raw_text.strip_prefix(r"\\?\").unwrap_or(&raw_text);
    #[cfg(windows)]
    let text = stripped.replace('/', "\\").trim_end_matches('\\').to_string();
    #[cfg(not(windows))]
    let text = stripped.trim_end_matches(['\\', '/']).to_string();
    anyhow::ensure!(!text.is_empty(), "{raw:?} is not a usable directory mount point");
    Ok((text, false))
}

pub fn mount_id(normalized_mountpoint: &str) -> String {
    blake3::hash(normalized_mountpoint.to_ascii_lowercase().as_bytes()).to_hex()[..16].to_owned()
}

pub fn record_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.json"))
}

fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("create mount state directory {}", parent.display()))?;
    }
    let tmp = path.with_extension(format!("json.tmp-{}", std::process::id()));
    fs::write(&tmp, data).with_context(|| format!("write {}", tmp.display()))?;
    fs::rename(&tmp, path).with_context(|| format!("publish {}", path.display()))?;
    Ok(())
}

pub fn write_record(dir: &Path, record: &MountRecord) -> Result<()> {
    let id = mount_id(&record.mountpoint);
    let data = serde_json::to_vec(record)?;
    atomic_write(&record_path(dir, &id), &data)
}

pub fn remove_record(dir: &Path, id: &str) {
    let _ = fs::remove_file(record_path(dir, id));
    let _ = fs::remove_file(dir.join(format!("{id}.ready")));
}

pub fn load_records(dir: &Path) -> Vec<MountRecord> {
    named_records(dir).into_iter().map(|(_, record)| record).collect()
}

// An already running helper still owns its original registry filename.
// Keep that ID for cleanup instead of deleting a new mount's record.
pub(super) fn find_record_for(dir: &Path, mp: &str) -> Option<(String, MountRecord)> {
    named_records(dir).into_iter()
        .filter(|(_, r)| r.mountpoint.eq_ignore_ascii_case(mp))
        .max_by_key(|(_, r)| (process_alive(r.pid), r.started_at))
}

fn named_records(dir: &Path) -> Vec<(String, MountRecord)> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else { return out };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name == "state.json" || !name.ends_with(".json") {
            continue;
        }
        let stem = name.strip_suffix(".json").unwrap();
        if stem.is_empty() || !stem.bytes().all(|b| b.is_ascii_hexdigit()) || stem.len() > 32 {
            continue;
        }
        let Ok(data) = fs::read(entry.path()) else { continue };
        if let Ok(record) = serde_json::from_slice::<MountRecord>(&data) {
            out.push((stem.to_owned(), record));
        }
    }
    out.sort_by_key(|(_, r)| r.mountpoint.to_ascii_lowercase());
    out
}

pub fn write_state_summary(dir: &Path, mounts: &[MountRecord], stale: &[MountRecord]) -> Result<()> {
    let state = StateFile { version: STATE_VERSION, mounts: mounts.to_vec(), stale: stale.to_vec(), updated_at: now_unix() };
    atomic_write(&dir.join("state.json"), &serde_json::to_vec(&state)?)
}

#[cfg(windows)]
fn process_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    if pid == 0 {
        return false;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return false;
        }
        let mut code: u32 = 0;
        let ok = GetExitCodeProcess(h, &mut code);
        CloseHandle(h);
        ok != 0 && code == 259 // STILL_ACTIVE
    }
}

#[cfg(not(windows))]
fn process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    Path::new(&format!("/proc/{pid}")).exists() || unsafe { libc::kill(pid as i32, 0) == 0 }
}

/// Public liveness probe used by the unmount command.
pub fn process_alive_pub(pid: u32) -> bool {
    process_alive(pid)
}

#[cfg(windows)]
pub fn drive_type(mountpoint: &str) -> Option<u32> {
    use std::os::windows::ffi::OsStrExt;
    let p = if mountpoint.len() >= 2 && mountpoint.as_bytes()[1] == b':' { format!("{mountpoint}\\") } else { mountpoint.to_string() };
    let wide: Vec<u16> = std::ffi::OsStr::new(&p).encode_wide().chain(std::iter::once(0)).collect();
    let t = unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(wide.as_ptr()) };
    Some(t)
}

#[cfg(not(windows))]
pub fn drive_type(_mountpoint: &str) -> Option<u32> {
    None
}

pub fn mountpoint_accessible(mountpoint: &str) -> bool {
    let probe = if mountpoint.len() >= 2 && mountpoint.as_bytes()[1] == b':' { format!("{mountpoint}\\") } else { mountpoint.to_string() };
    fs::metadata(probe).is_ok()
}

/// Minimal authenticated health probe against the helper's loopback control
/// endpoint. Uses a short deadline so status never hangs on a dead helper.
pub fn helper_healthy(port: u16, token: &str) -> bool {
    let Ok(runtime) = cloudsync_transfer_io::runtime() else { return false; };
    cloudsync_transfer_io::wait_on(runtime, probe_helper(port, token))
}

async fn probe_helper(port: u16, token: &str) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::time::timeout;
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let short = Duration::from_millis(400);
    let Ok(Ok(mut stream)) = timeout(short, TcpStream::connect(addr)).await else {
        return false;
    };
    let request = format!("GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-CloudSync-Control: {token}\r\nConnection: close\r\n\r\n");
    if !matches!(timeout(short, stream.write_all(request.as_bytes())).await, Ok(Ok(()))) {
        return false;
    }
    let mut buf = [0u8; 256];
    match timeout(Duration::from_millis(700), stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            let text = String::from_utf8_lossy(&buf[..n]);
            text.starts_with("HTTP/1.1 200") || text.starts_with("HTTP/1.0 200")
        }
        _ => false,
    }
}

/// Reconcile persisted records with the live system. Returns (mounts, stale)
/// and refreshes `state.json` (best effort).
pub fn live_status(dir: &Path) -> (Vec<MountRecord>, Vec<MountRecord>) {
    let (mounts, stale) = live_snapshot(dir);
    let _ = write_state_summary(dir, &mounts, &stale);
    (mounts, stale)
}

/// Probe live and stale mounts without changing the registry or its summary.
pub fn live_snapshot(dir: &Path) -> (Vec<MountRecord>, Vec<MountRecord>) {
    let records = load_records(dir);
    let mut mounts = Vec::new();
    let mut stale = Vec::new();
    for mut record in records {
        let alive = process_alive(record.pid);
        let accessible = mountpoint_accessible(&record.mountpoint);
        if record.state == "error" {
            stale.push(with_state(record, "error"));
            continue;
        }
        if !alive {
            stale.push(with_state(record, "stale"));
            continue;
        }
        let healthy = match (record.control_port, record.control_token.as_deref()) {
            (Some(port), Some(token)) => helper_healthy(port, token),
            _ => false,
        };
        record.drive_type = drive_type(&record.mountpoint);
        if accessible && healthy {
            record.state = "mounted".into();
            record.error = None;
            mounts.push(record);
        } else if accessible && record.state == "mounted" {
            // The drive is reachable even if the tiny health probe timed out.
            mounts.push(record);
        } else if healthy {
            record.state = "starting".into();
            mounts.push(record);
        } else {
            stale.push(with_state(record, "stale"));
        }
    }
    (mounts, stale)
}

fn with_state(mut record: MountRecord, state: &str) -> MountRecord {
    record.state = state.into();
    record
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_drive_letters_and_rejects_unc() {
        assert_eq!(normalize_mountpoint("r:").unwrap(), ("R:".into(), true));
        assert_eq!(normalize_mountpoint("R:\\").unwrap(), ("R:".into(), true));
        assert_eq!(normalize_mountpoint(" R:/ ").unwrap(), ("R:".into(), true));
        assert_eq!(normalize_mountpoint("\\\\?\\R:").unwrap(), ("R:".into(), true));
        #[cfg(windows)]
        {
            assert_eq!(normalize_mountpoint(r"C:\mnt\cloud").unwrap(), (r"C:\mnt\cloud".into(), false));
            assert_eq!(normalize_mountpoint("D:/mnt/cloud").unwrap(), (r"D:\mnt\cloud".into(), false));
        }
        assert!(normalize_mountpoint("").is_err());
        assert!(normalize_mountpoint("\\\\server\\share").is_err());
        // Verbatim spelling does not make UNC a supported local mount point.
        for spelling in ["UNC", "unc", "UnC"] {
            let input = format!(r"\\?\{spelling}\server\share\目录");
            let err = normalize_mountpoint(&input).unwrap_err();
            assert!(err.to_string().contains("UNC path"), "{err}");
        }
        assert!(normalize_mountpoint("R:relative").is_err());
        assert!(normalize_mountpoint("C:relative").is_err());
    }

    #[test]
    fn live_snapshot_leaves_missing_registry_and_existing_summary_untouched() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("mounts");
        let _ = live_snapshot(&dir);
        assert!(!dir.exists());

        fs::create_dir(&dir).unwrap();
        let summary = dir.join("state.json");
        fs::write(&summary, b"previous summary").unwrap();
        let _ = live_snapshot(&dir);
        assert_eq!(fs::read(&summary).unwrap(), b"previous summary");
    }

    #[test]
    fn mount_ids_are_stable_and_case_insensitive() {
        assert_eq!(mount_id("R:"), mount_id("r:"));
        assert_eq!(mount_id("ABC"), "6437b3ac38465133");
        let base = std::env::temp_dir().join(format!("cs-status-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let mut rec = MountRecord {
            mountpoint: "R:".into(), remote: "local:C:/x".into(), backend: "local".into(), state: "mounted".into(), pid: 0,
            network_mode: true, drive_type: None, volname: "CloudSync".into(), read_only: false, profile: "local".into(),
            cache_mode: "off".into(), cache_dir: String::new(), cache_max_size: "unlimited".into(), cache_max_age: "never".into(),
            read_ahead: "disabled".into(), read_chunk_size: "256Ki".into(), dir_cache_time: "1s".into(), attr_timeout: "1s".into(),
            started_at: 1, error: None, control_port: None, control_token: None, daemon_pid: None, effective: None, root: None,
            driver: None,
        };
        write_record(&base, &rec).unwrap();
        assert!(record_path(&base, &mount_id("R:")).is_file());
        let loaded = load_records(&base);
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].mountpoint, "R:");
        let (mounts, stale) = live_snapshot(&base);
        assert!(mounts.is_empty());
        assert_eq!(stale[0].state, "stale");
        assert_eq!(load_records(&base)[0].state, "mounted");
        assert!(!base.join("state.json").exists());

        let (mounts, stale) = live_status(&base);
        assert!(mounts.is_empty());
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].state, "stale");
        assert!(base.join("state.json").is_file());
        let old = "123456789abcdef0";
        let cache = base.join("cache");
        let old_dir = cache.join(old);
        let current = cache.join(mount_id("R:")).to_string_lossy().into_owned();
        let writes = old_dir.join("cloudsync-vfs-writes");
        fs::create_dir_all(&writes).unwrap();
        fs::write(writes.join("recovery.json"), b"preserve").unwrap();
        rec.cache_dir = old_dir.to_string_lossy().into_owned();
        remove_record(&base, &mount_id("R:"));
        let choose = |remote| super::super::recovery_cache_dir(&base, "r:", remote, "local", current.clone());
        assert_eq!(choose(&rec.remote), current);
        fs::write(record_path(&base, old), serde_json::to_vec(&rec).unwrap()).unwrap();
        assert_eq!(choose(&rec.remote), rec.cache_dir);
        assert_eq!(choose("local:C:/other"), current);
        assert_eq!(fs::read(writes.join("recovery.json")).unwrap(), b"preserve");
        let (id, _) = find_record_for(&base, "r:").unwrap();
        assert_eq!(id, old);
        remove_record(&base, &id);
        assert!(load_records(&base).is_empty());
        let _ = fs::remove_dir_all(&base);
    }
}
