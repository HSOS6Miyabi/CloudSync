//! Used and free space of a storage location, as the desktop and the server report it.
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UsageReport {
    pub version: u32,
    pub state: String,
    pub backend: String,
    pub source: String,
    pub total_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub free_bytes: Option<u64>,
    pub percent_used: Option<f64>,
    pub workspace_bytes: Option<u64>,
    pub detail: String,
    pub error: Option<String>,
    pub collected_at: u64,
}
impl UsageReport {
    pub fn base(backend: &str) -> Self {
        Self {
            version: 1,
            state: "unknown".into(),
            backend: backend.into(),
            source: "none".into(),
            total_bytes: None,
            used_bytes: None,
            free_bytes: None,
            percent_used: None,
            workspace_bytes: None,
            detail: String::new(),
            error: None,
            collected_at: now(),
        }
    }
    pub fn is_error(&self) -> bool { self.state == "error" }
}
pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}
pub fn existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cur = Some(path);
    while let Some(p) = cur {
        if p.exists() {
            return Some(p.to_path_buf());
        }
        cur = p.parent();
    }
    None
}
pub fn volume_usage(path: &Path) -> Result<(u64, u64, u64, f64)> {
    let probe = existing_ancestor(path).ok_or_else(|| anyhow!("no existing ancestor for {}", path.display()))?;
    let total = fs2::total_space(&probe).with_context(|| format!("query volume total for {}", probe.display()))?;
    let free = fs2::available_space(&probe).with_context(|| format!("query volume free space for {}", probe.display()))?;
    let used = total.saturating_sub(free);
    let percent = if total > 0 { (used as f64) * 100.0 / (total as f64) } else { 0.0 };
    Ok((total, used, free, (percent * 100.0).round() / 100.0))
}
pub fn report_server_volume(root: &Path, workspace_bytes: Option<u64>) -> UsageReport {
    let mut r = UsageReport::base("cloudsync-server");
    r.source = "remote-volume".into();
    r.workspace_bytes = workspace_bytes;
    match volume_usage(root) {
        Ok((total, used, free, percent)) => {
            r.state = "ok".into();
            r.total_bytes = Some(total);
            r.used_bytes = Some(used);
            r.free_bytes = Some(free);
            r.percent_used = Some(percent);
            r.detail = "CloudSync server remote volume".into();
        }
        Err(e) => {
            r.state = "unknown".into();
            r.detail = format!("Remote volume usage is unavailable: {e:#}");
        }
    }
    r
}
