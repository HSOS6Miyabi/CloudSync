//! `cloudsync storage-usage` / `cloudsync capacity`: honest storage capacity
//! reporting for the desktop settings and sync panel.
//!
//! * Local volumes: real filesystem total/free/used via `fs2`.
//! * WPS 365: provider quota from the authenticated account endpoints
//!   (`plussvr.wps.cn/spaces/v2/user/spaces/usage/companies/{id}` and the v1
//!   company space fallback), using the same WPS cookie session.
//! * Other remote backends: state "unknown" with explicit nulls (no synthetic
//!   total from free+used). Workspace size is reported separately when --root
//!   is supplied.

use crate::remote_store::Config;
use anyhow::{anyhow, bail, Context, Result};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;

#[derive(Clone, Debug, Serialize)]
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
    fn base(backend: &str) -> Self {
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

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

fn existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cur = Some(path);
    while let Some(p) = cur {
        if p.exists() {
            return Some(p.to_path_buf());
        }
        cur = p.parent();
    }
    None
}

fn volume_usage(path: &Path) -> Result<(u64, u64, u64, f64)> {
    let probe = existing_ancestor(path).ok_or_else(|| anyhow!("no existing ancestor for {}", path.display()))?;
    let total = fs2::total_space(&probe).with_context(|| format!("query volume total for {}", probe.display()))?;
    let free = fs2::available_space(&probe).with_context(|| format!("query volume free space for {}", probe.display()))?;
    let used = total.saturating_sub(free);
    let percent = if total > 0 { (used as f64) * 100.0 / (total as f64) } else { 0.0 };
    Ok((total, used, free, (percent * 100.0).round() / 100.0))
}

/// Bounded directory size walk. Returns None when the directory is missing,
/// unreadable, or too large to measure cheaply (so the UI can show "unknown"
/// instead of a misleading number).
fn dir_size(root: &Path) -> Option<u64> {
    if !root.exists() {
        return None;
    }
    if root.is_file() {
        return root.metadata().ok().map(|m| m.len());
    }
    let started = Instant::now();
    let mut total = 0u64;
    let mut visited = 0u64;
    for entry in WalkDir::new(root).follow_links(false).into_iter().take(200_001) {
        let Ok(entry) = entry else { continue };
        visited += 1;
        if visited > 200_000 || started.elapsed() > std::time::Duration::from_secs(4) {
            return None;
        }
        if entry.file_type().is_file() {
            if let Ok(meta) = entry.metadata() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    Some(total)
}

pub fn report(root: Option<&Path>, storage: Option<&Path>) -> UsageReport {
    match storage {
        Some(config_path) => report_storage(config_path, root),
        None => {
            let Some(root) = root else {
                let mut r = UsageReport::base("");
                r.state = "error".into();
                r.error = Some("storage-usage requires --storage <config.json> or --root <directory>".into());
                r.detail = r.error.clone().unwrap_or_default();
                return r;
            };
            let mut r = UsageReport::base("local");
            r.source = "local-volume".into();
            r.workspace_bytes = dir_size(root);
            match volume_usage(root) {
                Ok((total, used, free, percent)) => {
                    r.state = "ok".into();
                    r.total_bytes = Some(total);
                    r.used_bytes = Some(used);
                    r.free_bytes = Some(free);
                    r.percent_used = Some(percent);
                    r.detail = format!("Local volume containing {}", root.display());
                }
                Err(e) => {
                    r.state = "unknown".into();
                    r.detail = format!("Local volume usage is unavailable: {e:#}");
                }
            }
            r
        }
    }
}

pub fn report_storage(config_path: &Path, root: Option<&Path>) -> UsageReport {
    let config = match Config::read(config_path) {
        Ok(c) => c,
        Err(e) => {
            let mut r = UsageReport::base("");
            r.state = "error".into();
            r.error = Some(format!("{e:#}"));
            r.detail = "Could not read the storage configuration".into();
            return r;
        }
    };
    let backend = config.backend.clone();
    let mut r = UsageReport::base(&backend);
    r.workspace_bytes = root.and_then(dir_size);
    match backend.as_str() {
        "local" => {
            let Some(storage_root) = config.options.get("root").map(PathBuf::from) else {
                r.state = "error".into();
                r.error = Some("local storage config is missing options.root".into());
                r.detail = r.error.clone().unwrap_or_default();
                return r;
            };
            r.source = "local-volume".into();
            let probe = if storage_root.join("files").is_dir() { storage_root.join("files") } else { storage_root.clone() };
            match volume_usage(&probe) {
                Ok((total, used, free, percent)) => {
                    r.state = "ok".into();
                    r.total_bytes = Some(total);
                    r.used_bytes = Some(used);
                    r.free_bytes = Some(free);
                    r.percent_used = Some(percent);
                    r.detail = format!("Local volume containing {}", probe.display());
                }
                Err(e) => {
                    r.state = "unknown".into();
                    r.detail = format!("Local volume usage is unavailable: {e:#}");
                }
            }
            r
        }
        "wps" => report_wps(&config, r),
        other => {
            r.source = "none".into();
            r.state = "unknown".into();
            r.detail = format!("backend '{other}' does not expose a standard storage quota; workspace usage is reported only when --root is supplied");
            r
        }
    }
}

fn json_u64(value: &serde_json::Value, keys: &[&str]) -> Option<u64> {
    for key in keys {
        let Some(v) = value.get(*key) else { continue };
        if let Some(n) = v.as_u64() {
            return Some(n);
        }
        if let Some(f) = v.as_f64() {
            if f.is_finite() && f >= 0.0 {
                return Some(f as u64);
            }
        }
        if let Some(s) = v.as_str() {
            if let Ok(n) = s.trim().parse::<u64>() {
                return Some(n);
            }
        }
    }
    None
}

fn wps_cookie_client(config: &Config) -> Result<wps365_sdk::WpsClient> {
    wps365_sdk::WpsClient::from_config(config, None).context("initialize WPS session")
}

fn fetch_wps_quota(config: &Config) -> Result<(u64, u64, &'static str)> {
    let client = wps_cookie_client(config)?;
    let info = client.login_info().context("verify WPS sign-in")?;
    if info.companyid == 0 {
        bail!("WPS account has no company id; provider quota is unavailable for this account type");
    }
    let cookie = client.cookie_header();
    let http = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .context("create WPS quota HTTP client")?;
    let user_agent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    let company = info.companyid;
    let endpoints: [(String, &'static str); 2] = [
        (format!("https://plussvr.wps.cn/spaces/v2/user/spaces/usage/companies/{company}"), "provider-quota"),
        (format!("https://plussvr.wps.cn/spaces/v1/companies/{company}/space"), "provider-quota"),
    ];
    let mut errors = Vec::new();
    for (url, source) in endpoints {
        let response = http
            .get(&url)
            .header("Cookie", &cookie)
            .header("Accept", "application/json")
            .header("User-Agent", user_agent)
            .send();
        let response = match response {
            Ok(r) => r,
            Err(e) => {
                errors.push(format!("{url}: {e}"));
                continue;
            }
        };
        let status = response.status();
        let value: serde_json::Value = match response.json() {
            Ok(v) => v,
            Err(e) => {
                errors.push(format!("{url}: HTTP {status}, non-JSON response ({e})"));
                continue;
            }
        };
        let result = value.get("result").and_then(|v| v.as_str()).unwrap_or_default();
        if !status.is_success() || (!result.is_empty() && result != "ok") {
            errors.push(format!("{url}: HTTP {status}, result={result:?}"));
            continue;
        }
        let quota = json_u64(&value, &["quota", "total", "total_quota", "space_quota", "capacity"]);
        let used = json_u64(&value, &["usage", "used", "used_quota", "used_space", "usage_bytes"]);
        if let (Some(quota), Some(used)) = (quota, used) {
            if quota > 0 {
                return Ok((quota, used, source));
            }
            errors.push(format!("{url}: quota is zero or missing"));
        } else {
            errors.push(format!("{url}: response has no quota/usage fields (keys: {:?})", value.as_object().map(|o| o.keys().cloned().collect::<Vec<_>>())));
        }
    }
    bail!("{}", errors.join("; "))
}

fn report_wps(config: &Config, mut r: UsageReport) -> UsageReport {
    match fetch_wps_quota(config) {
        Ok((quota, used, source)) => {
            let used = used.min(quota);
            let free = quota.saturating_sub(used);
            r.state = "ok".into();
            r.source = source.into();
            r.total_bytes = Some(quota);
            r.used_bytes = Some(used);
            r.free_bytes = Some(free);
            r.percent_used = Some(((used as f64) * 10000.0 / (quota as f64)).round() / 100.0);
            r.detail = "WPS 365 provider quota for the signed-in company account".into();
        }
        Err(e) => {
            r.state = "unknown".into();
            r.source = "none".into();
            r.detail = format!("WPS provider quota is unavailable: {e:#}");
        }
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_usage_is_consistent() {
        let dir = std::env::temp_dir().join(format!("cs-cap-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.bin"), vec![7u8; 4096]).unwrap();
        let r = report(Some(&dir), None);
        assert_eq!(r.state, "ok");
        assert_eq!(r.source, "local-volume");
        assert_eq!(r.workspace_bytes, Some(4096));
        let (total, used, free, percent) = (r.total_bytes.unwrap(), r.used_bytes.unwrap(), r.free_bytes.unwrap(), r.percent_used.unwrap());
        assert!(total > 0 && used <= total && free <= total);
        assert!((used + free) <= total);
        assert!((0.0..=100.0).contains(&percent));
        // Explicit nulls for unsupported remote quota; no synthetic total.
        let cfg = std::env::temp_dir().join(format!("cs-cap-storage-{}.json", std::process::id()));
        std::fs::write(&cfg, br#"{"backend":"s3","options":{"endpoint":"https://example.invalid","bucket":"b"}}"#).unwrap();
        let r = report_storage(&cfg, Some(&dir));
        assert_eq!(r.state, "unknown");
        assert_eq!(r.total_bytes, None);
        assert_eq!(r.used_bytes, None);
        assert_eq!(r.free_bytes, None);
        assert_eq!(r.workspace_bytes, Some(4096));
        let _ = std::fs::remove_file(&cfg);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_storage_is_an_error_report_not_a_fake_zero() {
        // Use the temp directory instead of a drive letter: a stale mapped
        // network drive (for example Z:) can block metadata calls on Windows.
        let missing = std::env::temp_dir().join(format!("cs-missing-config-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&missing);
        let r = report_storage(&missing, None);
        assert_eq!(r.state, "error");
        assert!(r.total_bytes.is_none());
        assert!(r.error.is_some());
    }

    #[test]
    fn parses_numeric_quota_fields() {
        let v: serde_json::Value = serde_json::from_str(r#"{"quota":"107374182400","usage":26843545600}"#).unwrap();
        assert_eq!(json_u64(&v, &["quota", "total"]), Some(107374182400));
        assert_eq!(json_u64(&v, &["usage", "used"]), Some(26843545600));
        let v: serde_json::Value = serde_json::from_str(r#"{"total":1000,"usage":250}"#).unwrap();
        assert_eq!(json_u64(&v, &["quota", "total"]), Some(1000));
        assert_eq!(json_u64(&v, &["usage"]), Some(250));
    }
}
