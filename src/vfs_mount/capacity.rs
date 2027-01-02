//! `cloudsync storage-usage` / `cloudsync capacity`: honest storage capacity
//! reporting for the desktop settings and sync panel.
//!
//! * Local volumes: real filesystem total/free/used via `fs2`.
//! * CloudSync Server: real remote server volume total/free/used and server
//!   workspace size via authenticated `GET /v1/storage/usage`.
//! * Direct S3: bounded read-only prefix listing summing remote object bytes
//!   (`source = "workspace-usage"`, `total_bytes = null`, `free_bytes = null`).
//! * Restic: local target volume + repo directory size, or delegated remote
//!   backend usage for S3/WebDAV/SFTP.
//! * WPS 365: provider quota from the authenticated account endpoints
//!   (`plussvr.wps.cn/spaces/v2/user/spaces/usage/companies/{id}` and the v1
//!   company space fallback), using the same WPS cookie session.
//! * SFTP reports filesystem availability and WebDAV reports DAV quota.
//! * Unsupported backends use explicit nulls (no synthetic
//!   total from free+used). Workspace size is reported separately when --root
//!   is supplied.

use crate::remote_store::{Config, S3UsageOutcome};
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;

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
        let entry = entry.ok()?;
        visited += 1;
        if visited > 200_000 || started.elapsed() > std::time::Duration::from_secs(4) {
            return None;
        }
        if entry.file_type().is_file() {
            let meta = entry.metadata().ok()?;
            total = total.checked_add(meta.len())?;
        }
    }
    Some(total)
}

pub fn report(root: Option<&Path>, storage: Option<&Path>) -> UsageReport {
    report_with_state(root, storage, None)
}

pub fn report_with_state(root: Option<&Path>, storage: Option<&Path>, state: Option<&Path>) -> UsageReport {
    match storage {
        Some(config_path) => report_storage_with_state(config_path, root, state),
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

pub fn report_server(server_url: &str, token: Option<&str>, root: Option<&Path>) -> UsageReport {
    report_server_with_security(server_url,token,root,crate::storage_config::ConnectionSecurity::default())
}

pub fn report_server_with_security(server_url: &str, token: Option<&str>, root: Option<&Path>, security:crate::storage_config::ConnectionSecurity) -> UsageReport {
    use std::io::Read;
    let mut r = UsageReport::base("cloudsync-server");
    r.workspace_bytes = root.and_then(dir_size);
    let trimmed = server_url.trim();
    let parsed_url = match reqwest::Url::parse(trimmed) {
        Ok(u)
            if matches!(u.scheme(), "http" | "https")
                && u.host().is_some()
                && u.username().is_empty()
                && u.password().is_none()
                && u.query().is_none()
                && u.fragment().is_none() =>
        {
            u
        }
        _ => {
            r.state = "error".into();
            r.error = Some("invalid CloudSync server URL".into());
            r.detail = r.error.clone().unwrap_or_default();
            return r;
        }
    };
    let Some(token) = token.map(str::trim).filter(|t| !t.is_empty()) else {
        r.state = "error".into();
        r.error = Some("CLOUDSYNC_TOKEN (or --token) is required for --server".into());
        r.detail = r.error.clone().unwrap_or_default();
        return r;
    };
    crate::remote_store::initialize_tls();
    use cloudsync_transfer_io::http_security::{reqwest12_builder,send_read12};
    let mut builder = reqwest12_builder(security)
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10));
    if matches!(parsed_url.host_str(), Some("localhost" | "127.0.0.1" | "::1" | "[::1]")) {
        builder = builder.no_proxy();
    }
    let http = match builder.build() {
        Ok(c) => c,
        Err(_) => {
            r.state = "unknown".into();
            r.detail = "quota-config-invalid".into();
            return r;
        }
    };
    let endpoint = format!("{}/v1/storage/usage", trimmed.trim_end_matches('/'));
    let request=match http.get(&endpoint).bearer_auth(token).header("Accept","application/json").build(){
        Ok(request)=>request,
        Err(_)=>{
            r.state="unknown".into();
            r.detail="quota-config-invalid".into();
            return r;
        }
    };
    // Bodyless read only; each hop uses the shared current-request authority.
    // Quota errors retain the existing nullable/status reporting contract.
    let response = match cloudsync_transfer_io::wait(send_read12(&http,request,security,&[])) {
        Ok(resp) => cloudsync_transfer_io::http::Response::from(resp),
        Err(e) => {
            r.state = "unknown".into();
            r.detail = if e.is_timeout() {
                "quota-timeout".into()
            } else {
                "quota-connection-failed".into()
            };
            return r;
        }
    };
    if !response.status().is_success() {
        let code = response.status().as_u16();
        if code == 404 {
            r.state = "unsupported".into();
            r.detail = "quota-unsupported".into();
        } else {
            r.state = "unknown".into();
            r.detail = match code {
                401 => "quota-auth-failed",
                403 => "quota-access-denied",
                408 | 504 => "quota-timeout",
                429 => "quota-rate-limit",
                500..=599 => "quota-service",
                _ => "quota-invalid",
            }
            .into();
        }
        return r;
    }
    let mut body = Vec::new();
    if response.take(262_145).read_to_end(&mut body).is_err() || body.len() > 262_144 {
        r.state = "unknown".into();
        r.detail = "quota-invalid".into();
        return r;
    }
    let Ok(mut remote) = serde_json::from_slice::<UsageReport>(&body) else {
        r.state = "unknown".into();
        r.detail = "quota-invalid".into();
        return r;
    };
    if remote.version != 1 {
        r.state = "unknown".into();
        r.detail = "quota-invalid".into();
        return r;
    }
    if remote.backend.is_empty() {
        remote.backend = "cloudsync-server".into();
    }
    if remote.state == "ok" {
        if remote.source.is_empty() {
            remote.source = "remote-volume".into();
        }
        if let Some(total) = remote.total_bytes {
            if total == 0
                || remote.used_bytes.is_some_and(|u| u > total)
                || remote.free_bytes.is_some_and(|f| f > total)
            {
                r.state = "unknown".into();
                r.detail = "quota-invalid".into();
                return r;
            }
            if remote.percent_used.is_none() {
                if let Some(used) = remote.used_bytes {
                    remote.percent_used = Some(((used as f64) * 10000.0 / (total as f64)).round() / 100.0);
                }
            }
        }
    }
    remote
}

fn is_restic_repo_dir(path: &Path) -> bool {
    path.join("config").is_file()
        && ["data", "keys", "snapshots", "index"]
            .iter()
            .any(|sub| path.join(sub).is_dir())
}

fn parse_restic_s3_uri(raw: &str) -> Result<Config> {
    let rest = raw
        .strip_prefix("s3:")
        .ok_or_else(|| anyhow!("not an S3 restic URI"))?
        .trim();
    let normalized = if rest.starts_with("http://") || rest.starts_with("https://") {
        rest.to_string()
    } else {
        format!("https://{rest}")
    };
    let url = reqwest::Url::parse(&normalized).context("invalid S3 restic repository URI")?;
    let host = url.host_str().ok_or_else(|| anyhow!("missing host in S3 restic URI"))?;
    let mut endpoint = format!("{}://{host}", url.scheme());
    if let Some(port) = url.port() {
        endpoint.push_str(&format!(":{port}"));
    }
    let path = url.path().trim_matches('/');
    let mut segments = path.splitn(2, '/');
    let bucket = segments
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("missing bucket in S3 restic URI"))?;
    let mut options = BTreeMap::new();
    options.insert("endpoint".into(), endpoint);
    options.insert("bucket".into(), bucket.to_string());
    if let Some(prefix) = segments.next().map(|s| s.trim_matches('/')).filter(|s| !s.is_empty()) {
        options.insert("root".into(), prefix.to_string());
    }
    if let Ok(region) = std::env::var("AWS_REGION").or_else(|_| std::env::var("AWS_DEFAULT_REGION")) {
        if !region.trim().is_empty() {
            options.insert("region".into(), region);
        }
    }
    let mut credentials = BTreeMap::new();
    if std::env::var("AWS_ACCESS_KEY_ID").is_ok() {
        credentials.insert("access_key_id".into(), "AWS_ACCESS_KEY_ID".into());
    }
    if std::env::var("AWS_SECRET_ACCESS_KEY").is_ok() {
        credentials.insert("secret_access_key".into(), "AWS_SECRET_ACCESS_KEY".into());
    }
    Ok(Config {
        processor_family:crate::processor_family::ProcessorFamily::Restic,
        restic_native_compression:None,restic_repository_format:Some(crate::storage_config::ResticRepositoryFormat::ResticSha256),cloudsync_checksum_compatibility_seed:None,
        backend: "s3".into(),
        options,
        credentials,
    })
}

pub fn report_restic(repo: &str, storage: Option<&Path>, root: Option<&Path>) -> UsageReport {
    if let Some(config_path) = storage {
        return report_storage_with_mode(config_path, root, None, true);
    }
    let trimmed = repo.trim();
    if trimmed.is_empty() {
        let mut r = UsageReport::base("restic");
        r.state = "error".into();
        r.error = Some("restic repository target must not be empty".into());
        r.detail = r.error.clone().unwrap_or_default();
        return r;
    }
    if trimmed.starts_with("s3:") {
        return match parse_restic_s3_uri(trimmed) {
            Ok(config) => report_storage_config(&config, root, None, true),
            Err(e) => {
                let mut r = UsageReport::base("s3");
                r.state = "error".into();
                r.error = Some(format!("{e:#}"));
                r.detail = "Could not parse S3 Restic repository URI".into();
                r
            }
        };
    }
    if trimmed.starts_with("sftp:") {
        let mut r = UsageReport::base("sftp");
        r.state = "unknown".into();
        r.source = "none".into();
        r.workspace_bytes = root.and_then(dir_size);
        r.detail = "sftp-requires-storage-config".into();
        return r;
    }
    if trimmed.starts_with("webdav:")
        || trimmed.starts_with("dav:")
        || trimmed.starts_with("davs:")
        || trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
    {
        let endpoint = if let Some(rest) = trimmed.strip_prefix("webdav:") {
            rest.to_string()
        } else if let Some(rest) = trimmed.strip_prefix("dav://") {
            format!("http://{rest}")
        } else if let Some(rest) = trimmed.strip_prefix("davs://") {
            format!("https://{rest}")
        } else {
            trimmed.to_string()
        };
        let mut options = BTreeMap::new();
        options.insert("endpoint".into(), endpoint);
        let config = Config {
            processor_family:crate::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "webdav".into(),
            options,
            credentials: BTreeMap::new(),
        };
        return report_storage_config(&config, root, None, true);
    }
    let local_raw = trimmed.strip_prefix("local:").unwrap_or(trimmed);
    let repo_path = PathBuf::from(local_raw);
    if repo_path.is_file()
        && repo_path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
    {
        return report_storage_with_mode(&repo_path, root, None, true);
    }
    let mut r = UsageReport::base("restic");
    r.source = "local-volume".into();
    r.workspace_bytes = dir_size(&repo_path);
    match volume_usage(&repo_path) {
        Ok((total, used, free, percent)) => {
            r.state = "ok".into();
            r.total_bytes = Some(total);
            r.used_bytes = Some(used);
            r.free_bytes = Some(free);
            r.percent_used = Some(percent);
            r.detail = format!("Local Restic repository volume containing {}", repo_path.display());
        }
        Err(e) => {
            r.state = "unknown".into();
            r.detail = format!("Local Restic repository volume usage is unavailable: {e:#}");
        }
    }
    r
}

pub fn report_storage(config_path: &Path, root: Option<&Path>) -> UsageReport {
    report_storage_with_state(config_path, root, None)
}

pub fn report_storage_with_state(config_path: &Path, root: Option<&Path>, state: Option<&Path>) -> UsageReport {
    report_storage_with_mode(config_path, root, state, false)
}

fn read_config_with_retry(config_path: &Path) -> anyhow::Result<Config> {
    let mut last_err = None;
    for attempt in 0..3 {
        match Config::read(config_path) {
            Ok(c) => return Ok(c),
            Err(e) => {
                let sharing_violation = e.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|io| io.raw_os_error() == Some(32) || io.raw_os_error() == Some(33))
                });
                last_err = Some(e);
                if sharing_violation && attempt < 2 {
                    std::thread::sleep(std::time::Duration::from_millis(80 * (attempt + 1)));
                    continue;
                }
                break;
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("failed to read storage configuration")))
}

fn report_storage_with_mode(config_path: &Path, root: Option<&Path>, state: Option<&Path>, is_restic: bool) -> UsageReport {
    let config = match read_config_with_retry(config_path) {
        Ok(c) => c,
        Err(e) => {
            let mut r = UsageReport::base("");
            r.state = "error".into();
            r.error = Some(format!("{e:#}"));
            r.detail = "Could not read the storage configuration".into();
            return r;
        }
    };
    report_storage_config_with_path(&config, Some(config_path), root, state, is_restic)
}

fn report_storage_config(config: &Config, root: Option<&Path>, state: Option<&Path>, is_restic: bool) -> UsageReport {
    report_storage_config_with_path(config, None, root, state, is_restic)
}

fn report_storage_config_with_path(config: &Config, config_path: Option<&Path>, root: Option<&Path>, state: Option<&Path>, is_restic: bool) -> UsageReport {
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
            let restic_repo = is_restic || is_restic_repo_dir(&storage_root);
            if is_restic || (r.workspace_bytes.is_none() && restic_repo) {
                r.workspace_bytes = dir_size(&storage_root);
            }
            let probe = if !restic_repo && storage_root.join("files").is_dir() {
                storage_root.join("files")
            } else {
                storage_root.clone()
            };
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
        "s3" => match crate::remote_store::s3_used_bytes(config) {
            Ok(S3UsageOutcome::Complete { used_bytes }) => {
                r.state = "ok".into();
                r.source = "workspace-usage".into();
                r.total_bytes = None;
                r.used_bytes = Some(used_bytes);
                r.free_bytes = None;
                r.percent_used = None;
                r.workspace_bytes = Some(used_bytes);
                r.detail = "Remote object storage used bytes (total account quota not reported by S3)".into();
                r
            }
            Ok(S3UsageOutcome::Truncated) => {
                r.state = "unknown".into();
                r.source = "none".into();
                r.detail = "quota-truncated".into();
                r
            }
            Ok(S3UsageOutcome::Timeout) => {
                r.state = "unknown".into();
                r.source = "none".into();
                r.detail = "quota-timeout".into();
                r
            }
            Err(e) => {
                r.state = "unknown".into();
                r.source = "none".into();
                r.detail = match e.to_string().as_str() {
                    code @ ("quota-config-invalid"
                    | "quota-timeout"
                    | "quota-invalid"
                    | "quota-access-denied"
                    | "quota-rate-limit") => code.to_string(),
                    _ => "quota-connection-failed".into(),
                };
                r
            }
        },
        "wps" => report_wps(config, config_path, state, r),
        "onedrive" => match crate::onedrive::storage_usage(config) {
            Ok(q) => apply_cloud_quota(
                r,
                q.total_bytes,
                q.used_bytes,
                q.free_bytes,
                false,
                "onedrive-quota",
                "onedrive-usage",
            ),
            Err(e) => {
                r.state = "unknown".into();
                r.source = "none".into();
                r.detail = classify_provider_quota_error(&e, "onedrive-auth").into();
                r
            }
        },
        "google-drive" => match crate::google_drive::storage_usage(config) {
            Ok(q) => apply_cloud_quota(
                r,
                q.total_bytes,
                q.used_bytes,
                q.free_bytes,
                q.is_shared_drive,
                "google-drive-quota",
                "google-drive-usage",
            ),
            Err(e) => {
                r.state = "unknown".into();
                r.source = "none".into();
                r.detail = classify_provider_quota_error(&e, "google-drive-auth").into();
                r
            }
        },
        "sftp" | "webdav" => {
            let sftp=backend=="sftp";
            let response=if sftp {crate::remote_store::sftp_capacity(config)} else {crate::remote_store::webdav_capacity(config)};
            match response {
                Ok(Some((total,available))) if sftp && available<=total && total>0=>{
                    r.state="ok".into();r.source="sftp-volume".into();
                    r.total_bytes=Some(total);r.free_bytes=Some(available);
                    r.detail="sftp-filesystem".into();
                }
                Ok(Some((used,free))) if !sftp && used.checked_add(free).is_some()=>{
                    r.state="ok".into();r.source="provider-quota".into();
                    r.total_bytes=Some(used+free);r.used_bytes=Some(used);r.free_bytes=Some(free);
                    r.detail="webdav-quota".into();
                }
                Ok(None)=>{r.state="unsupported".into();r.detail="quota-unsupported".into();}
                Ok(Some(_))=>{r.state="unknown".into();r.detail="quota-invalid".into();}
                Err(e)=>{
                    r.state="unknown".into();
                    r.detail=if e.downcast_ref::<crate::remote_store::SftpHostIdentityError>().is_some(){"quota-identity".into()}
                    else {match e.to_string().as_str(){
                        code @ ("quota-config-invalid"|"quota-timeout"|"quota-invalid"|"quota-access-denied")=>code.to_string(),
                        _=>"quota-connection-failed".into()
                    }};
                }
            }
            r
        },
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
        if let Some(s) = v.as_str() {
            if let Ok(n) = s.trim().parse::<u64>() {
                return Some(n);
            }
        }
    }
    None
}

fn quota_status(status:u16)->&'static str {
    match status {
        401=>"wps-auth",403=>"quota-access-denied",408|504=>"quota-timeout",
        429=>"quota-rate-limit",500..=599=>"quota-service",404=>"wps-no-quota",_=>"quota-invalid",
    }
}

fn quota_fields(v:&serde_json::Value)->Option<(u64,u64)>{
    // Keep total and usage together. Never combine company and user scopes.
    [Some(v),v.get("data"),v.get("space"),v.pointer("/data/space"),v.get("result")]
        .into_iter().flatten().find_map(|obj|{
            let total=json_u64(obj,&["quota","total","total_quota","space_quota","capacity","total_space"])?;
            let used=json_u64(obj,&["usage","used","used_quota","used_space","usage_bytes","used_size"])?;
            (total>0).then_some((total,used))
        })
}

fn classify_wps_quota_error(err: &anyhow::Error) -> &'static str {
    if let Some(api) = err.downcast_ref::<wps365_sdk::ApiError>() {
        if matches!(
            api.result.as_str(),
            "TokenInvalid" | "InvalidWpssid" | "userNotLogin" | "SessionIDNotExist" | "TokenExpired"
        ) {
            "wps-auth"
        } else {
            quota_status(api.status)
        }
    } else if err.downcast_ref::<reqwest::Error>().is_some_and(|e| e.is_timeout()) {
        "quota-timeout"
    } else {
        "quota-network"
    }
}

fn parse_wps_quota_response(
    response: cloudsync_transfer_io::http::Response,
) -> std::result::Result<(u64,u64), &'static str> {
    use std::io::Read;
    if response.status().is_redirection() {
        return Err("quota-redirect");
    }
    if !response.status().is_success() {
        return Err(quota_status(response.status().as_u16()));
    }
    let mut body = Vec::new();
    if response.take(1048577).read_to_end(&mut body).is_err() || body.len() > 1048576 {
        return Err("quota-invalid");
    }
    let value = serde_json::from_slice::<serde_json::Value>(&body).map_err(|_|"quota-invalid")?;
    match value.get("result").and_then(|r| r.as_str()) {
        None | Some("ok" | "") => {}
        Some("TokenInvalid" | "InvalidWpssid" | "userNotLogin" | "SessionIDNotExist" | "TokenExpired") => {
            return Err("wps-auth");
        }
        Some("PermissionDenied" | "NoPermission" | "Forbidden" | "AccessDenied") => {
            return Err("quota-access-denied");
        }
        _ => return Err("quota-service"),
    }
    quota_fields(&value).ok_or("wps-no-quota")
}

fn fetch_wps_quota_once(
    client: &wps365_sdk::WpsClient,
    http: &reqwest::Client,
    quota_base: &str,
) -> std::result::Result<(u64, u64, &'static str), &'static str> {
    use cloudsync_transfer_io::http_security::send_read12_observed;
    // Account identity is obtained through the SDK's exact login-info route.
    // Quota itself is ordinary read-only HTTP; use the same admitted policy
    // as that SDK, not a second independent TLS/redirect configuration.
    let policy = client.connection_security();
    let info = client.login_info().map_err(|e| classify_wps_quota_error(&e))?;
    let company = info.companyid;
    if company == 0 {
        return Err("wps-no-company");
    }
    let mut last = "wps-no-quota";
    for (path, scope) in [
        (format!("/spaces/v2/user/spaces/usage/companies/{company}"), "wps-user-quota"),
        (format!("/spaces/v1/companies/{company}/space"), "wps-company-quota"),
    ] {
        let request = http
            .get(format!("{quota_base}{path}"))
            .header("Cookie", client.cookie_header())
            .header("Accept", "application/json")
            .header(
                "User-Agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
            )
            .build()
            .map_err(|_|"quota-config-invalid")?;
        let mut redirect_observed = false;
        let response = cloudsync_transfer_io::wait(send_read12_observed(
            http, request, policy, &[], &mut redirect_observed,
        ));
        let parsed = match response {
            Ok(response) => parse_wps_quota_response(cloudsync_transfer_io::http::Response::from(response)),
            Err(error) => Err(if error.is_timeout() { "quota-timeout" } else { "quota-network" }),
        };
        match parsed {
            Ok((total,used)) => return Ok((total,used,scope)),
            // Denied redirects and failures after any followed hop are
            // terminal: never refresh authentication, try the other scope,
            // or restart the original credential-bearing request.
            Err(_) if redirect_observed => return Err("quota-redirect"),
            Err(code @ ("wps-auth" | "quota-rate-limit" | "quota-redirect")) => return Err(code),
            Err("wps-no-quota") => {}
            Err(code) => last=code,
        }
    }
    Err(last)
}

fn wps_quota_client(
    config: &Config,
    config_path: Option<&Path>,
    state_dir: Option<&Path>,
) -> std::result::Result<wps365_sdk::WpsClient, &'static str> {
    config.require_processor_family(crate::processor_family::ProcessorFamily::CloudSync).map_err(|_|"quota-config-invalid")?;
    // Account metadata never opens file contents. Keep this client private to
    // quota queries so a missing content key cannot block login or bypass
    // the transform policy on a real transfer.
    let mut account = config.clone();
    account.options.retain(|key, _| !key.starts_with("transform_") && key != "enable_rapid_upload");
    account.credentials.retain(|key, _| !key.starts_with("transform_"));
    let missing_credential = std::cell::Cell::new(false);
    wps365_sdk::WpsClient::from_config_with_secret_resolver(
        &account,
        state_dir,
        |key, env_name| {
            let value = crate::storage_transforms::resolve_storage_secret(
                config_path,
                &config.backend,
                &config.credentials,
                key,
                env_name,
            );
            if key == "cookie" && !matches!(&value, Ok(Some(v)) if !v.trim().is_empty()) {
                missing_credential.set(true);
            }
            value
        },
    )
    .map_err(|_| if missing_credential.get() { "quota-credential" } else { "quota-config-invalid" })
}

fn wps_quota_http(client:&wps365_sdk::WpsClient)->std::result::Result<reqwest::Client,&'static str>{
    cloudsync_transfer_io::http_security::reqwest12_builder(client.connection_security())
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|_|"quota-config-invalid")
}

fn fetch_wps_quota(
    config: &Config,
    config_path: Option<&Path>,
    state_dir: Option<&Path>,
) -> std::result::Result<(u64, u64, &'static str), &'static str> {
    let client = wps_quota_client(config, config_path, state_dir)?;
    let http = wps_quota_http(&client)?;
    let mut refreshed = false;
    let mut transient_retried = false;
    loop {
        match fetch_wps_quota_once(&client, &http, "https://plussvr.wps.cn") {
            Ok(ok) => return Ok(ok),
            Err("wps-auth") if !refreshed => {
                refreshed = true;
                if client.refresh_session().is_ok() {
                    continue;
                }
                return Err("wps-auth");
            }
            Err(code @ ("quota-timeout" | "quota-network")) if !transient_retried => {
                transient_retried = true;
                std::thread::sleep(std::time::Duration::from_millis(400));
                let _ = code;
                continue;
            }
            Err(code) => return Err(code),
        }
    }
}

const MAX_SAFE_QUOTA_BYTES: u64 = 9_007_199_254_740_991;

fn within_safe_quota(value: Option<u64>) -> bool {
    value.is_none_or(|v| v <= MAX_SAFE_QUOTA_BYTES)
}

fn apply_cloud_quota(
    mut r: UsageReport,
    total_bytes: Option<u64>,
    used_bytes: Option<u64>,
    free_bytes: Option<u64>,
    is_shared_drive: bool,
    quota_detail: &'static str,
    usage_detail: &'static str,
) -> UsageReport {
    if is_shared_drive && total_bytes.is_none() && used_bytes.is_none() {
        r.state = "unsupported".into();
        r.source = "none".into();
        r.detail = "quota-unsupported".into();
        return r;
    }
    if !within_safe_quota(total_bytes)
        || !within_safe_quota(used_bytes)
        || !within_safe_quota(free_bytes)
    {
        r.state = "unknown".into();
        r.source = "none".into();
        r.detail = "quota-invalid".into();
        return r;
    }
    match (total_bytes, used_bytes) {
        (Some(total), Some(used)) if total > 0 => {
            r.state = "ok".into();
            r.source = "provider-quota".into();
            r.total_bytes = Some(total);
            r.used_bytes = Some(used);
            r.free_bytes = Some(total.saturating_sub(used));
            r.percent_used = Some(((used as f64) * 10000.0 / (total as f64)).round() / 100.0);
            r.detail = quota_detail.into();
        }
        (None, Some(used)) => {
            r.state = "ok".into();
            r.source = "workspace-usage".into();
            r.total_bytes = None;
            r.used_bytes = Some(used);
            r.free_bytes = None;
            r.percent_used = None;
            r.detail = usage_detail.into();
        }
        _ => {
            r.state = "unknown".into();
            r.source = "none".into();
            r.detail = "quota-invalid".into();
        }
    }
    r
}

fn classify_provider_quota_error(err: &anyhow::Error, auth_code: &'static str) -> &'static str {
    let exact = err.to_string();
    match exact.as_str() {
        "onedrive-auth" | "google-drive-auth" | "quota-auth-failed" => return auth_code,
        "quota-credential" => return "quota-credential",
        "quota-config-invalid" => return "quota-config-invalid",
        "quota-access-denied" => return "quota-access-denied",
        "quota-timeout" => return "quota-timeout",
        "quota-rate-limit" => return "quota-rate-limit",
        "quota-service" => return "quota-service",
        "quota-invalid" => return "quota-invalid",
        "quota-network" => return "quota-network",
        "quota-unavailable" => return "quota-unavailable",
        _ => {}
    }
    for cause in err.chain() {
        if let Some(req_err) = cause.downcast_ref::<reqwest::Error>() {
            if req_err.is_timeout() {
                return "quota-timeout";
            }
            if req_err.is_connect() || req_err.is_request() {
                return "quota-network";
            }
        }
    }
    let lower = format!("{err:#}").to_ascii_lowercase();
    if lower.contains("credential")
        || lower.contains("environment variable")
        || (lower.contains("missing")
            && (lower.contains("token")
                || lower.contains("secret")
                || lower.contains("client_id")
                || lower.contains("refresh")))
    {
        return "quota-credential";
    }
    if lower.contains("401")
        || lower.contains("unauthorized")
        || lower.contains("unauthenticated")
        || lower.contains("invalid_grant")
        || lower.contains("token expired")
        || lower.contains("auth")
    {
        return auth_code;
    }
    if lower.contains("403")
        || lower.contains("forbidden")
        || lower.contains("access denied")
        || lower.contains("permission")
    {
        return "quota-access-denied";
    }
    if lower.contains("429")
        || lower.contains("rate limit")
        || lower.contains("too many requests")
        || lower.contains("throttl")
    {
        return "quota-rate-limit";
    }
    if lower.contains("timeout")
        || lower.contains("timed out")
        || lower.contains("408")
        || lower.contains("504")
    {
        return "quota-timeout";
    }
    if lower.contains("500")
        || lower.contains("502")
        || lower.contains("503")
        || lower.contains("service unavailable")
    {
        return "quota-service";
    }
    if lower.contains("invalid")
        || lower.contains("unknown")
        || lower.contains("parse")
        || lower.contains("malformed")
        || lower.contains("missing")
        || lower.contains("expected")
    {
        return "quota-invalid";
    }
    "quota-network"
}

fn report_wps(config:&Config,config_path:Option<&Path>,state_dir:Option<&Path>,mut r:UsageReport)->UsageReport{
    match fetch_wps_quota(config,config_path,state_dir){
        Ok((total,used,scope))=>{
            r.state="ok".into();r.source="provider-quota".into();
            r.total_bytes=Some(total);r.used_bytes=Some(used);r.free_bytes=Some(total.saturating_sub(used));
            r.percent_used=Some((used as f64*10000.0/total as f64).round()/100.0);
            r.detail=scope.into();
        }
        Err(code)=>{r.state="unknown".into();r.source="none".into();r.detail=code.into();}
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_config_with_retry_reads_valid_config_and_classifies_wps_auth() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("wps.json");
        std::fs::write(&cfg_path, r#"{"backend":"wps","processor_family":"cloudsync","options":{},"credentials":{}}"#).unwrap();
        let cfg = read_config_with_retry(&cfg_path).unwrap();
        assert_eq!(cfg.backend, "wps");
        let auth_err = anyhow::Error::new(wps365_sdk::ApiError {
            status: 401,
            result: "TokenExpired".into(),
            message: "expired".into(),
        });
        assert_eq!(classify_wps_quota_error(&auth_err), "wps-auth");
    }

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
        std::fs::write(&cfg, br#"{"backend":"s3","processor_family":"cloudsync","options":{"endpoint":"https://example.invalid","bucket":"b"}}"#).unwrap();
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
    fn quota_scope_and_errors(){
        use serde_json::json;
        assert_eq!(quota_fields(&json!({"data":{"quota":"100","usage":150}})),Some((100,150)));
        assert_eq!(quota_fields(&json!({"quota":100,"data":{"used":20}})),None);
        assert_eq!(quota_fields(&json!({"quota":100,"usage":0.25})),None);
        assert_eq!(quota_fields(&json!({"quota":0,"used":0})),None);
        assert_eq!(quota_status(401),"wps-auth");
        assert_eq!(quota_status(403),"quota-access-denied");
        assert_eq!(quota_status(429),"quota-rate-limit");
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

    #[test]
    fn server_capacity_uses_current_hop_security_for_actual_read(){
        use crate::storage_config::ConnectionSecurity;
        use axum::{body::Body,extract::Request,http::{header,Response,StatusCode},Router};
        use std::sync::{Arc,Mutex};
        let seen=Arc::new(Mutex::new(Vec::new()));
        let observed=seen.clone();
        let rt=tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().unwrap();
        let (addr,task)=rt.block_on(async{
            let app=Router::new().fallback(move |req:Request|{
                let observed=observed.clone();
                async move{
                    let auth=req.headers().get(header::AUTHORIZATION).is_some_and(|v|v=="Bearer dummy-native-capacity");
                    observed.lock().unwrap().push((req.uri().path().to_string(),auth));
                    if req.uri().path()=="/v1/storage/usage"{
                        Response::builder().status(StatusCode::FOUND).header(header::LOCATION,"/quota-final").body(Body::empty()).unwrap()
                    }else{
                        let mut report=UsageReport::base("cloudsync-server");
                        report.state="ok".into();report.source="remote-volume".into();report.total_bytes=Some(100);report.used_bytes=Some(25);report.free_bytes=Some(75);
                        Response::new(Body::from(serde_json::to_vec(&report).unwrap()))
                    }
                }
            });
            let listener=tokio::net::TcpListener::bind(("127.0.0.1",0)).await.unwrap();
            let addr=listener.local_addr().unwrap();
            let task=tokio::spawn(async move{let _=axum::serve(listener,app).await;});
            (addr,task)
        });
        let url=format!("http://{addr}");
        let default=ConnectionSecurity::default();
        for forward in [false,true]{
            seen.lock().unwrap().clear();
            let policy=ConnectionSecurity{allow_credential_forwarding:forward,..default};
            let report=report_server_with_security(&url,Some("dummy-native-capacity"),None,policy);
            assert_eq!(report.state,"ok");assert_eq!(report.total_bytes,Some(100));
            assert_eq!(*seen.lock().unwrap(),vec![("/v1/storage/usage".to_string(),true),("/quota-final".to_string(),forward)]);
        }
        seen.lock().unwrap().clear();
        let disabled=ConnectionSecurity{follow_redirects:false,..default};
        let report=report_server_with_security(&url,Some("dummy-native-capacity"),None,disabled);
        assert_eq!(report.state,"unknown");assert_eq!(report.total_bytes,None);
        assert_eq!(*seen.lock().unwrap(),vec![("/v1/storage/usage".to_string(),true)]);
        task.abort();
    }

    #[test]
    fn parses_restic_s3_uris_and_validates_server_inputs() {
        let cfg = parse_restic_s3_uri("s3:http://127.0.0.1:9000/my-bucket/team/repo").unwrap();
        assert_eq!(cfg.backend, "s3");
        assert_eq!(cfg.options.get("endpoint").map(String::as_str), Some("http://127.0.0.1:9000"));
        assert_eq!(cfg.options.get("bucket").map(String::as_str), Some("my-bucket"));
        assert_eq!(cfg.options.get("root").map(String::as_str), Some("team/repo"));

        let cfg2 = parse_restic_s3_uri("s3:s3.example.com/solo-bucket").unwrap();
        assert_eq!(cfg2.options.get("endpoint").map(String::as_str), Some("https://s3.example.com"));
        assert_eq!(cfg2.options.get("bucket").map(String::as_str), Some("solo-bucket"));
        assert_eq!(cfg2.options.get("root"), None);

        let bad_url = report_server("ftp://example.invalid", Some("token-1234567890123456"), None);
        assert_eq!(bad_url.state, "error");
        assert!(bad_url.error.is_some());

        let no_token = report_server("http://127.0.0.1:8080", None, None);
        assert_eq!(no_token.state, "error");
        assert!(no_token.error.is_some());
    }

    #[test]
    fn s3_bounded_listing_reports_truncation_and_timeout_honestly() {
        use axum::{body::Body, extract::Request, http::{header, Response, StatusCode}, Router};
        use tokio::net::TcpListener;

        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().unwrap();
        let (addr, handle) = rt.block_on(async {
            let app = Router::new().fallback(|req: Request| async move {
                let q = req.uri().query().unwrap_or("");
                if q.contains("prefix=slow") {
                    tokio::time::sleep(Duration::from_millis(700)).await;
                }
                let xml = concat!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
                    "<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
                    "<Name>b</Name><Prefix></Prefix><KeyCount>3</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>",
                    "<Contents><Key>a</Key><LastModified>2026-12-29T00:00:00Z</LastModified><ETag>\"a1\"</ETag><Size>100</Size></Contents>",
                    "<Contents><Key>b</Key><LastModified>2026-12-29T00:00:00Z</LastModified><ETag>\"b2\"</ETag><Size>200</Size></Contents>",
                    "<Contents><Key>c</Key><LastModified>2026-12-29T00:00:00Z</LastModified><ETag>\"c3\"</ETag><Size>300</Size></Contents>",
                    "</ListBucketResult>"
                );
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/xml")
                    .body(Body::from(xml))
                    .unwrap()
            });
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::spawn(async move { let _ = axum::serve(listener, app).await; });
            (addr, handle)
        });

        let mut cfg = Config {
            processor_family:crate::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "s3".into(),
            options: BTreeMap::from([
                ("endpoint".into(), format!("http://{addr}")),
                ("bucket".into(), "b".into()),
                ("region".into(), "us-east-1".into()),
                ("enable_virtual_host_style".into(), "false".into()),
            ]),
            credentials: BTreeMap::new(),
        };

        let trunc = crate::remote_store::s3_used_bytes_bounded(&cfg, 2, Duration::from_secs(5)).unwrap();
        assert_eq!(trunc, S3UsageOutcome::Truncated);

        let complete = crate::remote_store::s3_used_bytes_bounded(&cfg, 10, Duration::from_secs(5)).unwrap();
        assert_eq!(complete, S3UsageOutcome::Complete { used_bytes: 600 });

        cfg.options.insert("root".into(), "slow".into());
        let timed_out = crate::remote_store::s3_used_bytes_bounded(&cfg, 10, Duration::from_millis(250)).unwrap();
        assert_eq!(timed_out, S3UsageOutcome::Timeout);

        handle.abort();
    }

    #[test]
    fn onedrive_and_google_drive_quota_mapping_and_redaction() {
        // Finite OneDrive quota
        let od_finite = apply_cloud_quota(
            UsageReport::base("onedrive"),
            Some(1000),
            Some(250),
            Some(750),
            false,
            "onedrive-quota",
            "onedrive-usage",
        );
        assert_eq!(od_finite.state, "ok");
        assert_eq!(od_finite.source, "provider-quota");
        assert_eq!(od_finite.total_bytes, Some(1000));
        assert_eq!(od_finite.used_bytes, Some(250));
        assert_eq!(od_finite.free_bytes, Some(750));
        assert_eq!(od_finite.percent_used, Some(25.0));
        assert_eq!(od_finite.detail, "onedrive-quota");

        // Unlimited OneDrive usage-only
        let od_unlimited = apply_cloud_quota(
            UsageReport::base("onedrive"),
            None,
            Some(12345),
            None,
            false,
            "onedrive-quota",
            "onedrive-usage",
        );
        assert_eq!(od_unlimited.state, "ok");
        assert_eq!(od_unlimited.source, "workspace-usage");
        assert_eq!(od_unlimited.total_bytes, None);
        assert_eq!(od_unlimited.used_bytes, Some(12345));
        assert_eq!(od_unlimited.free_bytes, None);
        assert_eq!(od_unlimited.percent_used, None);
        assert_eq!(od_unlimited.detail, "onedrive-usage");

        // Google Drive shared drive without quota -> unsupported
        let gd_shared = apply_cloud_quota(
            UsageReport::base("google-drive"),
            None,
            None,
            None,
            true,
            "google-drive-quota",
            "google-drive-usage",
        );
        assert_eq!(gd_shared.state, "unsupported");
        assert_eq!(gd_shared.source, "none");
        assert_eq!(gd_shared.total_bytes, None);
        assert_eq!(gd_shared.used_bytes, None);
        assert_eq!(gd_shared.free_bytes, None);
        assert_eq!(gd_shared.detail, "quota-unsupported");

        // Google Drive finite My Drive quota with rounding
        let gd_finite = apply_cloud_quota(
            UsageReport::base("google-drive"),
            Some(3000),
            Some(1000),
            None,
            false,
            "google-drive-quota",
            "google-drive-usage",
        );
        assert_eq!(gd_finite.state, "ok");
        assert_eq!(gd_finite.source, "provider-quota");
        assert_eq!(gd_finite.free_bytes, Some(2000));
        assert_eq!(gd_finite.percent_used, Some(33.33));
        assert_eq!(gd_finite.detail, "google-drive-quota");

        // Overflow beyond MAX_SAFE_QUOTA_BYTES (2^53 - 1) -> quota-invalid
        let overflow = apply_cloud_quota(
            UsageReport::base("onedrive"),
            Some(MAX_SAFE_QUOTA_BYTES + 1),
            Some(100),
            None,
            false,
            "onedrive-quota",
            "onedrive-usage",
        );
        assert_eq!(overflow.state, "unknown");
        assert_eq!(overflow.source, "none");
        assert_eq!(overflow.total_bytes, None);
        assert_eq!(overflow.used_bytes, None);
        assert_eq!(overflow.detail, "quota-invalid");

        // Secret redaction in error classification
        let secret_err = anyhow!("HTTP 401 Unauthorized Bearer super-secret-token-xyz");
        assert_eq!(
            classify_provider_quota_error(&secret_err, "onedrive-auth"),
            "onedrive-auth"
        );
        assert_eq!(
            classify_provider_quota_error(&secret_err, "google-drive-auth"),
            "google-drive-auth"
        );
        let cred_err = anyhow!("missing OneDrive credential for access_token");
        assert_eq!(
            classify_provider_quota_error(&cred_err, "onedrive-auth"),
            "quota-credential"
        );
        let timeout_err = anyhow!("request timed out waiting for graph");
        assert_eq!(
            classify_provider_quota_error(&timeout_err, "onedrive-auth"),
            "quota-timeout"
        );
    }

    #[test]
    fn report_storage_config_handles_onedrive_and_google_drive_errors_without_leaking_secrets() {
        let od_cfg = Config {
            processor_family:crate::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "onedrive".into(),
            options: BTreeMap::new(),
            credentials: BTreeMap::from([(
                "access_token".into(),
                "CLOUDSYNC_NONEXISTENT_OD_SECRET_VAR".into(),
            )]),
        };
        let od_rep = report_storage_config(&od_cfg, None, None, false);
        assert_eq!(od_rep.backend, "onedrive");
        assert_eq!(od_rep.state, "unknown");
        assert_eq!(od_rep.source, "none");
        assert_eq!(od_rep.total_bytes, None);
        assert_eq!(od_rep.used_bytes, None);
        assert_eq!(od_rep.free_bytes, None);
        assert!(!od_rep.detail.contains("CLOUDSYNC_NONEXISTENT_OD_SECRET_VAR"));
        assert!(matches!(
            od_rep.detail.as_str(),
            "quota-credential" | "onedrive-auth" | "quota-invalid" | "quota-network"
        ));

        let gd_cfg = Config {
            processor_family:crate::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "google-drive".into(),
            options: BTreeMap::new(),
            credentials: BTreeMap::from([(
                "access_token".into(),
                "CLOUDSYNC_NONEXISTENT_GD_SECRET_VAR".into(),
            )]),
        };
        let gd_rep = report_storage_config(&gd_cfg, None, None, false);
        assert_eq!(gd_rep.backend, "google-drive");
        assert_eq!(gd_rep.state, "unknown");
        assert_eq!(gd_rep.source, "none");
        assert_eq!(gd_rep.total_bytes, None);
        assert_eq!(gd_rep.used_bytes, None);
        assert_eq!(gd_rep.free_bytes, None);
        assert!(!gd_rep.detail.contains("CLOUDSYNC_NONEXISTENT_GD_SECRET_VAR"));
        assert!(matches!(
            gd_rep.detail.as_str(),
            "quota-credential" | "google-drive-auth" | "quota-invalid" | "quota-network"
        ));
    }

    #[test]
    fn wps_quota_uses_account_without_initializing_content_keys() {
        use axum::{extract::Request, Router};
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().unwrap();
        let (base, server) = rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let app = Router::new().fallback(|req: Request| async move {
                assert_eq!(req.headers()["cookie"], "synthetic=only");
                match req.uri().path() {
                    "/api/v3/islogin" => r#"{"result":"ok","userid":9,"companyid":42}"#,
                    "/spaces/v2/user/spaces/usage/companies/42" => r#"{"result":"ok","data":{"quota":1000,"usage":250}}"#,
                    _ => panic!("unexpected quota route"),
                }
            });
            (base, tokio::spawn(async move { axum::serve(listener, app).await.unwrap() }))
        });
        let mut cfg: Config = serde_json::from_str(r#"{"backend":"wps",
            "processor_family":"cloudsync",
            "options":{"cookie":"synthetic=only","transform_encrypt":"true","transform_rules":"broken"},
            "credentials":{"transform_crypt_password":"CLOUDSYNC_QUOTA_TEST_MISSING_KEY"}}"#).unwrap();
        cfg.options.insert("account_base".into(), base.clone());
        let client = wps_quota_client(&cfg, None, None).unwrap();
        assert!(!client.transform_active());
        let http = wps_quota_http(&client).unwrap();
        assert_eq!(fetch_wps_quota_once(&client, &http, &base), Ok((1000, 250, "wps-user-quota")));
        server.abort();
        assert!(wps365_sdk::WpsClient::from_config(&cfg, None).is_err());
        assert!(cfg.credentials.contains_key("transform_crypt_password"));
    }

    #[test]
    fn wps_quota_obeys_redirect_policy_and_never_restarts_failed_hop() {
        use axum::{body::Body, extract::Request, http::{Response,StatusCode}, Router};
        use std::sync::{Arc,Mutex};
        const COOKIE: &str = "synthetic=quota-only";
        const QUOTA: &str = r#"{"result":"ok","data":{"quota":1000,"usage":250}}"#;
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().unwrap();
        // cross, follow, allow_cross, forward, target status, target cookie
        // expectation, successful quota. Both endpoints are owned loopback.
        for (cross,follow,allow_cross,forward,target_status,target_cookie,success) in [
            (false,true,false,false,200u16,Some(false),true),
            (false,true,false,true,200,Some(true),true),
            (false,false,false,true,200,None,false),
            (true,true,false,false,200,None,false),
            (true,true,true,false,200,Some(false),true),
            (true,true,true,true,200,Some(false),true), // external cleartext never credentials
            (false,true,false,false,401,Some(false),false),
            (true,true,true,false,404,Some(false),false),
        ] {
            let requests=Arc::new(Mutex::new(Vec::<(String,bool)>::new()));
            let source_requests=requests.clone();
            let target_requests=requests.clone();
            let (base, source, target)=rt.block_on(async {
                let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let base=format!("http://{}",listener.local_addr().unwrap());
                let target_listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let location=if cross {format!("http://{}/quota-target",target_listener.local_addr().unwrap())} else {"/quota-target".into()};
                let source_app=Router::new().fallback(move |req:Request| {
                    let requests=source_requests.clone();
                    let location=location.clone();
                    async move {
                        let route=req.uri().path();
                        let cookie=req.headers().get("cookie").and_then(|v|v.to_str().ok())==Some(COOKIE);
                        requests.lock().unwrap().push((route.into(),cookie));
                        let builder=Response::builder().header("Content-Type","application/json");
                        match route {
                            "/api/v3/islogin" => builder.body(Body::from(r#"{"result":"ok","userid":9,"companyid":42}"#)).unwrap(),
                            "/spaces/v2/user/spaces/usage/companies/42" => builder.status(StatusCode::FOUND).header("Location",location).body(Body::empty()).unwrap(),
                            "/quota-target" => builder.status(target_status).body(Body::from(QUOTA)).unwrap(),
                            _ => builder.status(StatusCode::BAD_REQUEST).body(Body::empty()).unwrap(),
                        }
                    }
                });
                let target_app=Router::new().fallback(move |req:Request| {
                    let requests=target_requests.clone();
                    async move {
                        let cookie=req.headers().get("cookie").and_then(|v|v.to_str().ok())==Some(COOKIE);
                        requests.lock().unwrap().push((req.uri().path().into(),cookie));
                        Response::builder().status(target_status).header("Content-Type","application/json").body(Body::from(QUOTA)).unwrap()
                    }
                });
                (base,tokio::spawn(async move {axum::serve(listener,source_app).await.unwrap()}),
                    tokio::spawn(async move {axum::serve(target_listener,target_app).await.unwrap()}))
            });
            let mut cfg: Config=serde_json::from_str(r#"{"backend":"wps","processor_family":"cloudsync","options":{},"credentials":{}}"#).unwrap();
            for (key,value) in [("cookie",COOKIE),("account_base",&base),("drive_base",&base),("plus_base",&base),
                ("follow_redirects",if follow{"true"}else{"false"}),
                ("allow_cross_domain_redirects",if allow_cross{"true"}else{"false"}),
                ("allow_credential_forwarding",if forward{"true"}else{"false"}),("ignore_tls_certificate_errors","false")] {
                cfg.options.insert(key.into(),value.into());
            }
            let client=wps_quota_client(&cfg,None,None).unwrap();
            let http=wps_quota_http(&client).unwrap();
            let observed=fetch_wps_quota_once(&client,&http,&base);
            source.abort();
            target.abort();
            if success {assert_eq!(observed,Ok((1000,250,"wps-user-quota")))}
            else {assert_eq!(observed,Err("quota-redirect"))}
            let mut expected:Vec<(String,bool)>=vec![("/api/v3/islogin".into(),true),("/spaces/v2/user/spaces/usage/companies/42".into(),true)];
            if let Some(cookie)=target_cookie {expected.push(("/quota-target".into(),cookie));}
            assert_eq!(*requests.lock().unwrap(),expected);
        }
    }

    #[test]
    fn wps_quota_missing_explicit_cookie_is_not_a_config_or_fallback_login() {
        let cfg: Config = serde_json::from_str(r#"{"backend":"wps",
            "processor_family":"cloudsync",
            "options":{"cookie":"unused=inline"},
            "credentials":{"cookie":"CLOUDSYNC_QUOTA_TEST_MISSING_COOKIE"}}"#).unwrap();
        let report = report_storage_config(&cfg, None, None, false);
        assert_eq!(report.detail, "quota-credential");
        assert_eq!(report.total_bytes, None);
        assert!(!serde_json::to_string(&report).unwrap().contains("MISSING_COOKIE"));
    }

    #[test]
    fn report_with_state_passes_state_dir_for_wps_config() {
        let dir = std::env::temp_dir().join(format!("cs-cap-wps-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("wps.json");
        std::fs::write(&cfg, br#"{"backend":"wps","processor_family":"cloudsync","options":{},"credentials":{}}"#).unwrap();
        // Without a saved session or env cookie, WPS quota reports config invalid.
        let without_state = report_with_state(None, Some(&cfg), None);
        assert_eq!(without_state.backend, "wps");
        assert_eq!(without_state.state, "unknown");
        assert_eq!(without_state.detail, "quota-config-invalid");
        // With an empty state dir (no wps-session.json), still fails cleanly without crashing.
        let with_empty_state = report_with_state(None, Some(&cfg), Some(&dir));
        assert_eq!(with_empty_state.backend, "wps");
        assert_eq!(with_empty_state.state, "unknown");
        assert_eq!(with_empty_state.detail, "quota-config-invalid");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
