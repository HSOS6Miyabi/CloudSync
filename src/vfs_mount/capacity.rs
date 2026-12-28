//! `cloudsync storage-usage` / `cloudsync capacity`: honest storage capacity
//! reporting for the desktop settings and sync panel.
//!
//! * Local volumes: real filesystem total/free/used via `fs2`.
//! * WPS 365: provider quota from the authenticated account endpoints
//!   (`plussvr.wps.cn/spaces/v2/user/spaces/usage/companies/{id}` and the v1
//!   company space fallback), using the same WPS cookie session.
//! * SFTP reports filesystem availability and WebDAV reports DAV quota.
//! * Unsupported backends use explicit nulls (no synthetic
//!   total from free+used). Workspace size is reported separately when --root
//!   is supplied.

use crate::remote_store::Config;
use anyhow::{anyhow, Context, Result};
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
        "sftp" | "webdav" => {
            let sftp=backend=="sftp";
            let response=if sftp {crate::remote_store::sftp_capacity(&config)} else {crate::remote_store::webdav_capacity(&config)};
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

fn fetch_wps_quota(config:&Config)->std::result::Result<(u64,u64,&'static str),&'static str>{
    use std::io::Read;
    let client=wps365_sdk::WpsClient::from_config(config,None).map_err(|_|"quota-config-invalid")?;
    let info=client.login_info().map_err(|err|{
        if let Some(api)=err.downcast_ref::<wps365_sdk::ApiError>(){
            if matches!(api.result.as_str(),"TokenInvalid"|"InvalidWpssid"|"userNotLogin"|"SessionIDNotExist"|"TokenExpired"){"wps-auth"}
            else {quota_status(api.status)}
        }else if err.downcast_ref::<reqwest::Error>().is_some_and(|e|e.is_timeout()){"quota-timeout"}
        else {"quota-network"}
    })?;
    let company=info.companyid;
    if company==0{return Err("wps-no-company")}
    let http=reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(std::time::Duration::from_secs(5))
        .timeout(std::time::Duration::from_secs(10))
        .build().map_err(|_|"quota-config-invalid")?;
    let mut last="wps-no-quota";
    for (path,scope) in [
        (format!("/spaces/v2/user/spaces/usage/companies/{company}"),"wps-user-quota"),
        (format!("/spaces/v1/companies/{company}/space"),"wps-company-quota")
    ]{
        let response=match http.get(format!("https://plussvr.wps.cn{path}"))
            .header("Cookie",client.cookie_header()).header("Accept","application/json")
            .header("User-Agent","Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36").send(){
            Ok(r)=>r,
            Err(e)=>{last=if e.is_timeout(){"quota-timeout"}else{"quota-network"};continue;}
        };
        if !response.status().is_success(){
            let reason=quota_status(response.status().as_u16());
            if matches!(reason,"wps-auth"|"quota-rate-limit"){return Err(reason)}
            if reason!="wps-no-quota"{last=reason;}
            continue;
        }
        let mut body=Vec::new();
        if response.take(1048577).read_to_end(&mut body).is_err()||body.len()>1048576{last="quota-invalid";continue;}
        let Ok(value)=serde_json::from_slice::<serde_json::Value>(&body) else {last="quota-invalid";continue;};
        match value.get("result").and_then(|r|r.as_str()){
            None|Some("ok"|"")=>{},
            Some("TokenInvalid"|"InvalidWpssid"|"userNotLogin"|"SessionIDNotExist"|"TokenExpired")=>return Err("wps-auth"),
            Some("PermissionDenied"|"NoPermission"|"Forbidden"|"AccessDenied")=>{last="quota-access-denied";continue;}
            _=>{last="quota-service";continue;}
        }
        if let Some((total,used))=quota_fields(&value){return Ok((total,used,scope))}
    }
    Err(last)
}

fn report_wps(config:&Config,mut r:UsageReport)->UsageReport{
    match fetch_wps_quota(config){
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
}
