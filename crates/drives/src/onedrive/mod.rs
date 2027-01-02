//! Native Microsoft Graph storage and ordinary-file synchronization.
mod auth;
mod delta;
mod download;
mod hashes;
mod http;
mod items;
mod local;
#[cfg(windows)]
mod native_replace;
mod state;
#[doc(hidden)] pub use state::SQLITE_INDEX_NAME;
mod store;
mod sync;
mod trash_observation;
mod upload;
#[cfg(test)]
pub(crate) mod wire_tests;

pub use sync::Sync;

use cloudsync_base::storage_config::Config;
use cloudsync_transfer_io::connection_security::CONNECTION_SECURITY_OPTION_KEYS;
use anyhow::{bail, ensure, Context, Result};
use hashes::FileHashes;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::HashMap,
    ops::{Deref, DerefMut},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroize;

const MAX_SAFE_JSON_BYTES: u64 = 9_007_199_254_740_991;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaUsage {
    pub total_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub free_bytes: Option<u64>,
    pub state: Option<String>,
    pub drive_type: String,
}

pub struct Drive {
    http: http::Http,
    drive_id: String,
    drive_root_id: String,
    actual_drive_type: Option<String>,
    root_id: String,
}

impl cloudsync_base::storage_capability::DirectoryUploadLimit for Drive {}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Item {
    id: String,
    parent_id: String,
    name: String,
    etag: String,
    ctag: Option<String>,
    folder: bool,
    size: u64,
    modified: i64,
    #[serde(default)]
    hashes: FileHashes,
}

// Encode exactly one path component. Keep the Graph path delimiters outside it.
fn segment(value: &str) -> String {
    const ENCODE: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'_')
        .remove(b'.')
        .remove(b'~')
        .remove(b'!');
    percent_encoding::utf8_percent_encode(value, ENCODE).to_string()
}

fn validate_name(name: &str) -> Result<()> {
    ensure!(
        cloudsync_base::model::valid_path(name)
            && !name.contains('/')
            && !name.starts_with(' ')
            && name.encode_utf16().count() <= 255
            && !name.eq_ignore_ascii_case("desktop.ini")
            && !name.starts_with("~$")
            && !name.eq_ignore_ascii_case(".lock")
            && !name.to_ascii_lowercase().contains("_vti_"),
        "unsafe or unsupported OneDrive name: {name:?}"
    );
    // Additional Windows reserved device name checks (e.g. spaces before an
    // extension like "CON .txt", COM0/LPT0, CLOCK$, CONIN$/CONOUT$, and
    // superscript COM¹..³/LPT¹..³).
    let stem = name.split('.').next().unwrap_or("").trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    let is_reserved_port = |prefix: &str| {
        upper.strip_prefix(prefix).is_some_and(|rest| {
            matches!(
                rest,
                "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
    };
    ensure!(
        !matches!(
            upper.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
        ) && !is_reserved_port("COM")
            && !is_reserved_port("LPT"),
        "unsafe or reserved Windows OneDrive name: {name:?}"
    );
    Ok(())
}

fn id(value: &Value) -> Result<String> {
    let s = value.as_str().context("missing OneDrive ID")?;
    ensure!(
        !s.is_empty()
            && s.len() <= 1024
            && !matches!(s, "." | "..")
            && s.bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b'/' | b'\\' | b'?' | b'#' | b'%')),
        "invalid OneDrive ID"
    );
    Ok(s.into())
}

fn is_leap_year(year: u32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn parse_ascii_digits(bytes: &[u8]) -> Result<u32> {
    ensure!(!bytes.is_empty(), "invalid RFC3339 timestamp");
    let mut value: u32 = 0;
    for &b in bytes {
        ensure!(b.is_ascii_digit(), "invalid RFC3339 timestamp");
        value = value * 10 + u32::from(b - b'0');
    }
    Ok(value)
}

// Howard Hinnant's proleptic Gregorian civil-to-days algorithm (1970-01-01 -> 0).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + i64::from(m <= 2), m as u32, d as u32)
}

/// Parse an RFC3339 timestamp (`YYYY-MM-DDTHH:MM:SS[.frac](Z|+HH:MM|-HH:MM)`)
/// into whole UTC Unix seconds without external date/time dependencies.
pub(super) fn parse_rfc3339(input: &str) -> Result<i64> {
    let bytes = input.as_bytes();
    ensure!(
        bytes.len() >= 20 && bytes.len() <= 64,
        "invalid RFC3339 timestamp"
    );
    ensure!(
        bytes[4] == b'-'
            && bytes[7] == b'-'
            && matches!(bytes[10], b'T' | b't')
            && bytes[13] == b':'
            && bytes[16] == b':',
        "invalid RFC3339 timestamp"
    );
    let year = parse_ascii_digits(&bytes[0..4])?;
    let month = parse_ascii_digits(&bytes[5..7])?;
    let day = parse_ascii_digits(&bytes[8..10])?;
    let hour = parse_ascii_digits(&bytes[11..13])?;
    let minute = parse_ascii_digits(&bytes[14..16])?;
    let second = parse_ascii_digits(&bytes[17..19])?;

    ensure!((1..=12).contains(&month), "invalid RFC3339 month");
    let max_day = days_in_month(year, month);
    ensure!((1..=max_day).contains(&day), "invalid RFC3339 day");
    ensure!(hour <= 23, "invalid RFC3339 hour");
    ensure!(minute <= 59, "invalid RFC3339 minute");
    ensure!(second <= 59, "invalid RFC3339 second");

    let mut idx = 19;
    if bytes.get(idx) == Some(&b'.') {
        idx += 1;
        let frac_start = idx;
        while bytes.get(idx).is_some_and(u8::is_ascii_digit) {
            idx += 1;
        }
        ensure!(idx > frac_start, "invalid RFC3339 fractional seconds");
    }

    let offset_secs = match &bytes[idx..] {
        [b'Z' | b'z'] => 0i64,
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
            let off_hour = parse_ascii_digits(&[*h1, *h2])?;
            let off_min = parse_ascii_digits(&[*m1, *m2])?;
            ensure!(off_hour <= 23 && off_min <= 59, "invalid RFC3339 offset");
            let abs = i64::from(off_hour) * 3600 + i64::from(off_min) * 60;
            if *sign == b'+' {
                abs
            } else {
                -abs
            }
        }
        _ => bail!("invalid RFC3339 timezone offset"),
    };

    let days = days_from_civil(i64::from(year), month, day);
    let secs_of_day = i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
    Ok(days * 86_400 + secs_of_day - offset_secs)
}

pub(super) fn format_rfc3339(unix_secs: i64) -> Result<String> {
    let days = unix_secs.div_euclid(86_400);
    let rem = unix_secs.rem_euclid(86_400) as u32;
    let (year, month, day) = civil_from_days(days);
    ensure!(
        (0..=9999).contains(&year),
        "OneDrive timestamp year out of RFC3339 range"
    );
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

pub(super) fn system_time_to_unix(time: SystemTime) -> Option<i64> {
    match time.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).ok(),
        Err(err) => {
            let d = err.duration();
            let secs = d.as_secs() + u64::from(d.subsec_nanos() > 0);
            i64::try_from(secs).ok().and_then(i64::checked_neg)
        }
    }
}

pub(super) fn unix_to_system_time(unix_secs: i64) -> Option<SystemTime> {
    if unix_secs >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_secs(unix_secs as u64))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_secs(unix_secs.unsigned_abs()))
    }
}

fn parse_item(value: Value) -> Result<Item> {
    let folder = value["folder"].is_object();
    ensure!(
        folder != value["file"].is_object()
            && value["remoteItem"].is_null()
            && value["package"].is_null()
            && value["deleted"].is_null(),
        "unsupported OneDrive item, shortcut or package"
    );
    let name = value["name"]
        .as_str()
        .context("missing OneDrive item name")?;
    validate_name(name)?;
    let etag = value["eTag"].as_str().context("missing OneDrive eTag")?;
    ensure!(
        !etag.trim().is_empty() && etag.trim() != "*" && !etag.chars().any(char::is_control),
        "invalid OneDrive eTag"
    );
    // Prefer native Graph fileSystemInfo.lastModifiedDateTime (client mtime),
    // falling back to driveItem.lastModifiedDateTime when absent.
    let modified = value["fileSystemInfo"]["lastModifiedDateTime"]
        .as_str()
        .or_else(|| value["lastModifiedDateTime"].as_str())
        .map(parse_rfc3339)
        .transpose()?
        .unwrap_or_default();
    let hashes = if folder {
        FileHashes::default()
    } else {
        FileHashes::parse(&value)?
    };
    Ok(Item {
        id: id(&value["id"])?,
        parent_id: if folder && value["root"].is_object() {
            String::new()
        } else {
            id(&value["parentReference"]["id"])?
        },
        name: name.into(),
        etag: etag.into(),
        ctag: value["cTag"]
            .as_str()
            .filter(|v| !v.is_empty())
            .map(String::from),
        folder,
        modified,
        size: if folder {
            0
        } else {
            value["size"]
                .as_u64()
                .context("missing OneDrive file size")?
        },
        hashes,
    })
}

/// Resolved OneDrive option map that zeroizes every value on drop so resolved
/// OAuth secrets never linger in heap memory after `Http::new`.
struct Options(HashMap<String, String>);

impl Deref for Options {
    type Target = HashMap<String, String>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for Options {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for Options {
    fn drop(&mut self) {
        for value in self.0.values_mut() {
            value.zeroize();
        }
    }
}

fn options(config: &Config) -> Result<Options> {
    ensure!(config.backend == "onedrive", "expected onedrive backend");
    config.connection_security()?;
    for key in config.options.keys() {
        ensure!(
            matches!(
                key.as_str(),
                "drive_id" | "account_type" | "root" | "tenant" | "client_id" | "extension_map"
            ) || key.starts_with("transform_")
                || CONNECTION_SECURITY_OPTION_KEYS.contains(&key.as_str())
                || cfg!(test)
                    && matches!(
                        key.as_str(),
                        "test_endpoint" | "test_token_endpoint" | "access_token" | "refresh_token"
                    ),
            "unknown OneDrive option or inline secret (use credentials for tokens)"
        );
    }
    let mut options = Options(
        config
            .options
            .iter()
            .filter(|(k, _)| !k.starts_with("transform_") && k.as_str() != "extension_map")
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    );
    ensure!(
        matches!(
            options.get("account_type").map(String::as_str),
            None | Some("auto" | "personal" | "business")
        ),
        "invalid OneDrive account_type"
    );
    if let Some(root) = options.get("root").filter(|r| !r.is_empty()) {
        for name in root.split('/') {
            validate_name(name)?;
        }
    }
    if let Some(drive) = options.get("drive_id") {
        id(&Value::String(drive.clone()))?;
    }
    for (key, var) in &config.credentials {
        if key.starts_with("transform_") {
            continue;
        }
        ensure!(
            matches!(
                key.as_str(),
                "access_token" | "refresh_token" | "client_secret"
            ) && !var.is_empty()
                && !var.contains(['=', '\0']),
            "invalid OneDrive credential mapping"
        );
        options.insert(
            key.clone(),
            std::env::var(var).with_context(|| format!("missing OneDrive credential for {key}"))?,
        );
    }
    Ok(options)
}

fn fetch_drive_info(
    http: &http::Http,
    requested: Option<&str>,
    expected_account: &str,
    operation: &'static str,
    invalid_response: &'static str,
) -> Result<(String, String, Value)> {
    let path = requested.map_or_else(
        || "/me/drive".to_owned(),
        |s| format!("/drives/{}", segment(s)),
    );
    let response = http.request(Method::GET, &path, |r| r)?;
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "{operation} failed ({})",
        response.status()
    );
    let info: Value = http::read_json_bounded(response, http::MAX_META_JSON, invalid_response)?;
    let drive_id = id(&info["id"])?;
    ensure!(
        requested.is_none_or(|s| s == &drive_id),
        "OneDrive ID mismatch"
    );
    let actual = info["driveType"]
        .as_str()
        .context("missing OneDrive account type")?;
    ensure!(
        matches!(actual, "personal" | "business")
            && (expected_account == "auto" || actual == expected_account),
        "unsupported or unexpected OneDrive account type"
    );
    Ok((drive_id, actual.to_owned(), info))
}

fn parse_quota_u64(
    quota: &serde_json::Map<String, Value>,
    field: &'static str,
) -> Result<Option<u64>> {
    match quota.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => {
            let bytes = value
                .as_u64()
                .with_context(|| format!("invalid OneDrive quota {field}"))?;
            ensure!(
                bytes <= MAX_SAFE_JSON_BYTES,
                "OneDrive quota {field} exceeds safe integer limit"
            );
            Ok(Some(bytes))
        }
    }
}

fn parse_quota(info: &Value, drive_type: String) -> Result<QuotaUsage> {
    let quota = info
        .get("quota")
        .and_then(Value::as_object)
        .context("missing OneDrive quota object")?;
    let total = parse_quota_u64(quota, "total")?;
    let used = parse_quota_u64(quota, "used")?;
    let remaining = parse_quota_u64(quota, "remaining")?;
    let state = match quota.get("state") {
        None | Some(Value::Null) => None,
        Some(value) => {
            let s = value.as_str().context("invalid OneDrive quota state")?;
            ensure!(
                !s.is_empty() && s.len() <= 64 && !s.chars().any(char::is_control),
                "invalid OneDrive quota state"
            );
            Some(s.to_owned())
        }
    };

    match total {
        Some(total_bytes) if total_bytes > 0 => {
            if let Some(rem) = remaining {
                ensure!(rem <= total_bytes, "OneDrive quota remaining exceeds total");
            }
            if let Some(used_bytes) = used {
                // Over-quota (`used > total`) is valid for provider-quota and
                // reports `free_bytes = Some(0)` via `total.saturating_sub(used)`.
                Ok(QuotaUsage {
                    total_bytes: Some(total_bytes),
                    used_bytes: Some(used_bytes),
                    free_bytes: Some(total_bytes.saturating_sub(used_bytes)),
                    state,
                    drive_type,
                })
            } else {
                Ok(QuotaUsage {
                    total_bytes: Some(total_bytes),
                    used_bytes: None,
                    free_bytes: remaining,
                    state,
                    drive_type,
                })
            }
        }
        None | Some(0) => {
            ensure!(used.is_some(), "OneDrive quota missing both total and used");
            Ok(QuotaUsage {
                total_bytes: None,
                used_bytes: used,
                free_bytes: None,
                state,
                drive_type,
            })
        }
        Some(_) => unreachable!(),
    }
}

/// Query OneDrive storage quota (`GET /drives/{drive_id}` or `GET /me/drive`)
/// without creating a full synchronization session.
pub fn storage_usage(config: &Config) -> Result<QuotaUsage> {
    let options = options(config)?;
    cloudsync_base::storage_config::initialize_tls();
    let http = http::Http::new(&options)?;
    let requested = options.get("drive_id").map(String::as_str);
    let expected = options.get("account_type").map_or("auto", String::as_str);
    let (_, drive_type, info) = fetch_drive_info(
        &http,
        requested,
        expected,
        "OneDrive quota request",
        "invalid OneDrive quota response",
    )?;
    parse_quota(&info, drive_type)
}

impl Drive {
    #[cfg(any(test, feature = "test-fixtures"))]
    #[doc(hidden)] pub fn offline() -> Self {
        let token = std::collections::HashMap::from([("access_token".into(), "fixture".into())]);
        Self {
            http: http::Http::new(&token).unwrap(),
            drive_id: "d".into(),
            drive_root_id: "r".into(),
            actual_drive_type: None,
            root_id: "r".into(),
        }
    }
    pub fn open(config: &Config) -> Result<Self> {
        config.validate_processor_family()?;
        Self::connect(options(config)?)
    }
    /// Actual discovery result must agree before new workspace enrollment.
    /// This is a read-only transport scope check, not a creation permit.
    pub fn verify_family_destination(&self,config:&Config)->Result<()>{
        config.require_processor_family(cloudsync_base::processor_family::ProcessorFamily::CloudSync)?;
        ensure!(config.backend=="onedrive"&&config.options.get("drive_id").is_some_and(|id|id==&self.drive_id),
            "OneDrive authenticated drive differs from explicit family destination");
        Ok(())
    }

    /// Interactive sign-in is an explicit caller decision. A storage file
    /// alone must never trigger an unsolicited device-code prompt.
    pub fn sign_in(config: &Config) -> Result<Self> {
        config.validate_processor_family()?;
        ensure!(
            config.credentials.is_empty(),
            "omit credentials when using --sign-in"
        );
        let mut options = options(config)?;
        options.insert("device_login".into(), "true".into());
        Self::connect(options)
    }

    fn connect(options: Options) -> Result<Self> {
        cloudsync_base::storage_config::initialize_tls();
        let http = http::Http::new(&options)?;
        let requested = options.get("drive_id").map(String::as_str);
        let expected = options.get("account_type").map_or("auto", String::as_str);
        let (drive_id, actual_drive_type, _) = fetch_drive_info(
            &http,
            requested,
            expected,
            "OneDrive discovery",
            "invalid OneDrive discovery response",
        )?;
        let root_response = http.request(
            Method::GET,
            &format!("/drives/{}/root", segment(&drive_id)),
            |r| r,
        )?;
        ensure!(
            root_response.status() == reqwest::StatusCode::OK,
            "OneDrive discovery failed ({})",
            root_response.status()
        );
        let root: Value = http::read_json_bounded(
            root_response,
            http::MAX_META_JSON,
            "invalid OneDrive discovery response",
        )?;
        ensure!(
            root["folder"].is_object(),
            "OneDrive root is not a directory"
        );
        let drive_root_id = id(&root["id"])?;
        let mut drive = Self {
            http,
            drive_id,
            root_id: drive_root_id.clone(),
            drive_root_id,
            actual_drive_type: Some(actual_drive_type),
        };
        if let Some(path) = options.get("root").filter(|s| !s.is_empty()) {
            drive.root_id = drive.resolve_root(path)?.id;
        }
        Ok(drive)
    }

    pub fn quota(&self) -> Result<QuotaUsage> {
        let (_, drive_type, info) = fetch_drive_info(
            &self.http,
            Some(&self.drive_id),
            "auto",
            "OneDrive quota request",
            "invalid OneDrive quota response",
        )?;
        parse_quota(&info, drive_type)
    }

    pub(super) fn attach_token_cache(&self, path: std::path::PathBuf) {
        self.http.attach_token_cache(path);
    }

    pub(super) fn invalidate_cached_token(&self) {
        self.http.invalidate_cached_token();
    }

    /// Authenticated discovery result, not configuration. Offline/mock
    /// constructors without discovery remain unknown. No extra I/O.
    #[inline]
    #[doc(hidden)] pub fn actual_drive_type(&self)->Option<&str>{self.actual_drive_type.as_deref()}

    /// Graph native version endpoint advertisement only; account retention unknown.
    #[doc(hidden)] #[inline]
    pub fn history_transport_advertisement(&self)->cloudsync_base::remote_history::HistoryTransportAdvertisement{cloudsync_base::remote_history::HistoryTransportAdvertisement::documented_drive_api()}
    /// Authenticated discovery knows the account kind; no further operation qualification.
    #[doc(hidden)] #[inline]
    pub fn recycle_advertisement(&self)->cloudsync_base::remote_recycle::RecycleAdvertisement{
        use cloudsync_base::remote_recycle::{NativeRecyclePresence::Present,RecycleOpEvidence::{Advertised,Unsupported,Unknown},RecycleAdvertisement,RecycleOperations};
        RecycleAdvertisement{native_presence:Present,operations:RecycleOperations{
            send:Advertised,list:Unsupported,preview:Unknown,
            restore:match self.actual_drive_type(){Some("personal")=>Advertised,Some("business"|"documentLibrary")=>Unsupported,_=>Unknown},
            permanent_delete:Advertised,purge:Unknown,
        }}
    }
    fn item_url(&self, id: &str) -> String {
        format!("/drives/{}/items/{}", segment(&self.drive_id), segment(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn graph_path_components() {
        assert_eq!(segment("A #1%/文"), "A%20%231%25%2F%E6%96%87");
        for name in [
            "..",
            "a/b",
            "a\\b",
            "NUL.txt",
            "a.",
            ".CloudSync-Work",
            "~$foo",
            ".lock",
            "a|b",
        ] {
            assert!(validate_name(name).is_err(), "{name}");
        }
        for bad in ["..", "a/b", "a%2fb", "x?query"] {
            assert!(id(&Value::from(bad)).is_err());
        }
    }

    #[test]
    fn rfc3339_parses_utc_offsets_fractional_and_leap_years() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z").unwrap(), 0);
        assert_eq!(parse_rfc3339("1970-01-01t00:00:00z").unwrap(), 0);
        assert_eq!(parse_rfc3339("1969-12-31T23:59:59Z").unwrap(), -1);
        assert_eq!(parse_rfc3339("1969-12-31T23:59:59.999Z").unwrap(), -1);
        // 2026-01-02T03:04:05Z = 1767323045
        assert_eq!(
            parse_rfc3339("2026-01-02T03:04:05Z").unwrap(),
            1_767_323_045
        );
        assert_eq!(format_rfc3339(1_767_323_045).unwrap(), "2026-01-02T03:04:05Z");
        // Fractional seconds (1 digit, 3 digits, 7 digits as returned by Graph, 9 digits)
        for ts in [
            "2026-01-02T03:04:05.1Z",
            "2026-01-02T03:04:05.123Z",
            "2026-01-02T03:04:05.1234567Z",
            "2026-01-02T03:04:05.999999999Z",
        ] {
            assert_eq!(parse_rfc3339(ts).unwrap(), 1_767_323_045, "{ts}");
        }
        // Positive and negative timezone offsets representing the same instant
        assert_eq!(
            parse_rfc3339("2026-01-02T05:04:05+02:00").unwrap(),
            1_767_323_045
        );
        assert_eq!(
            parse_rfc3339("2026-01-02T08:34:05+05:30").unwrap(),
            1_767_323_045
        );
        assert_eq!(
            parse_rfc3339("2026-01-01T22:04:05-05:00").unwrap(),
            1_767_323_045
        );
        assert_eq!(
            parse_rfc3339("2026-01-01T15:34:05.5-11:30").unwrap(),
            1_767_323_045
        );
        assert_eq!(
            parse_rfc3339("2026-01-02T03:04:05-00:00").unwrap(),
            1_767_323_045
        );
        // Leap years: 2000 (divisible by 400), 2024 (divisible by 4)
        let feb29_2000 = parse_rfc3339("2000-02-29T00:00:00Z").unwrap();
        let mar01_2000 = parse_rfc3339("2000-03-01T00:00:00Z").unwrap();
        assert_eq!(feb29_2000, 951_782_400);
        assert_eq!(mar01_2000 - feb29_2000, 86_400);
        let feb29_2024 = parse_rfc3339("2024-02-29T23:59:59Z").unwrap();
        let mar01_2024 = parse_rfc3339("2024-03-01T00:00:00Z").unwrap();
        assert_eq!(mar01_2024 - feb29_2024, 1);
        assert_eq!(format_rfc3339(feb29_2024).unwrap(), "2024-02-29T23:59:59Z");

        // Verify parse_item integrates the zero-dep RFC3339 parser.
        let item = parse_item(json!({
            "id": "f1",
            "name": "doc.txt",
            "parentReference": { "id": "root" },
            "eTag": "\"e1\"",
            "file": {},
            "size": 42,
            "lastModifiedDateTime": "2026-01-02T05:04:05.1234567+02:00"
        }))
        .unwrap();
        assert_eq!(item.modified, 1_767_323_045);

        assert!(parse_item(json!({
            "id": "f1",
            "name": "doc.txt",
            "parentReference": { "id": "root" },
            "eTag": "\"e1\"",
            "file": {},
            "size": 42,
            "lastModifiedDateTime": "2026-02-29T00:00:00Z"
        }))
        .is_err());
    }

    #[test]
    fn parse_item_prefers_filesysteminfo_mtime_and_parses_hashes() {
        let item = parse_item(json!({
            "id": "f1",
            "name": "doc.txt",
            "parentReference": {"id": "root"},
            "eTag": "\"v1\"",
            "file": {"hashes": {"quickXorHash": "aCgDG9jwBgAAAAAABQAAAAAAAAA="}},
            "size": 5,
            "lastModifiedDateTime": "2026-05-01T00:00:00Z",
            "fileSystemInfo": {"lastModifiedDateTime": "2024-06-15T12:30:45Z"}
        }))
        .unwrap();
        assert_eq!(
            format_rfc3339(item.modified).unwrap(),
            "2024-06-15T12:30:45Z"
        );
        assert_eq!(
            item.hashes.quick_xor.as_deref(),
            Some("aCgDG9jwBgAAAAAABQAAAAAAAAA=")
        );
    }

    #[test]
    fn rfc3339_rejects_malformed_and_impossible_timestamps() {
        for bad in [
            "",
            "2026-01-02",
            "2026-01-02T03:04:05",            // missing offset
            "2026-01-02 03:04:05Z",           // space instead of T
            "2026-00-01T00:00:00Z",           // month 00
            "2026-13-01T00:00:00Z",           // month 13
            "2026-01-00T00:00:00Z",           // day 00
            "2026-01-32T00:00:00Z",           // day 32
            "2026-04-31T00:00:00Z",           // April has 30 days
            "2026-02-29T00:00:00Z",           // non-leap year
            "1900-02-29T00:00:00Z",           // century non-leap year
            "2100-02-29T00:00:00Z",           // future century non-leap year
            "2026-01-02T24:00:00Z",           // hour 24
            "2026-01-02T03:60:00Z",           // minute 60
            "2026-01-02T03:04:60Z",           // second 60
            "2026-01-02T03:04:05.Z",          // empty fractional digits
            "2026-01-02T03:04:05+24:00",      // invalid offset hour
            "2026-01-02T03:04:05-05:60",      // invalid offset minute
            "2026-01-02T03:04:05+0500",       // missing colon in offset
            "2026-01-02T03:04:05Zextra",      // trailing garbage
            "2026-01-02T03:04:05+01:00extra", // trailing garbage after offset
            "202a-01-02T03:04:05Z",           // non-digit year
            "2026/01/02T03:04:05Z",           // wrong date separator
        ] {
            assert!(parse_rfc3339(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn parse_quota_enforces_exact_contract() {
        // Finite quota always computes free_bytes = total.saturating_sub(used),
        // even when Graph's remaining field differs (e.g. recycle bin accounting).
        let q = parse_quota(
            &json!({"quota":{"total":1000,"used":300,"remaining":650,"state":"normal"}}),
            "business".into(),
        )
        .unwrap();
        assert_eq!(
            q,
            QuotaUsage {
                total_bytes: Some(1000),
                used_bytes: Some(300),
                free_bytes: Some(700),
                state: Some("normal".into()),
                drive_type: "business".into(),
            }
        );

        // Over-quota (`used > total`) is reported honestly with `free_bytes = Some(0)`.
        let over = parse_quota(
            &json!({"quota":{"total":1000,"used":1250,"remaining":0,"state":"exceeded"}}),
            "personal".into(),
        )
        .unwrap();
        assert_eq!(
            over,
            QuotaUsage {
                total_bytes: Some(1000),
                used_bytes: Some(1250),
                free_bytes: Some(0),
                state: Some("exceeded".into()),
                drive_type: "personal".into(),
            }
        );

        // Safe integer boundary (2^53 - 1) is accepted; 2^53 is rejected.
        let boundary = parse_quota(
            &json!({"quota":{"total":MAX_SAFE_JSON_BYTES,"used":0,"remaining":MAX_SAFE_JSON_BYTES}}),
            "personal".into(),
        )
        .unwrap();
        assert_eq!(boundary.total_bytes, Some(MAX_SAFE_JSON_BYTES));
        assert_eq!(boundary.free_bytes, Some(MAX_SAFE_JSON_BYTES));
        assert!(parse_quota(
            &json!({"quota":{"total":MAX_SAFE_JSON_BYTES + 1,"used":0}}),
            "personal".into(),
        )
        .is_err());

        // Unlimited / missing / zero total returns total_bytes: None, free_bytes: None, used_bytes: Some(...)
        for payload in [
            json!({"quota":{"used":4096,"state":"normal"}}),
            json!({"quota":{"total":0,"used":4096,"remaining":999}}),
            json!({"quota":{"total":null,"used":0}}),
        ] {
            let unlimited = parse_quota(&payload, "business".into()).unwrap();
            assert_eq!(unlimited.total_bytes, None);
            assert_eq!(unlimited.free_bytes, None);
            assert!(unlimited.used_bytes.is_some());
        }

        // Malformed / inconsistent quota payloads fail closed.
        for bad in [
            json!({}),
            json!({"quota":null}),
            json!({"quota":{}}),
            json!({"quota":{"total":0}}),
            json!({"quota":{"total":100,"used":50,"remaining":101}}),
            json!({"quota":{"total":-1,"used":0}}),
            json!({"quota":{"total":100,"used":-5}}),
            json!({"quota":{"total":100,"used":12.5}}),
            json!({"quota":{"total":"100","used":50}}),
            json!({"quota":{"total":100,"used":50,"remaining":-1}}),
            json!({"quota":{"total":100,"used":50,"state":123}}),
            json!({"quota":{"total":100,"used":50,"state":"bad\nstate"}}),
        ] {
            assert!(
                parse_quota(&bad, "personal".into()).is_err(),
                "expected error for {bad}"
            );
        }
    }

    #[test]
    fn options_accepts_preprocessor_and_extension_map_keys() {
        let mut opts = std::collections::BTreeMap::new();
        opts.insert("account_type".into(), "personal".into());
        opts.insert("transform_compress".into(), "zstd".into());
        opts.insert("transform_encrypt".into(), "true".into());
        opts.insert(
            "transform_rules".into(),
            r#"[{"kind":"directory","path":"Docs","patch":{"compress":"zstd"}}]"#.into(),
        );
        opts.insert("extension_map".into(), "exe,msi".into());
        let mut creds = std::collections::BTreeMap::new();
        creds.insert("transform_crypt_password".into(), "NONEXISTENT_ONEDRIVE_TEST_KEY".into());
        let cfg = Config {
            processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "onedrive".into(),
            options: opts,
            credentials: creds,
        };
        let parsed = options(&cfg).expect("OneDrive must accept transform_* and extension_map keys");
        assert!(!parsed.contains_key("transform_compress"));
        assert!(!parsed.contains_key("transform_rules"));
        assert!(!parsed.contains_key("extension_map"));
        assert!(!parsed.contains_key("transform_crypt_password"));
        assert_eq!(parsed.get("account_type").map(String::as_str), Some("personal"));
    }
}
