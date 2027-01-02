//! WPS native cloud thumbnails and cloud file properties without downloading
//! the file content.
//!
//! The native Windows WPS client exposes Explorer thumbnails for Cloud Filter
//! placeholders through `WpsDriveThumbnailProvider` (`qingnse64.dll`), which
//! calls the native `clouddoc.getThumbnailV5` RPC. The same compound service is
//! reachable over the ordinary WPS drive cookie session:
//!
//! * `GET /api/v5/files/pic/thumbnail?fileids=<id>&max_edge=<n>` returns
//!   `files_thumbnail_url` / `failed` maps; the returned short-lived signed URL
//!   is fetched *without* WPS cookies and yields a resized image.
//! * `GET /api/v5/files/{file_id}/metadata?include=group&review=true&with_link=true`
//!   returns cloud file properties: file identity/version/size/SHA-1, owner
//!   nickname, share link, storage zone, group info, and file/user ACLs.
//!
//! Live probes on 2026-12-22 confirmed the parameter names (`fileids`,
//! `max_edge`) and that the older candidate spellings `file_id` / `width` /
//! `height` are rejected with `InvalidArgument`. The legacy
//! `/api/v3/groups/{g}/files/{f}/thumbnail` endpoint returned
//! `thumbnailNotSupported` even for a JPEG, while
//! `/api/v1/thumbnail/{f}` answered `405`; neither is used here.
//!
//! ## What is *not* a cloud property
//!
//! No native EXIF / image-width / image-height metadata endpoint was found.
//! `CloudFileProperties` therefore contains server metadata, ACL and storage
//! attributes only. Image format/dimensions in [`CloudThumbnail`] are measured
//! from the downloaded thumbnail bytes (magic + header parsing), not taken
//! from the metadata API. The native client locally caches thumbnail
//! `format,width,height,version,state` in its SQLite `KFileThumbnailStorage`;
//! those are client cache bookkeeping and are not returned by the HTTP API.
//!
//! ## Safety
//!
//! Only allowlisted HTTPS hosts may serve the signed thumbnail URL, redirects
//! are not followed, cookies are not sent to the signed URL, the body is read
//! with a hard byte limit, the image must have a supported magic signature,
//! and its dimensions must be bounded relative to `max_edge`.

use crate::client::WpsClient;
use crate::config::WpsConfig;
use anyhow::{bail, ensure, Context, Result};
use reqwest::Client;
use cloudsync_transfer_io::http::RequestIo;
use reqwest::header::{ACCEPT, USER_AGENT};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::Read;

/// Preferred cloud thumbnail edge used when the caller does not specify one.
pub const DEFAULT_CLOUD_THUMBNAIL_MAX_EDGE: u32 = 256;
/// Smallest accepted `max_edge`.
pub const MIN_CLOUD_THUMBNAIL_MAX_EDGE: u32 = 16;
/// Largest accepted `max_edge`.
pub const MAX_CLOUD_THUMBNAIL_MAX_EDGE: u32 = 1024;
/// Default hard limit for a fetched cloud thumbnail body.
pub const MAX_CLOUD_THUMBNAIL_BYTES: usize = 4 * 1024 * 1024;

const MAX_THUMBNAIL_SIDE: u32 = 4096;
const MAX_THUMBNAIL_PIXELS: u64 = 8_000_000;
const DEFAULT_THUMBNAIL_HOSTS: &[&str] = &["kdocs.cn", "wps.cn", "wpscdn.cn"];

/// Which thumbnail source is preferred for an already-downloaded WPS file.
///
/// `cloud` is accepted as an alias for [`ThumbnailPolicy::CloudFirst`], because
/// a cloud failure always falls back to the local thumbnail. `local` is the
/// backwards-compatible default and never calls the cloud endpoint.
///
/// The policy is read from WPS storage options:
/// * `thumbnail_policy = local | cloud | cloud_first | local_first`
/// * `cloud_thumbnail_preferred = true | false` when `thumbnail_policy` is absent
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThumbnailPolicy {
    /// Local DocumentIndexer thumbnail only. No WPS cloud request is made.
    Local,
    /// Try WPS cloud thumbnail first; if it fails (unsupported, network, auth,
    /// invalid bytes/dimensions), fall back to the local thumbnail.
    CloudFirst,
    /// Try the local thumbnail first; only when local generation is unavailable
    /// (for example because the local copy is encrypted/compressed or the file
    /// is an online-only placeholder) try the WPS cloud thumbnail.
    LocalFirst,
}

impl Default for ThumbnailPolicy {
    fn default() -> Self {
        Self::Local
    }
}

/// One thumbnail source in an attempt order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThumbnailSource {
    Local,
    Cloud,
}

// The configuration readers already trim and ignore empty options. Keep the
// shared alias vocabulary independent of policy precedence and option-specific
// rejection messages; a missing value is not an explicit false.
fn thumbnail_bool_alias(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

impl ThumbnailPolicy {
    /// Parse the configured policy string (case-insensitive).
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "local" | "local_only" => Ok(Self::Local),
            "cloud" | "cloud_first" | "prefer_cloud" | "cloud_preferred" => Ok(Self::CloudFirst),
            "local_first" | "prefer_local" | "local_preferred" => Ok(Self::LocalFirst),
            other => bail!(
                "WPS option thumbnail_policy must be local, cloud, cloud_first, or local_first (got {other:?})"
            ),
        }
    }

    /// Read the policy from WPS storage options.
    ///
    /// `thumbnail_policy` takes precedence over `cloud_thumbnail_preferred`.
    /// With neither option the old local-only behaviour is preserved.
    pub fn from_config<C: WpsConfig + ?Sized>(config: &C) -> Result<Self> {
        match config.option("thumbnail_policy").map(str::trim).filter(|v| !v.is_empty()) {
            Some(value) => Self::parse(value),
            None => match config.option("cloud_thumbnail_preferred").map(str::trim).filter(|v| !v.is_empty()) {
                Some(value) => match thumbnail_bool_alias(value) {
                    Some(true) => Ok(Self::CloudFirst),
                    Some(false) => Ok(Self::Local),
                    None => bail!("WPS option cloud_thumbnail_preferred must be true or false"),
                },
                None => match std::env::var("CLOUDSYNC_WPS_THUMBNAIL_POLICY") {
                    Ok(value) if !value.trim().is_empty() => Self::parse(value.trim()),
                    _ => Ok(Self::Local),
                },
            },
        }
    }

    /// The stable option spelling for this policy.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::CloudFirst => "cloud_first",
            Self::LocalFirst => "local_first",
        }
    }

    /// Whether this policy may call the WPS cloud thumbnail endpoint.
    pub fn allows_cloud(self) -> bool {
        !matches!(self, Self::Local)
    }

    /// Attempt order for one file.
    ///
    /// Without a validated WPS `(group_id, file_id)` mapping there is no cloud
    /// candidate. A cloud failure is the caller's signal to continue with the
    /// next source; the last source's response is the final response.
    pub fn sources(self, has_cloud_mapping: bool) -> &'static [ThumbnailSource] {
        use ThumbnailSource::{Cloud, Local};
        match (self, has_cloud_mapping) {
            (_, false) | (Self::Local, true) => &[Local],
            (Self::CloudFirst, true) => &[Cloud, Local],
            (Self::LocalFirst, true) => &[Local, Cloud],
        }
    }
}

/// Options controlling signed-URL validation and response limits.
///
/// Defaults accept HTTPS signed URLs on `*.kdocs.cn`, `*.wps.cn` and
/// `*.wpscdn.cn`, which covers the live hosts (`hwc-bj.ag.kdocs.cn`,
/// `ksc-bj.ag.kdocs.cn`). `cloud_thumbnail_hosts` adds extra exact/suffix hosts
/// (used by mock tests and private deployments); `cloud_thumbnail_allow_http`
/// permits plain HTTP on those hosts for local tests only.
#[derive(Debug, Clone)]
pub struct CloudMediaOptions {
    pub allowed_thumbnail_hosts: Vec<String>,
    pub allow_http_thumbnail_hosts: bool,
    pub max_thumbnail_bytes: usize,
}

impl Default for CloudMediaOptions {
    fn default() -> Self {
        Self {
            allowed_thumbnail_hosts: DEFAULT_THUMBNAIL_HOSTS.iter().map(|v| (*v).to_owned()).collect(),
            allow_http_thumbnail_hosts: false,
            max_thumbnail_bytes: MAX_CLOUD_THUMBNAIL_BYTES,
        }
    }
}

impl CloudMediaOptions {
    /// Read media-specific options from the WPS storage configuration.
    ///
    /// Recognised options: `cloud_thumbnail_hosts` (comma-separated additional
    /// hosts), `cloud_thumbnail_allow_http` (bool, tests/private loops only) and
    /// `cloud_thumbnail_max_bytes` (64 KiB..=16 MiB).
    pub fn from_config<C: WpsConfig + ?Sized>(config: &C) -> Result<Self> {
        let mut options = Self::default();
        if let Some(extra) = config.option("cloud_thumbnail_hosts") {
            for host in extra.split(',').map(str::trim).filter(|v| !v.is_empty()) {
                let host = host.trim_start_matches('.').to_ascii_lowercase();
                ensure!(
                    !host.is_empty()
                        && host.len() <= 253
                        && host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':')),
                    "invalid host in WPS option cloud_thumbnail_hosts"
                );
                if !options.allowed_thumbnail_hosts.contains(&host) {
                    options.allowed_thumbnail_hosts.push(host);
                }
            }
        }
        if let Some(value) = config.option("cloud_thumbnail_allow_http").map(str::trim).filter(|v| !v.is_empty()) {
            options.allow_http_thumbnail_hosts = match thumbnail_bool_alias(value) {
                Some(flag) => flag,
                None => bail!("WPS option cloud_thumbnail_allow_http must be true or false"),
            };
        }
        if let Some(value) = config.option("cloud_thumbnail_max_bytes").map(str::trim).filter(|v| !v.is_empty()) {
            let bytes: usize = value.parse().context("WPS option cloud_thumbnail_max_bytes must be an integer")?;
            ensure!((64 * 1024..=16 * 1024 * 1024).contains(&bytes), "WPS option cloud_thumbnail_max_bytes must be between 65536 and 16777216");
            options.max_thumbnail_bytes = bytes;
        }
        Ok(options)
    }

    /// Add one extra exact/suffix hostname for signed thumbnail URLs.
    pub fn with_extra_thumbnail_host(mut self, host: &str) -> Self {
        // This existing infallible builder is not the fallible config parser.
        // Preserve its return contract; the signed URL is checked on use.
        let host = host.trim_start_matches('.').to_ascii_lowercase();
        if !host.is_empty() && !self.allowed_thumbnail_hosts.contains(&host) {
            self.allowed_thumbnail_hosts.push(host);
        }
        self
    }

    /// Allow HTTP for the allowlisted signed-URL hosts (mock/loopback tests).
    pub fn allow_http_for_tests(mut self) -> Self {
        self.allow_http_thumbnail_hosts = true;
        self
    }
}

/// Supported image formats for validated cloud thumbnails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThumbnailFormat {
    Jpeg,
    Png,
    Gif,
    Webp,
}

impl ThumbnailFormat {
    /// MIME type corresponding to the detected image bytes.
    pub fn mime(self) -> &'static str {
        match self {
            Self::Jpeg => "image/jpeg",
            Self::Png => "image/png",
            Self::Gif => "image/gif",
            Self::Webp => "image/webp",
        }
    }

    /// File extension corresponding to the detected image bytes.
    pub fn extension(self) -> &'static str {
        match self {
            Self::Jpeg => "jpg",
            Self::Png => "png",
            Self::Gif => "gif",
            Self::Webp => "webp",
        }
    }
}

/// Image facts measured from validated thumbnail bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThumbnailInfo {
    pub format: ThumbnailFormat,
    pub width: u32,
    pub height: u32,
}

/// A validated cloud-generated thumbnail.
///
/// `bytes` are the validated image bytes. `width` / `height` are parsed from
/// the image header after download, not supplied by the WPS metadata API.
#[derive(Debug, Clone)]
pub struct CloudThumbnail {
    pub file_id: i64,
    pub format: ThumbnailFormat,
    pub width: u32,
    pub height: u32,
    pub max_edge: u32,
    pub bytes: Vec<u8>,
}

impl CloudThumbnail {
    /// MIME type of the validated bytes.
    pub fn content_type(&self) -> &'static str {
        self.format.mime()
    }
}

/// WPS group metadata returned alongside cloud properties.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudGroupInfo {
    pub group_id: i64,
    pub name: String,
    pub kind: String,
    pub company_id: i64,
    pub created_at: Option<i64>,
    pub modified_at: Option<i64>,
}

/// Server-side storage zone of the cloud object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudStorageZone {
    pub vendor: String,
    pub region: String,
    pub bucket: String,
}

/// Typed cloud file properties from the native WPS metadata endpoint.
///
/// `attributes` is a flat `dotted.path -> string` map of every scalar field in
/// `fileinfo`, `groupinfo`, `file_zone`, `file_acl` and `user_acl`, so callers
/// can use fields that are not yet promoted to typed fields. It contains cloud
/// metadata/ACL/zone attributes only: no EXIF, image dimensions, or content
/// hashes beyond WPS's own SHA-1 (`sha1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudFileProperties {
    pub file_id: i64,
    pub group_id: i64,
    pub parent_id: i64,
    pub name: String,
    pub kind: String,
    pub size: u64,
    pub physical_size: Option<u64>,
    pub sha1: String,
    pub version: i64,
    pub created_at: Option<i64>,
    pub modified_at: Option<i64>,
    pub owner: Option<String>,
    pub link_id: Option<String>,
    pub link_url: Option<String>,
    pub group: Option<CloudGroupInfo>,
    pub storage: Option<CloudStorageZone>,
    /// `file_acl` flags: read, download, print, copy, update, rename, delete…
    #[serde(default)]
    pub file_acl: BTreeMap<String, bool>,
    /// Effective `user_acl` flags for the signed-in user.
    #[serde(default)]
    pub user_acl: BTreeMap<String, bool>,
    /// Flattened raw scalar metadata (`fileinfo.*`, `groupinfo.*`,
    /// `file_zone.*`, `file_acl.*`, `user_acl.*`).
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
}

impl CloudFileProperties {
    /// Look up one flattened attribute such as `file_acl.download`.
    pub fn attribute(&self, key: &str) -> Option<&str> {
        self.attributes.get(key).map(String::as_str)
    }
}

/// Borrowed WPS cloud media client.
///
/// Holds the shared [`WpsClient`] session plus a separate no-redirect HTTP
/// client used only for signed thumbnail URLs (which must not receive WPS
/// cookies).
pub struct CloudMedia<'a> {
    client: &'a WpsClient,
    options: CloudMediaOptions,
    http: Client,
}

impl<'a> CloudMedia<'a> {
    /// Use the default allowlist (HTTPS `*.kdocs.cn`, `*.wps.cn`,
    /// `*.wpscdn.cn`) and default 4 MiB response limit.
    pub fn new(client: &'a WpsClient) -> Result<Self> {
        Self::with_options(client, CloudMediaOptions::default())
    }

    /// Build with explicit options (extra signed-URL hosts, size limit).
    pub fn with_options(client: &'a WpsClient, options: CloudMediaOptions) -> Result<Self> {
        ensure!(!client.is_owned_loopback_fixture(),"WPS fixture cloud thumbnails unavailable");
        ensure!(!options.allowed_thumbnail_hosts.is_empty(), "WPS cloud thumbnail host allowlist is empty");
        ensure!((64 * 1024..=16 * 1024 * 1024).contains(&options.max_thumbnail_bytes), "WPS cloud thumbnail byte limit is out of range");
        let http = client.media_http_client()?;
        Ok(Self { client, options, http })
    }

    /// Ask the native WPS v5 thumbnail endpoint for the signed URL of `file_id`.
    ///
    /// The URL is short-lived and carries its own signature; it is validated
    /// against the configured host allowlist before being returned.
    pub fn thumbnail_url(&self, file_id: i64, max_edge: u32) -> Result<String> {
        validate_max_edge(max_edge)?;
        ensure!(file_id > 0, "WPS file_id must be positive");
        self.client.ensure_fresh()?;
        let endpoint = format!("{}/api/v5/files/pic/thumbnail", self.client.drive_endpoint());
        let query = [
            ("fileids".to_owned(), file_id.to_string()),
            ("max_edge".to_owned(), max_edge.to_string()),
        ];
        let value = self
            .client
            .request_json_exact_control(Method::GET, &endpoint, &query, None)
            .with_context(|| format!("request WPS cloud thumbnail for file {file_id}"))?;
        ensure!(
            value.get("result").and_then(Value::as_str) == Some("ok"),
            "WPS cloud thumbnail response did not report result=ok"
        );
        if let Some(failed) = value.get("failed").and_then(Value::as_object).and_then(|map| map.get(&file_id.to_string())) {
            let result = failed.get("result").and_then(Value::as_str).unwrap_or("unknown");
            let message = failed.get("msg").and_then(Value::as_str).unwrap_or("");
            bail!("WPS cloud thumbnail unavailable for file {file_id}: {result}: {message}");
        }
        let raw = value
            .get("files_thumbnail_url")
            .and_then(Value::as_object)
            .and_then(|map| map.get(&file_id.to_string()))
            .and_then(Value::as_str)
            .filter(|url| !url.is_empty())
            .with_context(|| format!("WPS cloud thumbnail response has no URL for file {file_id}"))?;
        let url = validate_signed_thumbnail_url(raw, &self.options)?;
        Ok(url.to_string())
    }

    /// Fetch, validate and return the cloud thumbnail for `file_id`.
    ///
    /// No file content endpoint is called: only the v5 thumbnail metadata RPC
    /// and the signed thumbnail image URL are requested.
    pub fn thumbnail(&self, file_id: i64, max_edge: u32) -> Result<CloudThumbnail> {
        self.thumbnail_with_request_admission(file_id,max_edge,||Ok(()))
    }

    /// Explicit per-step admission for a caller that owns a cancellation
    /// boundary. Legacy thumbnail callers and default timeouts are unchanged.
    /// Admission is checked before the URL RPC and before the signed-image GET;
    /// it does not interrupt a previously admitted SDK operation/session refresh.
    pub fn thumbnail_with_request_admission(
        &self,file_id:i64,max_edge:u32,mut admit:impl FnMut()->Result<()>,
    )->Result<CloudThumbnail> {
        validate_max_edge(max_edge)?;
        admit()?;
        let raw_url = self.thumbnail_url(file_id, max_edge)?;
        let url = reqwest::Url::parse(&raw_url).context("parse WPS signed thumbnail URL")?;
        admit()?;
        let response = self
            .http
            .get(url)
            .header(USER_AGENT, self.client.media_user_agent())
            .header(ACCEPT, "image/*")
            .send_io()
            .with_context(|| format!("fetch WPS signed cloud thumbnail for file {file_id}"))?;
        let status = response.status();
        ensure!(status.is_success(), "WPS signed cloud thumbnail URL returned HTTP {status}");
        if let Some(length) = response.content_length() {
            ensure!(
                length <= self.options.max_thumbnail_bytes as u64,
                "WPS cloud thumbnail is too large ({length} bytes > {})",
                self.options.max_thumbnail_bytes
            );
        }
        let mut bytes = Vec::new();
        response
            .take(self.options.max_thumbnail_bytes as u64 + 1)
            .read_to_end(&mut bytes)
            .with_context(|| format!("read WPS signed cloud thumbnail for file {file_id}"))?;
        ensure!(
            bytes.len() <= self.options.max_thumbnail_bytes,
            "WPS cloud thumbnail exceeds the {} byte limit",
            self.options.max_thumbnail_bytes
        );
        let info = validate_thumbnail_bytes(&bytes, max_edge)
            .with_context(|| format!("validate WPS cloud thumbnail for file {file_id}"))?;
        Ok(CloudThumbnail {
            file_id,
            format: info.format,
            width: info.width,
            height: info.height,
            max_edge,
            bytes,
        })
    }

    /// Fetch cloud file properties (native metadata endpoint), including a
    /// flat attributes map. No content download is performed.
    pub fn properties(&self, group_id: i64, file_id: i64) -> Result<CloudFileProperties> {
        ensure!(group_id > 0 && file_id > 0, "WPS group_id and file_id must be positive");
        self.client.ensure_fresh()?;
        let endpoint = format!("{}/api/v5/files/{file_id}/metadata", self.client.drive_endpoint());
        let query = [
            ("include".to_owned(), "group".to_owned()),
            ("review".to_owned(), "true".to_owned()),
            ("with_link".to_owned(), "true".to_owned()),
        ];
        let value = self
            .client
            .request_json_exact_control(Method::GET, &endpoint, &query, None)
            .with_context(|| format!("request WPS cloud properties for file {file_id}"))?;
        parse_properties(value, group_id, file_id)
    }
}

impl WpsClient {
    /// Convenience wrapper around [`CloudMedia::new`] with the default
    /// allowlist (HTTPS `*.kdocs.cn`, `*.wps.cn`, `*.wpscdn.cn`).
    pub fn cloud_media(&self) -> Result<CloudMedia<'_>> {
        CloudMedia::new(self)
    }

    /// Fetch a validated cloud thumbnail using the default allowlist.
    pub fn cloud_thumbnail(&self, file_id: i64, max_edge: u32) -> Result<CloudThumbnail> {
        CloudMedia::new(self)?.thumbnail(file_id, max_edge)
    }

    /// Fetch the signed cloud thumbnail URL using the default allowlist.
    pub fn cloud_thumbnail_url(&self, file_id: i64, max_edge: u32) -> Result<String> {
        CloudMedia::new(self)?.thumbnail_url(file_id, max_edge)
    }

    /// Fetch native cloud file properties and attributes (no content download).
    pub fn cloud_properties(&self, group_id: i64, file_id: i64) -> Result<CloudFileProperties> {
        CloudMedia::new(self)?.properties(group_id, file_id)
    }
}

fn validate_max_edge(max_edge: u32) -> Result<()> {
    ensure!(
        (MIN_CLOUD_THUMBNAIL_MAX_EDGE..=MAX_CLOUD_THUMBNAIL_MAX_EDGE).contains(&max_edge),
        "WPS cloud thumbnail max_edge must be between {MIN_CLOUD_THUMBNAIL_MAX_EDGE} and {MAX_CLOUD_THUMBNAIL_MAX_EDGE}"
    );
    Ok(())
}

fn validate_signed_thumbnail_url(raw: &str, options: &CloudMediaOptions) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(raw).context("WPS returned an invalid signed thumbnail URL")?;
    let https = url.scheme() == "https";
    ensure!(
        https || (url.scheme() == "http" && options.allow_http_thumbnail_hosts),
        "WPS signed thumbnail URL must use HTTPS (unless cloud_thumbnail_allow_http is enabled for tests)"
    );
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "WPS signed thumbnail URL must not embed credentials"
    );
    ensure!(url.fragment().is_none(), "WPS signed thumbnail URL must not have a fragment");
    let host = url.host_str().context("WPS signed thumbnail URL has no host")?.to_ascii_lowercase();
    let host_port = url.port().map(|port| format!("{host}:{port}")).unwrap_or_else(|| host.clone());
    let allowed = options.allowed_thumbnail_hosts.iter().any(|allowed| {
        let allowed = allowed.trim_start_matches('.').to_ascii_lowercase();
        if allowed.contains(':') {
            host_port == allowed
        } else {
            host == allowed || host.ends_with(&format!(".{allowed}"))
        }
    });
    ensure!(allowed, "WPS signed thumbnail URL host {host:?} is not allowlisted");
    Ok(url)
}

fn parse_properties(value: Value, group_id: i64, file_id: i64) -> Result<CloudFileProperties> {
    ensure!(
        value.get("result").and_then(Value::as_str) == Some("ok"),
        "WPS cloud properties response did not report result=ok"
    );
    let fileinfo = value.get("fileinfo").and_then(Value::as_object).context("WPS metadata response has no fileinfo object")?;
    let actual_id = fileinfo
        .get("fileid")
        .or_else(|| fileinfo.get("id"))
        .and_then(Value::as_i64)
        .context("WPS metadata fileinfo has no file id")?;
    ensure!(actual_id == file_id, "WPS metadata returned file id {actual_id}, expected {file_id}");
    let actual_group = fileinfo.get("groupid").and_then(Value::as_i64).unwrap_or(0);
    ensure!(actual_group == group_id, "WPS metadata returned group id {actual_group}, expected {group_id}");
    let fsize = fileinfo.get("fsize").and_then(Value::as_i64).unwrap_or(0);
    ensure!(fsize >= 0, "WPS metadata returned a negative file size");
    let physical_size = fileinfo.get("physical_size").and_then(Value::as_u64);
    let created_at = fileinfo.get("ctime").and_then(Value::as_i64).filter(|v| *v != 0);
    let modified_at = fileinfo.get("mtime").and_then(Value::as_i64).filter(|v| *v != 0);
    let owner = fileinfo.get("user_nickname").and_then(Value::as_str).filter(|v| !v.is_empty()).map(str::to_owned);
    let link_id = fileinfo.get("link_id").and_then(Value::as_str).filter(|v| !v.is_empty()).map(str::to_owned);
    let link_url = fileinfo.get("link_url").and_then(Value::as_str).filter(|v| !v.is_empty()).map(str::to_owned);

    let group = value.get("groupinfo").and_then(Value::as_object).map(|info| CloudGroupInfo {
        group_id: info.get("groupid").and_then(Value::as_i64).unwrap_or(group_id),
        name: info.get("name").and_then(Value::as_str).unwrap_or("").to_owned(),
        kind: info.get("type").and_then(Value::as_str).unwrap_or("").to_owned(),
        company_id: info.get("corpid").and_then(Value::as_i64).unwrap_or(0),
        created_at: info.get("ctime").and_then(Value::as_i64).filter(|v| *v != 0),
        modified_at: info.get("mtime").and_then(Value::as_i64).filter(|v| *v != 0),
    });
    let storage = value.get("file_zone").and_then(Value::as_object).map(|zone| CloudStorageZone {
        vendor: zone.get("vendor").and_then(Value::as_str).unwrap_or("").to_owned(),
        region: zone.get("region").and_then(Value::as_str).unwrap_or("").to_owned(),
        bucket: zone.get("bucket").and_then(Value::as_str).unwrap_or("").to_owned(),
    });

    let mut attributes = BTreeMap::new();
    let mut file_acl = BTreeMap::new();
    let mut user_acl = BTreeMap::new();
    parse_acl_section(&value, "file_acl", &mut file_acl, &mut attributes);
    parse_acl_section(&value, "user_acl", &mut user_acl, &mut attributes);
    for section in ["fileinfo", "groupinfo", "file_zone"] {
        if let Some(map) = value.get(section).and_then(Value::as_object) {
            for (key, item) in map {
                flatten_scalar(&format!("{section}.{key}"), item, &mut attributes);
            }
        }
    }

    Ok(CloudFileProperties {
        file_id: actual_id,
        group_id: actual_group,
        parent_id: fileinfo.get("parentid").and_then(Value::as_i64).unwrap_or(0),
        name: fileinfo.get("fname").and_then(Value::as_str).unwrap_or("").to_owned(),
        kind: fileinfo.get("ftype").and_then(Value::as_str).unwrap_or("").to_owned(),
        size: fsize as u64,
        physical_size,
        sha1: fileinfo.get("fsha").and_then(Value::as_str).unwrap_or("").to_owned(),
        version: fileinfo.get("fver").and_then(Value::as_i64).unwrap_or(0),
        created_at,
        modified_at,
        owner,
        link_id,
        link_url,
        group,
        storage,
        file_acl,
        user_acl,
        attributes,
    })
}

fn flatten_scalar(key: &str, value: &Value, out: &mut BTreeMap<String, String>) {
    match value {
        Value::Null => {}
        Value::String(text) => {
            out.insert(key.to_owned(), text.clone());
        }
        Value::Bool(flag) => {
            out.insert(key.to_owned(), flag.to_string());
        }
        Value::Number(number) => {
            out.insert(key.to_owned(), number.to_string());
        }
        _ => {}
    }
}

fn parse_acl_section(value: &Value, section: &str, acl: &mut BTreeMap<String, bool>, attributes: &mut BTreeMap<String, String>) {
    if let Some(map) = value.get(section).and_then(Value::as_object) {
        for (key, item) in map {
            if let Some(flag) = item
                .as_bool()
                .or_else(|| item.as_i64().map(|n| n != 0))
                .or_else(|| item.as_str().and_then(|value| match value.trim().to_ascii_lowercase().as_str() {
                    "1" | "true" | "yes" => Some(true),
                    "0" | "false" | "no" => Some(false),
                    _ => None,
                }))
            {
                acl.insert(key.clone(), flag);
            }
            flatten_scalar(&format!("{section}.{key}"), item, attributes);
        }
    }
}

/// Validate thumbnail bytes: supported magic, sane dimensions, bounded
/// expansion relative to `max_edge`, and non-empty body.
///
/// The returned dimensions are parsed from the image header; a service that
/// returns a malformed header, an unknown format, enormous dimensions, or an
/// image larger than `2 * max_edge` is rejected so callers can fall back.
/// This is a bounded header/geometry check, not a full image decoder or
/// integrity verification. A caller that renders the bytes must still handle
/// actual decode failure.
pub fn validate_thumbnail_bytes(bytes: &[u8], max_edge: u32) -> Result<ThumbnailInfo> {
    validate_max_edge(max_edge)?;
    ensure!(!bytes.is_empty(), "WPS cloud thumbnail is empty");
    let (format, width, height) = detect_image(bytes).context("WPS cloud thumbnail is not a supported JPEG/PNG/GIF/WebP image")?;
    ensure!(width > 0 && height > 0, "WPS cloud thumbnail has zero dimensions");
    ensure!(
        width <= MAX_THUMBNAIL_SIDE && height <= MAX_THUMBNAIL_SIDE,
        "WPS cloud thumbnail dimensions {width}x{height} exceed {MAX_THUMBNAIL_SIDE}px per side"
    );
    ensure!(
        (width as u64) * (height as u64) <= MAX_THUMBNAIL_PIXELS,
        "WPS cloud thumbnail dimensions {width}x{height} exceed {MAX_THUMBNAIL_PIXELS} pixels"
    );
    let bound = max_edge.saturating_mul(2);
    ensure!(
        width.max(height) <= bound,
        "WPS cloud thumbnail dimensions {width}x{height} exceed the requested max_edge {max_edge} (allowed up to {bound}px)"
    );
    Ok(ThumbnailInfo { format, width, height })
}

fn detect_image(bytes: &[u8]) -> Option<(ThumbnailFormat, u32, u32)> {
    if bytes.len() >= 24 && bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        if &bytes[12..16] != b"IHDR" {
            return None;
        }
        let width = u32::from_be_bytes(bytes[16..20].try_into().ok()?);
        let height = u32::from_be_bytes(bytes[20..24].try_into().ok()?);
        return Some((ThumbnailFormat::Png, width, height));
    }
    if bytes.len() >= 10 && (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) {
        let width = u16::from_le_bytes(bytes[6..8].try_into().ok()?) as u32;
        let height = u16::from_le_bytes(bytes[8..10].try_into().ok()?) as u32;
        return Some((ThumbnailFormat::Gif, width, height));
    }
    if bytes.len() >= 30 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return webp_dimensions(bytes).map(|(w, h)| (ThumbnailFormat::Webp, w, h));
    }
    if bytes.len() >= 4 && bytes[0] == 0xFF && bytes[1] == 0xD8 {
        return jpeg_dimensions(bytes).map(|(w, h)| (ThumbnailFormat::Jpeg, w, h));
    }
    None
}

fn jpeg_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    let mut i = 2usize;
    while i + 1 < bytes.len() {
        if bytes[i] != 0xFF {
            return None;
        }
        while i < bytes.len() && bytes[i] == 0xFF {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        let marker = bytes[i];
        i += 1;
        if marker == 0xD9 || marker == 0xDA {
            return None;
        }
        if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            continue;
        }
        if i + 2 > bytes.len() {
            return None;
        }
        let len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
        if len < 2 || i.checked_add(len)? > bytes.len() {
            return None;
        }
        if matches!(marker, 0xC0 | 0xC1 | 0xC2 | 0xC3 | 0xC5 | 0xC6 | 0xC7 | 0xC9 | 0xCA | 0xCB | 0xCD | 0xCE | 0xCF) {
            if len < 7 {
                return None;
            }
            let height = u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]) as u32;
            let width = u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]) as u32;
            return Some((width, height));
        }
        i += len;
    }
    None
}

fn webp_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    match &bytes[12..16] {
        b"VP8X" => {
            if bytes.len() < 30 {
                return None;
            }
            let width = 1 + u32::from_le_bytes([bytes[24], bytes[25], bytes[26], 0]);
            let height = 1 + u32::from_le_bytes([bytes[27], bytes[28], bytes[29], 0]);
            Some((width, height))
        }
        b"VP8 " => {
            if bytes.len() < 30 || bytes[23..26] != [0x9D, 0x01, 0x2A] {
                return None;
            }
            let width = u16::from_le_bytes([bytes[26], bytes[27]]) as u32 & 0x3FFF;
            let height = u16::from_le_bytes([bytes[28], bytes[29]]) as u32 & 0x3FFF;
            Some((width, height))
        }
        b"VP8L" => {
            if bytes.len() < 25 || bytes[20] != 0x2F {
                return None;
            }
            let bits = u32::from_le_bytes([bytes[21], bytes[22], bytes[23], bytes[24]]);
            let width = (bits & 0x3FFF) + 1;
            let height = ((bits >> 14) & 0x3FFF) + 1;
            Some((width, height))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;

    #[test]
    fn thumbnail_boolean_aliases_are_case_insensitive_not_whitespace_parser() {
        for value in ["true", "TRUE", "1", "yes", "On"] {
            assert_eq!(thumbnail_bool_alias(value), Some(true));
        }
        for value in ["false", "FALSE", "0", "no", "Off"] {
            assert_eq!(thumbnail_bool_alias(value), Some(false));
        }
        for value in ["", " true ", "unknown", "2", "enable"] {
            assert_eq!(thumbnail_bool_alias(value), None);
        }
    }

    fn jpeg(width: u16, height: u16) -> Vec<u8> {
        let mut b = vec![0xFF, 0xD8];
        // APP1-like segment: marker, length 16, 14 payload bytes.
        b.extend_from_slice(&[0xFF, 0xE1, 0x00, 0x10]);
        b.extend_from_slice(&[0u8; 14]);
        // SOF0: precision 8, height, width, 3 components.
        b.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x11, 0x08]);
        b.extend_from_slice(&height.to_be_bytes());
        b.extend_from_slice(&width.to_be_bytes());
        b.extend_from_slice(&[0x03, 0x01, 0x22, 0x00, 0x02, 0x11, 0x01, 0x03, 0x11, 0x01]);
        b.extend_from_slice(&[0xFF, 0xD9]);
        b
    }

    fn png(width: u32, height: u32) -> Vec<u8> {
        let mut b = b"\x89PNG\r\n\x1a\n".to_vec();
        b.extend_from_slice(&13u32.to_be_bytes());
        b.extend_from_slice(b"IHDR");
        b.extend_from_slice(&width.to_be_bytes());
        b.extend_from_slice(&height.to_be_bytes());
        b.extend_from_slice(&[8, 2, 0, 0, 0]);
        b.extend_from_slice(&[0, 0, 0, 0]);
        b
    }

    fn gif(width: u16, height: u16) -> Vec<u8> {
        let mut b = b"GIF89a".to_vec();
        b.extend_from_slice(&width.to_le_bytes());
        b.extend_from_slice(&height.to_le_bytes());
        b.extend_from_slice(&[0, 0, 0]);
        b
    }

    fn webp_vp8x(width: u32, height: u32) -> Vec<u8> {
        let mut b = b"RIFF".to_vec();
        b.extend_from_slice(&[0u8; 4]);
        b.extend_from_slice(b"WEBP");
        b.extend_from_slice(b"VP8X");
        b.extend_from_slice(&[10, 0, 0, 0]);
        b.extend_from_slice(&[0u8; 4]);
        let w = width - 1;
        let h = height - 1;
        b.extend_from_slice(&[w as u8, (w >> 8) as u8, (w >> 16) as u8]);
        b.extend_from_slice(&[h as u8, (h >> 8) as u8, (h >> 16) as u8]);
        b
    }

    #[test]
    fn image_headers_are_parsed() {
        assert_eq!(validate_thumbnail_bytes(&jpeg(256, 192), 256).unwrap(), ThumbnailInfo { format: ThumbnailFormat::Jpeg, width: 256, height: 192 });
        assert_eq!(validate_thumbnail_bytes(&jpeg(256, 192), 256).unwrap().format.mime(), "image/jpeg");
        assert_eq!(validate_thumbnail_bytes(&png(120, 80), 128).unwrap(), ThumbnailInfo { format: ThumbnailFormat::Png, width: 120, height: 80 });
        assert_eq!(validate_thumbnail_bytes(&gif(300, 200), 256).unwrap(), ThumbnailInfo { format: ThumbnailFormat::Gif, width: 300, height: 200 });
        assert_eq!(validate_thumbnail_bytes(&webp_vp8x(256, 128), 256).unwrap(), ThumbnailInfo { format: ThumbnailFormat::Webp, width: 256, height: 128 });
    }

    #[test]
    fn thumbnail_validation_rejects_bad_bytes_and_dimensions() {
        assert!(validate_thumbnail_bytes(b"not an image", 256).is_err());
        assert!(validate_thumbnail_bytes(&[], 256).is_err());
        assert!(validate_thumbnail_bytes(&jpeg(513, 256), 256).is_err(), "more than 2x max_edge must be rejected");
        assert!(validate_thumbnail_bytes(&jpeg(300, 192), 256).is_ok(), "up to 2x max_edge is tolerated");
        assert!(validate_thumbnail_bytes(&jpeg(0, 192), 256).is_err());
        assert!(validate_thumbnail_bytes(&png(5000, 10), 1024).is_err());
        assert!(validate_thumbnail_bytes(&jpeg(256, 192), 8).is_err());
        let mut truncated = jpeg(256, 192);
        truncated.truncate(8);
        assert!(validate_thumbnail_bytes(&truncated, 256).is_err());
        let mut bad_png = png(100, 100);
        bad_png[12..16].copy_from_slice(b"IDAT");
        assert!(validate_thumbnail_bytes(&bad_png, 256).is_err());
    }

    #[test]
    fn policy_parsing_and_source_order() {
        assert_eq!(ThumbnailPolicy::default(), ThumbnailPolicy::Local);
        assert_eq!(ThumbnailPolicy::parse("local").unwrap(), ThumbnailPolicy::Local);
        assert_eq!(ThumbnailPolicy::parse("CLOUD").unwrap(), ThumbnailPolicy::CloudFirst);
        assert_eq!(ThumbnailPolicy::parse("cloud_first").unwrap(), ThumbnailPolicy::CloudFirst);
        assert_eq!(ThumbnailPolicy::parse("prefer_cloud").unwrap(), ThumbnailPolicy::CloudFirst);
        assert_eq!(ThumbnailPolicy::parse("local_first").unwrap(), ThumbnailPolicy::LocalFirst);
        assert_eq!(ThumbnailPolicy::parse("prefer_local").unwrap(), ThumbnailPolicy::LocalFirst);
        assert!(ThumbnailPolicy::parse("remote").is_err());
        use ThumbnailSource::{Cloud, Local};
        assert_eq!(ThumbnailPolicy::Local.sources(true), &[Local]);
        assert_eq!(ThumbnailPolicy::CloudFirst.sources(true), &[Cloud, Local]);
        assert_eq!(ThumbnailPolicy::LocalFirst.sources(true), &[Local, Cloud]);
        assert_eq!(ThumbnailPolicy::CloudFirst.sources(false), &[Local]);
        assert_eq!(ThumbnailPolicy::LocalFirst.sources(false), &[Local]);
        assert!(!ThumbnailPolicy::Local.allows_cloud());
        assert!(ThumbnailPolicy::CloudFirst.allows_cloud());
    }

    #[test]
    fn policy_from_wps_config_precedence() {
        let cfg = Config::wps();
        assert_eq!(ThumbnailPolicy::from_config(&cfg).unwrap(), ThumbnailPolicy::Local);
        let preferred = Config::wps().with_option("cloud_thumbnail_preferred", "true");
        assert_eq!(ThumbnailPolicy::from_config(&preferred).unwrap(), ThumbnailPolicy::CloudFirst);
        let explicit = Config::wps()
            .with_option("cloud_thumbnail_preferred", "true")
            .with_option("thumbnail_policy", "local_first");
        assert_eq!(ThumbnailPolicy::from_config(&explicit).unwrap(), ThumbnailPolicy::LocalFirst);
        let invalid = Config::wps().with_option("thumbnail_policy", "sometimes");
        assert!(ThumbnailPolicy::from_config(&invalid).is_err());
        let invalid_bool = Config::wps().with_option("cloud_thumbnail_preferred", "maybe");
        assert!(ThumbnailPolicy::from_config(&invalid_bool).is_err());
    }

    #[test]
    fn signed_url_allowlist_and_scheme() {
        let opts = CloudMediaOptions::default();
        assert!(validate_signed_thumbnail_url("https://hwc-bj.ag.kdocs.cn/api/thumbnail/x", &opts).is_ok());
        assert!(validate_signed_thumbnail_url("https://ksc-bj.ag.kdocs.cn/api/thumbnail/x?Signature=a", &opts).is_ok());
        assert!(validate_signed_thumbnail_url("https://cdn.wps.cn/x", &opts).is_ok());
        assert!(validate_signed_thumbnail_url("http://hwc-bj.ag.kdocs.cn/x", &opts).is_err());
        assert!(validate_signed_thumbnail_url("https://evil.example/x", &opts).is_err());
        assert!(validate_signed_thumbnail_url("https://kdocs.cn.evil.example/x", &opts).is_err());
        assert!(validate_signed_thumbnail_url("https://user:pass@hwc-bj.ag.kdocs.cn/x", &opts).is_err());
        assert!(validate_signed_thumbnail_url("https://cdn.wps.cn/x#frag", &opts).is_err());
        let test_opts = CloudMediaOptions::default().with_extra_thumbnail_host("127.0.0.1").allow_http_for_tests();
        assert!(validate_signed_thumbnail_url("http://127.0.0.1:8080/signed/thumb.jpg", &test_opts).is_ok());
    }

    #[test]
    fn metadata_is_typed_and_flattened() {
        let value = serde_json::json!({
            "result": "ok",
            "fileinfo": {
                "fileid": 512339766031i64, "groupid": 2522670793i64, "parentid": 0,
                "fname": "IMG_6283.JPG", "fsize": 2315841i64, "physical_size": 2315841i64,
                "fsha": "8e15ea6a9694527ccbe024a3338b09636a094f9f", "ftype": "file",
                "fver": 1, "ctime": 1776329719i64, "mtime": 1776329719i64,
                "user_nickname": "王美丽", "link_id": "cobTrFLxvCaJ", "link_url": "https://www.kdocs.cn/l/cobTrFLxvCaJ"
            },
            "groupinfo": {"groupid": 2522670793i64, "name": "我的企业文档", "type": "corpspecial", "ctime": 1745816112i64, "mtime": 1745816112i64, "corpid": 619603640i64},
            "file_zone": {"bucket": "wps-file", "region": "beijing", "vendor": "obscn"},
            "file_acl": {"modify": "1", "download": 1, "print": 0},
            "user_acl": {"read": 1, "download": 1, "secret": 0}
        });
        let props = parse_properties(value, 2522670793, 512339766031).unwrap();
        assert_eq!(props.name, "IMG_6283.JPG");
        assert_eq!(props.size, 2315841);
        assert_eq!(props.owner.as_deref(), Some("王美丽"));
        assert_eq!(props.group.as_ref().unwrap().name, "我的企业文档");
        assert_eq!(props.storage.as_ref().unwrap().vendor, "obscn");
        assert_eq!(props.file_acl.get("download"), Some(&true));
        assert_eq!(props.file_acl.get("print"), Some(&false));
        assert_eq!(props.user_acl.get("read"), Some(&true));
        assert_eq!(props.attribute("file_acl.download"), Some("1"));
        assert_eq!(props.attribute("fileinfo.link_id"), Some("cobTrFLxvCaJ"));
        assert_eq!(props.attribute("file_zone.bucket"), Some("wps-file"));
        assert_eq!(props.attribute("groupinfo.name"), Some("我的企业文档"));
        assert!(parse_properties(serde_json::json!({"result":"ok","fileinfo":{"fileid":1,"groupid":2}}), 9, 1).is_err());
    }
}
