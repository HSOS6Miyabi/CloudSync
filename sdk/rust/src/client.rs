//! Cookie-authenticated WPS cloud-drive client used by the WPS sync engine.
//!
//! This speaks the same private endpoints as the desktop client and the
//! OpenList WPS driver: account renewal uses `grant_token` on
//! `account.wps.cn`; directory/transfer APIs use `drive.wps.cn`. Tokens are
//! carried only in Cookie headers. Refreshed cookies are written to a
//! user-private state file so that automatic rotation survives agent restart.

use super::cookie::{self, advertised_ttl_secs};
use crate::auth::nwafu::{self, NwafuLoginRequest};
use crate::auth::wps_email::{self, WpsEmailLoginRequest};
use crate::config::WpsConfig;
use crate::model::{valid_path, Entry};
use crate::transform::{Transform, TransformConfig};
use anyhow::{anyhow, bail, ensure, Context, Result};
use reqwest::blocking::Client;
use reqwest::header::{ACCEPT, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, COOKIE, ORIGIN, RANGE, REFERER, SET_COOKIE, USER_AGENT};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Digest;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

fn publish_history_copy(output: &Path, data: &[u8]) -> Result<()> {
    let parent=output.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or_else(||Path::new("."));
    fs::create_dir_all(parent)?;
    let mut staged=tempfile::NamedTempFile::new_in(parent).context("create historical copy staging file")?;
    staged.write_all(data)?;
    staged.as_file().sync_all()?;
    staged.persist_noclobber(output).map_err(|e|e.error).context("save a new historical copy without replacing an existing file")?;
    Ok(())
}
#[cfg(test)]
#[test]
fn historical_copy_never_replaces_a_concurrent_file() {
    let temp=tempfile::tempdir().unwrap();
    let target=temp.path().join("history.txt");
    publish_history_copy(&target,b"old-version").unwrap();
    assert!(publish_history_copy(&target,b"new-version").is_err());
    assert_eq!(fs::read(&target).unwrap(),b"old-version");
}
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

/// Best-effort local transfer display callback. Totals refer to stored object
/// bytes, not plaintext when transforms are enabled. Read progress is transport
/// input, not a successful remote commit; callers settle the final state only
/// after the usual verified operation completes.
pub type TransferProgress=Arc<dyn Fn(u64,u64)+Send+Sync>;
struct ProgressReader{
    file:File,total:u64,completed:u64,callback:Option<TransferProgress>,last:Instant,
}
impl ProgressReader{
    fn new(file:File,total:u64,callback:Option<&TransferProgress>)->Self{
        Self{file,total,completed:0,callback:callback.cloned(),last:Instant::now()}
    }
}
impl Read for ProgressReader{
    fn read(&mut self,buffer:&mut[u8])->std::io::Result<usize>{
        let n=self.file.read(buffer)?;
        self.completed=self.completed.saturating_add(n as u64);
        if n>0&&(self.completed>=self.total||self.last.elapsed()>=Duration::from_millis(250)){
            if let Some(cb)=&self.callback{cb(self.completed.min(self.total),self.total);}
            self.last=Instant::now();
        }
        Ok(n)
    }
}

const DEFAULT_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const DEFAULT_DRIVE: &str = "https://drive.wps.cn";
const DEFAULT_ACCOUNT: &str = "https://account.wps.cn";
const DEFAULT_PLUS: &str = "https://365.kdocs.cn";
const DEFAULT_RETRY: Duration = Duration::from_secs(30);
const MAX_RETRY: Duration = Duration::from_secs(15 * 60);
const DEFAULT_RENEWAL: Duration = Duration::from_secs(9 * 3600);
const MIN_RENEWAL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: u16,
    pub result: String,
    pub message: String,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.message.is_empty() {
            write!(f, "WPS API error {} (HTTP {})", self.result, self.status)
        } else {
            write!(f, "WPS API error {}: {} (HTTP {})", self.result, self.message, self.status)
        }
    }
}

impl std::error::Error for ApiError {}

fn is_auth_error(error: &anyhow::Error) -> bool {
    error.downcast_ref::<ApiError>().is_some_and(|e| {
        matches!(
            e.result.as_str(),
            "TokenInvalid" | "InvalidWpssid" | "PopTokenInvalid" | "userNotLogin" | "SessionIDNotExist" | "InvalidGrant" | "TokenExpired"
        ) || e.status == 401
    })
}

fn json_i64(value: &Value) -> Option<i64> {
    value.as_i64().or_else(|| value.as_str()?.parse().ok())
}
fn json_u64(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| value.as_str()?.parse().ok())
}

fn json_string(value: &Value) -> String {
    value.as_str().map(str::to_owned).unwrap_or_default()
}

/// Account identity returned by `/api/v3/islogin`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LoginInfo {
    #[serde(default)]
    pub result: String,
    #[serde(default)]
    pub companyid: i64,
    #[serde(default)]
    pub userid: i64,
    #[serde(default)]
    pub account_num: i64,
    #[serde(default)]
    pub is_company_account: bool,
    #[serde(default)]
    pub is_plus: bool,
    #[serde(default)]
    pub loginmode: String,
}

/// One top-level WPS space that can be synchronized.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WpsSpace {
    /// `team`, `private`, or `personal`.
    pub kind: String,
    pub group_id: i64,
    #[serde(default)]
    pub company_id: i64,
    pub name: String,
    /// Zero denotes the group root. Selected subfolders use their file id.
    #[serde(default)]
    pub root_folder_id: i64,
}

/// Raw, terminal directory observation. This is deliberately NOT an
/// absence proof: pagination supplies no authenticated whole-tree generation
/// or atomic parent-version lock. Keep use internal until that is established.
#[derive(Debug)]
pub(crate) struct StrictDirectoryObservation {
    pub(crate) group_id:i64,
    pub(crate) parent_id:i64,
    pub(crate) files:Vec<WpsFile>,
}
struct StrictDirectoryCollector {
    group:i64,parent:i64,expected:i64,pages:usize,terminal:bool,failed:bool,
    ids:BTreeSet<i64>,files:Vec<WpsFile>,
}
impl StrictDirectoryCollector {
    fn new(group:i64,parent:i64)->Result<Self> {
        ensure!(group>0&&parent>=0,"invalid WPS observation scope");
        Ok(Self{group,parent,expected:0,pages:0,terminal:false,failed:false,ids:BTreeSet::new(),files:Vec::new()})
    }
    fn ingest(&mut self,offset:i64,raw:&Value)->Result<Option<i64>>{
        let result=self.ingest_inner(offset,raw);
        if result.is_err(){self.failed=true}
        result
    }
    fn ingest_inner(&mut self,offset:i64,raw:&Value)->Result<Option<i64>>{
        ensure!(!self.failed&&!self.terminal&&offset==self.expected&&self.pages<500,"unproven WPS observation page sequence");
        let next=raw.get("next_offset").and_then(json_i64).context("WPS observation missing terminal evidence")?;
        let files=raw.get("files").and_then(Value::as_array).context("WPS observation missing files array")?;
        ensure!(!files.is_empty()||next<0,"WPS observation empty nonterminal page");
        for value in files {
            // Do not infer missing group, parent, type, size, version or live
            // state from defaults in the general WpsFile representation.
            let group=value.get("groupid").and_then(json_i64).context("WPS observation missing group")?;
            let parent=value.get("parentid").and_then(json_i64).context("WPS observation missing parent")?;
            ensure!(group==self.group&&parent==self.parent,"WPS observation wrong directory scope");
            ensure!(value.get("deleted").and_then(Value::as_bool)==Some(false),"WPS observation unproven live state");
            let file:WpsFile=serde_json::from_value(value.clone())?;
            ensure!(file.id>0&&!file.fname.is_empty()&&!file.deleted&&self.ids.insert(file.id),"WPS observation invalid or duplicate identity");
            ensure!(matches!(file.ftype.as_str(),"folder"|"file")&&value.get("fsize").and_then(json_i64).is_some()&&file.fsize>=0,"WPS observation unproven representation or stored size");
            ensure!(value.get("fver").and_then(json_i64).is_some()&&file.fver>=0&&(file.ftype=="folder"||file.fver>0),"WPS observation unproven version");
            self.files.push(file);
        }
        self.pages+=1;
        if next<0 {self.terminal=true;Ok(None)}
        else{
            ensure!(next>offset&&self.pages<500,"WPS observation nonadvancing or bounded partial listing");
            self.expected=next;Ok(Some(next))
        }
    }
    fn finish(self)->Result<StrictDirectoryObservation>{
        ensure!(!self.failed&&self.terminal,"WPS observation not terminal");
        Ok(StrictDirectoryObservation{group_id:self.group,parent_id:self.parent,files:self.files})
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WpsFile {
    #[serde(default, alias = "fileid")]
    pub id: i64,
    #[serde(default)]
    pub groupid: i64,
    #[serde(default)]
    pub parentid: i64,
    #[serde(default)]
    pub fname: String,
    #[serde(default)]
    pub fsize: i64,
    #[serde(default)]
    pub ftype: String,
    #[serde(default)]
    pub ctime: i64,
    #[serde(default)]
    pub mtime: i64,
    #[serde(default)]
    pub fver: i64,
    #[serde(default)]
    pub fsha: String,
    #[serde(default)]
    pub deleted: bool,
}

/// Entry returned by the native WPS file-history API. The `id` field is the
/// history revision identifier used by detail/download/recover calls (the
/// current version is represented by id 0), while `fileid` is the file's
/// stable object id. Older version entries carry a non-zero history id.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WpsHistoryEntry {
    #[serde(default, alias = "Id")]
    pub id: i64,
    #[serde(default, alias = "FileId")]
    pub fileid: i64,
    #[serde(default, alias = "GroupId")]
    pub groupid: i64,
    #[serde(default, alias = "ParentId")]
    pub parentid: i64,
    #[serde(default, alias = "Name")]
    pub fname: String,
    #[serde(default, alias = "Size")]
    pub fsize: i64,
    #[serde(default, alias = "MTime")]
    pub mtime: i64,
    #[serde(default, alias = "CTime")]
    pub ctime: i64,
    #[serde(default, alias = "Version")]
    pub fver: i64,
    #[serde(default, alias = "HexSha1")]
    pub fsha: String,
    #[serde(default)]
    pub devicename: String,
    #[serde(default)]
    pub reason: i64,
    #[serde(default)]
    pub deleted: bool,
}

impl WpsFile {
    pub fn is_folder(&self) -> bool {
        self.ftype.eq_ignore_ascii_case("folder")
    }
}

// The metadata endpoint uses several field spellings also supported by
// our Java SDK. Normalize only known spellings; contradictory identity
// or type evidence must never be used to select a synchronization root.
fn decode_wps_metadata(value: Value, requested_id: i64) -> Result<(WpsFile, bool)> {
    let direct = value.get("fileinfo").filter(|v| !v.is_null());
    let data = value.get("data").filter(|v| !v.is_null()).map(|v| v.get("fileinfo").unwrap_or(v));
    ensure!(direct.zip(data).is_none_or(|(one, other)| one == other), "conflicting WPS metadata wrappers");
    let body = direct.or(data).unwrap_or(&value);
    let mut fields = body.as_object().context("invalid WPS metadata object")?.clone();
    for (canonical, aliases) in [
        ("id", &["Id", "fileid", "fileId", "FileId", "file_id"][..]),
        ("groupid", &["groupId", "GroupId", "group_id"][..]),
        ("parentid", &["parentId", "ParentId", "parent_id"][..]),
        ("fsize", &["size", "Size"][..]),
        ("ctime", &["CTime", "created_at"][..]),
        ("mtime", &["MTime", "modified_at"][..]),
        ("fver", &["version", "Version"][..]),
    ] {
        let mut observed = None;
        for key in std::iter::once(canonical).chain(aliases.iter().copied()) {
            if let Some(value) = fields.remove(key).filter(|v| !v.is_null()) {
                let n = json_i64(&value).context("invalid WPS metadata number")?;
                ensure!(observed.is_none_or(|old| old == n), "conflicting WPS metadata numbers");
                observed = Some(n);
            }
        }
        if let Some(n) = observed {
            fields.insert(canonical.into(), json!(n));
        }
    }
    for (canonical, aliases) in [
        ("ftype", &["filetype", "type", "Type"][..]),
        ("fname", &["name", "Name", "file_name"][..]),
        ("fsha", &["sha1", "hex_sha1", "HexSha1", "file_sha1"][..]),
    ] {
        let mut observed: Option<String> = None;
        for key in std::iter::once(canonical).chain(aliases.iter().copied()) {
            if let Some(value) = fields.remove(key).filter(|v| !v.is_null()) {
                let s = value.as_str().context("invalid WPS metadata text")?;
                let s = if canonical == "ftype" { s.trim().to_ascii_lowercase() } else { s.to_owned() };
                if s.is_empty() { continue; }
                ensure!(observed.as_ref().is_none_or(|old| old == &s), "conflicting WPS metadata text");
                observed = Some(s);
            }
        }
        if let Some(s) = observed {
            fields.insert(canonical.into(), json!(s));
        }
    }
    if let Some(deleted) = fields.remove("Deleted") {
        ensure!(fields.get("deleted").is_none_or(|old| old == &deleted), "conflicting WPS metadata deletion status");
        fields.insert("deleted".into(), deleted);
    }
    let parent_known = fields.contains_key("parentid");
    let parsed: WpsFile = serde_json::from_value(Value::Object(fields)).context("decode WPS file metadata")?;
    if requested_id<=0||parsed.id!=requested_id{return Err(FolderResolutionError::InvalidIdentity.into())}
    Ok((parsed, parent_known))
}

/// Stable, non-secret classification for selected-folder startup diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderResolutionError {
    InvalidMetadata, InvalidIdentity, DifferentGroup, NotFolder, TypeUnconfirmed, ParentMissing,
}
impl std::fmt::Display for FolderResolutionError {
    fn fmt(&self, f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
        f.write_str(match self {
            Self::InvalidMetadata=>"WPS metadata is invalid or inconsistent",
            Self::InvalidIdentity=>"WPS selected folder metadata is invalid",
            Self::DifferentGroup=>"WPS selected folder belongs to a different group",
            Self::NotFolder=>"WPS selection is not a folder",
            Self::TypeUnconfirmed=>"WPS selected folder could not be confirmed by its parent listing",
            Self::ParentMissing=>"WPS metadata omitted folder type and parent",
        })
    }
}
impl std::error::Error for FolderResolutionError {}

fn folder_metadata_group(file: &WpsFile, group_id: i64, file_id: i64) -> Result<i64> {
    if file_id<=0||file.id!=file_id||file.deleted{return Err(FolderResolutionError::InvalidIdentity.into())}
    let actual_group = if file.groupid != 0 { file.groupid } else { group_id };
    if actual_group<=0||(group_id!=0&&actual_group!=group_id){return Err(FolderResolutionError::DifferentGroup.into())}
    if !file.ftype.is_empty()&&!file.is_folder(){return Err(FolderResolutionError::NotFolder.into())}
    Ok(actual_group)
}

fn folder_from_metadata(file: WpsFile, group_id: i64, file_id: i64, listed: Option<WpsFile>) -> Result<WpsSpace> {
    let actual_group = folder_metadata_group(&file, group_id, file_id)?;
    let name = if file.is_folder() {
        file.fname
    } else {
        let listed=listed.ok_or(FolderResolutionError::TypeUnconfirmed)?;
        if !(listed.id==file_id&&listed.groupid==actual_group&&listed.parentid==file.parentid&&!listed.deleted&&listed.is_folder()){
            return Err(FolderResolutionError::TypeUnconfirmed.into());
        }
        listed.fname
    };
    Ok(WpsSpace { kind: "folder".into(), group_id: actual_group, company_id: 0, name, root_folder_id: file_id })
}

#[derive(Debug)]
pub struct Download {
    /// Temporary file holding the logical (decrypted/decompressed) content.
    pub file: tempfile::NamedTempFile,
    /// Logical plaintext length (same as the stored object when transforms are off).
    pub size: u64,
    /// BLAKE3 of the logical plaintext.
    pub hash: String,
    /// SHA-1 of the logical plaintext.
    pub sha1: String,
    /// Size of the object actually stored in WPS (ciphertext when transforms are on).
    pub stored_size: u64,
    /// SHA-1 used by WPS for the stored object (ciphertext when transforms are on).
    pub stored_sha1: String,
}

/// Result of an upload that may pass through the transparent transform
/// pipeline. [`Self::stored_size`] / [`Self::stored_sha1`] describe what WPS
/// persisted (ciphertext and/or gzip when transforms are enabled), which is
/// what remote listings and baseline reconciliation must compare against.
#[derive(Debug)]
pub struct UploadOutcome {
    pub file: Option<WpsFile>,
    pub stored_size: u64,
    /// SHA-1 of the stored object; empty when transforms are off and the
    /// caller already knows the plaintext SHA-1 (avoids an extra hash pass).
    pub stored_sha1: String,
}

/// Identity embedded in a Windows Cloud Filter placeholder for a WPS file.
///
/// WPS has no CloudSync content hash of its own. A placeholder therefore
/// carries the remote revision fields needed to recognize the version it
/// represents. `hash()` is a synthetic BLAKE3 digest over those fields; it is
/// deliberately *not* the BLAKE3 of the file contents, so a clean placeholder
/// can be scanned without hydrating it. `Entry::hash == hash()` only for the
/// version described by this identity; a dirty placeholder is hashed normally.
///
/// The path is not part of the synthetic digest. A rename or move of the same
/// remote version therefore keeps the same local content identity and can be
/// re-identified without replacing or hydrating the file.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WpsIdentity {
    pub provider: String,
    pub group_id: i64,
    pub file_id: i64,
    pub fver: i64,
    pub size: u64,
    pub remote_mtime: i64,
    pub fsha: String,
    pub path: String,
}

impl WpsIdentity {
    pub const PROVIDER: &'static str = "CloudSync.Wps";

    pub fn new(path: &str, group_id: i64, file_id: i64, fver: i64, size: u64, remote_mtime: i64, fsha: &str) -> Self {
        Self {
            provider: Self::PROVIDER.to_owned(),
            group_id,
            file_id,
            fver,
            size,
            remote_mtime,
            fsha: fsha.to_owned(),
            path: path.to_owned(),
        }
    }

    /// Deterministic 64-hex synthetic content identity derived only from the
    /// remote revision fields. Length-prefixing the SHA-1 avoids ambiguity.
    pub fn synthetic_hash(group_id: i64, file_id: i64, fver: i64, size: u64, fsha: &str) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"CloudSync.Wps.Placeholder\0");
        hasher.update(&group_id.to_le_bytes());
        hasher.update(&file_id.to_le_bytes());
        hasher.update(&fver.to_le_bytes());
        hasher.update(&size.to_le_bytes());
        hasher.update(&(fsha.len() as u64).to_le_bytes());
        hasher.update(fsha.as_bytes());
        hasher.finalize().to_hex().to_string()
    }

    pub fn hash(&self) -> String {
        Self::synthetic_hash(self.group_id, self.file_id, self.fver, self.size, &self.fsha)
    }

    /// WPS timestamps are seconds; `Entry::modified` carries nanoseconds.
    pub fn modified_nanos(&self) -> u64 {
        (self.remote_mtime.max(0) as u64).saturating_mul(1_000_000_000)
    }

    /// The synthetic local entry used by the WPS baseline while this clean
    /// placeholder is in sync.
    pub fn entry(&self) -> Entry {
        Entry {
            kind: "file".into(),
            hash: self.hash(),
            size: self.size,
            modified: self.modified_nanos(),
            ..Entry::default()
        }
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(self.provider == Self::PROVIDER, "invalid WPS placeholder provider");
        ensure!(self.group_id > 0 && self.file_id > 0, "invalid WPS placeholder file identity");
        ensure!(self.fver >= 0 && (0..=4_000_000_000).contains(&self.remote_mtime), "invalid WPS placeholder revision");
        ensure!(self.size <= i64::MAX as u64, "invalid WPS placeholder size");
        ensure!(self.fsha.len() <= 512 && !self.fsha.bytes().any(|b| b.is_ascii_control()), "invalid WPS placeholder checksum");
        ensure!(valid_path(&self.path), "invalid WPS placeholder path");
        Ok(())
    }

    pub fn parsed(bytes: &[u8]) -> Result<Self> {
        let identity: Self = serde_json::from_slice(bytes).context("decode WPS placeholder identity")?;
        identity.validate()?;
        Ok(identity)
    }

    /// Compare the remote object/version fields, ignoring path and mtime.
    /// Used only to validate an old identity before updating/re-identifying.
    pub fn same_version(&self, other: &Self) -> bool {
        self.group_id == other.group_id
            && self.file_id == other.file_id
            && self.fver == other.fver
            && self.size == other.size
            && self.fsha == other.fsha
    }

    pub fn same_object(&self, other: &Self) -> bool {
        self.group_id == other.group_id && self.file_id == other.file_id
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SessionFile {
    source_hash: String,
    cookie: String,
}

#[derive(Debug, Deserialize, Default)]
struct TicketRequest {
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default, rename = "formData")]
    form_data: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize, Default)]
struct TicketResponse {
    #[serde(default)]
    expect_code: Vec<u16>,
    #[serde(default)]
    args_etag: String,
    #[serde(default)]
    args_key: String,
}

#[derive(Debug, Deserialize, Default)]
struct UploadTicket {
    #[serde(default)]
    method: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    store: String,
    #[serde(default)]
    request: TicketRequest,
    #[serde(default)]
    response: TicketResponse,
}

pub struct WpsClient {
    http: Client,
    drive_base: String,
    account_base: String,
    plus_base: String,
    user_agent: String,
    cookie: Mutex<String>,
    source_hash: String,
    state_path: Option<PathBuf>,
    next_refresh: Mutex<SystemTime>,
    retry_delay: Mutex<Duration>,
    refresh_lock: Mutex<()>,
    failures: AtomicU32,
    nwafu: Option<NwafuLoginRequest>,
    /// Native WPS email/password login (browser helper). Preferred over NWAFU
    /// credentials when both are configured; an explicit cookie still wins.
    wps_email: Option<WpsEmailLoginRequest>,
    transform: Option<Transform>,
    /// True when a fresh credential login (NWAFU or email/password) was just
    /// performed, so callers do not immediately spend another login on a
    /// proactive grant refresh.
    just_logged_in: AtomicBool,
    /// True when `ensure_fresh` already attempted a renewal (and, in NWAFU /
    /// email mode, a full re-login) before the current request.
    last_refresh_failed: AtomicBool,
    /// Completion counter for renewal/login attempts. Concurrent callers
    /// capture it before waiting on `refresh_lock`; a changed value after
    /// acquiring the lock means another thread already attempted the refresh,
    /// so no duplicate `grant_token` / helper login is performed.
    refresh_serial: AtomicU64,
}

impl WpsClient {
    /// Build a client from any [`WpsConfig`], e.g. the SDK's own [`crate::Config`]
    /// or a host application's configuration type.
    ///
    /// `state_dir` enables persistent session rotation in
    /// `state_dir/wps-session.json`; pass `None` to keep the rotated cookie in
    /// memory only.
    pub fn from_config<C: WpsConfig + ?Sized>(config: &C, state_dir: Option<&Path>) -> Result<Self> {
        ensure!(config.backend() == "wps", "WPS client requires backend 'wps'");
        let AuthSources { configured_cookie, wps_email, nwafu } = resolve_auth_sources(config)?;
        let drive_base = config.option("drive_base").filter(|v| !v.trim().is_empty()).map(str::to_owned).unwrap_or_else(|| DEFAULT_DRIVE.into());
        let account_base = config.option("account_base").filter(|v| !v.trim().is_empty()).map(str::to_owned).unwrap_or_else(|| DEFAULT_ACCOUNT.into());
        let plus_base = config.option("plus_base").filter(|v| !v.trim().is_empty()).map(str::to_owned).unwrap_or_else(|| DEFAULT_PLUS.into());
        for (name, base) in [("drive_base", &drive_base), ("account_base", &account_base), ("plus_base", &plus_base)] {
            let url = reqwest::Url::parse(base).with_context(|| format!("invalid WPS option {name}"))?;
            ensure!(matches!(url.scheme(), "http" | "https") && url.host_str().is_some() && url.username().is_empty() && url.password().is_none(), "invalid WPS option {name}");
        }
        let state_path = state_dir.map(|dir| dir.join("wps-session.json"));
        // Cookie mode keys the rotated session by the configured cookie.
        // Credential-only mode has no stable seed cookie (every login mints a
        // new one), so key it by the email address (or NWAFU username) + the
        // account base. This lets subsequent processes reuse wps-session.json
        // instead of performing another password login (which can also trip
        // WPS risk controls or the campus account-freeze limit).
        let source_material = match &configured_cookie {
            Some(cookie) => cookie.clone(),
            None => match &wps_email {
                Some(request) => wps_email::session_source(&request.email, &account_base),
                None => format!(
                    "nwafu-login-v1:{}:{}",
                    nwafu.as_ref().context("WPS cookie, wps_email, or NWAFU credentials are required")?.username,
                    account_base.trim_end_matches('/')
                ),
            },
        };
        let source_hash = blake3::hash(source_material.as_bytes()).to_hex().to_string();
        let mut active_cookie = configured_cookie.clone().unwrap_or_default();
        let mut fresh_login = false;
        if let Some(path) = &state_path {
            if let Ok(bytes) = fs::read(path) {
                if let Ok(session) = serde_json::from_slice::<SessionFile>(&bytes) {
                    if session.source_hash == source_hash && !session.cookie.trim().is_empty() {
                        active_cookie = session.cookie;
                    }
                }
            }
        }
        if active_cookie.trim().is_empty() {
            if let Some(request) = &wps_email {
                active_cookie = wps_email::login(request).context("initial WPS native email/password login failed")?.cookie;
                fresh_login = true;
            } else {
                let request = nwafu.as_ref().context(
                    "WPS storage requires credentials.cookie (environment variable name), options.cookie, wps_email/wps_password, or NWAFU credentials",
                )?;
                active_cookie = nwafu::login(request).context("initial NWAFU direct login failed")?.cookie;
                fresh_login = true;
            }
        }
        let next_refresh = SystemTime::now() + ttl_or_default(&active_cookie);
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(300))
            .user_agent(DEFAULT_UA)
            .build()
            .context("build WPS HTTP client")?;
        let transform = resolve_transform(config).context("initialize WPS transparent transform pipeline")?;
        let client = Self {
            http,
            drive_base: drive_base.trim_end_matches('/').to_owned(),
            account_base: account_base.trim_end_matches('/').to_owned(),
            plus_base: plus_base.trim_end_matches('/').to_owned(),
            user_agent: DEFAULT_UA.into(),
            cookie: Mutex::new(active_cookie),
            source_hash,
            state_path,
            next_refresh: Mutex::new(next_refresh),
            retry_delay: Mutex::new(DEFAULT_RETRY),
            refresh_lock: Mutex::new(()),
            failures: AtomicU32::new(0),
            nwafu,
            wps_email,
            transform,
            just_logged_in: AtomicBool::new(fresh_login),
            last_refresh_failed: AtomicBool::new(false),
            refresh_serial: AtomicU64::new(0),
        };
        if fresh_login {
            client.save_session(&client.cookie_header())?;
        }
        Ok(client)
    }

    /// Whether transparent compression and/or encryption is active for this
    /// client (configured through `transform_*` options).
    pub fn transform_active(&self) -> bool {
        self.transform.is_some()
    }

    /// Non-secret fingerprint of the active transparent transform settings.
    pub fn transform_fingerprint(&self) -> Option<String> {
        self.transform.as_ref().map(|transform| transform.config().fingerprint())
    }

    /// Configured WPS drive API base, used by `cloud_media` endpoints.
    pub(crate) fn drive_endpoint(&self) -> &str {
        &self.drive_base
    }

    /// WPS client User-Agent, reused for signed thumbnail requests.
    pub(crate) fn media_user_agent(&self) -> &str {
        &self.user_agent
    }

    pub fn cookie_header(&self) -> String {
        self.cookie.lock().map(|v| v.clone()).unwrap_or_default()
    }

    fn set_cookie(&self, value: String) {
        if let Ok(mut guard) = self.cookie.lock() {
            *guard = value;
        }
    }

    fn save_session(&self, cookie: &str) -> Result<()> {
        let Some(path) = &self.state_path else { return Ok(()) };
        let dir = path.parent().context("WPS session path has no parent")?;
        fs::create_dir_all(dir)?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        serde_json::to_writer(&mut tmp, &SessionFile { source_hash: self.source_hash.clone(), cookie: cookie.to_owned() })?;
        tmp.write_all(b"\n")?;
        tmp.as_file().sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600));
        }
        tmp.persist(path).map_err(|e| anyhow!("persist WPS session: {}", e.error))?;
        Ok(())
    }

    pub(crate) fn ensure_fresh(&self) -> Result<()> {
        // Capture the attempt generation before checking the deadline: if
        // another thread completes a refresh between these two reads, either
        // the deadline is now in the future (skip) or the generation differs
        // inside refresh_session_observed (skip).
        let observed = self.refresh_serial.load(Ordering::Acquire);
        let due = self.next_refresh.lock().map(|t| *t <= SystemTime::now()).unwrap_or(false);
        if !due {
            return Ok(());
        }
        match self.refresh_session_observed(observed) {
            Ok(()) => Ok(()),
            Err(error) => {
                let failures = self.failures.fetch_add(1, Ordering::Relaxed) + 1;
                let mut delay = self.retry_delay.lock().map(|v| *v).unwrap_or(DEFAULT_RETRY);
                delay = (delay * 2).min(MAX_RETRY);
                if let Ok(mut guard) = self.retry_delay.lock() {
                    *guard = delay;
                }
                if let Ok(mut guard) = self.next_refresh.lock() {
                    *guard = SystemTime::now() + delay;
                }
                if self.nwafu.is_some() || self.wps_email.is_some() {
                    self.last_refresh_failed.store(true, Ordering::Relaxed);
                }
                eprintln!("WPS session renewal failed (attempt {failures}); keeping existing cookie and retrying later: {error:#}");
                Ok(())
            }
        }
    }

    /// Renew the cookie jar with the native `refresh_token` grant. Applies
    /// cookies only after HTTP success and JSON `result == "ok"`.
    pub fn refresh_session(&self) -> Result<()> {
        let observed = self.refresh_serial.load(Ordering::Acquire);
        self.refresh_session_observed(observed)
    }

    /// Perform one refresh attempt unless another thread already completed
    /// one since `observed` was captured. `ensure_fresh` passes the generation
    /// observed before its due check, so N threads that observed an expired
    /// session at the same time produce one grant/helper login, not N.
    fn refresh_session_observed(&self, observed: u64) -> Result<()> {
        // Cloud Filter callbacks and the synchronization thread share one
        // client. Serialize renewals so a rotated refresh token/cookie jar is
        // never applied concurrently and so stale waiters can skip after the
        // winner updates the cookie generation.
        let _refresh = self.refresh_lock.lock().map_err(|_| anyhow!("WPS refresh lock is poisoned"))?;
        if self.refresh_serial.load(Ordering::Acquire) != observed {
            return Ok(());
        }
        let result = self.refresh_session_locked();
        // Count completed attempts (success or failure): concurrent callers
        // that started before this attempt skip; a later caller starts a new
        // attempt. This also avoids N sequential helper logins after a failure.
        self.refresh_serial.fetch_add(1, Ordering::AcqRel);
        result
    }

    fn refresh_session_locked(&self) -> Result<()> {
        match self.refresh_session_grant_locked() {
            Ok(()) => {
                self.just_logged_in.store(false, Ordering::Relaxed);
                self.last_refresh_failed.store(false, Ordering::Relaxed);
                Ok(())
            }
            Err(grant_error) => {
                // Native email/password login is preferred when configured;
                // otherwise fall back to the pure-HTTP NWAFU flow. One failed
                // renewal triggers exactly one full login attempt.
                let cookie = if let Some(request) = &self.wps_email {
                    wps_email::login(request)
                        .with_context(|| format!("WPS automatic email/password re-login after WPS renewal failure ({grant_error:#})"))?
                        .cookie
                } else if let Some(request) = &self.nwafu {
                    nwafu::login(request).context("NWAFU automatic re-login after WPS renewal failure")?.cookie
                } else {
                    return Err(grant_error);
                };
                let ttl = ttl_or_default(&cookie);
                self.set_cookie(cookie.clone());
                self.save_session(&cookie)?;
                if let Ok(mut guard) = self.next_refresh.lock() { *guard = SystemTime::now() + ttl; }
                if let Ok(mut guard) = self.retry_delay.lock() { *guard = DEFAULT_RETRY; }
                self.failures.store(0, Ordering::Relaxed);
                self.just_logged_in.store(true, Ordering::Relaxed);
                self.last_refresh_failed.store(false, Ordering::Relaxed);
                Ok(())
            }
        }
    }

    fn refresh_session_grant_locked(&self) -> Result<()> {
        let current = self.cookie_header();
        let url = format!("{}/passport/secure/api/grant_token", self.account_base);
        let response = self
            .http
            .post(&url)
            .header(COOKIE, &current)
            .header(ACCEPT, "application/json")
            .header(CONTENT_TYPE, "application/json")
            .header(ORIGIN, "https://365.kdocs.cn")
            .header(REFERER, "https://365.kdocs.cn/")
            .header(USER_AGENT, &self.user_agent)
            .timeout(Duration::from_secs(15))
            .body(r#"{"grant_type":"refresh_token"}"#)
            .send()
            .context("request WPS session renewal")?;
        let status = response.status().as_u16();
        let set_cookies: Vec<String> = response
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok().map(str::to_owned))
            .collect();
        let bytes = response.bytes().unwrap_or_default();
        let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        let result = body.get("result").and_then(Value::as_str).unwrap_or_default().to_owned();
        let message = body.get("msg").and_then(Value::as_str).unwrap_or_default().to_owned();
        if !(200..300).contains(&status) || result != "ok" {
            bail!(ApiError { status, result: if result.is_empty() { "HTTP error".into() } else { result }, message });
        }
        ensure!(!set_cookies.is_empty(), "WPS renewal returned no Set-Cookie headers");
        let (merged, changed) = cookie::merge_set_cookies(&current, &set_cookies);
        let ttl = advertised_ttl_secs(&merged).map(Duration::from_secs).unwrap_or(DEFAULT_RENEWAL).max(MIN_RENEWAL);
        self.set_cookie(merged.clone());
        if changed {
            self.save_session(&merged)?;
        }
        if let Ok(mut guard) = self.next_refresh.lock() {
            *guard = SystemTime::now() + ttl;
        }
        if let Ok(mut guard) = self.retry_delay.lock() {
            *guard = DEFAULT_RETRY;
        }
        self.failures.store(0, Ordering::Relaxed);
        Ok(())
    }

    /// Validate the cookie and proactively renew it just like the native
    /// account SDK. A failed proactive renewal is non-fatal while the cookie
    /// remains usable; an invalid cookie is an error.
    pub fn authenticate(&self) -> Result<LoginInfo> {
        let info = self.login_info()?;
        if self.just_logged_in.swap(false, Ordering::Relaxed) {
            return Ok(info);
        }
        match self.refresh_session() {
            Ok(()) => {}
            Err(error) => {
                eprintln!("WPS proactive session renewal failed; continuing with the existing cookie: {error:#}");
                if let Ok(mut guard) = self.next_refresh.lock() {
                    *guard = SystemTime::now() + DEFAULT_RETRY;
                }
            }
        }
        Ok(info)
    }

    pub fn login_info(&self) -> Result<LoginInfo> {
        let value = self.request_json(Method::GET, &format!("{}/api/v3/islogin", self.account_base), &[], None)?;
        let info: LoginInfo = serde_json::from_value(value).context("decode WPS login info")?;
        ensure!(info.result == "ok", "WPS login check did not return ok");
        Ok(info)
    }

    fn send_json(&self, method: Method, url: &str, query: &[(String, String)], body: Option<&Value>) -> Result<Value> {
        self.ensure_fresh()?;
        let mut auth_retried = false;
        let mut transient_retries = 0u32;
        loop {
            let cookie = self.cookie_header();
            let mut request = self
                .http
                .request(method.clone(), url)
                .header(COOKIE, cookie)
                .header(ACCEPT, "application/json")
                .header(USER_AGENT, &self.user_agent);
            if !query.is_empty() {
                request = request.query(query);
            }
            if let Some(body) = body {
                request = request
                    .header(CONTENT_TYPE, "application/json")
                    .header(ORIGIN, "https://365.kdocs.cn")
                    .header(REFERER, "https://365.kdocs.cn/")
                    .json(body);
            }
            let response = request.send().with_context(|| format!("WPS request {method} {url}"))?;
            let status = response.status().as_u16();
            let content_type = response.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or_default().to_owned();
            let bytes = response.bytes().unwrap_or_default();
            let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            let result = value.get("result").and_then(Value::as_str).unwrap_or_default().to_owned();
            let message = value.get("msg").and_then(Value::as_str).unwrap_or_default().to_owned();
            let success_status = (200..300).contains(&status);
            let ok_result = result.is_empty() || result == "ok";
            if success_status && ok_result {
                ensure!(!value.is_null(), "WPS returned a non-JSON response from {url}");
                return Ok(value);
            }
            let error = ApiError {
                status,
                result: if result.is_empty() {
                    if success_status { format!("unexpected response ({content_type})") } else { format!("HTTP {status}") }
                } else {
                    result
                },
                message,
            };
            if !auth_retried && is_auth_error(&anyhow::Error::new(ApiError { ..error.clone() })) {
                auth_retried = true;
                // If ensure_fresh already failed a full credential re-login
                // just before this request, do not immediately start another
                // TOTP/helper login.
                let skip = (self.wps_email.is_some() || self.nwafu.is_some()) && self.last_refresh_failed.swap(false, Ordering::Relaxed);
                if !skip {
                    let refreshed = self.refresh_session();
                    if refreshed.is_ok() {
                        continue;
                    }
                }
            }
            let transient = matches!(error.result.as_str(), "fileTaskDuplicated" | "apiRateLimitExceede" | "serviceUnavailable" | "tryLate") || error.status == 429;
            if transient && transient_retries < 8 {
                transient_retries += 1;
                let delay = 400u64.saturating_mul(1u64 << transient_retries.min(5));
                std::thread::sleep(Duration::from_millis(delay.min(10_000)));
                continue;
            }
            return Err(error.into());
        }
    }

    pub(crate) fn request_json(&self, method: Method, url: &str, query: &[(String, String)], body: Option<&Value>) -> Result<Value> {
        self.send_json(method, url, query, body)
    }

    fn drive(&self, path: &str) -> String {
        format!("{}{}", self.drive_base, path)
    }

    /// Enumerate the authenticated account's top-level spaces.
    pub fn list_spaces(&self) -> Result<Vec<WpsSpace>> {
        let info = self.login_info()?;
        self.list_spaces_for(&info)
    }

    /// Native cloudpush connector discovery. Requires the same Cookie session
    /// and WPS client headers as the desktop client; no secrets are logged.
    pub fn cloudpush_connector(&self, protocol: &str) -> Result<Value> {
        ensure!(matches!(protocol, "tcp" | "udp"), "cloudpush protocol must be tcp or udp");
        self.ensure_fresh()?;
        let response = self.http.get("https://login.psvr.wps.cn/api/v1/connectors")
            // Native requests ask for encrypted channel keys; without this flag
            // the service returns Token/Connectors only.
            .query(&[("protocol", protocol), ("use_encrypt", "1")])
            .header(COOKIE, self.cookie_header())
            .header(ACCEPT, "application/json")
            .header(USER_AGENT, &self.user_agent)
            .header("client-type", "wps-pc")
            .header("client-chan", "wps-pc")
            .header("client-ver", "12.1.0.20784")
            .timeout(Duration::from_secs(30)).send().context("request WPS cloudpush connectors")?;
        let status = response.status().as_u16();
        let value: Value = response.json().unwrap_or(Value::Null);
        ensure!((200..300).contains(&status) && value.get("Token").and_then(Value::as_str).is_some_and(|t| !t.is_empty()),
            "WPS cloudpush connector failed (HTTP {status})");
        Ok(value)
    }

    fn list_spaces_for(&self, info: &LoginInfo) -> Result<Vec<WpsSpace>> {
        let mut out = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        if info.is_company_account && info.companyid != 0 {
            let private_url = format!(
                "{}/3rd/plus/groups/v1/companies/{}/users/self/groups/private",
                self.plus_base, info.companyid
            );
            let private = self.request_json(Method::GET, &private_url, &[], None)?;
            if let Some(groups) = private.get("groups").and_then(Value::as_array) {
                for group in groups {
                    let id = group.get("group_id").and_then(json_i64).unwrap_or(0);
                    if id == 0 || !seen.insert(id) {
                        continue;
                    }
                    out.push(WpsSpace {
                        kind: "private".into(),
                        group_id: id,
                        company_id: group.get("company_id").and_then(json_i64).unwrap_or(info.companyid),
                        name: group.get("name").map(json_string).unwrap_or_else(|| format!("Company space {id}")),
                        root_folder_id: 0,
                    });
                }
            }
            let mut offset = 0i64;
            for _ in 0..100 {
                let query = vec![
                    ("companyid".into(), info.companyid.to_string()),
                    ("with_external_type".into(), "true".into()),
                    ("offset".into(), offset.to_string()),
                    ("count".into(), "100".into()),
                ];
                let page = self.request_json(Method::GET, &self.drive("/api/v5/groups"), &query, None)?;
                let groups = page.get("groups").and_then(Value::as_array).cloned().unwrap_or_default();
                if groups.is_empty() {
                    break;
                }
                let count = groups.len() as i64;
                for group in groups {
                    let id = group.get("id").and_then(json_i64).or_else(|| group.get("group_id").and_then(json_i64)).unwrap_or(0);
                    if id == 0 || !seen.insert(id) {
                        continue;
                    }
                    out.push(WpsSpace {
                        kind: "team".into(),
                        group_id: id,
                        company_id: group.get("corpid").and_then(json_i64).or_else(|| group.get("company_id").and_then(json_i64)).unwrap_or(info.companyid),
                        name: group.get("name").map(json_string).unwrap_or_else(|| format!("Team {id}")),
                        root_folder_id: 0,
                    });
                }
                offset += count;
            }
        } else {
            let page = self.request_json(Method::GET, &self.drive("/api/v3/groups"), &[], None)?;
            for group in page.get("groups").and_then(Value::as_array).cloned().unwrap_or_default() {
                let id = group.get("id").and_then(json_i64).or_else(|| group.get("group_id").and_then(json_i64)).unwrap_or(0);
                if id == 0 || !seen.insert(id) {
                    continue;
                }
                out.push(WpsSpace {
                    kind: "personal".into(),
                    group_id: id,
                    company_id: 0,
                    name: group.get("name").map(json_string).unwrap_or_else(|| format!("Personal space {id}")),
                    root_folder_id: 0,
                });
            }
        }
        Ok(out)
    }

    /// List all children of a group folder. `parent_id == 0` means group root.
    ///
    /// A listing is only complete after a page with `next_offset < 0`. Empty
    /// non-terminal pages, repeated/stalled offsets, a missing terminal marker
    /// and exhausting the page budget all fail closed so a partial listing can
    /// never be mistaken for remote deletions. Duplicate file ids are returned
    /// once.
    /// Strict observation of exactly one already-selected directory, using
    /// the existing normal authenticated listing transport. No callers yet:
    /// a terminal result must never authorize deletion or restore.
    pub(crate) fn observe_directory_readonly(&self,group_id:i64,parent_id:i64)->Result<StrictDirectoryObservation>{
        let mut collector=StrictDirectoryCollector::new(group_id,parent_id)?;
        let mut offset=0;
        loop {
            let query=vec![
                ("parentid".into(),parent_id.to_string()),
                ("offset".into(),offset.to_string()),
                ("count".into(),"200".into()),
            ];
            let raw=self.request_json(Method::GET,&self.drive(&format!("/api/v5/groups/{group_id}/files")),&query,None)
                .context("observe selected WPS directory")?;
            match collector.ingest(offset,&raw)? {
                Some(next)=>offset=next,
                None=>return collector.finish(),
            }
        }
    }

    pub fn list_children(&self, group_id: i64, parent_id: i64) -> Result<Vec<WpsFile>> {
        const MAX_LIST_PAGES: usize = 500;
        let mut out: Vec<WpsFile> = Vec::new();
        let mut seen_ids: BTreeSet<i64> = BTreeSet::new();
        let mut seen_offsets: BTreeSet<i64> = BTreeSet::new();
        let mut offset = 0i64;
        for page in 0..MAX_LIST_PAGES {
            ensure!(offset >= 0, "WPS listing returned a negative pagination offset");
            ensure!(!seen_offsets.is_empty() || offset == 0, "WPS listing did not start at offset 0");
            ensure!(seen_offsets.insert(offset), "WPS listing repeated pagination offset {offset} under parent {parent_id}; refusing a partial snapshot");
            let query = vec![
                ("parentid".into(), parent_id.to_string()),
                ("offset".into(), offset.to_string()),
                ("count".into(), "200".into()),
            ];
            let value = self
                .request_json(Method::GET, &self.drive(&format!("/api/v5/groups/{group_id}/files")), &query, None)
                .with_context(|| format!("list WPS folder {group_id}/{parent_id} page {page} at offset {offset}"))?;
            let next = value
                .get("next_offset")
                .and_then(json_i64)
                .with_context(|| format!("WPS listing page {page} for parent {parent_id} omitted next_offset; refusing a partial snapshot"))?;
            let files: Vec<WpsFile> = value.get("files").cloned().map(serde_json::from_value).transpose()?.unwrap_or_default();
            if files.is_empty() {
                ensure!(next < 0, "WPS listing returned an empty non-terminal page at offset {offset} (next_offset={next}); refusing a partial snapshot");
                break;
            }
            for mut f in files.into_iter().filter(|f| !f.deleted && f.id != 0) {
                if f.groupid == 0 {
                    f.groupid = group_id;
                }
                if f.parentid == 0 {
                    f.parentid = parent_id;
                }
                if seen_ids.insert(f.id) {
                    out.push(f);
                }
            }
            if next < 0 {
                break;
            }
            ensure!(!seen_offsets.contains(&next), "WPS listing repeated pagination offset {next} under parent {parent_id}; refusing a partial snapshot");
            ensure!(next > offset, "WPS listing did not advance at offset {offset} (next_offset={next}); refusing a partial snapshot");
            ensure!(page + 1 < MAX_LIST_PAGES, "WPS listing exceeded {MAX_LIST_PAGES} pages under parent {parent_id}; refusing a partial snapshot");
            offset = next;
        }
        Ok(out)
    }

    fn metadata_with_parent_evidence(&self, file_id: i64) -> Result<(WpsFile, bool)> {
        let value = self.request_json(Method::GET, &self.drive(&format!("/api/v5/files/{file_id}/metadata")), &[("include".into(), "group".into())], None)?;
        decode_wps_metadata(value, file_id).map_err(|error|if error.downcast_ref::<FolderResolutionError>().is_some(){error}else{error.context(FolderResolutionError::InvalidMetadata)})
    }

    pub fn metadata(&self, file_id: i64) -> Result<WpsFile> {
        Ok(self.metadata_with_parent_evidence(file_id)?.0)
    }

    /// Query WPS's native change-status cursor: the newest event id per group.
    ///
    /// This is only a wake-up hint for the synchronization loop. It is not an
    /// authoritative change list: the full paginated v5 listing plus the
    /// `fver`/`mtime`/`fsize`/`fsha` comparison still decides every action.
    /// A non-`ok` API result is returned as an error by `request_json`; a
    /// response without event groups yields an empty map (the caller falls
    /// back to its normal polling interval).
    pub fn latest_group_events(&self) -> Result<BTreeMap<i64, i64>> {
        let value = self.request_json(Method::GET, &self.drive("/api/v3/events/status_info"), &[], None).context("query WPS native event status")?;
        let mut out = BTreeMap::new();
        for group in value.get("groups").and_then(Value::as_array).into_iter().flatten() {
            let Some(id) = group.get("id").and_then(json_i64).or_else(|| group.get("group_id").and_then(json_i64)) else { continue };
            if id == 0 {
                continue;
            }
            let last = group.get("last_event");
            let Some(event) = last.and_then(json_i64).or_else(|| last.and_then(|value| value.get("id")).and_then(json_i64)) else { continue };
            out.insert(id, event);
        }
        Ok(out)
    }

    /// Resolve selected folder ids to displayable roots, including the group
    /// name returned by metadata.
    pub fn resolve_folder(&self, group_id: i64, file_id: i64) -> Result<WpsSpace> {
        let (file, parent_known) = self.metadata_with_parent_evidence(file_id)?;
        let actual_group = folder_metadata_group(&file, group_id, file_id)?;
        let listed = if file.ftype.is_empty() {
            // Missing type is not evidence of a folder. Only consult the
            // explicitly identified parent in the same group, never recurse.
            if !parent_known||file.parentid<0{return Err(FolderResolutionError::ParentMissing.into())}
            self.list_children(actual_group, file.parentid)?.into_iter().find(|f| f.id == file_id)
        } else {
            None
        };
        folder_from_metadata(file, group_id, file_id, listed)
    }

    fn get_download_url(&self, group_id: i64, file_id: i64) -> Result<String> {
        let path = format!("/api/v5/groups/{group_id}/files/{file_id}/download");
        let value = self.request_json(Method::GET, &self.drive(&path), &[("support_checksums".into(), "sha1".into())], None)?;
        let url = value.get("url").and_then(Value::as_str).unwrap_or_default().to_owned();
        ensure!(!url.is_empty(), "WPS returned an empty download URL for file {file_id}");
        Ok(url)
    }

    /// Download and decode a file to a temporary file under `work`, computing
    /// CloudSync's BLAKE3 content hash and SHA-1 of the logical plaintext.
    ///
    /// When the transparent transform pipeline is enabled, the stored object
    /// is decrypted and then decompressed; `stored_size`/`stored_sha1` keep
    /// the WPS listing values (ciphertext) for remote-version verification,
    /// while `size`/`hash`/`sha1` describe the plaintext written to `file`.
    pub fn download_to(&self, group_id: i64, file_id: i64, work: &Path) -> Result<Download> {
        self.download_to_with_progress(group_id,file_id,work,None)
    }
    pub fn download_to_with_progress(&self, group_id:i64,file_id:i64,work:&Path,progress:Option<&TransferProgress>)->Result<Download>{
        let stored = self.download_stored(group_id, file_id, work, progress)?;
        let Some(transform) = &self.transform else { return Ok(stored) };
        let mut plain = tempfile::NamedTempFile::new_in(work).context("create decoded download staging file")?;
        {
            let input = File::open(stored.file.path()).context("open stored download for decoding")?;
            transform
                .decode_reader(input, &mut plain)
                .with_context(|| format!("decode WPS file {group_id}/{file_id} (decrypt then decompress)"))?;
        }
        plain.flush().context("flush decoded download")?;
        plain.as_file().sync_all().context("sync decoded download")?;
        let (size, hash, sha1) = hash_file_blake3(plain.path()).context("verify decoded download")?;
        Ok(Download { file: plain, size, hash, sha1, stored_size: stored.size, stored_sha1: stored.sha1 })
    }

    /// Download the raw stored object (ciphertext when transforms are on).
    fn download_stored(&self, group_id: i64, file_id: i64, work: &Path, progress:Option<&TransferProgress>) -> Result<Download> {
        self.ensure_fresh()?;
        let url = self.get_download_url(group_id, file_id)?;
        let mut last_error = None;
        for attempt in 0..3 {
            let response = match self
                .http
                .get(&url)
                .header(USER_AGENT, &self.user_agent)
                .header(REFERER, "https://drive.wps.cn/")
                .timeout(Duration::from_secs(300))
                .send()
            {
                Ok(r) => r,
                Err(e) => {
                    last_error = Some(anyhow!(e));
                    if attempt < 2 {
                        std::thread::sleep(Duration::from_millis(400 * (attempt as u64 + 1)));
                        continue;
                    }
                    break;
                }
            };
            if response.status() != reqwest::StatusCode::OK {
                last_error = Some(anyhow!("WPS download HTTP {} (expected a complete 200 response)", response.status()));
                if attempt < 2 {
                    std::thread::sleep(Duration::from_millis(400 * (attempt as u64 + 1)));
                    continue;
                }
                break;
            }
            let expected_len = response.headers().get(CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
            let mut tmp = tempfile::NamedTempFile::new_in(work)?;
            let mut response = response;
            let mut blake = blake3::Hasher::new();
            let mut sha1 = sha1::Sha1::new();
            let mut size = 0u64;
            let mut buffer = vec![0u8; 1024 * 1024];
            let mut last=Instant::now();
            if let (Some(cb),Some(total))=(progress,expected_len){cb(0,total);}
            let transfer: Result<()> = (|| {
                loop {
                    let count = response.read(&mut buffer)?;
                    if count == 0 {
                        break;
                    }
                    blake.update(&buffer[..count]);
                    sha1.update(&buffer[..count]);
                    tmp.write_all(&buffer[..count])?;
                    size += count as u64;
                    if let (Some(cb),Some(total))=(progress,expected_len){
                        if size>=total||last.elapsed()>=Duration::from_millis(250){
                            cb(size.min(total),total);last=Instant::now();
                        }
                    }
                }
                Ok(())
            })();
            if let Err(error) = transfer {
                last_error = Some(error.context("WPS download was truncated or interrupted"));
                // A truncated stream is resumed by requesting a fresh URL.
                continue;
            }
            if let Some(expected) = expected_len {
                if size != expected {
                    last_error = Some(anyhow!("WPS download was truncated: expected {expected} bytes, got {size}"));
                    if attempt < 2 {
                        std::thread::sleep(Duration::from_millis(400 * (attempt as u64 + 1)));
                    }
                    continue;
                }
            }
            tmp.flush()?;
            tmp.as_file().sync_all()?;
            let sha1_hex = hex(&sha1.finalize());
            return Ok(Download { file: tmp, size, hash: blake.finalize().to_hex().to_string(), sha1: sha1_hex.clone(), stored_size: size, stored_sha1: sha1_hex });
        }
        Err(last_error.unwrap_or_else(|| anyhow!("WPS download failed"))).with_context(|| format!("download WPS file {group_id}/{file_id}"))
    }

    /// Read one byte range of a WPS file for Cloud Filter hydration.
    ///
    /// A fresh signed download URL is requested for every call. The storage
    /// request carries only the user agent, referer and `Range`; it never
    /// receives the WPS Cookie header. Storage servers answering `206 Partial
    /// Content` are validated against `Content-Range`; a `200 OK` response
    /// (server ignored `Range`) is sliced locally, which also handles servers
    /// that only support whole-object downloads.
    pub fn read_range(&self, group_id: i64, file_id: i64, offset: u64, len: usize) -> Result<Vec<u8>> {
        self.read_range_with_size(group_id, file_id, offset, len, None)
    }

    /// Like `read_range`, with the expected complete object size when known
    /// (Cloud Filter's callback knows it from the placeholder identity). Then a
    /// 206 `Content-Range` must carry that exact total and a 200 whole-object
    /// fallback must have exactly that length; a truncated or unexpected object
    /// is never copied into the placeholder cache.
    pub fn read_range_with_size(&self, group_id: i64, file_id: i64, offset: u64, len: usize, expected_size: Option<u64>) -> Result<Vec<u8>> {
        ensure!(len <= 4 * 1024 * 1024, "WPS range read exceeds 4 MiB");
        let end = offset.checked_add(len as u64).ok_or_else(|| anyhow!("WPS range overflow"))?;
        if len == 0 {
            return Ok(Vec::new());
        }
        if self.transform.is_some() {
            // The stored object is a single compressed/encrypted stream, so
            // seek-based range reads are not possible without decoding it.
            // Decode the whole object and serve the requested plaintext slice.
            let dir = tempfile::tempdir().context("create transformed range-read work directory")?;
            let decoded = self.download_to(group_id, file_id, dir.path())?;
            if let Some(expected) = expected_size {
                ensure!(
                    expected == decoded.size || expected == decoded.stored_size,
                    "WPS range expected size {expected} differs from decoded size {} (stored {})",
                    decoded.size, decoded.stored_size
                );
            }
            ensure!(end <= decoded.size, "WPS range {offset}..{end} exceeds the decoded file size {}", decoded.size);
            let mut file = File::open(decoded.file.path()).context("open decoded file for range read")?;
            file.seek(SeekFrom::Start(offset))?;
            let mut body = vec![0u8; len];
            file.read_exact(&mut body)?;
            return Ok(body);
        }
        if let Some(total) = expected_size {
            ensure!(end <= total, "WPS range {offset}..{end} exceeds the expected file size {total}");
        }
        let mut last_error = None;
        for attempt in 0..3u64 {
            match self.read_range_once(group_id, file_id, offset, end, expected_size) {
                Ok(bytes) => return Ok(bytes),
                Err(error) => {
                    last_error = Some(error);
                    if attempt < 2 {
                        std::thread::sleep(Duration::from_millis(250 * (attempt + 1)));
                    }
                }
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow!("WPS range read failed")))
            .with_context(|| format!("read WPS file {group_id}/{file_id} range {offset}..{end}"))
    }

    fn read_range_once(&self, group_id: i64, file_id: i64, offset: u64, end: u64, expected_size: Option<u64>) -> Result<Vec<u8>> {
        let len = usize::try_from(end - offset).context("WPS range length is too large")?;
        let url = self.get_download_url(group_id, file_id)?;
        let mut response = self
            .http
            .get(&url)
            .header(USER_AGENT, &self.user_agent)
            .header(REFERER, "https://drive.wps.cn/")
            .header(ACCEPT, "application/octet-stream")
            .header(RANGE, format!("bytes={offset}-{}", end - 1))
            .timeout(Duration::from_secs(120))
            .send()
            .context("request WPS storage range")?;
        let status = response.status();
        if status == reqwest::StatusCode::PARTIAL_CONTENT {
            let value = response
                .headers()
                .get(CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .context("WPS 206 range response is missing Content-Range")?;
            let (start, stop, total) = parse_content_range(value).with_context(|| format!("invalid WPS Content-Range: {value}"))?;
            ensure!(start == offset && stop + 1 == end, "WPS returned a different range: {value}");
            let total = total.context("WPS 206 Content-Range is missing the complete object size")?;
            ensure!(end <= total, "WPS range ends beyond the file size");
            if let Some(expected) = expected_size {
                ensure!(total == expected, "WPS Content-Range total {total} differs from expected file size {expected}");
            }
            if let Some(length) = response.headers().get(CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok()) {
                ensure!(length == len as u64, "WPS range Content-Length mismatch: expected {len}, got {length}");
            }
            let mut body = vec![0u8; len];
            read_response_exact(&mut response, &mut body)?;
            return Ok(body);
        }
        if status == reqwest::StatusCode::OK {
            // Storage ignored Range and sent the complete object. Skip to the
            // requested offset without buffering the prefix.
            if let Some(length) = response.headers().get(CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok()) {
                ensure!(length >= end, "WPS storage ignored Range but returned only {length} bytes for range {offset}..{end}");
                if let Some(expected) = expected_size {
                    ensure!(length == expected, "WPS storage returned {length} bytes for a 200 fallback, expected complete file size {expected}");
                }
            }
            let mut body = vec![0u8; len];
            read_response_at(response, offset, &mut body, expected_size)?;
            return Ok(body);
        }
        if status == reqwest::StatusCode::RANGE_NOT_SATISFIABLE {
            bail!("WPS storage rejected range {offset}..{end}: HTTP 416");
        }
        bail!("WPS storage range request failed with HTTP {status}");
    }

    pub fn create_folder(&self, group_id: i64, parent_id: i64, name: &str) -> Result<WpsFile> {
        let body = json!({"groupid": group_id, "parentid": parent_id, "name": name, "retrieve_existent": true});
        let value = self.request_json(Method::POST, &self.drive("/api/v5/files/folder"), &[], Some(&body))?;
        let file = value.get("fileinfo").cloned().or_else(|| value.get("data").filter(|v| v.get("id").is_some()).cloned()).unwrap_or(value);
        match serde_json::from_value::<WpsFile>(file) {
            Ok(mut parsed) if parsed.id != 0 => {
                parsed.groupid = group_id;
                parsed.parentid = parent_id;
                parsed.ftype = "folder".into();
                Ok(parsed)
            }
            _ => {
                // Some versions return only the id or an empty result. Resolve
                // the created directory from its parent listing.
                self.list_children(group_id, parent_id)?
                    .into_iter()
                    .find(|item| item.is_folder() && item.fname == name)
                    .with_context(|| format!("WPS created folder {name} but it was not listed"))
            }
        }
    }

    /// List WPS native file history. The first entry is normally the current
    /// version (history id 0); older entries have non-zero opaque history ids.
    pub fn list_histories(&self, group_id: i64, file_id: i64, offset: u32, count: u32) -> Result<Vec<WpsHistoryEntry>> {
        ensure!(file_id > 0 && group_id > 0, "WPS history requires positive group and file ids");
        let query = vec![("groupid".to_owned(), group_id.to_string()), ("offset".to_owned(), offset.to_string()), ("count".to_owned(), count.to_string())];
        let value = self.request_json(Method::GET, &self.drive(&format!("/api/v3/files/{file_id}/histories")), &query, None)?;
        let items = value.get("histories").and_then(Value::as_array).context("WPS history response has no histories array")?;
        items.iter().cloned().map(|item| serde_json::from_value::<WpsHistoryEntry>(item).context("decode WPS history entry")).collect()
    }

    /// Signed download URL for a historical revision; requires the group
    /// context on this endpoint, unlike ordinary current-file downloads.
    fn history_download_info(&self, group_id: i64, file_id: i64, history_id: i64) -> Result<Value> {
        ensure!(history_id > 0, "history id 0 refers to the current version, not a stored historical revision");
        let query = vec![("groupid".to_owned(), group_id.to_string())];
        let value = self.request_json(Method::GET, &self.drive(&format!("/api/v3/files/{file_id}/histories/{history_id}/download")), &query, None)?;
        let info = value.get("fileinfo").context("WPS history download response has no fileinfo")?;
        ensure!(info.get("url").and_then(Value::as_str).is_some_and(|u| !u.is_empty()), "WPS history download response has no URL");
        Ok(info.clone())
    }

    /// Download a historical revision to a new local path, verifying its size
    /// and SHA-1 against the signed ticket/history metadata.
    pub fn download_history_to(&self, group_id: i64, file_id: i64, history_id: i64, output: &Path) -> Result<WpsHistoryEntry> {
        match fs::symlink_metadata(output) {
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
            Err(e)=>return Err(e.into()),
            Ok(_)=>bail!("history output path already exists: {}", output.display()),
        }
        let histories = self.list_histories(group_id, file_id, 0, 50)?;
        let entry = histories.iter().find(|h| h.id == history_id).context("WPS historical revision was not found in the first 50 history entries")?.clone();
        let info = self.history_download_info(group_id, file_id, history_id)?;
        let url = info.get("url").and_then(Value::as_str).unwrap();
        let response = self.http.get(url).header(USER_AGENT, &self.user_agent).timeout(Duration::from_secs(300)).send().context("download WPS historical revision")?;
        ensure!(response.status().as_u16() == 200, "WPS historical revision download returned HTTP {}", response.status());
        let bytes = response.bytes().context("read WPS historical revision body")?;
        ensure!(bytes.len() as i64 == entry.fsize, "WPS historical revision size mismatch: expected {}, got {}", entry.fsize, bytes.len());
        let actual = hex(&sha1::Sha1::digest(&bytes));
        ensure!(actual == entry.fsha, "WPS historical revision SHA-1 mismatch: expected {}, got {actual}", entry.fsha);
        if let Some(parent) = output.parent() { fs::create_dir_all(parent)?; }
        if let Some(transform) = &self.transform {
            // History entries store the same transformed object bytes as the
            // current revision. Verify stored size/SHA-1 above, then expose the
            // historical version as plaintext just like a normal download.
            let decoded = transform.decode_bytes(&bytes).context("decode WPS historical revision through transparent transform")?;
            publish_history_copy(output,&decoded)?;
        } else {
            publish_history_copy(output,&bytes)?;
        }
        Ok(entry)
    }

    /// Restore a historical revision. WPS creates a new current fver (fver+1)
    /// with the old content; it is not a destructive rollback in place.
    pub fn recover_history(&self, group_id: i64, file_id: i64, history_id: i64) -> Result<Value> {
        ensure!(history_id > 0, "history id 0 refers to the current version");
        let query = vec![("groupid".to_owned(), group_id.to_string())];
        self.request_json(Method::POST, &self.drive(&format!("/api/v3/files/{file_id}/histories/{history_id}/recover")), &query, Some(&json!({})))
    }

    pub fn rename(&self, group_id: i64, file_id: i64, new_name: &str) -> Result<()> {
        let body = json!({"fname": new_name});
        self.request_json(Method::PUT, &self.drive(&format!("/api/v3/groups/{group_id}/files/{file_id}")), &[], Some(&body))?;
        Ok(())
    }

    pub fn move_node(&self, source_group: i64, file_id: i64, target_group: i64, target_parent: i64) -> Result<()> {
        let body = json!({"fileids": [file_id], "target_groupid": target_group, "target_parentid": target_parent});
        self.request_json(Method::POST, &self.drive(&format!("/api/v3/groups/{source_group}/files/batch/move")), &[], Some(&body))?;
        Ok(())
    }

    pub fn delete_node(&self, group_id: i64, file_id: i64) -> Result<()> {
        let body = json!({"fileids": [file_id]});
        let value = self.request_json(Method::POST, &self.drive(&format!("/api/v3/groups/{group_id}/files/batch/delete")), &[], Some(&body))?;
        // Batch endpoints may report `result:"ok"` while listing per-item
        // failures. Never treat those as a successful deletion.
        for key in ["failed", "failures", "failed_files", "failed_list"] {
            if let Some(items) = value.get(key).and_then(Value::as_array) {
                ensure!(items.is_empty(), "WPS delete reported failed item(s) for file {file_id}: {}", items.iter().map(Value::to_string).collect::<Vec<_>>().join(", "));
            }
        }
        if let Some(count) = value.get("failed_count").and_then(json_i64) {
            ensure!(count <= 0, "WPS delete reported {count} failed item(s) for file {file_id}");
        }
        let entries: Vec<&Value> = match value.get("fileinfo") {
            Some(Value::Array(items)) => items.iter().collect(),
            Some(item @ Value::Object(_)) => vec![item],
            _ => Vec::new(),
        };
        for item in entries {
            if item.get("success").and_then(Value::as_bool) == Some(false) {
                bail!("WPS delete reported per-item failure for file {file_id}: {item}");
            }
            let status = item.get("result").and_then(Value::as_str).or_else(|| item.get("status").and_then(Value::as_str)).or_else(|| item.get("state").and_then(Value::as_str));
            if let Some(status) = status {
                ensure!(
                    matches!(status.to_ascii_lowercase().as_str(), "ok" | "success" | "succeed" | "succeeded" | "deleted"),
                    "WPS delete reported per-item status {status} for file {file_id}: {item}"
                );
            }
            if let Some(code) = item.get("code").and_then(json_i64) {
                ensure!(code == 0, "WPS delete reported per-item code {code} for file {file_id}: {item}");
            }
        }
        Ok(())
    }

    /// Request a v5 create/update upload ticket. `existing` is included for
    /// updates so the server can version the upload and detect conflicts.
    fn create_upload(
        &self,
        group_id: i64,
        parent_id: i64,
        name: &str,
        size: u64,
        sha1: &str,
        sha256: &str,
        existing: Option<&WpsFile>,
        rapid_checksums: Option<&str>,
    ) -> Result<UploadTicket> {
        let mut body = serde_json::Map::new();
        let mut put = |key: &str, value: String| {
            body.insert(key.to_owned(), Value::String(value));
        };
        put("group_id", group_id.to_string());
        put("parent_id", parent_id.to_string());
        put("name", name.to_owned());
        put("size", size.to_string());
        put("sha1", sha1.to_owned());
        put("sha256", sha256.to_owned());
        if let Some(md5) = rapid_checksums {
            put("md5", md5.to_owned());
        }
        if let Some(existing) = existing {
            // New versions keep the existing file id/version. Both snake_case
            // and compact names are accepted by different WPS uploader builds.
            put("file_id", existing.id.to_string());
            put("fileid", existing.id.to_string());
            put("file_version", existing.fver.to_string());
            put("fver", existing.fver.to_string());
            if !existing.fsha.is_empty() {
                put("file_sha1", existing.fsha.clone());
            }
        }
        if rapid_checksums.is_some() {
            body.insert("with_rapid".into(), Value::Bool(true));
        }
        let value = self.request_json(Method::PUT, &self.drive("/api/v5/files/upload/create_update"), &[], Some(&Value::Object(body)))?;
        if value.get("url").and_then(Value::as_str).unwrap_or_default().is_empty()
            && value.get("upload_url").and_then(Value::as_str).unwrap_or_default().is_empty()
        {
            bail!("WPS upload ticket did not include a URL: {}", summarize_ticket(&value));
        }
        serde_json::from_value(value).context("decode WPS upload ticket")
    }

    /// Official rapid-upload lookup. A 200 response with `store`, `etag` and
    /// `key` identifies content already present in WPS object storage and lets
    /// the client skip the object upload. Business misses (`fileNotExists`)
    /// and transient failures fall back to the ordinary ticket upload.
    fn rapid_upload_lookup(&self, size: u64, md5: &str, sha1: &str, sha256: &str) -> Option<(String, String, String)> {
        let query = vec![
            ("size".to_owned(), size.to_string()),
            ("md5".to_owned(), md5.to_owned()),
            ("sha1".to_owned(), sha1.to_owned()),
            ("sha256".to_owned(), sha256.to_owned()),
        ];
        let value = self.request_json(Method::GET, &self.drive("/api/v5/files/rapidupload"), &query, None).ok()?;
        let payload = value.get("result").filter(|v| v.is_object()).unwrap_or(&value);
        let store = payload.get("store").map(json_string).unwrap_or_default();
        let etag = normalize_etag(&payload.get("etag").map(json_string).unwrap_or_default());
        let key = payload.get("key").map(json_string).unwrap_or_default();
        if store.is_empty() || etag.is_empty() || key.is_empty() { return None; }
        Some((store, etag, key))
    }

    fn commit_upload(
        &self,
        group_id: i64,
        parent_id: i64,
        name: &str,
        size: u64,
        sha1: &str,
        etag: &str,
        key: &str,
        store: &str,
    ) -> Result<Option<WpsFile>> {
        let body = json!({
            "etag": etag,
            "groupid": group_id,
            "key": key,
            "name": name,
            "parentid": parent_id,
            "sha1": sha1,
            "size": size,
            "store": store,
            "storekey": key,
        });
        let committed = self.request_json(Method::POST, &self.drive("/api/v5/files/file"), &[], Some(&body))?;
        let Some(info) = committed.get("fileinfo").filter(|value| !value.is_null()).or_else(|| committed.get("id").map(|_| &committed)) else { return Ok(None) };
        let mut file: WpsFile = serde_json::from_value(info.clone()).context("decode WPS rapid commit fileinfo")?;
        ensure!(file.id != 0, "WPS rapid commit response has no file id");
        if file.groupid == 0 { file.groupid = group_id; }
        if file.parentid == 0 { file.parentid = parent_id; }
        if file.fname.is_empty() { file.fname = name.to_owned(); }
        if file.ftype.is_empty() { file.ftype = "file".into(); }
        Ok(Some(file))
    }

    fn upload_data(&self, group_id: i64, parent_id: i64, name: &str, source: &Path, expected_size: u64, existing: Option<&WpsFile>,progress:Option<&TransferProgress>) -> Result<Option<WpsFile>> {
        if let Some(cb)=progress{cb(0,expected_size);}
        let (sha1_hex, sha256_hex, md5_hex) = hash_file(source)?;
        if let Some(existing) = existing {
            let current = self.metadata(existing.id)?;
            ensure!(
                current.fver == existing.fver && current.fsize == existing.fsize && (existing.fsha.is_empty() || current.fsha.eq_ignore_ascii_case(&existing.fsha)),
                "WPS file version conflict before upload for {name}: target changed from fver {} to {}; re-run reconciliation instead of overwriting",
                existing.fver, current.fver
            );
        }
        if existing.is_none() {
            if let Some((store, etag, key)) = self.rapid_upload_lookup(expected_size, &md5_hex, &sha1_hex, &sha256_hex) {
                // Some deployments expect the rapid-capable create_update
                // context before accepting the direct commit. Its returned
                // ticket may be unused when the server already has the object.
                let _ = self.create_upload(group_id, parent_id, name, expected_size, &sha1_hex, &sha256_hex, None, Some(&md5_hex))?;
                if let Some(file) = self.commit_upload(group_id, parent_id, name, expected_size, &sha1_hex, &etag, &key, &store)? {
                    return Ok(Some(file));
                }
                // An ambiguous success response must not trigger a second
                // object upload/commit that could race with the first one.
                bail!("WPS rapid upload committed without a fileinfo result for {name}");
            }
            if expected_size >= 20 * 1024 * 1024 {
                return self.upload_block_new(group_id, parent_id, name, source, expected_size, &sha1_hex,progress);
            }
        }
        let rapid_context = if existing.is_none() { Some(md5_hex.as_str()) } else { None };
        let ticket = self.create_upload(group_id, parent_id, name, expected_size, &sha1_hex, &sha256_hex, existing, rapid_context)?;
        let store = if ticket.store.trim().is_empty() { "ks3".to_owned() } else { ticket.store.trim().to_owned() };
        let method = if ticket.method.trim().is_empty() { "PUT".to_owned() } else { ticket.method.trim().to_ascii_uppercase() };
        let upload_url = if !ticket.url.trim().is_empty() { ticket.url.trim().to_owned() } else { String::new() };
        ensure!(!upload_url.is_empty(), "WPS upload ticket is missing a direct upload URL");
        let multipart = method == "POST" && !ticket.request.form_data.is_empty();
        let mut request = self.http.request(Method::from_bytes(method.as_bytes()).unwrap_or(Method::PUT), &upload_url);
        for (key, value) in &ticket.request.headers {
            if key.eq_ignore_ascii_case("content-length") || key.eq_ignore_ascii_case("content-type") && multipart {
                continue;
            }
            request = request.header(key, value);
        }
        request = request.header(USER_AGENT, &self.user_agent).timeout(Duration::from_secs(600));
        let response = if multipart {
            let mut form = reqwest::blocking::multipart::Form::new();
            for (key, value) in &ticket.request.form_data {
                form = form.text(key.clone(), value.clone());
            }
            let reader=ProgressReader::new(File::open(source)?,expected_size,progress);
            let part = reqwest::blocking::multipart::Part::reader_with_length(reader, expected_size).file_name(name.to_owned());
            form = form.part("file", part);
            request.multipart(form).send().context("upload WPS multipart object")?
        } else {
            let file = ProgressReader::new(File::open(source)?,expected_size,progress);
            let body = reqwest::blocking::Body::sized(file, expected_size);
            request.header(CONTENT_TYPE, "application/octet-stream").body(body).send().context("upload WPS object body")?
        };
        let status = response.status().as_u16();
        let allowed = ticket.response.expect_code.is_empty() || ticket.response.expect_code.contains(&status);
        let headers = response.headers().clone();
        let bytes = response.bytes().unwrap_or_default();
        if !allowed {
            bail!("WPS object upload failed with HTTP {status}");
        }
        let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        let pick = |pointer: &str| -> String {
            if pointer.is_empty() {
                return String::new();
            }
            if pointer.starts_with('/') {
                return json.pointer(pointer).map(json_string).unwrap_or_default();
            }
            json.get(pointer).map(json_string).unwrap_or_default()
        };
        let header_text = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or_default().to_owned();
        let mut etag = normalize_etag(&pick(&ticket.response.args_etag));
        if etag.is_empty() {
            etag = normalize_etag(&header_text("etag"));
        }
        let mut key = pick(&ticket.response.args_key).trim().to_owned();
        if key.is_empty() {
            key = header_text("x-obs-save-key").trim().to_owned();
        }
        let mut server_sha1 = pick("/newfilename");
        if server_sha1.is_empty() {
            server_sha1 = pick("/sha1");
        }
        if server_sha1.is_empty() {
            server_sha1 = xml_tag(&String::from_utf8_lossy(&bytes), "ETag");
        }
        if server_sha1.is_empty() && key.len() == 40 {
            server_sha1 = key.clone();
        }
        if server_sha1.is_empty() {
            server_sha1 = sha1_hex.clone();
        }
        if etag.is_empty() {
            if let Some(md5) = json.get("md5").map(json_string).filter(|v| !v.is_empty()) {
                etag = normalize_etag(&md5);
            }
        }
        ensure!(!etag.is_empty(), "WPS object storage returned no ETag");
        let commit_key = if !ticket.response.args_key.is_empty() {
            if key.is_empty() { server_sha1.clone() } else { key }
        } else {
            String::new()
        };
        let body = json!({
            "etag": etag,
            "groupid": group_id,
            "key": commit_key,
            "name": name,
            "parentid": parent_id,
            "sha1": server_sha1,
            "size": expected_size,
            "store": store,
            "storekey": commit_key,
        });
        if let Some(existing) = existing {
            let current = self.metadata(existing.id)?;
            ensure!(
                current.fver == existing.fver && current.fsize == existing.fsize && (existing.fsha.is_empty() || current.fsha.eq_ignore_ascii_case(&existing.fsha)),
                "WPS file version conflict before commit for {name}: target changed from fver {} to {}",
                existing.fver, current.fver
            );
        }
        let committed = self.request_json(Method::POST, &self.drive("/api/v5/files/file"), &[], Some(&body))?;
        // The v5 commit response normally embeds the committed fileinfo. Return
        // it so the caller can verify that the listing entry it later observes
        // is exactly this commit instead of an unrelated concurrent version.
        let Some(info) = committed.get("fileinfo").filter(|value| !value.is_null()) else { return Ok(None) };
        let mut file: WpsFile = serde_json::from_value(info.clone()).context("decode WPS commit fileinfo")?;
        ensure!(file.id != 0, "WPS commit response has no file id");
        if file.groupid == 0 {
            file.groupid = group_id;
        }
        if file.parentid == 0 {
            file.parentid = parent_id;
        }
        if file.fname.is_empty() {
            file.fname = name.to_owned();
        }
        if file.ftype.is_empty() {
            file.ftype = "file".into();
        }
        Ok(Some(file))
    }

    /// Native multipart upload for new files at/above WPS's 20 MiB threshold.
    /// Mirrors the live-verified block create -> part tickets -> ks3 multipart
    /// PUT -> merge ticket XML POST -> commit state machine, and persists part
    /// ETags in <state>/wps-block-cache.json so a restarted sync can skip
    /// already-uploaded parts. On failure the cache is removed so the next
    /// reconciliation starts a clean server session.
    fn upload_block_new(&self, group_id: i64, parent_id: i64, name: &str, source: &Path, size: u64, sha1: &str,progress:Option<&TransferProgress>) -> Result<Option<WpsFile>> {
        let cache_path = self.state_path.as_ref().and_then(|p| p.parent()).map(|d| d.join("wps-block-cache.json"));
        let cached = cache_path.as_ref().and_then(|p| fs::read(p).ok()).and_then(|b| serde_json::from_slice::<Value>(&b).ok()).filter(|c| {
            c.get("group_id").and_then(json_i64) == Some(group_id)
                && c.get("parent_id").and_then(json_i64) == Some(parent_id)
                && c.get("name").and_then(Value::as_str) == Some(name)
                && c.get("size").and_then(json_u64) == Some(size)
                && c.get("sha1").and_then(Value::as_str) == Some(sha1)
        });
        let mut etags = cached.as_ref().and_then(|c| c.get("etags").and_then(Value::as_object)).cloned().unwrap_or_default();
        let (key, store, upload_id, part_size, count) = if let Some(c) = cached.as_ref() {
            (
                c.get("key").and_then(Value::as_str).context("block cache has no key")?.to_owned(),
                c.get("store").and_then(Value::as_str).context("block cache has no store")?.to_owned(),
                c.get("upload_id").and_then(Value::as_str).context("block cache has no upload_id")?.to_owned(),
                c.get("part_size").and_then(json_u64).context("block cache has no part_size")?,
                c.get("count").and_then(json_u64).context("block cache has no count")?,
            )
        } else {
            let created = self.request_json(Method::POST, &self.drive("/api/v5/files/upload/block"), &[], Some(&json!({
                "file_id": "0", "group_id": group_id.to_string(), "parent_id": parent_id.to_string(),
                "name": name, "hash": sha1, "size": size.to_string(), "tried_store": []
            })))?;
            let key = created.get("key").and_then(Value::as_str).context("WPS block create response has no key")?.to_owned();
            let store = created.get("store").and_then(Value::as_str).context("WPS block create response has no store")?.to_owned();
            let upload_id = created.get("upload_id").and_then(Value::as_str).context("WPS block create response has no upload_id")?.to_owned();
            let limit = created.get("limit").cloned().unwrap_or(Value::Null);
            let min_part = limit.get("min_part_size").and_then(json_u64).unwrap_or(5 * 1024 * 1024);
            let max_part = limit.get("max_part_size").and_then(json_u64).unwrap_or(5 * 1024 * 1024 * 1024);
            let max_parts = limit.get("max_parts").and_then(json_u64).unwrap_or(10_000);
            let mut part_size = min_part.max(10 * 1024 * 1024).min(max_part);
            let minimum_parts = size.div_ceil(part_size);
            ensure!(minimum_parts <= max_parts, "WPS block upload would need {minimum_parts} parts, above server max {max_parts}");
            if part_size > 0 && size.div_ceil(part_size) > max_parts {
                part_size = size.div_ceil(max_parts).max(min_part).min(max_part);
            }
            ensure!(part_size >= min_part && part_size <= max_part, "WPS block limits unusable: part_size={part_size} min={min_part} max={max_part}");
            let count = size.div_ceil(part_size);
            ensure!(count >= 1 && count <= max_parts, "WPS block part count {count} out of range");
            (key, store, upload_id, part_size, count)
        };
        let save = |etags: &serde_json::Map<String, Value>| -> Result<()> {
            if let Some(path) = &cache_path {
                let tmp = path.with_extension("json.tmp");
                fs::write(&tmp, serde_json::to_vec(&json!({
                    "group_id": group_id, "parent_id": parent_id, "name": name, "size": size, "sha1": sha1,
                    "key": key, "store": store, "upload_id": upload_id, "part_size": part_size, "count": count, "etags": etags
                }))?)?;
                let _ = fs::remove_file(path);
                fs::rename(&tmp, path)?;
            }
            Ok(())
        };
        save(&etags)?;
        let attempt = (|| -> Result<Option<WpsFile>> {
            let mut file = File::open(source)?;
            let mut part_infos = Vec::with_capacity(count as usize);
            let mut last_len = 0u64;
            for part in 1..=count {
                let offset = (part - 1) * part_size;
                let len = (size - offset).min(part_size);
                last_len = len;
                let mut data = vec![0u8; len as usize];
                file.seek(SeekFrom::Start(offset))?;
                file.read_exact(&mut data)?;
                let md5 = hex(&md5::Md5::digest(&data));
                let etag = if let Some(etag) = etags.get(&part.to_string()).and_then(Value::as_str) {
                    etag.to_owned()
                } else {
                    let ticket = self.block_part_ticket(&key, &store, &upload_id, part, &md5, len)?;
                    let (_body, etag) = self.execute_ticket_upload(&ticket, &data)?;
                    ensure!(!etag.is_empty(), "WPS block part {part} returned no ETag");
                    etags.insert(part.to_string(), json!(etag));
                    save(&etags)?;
                    etag
                };
                part_infos.push(json!({"part_number": part, "etag": etag, "md5": md5}));
                if let Some(cb)=progress{cb(offset+len,size);}
            }
            let merge = self.request_json(Method::POST, &self.drive("/api/v5/files/upload/block/merge"), &[], Some(&json!({
                "group_id": group_id.to_string(), "parent_id": parent_id.to_string(), "upload_id": upload_id,
                "part_number": count, "part_size": last_len, "store": store, "key": key, "part_infos": part_infos
            })))?;
            let (merge_xml, _merge_etag_header) = self.execute_ticket_upload(&merge, &[])?;
            let merge_text = String::from_utf8_lossy(&merge_xml);
            let etag = xml_tag(&merge_text, "ETag").trim_matches('"').to_owned();
            ensure!(!etag.is_empty(), "WPS block merge response has no ETag");
            let body = json!({"etag": etag, "groupid": group_id, "key": upload_id, "name": name, "parentid": parent_id,
                "sha1": sha1, "size": size, "store": store, "storekey": key});
            let committed = self.request_json(Method::POST, &self.drive("/api/v5/files/file"), &[], Some(&body))?;
            let Some(info) = committed.get("fileinfo").filter(|v| !v.is_null()).or_else(|| committed.get("id").map(|_| &committed)) else {
                bail!("WPS block commit response has no fileinfo for {name}");
            };
            let mut file: WpsFile = serde_json::from_value(info.clone()).context("decode WPS block commit fileinfo")?;
            ensure!(file.id != 0, "WPS block commit response has no file id");
            if file.groupid == 0 { file.groupid = group_id; }
            if file.parentid == 0 { file.parentid = parent_id; }
            if file.fname.is_empty() { file.fname = name.to_owned(); }
            if file.ftype.is_empty() { file.ftype = "file".into(); }
            Ok(Some(file))
        })();
        if let Some(path) = &cache_path { let _ = fs::remove_file(path); }
        attempt
    }

    fn block_part_ticket(&self, key: &str, store: &str, upload_id: &str, part: u64, md5: &str, len: u64) -> Result<Value> {
        let cookie = self.cookie_header();
        let response = self.http.put(self.drive("/api/v5/files/upload/block"))
            .header(COOKIE, cookie).header(ACCEPT, "application/json").header(USER_AGENT, &self.user_agent)
            .header(ORIGIN, "https://365.kdocs.cn").header(REFERER, "https://365.kdocs.cn/")
            .header(CONTENT_TYPE, "application/json").header("X-Content-MD5", md5)
            .json(&json!({"key": key, "store": store, "upload_id": upload_id, "part_number": part, "md5": md5, "part_size": len}))
            .send().context("request WPS block part ticket")?;
        let status = response.status().as_u16();
        let value: Value = response.json().unwrap_or(Value::Null);
        ensure!((200..300).contains(&status) && value.get("url").and_then(Value::as_str).is_some(), "WPS block part ticket failed (HTTP {status}): {}", summarize_ticket(&value));
        Ok(value)
    }

    /// Execute a direct-storage ticket (`request.headers`, raw file/body_data).
    /// Adds the response ETag under `_response_etag` for the caller.
    fn execute_ticket_upload(&self, ticket: &Value, bytes: &[u8]) -> Result<(Vec<u8>, String)> {
        let method = ticket.get("method").and_then(Value::as_str).unwrap_or("PUT");
        let url = ticket.get("url").and_then(Value::as_str).context("WPS upload ticket has no URL")?;
        let request = ticket.get("request").unwrap_or(&Value::Null);
        let mut builder = self.http.request(Method::from_bytes(method.as_bytes()).unwrap_or(Method::PUT), url);
        if let Some(headers) = request.get("headers").and_then(Value::as_object) {
            for (name, value) in headers {
                if let Some(value) = value.as_str() { builder = builder.header(name, value); }
            }
        }
        let body = if let Some(data) = request.get("body_data").and_then(Value::as_str) { data.as_bytes().to_vec() } else { bytes.to_vec() };
        let response = builder.body(body).send().context("upload WPS ticket data")?;
        let status = response.status().as_u16();
        let allowed = ticket.pointer("/response/expect_code").and_then(Value::as_array).is_none_or(|codes| codes.iter().any(|c| c.as_u64() == Some(status as u64)));
        let etag = response.headers().get("etag").and_then(|v| v.to_str().ok()).unwrap_or_default().trim_matches('"').to_owned();
        let result = response.bytes().unwrap_or_default().to_vec();
        ensure!(allowed, "WPS ticket upload returned HTTP {status}");
        Ok((result, etag))
    }

    /// Upload a local file. When `existing` is supplied the write is intended as
    /// a new version; callers can verify the resulting listing and retry.
    ///
    /// With transparent transforms enabled the local plaintext is compressed
    /// then encrypted into a synced staging file before any hashing, rapid
    /// upload lookup, upload or commit happens; WPS only ever sees the
    /// transformed bytes. The staged file is fully written and synced before
    /// upload, so a failed transform leaves the remote untouched.
    pub fn upload_file(&self, group_id: i64, parent_id: i64, name: &str, source: &Path, existing: Option<&WpsFile>) -> Result<Option<WpsFile>> {
        Ok(self.upload_file_with_stats(group_id, parent_id, name, source, existing)?.file)
    }

    /// Like [`Self::upload_file`], but also reports the size and (when
    /// transforms are active) the SHA-1 of the object actually stored in WPS.
    /// Sync engines must verify remote listings against these stored values,
    /// not against the plaintext size/hash of the local file.
    pub fn upload_file_with_stats(&self, group_id: i64, parent_id: i64, name: &str, source: &Path, existing: Option<&WpsFile>) -> Result<UploadOutcome> {
        self.upload_file_with_stats_progress(group_id,parent_id,name,source,existing,None)
    }
    pub fn upload_file_with_stats_progress(&self, group_id:i64,parent_id:i64,name:&str,source:&Path,existing:Option<&WpsFile>,progress:Option<&TransferProgress>)->Result<UploadOutcome>{
        ensure!(!name.starts_with('.') && !name.is_empty(), "WPS cannot store names beginning with a dot");
        let metadata = fs::metadata(source)?;
        ensure!(metadata.is_file(), "WPS upload source is not a regular file");
        let Some(transform) = &self.transform else {
            let file = self.upload_data(group_id, parent_id, name, source, metadata.len(), existing,progress)?;
            return Ok(UploadOutcome { file, stored_size: metadata.len(), stored_sha1: String::new() });
        };
        let work = self.state_path.as_ref().and_then(|path| path.parent().map(Path::to_path_buf)).unwrap_or_else(std::env::temp_dir);
        let (staged, stored_size) = transform.encode_to_temp(source, &work).with_context(|| format!("stage transparent transforms for WPS upload {name}"))?;
        let (stored_sha1, _, _) = hash_file(staged.path()).context("hash transformed WPS upload")?;
        let file = self.upload_data(group_id, parent_id, name, staged.path(), stored_size, existing,progress)?;
        Ok(UploadOutcome { file, stored_size, stored_sha1 })
    }

    /// Upload small in-memory content for a connection test.
    pub fn upload_bytes(&self, group_id: i64, parent_id: i64, name: &str, bytes: &[u8]) -> Result<()> {
        ensure!(!name.starts_with('.') && !name.is_empty(), "WPS upload test name is invalid");
        if let Some(transform) = &self.transform {
            let stored = transform.encode_bytes(bytes).context("transform WPS connection-test content")?;
            let mut staged = tempfile::NamedTempFile::new()?;
            staged.write_all(&stored)?;
            staged.flush()?;
            return self.upload_data(group_id, parent_id, name, staged.path(), stored.len() as u64, None,None).map(|_| ());
        }
        let mut input = tempfile::NamedTempFile::new()?;
        input.write_all(bytes)?;
        input.flush()?;
        self.upload_data(group_id, parent_id, name, input.path(), bytes.len() as u64, None,None).map(|_| ())
    }
}

fn summarize_ticket(value: &Value) -> String {
    let keys = value.as_object().map(|o| o.keys().cloned().collect::<Vec<_>>()).unwrap_or_default();
    format!("keys={keys:?}, result={}", value.get("result").and_then(Value::as_str).unwrap_or(""))
}

fn parse_content_range(value: &str) -> Result<(u64, u64, Option<u64>)> {
    let rest = value.trim().strip_prefix("bytes ").ok_or_else(|| anyhow!("unsupported Content-Range unit"))?;
    let (range, total) = rest.split_once('/').ok_or_else(|| anyhow!("missing Content-Range total"))?;
    let (start, end) = range.split_once('-').ok_or_else(|| anyhow!("missing Content-Range span"))?;
    let start: u64 = start.trim().parse().context("invalid Content-Range start")?;
    let end: u64 = end.trim().parse().context("invalid Content-Range end")?;
    ensure!(start <= end, "invalid Content-Range span");
    let total = match total.trim() {
        "*" => None,
        other => Some(other.parse::<u64>().context("invalid Content-Range total")?),
    };
    Ok((start, end, total))
}

fn read_response_exact(response: &mut reqwest::blocking::Response, body: &mut [u8]) -> Result<()> {
    let mut at = 0;
    while at < body.len() {
        match response.read(&mut body[at..]) {
            Ok(0) => break,
            Ok(n) => at += n,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    }
    ensure!(at == body.len(), "WPS range response ended after {at} of {} bytes", body.len());
    Ok(())
}

fn read_response_at(mut response: reqwest::blocking::Response, offset: u64, body: &mut [u8], expected_size: Option<u64>) -> Result<()> {
    let skipped = std::io::copy(&mut response.by_ref().take(offset), &mut std::io::sink())?;
    ensure!(skipped == offset, "WPS storage response ended before offset {offset}");
    read_response_exact(&mut response, body)?;
    if let Some(total) = expected_size {
        let end = offset + body.len() as u64;
        let remaining = total.saturating_sub(end);
        if remaining > 0 {
            let drained = std::io::copy(&mut response.by_ref().take(remaining), &mut std::io::sink())?;
            ensure!(drained == remaining, "WPS 200 fallback ended after {end}+{drained} of {total} bytes");
        }
        let mut extra = [0u8; 1];
        ensure!(response.read(&mut extra)? == 0, "WPS 200 fallback returned more than the expected {total} bytes");
    }
    Ok(())
}

fn ttl_or_default(header: &str) -> Duration {
    advertised_ttl_secs(header).map(Duration::from_secs).unwrap_or(DEFAULT_RENEWAL).max(MIN_RENEWAL)
}

fn resolve_cookie<C: WpsConfig + ?Sized>(config: &C) -> Result<String> {
    if let Some(name) = config.credential("cookie") {
        let value = std::env::var(name).with_context(|| format!("missing WPS credential environment variable {name}"))?;
        ensure!(!value.trim().is_empty(), "WPS cookie environment variable {name} is empty");
        return Ok(value.trim().to_owned());
    }
    if let Some(value) = config.option("cookie").filter(|v| !v.trim().is_empty()) {
        return Ok(value.trim().to_owned());
    }
    if let Ok(value) = std::env::var("CLOUDSYNC_WPS_COOKIE") {
        if !value.trim().is_empty() {
            return Ok(value.trim().to_owned());
        }
    }
    bail!("WPS storage requires credentials.cookie (environment variable name) or options.cookie")
}

/// Whether an explicit cookie source is configured, even if its referenced
/// environment variable is missing/empty. Explicit cookie errors must not be
/// silently masked by lower-precedence credential modes.
fn cookie_configured<C: WpsConfig + ?Sized>(config: &C) -> bool {
    config.credential("cookie").is_some()
        || config.option("cookie").is_some_and(|value| !value.trim().is_empty())
        || std::env::var("CLOUDSYNC_WPS_COOKIE").map(|value| !value.trim().is_empty()).unwrap_or(false)
}

#[derive(Debug)]
struct AuthSources {
    configured_cookie: Option<String>,
    wps_email: Option<WpsEmailLoginRequest>,
    nwafu: Option<NwafuLoginRequest>,
}

/// Resolve authentication sources in precedence order without letting a
/// partial lower-precedence credential set mask a selected/complete higher
/// mode: explicit cookie → complete `wps_email`/`wps_password` → complete
/// NWAFU.
///
/// A configured cookie whose environment variable is missing or empty is an
/// error, not a fall-through. With a cookie selected, lower modes are
/// best-effort fallback only. Without a cookie, an incomplete email credential
/// set is ignored when a complete NWAFU set exists; otherwise the
/// partial-credential error is returned.
fn resolve_auth_sources<C: WpsConfig + ?Sized>(config: &C) -> Result<AuthSources> {
    let cookie_configured = cookie_configured(config);
    let configured_cookie = match resolve_cookie(config) {
        Ok(cookie) => Some(cookie),
        Err(error) if cookie_configured => return Err(error),
        Err(_) => None,
    };
    let email_result = wps_email::resolve(config);
    let nwafu_result = resolve_nwafu(config);
    let (wps_email, nwafu) = if configured_cookie.is_some() {
        // Fallback-only credentials: a leftover or partial NWAFU/email
        // setting must not break cookie mode.
        (email_result.ok().flatten(), nwafu_result.ok().flatten())
    } else {
        match email_result {
            Ok(Some(request)) => (Some(request), nwafu_result.ok().flatten()),
            other_email => match nwafu_result {
                Ok(Some(request)) => (None, Some(request)),
                other_nwafu => {
                    if let Err(error) = other_email {
                        return Err(error);
                    }
                    if let Err(error) = other_nwafu {
                        return Err(error);
                    }
                    (None, None)
                }
            },
        }
    };
    Ok(AuthSources { configured_cookie, wps_email, nwafu })
}

/// Resolve the optional transparent transform pipeline from WPS options.
/// Both stages default to off; an enabled encrypt stage without a password is
/// rejected instead of silently storing plaintext.
fn resolve_transform<C: WpsConfig + ?Sized>(config: &C) -> Result<Option<Transform>> {
    let parsed = TransformConfig::from_sources(|key| config.option(key).map(str::to_owned), |key| config.credential(key).map(str::to_owned))?;
    if parsed.active() {
        Ok(Some(Transform::new(parsed)?))
    } else {
        Ok(None)
    }
}

/// Stream a file once to compute `(size, BLAKE3 hex, SHA-1 hex)`.
fn hash_file_blake3(path: &Path) -> Result<(u64, String, String)> {
    let mut file = File::open(path)?;
    let mut blake = blake3::Hasher::new();
    let mut sha1 = sha1::Sha1::new();
    let mut buffer = vec![0u8; 256 * 1024];
    let mut size = 0u64;
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        blake.update(&buffer[..count]);
        sha1.update(&buffer[..count]);
        size += count as u64;
    }
    Ok((size, blake.finalize().to_hex().to_string(), hex(&sha1.finalize())))
}

/// Resolve NWAFU credentials from environment-variable references or inline
/// options. Accepted names: `nwafu_username`, `nwafu_password`,
/// `nwafu_totp_secret`; when no credential reference is configured the
/// environment variables `NWAFU_USERNAME`, `NWAFU_PASSWORD`,
/// `NWAFU_TOTP_SECRET` are used as a final fallback. Partial credential sets
/// are an error rather than silently falling back to cookie-only mode.
fn resolve_nwafu<C: WpsConfig + ?Sized>(config: &C) -> Result<Option<NwafuLoginRequest>> {
    fn field<C: WpsConfig + ?Sized>(config: &C, key: &str, env_fallback: &str) -> Result<Option<String>> {
        if let Some(name) = config.credential(key) {
            let value = std::env::var(name).with_context(|| format!("missing NWAFU credential environment variable {name}"))?;
            if !value.trim().is_empty() { return Ok(Some(value)); }
        }
        if let Some(value) = config.option(key).filter(|v| !v.trim().is_empty()) {
            return Ok(Some(value.to_owned()));
        }
        Ok(std::env::var(env_fallback).ok().filter(|v| !v.trim().is_empty()))
    }
    let username = field(config, "nwafu_username", "NWAFU_USERNAME")?;
    let password = field(config, "nwafu_password", "NWAFU_PASSWORD")?;
    let totp = field(config, "nwafu_totp_secret", "NWAFU_TOTP_SECRET")?;
    if username.is_none() && password.is_none() && totp.is_none() { return Ok(None); }
    Ok(Some(NwafuLoginRequest::new(
        username.context("NWAFU login requires nwafu_username")?,
        password.context("NWAFU login requires nwafu_password")?,
        totp.context("NWAFU login requires nwafu_totp_secret")?,
    )))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hash_file(path: &Path) -> Result<(String, String, String)> {
    let mut file = File::open(path)?;
    let mut sha1 = sha1::Sha1::new();
    let mut sha256 = sha2::Sha256::new();
    let mut md5 = md5::Md5::new();
    // Keep large buffers on the heap: the Windows main thread's stack can be
    // as small as 1 MiB in debug builds.
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        sha1.update(&buffer[..count]);
        sha256.update(&buffer[..count]);
        md5.update(&buffer[..count]);
    }
    Ok((hex(&sha1.finalize()), hex(&sha256.finalize()), hex(&md5.finalize())))
}

fn normalize_etag(value: &str) -> String {
    let mut value = value.trim();
    if let Some(rest) = value.strip_prefix("W/") {
        value = rest.trim();
    }
    value.trim_matches('"').to_owned()
}

fn xml_tag(value: &str, tag: &str) -> String {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    value.find(&open).and_then(|start| {
        let rest = &value[start + open.len()..];
        rest.find(&close).map(|end| rest[..end].trim_matches('"').to_owned())
    }).unwrap_or_default()
}

/// Parse selected-folder options: comma-separated `group:file` pairs. A zero
/// file id selects an entire team/group root.
pub fn parse_folders(value: &str) -> Result<Vec<(i64, i64)>> {
    let mut out = Vec::new();
    for item in value.split(',').map(str::trim).filter(|v| !v.is_empty()) {
        let (group, file) = item.split_once(':').with_context(|| format!("invalid WPS folder selection {item:?}; expected group:file"))?;
        let group: i64 = group.parse().context("invalid WPS group id")?;
        let file: i64 = file.parse().context("invalid WPS file id")?;
        ensure!(group > 0 && file >= 0, "invalid WPS folder selection");
        if !out.contains(&(group, file)) {
            out.push((group, file));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_aliases_preserve_exact_folder_identity() {
        let old: WpsFile = serde_json::from_value(json!({"fileid":42,"filetype":"folder"})).unwrap();
        assert!(!old.is_folder());
        for type_key in ["ftype", "filetype", "type", "Type"] {
            let mut record = json!({"FileId":"42","GroupId":7,"ParentId":9,"Name":"Synthetic folder"});
            record[type_key] = json!("Folder");
            for payload in [record.clone(), json!({"fileinfo":record.clone()}), json!({"data":{"fileinfo":record.clone()}})] {
                let (file, parent_known) = decode_wps_metadata(payload, 42).unwrap();
                assert!(parent_known && file.is_folder());
                let space = folder_from_metadata(file, 7, 42, None).unwrap();
                assert_eq!((space.group_id, space.root_folder_id, space.name.as_str()), (7,42,"Synthetic folder"));
            }
        }
        for payload in [
            json!({"id":43,"ftype":"folder"}),
            json!({"id":42,"FileId":43,"ftype":"folder"}),
            json!({"id":42,"groupid":7,"GroupId":8,"ftype":"folder"}),
            json!({"id":42,"ftype":"file","Type":"folder"}),
            json!({"fileinfo":{"id":42,"ftype":"folder"},"data":{"id":42,"ftype":"file"}}),
        ] {
            assert!(decode_wps_metadata(payload, 42).is_err());
        }
    }

    #[test]
    fn metadata_missing_type_requires_matching_parent_folder() {
        let (file, parent_known) = decode_wps_metadata(json!({"id":42,"groupid":7,"parentid":9}), 42).unwrap();
        assert!(parent_known && file.ftype.is_empty());
        let matching = WpsFile { id:42, groupid:7, parentid:9, ftype:"folder".into(), ..Default::default() };
        assert!(folder_from_metadata(file.clone(), 7, 42, Some(matching.clone())).is_ok());
        assert!(folder_from_metadata(file.clone(), 8, 42, Some(matching.clone())).is_err());
        assert!(folder_from_metadata(file.clone(), 7, 42, None).is_err());
        for candidate in [
            WpsFile { id:43, ..matching.clone() },
            WpsFile { groupid:8, ..matching.clone() },
            WpsFile { parentid:0, ..matching.clone() },
            WpsFile { ftype:"file".into(), ..matching.clone() },
            WpsFile { deleted:true, ..matching.clone() },
        ] {
            assert!(folder_from_metadata(file.clone(), 7, 42, Some(candidate)).is_err());
        }
        let explicit = WpsFile { ftype:"file".into(), ..file.clone() };
        let error=folder_from_metadata(explicit,7,42,Some(matching.clone())).unwrap_err();
        assert_eq!(error.downcast_ref::<FolderResolutionError>(),Some(&FolderResolutionError::NotFolder));
        let error=folder_from_metadata(file.clone(),8,42,Some(matching.clone())).unwrap_err();
        assert_eq!(error.downcast_ref::<FolderResolutionError>(),Some(&FolderResolutionError::DifferentGroup));
        let deleted = WpsFile { deleted:true, ..file };
        assert!(folder_from_metadata(deleted, 7, 42, Some(matching)).is_err());
        assert!(!decode_wps_metadata(json!({"id":42,"groupid":7}), 42).unwrap().1);
    }

    #[test]
    fn wps_placeholder_hash_is_deterministic_and_revision_bound() {
        let identity = WpsIdentity::new("Team/report.bin", 11, 22, 3, 128, 1_700_000_000, "aabbcc");
        identity.validate().unwrap();
        assert!(crate::model::valid_hash(&identity.hash()));
        assert_eq!(identity.hash(), WpsIdentity::synthetic_hash(11, 22, 3, 128, "aabbcc"));
        assert_eq!(identity.entry().hash, identity.hash());
        assert_eq!(identity.entry().size, 128);
        assert_eq!(identity.entry().modified, 1_700_000_000_000_000_000);
        assert_eq!(identity.entry().kind, "file");
        // Every revision field contributes to the synthetic digest.
        for other in [
            WpsIdentity::new("Team/report.bin", 12, 22, 3, 128, 1_700_000_000, "aabbcc"),
            WpsIdentity::new("Team/report.bin", 11, 23, 3, 128, 1_700_000_000, "aabbcc"),
            WpsIdentity::new("Team/report.bin", 11, 22, 4, 128, 1_700_000_000, "aabbcc"),
            WpsIdentity::new("Team/report.bin", 11, 22, 3, 129, 1_700_000_000, "aabbcc"),
            WpsIdentity::new("Team/report.bin", 11, 22, 3, 128, 1_700_000_000, "aabbcd"),
        ] {
            assert_ne!(identity.hash(), other.hash());
        }
        // A rename/move changes the identity document but not its content hash.
        let moved = WpsIdentity::new("Archive/report.bin", 11, 22, 3, 128, 1_700_000_001, "aabbcc");
        assert_ne!(identity, moved);
        assert_eq!(identity.hash(), moved.hash());
        assert!(identity.same_version(&moved));
        assert!(identity.validate().is_ok());
        assert!(WpsIdentity { path: "../escape".into(), ..identity.clone() }.validate().is_err());
        assert!(WpsIdentity { provider: "CloudSync.Native".into(), ..identity.clone() }.validate().is_err());
        assert!(WpsIdentity { size: u64::MAX, ..identity }.validate().is_err());
        assert!(WpsIdentity::parsed(b"{}").is_err());
    }

    #[test]
    fn content_range_parser_accepts_bounded_and_open_ranges() {
        assert_eq!(parse_content_range("bytes 0-99/1000").unwrap(), (0, 99, Some(1000)));
        assert_eq!(parse_content_range("bytes 100-299/*").unwrap(), (100, 299, None));
        assert!(parse_content_range("items 0-1/2").is_err());
        assert!(parse_content_range("bytes 9-3/10").is_err());
        assert!(parse_content_range("bytes 0-9").is_err());
    }

    #[test]
    fn nwafu_credentials_resolution_requires_all_three_fields() {
        let partial = crate::Config::wps().with_option("nwafu_username", "student");
        assert!(resolve_nwafu(&partial).unwrap_err().to_string().contains("nwafu_password"));
        let complete = crate::Config::wps()
            .with_option("nwafu_username", "student")
            .with_option("nwafu_password", "pw")
            .with_option("nwafu_totp_secret", "BASE32SECRET");
        let request = resolve_nwafu(&complete).unwrap().unwrap();
        assert_eq!(request.username, "student");
        assert!(!request.redacted().contains("pw"));
        assert!(resolve_nwafu(&crate::Config::wps()).unwrap().is_none());
    }

    #[test]
    fn nwafu_credential_mode_reuses_persisted_session_without_login() {
        let dir = tempfile::tempdir().unwrap();
        let config = crate::Config::wps()
            .with_option("nwafu_username", "20260001")
            .with_option("nwafu_password", "pw")
            .with_option("nwafu_totp_secret", "BASE32SECRET");
        let source = format!("nwafu-login-v1:20260001:{DEFAULT_ACCOUNT}");
        let source_hash = blake3::hash(source.as_bytes()).to_hex().to_string();
        fs::write(dir.path().join("wps-session.json"), serde_json::json!({
            "source_hash": source_hash,
            "cookie": "wps_sid=persisted-cookie; kso_sid=persisted-kso",
        }).to_string()).unwrap();
        let client = WpsClient::from_config(&config, Some(dir.path())).unwrap();
        assert_eq!(client.cookie_header(), "wps_sid=persisted-cookie; kso_sid=persisted-kso");
    }

    #[test]
    fn wps_email_credential_mode_reuses_persisted_session_without_login() {
        let dir = tempfile::tempdir().unwrap();
        let missing_helper = dir.path().join("missing-helper.mjs");
        let config = crate::Config::wps()
            .with_option("wps_email", "User@Example.Test")
            .with_option("wps_password", "pw")
            .with_option("wps_email_helper", missing_helper.to_string_lossy().as_ref());
        let source = format!("wps-email-login-v1:user@example.test:{DEFAULT_ACCOUNT}");
        let source_hash = blake3::hash(source.as_bytes()).to_hex().to_string();
        fs::write(
            dir.path().join("wps-session.json"),
            serde_json::json!({
                "source_hash": source_hash,
                "cookie": "wps_sid=persisted-email-cookie; kso_sid=persisted-email-kso",
            })
            .to_string(),
        )
        .unwrap();
        let client = WpsClient::from_config(&config, Some(dir.path())).unwrap();
        assert_eq!(client.cookie_header(), "wps_sid=persisted-email-cookie; kso_sid=persisted-email-kso");

        // A session persisted for another email is not reused: the helper is
        // invoked (and here fails because the explicit path is missing).
        let other = crate::Config::wps()
            .with_option("wps_email", "other@example.test")
            .with_option("wps_password", "pw-UNIQUE")
            .with_option("wps_email_helper", missing_helper.to_string_lossy().as_ref());
        let error = WpsClient::from_config(&other, Some(dir.path())).err().expect("different email must not reuse the session");
        let message = format!("{error:#}");
        assert!(message.contains("initial WPS native email/password login failed"), "{message}");
        assert!(!message.contains("pw-UNIQUE"), "{message}");
    }

    #[test]
    fn explicit_cookie_wins_over_wps_email_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let config = crate::Config::wps()
            .with_option("cookie", "wps_sid=explicit-cookie; kso_sid=explicit-kso")
            .with_option("wps_email", "user@example.test")
            .with_option("wps_password", "pw")
            .with_option("wps_email_helper", dir.path().join("missing-helper.mjs").to_string_lossy().as_ref());
        let client = WpsClient::from_config(&config, None).unwrap();
        assert_eq!(client.cookie_header(), "wps_sid=explicit-cookie; kso_sid=explicit-kso");
    }

    #[test]
    fn auth_source_resolution_ignores_partial_lower_modes_and_keeps_explicit_cookie_errors() {
        // A selected cookie ignores partial email and partial NWAFU leftovers.
        let cookie_with_partials = crate::Config::wps()
            .with_option("cookie", "wps_sid=explicit-cookie; kso_sid=explicit-kso")
            .with_option("wps_email", "user@example.test")
            .with_option("nwafu_username", "student");
        let sources = resolve_auth_sources(&cookie_with_partials).unwrap();
        assert_eq!(sources.configured_cookie.as_deref(), Some("wps_sid=explicit-cookie; kso_sid=explicit-kso"));
        assert!(sources.wps_email.is_none() && sources.nwafu.is_none());

        // Complete email ignores a partial NWAFU leftover.
        let email_with_partial_nwafu = crate::Config::wps()
            .with_option("wps_email", "user@example.test")
            .with_option("wps_password", "pw")
            .with_option("nwafu_username", "student");
        let sources = resolve_auth_sources(&email_with_partial_nwafu).unwrap();
        assert!(sources.configured_cookie.is_none());
        assert_eq!(sources.wps_email.as_ref().map(|request| request.email.as_str()), Some("user@example.test"));
        assert!(sources.nwafu.is_none());

        // Partial email does not mask a complete NWAFU mode (Go-compatible).
        let nwafu_with_partial_email = crate::Config::wps()
            .with_option("wps_email", "user@example.test")
            .with_option("nwafu_username", "student")
            .with_option("nwafu_password", "pw")
            .with_option("nwafu_totp_secret", "BASE32SECRET");
        let sources = resolve_auth_sources(&nwafu_with_partial_email).unwrap();
        assert!(sources.wps_email.is_none());
        assert_eq!(sources.nwafu.as_ref().map(|request| request.username.as_str()), Some("student"));

        // A missing explicit cookie env var errors instead of falling through.
        let missing_cookie_env = crate::Config::wps()
            .with_option("wps_email", "user@example.test")
            .with_option("wps_password", "pw")
            .with_cookie_env("CLOUDSYNC_TEST_MISSING_COOKIE_ENV_7f3a");
        std::env::remove_var("CLOUDSYNC_TEST_MISSING_COOKIE_ENV_7f3a");
        let error = resolve_auth_sources(&missing_cookie_env).err().expect("missing explicit cookie env must error");
        let message = format!("{error:#}");
        assert!(message.contains("missing WPS credential environment variable CLOUDSYNC_TEST_MISSING_COOKIE_ENV_7f3a"), "{message}");

        // No cookie and no complete credential set: report the partial error.
        let partial_email = crate::Config::wps().with_option("wps_email", "user@example.test");
        assert!(resolve_auth_sources(&partial_email).unwrap_err().to_string().contains("wps_password"));
        let partial_nwafu = crate::Config::wps().with_option("nwafu_username", "student");
        assert!(resolve_auth_sources(&partial_nwafu).unwrap_err().to_string().contains("nwafu_password"));
    }
}


#[cfg(test)]
mod strict_directory_collector_tests {
    use super::StrictDirectoryCollector;
    use serde_json::json;
    #[test]
    fn collector_accepts_only_complete_raw_parent_bound_directory_observations(){
        let file=|id|json!({"id":id,"groupid":7,"parentid":8,"fname":"synthetic","ftype":"file","fsize":3,"fver":2,"deleted":false});
        let c=StrictDirectoryCollector::new(7,8).unwrap();
        assert!(c.finish().is_err());
        let mut ok=StrictDirectoryCollector::new(7,8).unwrap();
        assert_eq!(ok.ingest(0,&json!({"files":[file(1)],"next_offset":40})).unwrap(),Some(40));
        assert_eq!(ok.ingest(40,&json!({"files":[file(2)],"next_offset":-1})).unwrap(),None);
        let observed=ok.finish().unwrap();
        assert_eq!((observed.group_id,observed.parent_id),(7,8));
        assert_eq!(observed.files.iter().map(|f|(f.id,f.fver)).collect::<Vec<_>>(),vec![(1,2),(2,2)]);
        for key in ["groupid","parentid","fver","fsize","deleted"] {
            let mut item=file(1);item.as_object_mut().unwrap().remove(key);
            let mut bad=StrictDirectoryCollector::new(7,8).unwrap();
            assert!(bad.ingest(0,&json!({"files":[item],"next_offset":-1})).is_err());
            assert!(bad.finish().is_err());
        }
        for page in [
            json!({"next_offset":-1}),
            json!({"files":[]}),
            json!({"files":[],"next_offset":40}),
            json!({"files":[file(1),file(1)],"next_offset":-1}),
            json!({"files":[file(1)],"next_offset":0}),
        ]{
            let mut bad=StrictDirectoryCollector::new(7,8).unwrap();
            assert!(bad.ingest(0,&page).is_err());
            assert!(bad.finish().is_err());
        }
        let mut wrong=file(1);wrong["parentid"]=json!(9);
        let mut bad=StrictDirectoryCollector::new(7,8).unwrap();
        assert!(bad.ingest(0,&json!({"files":[wrong],"next_offset":-1})).is_err());
        assert!(bad.finish().is_err());
        let mut dup=StrictDirectoryCollector::new(7,8).unwrap();
        assert!(dup.ingest(0,&json!({"files":[file(1)],"next_offset":40})).is_ok());
        assert!(dup.ingest(40,&json!({"files":[file(1)],"next_offset":-1})).is_err());
        assert!(dup.finish().is_err());
        let mut empty=StrictDirectoryCollector::new(7,8).unwrap();
        assert_eq!(empty.ingest(0,&json!({"files":[],"next_offset":-1})).unwrap(),None);
        assert!(empty.finish().unwrap().files.is_empty());
    }
}
