//! Loopback HTTP bridge between the native WinFsp helper and a **direct remote
//! WPS 365 tree**.
//!
//! `cloudsync mount --storage <wps.json> <mountpoint>` (without `--root`) starts
//! this bridge, which serves the exact same `/vfs/*` protocol as the
//! direct-storage bridge in [`super::bridge`]. The bundled Go helper therefore
//! uses its ordinary `bridge` backend unchanged; every request carries a random
//! per-mount token and only `127.0.0.1` is bound.
//!
//! ## Root model
//!
//! * `options.scope = "drive"` (default): the mount root is a virtual directory
//!   listing the account's accessible WPS spaces (`list_spaces`); each space is
//!   a real folder root. Writes inside a space work; the virtual root itself
//!   cannot be modified. Use a subpath (or `scope=folders`) to mount a real
//!   folder directly at the root.
//! * `options.scope = "folders"`: the selected `options.folders` entries are
//!   mounted. One selection is mounted directly as the root (read/write);
//!   several selections appear as a virtual directory of real folder roots.
//! * A non-empty subpath (`wps:<config>:<subpath>` / `--remote-path`) resolves
//!   below that root (first component may be a space/selection label) and is
//!   mounted directly. On a writable mount missing trailing components are
//!   created; a read-only mount requires the subpath to exist.
//!
//! ## Runtime rules
//!
//! The WPS session is serialized with an async mutex. SDK visitors submitted
//! by [`run_wps`] yield on HTTP and file completions. File contents are read with
//! `read_range_with_size` in <= 4 MiB pieces (signed URL Range requests, never a
//! whole-object download for ordinary files). Writes are streamed to a local
//! temp file first (the virtual mounted file's own write stream), then
//! that same source is uploaded directly without another plaintext or wire
//! file image. SDK verifies real stream digest and source before commit.
//!
//! The bridge keeps a short-lived per-directory `path -> WpsFile` cache. A
//! stale read/upload/rename (404, version conflict, ...) invalidates the cache,
//! re-lists from the server and retries once. Mutations always re-list the
//! affected directory fresh before making decisions, so a cached file id is
//! never trusted for delete/replace. Directory deletes are recursive only after
//! every child has been explicitly deleted and a fresh listing confirms the
//! directory is empty; a directory that gains new items mid-delete is refused
//! rather than removed implicitly.

use cloudsync_store::remote_store::Config;
use anyhow::{anyhow, bail, ensure, Context, Result};
use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use super::entry_id as hash_id;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use wps365_sdk::{parse_folders, WpsClient, WpsFile, WpsSpace};

/// Maximum bytes requested from `WpsClient::read_range_with_size` per call
/// (the SDK enforces a 4 MiB ceiling). Larger helper reads are looped.
const MAX_RANGE_READ: u64 = 4 * 1024 * 1024;
/// Directory-listing / path cache TTL. The helper's own `--dir-cache-time`
/// (default 1m for the cloud profile) still applies on top of this.
const DIR_CACHE_TTL: Duration = Duration::from_secs(2);
const MAX_TREE_DEPTH: usize = 64;

pub use super::BridgeHandle as WpsBridgeHandle;

/// Narrow WPS operation surface used by the bridge. [`WpsClient`] implements
/// the real one; unit tests use an in-memory fake to exercise mount semantics
/// without a network. HTTP visitors run as cooperative dispatch jobs.
pub trait WpsMountOps: Send + Sync {
    fn list_spaces(&self) -> Result<Vec<WpsSpace>>;
    fn list_children(&self, group_id: i64, parent_id: i64) -> Result<Vec<WpsFile>>;
    fn metadata(&self, file_id: i64) -> Result<WpsFile>;
    fn read_range(&self, group_id: i64, file_id: i64, offset: u64, len: usize, expected_size: Option<u64>) -> Result<Vec<u8>>;
    fn read_range_for_path(&self, group_id: i64, file_id: i64, _rel_path: &str, offset: u64, len: usize, expected_size: Option<u64>) -> Result<Vec<u8>> {
        self.read_range(group_id, file_id, offset, len, expected_size)
    }
    fn create_folder(&self, group_id: i64, parent_id: i64, name: &str) -> Result<WpsFile>;
    fn upload_file(&self, group_id: i64, parent_id: i64, name: &str, source: &Path, existing: Option<&WpsFile>) -> Result<Option<WpsFile>>;
    fn upload_file_for_path(&self, group_id: i64, parent_id: i64, _rel_path: &str, name: &str, source: &Path, existing: Option<&WpsFile>) -> Result<Option<WpsFile>> {
        self.upload_file(group_id, parent_id, name, source, existing)
    }
    fn rename(&self, group_id: i64, file_id: i64, new_name: &str) -> Result<()>;
    fn move_node(&self, source_group: i64, file_id: i64, target_group: i64, target_parent: i64) -> Result<()>;
    fn delete_node(&self, group_id: i64, file_id: i64) -> Result<()>;

    /// Whether transparent compression/encryption is active. When true the
    /// logical (plaintext) size differs from the stored `fsize`, range reads
    /// decode the whole object (SDK behaviour), and `logical_size` is used.
    fn transform_active(&self) -> bool {
        false
    }
    /// Logical (user-visible) file size for a listed file.
    fn logical_size(&self, _group_id: i64, file: &WpsFile) -> Result<u64> {
        Ok(file.fsize.max(0) as u64)
    }
    fn logical_size_for_path(&self, group_id: i64, _rel_path: &str, file: &WpsFile) -> Result<u64> {
        self.logical_size(group_id, file)
    }
}

/// Real WPS SDK adapter. A tiny logical-size cache avoids re-decoding the same
/// transformed object for every stat/list entry.
struct SdkOps {
    client: WpsClient,
    logical_sizes: Mutex<HashMap<(i64, i64, i64, i64), u64>>,
}

impl SdkOps {
    fn new(client: WpsClient) -> Self {
        Self { client, logical_sizes: Mutex::new(HashMap::new()) }
    }

    fn upload_live_mount_source(&self,group_id:i64,parent_id:i64,relative:&str,name:&str,source:&Path,existing:Option<&WpsFile>)->Result<Option<WpsFile>>{
        use std::io::Read;
        // This is the finalized original virtual write stage, not a file
        // copied in anticipation of uploading. No second payload stage.
        let stable=Arc::new(cloudsync_base::upload_source::StableUploadSource::open(source)?);
        let file=stable.open_reader()?;
        let mut reader=cloudsync_transfer_io::file::Reader::new(&file,0)?;
        let mut b=vec![0u8;1024*1024];
        let mut proof=cloudsync_transfer_io::source::ContentProofObserver::new(stable.len());
        loop{let n=reader.read(&mut b)?;if n==0{break}proof.observe(&b[..n])?;}
        drop(reader);stable.verify_unchanged()?;
        let digest=proof.finish()?.digest();
        let len=digest.bytes;let hash=blake3::Hash::from_bytes(digest.blake3);
        let identity=wps365_sdk::client::LogicalUploadIdentity::new(len,hash);
        let opener={let stable=stable.clone();Arc::new(move||Ok(stable.open_reader()?))};
        let verify=||Ok(stable.verify_unchanged()?);
        let result=self.client.upload_ordinary_live_source_b3_observed_with_codec(group_id,parent_id,relative,name,&file,identity,existing,None,false,&verify,opener,false);
        let (outcome,_)=match result{
            Ok(outcome)=>outcome,
            Err(e) if wps365_sdk::client::is_unpublished_upload_error(&e)||wps365_sdk::client::is_pre_upload_ticket_fault(&e)=>return Err(e),
            Err(e)=>return Err(e.context(MountUploadOutcomeUnknown)),
        };
        stable.verify_no_body_content(cloudsync_transfer_io::source::ContentDigest::new(len,hash)).map_err(anyhow::Error::from).context(MountUploadOutcomeUnknown)?;
        let hint=outcome.commit_identity_hint.context(MountUploadOutcomeUnknown)?;
        let committed=outcome.file.context(MountUploadOutcomeUnknown)?;
        ensure!(committed.id>0&&committed.fver>0&&committed.id==hint.file_id&&committed.fver==hint.version,
            MountUploadOutcomeUnknown);
        let stored_sha1=outcome.stored_sha1.as_str();
        ensure!(stored_sha1.len()==40&&stored_sha1.bytes().all(|b|b.is_ascii_hexdigit()),MountUploadOutcomeUnknown);
        self.client.verify_and_settle_positive_block_receipt(group_id,parent_id,name,outcome.stored_size,stored_sha1,hint.file_id,hint.version).context(MountUploadOutcomeUnknown)?;
        Ok(Some(committed))
    }
}

#[derive(Debug)]
struct MountUploadOutcomeUnknown;
impl std::fmt::Display for MountUploadOutcomeUnknown{fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("WPS mount upload commit or source verification unresolved; do not replay")}}
impl std::error::Error for MountUploadOutcomeUnknown{}

impl WpsMountOps for SdkOps {
    fn list_spaces(&self) -> Result<Vec<WpsSpace>> {
        self.client.list_spaces()
    }
    fn list_children(&self, group_id: i64, parent_id: i64) -> Result<Vec<WpsFile>> {
        self.client.list_children(group_id, parent_id)
    }
    fn metadata(&self, file_id: i64) -> Result<WpsFile> {
        self.client.metadata(file_id)
    }
    fn read_range(&self, group_id: i64, file_id: i64, offset: u64, len: usize, expected_size: Option<u64>) -> Result<Vec<u8>> {
        self.client.read_range_with_size(group_id, file_id, offset, len, expected_size)
    }
    fn read_range_for_path(&self, group_id: i64, file_id: i64, rel_path: &str, offset: u64, len: usize, expected_size: Option<u64>) -> Result<Vec<u8>> {
        let transformed = self.client.resolve_transform_for_path(rel_path).map(|e| e.active()).unwrap_or(true);
        let bytes = match self.client.read_range_observed_for_path(group_id, file_id, rel_path, offset, len, expected_size, |_| {}) {
            Ok(b) => b,
            Err(err) => {
                if let Some(kind) = cloudsync_base::storage_transforms::classify_decrypt_failure(&err) {
                    cloudsync_base::storage_transforms::report_decrypt_error(None, rel_path, kind, true);
                }
                return Err(err);
            }
        };
        if !transformed && offset == 0 && cloudsync_base::storage_transforms::is_rclone_crypt_magic(&bytes) {
            cloudsync_base::storage_transforms::report_decrypt_error(
                None,
                rel_path,
                cloudsync_base::storage_transforms::DecryptFailureKind::MissingKey,
                true,
            );
            anyhow::bail!("encrypted WPS file {rel_path} requires decryption key");
        }
        Ok(bytes)
    }
    fn create_folder(&self, group_id: i64, parent_id: i64, name: &str) -> Result<WpsFile> {
        self.client.create_folder(group_id, parent_id, name)
    }
    fn upload_file(&self, group_id: i64, parent_id: i64, name: &str, source: &Path, existing: Option<&WpsFile>) -> Result<Option<WpsFile>> {
        self.upload_live_mount_source(group_id,parent_id,name,name,source,existing)
    }
    fn upload_file_for_path(&self, group_id: i64, parent_id: i64, rel_path: &str, name: &str, source: &Path, existing: Option<&WpsFile>) -> Result<Option<WpsFile>> {
        self.upload_live_mount_source(group_id,parent_id,rel_path,name,source,existing)
    }
    fn rename(&self, group_id: i64, file_id: i64, new_name: &str) -> Result<()> {
        self.client.rename(group_id, file_id, new_name)
    }
    fn move_node(&self, source_group: i64, file_id: i64, target_group: i64, target_parent: i64) -> Result<()> {
        self.client.move_node(source_group, file_id, target_group, target_parent)
    }
    fn delete_node(&self, group_id: i64, file_id: i64) -> Result<()> {
        self.client.delete_node(group_id, file_id)
    }
    fn transform_active(&self) -> bool {
        self.client.transform_active()
    }
    fn logical_size(&self, group_id: i64, file: &WpsFile) -> Result<u64> {
        self.logical_size_for_path(group_id, &file.fname, file)
    }
    fn logical_size_for_path(&self, group_id: i64, rel_path: &str, file: &WpsFile) -> Result<u64> {
        if !self.client.resolve_transform_for_path(rel_path).map(|e| e.active()).unwrap_or(true) {
            return Ok(file.fsize.max(0) as u64);
        }
        let key = (group_id, file.id, file.fver, file.fsize);
        if let Ok(cache) = self.logical_sizes.lock() {
            if let Some(size) = cache.get(&key) {
                return Ok(*size);
            }
        }
        // Size inspection needs a verified logical extent, not a plaintext
        // file. Use the same no-spool decoder as transformed range requests.
        let decoded = match self.client.observe_logical_b3_for_path(group_id, file.id, rel_path) {
            Ok(d) => d,
            Err(err) => {
                if let Some(kind) = cloudsync_base::storage_transforms::classify_decrypt_failure(&err) {
                    cloudsync_base::storage_transforms::report_decrypt_error(None, rel_path, kind, false);
                }
                return Err(err).with_context(|| format!("decode WPS file {} for its logical size", file.fname));
            }
        };
        ensure!(decoded.group_id==group_id&&decoded.file_id==file.id&&decoded.version==file.fver,
            "WPS logical size observation revision changed");
        if let Ok(mut cache) = self.logical_sizes.lock() {
            cache.insert(key, decoded.size);
        }
        Ok(decoded.size)
    }
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self { status, message: message.into() }
    }
    fn from_wps(err: anyhow::Error) -> Self {
        let status = classify_wps_error(&err);
        let message = format!("{err:#}");
        eprintln!("WPS mount bridge operation failed (HTTP {}): {message}", status.as_u16());
        Self { status, message }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({"error": self.message}))).into_response()
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ApiError {}

fn find_api_error(err: &anyhow::Error) -> Option<&wps365_sdk::ApiError> {
    err.chain().find_map(|cause| cause.downcast_ref::<wps365_sdk::ApiError>())
}

fn classify_wps_error(err: &anyhow::Error) -> StatusCode {
    // A response may have been lost after commit. The mutation retry loop
    // treats 404/409 as refresh-and-retry, so classify this typed outcome
    // before parsing any nested provider status/text.
    if err.is::<MountUploadOutcomeUnknown>(){return StatusCode::INTERNAL_SERVER_ERROR;}
    if err.is::<cloudsync_base::upload_source::UploadSourceError>(){return StatusCode::LOCKED;}
    let text = format!("{err:#}");
    let lower = text.to_ascii_lowercase();
    let api = find_api_error(err);
    let status = api.map(|e| e.status).unwrap_or(0);
    let result = api.map(|e| e.result.to_ascii_lowercase()).unwrap_or_default();
    let not_found = |r: &str| {
        r.contains("notfound")
            || r.contains("not_found")
            || r.contains("notexist")
            || r.contains("not_exist")
            || r.contains("nonexist")
            || r.contains("noexist")
    };
    let conflict = |r: &str| r.contains("conflict") || r.contains("already") || r.contains("duplicate") || r.contains("collide") || r == "exist" || r == "exists";
    if status == 404 || not_found(&result) || lower.contains("not found") || lower.contains("does not exist") || lower.contains("no longer exists") || lower.contains("vanished") || lower.contains("unknown file") {
        return StatusCode::NOT_FOUND;
    }
    if status == 409 || conflict(&result) || lower.contains("already exists") || lower.contains("version conflict") || lower.contains("target changed") || lower.contains("collides with existing") || lower.contains("differs from expected") {
        return StatusCode::CONFLICT;
    }
    if status == 401 || status == 403 || result.contains("login") || result.contains("tokeninvalid") || result.contains("tokenexpired") || result.contains("invalidwpssid") {
        return StatusCode::FORBIDDEN;
    }
    if status == 400 || status == 413 || status == 422 {
        return StatusCode::BAD_REQUEST;
    }
    StatusCode::INTERNAL_SERVER_ERROR
}

#[cfg(test)]
#[test]
fn real_mount_upload_unknown_result_never_maps_to_mutation_retry(){
    let error=anyhow!("provider returned 404 not found").context(MountUploadOutcomeUnknown);
    assert_eq!(classify_wps_error(&error),StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!status_is_retryable_mutation(classify_wps_error(&error)));
    let busy=anyhow::Error::new(cloudsync_base::upload_source::UploadSourceError::Busy);
    assert_eq!(classify_wps_error(&busy),StatusCode::LOCKED);
    assert!(!status_is_retryable_mutation(classify_wps_error(&busy)));
}
fn retryable(status: StatusCode) -> bool {
    matches!(status, StatusCode::NOT_FOUND | StatusCode::CONFLICT | StatusCode::INTERNAL_SERVER_ERROR)
}

fn status_is_retryable_mutation(status: StatusCode) -> bool {
    matches!(status, StatusCode::NOT_FOUND | StatusCode::CONFLICT)
}

fn validate_rel(raw: &str) -> Result<String, ApiError> {
    let rel = raw.trim().trim_matches(['/', '\\']).replace('\\', "/");
    // The helper always addresses the mounted root as ".". Accept it (and an
    // empty path) as the root for both this bridge and the shared protocol.
    if rel.is_empty() || rel == "." {
        return Ok(String::new());
    }
    for part in rel.split('/') {
        if part.is_empty() || part == "." || part == ".." || part.contains('\0') {
            return Err(ApiError::new(StatusCode::BAD_REQUEST, format!("invalid WPS path {raw:?}")));
        }
    }
    Ok(rel)
}

fn parent_and_name(rel: &str) -> (&str, &str) {
    match rel.rsplit_once('/') {
        Some((parent, name)) => (parent, name),
        None => ("", rel),
    }
}

fn safe_label(name: &str, fallback: i64) -> String {
    let mut out: String = name
        .trim()
        .chars()
        .map(|c| if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') { '_' } else { c })
        .collect();
    out = out.trim().trim_end_matches('.').trim().to_owned();
    if out.is_empty() {
        out = format!("WPS item {fallback}");
    }
    if out.chars().count() > 150 {
        out = out.chars().take(150).collect();
    }
    out
}

#[derive(Clone, Debug)]
struct VirtualEntry {
    label: String,
    raw_name: String,
    group: i64,
    folder_id: i64,
}

#[derive(Clone, Debug)]
enum Root {
    Real { group: i64, folder_id: i64 },
    Virtual { entries: Vec<VirtualEntry> },
}

struct DirCache {
    children: Vec<WpsFile>,
    names: HashMap<String, usize>,
    loaded: Instant,
}

struct BridgeState {
    root: Root,
    dirs: HashMap<(i64, i64), DirCache>,
    ext_rules: cloudsync_base::extension_rules::SuffixRules,
}

#[derive(Clone, Debug)]
struct Located {
    /// Actual group of the object.
    group: i64,
    /// Group/parent folder through which the path was resolved (used to
    /// invalidate the right listing and to report `same parent`).
    parent_group: i64,
    parent_id: i64,
    file: WpsFile,
}

enum Resolved {
    Root,
    VirtualEntry { index: usize },
    Node(Located),
}

type AppState = Arc<WpsBridgeCore>;

struct WpsBridgeCore {
    ops: Arc<dyn WpsMountOps>,
    state: tokio::sync::Mutex<BridgeState>,
    token: String,
    read_only: bool,
    ext_rules: cloudsync_base::extension_rules::SuffixRules,
}

impl BridgeState {
    fn new(root: Root) -> Self {
        Self { root, dirs: HashMap::new(), ext_rules: cloudsync_base::extension_rules::SuffixRules::default() }
    }
}

impl WpsBridgeCore {
    fn lock(&self) -> Result<tokio::sync::MutexGuard<'_, BridgeState>, ApiError> {
        Ok(cloudsync_transfer_io::wait(self.state.lock()))
    }

    fn ensure_writable(&self) -> Result<(), ApiError> {
        if self.read_only {
            return Err(ApiError::new(StatusCode::FORBIDDEN, "mount is read-only"));
        }
        Ok(())
    }

    fn root_entry(&self, state: &BridgeState) -> Value {
        let (id, _) = match &state.root {
            Root::Real { group, folder_id } => (hash_id(&["wps-root", &group.to_string(), &folder_id.to_string()]), 0),
            Root::Virtual { .. } => (hash_id(&["wps-virtual-root"]), 0),
        };
        entry_json("", id, 0, 0.0, true)
    }

    fn new(ops: Arc<dyn WpsMountOps>, config: &Config, remote_path: &str, read_only: bool) -> Result<Self> {
        let scope = config.options.get("scope").map(|s| s.trim().to_ascii_lowercase()).unwrap_or_else(|| "drive".into());
        ensure!(matches!(scope.as_str(), "drive" | "folders"), "WPS option scope must be 'drive' or 'folders', got {scope:?}");
        let sub = validate_rel(remote_path).map_err(|e| anyhow!(e.message))?;

        let mut entries: Vec<VirtualEntry> = Vec::new();
        let mut single: Option<(i64, i64)> = None;
        let mut root = match scope.as_str() {
            "folders" => {
                let folders = config.options.get("folders").cloned().unwrap_or_default();
                let selections = parse_folders(&folders).context("parse WPS options.folders")?;
                ensure!(!selections.is_empty(), "WPS folders scope requires at least one selected folder in options.folders");
                let need_spaces = selections.iter().any(|(_, file_id)| *file_id == 0);
                let spaces = if need_spaces { Some(ops.list_spaces().context("list WPS spaces for mount")?) } else { None };
                for (group_id, file_id) in &selections {
                    if *file_id == 0 {
                        let space = spaces
                            .as_ref()
                            .and_then(|all| all.iter().find(|s| s.group_id == *group_id))
                            .with_context(|| format!("WPS group {group_id} is not accessible"))?;
                        push_virtual(&mut entries, &space.name, space.group_id, space.root_folder_id);
                    } else {
                        let file = ops.metadata(*file_id).with_context(|| format!("resolve selected WPS folder {file_id}"))?;
                        ensure!(file.is_folder(), "WPS selection {file_id} is not a folder");
                        let actual = if file.groupid != 0 { file.groupid } else { *group_id };
                        ensure!(*group_id == 0 || actual == *group_id, "WPS folder {file_id} belongs to a different group");
                        push_virtual(&mut entries, &file.fname, actual, file.id);
                    }
                }
                if entries.len() == 1 {
                    let e = entries.remove(0);
                    single = Some((e.group, e.folder_id));
                }
                if let Some((group, folder_id)) = single {
                    Root::Real { group, folder_id }
                } else {
                    Root::Virtual { entries }
                }
            }
            _ => {
                let spaces = ops.list_spaces().context("list WPS spaces for mount")?;
                ensure!(!spaces.is_empty(), "WPS account has no accessible spaces");
                for space in &spaces {
                    push_virtual(&mut entries, &space.name, space.group_id, space.root_folder_id);
                }
                Root::Virtual { entries }
            }
        };
        if let Root::Virtual { entries: virtuals } = &mut root {
            // Deterministic root order (case-insensitive label, then exact).
            virtuals.sort_by(|a, b| a.label.to_lowercase().cmp(&b.label.to_lowercase()).then_with(|| a.label.cmp(&b.label)));
        }

        let mut state = BridgeState::new(root.clone());
        if !sub.is_empty() {
            let (group, folder_id) = resolve_or_create_subpath(&ops, &mut state, &sub, read_only)?;
            root = Root::Real { group, folder_id };
            state.root = root;
            state.dirs.clear();
        }

        let ext_rules = match config.options.get("extension_rules").map(|s| s.trim()).filter(|s| !s.is_empty()) {
            Some(raw) => cloudsync_base::extension_rules::SuffixRules::parse(raw).context("parse extension_rules for WPS mount bridge")?,
            None => cloudsync_base::extension_rules::worker().clone(),
        };
        state.ext_rules = ext_rules.clone();
        let token = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
        Ok(Self { ops, state: tokio::sync::Mutex::new(state), token, read_only, ext_rules })
    }
}

fn push_virtual(entries: &mut Vec<VirtualEntry>, raw_name: &str, group: i64, folder_id: i64) {
    let base = safe_label(raw_name, if folder_id != 0 { folder_id } else { group });
    let mut label = base.clone();
    let mut n = 2usize;
    while entries.iter().any(|e| e.label.eq_ignore_ascii_case(&label)) {
        label = format!("{base} ({n})");
        n += 1;
    }
    entries.push(VirtualEntry { label, raw_name: raw_name.trim().to_owned(), group, folder_id });
}

fn entry_json(name: &str, id: String, size: u64, modified_unix: f64, is_dir: bool) -> Value {
    json!({
        "name": name,
        "size": if is_dir { 0 } else { size as i64 },
        "modified_unix": modified_unix,
        "is_dir": is_dir,
        "id": id,
    })
}

fn modified_unix(file: &WpsFile) -> f64 {
    let raw = file.mtime;
    if raw <= 0 {
        0.0
    } else if raw > 100_000_000_000 {
        raw as f64 / 1000.0
    } else {
        raw as f64
    }
}

fn virtual_entry(state: &BridgeState, index: usize) -> Result<&VirtualEntry, ApiError> {
    match &state.root {
        Root::Virtual { entries } => entries.get(index).ok_or_else(|| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "stale virtual WPS entry")),
        Root::Real { .. } => Err(ApiError::new(StatusCode::NOT_FOUND, "virtual WPS entry is not available")),
    }
}

/// Load (or refresh) one real WPS folder's children into the path cache.
fn ensure_dir_loaded(ops: &Arc<dyn WpsMountOps>, state: &mut BridgeState, group: i64, parent_id: i64, fresh: bool) -> Result<(), ApiError> {
    if !fresh {
        if let Some(cache) = state.dirs.get(&(group, parent_id)) {
            if cache.loaded.elapsed() < DIR_CACHE_TTL {
                return Ok(());
            }
        }
    }
    let mut children = ops.list_children(group, parent_id).map_err(ApiError::from_wps)?;
    for child in &mut children {
        if child.groupid == 0 {
            child.groupid = group;
        }
        if child.parentid == 0 {
            child.parentid = parent_id;
        }
    }
    children.retain(|c| !c.deleted && c.id != 0);
    children.sort_by(|a, b| a.fname.to_lowercase().cmp(&b.fname.to_lowercase()).then_with(|| a.fname.cmp(&b.fname)).then_with(|| a.id.cmp(&b.id)));
    let mut names: HashMap<String, usize> = HashMap::new();
    let mut deduped: Vec<WpsFile> = Vec::with_capacity(children.len());
    for child in children {
        let key = child.fname.to_lowercase();
        if names.contains_key(&key) {
            // WPS allows duplicate names in one folder; a Windows directory
            // cannot. Expose the first deterministic entry (sorted by name/id).
            continue;
        }
        names.insert(key, deduped.len());
        deduped.push(child);
    }
    state.dirs.insert((group, parent_id), DirCache { children: deduped, names, loaded: Instant::now() });
    Ok(())
}

fn find_child(ops: &Arc<dyn WpsMountOps>, state: &mut BridgeState, group: i64, parent_id: i64, name: &str, fresh: bool) -> Result<Option<WpsFile>, ApiError> {
    ensure_dir_loaded(ops, state, group, parent_id, fresh)?;
    let Some(cache) = state.dirs.get(&(group, parent_id)) else { return Ok(None) };
    let Some(&idx) = cache.names.get(&name.to_lowercase()) else { return Ok(None) };
    Ok(cache.children.get(idx).cloned())
}

fn find_child_ext(ops: &Arc<dyn WpsMountOps>, state: &mut BridgeState, group: i64, parent_id: i64, name: &str, ext_rules: &cloudsync_base::extension_rules::SuffixRules, fresh: bool) -> Result<Option<WpsFile>, ApiError> {
    if let Some(hit) = find_child(ops, state, group, parent_id, name, fresh)? {
        return Ok(Some(hit));
    }
    let mapped = ext_rules.stored(name, cloudsync_base::processor_policy::NameMode::Plain).ok();
    if let Some(ref m) = mapped {
        if m.as_ref() != name {
            if let Some(hit) = find_child(ops, state, group, parent_id, m.as_ref(), fresh)? {
                return Ok(Some(hit));
            }
        }
    }
    let base = mapped.as_deref().unwrap_or(name);
    let clsy_candidate = format!("{base}.{}", cloudsync_base::extension_rules::DEFAULT_SUFFIX);
    if !base.eq_ignore_ascii_case(&clsy_candidate) {
        if let Some(hit) = find_child(ops, state, group, parent_id, &clsy_candidate, fresh)? {
            return Ok(Some(hit));
        }
    }
    if cloudsync_base::extension_rules::needs_dotfile_compat(name) {
        let dot_clsy = format!(
            "{}{name}.{}",
            cloudsync_base::extension_rules::DOTFILE_COMPAT_PREFIX,
            cloudsync_base::extension_rules::DEFAULT_SUFFIX
        );
        if let Some(hit) = find_child(ops, state, group, parent_id, &dot_clsy, fresh)? {
            return Ok(Some(hit));
        }
    }
    Ok(None)
}

fn temporary_move_name(ops: &Arc<dyn WpsMountOps>, state: &mut BridgeState, group: i64, parent_id: i64, file_id: i64) -> Result<String, ApiError> {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    for round in 0..32u32 {
        let candidate = format!("cloudsync-move-{file_id}-{nonce:x}-{round}");
        if find_child(ops, state, group, parent_id, &candidate, true)?.is_none() {
            return Ok(candidate);
        }
    }
    Err(ApiError::new(StatusCode::CONFLICT, "could not allocate a temporary WPS name for move"))
}

/// Walk real parent IDs from `(group, parent)` up to a space root and report
/// whether `ancestor` is among them. Used to block moving a folder into its
/// own subtree even when virtual-root aliases make the path strings differ.
fn folder_is_within(ops: &Arc<dyn WpsMountOps>, ancestor_group: i64, ancestor_id: i64, mut group: i64, mut parent: i64) -> Result<bool, ApiError> {
    for _ in 0..MAX_TREE_DEPTH {
        if group == ancestor_group && parent == ancestor_id {
            return Ok(true);
        }
        if parent == 0 {
            return Ok(false);
        }
        let node = ops.metadata(parent).map_err(ApiError::from_wps)?;
        let next_group = if node.groupid != 0 { node.groupid } else { group };
        if node.parentid == parent {
            return Ok(false);
        }
        parent = node.parentid;
        group = next_group;
    }
    Ok(false)
}

fn list_children_fresh(ops: &Arc<dyn WpsMountOps>, state: &mut BridgeState, group: i64, dir_id: i64) -> Result<Vec<WpsFile>, ApiError> {
    ensure_dir_loaded(ops, state, group, dir_id, true)?;
    Ok(state.dirs.get(&(group, dir_id)).map(|c| c.children.clone()).unwrap_or_default())
}

/// Resolve a path to its object metadata, case-insensitively within each
/// folder. `fresh` bypasses/refreshes every listing along the path.
fn resolve(ops: &Arc<dyn WpsMountOps>, state: &mut BridgeState, raw: &str, fresh: bool) -> Result<Option<Resolved>, ApiError> {
    let rel = validate_rel(raw)?;
    if rel.is_empty() {
        return Ok(Some(Resolved::Root));
    }
    let parts: Vec<&str> = rel.split('/').collect();
    let (mut group, mut parent, start) = match &state.root {
        Root::Real { group, folder_id } => (*group, *folder_id, 0usize),
        Root::Virtual { entries } => {
            let found = entries.iter().position(|e| e.label == parts[0])
                .or_else(|| entries.iter().position(|e| e.label.eq_ignore_ascii_case(parts[0])))
                .or_else(|| entries.iter().position(|e| e.raw_name.eq_ignore_ascii_case(parts[0])));
            let Some(index) = found else { return Ok(None) };
            let entry = entries[index].clone();
            if parts.len() == 1 {
                return Ok(Some(Resolved::VirtualEntry { index }));
            }
            (entry.group, entry.folder_id, 1usize)
        }
    };
    let ext_rules = state.ext_rules.clone();
    for (i, part) in parts.iter().enumerate().skip(start) {
        let is_last = i + 1 == parts.len();
        let Some(file) = (if is_last {
            find_child_ext(ops, state, group, parent, part, &ext_rules, fresh)?
        } else {
            find_child(ops, state, group, parent, part, fresh)?
        }) else { return Ok(None) };
        let actual_group = if file.groupid != 0 { file.groupid } else { group };
        if is_last {
            return Ok(Some(Resolved::Node(Located { group: actual_group, parent_group: group, parent_id: parent, file })));
        }
        if !file.is_folder() {
            return Ok(None);
        }
        group = actual_group;
        parent = file.id;
    }
    Ok(None)
}

fn resolve_dir_identity(ops: &Arc<dyn WpsMountOps>, state: &mut BridgeState, raw: &str, fresh: bool) -> Result<(i64, i64), ApiError> {
    let rel = validate_rel(raw)?;
    if rel.is_empty() {
        return match &state.root {
            Root::Real { group, folder_id } => Ok((*group, *folder_id)),
            Root::Virtual { .. } => Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "the WPS drive root is a virtual list of spaces; choose a space/folder path, mount a subpath, or use WPS scope=folders",
            )),
        };
    }
    match resolve(ops, state, &rel, fresh)? {
        None => Err(ApiError::new(StatusCode::NOT_FOUND, format!("WPS folder not found: {rel}"))),
        Some(Resolved::Root) => match &state.root {
            Root::Real { group, folder_id } => Ok((*group, *folder_id)),
            Root::Virtual { .. } => Err(ApiError::new(StatusCode::FORBIDDEN, "the WPS drive root is virtual")),
        },
        Some(Resolved::VirtualEntry { index }) => {
            let e = virtual_entry(state, index)?.clone();
            Ok((e.group, e.folder_id))
        }
        Some(Resolved::Node(loc)) => {
            if loc.file.is_folder() {
                Ok((loc.group, loc.file.id))
            } else {
                Err(ApiError::new(StatusCode::BAD_REQUEST, format!("not a WPS folder: {rel}")))
            }
        }
    }
}

fn resolve_parent_for_create(ops: &Arc<dyn WpsMountOps>, state: &mut BridgeState, rel: &str) -> Result<(i64, i64, String), ApiError> {
    let (parent_rel, name) = parent_and_name(rel);
    if name.is_empty() || name == "." || name == ".." || name.contains('\0') || name.contains('/') || name.contains('\\') {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, format!("invalid WPS item name {name:?}")));
    }
    let (group, parent_id) = resolve_dir_identity(ops, state, parent_rel, true)?;
    Ok((group, parent_id, name.to_owned()))
}

fn resolve_or_create_subpath(ops: &Arc<dyn WpsMountOps>, state: &mut BridgeState, sub: &str, read_only: bool) -> Result<(i64, i64)> {
    let parts: Vec<&str> = sub.split('/').collect();
    let (mut group, mut parent, start) = match &state.root {
        Root::Real { group, folder_id } => (*group, *folder_id, 0usize),
        Root::Virtual { entries } => {
            let first = parts[0];
            let found = entries.iter().position(|e| e.label == first)
                .or_else(|| entries.iter().position(|e| e.label.eq_ignore_ascii_case(first)))
                .or_else(|| entries.iter().position(|e| e.raw_name.eq_ignore_ascii_case(first)));
            let Some(index) = found else {
                bail!("WPS remote path {sub:?}: no accessible space or selected folder named {first:?}");
            };
            let entry = entries[index].clone();
            (entry.group, entry.folder_id, 1usize)
        }
    };
    for part in parts.iter().skip(start) {
        let existing = find_child(ops, state, group, parent, part, true)?;
        match existing {
            Some(file) if file.is_folder() => {
                group = if file.groupid != 0 { file.groupid } else { group };
                parent = file.id;
            }
            Some(_) => bail!("WPS remote path {sub:?}: {part:?} is a file, not a folder"),
            None => {
                if read_only {
                    bail!("WPS remote path {sub:?} does not exist and the mount is read-only");
                }
                let created = ops.create_folder(group, parent, part).with_context(|| format!("create missing WPS remote path component {part:?}"))?;
                let old_group_parent = (group, parent);
                group = if created.groupid != 0 { created.groupid } else { group };
                parent = created.id;
                state.dirs.remove(&old_group_parent);
            }
        }
    }
    Ok((group, parent))
}

fn logical_size(ops: &Arc<dyn WpsMountOps>, group: i64, file: &WpsFile) -> Result<u64, ApiError> {
    if file.is_folder() {
        return Ok(0);
    }
    if !ops.transform_active() {
        return Ok(file.fsize.max(0) as u64);
    }
    // The helper uses this size to materialize the entire plaintext before editing.
    ops.logical_size(group, file).map_err(ApiError::from_wps)
}

fn node_json(ops: &Arc<dyn WpsMountOps>, loc: &Located, ext_rules: &cloudsync_base::extension_rules::SuffixRules) -> Result<Value, ApiError> {
    let is_dir = loc.file.is_folder();
    let name = if loc.file.fname.is_empty() {
        String::new()
    } else if !is_dir {
        ext_rules.logical(&loc.file.fname, cloudsync_base::processor_policy::NameMode::Plain, None)
            .map(|c| c.to_owned())
            .unwrap_or_else(|_| loc.file.fname.clone())
    } else {
        loc.file.fname.clone()
    };
    let size = logical_size(ops, loc.group, &loc.file)?;
    Ok(entry_json(&name, hash_id(&["wps", &loc.group.to_string(), &loc.file.id.to_string()]), size, modified_unix(&loc.file), is_dir))
}

fn virtual_entry_json(e: &VirtualEntry) -> Value {
    entry_json(
        &e.label,
        hash_id(&["wps-virtual", &e.group.to_string(), &e.folder_id.to_string(), &e.raw_name]),
        0,
        0.0,
        true,
    )
}

fn list_dir_entries(ops: &Arc<dyn WpsMountOps>, state: &mut BridgeState, group: i64, parent_id: i64, ext_rules: &cloudsync_base::extension_rules::SuffixRules) -> Result<Vec<Value>, ApiError> {
    ensure_dir_loaded(ops, state, group, parent_id, false)?;
    let children = state.dirs.get(&(group, parent_id)).map(|c| c.children.clone()).unwrap_or_default();
    let mut out = Vec::with_capacity(children.len());
    for file in &children {
        let actual = if file.groupid != 0 { file.groupid } else { group };
        let is_dir = file.is_folder();
        let size = logical_size(ops, actual, file)?;
        let display_name = if !is_dir {
            ext_rules.logical(&file.fname, cloudsync_base::processor_policy::NameMode::Plain, None)
                .map(|c| c.to_owned())
                .unwrap_or_else(|_| file.fname.clone())
        } else {
            file.fname.clone()
        };
        out.push(entry_json(&display_name, hash_id(&["wps", &actual.to_string(), &file.id.to_string()]), size, modified_unix(file), is_dir));
    }
    Ok(out)
}

impl WpsBridgeCore {
    /// Resolve an in-mount `.strm` file target (including OpenList `http(s)://<host>/d/...`).
    fn resolve_strm_rel(&self, state: &mut BridgeState, rel: &str) -> Result<String, ApiError> {
        if !cloudsync_base::links::is_strm_name(rel) {
            return Ok(rel.to_owned());
        }
        let resolved = cloudsync_base::links::resolve_strm_chain(rel, |cur| {
            let located = match resolve(&self.ops, state, cur, false).ok()?? {
                Resolved::Node(loc) => loc,
                _ => return None,
            };
            if located.file.is_folder() {
                return None;
            }
            let size = located.file.fsize.max(0) as u64;
            if size == 0 || size > cloudsync_base::links::MAX_STRM_BYTES {
                return None;
            }
            let bytes = self.ops.read_range_for_path(located.group, located.file.id, cur, 0, size as usize, Some(size)).ok()?;
            String::from_utf8(bytes).ok()
        });
        Ok(resolved.unwrap_or_else(|| rel.to_owned()))
    }

    /// `stat` handler logic. A cache miss refreshes its parent listing once so
    /// newly created remote files appear without waiting for the TTL.
    fn stat(&self, raw: &str) -> Result<Value, ApiError> {
        let mut state = self.lock()?;
        let rel = validate_rel(raw)?;
        if rel.is_empty() {
            return Ok(self.root_entry(&state));
        }
        let effective = self.resolve_strm_rel(&mut state, &rel)?;
        let resolved = match resolve(&self.ops, &mut state, &effective, false)? {
            Some(r) => Some(r),
            None => resolve(&self.ops, &mut state, &effective, true)?,
        };
        match resolved {
            None => Err(ApiError::new(StatusCode::NOT_FOUND, format!("not found: {raw}"))),
            Some(Resolved::Root) => Ok(self.root_entry(&state)),
            Some(Resolved::VirtualEntry { index }) => Ok(virtual_entry_json(virtual_entry(&state, index)?)),
            Some(Resolved::Node(loc)) => node_json(&self.ops, &loc, &self.ext_rules),
        }
    }

    fn list(&self, raw: &str) -> Result<Value, ApiError> {
        let mut state = self.lock()?;
        let rel = validate_rel(raw)?;
        let effective = self.resolve_strm_rel(&mut state, &rel)?;
        let resolved = match resolve(&self.ops, &mut state, &effective, false)? {
            Some(r) => Some(r),
            None => resolve(&self.ops, &mut state, &effective, true)?,
        };
        let entries = match resolved {
            None => return Err(ApiError::new(StatusCode::NOT_FOUND, format!("not found: {raw}"))),
            Some(Resolved::Root) => match &state.root {
                Root::Virtual { entries: virtuals } => {
                    let virtuals = virtuals.clone();
                    virtuals.iter().map(virtual_entry_json).collect()
                }
                Root::Real { group, folder_id } => {
                    let (group, folder_id) = (*group, *folder_id);
                    list_dir_entries(&self.ops, &mut state, group, folder_id, &self.ext_rules)?
                }
            },
            Some(Resolved::VirtualEntry { index }) => {
                let e = virtual_entry(&state, index)?.clone();
                list_dir_entries(&self.ops, &mut state, e.group, e.folder_id, &self.ext_rules)?
            }
            Some(Resolved::Node(loc)) => {
                if !loc.file.is_folder() {
                    return Err(ApiError::new(StatusCode::BAD_REQUEST, format!("not a WPS folder: {raw}")));
                }
                list_dir_entries(&self.ops, &mut state, loc.group, loc.file.id, &self.ext_rules)?
            }
        };
        Ok(json!({"entries": entries}))
    }

    fn read(&self, raw: &str, offset: u64, length: Option<u64>) -> Result<Vec<u8>, ApiError> {
        let mut state = self.lock()?;
        let rel = validate_rel(raw)?;
        if rel.is_empty() {
            return Err(ApiError::new(StatusCode::BAD_REQUEST, format!("{raw} is a directory")));
        }
        let rel = self.resolve_strm_rel(&mut state, &rel)?;
        let mut last_error: Option<ApiError> = None;
        for attempt in 0..2 {
            let located = match resolve(&self.ops, &mut state, &rel, attempt > 0)? {
                Some(Resolved::Node(loc)) => loc,
                Some(Resolved::VirtualEntry { .. }) | Some(Resolved::Root) => {
                    return Err(ApiError::new(StatusCode::BAD_REQUEST, format!("{raw} is a directory")));
                }
                None => {
                    if attempt == 0 {
                        state.dirs.clear();
                        continue;
                    }
                    return Err(ApiError::new(StatusCode::NOT_FOUND, format!("not found: {raw}")));
                }
            };
            if located.file.is_folder() {
                return Err(ApiError::new(StatusCode::BAD_REQUEST, format!("{raw} is a directory")));
            }
            let stored_size = located.file.fsize.max(0) as u64;
            let logical = logical_size(&self.ops, located.group, &located.file)?;
            if offset >= logical {
                return Ok(Vec::new());
            }
            let remaining = logical - offset;
            let len = length.map(|requested| requested.min(remaining)).unwrap_or(remaining);
            let end = offset.checked_add(len).ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "WPS read range overflow"))?;
            let mut out = Vec::with_capacity(len.min(64 * 1024 * 1024) as usize);
            let mut pos = offset;
            let mut failed: Option<ApiError> = None;
            while pos < end {
                let want = (end - pos).min(MAX_RANGE_READ) as usize;
                match self.ops.read_range_for_path(located.group, located.file.id, &rel, pos, want, Some(stored_size)) {
                    Ok(part) if part.len() == want => {
                        out.extend_from_slice(&part);
                        pos += want as u64;
                    }
                    Ok(part) => {
                        failed = Some(ApiError::new(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("short WPS read for {raw} at offset {pos}: got {} of {want} bytes", part.len()),
                        ));
                        break;
                    }
                    Err(err) => {
                        let mapped = ApiError::from_wps(err);
                        if mapped.status == StatusCode::NOT_FOUND {
                            // The cached file id/size may be stale (deleted or
                            // replaced externally): refresh and retry once.
                            state.dirs.clear();
                        }
                        failed = Some(mapped);
                        break;
                    }
                }
            }
            match failed {
                None => return Ok(out),
                Some(err) if attempt == 0 && retryable(err.status) => {
                    state.dirs.clear();
                    last_error = Some(err);
                }
                Some(err) => return Err(err),
            }
        }
        Err(last_error.unwrap_or_else(|| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, format!("WPS read failed for {raw}"))))
    }

    fn write_file(&self, raw: &str, tmp: &Path, overwrite: bool, expected_size: Option<u64>) -> Result<(), ApiError> {
        self.ensure_writable()?;
        let rel = validate_rel(raw)?;
        if rel.is_empty() {
            return Err(ApiError::new(StatusCode::BAD_REQUEST, "cannot replace the mounted WPS root"));
        }
        if let Some(expected) = expected_size {
            let actual = std::fs::metadata(tmp).map(|m| m.len()).unwrap_or(0);
            if expected != actual {
                return Err(ApiError::new(StatusCode::BAD_REQUEST, format!("upload size mismatch: got {actual}, expected {expected}")));
            }
        }
        let mut state = self.lock()?;
        let mut last_error: Option<ApiError> = None;
        for attempt in 0..2 {
            let (group, parent_id, name) = match resolve_parent_for_create(&self.ops, &mut state, &rel) {
                Ok(v) => v,
                Err(err) if attempt == 0 && err.status == StatusCode::NOT_FOUND => {
                    state.dirs.clear();
                    last_error = Some(err);
                    continue;
                }
                Err(err) => return Err(err),
            };
            let existing = match find_child_ext(&self.ops, &mut state, group, parent_id, &name, &self.ext_rules, true) {
                Ok(v) => v,
                Err(err) if attempt == 0 && retryable(err.status) => {
                    state.dirs.clear();
                    last_error = Some(err);
                    continue;
                }
                Err(err) => return Err(err),
            };
            if let Some(file) = &existing {
                if file.is_folder() {
                    return Err(ApiError::new(StatusCode::CONFLICT, format!("a WPS folder exists at {raw}")));
                }
                if !overwrite {
                    return Err(ApiError::new(StatusCode::CONFLICT, format!("already exists: {raw}")));
                }
            }
            let upload_name = match &existing {
                Some(file) => file.fname.clone(),
                None => self.ext_rules.stored(&name, cloudsync_base::processor_policy::NameMode::Plain)
                    .map(|c| c.into_owned())
                    .unwrap_or_else(|_| name.clone()),
            };
            match self.ops.upload_file_for_path(group, parent_id, &rel, &upload_name, tmp, existing.as_ref()) {
                Ok(_) => {
                    state.dirs.remove(&(group, parent_id));
                    return Ok(());
                }
                Err(err) => {
                    let mapped = ApiError::from_wps(err);
                    state.dirs.remove(&(group, parent_id));
                    if attempt == 0 && status_is_retryable_mutation(mapped.status) {
                        // Conflict may mean a concurrent create/update: the
                        // next attempt re-lists and retries as an update (when
                        // overwrite is allowed) or reports a fresh conflict.
                        last_error = Some(mapped);
                        continue;
                    }
                    return Err(mapped);
                }
            }
        }
        Err(last_error.unwrap_or_else(|| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, format!("WPS upload failed for {raw} after refreshing"))))
    }

    fn mkdir(&self, raw: &str) -> Result<(), ApiError> {
        self.ensure_writable()?;
        let rel = validate_rel(raw)?;
        if rel.is_empty() {
            return Ok(());
        }
        let mut state = self.lock()?;
        let mut last_error: Option<ApiError> = None;
        for attempt in 0..2 {
            let (group, parent_id, name) = match resolve_parent_for_create(&self.ops, &mut state, &rel) {
                Ok(v) => v,
                Err(err) if attempt == 0 && err.status == StatusCode::NOT_FOUND => {
                    state.dirs.clear();
                    last_error = Some(err);
                    continue;
                }
                Err(err) => return Err(err),
            };
            let existing = match find_child(&self.ops, &mut state, group, parent_id, &name, true) {
                Ok(v) => v,
                Err(err) if attempt == 0 && retryable(err.status) => {
                    state.dirs.clear();
                    last_error = Some(err);
                    continue;
                }
                Err(err) => return Err(err),
            };
            match existing {
                Some(file) if file.is_folder() => return Ok(()),
                Some(_) => return Err(ApiError::new(StatusCode::CONFLICT, format!("a WPS file exists at {raw}"))),
                None => match self.ops.create_folder(group, parent_id, &name) {
                    Ok(_) => {
                        state.dirs.remove(&(group, parent_id));
                        return Ok(());
                    }
                    Err(err) => {
                        let mapped = ApiError::from_wps(err);
                        state.dirs.remove(&(group, parent_id));
                        if attempt == 0 && status_is_retryable_mutation(mapped.status) {
                            last_error = Some(mapped);
                            continue;
                        }
                        return Err(mapped);
                    }
                },
            }
        }
        Err(last_error.unwrap_or_else(|| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, format!("WPS mkdir failed for {raw} after refreshing"))))
    }

    fn remove(&self, raw: &str) -> Result<(), ApiError> {
        self.ensure_writable()?;
        let rel = validate_rel(raw)?;
        if rel.is_empty() {
            return Err(ApiError::new(StatusCode::FORBIDDEN, "cannot remove the mounted root"));
        }
        let mut state = self.lock()?;
        let mut saw_node = false;
        let mut last_error: Option<ApiError> = None;
        // A previously cached path that is gone by the time we freshly
        // resolve it is an idempotent remove (Windows may retry a delete it
        // already completed), but we must not delete a stale id that moved.
        let had_cached = resolve(&self.ops, &mut state, &rel, false)?.is_some();
        for attempt in 0..2 {
            // Mutations must resolve path->id from a fresh listing on the
            // first attempt as well: a stale cache could otherwise delete or
            // rename an object that has since moved to a different path.
            let located = match resolve(&self.ops, &mut state, &rel, true)? {
                Some(Resolved::Node(loc)) => loc,
                Some(Resolved::VirtualEntry { .. }) => {
                    return Err(ApiError::new(StatusCode::FORBIDDEN, "cannot remove a WPS space from the virtual drive root; remove items inside it instead"));
                }
                Some(Resolved::Root) => return Err(ApiError::new(StatusCode::FORBIDDEN, "cannot remove the mounted root")),
                None => {
                    state.dirs.clear();
                    if attempt > 0 {
                        if saw_node || had_cached {
                            // The cached entry was already gone remotely; the
                            // remove is idempotently satisfied.
                            return Ok(());
                        }
                        return Err(ApiError::new(StatusCode::NOT_FOUND, format!("not found: {raw}")));
                    }
                    continue;
                }
            };
            saw_node = true;
            let result = if located.file.is_folder() {
                delete_dir_confirmed(&self.ops, &mut state, located.group, located.file.id, 0)
            } else {
                self.ops.delete_node(located.group, located.file.id).map_err(ApiError::from_wps)
            };
            match result {
                Ok(()) => {
                    state.dirs.remove(&(located.parent_group, located.parent_id));
                    state.dirs.remove(&(located.group, located.file.id));
                    return Ok(());
                }
                Err(err) if attempt == 0 && status_is_retryable_mutation(err.status) => {
                    state.dirs.clear();
                    last_error = Some(err);
                    continue;
                }
                Err(err) => {
                    state.dirs.clear();
                    return Err(err);
                }
            }
        }
        Err(last_error.unwrap_or_else(|| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, format!("WPS remove failed for {raw} after refreshing"))))
    }

    fn rename(&self, old_raw: &str, new_raw: &str) -> Result<(), ApiError> {
        self.ensure_writable()?;
        let old_rel = validate_rel(old_raw)?;
        let new_rel = validate_rel(new_raw)?;
        if old_rel.is_empty() || new_rel.is_empty() {
            return Err(ApiError::new(StatusCode::FORBIDDEN, "cannot rename the mounted WPS root"));
        }
        if old_rel == new_rel {
            return Ok(());
        }
        let mut state = self.lock()?;
        let mut last_error: Option<ApiError> = None;
        for attempt in 0..2 {
            let old = match resolve(&self.ops, &mut state, &old_rel, true)? {
                Some(Resolved::Node(loc)) => loc,
                Some(Resolved::VirtualEntry { .. }) => {
                    return Err(ApiError::new(StatusCode::FORBIDDEN, "cannot rename or move a WPS space/folder root; rename items inside it instead"));
                }
                Some(Resolved::Root) => return Err(ApiError::new(StatusCode::FORBIDDEN, "cannot rename the mounted WPS root")),
                None => {
                    if attempt == 0 {
                        state.dirs.clear();
                        continue;
                    }
                    return Err(ApiError::new(StatusCode::NOT_FOUND, format!("source not found: {old_raw}")));
                }
            };
            let (target_parent_rel, target_name) = parent_and_name(&new_rel);
            if target_name.is_empty() || target_name == "." || target_name == ".." || target_name.contains('\0') || target_name.contains('/') || target_name.contains('\\') {
                return Err(ApiError::new(StatusCode::BAD_REQUEST, format!("invalid WPS target name {target_name:?}")));
            }
            let (target_group, target_parent) = match resolve_dir_identity(&self.ops, &mut state, target_parent_rel, true) {
                Ok(v) => v,
                Err(err) if attempt == 0 && err.status == StatusCode::NOT_FOUND => {
                    state.dirs.clear();
                    last_error = Some(err);
                    continue;
                }
                Err(err) => return Err(err),
            };
            let same_parent = target_group == old.parent_group && target_parent == old.parent_id;
            if !same_parent && old.file.is_folder() {
                // Moving a folder into itself or a descendant would detach or
                // loop the subtree on the remote side.
                let descendant_of_old = target_parent == old.file.id
                    || new_rel.to_lowercase().starts_with(&format!("{}/", old_rel.to_lowercase()))
                    || folder_is_within(&self.ops, old.group, old.file.id, target_group, target_parent)?;
                if descendant_of_old {
                    return Err(ApiError::new(StatusCode::CONFLICT, format!("cannot move WPS folder {old_raw} into itself or one of its descendants")));
                }
            }
            let target = match find_child(&self.ops, &mut state, target_group, target_parent, target_name, true) {
                Ok(v) => v,
                Err(err) if attempt == 0 && retryable(err.status) => {
                    state.dirs.clear();
                    last_error = Some(err);
                    continue;
                }
                Err(err) => return Err(err),
            };
            let target_is_source = target.as_ref().is_some_and(|t| t.id == old.file.id);

            if same_parent && target_is_source {
                state.dirs.remove(&(target_group, target_parent));
                if old.file.fname == target_name {
                    // Same object, same spelling; path differs only by case of
                    // an ancestor spelling that already resolves to this folder.
                    return Ok(());
                }
                match self.ops.rename(old.group, old.file.id, target_name) {
                    Ok(()) => return Ok(()),
                    Err(err) => {
                        let mapped = ApiError::from_wps(err);
                        state.dirs.clear();
                        if attempt == 0 && status_is_retryable_mutation(mapped.status) {
                            last_error = Some(mapped);
                            continue;
                        }
                        return Err(mapped);
                    }
                }
            }

            let replacing = target.as_ref().filter(|t| !target_is_source).cloned();
            if let Some(t) = &replacing {
                if t.is_folder() != old.file.is_folder() {
                    return Err(ApiError::new(
                        StatusCode::CONFLICT,
                        format!("cannot replace WPS {} {} with a {}", if t.is_folder() { "folder" } else { "file" }, new_raw, if old.file.is_folder() { "folder" } else { "file" }),
                    ));
                }
                if t.is_folder() {
                    let children = list_children_fresh(&self.ops, &mut state, target_group, t.id)?;
                    if !children.is_empty() {
                        return Err(ApiError::new(StatusCode::CONFLICT, format!("target WPS folder {new_raw} is not empty")));
                    }
                }
            }
            // Never delete a destination before the source has been made safe
            // under a collision-free temporary name. The old implementation
            // deleted target first and moved under the source's old name,
            // which could lose the destination when that name collided in the
            // target folder.
            let mut temp_name: Option<String> = None;
            if replacing.is_some() || (!same_parent && old.file.fname != target_name) {
                let temp = temporary_move_name(&self.ops, &mut state, old.group, old.parent_id, old.file.id)?;
                if let Err(err) = self.ops.rename(old.group, old.file.id, &temp) {
                    let mapped = ApiError::from_wps(err);
                    state.dirs.clear();
                    if attempt == 0 && status_is_retryable_mutation(mapped.status) {
                        last_error = Some(mapped);
                        continue;
                    }
                    return Err(mapped);
                }
                state.dirs.remove(&(old.parent_group, old.parent_id));
                temp_name = Some(temp);
            }
            let source_name = temp_name.clone().unwrap_or_else(|| old.file.fname.clone());
            if !same_parent {
                if let Err(err) = self.ops.move_node(old.group, old.file.id, target_group, target_parent) {
                    let mapped = ApiError::from_wps(err);
                    state.dirs.clear();
                    let message = if let Some(temp) = &temp_name {
                        format!("move of {old_raw} to {new_raw} failed; source is still under temporary name {temp:?} in the original folder: {}", mapped.message)
                    } else { mapped.message };
                    return Err(ApiError::new(mapped.status, message));
                }
                state.dirs.clear();
            }
            if let Some(t) = &replacing {
                if let Err(err) = self.ops.delete_node(target_group, t.id) {
                    let mapped = ApiError::from_wps(err);
                    state.dirs.clear();
                    return Err(ApiError::new(
                        mapped.status,
                        format!("source {old_raw} is safe as {source_name:?} in the target folder, but replacing the existing destination {new_raw} failed: {}", mapped.message),
                    ));
                }
                state.dirs.remove(&(target_group, target_parent));
            }
            let (final_group, final_parent) = if same_parent { (old.parent_group, old.parent_id) } else { (target_group, target_parent) };
            if target_name != source_name {
                if let Err(err) = self.ops.rename(final_group, old.file.id, target_name) {
                    let mapped = ApiError::from_wps(err);
                    state.dirs.clear();
                    if temp_name.is_none() && replacing.is_none() && attempt == 0 && status_is_retryable_mutation(mapped.status) {
                        last_error = Some(mapped);
                        continue;
                    }
                    return Err(ApiError::new(
                        mapped.status,
                        format!("source {old_raw} is safe as {source_name:?} in the target folder, but renaming it to {target_name:?} failed: {}", mapped.message),
                    ));
                }
            }
            state.dirs.remove(&(final_group, final_parent));
            return Ok(());
        }
        Err(last_error.unwrap_or_else(|| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, format!("WPS rename {old_raw} -> {new_raw} failed after refreshing"))))
    }
}

/// Recursively delete a real WPS folder safely. Every child is deleted
/// explicitly; the folder itself is removed only after a fresh listing proves
/// it is empty (and still empty immediately before the delete call). This is
/// the "confirmation" boundary for a Windows recursive directory delete: a
/// folder that gains new items while being emptied is refused, not silently
/// removed with unseen children.
fn delete_dir_confirmed(ops: &Arc<dyn WpsMountOps>, state: &mut BridgeState, group: i64, dir_id: i64, depth: usize) -> Result<(), ApiError> {
    if depth > MAX_TREE_DEPTH {
        return Err(ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "WPS directory nesting exceeds 64 levels"));
    }
    let mut confirmed = false;
    let mut last_child_error: Option<ApiError> = None;
    // WPS batch deletion is asynchronous in practice: a child can still be
    // listed briefly after its delete returned OK, and deleting the parent in
    // that window may be refused as "not empty". Retry the whole list/delete
    // pass a few times, but only delete the folder after a fresh listing shows
    // it empty (never assume success blindly).
    for pass in 0..4 {
        if pass > 0 {
            cloudsync_transfer_io::sleep(Duration::from_millis(150));
        }
        let children = list_children_fresh(ops, state, group, dir_id)?;
        if children.is_empty() {
            confirmed = true;
            break;
        }
        for child in &children {
            let child_group = if child.groupid != 0 { child.groupid } else { group };
            let result = if child.is_folder() {
                delete_dir_confirmed(ops, state, child_group, child.id, depth + 1)
            } else {
                ops.delete_node(child_group, child.id).map_err(ApiError::from_wps)
            };
            match result {
                Ok(()) => {}
                // Already gone remotely (stale listing) is safe to skip.
                Err(err) if err.status == StatusCode::NOT_FOUND => {}
                Err(err) => {
                    // Possibly still being deleted asynchronously; re-list on
                    // the next pass. A persistent error is reported below.
                    eprintln!("WPS mount bridge: delete of child {} in folder {dir_id} failed (will re-list): {}", child.fname, err.message);
                    last_child_error = Some(err);
                }
            }
        }
    }
    if !confirmed {
        return Err(last_child_error.unwrap_or_else(|| {
            ApiError::new(
                StatusCode::CONFLICT,
                format!("WPS folder {dir_id} still contains items after its children were deleted; refusing to delete the folder"),
            )
        }));
    }
    let remaining = list_children_fresh(ops, state, group, dir_id)?;
    if !remaining.is_empty() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!("WPS folder {dir_id} gained items while being deleted; refusing a recursive delete that would include unconfirmed items"),
        ));
    }
    ops.delete_node(group, dir_id).map_err(ApiError::from_wps)?;
    state.dirs.remove(&(group, dir_id));
    Ok(())
}

// ---------------------------------------------------------------------------
// HTTP transport (same protocol as super::bridge)
// ---------------------------------------------------------------------------

fn check_auth(headers: &HeaderMap, core: &WpsBridgeCore) -> Result<(), ApiError> {
    let got = headers.get("X-CloudSync-VFS-Token").and_then(|v| v.to_str().ok()).unwrap_or("");
    if got.as_bytes().len() != core.token.len() {
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "missing or invalid bridge token"));
    }
    let diff = got.bytes().zip(core.token.bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b));
    if diff != 0 {
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "missing or invalid bridge token"));
    }
    Ok(())
}

async fn run_wps<T, F>(core: AppState, f: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce(&WpsBridgeCore) -> Result<T, ApiError> + Send + 'static,
{
    match cloudsync_base::transfer::dispatch::spawn(move || f(&core)).await {
        Ok(result) => result,
        Err(err) => Err(ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, format!("WPS bridge task failed: {err}"))),
    }
}

#[derive(Deserialize)]
struct PathReq {
    path: String,
}

#[derive(Deserialize)]
struct RenameReq {
    old: String,
    new: String,
}

async fn stat_handler(State(core): State<AppState>, headers: HeaderMap, Json(req): Json<PathReq>) -> Result<Json<Value>, ApiError> {
    check_auth(&headers, &core)?;
    let value = run_wps(core, move |core| core.stat(&req.path)).await?;
    Ok(Json(value))
}

async fn list_handler(State(core): State<AppState>, headers: HeaderMap, Json(req): Json<PathReq>) -> Result<Json<Value>, ApiError> {
    check_auth(&headers, &core)?;
    let value = run_wps(core, move |core| core.list(&req.path)).await?;
    Ok(Json(value))
}

async fn read_handler(State(core): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Result<Response, ApiError> {
    check_auth(&headers, &core)?;
    let data = run_wps(core, move |core| {
        let raw = q.get("path").map(String::as_str).unwrap_or("").to_owned();
        let offset: u64 = q.get("offset").and_then(|v| v.parse().ok()).unwrap_or(0);
        let length: Option<u64> = q.get("length").and_then(|v| v.parse().ok());
        core.read(&raw, offset, length)
    })
    .await?;
    let mut response = Body::from(data).into_response();
    response.headers_mut().insert("Content-Type", "application/octet-stream".parse().unwrap());
    Ok(response)
}

async fn write_handler(State(core): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>, body: Body) -> Result<Json<Value>, ApiError> {
    check_auth(&headers, &core)?;
    core.ensure_writable()?;
    let raw = q.get("path").map(String::as_str).unwrap_or("").to_owned();
    let overwrite = q.get("overwrite").map(|v| v == "true").unwrap_or(false);
    let expected: Option<u64> = q.get("size").and_then(|v| v.parse().ok());
    // Stream the request body to a private temp file first; `upload_file` only
    // sees a complete local file and the old remote object is untouched until
    // the WPS commit succeeds.
    let (tmp,total)=super::stage_http_body(body,expected).await.map_err(|(status,detail)|ApiError::new(status,detail))?;
    let result = run_wps(core, {
        let raw = raw.clone();
        move |core| core.write_file(&raw, &tmp, overwrite, expected.or(Some(total)))
    })
    .await;
    result?;
    Ok(Json(json!({"ok": true})))
}

async fn mkdir_handler(State(core): State<AppState>, headers: HeaderMap, Json(req): Json<PathReq>) -> Result<Json<Value>, ApiError> {
    check_auth(&headers, &core)?;
    core.ensure_writable()?;
    run_wps(core, move |core| core.mkdir(&req.path)).await?;
    Ok(Json(json!({"ok": true})))
}

async fn remove_handler(State(core): State<AppState>, headers: HeaderMap, Json(req): Json<PathReq>) -> Result<Json<Value>, ApiError> {
    check_auth(&headers, &core)?;
    core.ensure_writable()?;
    let path = req.path.clone();
    if let Err(err) = run_wps(core, move |core| core.remove(&req.path)).await {
        eprintln!("WPS mount bridge remove({path:?}) failed: HTTP {}: {}", err.status.as_u16(), err.message);
        return Err(err);
    }
    Ok(Json(json!({"ok": true})))
}

async fn rename_handler(State(core): State<AppState>, headers: HeaderMap, Json(req): Json<RenameReq>) -> Result<Json<Value>, ApiError> {
    check_auth(&headers, &core)?;
    core.ensure_writable()?;
    run_wps(core, move |core| core.rename(&req.old, &req.new)).await?;
    Ok(Json(json!({"ok": true})))
}

async fn close_handler(State(core): State<AppState>, headers: HeaderMap, _body: Body) -> Result<Json<Value>, ApiError> {
    check_auth(&headers, &core)?;
    Ok(Json(json!({"ok": true})))
}

fn spawn_bridge(core: Arc<WpsBridgeCore>) -> Result<WpsBridgeHandle> {
    let token = core.token.clone();
    WpsBridgeHandle::start(build_router(core), token)
}

fn build_router(core: Arc<WpsBridgeCore>) -> Router {
    Router::new()
        .route("/vfs/stat", post(stat_handler))
        .route("/vfs/list", post(list_handler))
        .route("/vfs/read", get(read_handler))
        .route("/vfs/write", put(write_handler))
        .route("/vfs/mkdir", post(mkdir_handler))
        .route("/vfs/remove", post(remove_handler))
        .route("/vfs/rename", post(rename_handler))
        .route("/vfs/close", post(close_handler))
        .with_state(core)
}

/// Start the loopback bridge for a WPS storage configuration. `state_dir`
/// enables persistent WPS session rotation (`wps-session.json`); when the
/// config uses NWAFU credentials this also lets later mounts reuse the cookie
/// without another password/TOTP login. The config may instead carry a cookie
/// inline (`options.cookie`) or through an environment variable
/// (`credentials.cookie`), exactly like `cloudsync wps`.
pub fn start(config_path: &Path, remote_path: &str, state_dir: Option<&Path>, read_only: bool) -> Result<WpsBridgeHandle> {
    let mut config = Config::read_or_recover(config_path, state_dir).with_context(|| format!("read WPS storage configuration {} for remote mount", config_path.display()))?;
    ensure!(config.backend == "wps", "direct WPS tree mounting requires a storage configuration with backend 'wps'");
    config.require_processor_family(cloudsync_base::processor_family::ProcessorFamily::CloudSync)?;
    let _ = cloudsync_base::sync_autorepair::auto_repair_storage_config(config_path, state_dir, &mut config);
    let mut client_config = config.clone();
    for key in ["transform_crypt_password", "transform_crypt_password2"] {
        if let Some(env_name) = config.credentials.get(key).map(|s| s.trim()).filter(|s| s.starts_with("CLOUDSYNC_UI_STORAGE_")) {
            if std::env::var_os(env_name).is_none() {
                if let Some(secret) = cloudsync_base::storage_transforms::resolve_storage_secret(
                    Some(config_path),
                    &config.backend,
                    &config.credentials,
                    key,
                    env_name,
                )? {
                    client_config.options.insert(key.to_owned(), secret);
                    client_config.credentials.remove(key);
                }
            }
        }
    }
    let client = cloudsync_base::sync_autorepair::open_with_repair_retry(
        "wps-mount",
        state_dir,
        2,
        || false,
        |_| WpsClient::from_config(&client_config, state_dir),
        |kind, _err, _attempt| {
            matches!(
                kind,
                cloudsync_base::sync_autorepair::ErrorKind::NetworkOrTransport
                    | cloudsync_base::sync_autorepair::ErrorKind::RateLimitOrService
                    | cloudsync_base::sync_autorepair::ErrorKind::IndexBusyOrDiskStaging
                    | cloudsync_base::sync_autorepair::ErrorKind::TransientLocalLockOrRace
            )
        },
    ).context("initialize WPS session for remote mount (configured cookie, saved state, or NWAFU auto-login)")?;
    if let Some(state)=state_dir{
        if let Some(proof)=cloudsync_engine::workspace_policy_state::owned_state_scope_supplier(state)?{client.set_state_journal_local_excluded_proof(proof)?;}
    }
    let ops: Arc<dyn WpsMountOps> = Arc::new(SdkOps::new(client));
    let core = Arc::new(WpsBridgeCore::new(ops, &config, remote_path, read_only).context("resolve WPS mount root")?);
    spawn_bridge(core)
}

#[cfg(test)]
#[path = "wps_bridge_tests.rs"]
mod tests;
