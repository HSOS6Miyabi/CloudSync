//! Loopback HTTP bridge between the native WinFsp helper and a CloudSync
//! direct-storage backend. It reuses `remote_store::Store` (S3, WebDAV,
//! SFTP, FTP/FTPS) so `cloudsync mount` can expose a remote tree as a drive
//! without a second storage implementation. Only 127.0.0.1 is bound and every
//! request must carry a random per-mount token.
//!
//! All store visitors run on the shared Tokio visitor executor. Backpressure
//! and provider waits yield to other operations. A single-session provider
//! must also yield while awaiting its turn.

use cloudsync_store::remote_store::OpenStore;
use cloudsync_store::remote_store::{Config, Stat, Store};
use anyhow::{anyhow, bail, ensure, Context, Result};
use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write as _;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::Mutex;

#[cfg(windows)]
#[path="owned_write.rs"]
mod owned_write;
/// Maximum bytes read per `Store::read` call while streaming copies and large
/// HTTP read responses. Store reads are capped at 128 MiB; 8 MiB keeps memory
/// bounded and is a multiple of every supported backend's transfer granularity.
const COPY_CHUNK: u64 = 8 * 1024 * 1024;
/// Reads larger than this threshold stream chunks progressively rather than
/// buffering the entire range in memory before responding.
const READ_STREAM_THRESHOLD: u64 = 8 * 1024 * 1024;

pub use super::BridgeHandle;

/// Concurrency-aware wrapper around `Store`: Local, Remote (S3/WebDAV) and FTP
/// (which already owns an internal connection mutex) can execute concurrently
/// across VFS requests without global serialization, while SFTP remains
/// serialized because a single libssh2 session is not concurrently reentrant.
enum BridgeStore {
    Concurrent(Store),
    Serialized(Mutex<Store>),
}

impl BridgeStore {
    fn new(store: Store) -> Self {
        match store {
            Store::Sftp(_) => Self::Serialized(Mutex::new(store)),
            other => Self::Concurrent(other),
        }
    }
    fn with_store<T>(&self, f: impl FnOnce(&Store) -> Result<T, ApiError>) -> Result<T, ApiError> {
        match self {
            Self::Concurrent(store) => f(store),
            Self::Serialized(mutex) => {
                let guard = cloudsync_transfer_io::wait(mutex.lock());
                f(&guard)
            }
        }
    }
}

struct BridgeCore {
    store: BridgeStore,
    prefix: String,
    token: String,
    read_only: bool,
    transforms: Option<Arc<cloudsync_base::storage_transforms::WorkspaceTransforms>>,
    ext_rules: cloudsync_base::extension_rules::SuffixRules,
    decoded_sizes: std::sync::Mutex<HashMap<(String, u64, Option<String>), u64>>,
    #[cfg(windows)]
    raw_ingress: Option<Arc<cloudsync_engine::local_ingress_journal::RawJournal>>,
    #[cfg(windows)]
    owned_writes:Option<Arc<owned_write::OwnedWrites>>,
}

type AppState = Arc<BridgeCore>;

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self { status, message: message.into() }
    }
    fn internal(err: anyhow::Error) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, format!("{err:#}"))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({"error": self.message}))).into_response()
    }
}

fn check_auth(headers: &HeaderMap, core: &BridgeCore) -> Result<(), ApiError> {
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

fn validate_rel(raw: &str) -> Result<String, ApiError> {
    let rel = raw.trim().trim_matches('/').replace('\\', "/");
    // The Go helper's bridge backend addresses the mounted root as "."; accept
    // it as the root for the shared bridge protocol as well.
    if rel.is_empty() || rel == "." {
        return Ok(String::new());
    }
    for part in rel.split('/') {
        if part.is_empty() || part == "." || part == ".." || part.contains('\0') {
            return Err(ApiError::new(StatusCode::BAD_REQUEST, format!("invalid remote path {raw:?}")));
        }
    }
    Ok(rel)
}

impl BridgeCore {
    fn full(&self, raw: &str) -> Result<String, ApiError> {
        let rel = validate_rel(raw)?;
        let full = if rel.is_empty() {
            self.prefix.clone()
        } else if self.prefix.is_empty() {
            rel
        } else {
            format!("{}/{}", self.prefix, rel)
        };
        #[cfg(windows)]
        if self.active_stage_full(&full)? {return Err(ApiError::new(StatusCode::NOT_FOUND,"unpublished local ingress stage"));}
        Ok(full)
    }
    #[cfg(windows)]
    fn active_stage_full(&self,full:&str)->Result<bool,ApiError>{
        let BridgeStore::Concurrent(Store::Local(root))=&self.store else{return Ok(false)};
        if full.rsplit('/').next().is_some_and(|n|n.to_ascii_lowercase().starts_with(".cloudsync-local-ingress-")){
            let path=cloudsync_store::remote_store::local_path(root,full).map_err(ApiError::internal)?;
            if cloudsync_engine::local_ingress::is_active(&path).map_err(ApiError::internal)?{return Ok(true)}
            return match self.raw_ingress.as_ref(){Some(j)=>j.owns_exact_pending(full).map_err(ApiError::internal),None=>Ok(false)}
        }
        if cloudsync_base::native_replacement::is_target_parent_candidate_name(Path::new(full)){
            let path=cloudsync_store::remote_store::local_path(root,full).map_err(ApiError::internal)?;
            if let Some(owned)=self.owned_writes.as_ref(){
                return owned.owns_active_replacement_candidate(&path).map_err(ApiError::internal)
            }
            return match self.raw_ingress.as_ref(){Some(j)=>j.owns_exact_pending(full).map_err(ApiError::internal),None=>Ok(false)}
        }
        Ok(false)
    }
    fn with_store<T>(&self, f: impl FnOnce(&Store) -> Result<T, ApiError>) -> Result<T, ApiError> {
        self.store.with_store(f)
    }
    fn ensure_writable(&self) -> Result<(), ApiError> {
        if self.read_only {
            return Err(ApiError::new(StatusCode::FORBIDDEN, "mount is read-only"));
        }
        Ok(())
    }
    fn ensure_legacy_mutation(&self)->Result<(),ApiError>{
        self.ensure_writable()?;
        #[cfg(windows)]
        if self.owned_writes.is_some(){return Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE,"owned mounted scope requires fresh owned-session protocol; legacy mutation unavailable"))}
        Ok(())
    }
    /// Transparently resolve an in-root `.strm` symlink (max 8 hops, cycle-safe)
    /// for `stat`, `readdir`, and `read` without allowing escapes outside `prefix`.
    fn resolve_strm(&self, rel: &str) -> Result<String, ApiError> {
        if !cloudsync_base::links::is_strm_name(rel) {
            return Ok(rel.to_owned());
        }
        let resolved = cloudsync_base::links::resolve_strm_chain(rel, |cur| {
            let full=self.full(cur).ok()?;
            let st = self.with_store(|s| s.stat_dir_or_file(&full).map_err(ApiError::internal)).ok()??;
            if !st.file || st.size == 0 || st.size > cloudsync_base::links::MAX_STRM_BYTES {
                return None;
            }
            let bytes = self.with_store(|s| s.read(&full, 0, st.size).map_err(ApiError::internal)).ok()?;
            String::from_utf8(bytes).ok()
        });
        Ok(resolved.unwrap_or_else(|| rel.to_owned()))
    }
    fn map_stored_rel(&self, rel: &str) -> Result<String, ApiError> {
        if rel.is_empty() {
            return Ok(rel.to_owned());
        }
        let (parent, leaf) = parent_and_name(rel);
        let mapped = self.ext_rules.stored(&leaf, cloudsync_base::processor_policy::NameMode::Plain).map_err(ApiError::internal)?;
        Ok(if parent.is_empty() { mapped.into_owned() } else { format!("{parent}/{}", mapped) })
    }
    fn map_logical_leaf(&self, leaf: &str) -> String {
        self.ext_rules
            .logical(leaf, cloudsync_base::processor_policy::NameMode::Plain, None)
            .map(|c| c.to_owned())
            .unwrap_or_else(|_| leaf.to_owned())
    }
    fn resolve_stored_full_for_read(&self, logical_rel: &str) -> Result<(String, String), ApiError> {
        let mapped_rel = self.map_stored_rel(logical_rel)?;
        if mapped_rel != logical_rel {
            let mapped_full = self.full(&mapped_rel)?;
            if self.with_store(|s| s.stat_dir_or_file(&mapped_full).map_err(ApiError::internal))?.is_some() {
                return Ok((mapped_rel, mapped_full));
            }
        }
        let full = self.full(logical_rel)?;
        if self.with_store(|s| s.stat_dir_or_file(&full).map_err(ApiError::internal))?.is_some() {
            return Ok((logical_rel.to_owned(), full));
        }
        // Unconditional `.clsy` / `_csdot_` fallback even when local `extension_rules` is empty.
        let (parent, leaf) = parent_and_name(logical_rel);
        let base_leaf = if cloudsync_base::extension_rules::needs_dotfile_compat(&leaf) {
            format!("{}{leaf}", cloudsync_base::extension_rules::DOTFILE_COMPAT_PREFIX)
        } else {
            leaf.clone()
        };
        let mut candidates = Vec::with_capacity(2);
        candidates.push(format!("{base_leaf}.{}", cloudsync_base::extension_rules::DEFAULT_SUFFIX));
        if base_leaf != leaf {
            candidates.push(base_leaf);
        }
        for cand in candidates {
            let cand_rel = if parent.is_empty() { cand } else { format!("{parent}/{cand}") };
            if cand_rel == logical_rel || cand_rel == mapped_rel {
                continue;
            }
            let cand_full = self.full(&cand_rel)?;
            if self.with_store(|s| s.stat_dir_or_file(&cand_full).map_err(ApiError::internal))?.is_some() {
                return Ok((cand_rel, cand_full));
            }
        }
        Ok((logical_rel.to_owned(), full))
    }
    /// Validate one transformed wire stream without raw/decoded temporary files.
    /// The returned proof enables a bounded, exact second decoder pass.
    fn decode_plan(&self, rel: &str, full: &str, stat: &Stat) -> Result<Option<cloudsync_base::store_stream_decode::StoreDecodePlan>, ApiError> {
        if !stat.file || stat.size == 0 {
            return Ok(None);
        }
        let header_kind = if stat.size >= wps365_sdk::transform::CS_COMP_HEADER_SIZE as u64 {
            let peek_len = stat.size.min(wps365_sdk::transform::CRYPT_HEADER_SIZE as u64);
            let head = self.with_store(|s| s.read(full, 0, peek_len).map_err(ApiError::internal))?;
            wps365_sdk::transform::probe_self_describing_header(&head)
        } else {
            wps365_sdk::transform::SelfDescribingKind::Plain
        };
        if matches!(header_kind, wps365_sdk::transform::SelfDescribingKind::RcloneCrypt)
            && self.transforms.as_ref().is_none_or(|tx| !tx.policy().has_crypt_key())
        {
            cloudsync_base::storage_transforms::report_decrypt_error(
                None,
                rel,
                cloudsync_base::storage_transforms::DecryptFailureKind::MissingKey,
                true,
            );
            return Err(ApiError::internal(anyhow::anyhow!(
                "encrypted file {rel} requires decryption key"
            )));
        }
        let self_describing = !matches!(header_kind, wps365_sdk::transform::SelfDescribingKind::Plain);
        let need_check = self_describing
            || match self.transforms.as_ref() {
                Some(tx) => tx.active_for_path(rel).map_err(ApiError::internal)? || tx.policy().has_crypt_key(),
                None => false,
            };
        if !need_check {
            return Ok(None);
        }
        let result=cloudsync_base::store_stream_decode::plan_decode(
            stat,|p,n|self.wire_read(full,p,n),||self.wire_stat(full),0,0,&mut std::io::sink(),
            |reader,out|cloudsync_base::storage_transforms::decode_any_reader_bounded(
                self.transforms.as_deref(),rel,None,reader,stat.size,out));
        self.decode_result(rel,result).map(Some)
    }
    fn wire_read(&self,full:&str,pos:u64,len:u64)->Result<Vec<u8>>{
        self.with_store(|s|s.read(full,pos,len).map_err(ApiError::internal))
            .map_err(|e|anyhow!(e.message))
    }
    fn wire_stat(&self,full:&str)->Result<Option<Stat>>{
        self.with_store(|s|s.stat_dir_or_file(full).map_err(ApiError::internal))
            .map_err(|e|anyhow!(e.message))
    }
    fn decode_result<T>(&self,rel:&str,result:Result<T>)->Result<T,ApiError>{
        result.map_err(|err|{
            if let Some(kind)=cloudsync_base::storage_transforms::classify_decrypt_failure(&err){
                cloudsync_base::storage_transforms::report_decrypt_error(None,rel,kind,true);
            }
            ApiError::internal(err)
        })
    }
    fn replay_decode<W:std::io::Write>(
        &self,rel:&str,full:&str,plan:&cloudsync_base::store_stream_decode::StoreDecodePlan,
        offset:u64,len:u64,out:&mut W,
    )->Result<(),ApiError>{
        let result=plan.replay(
            |p,n|self.wire_read(full,p,n),||self.wire_stat(full),offset,len,out,
            |reader,output|cloudsync_base::storage_transforms::decode_any_reader_bounded(
                self.transforms.as_deref(),rel,None,reader,plan.wire_len(),output));
        self.decode_result(rel,result)
    }
    fn logical_file_size(&self, rel: &str, full: &str, stat: &Stat) -> Result<u64, ApiError> {
        if !stat.file || stat.size == 0 {
            return Ok(stat.size);
        }
        // O(1) header peek for CSCOMP\0\x01 even when transforms are unset.
        if stat.size >= wps365_sdk::transform::CS_COMP_HEADER_SIZE as u64 {
            let key = (full.to_owned(), stat.size, stat.modified.clone());
            if let Ok(cache) = self.decoded_sizes.lock() {
                if let Some(&sz) = cache.get(&key) {
                    return Ok(sz);
                }
            }
            if let Ok(head) = self.with_store(|s| s.read(full, 0, stat.size.min(wps365_sdk::transform::CS_COMP_HEADER_SIZE as u64)).map_err(ApiError::internal)) {
                if let Some(hdr) = wps365_sdk::transform::CsCompHeader::parse(&head) {
                    if let Ok(mut cache) = self.decoded_sizes.lock() {
                        if cache.len() > 4096 { cache.clear(); }
                        cache.insert(key, hdr.original_len);
                    }
                    return Ok(hdr.original_len);
                }
            }
        }
        if self.transforms.is_none() {
            return Ok(stat.size);
        }
        let key = (full.to_owned(), stat.size, stat.modified.clone());
        if let Ok(cache) = self.decoded_sizes.lock() {
            if let Some(&sz) = cache.get(&key) {
                return Ok(sz);
            }
        }
        let sz = match self.decode_plan(rel, full, stat)? {
            Some(plan) => {
                plan.verify_wire(|p,n|self.wire_read(full,p,n),||self.wire_stat(full))
                    .map_err(ApiError::internal)?;
                plan.logical_len()
            }
            None => stat.size,
        };
        if let Ok(mut cache) = self.decoded_sizes.lock() {
            if cache.len() > 4096 { cache.clear(); }
            cache.insert(key, sz);
        }
        Ok(sz)
    }
}

/// Bridge a borrowed store operation from an HTTP request to an owned job.
async fn run_store<T, F>(core: AppState, f: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce(&BridgeCore) -> Result<T, ApiError> + Send + 'static,
{
    match cloudsync_base::transfer::dispatch::spawn(move || f(&core)).await {
        Ok(result) => result,
        Err(e) => Err(ApiError::internal(anyhow!("storage task failed: {e}"))),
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

fn entry_name(rel: &str) -> String {
    rel.trim_matches('/').rsplit('/').next().unwrap_or("").to_string()
}

/// Convert CloudSync's stored mtime representation (Unix nanoseconds for local
/// backends, RFC3339-ish strings for OpenDAL/SFTP) to fractional Unix seconds.
fn modified_unix(modified: &Option<String>) -> f64 {
    let Some(raw) = modified else { return 0.0 };
    let raw = raw.trim();
    if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(nanos) = raw.parse::<u128>() {
            return (nanos as f64) / 1_000_000_000.0;
        }
    }
    if let Some(v) = parse_rfc3339(raw) {
        return v;
    }
    0.0
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn parse_rfc3339(raw: &str) -> Option<f64> {
    let b = raw.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let y: i64 = raw.get(0..4)?.parse().ok()?;
    let mo: u32 = raw.get(5..7)?.parse().ok()?;
    let d: u32 = raw.get(8..10)?.parse().ok()?;
    let h: i64 = raw.get(11..13)?.parse().ok()?;
    let mi: i64 = raw.get(14..16)?.parse().ok()?;
    let s: f64 = raw.get(17..19)?.parse().ok()?;
    let mut rest = raw.get(19..)?;
    let mut frac = 0.0;
    if let Some(stripped) = rest.strip_prefix('.') {
        let digits = stripped.bytes().take_while(|c| c.is_ascii_digit()).count();
        if digits > 0 {
            frac = stripped.get(..digits)?.parse::<f64>().ok()? / 10f64.powi(digits as i32);
            rest = stripped.get(digits..)?;
        }
    }
    let mut offset: i64 = 0;
    if rest.starts_with('+') || rest.starts_with('-') {
        let sign = if rest.starts_with('-') { -1 } else { 1 };
        let digits: String = rest.get(1..)?.bytes().filter(|c| c.is_ascii_digit()).map(|b| b as char).collect();
        if digits.len() >= 4 {
            let oh: i64 = digits.get(0..2)?.parse().ok()?;
            let om: i64 = digits.get(2..4)?.parse().ok()?;
            offset = sign * (oh * 3600 + om * 60);
        }
    }
    let secs = days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + s as i64 - offset;
    Some(secs as f64 + frac)
}

fn entry_json(rel: &str, stat: &Stat) -> Value {
    let rel_clean = rel.trim_matches('/');
    let name = entry_name(rel_clean);
    let id = super::entry_id(&[rel_clean]);
    json!({
        "name": name,
        "size": if stat.file { stat.size as i64 } else { 0 },
        "modified_unix": modified_unix(&stat.modified),
        "is_dir": !stat.file,
        "id": id,
    })
}

async fn stat_handler(State(core): State<AppState>, headers: HeaderMap, Json(req): Json<PathReq>) -> Result<Json<Value>, ApiError> {
    check_auth(&headers, &core)?;
    let value = run_store(core, move |core| {
        let rel = validate_rel(&req.path)?;
        let effective = core.resolve_strm(&rel)?;
        let (_, full) = core.resolve_stored_full_for_read(&effective)?;
        let stat = core.with_store(|store| store.stat_dir_or_file(&full).map_err(ApiError::internal))?;
        match stat {
            Some(mut st) => {
                if st.file {
                    st.size = core.logical_file_size(&effective, &full, &st)?;
                }
                Ok(entry_json(&rel, &st))
            }
            None => Err(ApiError::new(StatusCode::NOT_FOUND, format!("not found: {}", req.path))),
        }
    })
    .await?;
    Ok(Json(value))
}

async fn list_handler(State(core): State<AppState>, headers: HeaderMap, Json(req): Json<PathReq>) -> Result<Json<Value>, ApiError> {
    check_auth(&headers, &core)?;
    let entries = run_store(core, move |core| {
        let rel = validate_rel(&req.path)?;
        let effective = core.resolve_strm(&rel)?;
        let full = core.full(&effective)?;
        let children = core.with_store(|store| store.list_with_stat(&full).map_err(ApiError::internal))?;
        let mut entries = Vec::with_capacity(children.len());
        for (child, stat) in children {
            let child = child.trim_end_matches('/');
            let raw_name = entry_name(child);
            if raw_name.is_empty() || raw_name == "." || raw_name == ".." {
                continue;
            }
            #[cfg(windows)]
            {let physical_child=if full.is_empty(){raw_name.clone()}else{format!("{full}/{raw_name}")};if core.active_stage_full(&physical_child)?{continue;}}
            let display_name = if stat.file { core.map_logical_leaf(&raw_name) } else { raw_name.clone() };
            let child_raw_rel = if rel.is_empty() { raw_name } else { format!("{rel}/{raw_name}") };
            let child_rel = if rel.is_empty() { display_name } else { format!("{rel}/{display_name}") };
            let mut effective_stat = if stat.file && cloudsync_base::links::is_strm_name(&child_raw_rel) {
                let target_rel = core.resolve_strm(&child_raw_rel).unwrap_or_else(|_| child_raw_rel.clone());
                if target_rel != child_raw_rel {
                    core.resolve_stored_full_for_read(&target_rel).ok().and_then(|(_, tf)| {
                        core.with_store(|s| s.stat_dir_or_file(&tf).map_err(ApiError::internal)).ok().flatten()
                    }).unwrap_or(stat)
                } else {
                    stat
                }
            } else {
                stat
            };
            if effective_stat.file && core.transforms.is_some() {
                if let Ok(cf) = core.full(&child_raw_rel) {
                    if let Ok(sz) = core.logical_file_size(&child_rel, &cf, &effective_stat) {
                        effective_stat.size = sz;
                    }
                }
            }
            entries.push(entry_json(&child_rel, &effective_stat));
        }
        entries.sort_by(|a, b| {
            let an = a["name"].as_str().unwrap_or("").to_ascii_lowercase();
            let bn = b["name"].as_str().unwrap_or("").to_ascii_lowercase();
            an.cmp(&bn).then_with(|| a["name"].as_str().unwrap_or("").cmp(b["name"].as_str().unwrap_or("")))
        });
        Ok(entries)
    })
    .await?;
    Ok(Json(json!({"entries": entries})))
}

async fn read_handler(State(core): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Result<Response, ApiError> {
    check_auth(&headers, &core)?;
    let raw = q.get("path").map(String::as_str).unwrap_or("").to_string();
    let offset: u64 = q.get("offset").and_then(|v| v.parse().ok()).unwrap_or(0);
    let requested: Option<u64> = q.get("length").and_then(|v| v.parse().ok());
    let (full, len, decoded) = run_store(core.clone(), {
        let raw = raw.clone();
        move |core| {
            let rel = validate_rel(&raw)?;
            let effective = core.resolve_strm(&rel)?;
            let (_, full) = core.resolve_stored_full_for_read(&effective)?;
            let stat = core
                .with_store(|store| store.stat_dir_or_file(&full).map_err(ApiError::internal))?
                .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("not found: {raw}")))?;
            if !stat.file {
                return Err(ApiError::new(StatusCode::BAD_REQUEST, format!("{raw} is a directory")));
            }
            if let Some(plan) = core.decode_plan(&effective, &full, &stat)? {
                let decoded_len=plan.logical_len();
                let len=if offset>=decoded_len{0}else{
                    let remaining=decoded_len-offset;requested.unwrap_or(remaining).min(remaining)
                };
                return Ok((full,len,Some((effective,plan))));
            }
            if offset >= stat.size {
                return Ok((full, 0, None));
            }
            let remaining = stat.size - offset;
            let len = requested.unwrap_or(remaining).min(remaining);
            Ok((full, len, None))
        }
    })
    .await?;
    if len == 0 {
        let mut response = Body::from(Vec::<u8>::new()).into_response();
        response.headers_mut().insert("Content-Type", "application/octet-stream".parse().unwrap());
        response.headers_mut().insert("Content-Length", "0".parse().unwrap());
        return Ok(response);
    }
    if let Some((effective,plan))=decoded{
        if len<=READ_STREAM_THRESHOLD{
            let data=run_store(core,move|core|{
                let mut data=Vec::new();
                core.replay_decode(&effective,&full,&plan,offset,len,&mut data)?;
                Ok(data)
            }).await?;
            let mut response=Body::from(data).into_response();
            response.headers_mut().insert("Content-Type","application/octet-stream".parse().unwrap());
            response.headers_mut().insert("Content-Length",len.to_string().parse().unwrap());
            return Ok(response);
        }
        // First pass already validated every wire block and decoded EOF.
        // Second pass can emit its independently verified matching blocks
        // progressively. SFTP visitor locks are scoped to one range read;
        // no storage mutex is held across the bounded channel backpressure.
        struct ChannelWriter{
            tx:tokio::sync::mpsc::Sender<std::io::Result<bytes::Bytes>>,
            pending:Option<bytes::Bytes>,
        }
        impl ChannelWriter{
            fn send_pending(&mut self)->std::io::Result<()>{
                if let Some(bytes)=self.pending.take(){
                    cloudsync_transfer_io::wait(self.tx.send(Ok(bytes)))
                        .map_err(|_|std::io::Error::new(std::io::ErrorKind::BrokenPipe,"bridge client disconnected"))?;
                }
                Ok(())
            }
        }
        impl std::io::Write for ChannelWriter{
            fn write(&mut self,data:&[u8])->std::io::Result<usize>{
                if data.is_empty(){return Ok(0)}
                self.send_pending()?;
                self.pending=Some(bytes::Bytes::copy_from_slice(data));
                Ok(data.len())
            }
            // Keep the final nonempty chunk private until *all* logical/wire
            // proof and trailing stat checks succeed. Otherwise a Content-
            // Length response could report success before seeing late error.
            fn flush(&mut self)->std::io::Result<()>{Ok(())}
        }
        let (tx,rx)=tokio::sync::mpsc::channel::<std::io::Result<bytes::Bytes>>(2);
        let stream_core=core.clone();
        cloudsync_base::transfer::dispatch::spawn(move||{
            let mut out=std::io::BufWriter::with_capacity(1024*1024,ChannelWriter{tx:tx.clone(),pending:None});
            let result=stream_core.replay_decode(&effective,&full,&plan,offset,len,&mut out);
            let completion=match result{
                Ok(())=>match out.into_inner(){
                    Ok(mut channel)=>channel.send_pending(),
                    Err(err)=>{
                        let failure=std::io::Error::new(err.error().kind(),err.error().to_string());
                        let _=err.into_inner().into_parts();Err(failure)
                    },
                },
                Err(err)=>{
                    // Discard the final (and any unflushed) bytes on failed
                    // replay, so Content-Length cannot complete falsely.
                    let _=out.into_parts();
                    Err(std::io::Error::other(err.message))
                }
            };
            if let Err(err)=completion{
                let _=cloudsync_transfer_io::wait(tx.send(Err(err)));
            }
        });
        let body=Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(rx));
        let mut response=body.into_response();
        response.headers_mut().insert("Content-Type","application/octet-stream".parse().unwrap());
        response.headers_mut().insert("Content-Length",len.to_string().parse().unwrap());
        return Ok(response);
    }
    if len <= READ_STREAM_THRESHOLD {
        let data = run_store(core, move |core| {
            core.with_store(|store| store.read(&full, offset, len).map_err(ApiError::internal))
        })
        .await?;
        let actual_len = data.len();
        let mut response = Body::from(data).into_response();
        response.headers_mut().insert("Content-Type", "application/octet-stream".parse().unwrap());
        response.headers_mut().insert("Content-Length", actual_len.to_string().parse().unwrap());
        return Ok(response);
    }
    // Stream large reads in bounded COPY_CHUNK pieces so memory stays O(1)
    // instead of buffering the entire requested range in RAM.
    let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<bytes::Bytes>>(2);
    let stream_core = core.clone();
    cloudsync_base::transfer::dispatch::spawn(move || {
        let mut done: u64 = 0;
        while done < len {
            let part_len = (len - done).min(COPY_CHUNK);
            let chunk = stream_core.with_store(|store| {
                store.read(&full, offset + done, part_len).map_err(ApiError::internal)
            });
            match chunk {
                Ok(part) => {
                    if part.is_empty() {
                        break;
                    }
                    let got = part.len() as u64;
                    done += got;
                    if cloudsync_transfer_io::wait(tx.send(Ok(bytes::Bytes::from(part)))).is_err() {
                        break;
                    }
                    if got != part_len {
                        break;
                    }
                }
                Err(err) => {
                    let _ = cloudsync_transfer_io::wait(tx.send(Err(std::io::Error::other(err.message))));
                    break;
                }
            }
        }
    });
    let body = Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(rx));
    let mut response = body.into_response();
    response.headers_mut().insert("Content-Type", "application/octet-stream".parse().unwrap());
    response.headers_mut().insert("Content-Length", len.to_string().parse().unwrap());
    Ok(response)
}

async fn write_handler(State(core): State<AppState>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>, body: Body) -> Result<Json<Value>, ApiError> {
    check_auth(&headers, &core)?;
    core.ensure_legacy_mutation()?;
    let raw = q.get("path").map(String::as_str).unwrap_or("").to_string();
    let overwrite = q.get("overwrite").map(|v| v == "true").unwrap_or(false);
    // Verify existence through the same provider as publication.
    let (transformed,local)=run_store(core.clone(), {
        let raw = raw.clone();
        move |core| {
            let rel=validate_rel(&raw)?;
            let full = core.full(&raw)?;
            let transformed=match core.transforms.as_ref(){Some(tx)=>tx.active_for_path(&rel).map_err(ApiError::internal)?,None=>false};
            core.with_store(|store| {
                let local=matches!(store,Store::Local(_));
                if let Some(existing)=store.stat_dir_or_file(&full).map_err(ApiError::internal)? {
                    if !existing.file {
                        // S3 directories may only exist as a `dir/` marker or a
                        // common prefix; writing an object at that path would
                        // shadow the directory and hide its children.
                        return Err(ApiError::new(StatusCode::CONFLICT, format!("a directory exists at {raw}")));
                    }
                    if !overwrite {
                        return Err(ApiError::new(StatusCode::CONFLICT, format!("already exists: {raw}")));
                    }
                    if local&&!transformed{
                        // Legacy bridge has no registered prior-generation
                        // owner/retention proof for a NativeReplacement actor.
                        // Never create a whole-body spool then copy over it.
                        return Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE,
                            "qualified existing Local replacement unavailable; existing generation preserved"));
                    }
                }
                // Never stage a full transformed temp and then copy it again
                // through a generic publication. Only the qualified Local fresh
                // sink currently has an actual one-final-stage transaction.
                if transformed && (overwrite || !cfg!(windows) || !matches!(store,Store::Local(_))) {
                    return Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE,"qualified one-stage transformed publication unavailable"));
                }
                Ok((transformed,local))
            })
        }
    })
    .await?;
    let expected=q.get("size").and_then(|v|v.parse::<u64>().ok());
    // An overwrite-permitted upload can still be an actual fresh create.
    // Windows Local uses the same native no-clobber final inode, never the
    // generic spool-and-copy route. A target appearing later is a conflict.
    #[cfg(windows)]
    if !overwrite||local {
        let stage=run_store(core.clone(),{let raw=raw.clone();move|core|{
            let rel=validate_rel(&raw)?;
            let full=core.full(&core.map_stored_rel(&rel)?)?;
            let (_,existing)=core.resolve_stored_full_for_read(&rel)?;
            core.with_store(|store|{
                let Store::Local(root)=store else{return Ok(None)};
                for p in [&existing,&full]{
                    if let Some(prior)=store.stat_dir_or_file(p).map_err(ApiError::internal)?{
                        if overwrite&&prior.file {
                            return Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE,
                                "qualified existing Local replacement unavailable; existing generation preserved"));
                        }
                        return Err(ApiError::new(StatusCode::CONFLICT,"local create target already exists"));
                    }
                }
                if let Some((parent,_))=full.rsplit_once('/'){store.mkdir(parent).map_err(ApiError::internal)?;}
                let journal=core.raw_ingress.clone().ok_or_else(||ApiError::new(StatusCode::SERVICE_UNAVAILABLE,"qualified durable Local create unavailable"))?;let stage=cloudsync_engine::local_ingress::LocalIngress::begin(root,&full,journal).map_err(ApiError::internal)?;Ok(Some((full,stage)))
            })
        }}).await?;
        if let Some((full,mut stage))=stage{
            use futures_util::StreamExt;
            let mut body_stream=body.into_data_stream();
            while let Some(part)=body_stream.next().await{let part=part.map_err(|e|ApiError::new(StatusCode::BAD_REQUEST,e.to_string()))?;stage.append(&part,expected).await.map_err(ApiError::internal)?;}
            let stage=run_store(core.clone(),move |_|stage.seal(expected).map_err(ApiError::internal)).await?;
            run_store(core,move|core|{
                let rel=validate_rel(&raw)?;
                let active=match core.transforms.as_ref(){Some(tx)=>tx.active_for_path(&rel).map_err(ApiError::internal)?,None=>false};
                if active!=transformed{return Err(ApiError::new(StatusCode::CONFLICT,"local create path transform changed"));}
                let mapped=core.full(&core.map_stored_rel(&rel)?)?;
                if mapped!=full{return Err(ApiError::new(StatusCode::CONFLICT,"local create path changed"));}
                let (_,existing)=core.resolve_stored_full_for_read(&rel)?;
                core.with_store(|store|{
                    let Store::Local(root)=store else{return Err(ApiError::new(StatusCode::CONFLICT,"local create provider changed"));};
                    for p in [&existing,&full]{if store.stat_dir_or_file(p).map_err(ApiError::internal)?.is_some(){return Err(ApiError::new(StatusCode::CONFLICT,"local create target already exists"));}}
                    if transformed {
                        let tx=core.transforms.as_ref().ok_or_else(||ApiError::new(StatusCode::CONFLICT,"local create transform unavailable"))?;
                        // The Local Store is concurrent; recheck logical alias
                        // and target mapping after the final wire stream, before
                        // the existing owned no-clobber native publication.
                        let mut validation_error=None;
                        let published=stage.publish_transformed_new(root,&full,&rel,tx,||{
                            let checked=(||->Result<(),ApiError>{
                                if !tx.active_for_path(&rel).map_err(ApiError::internal)? || core.full(&core.map_stored_rel(&rel)?)?!=full {
                                    return Err(ApiError::new(StatusCode::CONFLICT,"local create path transform changed"));
                                }
                                let (_,existing)=core.resolve_stored_full_for_read(&rel)?;
                                for p in [&existing,&full]{
                                    if store.stat_dir_or_file(p).map_err(ApiError::internal)?.is_some(){
                                        return Err(ApiError::new(StatusCode::CONFLICT,"local create target already exists"));
                                    }
                                }
                                Ok(())
                            })();
                            checked.map_err(|error|{validation_error=Some(error);anyhow!("local create final validation failed")})
                        });
                        published.map_err(|error|validation_error.unwrap_or_else(||ApiError::internal(error)))?;
                    }else{
                        stage.publish_new(root,&full).map_err(ApiError::internal)?;
                    }
                    Ok(())
                })
            }).await?;
            return Ok(Json(json!({"ok":true})));
        }
    }
    if transformed{return Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE,"qualified transformed create sink unavailable"));}
    // On unqualified platforms this includes even an absent Local target
    // with overwrite=true. That route would make a second complete file.
    // Do not let a provider change or absent native stage silently fall back.
    if local&&overwrite{return Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE,
        "qualified Local overwrite/create sink unavailable; original destination preserved"));}
    let (tmp,_)=super::stage_http_body(body,expected).await.map_err(|(status,detail)|ApiError::new(status,detail))?;
    // `publish` stages and atomically replaces where the backend supports it;
    // the previous object is preserved until the new object is ready.
    let publish_result = run_store(core, {
        let raw = raw.clone();
        move |core| {
            let rel = validate_rel(&raw)?;
            let stored_rel = core.map_stored_rel(&rel)?;
            let full = core.full(&stored_rel)?;
            if let Some(ref tx) = core.transforms {
                if tx.active_for_path(&rel).map_err(ApiError::internal)? {
                    return Err(ApiError::new(StatusCode::CONFLICT,"write path transform changed"));
                }
            }
            core.with_store(|store| store.publish(&full, &tmp).map_err(ApiError::internal))
        }
    })
    .await;
    publish_result?;
    Ok(Json(json!({"ok": true})))
}

async fn mkdir_handler(State(core): State<AppState>, headers: HeaderMap, Json(req): Json<PathReq>) -> Result<Json<Value>, ApiError> {
    check_auth(&headers, &core)?;
    core.ensure_legacy_mutation()?;
    run_store(core, move |core| {
        let full = core.full(&req.path)?;
        if full == core.prefix {
            return Ok(());
        }
        core.with_store(|store| match store.stat_dir_or_file(&full).map_err(ApiError::internal)? {
            Some(s) if !s.file => Ok(()),
            Some(_) => Err(ApiError::new(StatusCode::CONFLICT, format!("a file exists at {}", req.path))),
            None => store.mkdir(&full).map_err(ApiError::internal),
        })
    })
    .await?;
    Ok(Json(json!({"ok": true})))
}

async fn remove_handler(State(core): State<AppState>, headers: HeaderMap, Json(req): Json<PathReq>) -> Result<Json<Value>, ApiError> {
    check_auth(&headers, &core)?;
    core.ensure_legacy_mutation()?;
    run_store(core, move |core| {
        let full = core.full(&req.path)?;
        if full == core.prefix {
            return Err(ApiError::new(StatusCode::FORBIDDEN, "cannot remove the mounted root"));
        }
        core.with_store(|store| match store.stat_dir_or_file(&full).map_err(ApiError::internal)? {
            None => Err(ApiError::new(StatusCode::NOT_FOUND, format!("not found: {}", req.path))),
            Some(s) if s.file => {
                store.delete_file(&full).map_err(ApiError::internal)?;
                Ok(())
            }
            Some(_) => {
                store.delete_dir(&full).map_err(ApiError::internal)?;
                Ok(())
            }
        })
    })
    .await?;
    Ok(Json(json!({"ok": true})))
}

fn parent_and_name(p: &str) -> (String, String) {
    let clean = p.trim_matches('/');
    match clean.rsplit_once('/') {
        Some((parent, name)) => (parent.to_string(), name.to_string()),
        None => (String::new(), clean.to_string()),
    }
}

/// Native-only rename. A capability gap or ambiguous acknowledgement never
/// escalates to copy/delete or removing an existing target tree. File
/// readback is a complete bounded digest, not merely equal stat length.
fn rename_store(store:&Store,old_full:&str,new_full:&str)->Result<()>{
    if old_full==new_full{return Ok(())}
    store.check_serve_path(old_full)?;store.check_serve_path(new_full)?;
    let old=store.stat_dir_or_file(old_full)?.context("rename source not found")?;
    let new=store.stat_dir_or_file(new_full)?;
    ensure!(new.as_ref().is_none_or(|n|n.file==old.file),"cannot replace different object kind");
    let case_only=old_full.eq_ignore_ascii_case(new_full);
    let (old_parent,_)=parent_and_name(old_full);
    let (new_parent,_)=parent_and_name(new_full);
    let same_alias=case_only&&old_parent.eq_ignore_ascii_case(&new_parent)&&{
        let listed=store.list(&old_parent)?;
        listed.iter().any(|p|p.trim_end_matches('/')==old_full)&&!listed.iter().any(|p|p.trim_end_matches('/')==new_full)
    };
    if !old.file{
        ensure!(new.is_none()||same_alias,"cannot replace existing directory without qualified atomic replacement");
        ensure!(!new_full.to_ascii_lowercase().starts_with(&(old_full.to_ascii_lowercase()+"/")),"cannot move directory into itself");
    }
    let proof=if old.file{Some(store.copy_full_checked(old_full,old.size,&mut std::io::sink())?)}else{None};
    ensure!(store.stat_dir_or_file(old_full)?.as_ref()==Some(&old)&&store.stat_dir_or_file(new_full)?==new,
        "rename names changed before native operation");
    ensure!(store.serve_native_move(old_full,new_full)?,"native rename unavailable; source and target preserved");
    // A post-native error is an uncertain result, not authority for a second
    // move, fallback copy or deletion.
    let actual=store.stat_dir_or_file(new_full)?.context("native rename target not confirmed")?;
    ensure!(actual.file==old.file,"native rename target kind differs");
    if let Some(expected)=proof{
        ensure!(store.copy_full_checked(new_full,expected.size,&mut std::io::sink())?==expected,"native rename target content differs");
    }
    if case_only{
        let listed=store.list(&new_parent)?;
        ensure!(listed.iter().any(|p|p.trim_end_matches('/')==new_full)&&!listed.iter().any(|p|p.trim_end_matches('/')==old_full),
            "native case-only rename spelling not confirmed");
    }else{
        ensure!(store.stat_dir_or_file(old_full)?.is_none(),"native rename old name still present");
    }
    Ok(())
}
async fn rename_handler(State(core): State<AppState>, headers: HeaderMap, Json(req): Json<RenameReq>) -> Result<Json<Value>, ApiError> {
    check_auth(&headers, &core)?;
    core.ensure_legacy_mutation()?;
    let old_rel=validate_rel(&req.old)?;
    let new_rel=validate_rel(&req.new)?;
    if old_rel.is_empty(){return Err(ApiError::new(StatusCode::FORBIDDEN,"cannot rename mounted root"));}
    if old_rel==new_rel{return Ok(Json(json!({"ok": true})))}
    let result=run_store(core,move|core|{
        let old_raw=core.full(&old_rel)?;
        let direct=core.with_store(|s|s.stat_dir_or_file(&old_raw).map_err(ApiError::internal))?;
        // Resolve an actual mapped file but never dereference a .strm target;
        // the user's rename concerns the link itself. Direct directory wins.
        let old_full=if direct.as_ref().is_some_and(|s|!s.file){old_raw}
            else{core.resolve_stored_full_for_read(&old_rel)?.1};
        let source=core.with_store(|s|s.stat_dir_or_file(&old_full).map_err(ApiError::internal))?
            .ok_or_else(||ApiError::new(StatusCode::NOT_FOUND,"rename source not found"))?;
        #[cfg(windows)]
        if !source.file{if let BridgeStore::Concurrent(Store::Local(root))=&core.store{
            let path=cloudsync_store::remote_store::local_path(root,&old_full).map_err(ApiError::internal)?;
            if cloudsync_engine::local_ingress::has_active_descendant(&path).map_err(ApiError::internal)?{return Err(ApiError::new(StatusCode::CONFLICT,"directory contains active local ingress stage"));}
        }}
        let new_full=if source.file{core.full(&core.map_stored_rel(&new_rel)?)?}else{core.full(&new_rel)?};
        if new_full==old_full{return Err(ApiError::new(StatusCode::CONFLICT,"logical rename maps to the same physical path"));}
        let (_,observed_new)=core.resolve_stored_full_for_read(&new_rel)?;
        if !observed_new.eq_ignore_ascii_case(&new_full)
            &&core.with_store(|s|s.stat_dir_or_file(&observed_new).map_err(ApiError::internal))?.is_some(){
            return Err(ApiError::new(StatusCode::CONFLICT,"cannot replace a differently mapped existing target"));
        }
        // Legacy unframed compression can be interpreted via path policy.
        // Never silently change logical bytes on a native rename across such
        // a rule; self-describing streams retain their actual codec.
        if source.file&&source.size>=4{
            if let Some(tx)=core.transforms.as_ref(){
                let old_codec=tx.codec_tag_for_path(&old_rel).map_err(ApiError::internal)?;
                let new_codec=tx.codec_tag_for_path(&new_rel).map_err(ApiError::internal)?;
                if old_codec!=new_codec{
                    let head=core.wire_read(&old_full,0,source.size.min(32)).map_err(ApiError::internal)?;
                    if head.starts_with(&[0x1f,0x8b])||head.starts_with(&[0x28,0xb5,0x2f,0xfd]){
                        return Err(ApiError::new(StatusCode::CONFLICT,"legacy compression path policy changes on rename"));
                    }
                }
            }
        }
        core.with_store(|store|match rename_store(store,&old_full,&new_full){
            Ok(())=>Ok(()),
            Err(e)=>{
                let msg=format!("{e:#}");
                let status=if msg.contains("not found")||msg.contains("vanished"){StatusCode::NOT_FOUND}
                    else if msg.contains("cannot replace")||msg.contains("cannot move"){StatusCode::CONFLICT}
                    else if msg.contains("native rename unavailable"){StatusCode::NOT_IMPLEMENTED}
                    else{StatusCode::INTERNAL_SERVER_ERROR};
                Err(ApiError::new(status,msg))
            }
        })?;
        if let Ok(mut cache)=core.decoded_sizes.lock(){cache.clear();}
        Ok(())
    }).await;
    result?;
    Ok(Json(json!({"ok": true})))
}

async fn close_handler(State(core): State<AppState>, headers: HeaderMap, _body: Body) -> Result<Json<Value>, ApiError> {
    check_auth(&headers, &core)?;
    Ok(Json(json!({"ok": true})))
}

/// Start the loopback bridge for a direct-storage configuration. The remote
/// root is `<storage root>/files[/<remote_path>]`, the logical tree used by
/// CloudSync direct storage. Creates the tree when missing on a writable
/// mount; a read-only mount requires it to exist.
pub fn start(config_path: &Path, remote_path: &str, driver: &str, read_only: bool) -> Result<BridgeHandle> {
    // Preserve earlier callers; their config parent is the stable default
    // metadata scope. The actual mount CLI supplies its existing state dir.
    let state=config_path.parent().context("mount config parent")?;
    start_with_state(config_path,remote_path,driver,read_only,state)
}
pub(crate) fn start_with_state(config_path: &Path, remote_path: &str, _driver: &str, read_only: bool, state:&Path) -> Result<BridgeHandle> {
    let mut config = Config::read_or_recover(config_path, None).context("read storage configuration for bridge")?;
    let _ = cloudsync_base::sync_autorepair::auto_repair_storage_config(config_path, None, &mut config);
    let store = cloudsync_base::sync_autorepair::open_with_repair_retry(
        &config.backend,
        None,
        2,
        || false,
        |_| config.open(),
        |kind, _err, _attempt| {
            matches!(
                kind,
                cloudsync_base::sync_autorepair::ErrorKind::NetworkOrTransport
                    | cloudsync_base::sync_autorepair::ErrorKind::RateLimitOrService
                    | cloudsync_base::sync_autorepair::ErrorKind::TransientLocalLockOrRace
            )
        },
    ).context("open storage backend for bridge")?;
    let rel = validate_rel(remote_path).map_err(|e| anyhow!(e.message))?;
    let prefix = if rel.is_empty() { "files".to_string() } else { format!("files/{rel}") };
    match store.stat_dir_or_file(&prefix).with_context(|| format!("stat remote path {prefix}"))? {
        Some(s) if s.file => bail!("remote path {} is a file, not a directory", prefix),
        Some(_) => {}
        None => {
            if read_only {
                bail!("remote path {} does not exist and the mount is read-only", prefix);
            }
            store.mkdir(&prefix).with_context(|| format!("create remote path {prefix}"))?;
        }
    }
    start_core(config_path,config,store,prefix,read_only,state,None,None)
}
#[cfg(windows)]
type OwnedProcessor=Arc<cloudsync_engine::processor_family_gate::StandaloneLocalProcessorOwner>;
#[cfg(not(windows))]
struct OwnedProcessor;
#[cfg(windows)]
pub(crate) fn start_owned_local(config_path:&Path,remote_path:&str,read_only:bool,state:&Path,enroll:bool)->Result<BridgeHandle>{
    ensure!(!read_only,"owned mounted write scope requires explicit writable mount");
    let config=Config::read(config_path)?;
    super::require_owned_ordinary_policy(&config)?;
    let rel=validate_rel(remote_path).map_err(|e|anyhow!(e.message))?;
    let prefix=if rel.is_empty(){"files".to_string()}else{format!("files/{rel}")};
    // Validate selected transform settings/actual credentials before creating
    // new ownership metadata. No config recovery or automatic repair.
    let policy=load_bridge_policy(config_path,&config)?;
    let owner=Arc::new(if enroll{
        cloudsync_engine::processor_family_gate::StandaloneLocalProcessorOwner::enroll_vfs(&config,&prefix,state)?
    }else{cloudsync_engine::processor_family_gate::StandaloneLocalProcessorOwner::open_vfs(&config,&prefix,state)?});
    let store=Store::Local(owner.root().to_owned());let state=owner.state().to_owned();
    start_core(config_path,config,store,prefix,false,&state,Some(owner),Some(policy))
}
type BridgePolicy=(Option<Arc<cloudsync_base::storage_transforms::WorkspaceTransforms>>,cloudsync_base::extension_rules::SuffixRules);
fn load_bridge_policy(config_path:&Path,config:&Config)->Result<BridgePolicy>{
    let transforms = cloudsync_base::storage_transforms::WorkspaceTransforms::from_config_with_context(
        Some(config_path),
        &config.backend,
        &config.options,
        &config.credentials,
    )
        .context("load transparent preprocessor policy for mount bridge")?
        .map(Arc::new);
    let ext_rules = match config.options.get("extension_rules").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        Some(raw) => cloudsync_base::extension_rules::SuffixRules::parse(raw).context("parse extension_rules for mount bridge")?,
        None => cloudsync_base::extension_rules::worker().clone(),
    };
    Ok((transforms,ext_rules))
}
fn start_core(config_path:&Path,config:Config,store:Store,prefix:String,read_only:bool,state:&Path,owned:Option<OwnedProcessor>,policy:Option<BridgePolicy>)->Result<BridgeHandle>{
    #[cfg(not(windows))]
    let _=owned;
    let (transforms,ext_rules)=match policy{Some(policy)=>policy,None=>load_bridge_policy(config_path,&config)?};
    #[cfg(windows)]
    let owned_writes=owned.map(|o|owned_write::OwnedWrites::open(o,config.clone())).transpose()?;
    #[cfg(windows)]
    let raw_ingress=if let Some(owner)=owned_writes.as_ref(){Some(owner.journal())}else{match &store{
        Store::Local(root) if !read_only=>{
            let scope=cloudsync_base::model::digest(&serde_json::to_vec(&(config.destination_fingerprint()?,&prefix,"vfs"))?);
            match cloudsync_engine::local_ingress_journal::RawJournal::open(state,root,&prefix,&scope){Ok(j)=>Some(j),Err(e)=>{eprintln!("durable Local fresh ingress unavailable: {e:#}");None}}
        },_=>None,
    }};
    let token = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
    let core: AppState = Arc::new(BridgeCore {
        store: BridgeStore::new(store),
        prefix,
        token: token.clone(),
        read_only,
        transforms,
        ext_rules,
        decoded_sizes: std::sync::Mutex::new(HashMap::new()),
        #[cfg(windows)]
        raw_ingress,
        #[cfg(windows)]
        owned_writes,
    });
    let app = Router::new()
        .route("/vfs/stat", post(stat_handler))
        .route("/vfs/list", post(list_handler))
        .route("/vfs/read", get(read_handler))
        .route("/vfs/write", put(write_handler))
        .route("/vfs/mkdir", post(mkdir_handler))
        .route("/vfs/remove", post(remove_handler))
        .route("/vfs/rename", post(rename_handler))
        .route("/vfs/close", post(close_handler));
    #[cfg(windows)]
    let app=if core.owned_writes.is_some(){owned_write::routes(app)}else{app};
    let app=app.with_state(core);
    let handle = BridgeHandle::start(app, token)?;
    // Opt-in diagnostics/live-test hook: when set, write the ephemeral loopback
    // endpoint and per-mount token to this path so a test can probe the bridge
    // protocol directly. Nothing is written unless the variable is explicitly set.
    if let Ok(path) = std::env::var("CLOUDSYNC_MOUNT_BRIDGE_INFO") {
        if !path.trim().is_empty() {
            let _ = std::fs::write(&path, json!({"endpoint": &handle.endpoint, "token": &handle.token}).to_string());
        }
    }
    Ok(handle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloudsync_store::remote_store::Store;

    #[test]
    fn mtime_parsing_covers_nanos_and_rfc3339() {
        let nanos = Some("1700000000000000000".to_string());
        assert!((modified_unix(&nanos) - 1_700_000_000.0).abs() < 0.01);
        assert!((modified_unix(&Some("1970-01-01T00:00:00Z".into())) - 0.0).abs() < 0.01);
        assert!((modified_unix(&Some("2023-11-14T22:13:20Z".into())) - 1_700_000_000.0).abs() < 0.01);
        assert!((modified_unix(&Some("2023-11-14T22:13:20.5Z".into())) - 1_700_000_000.5).abs() < 0.01);
        assert_eq!(modified_unix(&None), 0.0);
    }

    fn local_store() -> (Store, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("cs-bridge-test-{}-{}", std::process::id(), uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(dir.join("files")).unwrap();
        (Store::Local(dir.join("files")), dir)
    }

    #[test]
    fn native_rename_large_file_and_preserve_missing_source_target(){
        let (store, dir)=local_store();let src=dir.join("files/big.bin");let target=dir.join("files/target.bin");
        let mut f=std::fs::File::create(&src).unwrap();let mut bytes=vec![0;1024*1024];let mut seed=0x51ab_37d9u32;
        for _ in 0..64 {for b in &mut bytes{seed^=seed<<13;seed^=seed>>17;seed^=seed<<5;*b=seed as u8;}f.write_all(&bytes).unwrap();}
        f.sync_all().unwrap();drop(f);
        let before=cloudsync_base::model::file_key(&src,&std::fs::metadata(&src).unwrap());
        std::fs::write(&target,b"old target").unwrap();rename_store(&store,"big.bin","target.bin").unwrap();
        assert_eq!(cloudsync_base::model::file_key(&target,&std::fs::metadata(&target).unwrap()),before);
        assert_eq!(std::fs::metadata(&target).unwrap().len(),64*1024*1024);assert!(!src.exists());
        assert!(rename_store(&store,"missing.bin","target.bin").is_err());
        assert_eq!(std::fs::metadata(&target).unwrap().len(),64*1024*1024);
        #[cfg(windows)]{
            rename_store(&store,"target.bin","Target.bin").unwrap();
            let listing=store.list("").unwrap();assert!(listing.iter().any(|p|p=="Target.bin"));assert!(!listing.iter().any(|p|p=="target.bin"));
        }
        let _=std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn native_rename_directory_hold_existing_and_move_absent(){
        let (store,dir)=local_store();
        std::fs::create_dir_all(dir.join("files/src/sub")).unwrap();
        std::fs::write(dir.join("files/src/a.txt"),b"new a").unwrap();std::fs::write(dir.join("files/src/sub/b.txt"),b"new b").unwrap();
        std::fs::create_dir_all(dir.join("files/dst")).unwrap();std::fs::write(dir.join("files/dst/old.txt"),b"old").unwrap();
        assert!(rename_store(&store,"src","dst").is_err());
        assert_eq!(std::fs::read(dir.join("files/src/a.txt")).unwrap(),b"new a");assert_eq!(std::fs::read(dir.join("files/dst/old.txt")).unwrap(),b"old");
        rename_store(&store,"src","new").unwrap();assert!(!dir.join("files/src").exists());
        assert_eq!(std::fs::read(dir.join("files/new/sub/b.txt")).unwrap(),b"new b");
        assert_eq!(std::fs::read(dir.join("files/dst/old.txt")).unwrap(),b"old");
        assert_eq!(std::fs::read_dir(dir.join("files")).unwrap().count(),2);
        let _=std::fs::remove_dir_all(&dir);
    }


    #[cfg(windows)]
    fn owned_transform_http_fixture(root:&Path,state:&Path,crypt:bool)->Result<AppState>{
        let mut opts=std::collections::BTreeMap::from([("transform_compress".into(),"zstd".into())]);
        if crypt {
            opts.insert("transform_encrypt".into(),"true".into());
            opts.insert("transform_crypt_password".into(),"owned-http-fixture-passphrase-12345".into());
        }
        let transforms=cloudsync_base::storage_transforms::WorkspaceTransforms::from_config(&opts,&Default::default())?.map(Arc::new);
        let journal=cloudsync_engine::local_ingress_journal::RawJournal::open(state,root,"",&blake3::hash(b"real-owned-vfs-transform-fixture").to_hex().to_string())?;
        Ok(Arc::new(BridgeCore{store:BridgeStore::new(Store::Local(root.to_owned())),prefix:String::new(),
            token:"own-test".into(),read_only:false,transforms,ext_rules:cloudsync_base::extension_rules::SuffixRules::parse("")?,
            decoded_sizes:std::sync::Mutex::new(HashMap::new()),raw_ingress:Some(journal),owned_writes:None}))
    }
    #[cfg(windows)]
    async fn fixture_http_put(core:&AppState,name:&str,size:u64,overwrite:bool,body:Body)->Result<Json<Value>,ApiError>{
        let mut headers=HeaderMap::new();headers.insert("X-CloudSync-VFS-Token","own-test".parse().unwrap());
        write_handler(State(core.clone()),headers,Query(HashMap::from([
            ("path".into(),name.into()),("size".into(),size.to_string()),("overwrite".into(),overwrite.to_string())
        ])),body).await
    }
    #[cfg(windows)]
    fn owned_raw_http_fixture(root:&Path,state:&Path)->Result<AppState>{
        let scope=blake3::hash(b"owned-vfs-legacy-raw-overwrite-fixture-v1").to_hex().to_string();
        let journal=cloudsync_engine::local_ingress_journal::RawJournal::open(state,root,"",&scope)?;
        Ok(Arc::new(BridgeCore{store:BridgeStore::new(Store::Local(root.to_owned())),prefix:String::new(),
            token:"own-test".into(),read_only:false,transforms:None,ext_rules:cloudsync_base::extension_rules::SuffixRules::parse("")?,
            decoded_sizes:std::sync::Mutex::new(HashMap::new()),raw_ingress:Some(journal),owned_writes:None}))
    }
    #[cfg(windows)]
    fn raw_http_fixture_block(i:u64,domain:u8)->Vec<u8>{
        let mut hasher=blake3::Hasher::new();hasher.update(&[domain]);hasher.update(&i.to_le_bytes());
        let mut bytes=vec![0u8;1024*1024];hasher.finalize_xof().fill(&mut bytes);bytes
    }
    /// Real 512 MiB already-existing generation stays untouched and unpolled;
    /// a different fresh object with overwrite permission uses one native
    /// receiving/final inode. No test-generated full source copy is used.
    #[cfg(windows)]
    #[tokio::test(flavor="multi_thread")]
    #[ignore="explicit owned 512 MiB legacy raw overwrite-flag admission profile"]
    async fn legacy_raw_local_overwrite_flag_fresh_512m_single_native_existing_hold()->Result<()>{
        use std::io::Write;
        let owned=tempfile::tempdir()?;let state=tempfile::tempdir()?;
        let root=owned.path().canonicalize()?;let state=state.path().canonicalize()?;
        let core=owned_raw_http_fixture(&root,&state)?;
        let n=512u64<<20;
        let old_path=root.join("old.bin");
        let mut old=std::fs::OpenOptions::new().create_new(true).write(true).open(&old_path)?;
        let mut old_hash=blake3::Hasher::new();
        for i in 0..512{let block=raw_http_fixture_block(i,1);old_hash.update(&block);old.write_all(&block)?;}
        old.sync_all()?;drop(old);
        let old=std::fs::File::open(&old_path)?;
        let old_id=cloudsync_store::remote_store::direct_local_file_id(&old)?;
        let old_acl=cloudsync_base::managed_local_security::acl_fingerprint_handle(&old)?;
        assert_eq!(old.metadata()?.len(),n);drop(old);
        let old_expected=old_hash.finalize().to_hex().to_string();
        let unpolled=futures_util::stream::poll_fn(|_|->std::task::Poll<Option<std::result::Result<axum::body::Bytes,std::io::Error>>>{panic!("existing raw overwrite body was polled")});
        let err=fixture_http_put(&core,"old.bin",n,true,Body::from_stream(unpolled)).await.err().context("unowned old replacement accepted")?;
        assert_eq!(err.status,StatusCode::SERVICE_UNAVAILABLE);
        let c=cloudsync_workspace_state::open_existing(&state)?;
        assert_eq!(c.query_row("SELECT count(*) FROM local_ingress_intent",[],|r|r.get::<_,u64>(0))?,0,"rejected old target allocated a stage");
        drop(c);
        assert_eq!(std::fs::read_dir(&root)?.count(),1);

        let temp=std::env::temp_dir();
        let prior_temp=std::fs::read_dir(&temp)?.filter_map(|e|e.ok().map(|v|v.file_name())).collect::<std::collections::BTreeSet<_>>();
        let observed=Arc::new(std::sync::Mutex::new((0u64,0u64,None::<String>)));
        let shared=observed.clone();let sample_root=root.clone();let sample_state=state.clone();
        let stream=futures_util::stream::iter((0..512u64).map(move|i|->std::result::Result<_,std::io::Error>{
            let sample=(||->Result<()>{
                if i%8==0||i==511{
                    assert!(!sample_root.join("new.bin").exists(),"native target visible before complete body");
                    let(mut stage_count,mut extent)=(0,0u64);
                    for e in std::fs::read_dir(&sample_root)?{
                        let e=e?;if e.file_name()=="old.bin"{continue}
                        assert!(e.file_name().to_string_lossy().starts_with(".cloudsync-local-ingress-"));
                        let metadata=e.metadata()?;if metadata.is_file(){stage_count+=1;extent+=metadata.len();}
                    }
                    assert_eq!(stage_count,1,"exactly one receiving inode must exist, no full logical/wire/temp duplicate");
                    for e in std::fs::read_dir(&temp)?{
                        let e=e?;if !prior_temp.contains(&e.file_name())&&e.file_type()?.is_file(){
                            assert!(e.metadata()?.len()<=1<<20,"unexpected OS temp full payload");
                        }
                    }
                    let mut o=shared.lock().unwrap();o.0+=1;o.1=o.1.max(extent);
                }
                if i==256 {
                    let c=cloudsync_workspace_state::open_existing(&sample_state)?;
                    let native:String=c.query_row("SELECT native FROM local_ingress_intent WHERE target='new.bin' AND phase=1",[],|r|r.get(0))?;
                    shared.lock().unwrap().2=Some(native);
                }
                Ok(())
            })();sample.map_err(std::io::Error::other)?;
            Ok(axum::body::Bytes::from(raw_http_fixture_block(i,2)))
        }));
        fixture_http_put(&core,"new.bin",n,true,Body::from_stream(stream)).await.map_err(|e|anyhow!(e.message))?;
        let(samples,peak,mid)=observed.lock().unwrap().clone();assert!(samples>=64&&peak>n/2);
        let mut new_hash=blake3::Hasher::new();for i in 0..512{new_hash.update(&raw_http_fixture_block(i,2));}
        let new_expected=new_hash.finalize().to_hex().to_string();
        let c=cloudsync_workspace_state::open_existing(&state)?;
        let(stage,native,len,b3,phase):(String,String,u64,String,i64)=c.query_row("SELECT stage,native,len,b3,phase FROM local_ingress_intent WHERE target='new.bin'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
        assert_eq!((len,b3.as_str(),phase),(n,new_expected.as_str(),4));assert_eq!(mid.as_deref(),Some(native.as_str()));
        assert!(!root.join(stage).exists());assert_eq!(std::fs::read_dir(&root)?.count(),2);
        for (name,want_id,want_b3) in [("old.bin",old_id.as_str(),old_expected.as_str()),("new.bin",native.as_str(),new_expected.as_str())]{
            let file=std::fs::File::open(root.join(name))?;
            assert_eq!(cloudsync_store::remote_store::direct_local_file_id(&file)?,want_id);
            assert_eq!(file.metadata()?.len(),n);
            if name=="old.bin"{assert_eq!(cloudsync_base::managed_local_security::acl_fingerprint_handle(&file)?,old_acl);}
            let checked=cloudsync_base::ordinary_file::copy_checked(&mut cloudsync_transfer_io::file::input(&file)?,&mut std::io::sink(),n)?;
            assert_eq!(checked.digest,want_b3);
        }
        eprintln!("legacy raw Local overwrite flag: old_bytes={n} old_hold=true old_native_acl_b3=true fresh_bytes={n} final_native_receipt=true samples={samples} peak_owned_stage_bytes={peak}");
        Ok(())
    }
    #[cfg(all(windows,debug_assertions))]
    #[tokio::test(flavor="multi_thread")]
    async fn legacy_raw_local_overwrite_flag_alias_race_and_disk_faults_preserve_ownership()->Result<()>{
        use cloudsync_transfer_io::fault::{arm,Fault};
        let owned=tempfile::tempdir()?;let state=tempfile::tempdir()?;
        let root=owned.path().canonicalize()?;let state=state.path().canonicalize()?;
        let mut core=owned_raw_http_fixture(&root,&state)?;
        std::fs::write(root.join("legacy.exe.clsy"),b"untouched mapped alias")?;
        let unpolled=futures_util::stream::poll_fn(|_|->std::task::Poll<Option<std::result::Result<axum::body::Bytes,std::io::Error>>>{panic!("alias replacement body polled")});
        let err=fixture_http_put(&core,"legacy.exe",3,true,Body::from_stream(unpolled)).await.err().context("alias replacement accepted")?;
        assert_eq!(err.status,StatusCode::SERVICE_UNAVAILABLE);assert_eq!(std::fs::read(root.join("legacy.exe.clsy"))?,b"untouched mapped alias");
        let db=cloudsync_workspace_state::open_existing(&state)?;
        assert_eq!(db.query_row("SELECT count(*) FROM local_ingress_intent",[],|r|r.get::<_,u64>(0))?,0);drop(db);

        let racing=root.join("racing.bin");let competing=racing.clone();
        let body=futures_util::stream::iter((0..2).map(move|i|->std::result::Result<_,std::io::Error>{
            if i==1{std::fs::write(&competing,b"foreign concurrent create")?;}
            Ok(axum::body::Bytes::from(vec![b'R';128<<10]))
        }));
        let err=fixture_http_put(&core,"racing.bin",256<<10,true,Body::from_stream(body)).await.err().context("concurrent create overwritten")?;
        assert_eq!(err.status,StatusCode::CONFLICT);assert_eq!(std::fs::read(&racing)?,b"foreign concurrent create");
        for (i,fault) in [Fault::Full(0),Fault::Full(40_000),Fault::NoProgress,Fault::Sync].into_iter().enumerate(){
            let name=format!("fault-{i}.bin");let payload=raw_http_fixture_block(i as u64,5);
            let disk=arm(&root,fault);
            let result=fixture_http_put(&core,&name,payload.len() as u64,true,Body::from(payload.clone())).await;
            assert!(result.is_err(),"actual disk fault was accepted");assert!(disk.hits()>0,"disk fault not reached");drop(disk);
            assert!(!root.join(&name).exists());
            drop(core);core=owned_raw_http_fixture(&root,&state)?; // actual durable journal reopen
            fixture_http_put(&core,&name,payload.len() as u64,true,Body::from(payload.clone())).await.map_err(|e|anyhow!(e.message))?;
            assert_eq!(std::fs::read(root.join(&name))?,payload);
        }
        assert_eq!(std::fs::read(&racing)?,b"foreign concurrent create");
        assert!(std::fs::read_dir(&root)?.all(|e|!e.unwrap().file_name().to_string_lossy().starts_with(".cloudsync-local-ingress-")));
        Ok(())
    }

    /// Child entry point only: exact dedicated parent-created temp scope,
    /// never a user path. Its process exits after a real first body chunk
    /// was accepted by the native ingress, before the second/commit.
    #[cfg(windows)]
    #[tokio::test(flavor="multi_thread")]
    #[ignore="internal subprocess, run legacy_raw_local_overwrite_flag_real_process_restart"]
    async fn legacy_raw_local_overwrite_flag_process_crash_child()->Result<()>{
        let base=std::path::PathBuf::from(std::env::var_os("CLOUDSYNC_VFS_RAW_CRASH_FIXTURE_DIR").context("owned crash fixture required")?).canonicalize()?;
        let nonce=std::env::var("CLOUDSYNC_VFS_RAW_CRASH_FIXTURE_NONCE")?;
        let temp=std::env::temp_dir().canonicalize()?;
        ensure!(base.parent()==Some(temp.as_path())&&base.file_name().is_some_and(|n|n.to_string_lossy().starts_with("cs-vfs-raw-crash-")),
            "crash fixture outside dedicated temporary scope");
        ensure!(nonce.len()==32&&nonce.bytes().all(|b|b.is_ascii_hexdigit())&&
            std::fs::read_to_string(base.join("fixture-nonce"))?==nonce,"crash fixture marker differs");
        let root=base.join("storage").canonicalize()?;let state=base.join("state").canonicalize()?;
        ensure!(root.parent()==Some(base.as_path())&&state.parent()==Some(base.as_path()),"child fixture path escaped");
        let core=owned_raw_http_fixture(&root,&state)?;
        let body=futures_util::stream::iter((0..2).map(|i|->std::result::Result<_,std::io::Error>{
            if i==1{std::process::exit(73)} // only this marker-qualified child process
            Ok(axum::body::Bytes::from(raw_http_fixture_block(i,7)))
        }));
        let _=fixture_http_put(&core,"crash.bin",2<<20,true,Body::from_stream(body)).await;
        anyhow::bail!("expected actual child exit between complete HTTP body chunks")
    }
    #[cfg(windows)]
    #[tokio::test(flavor="multi_thread")]
    async fn legacy_raw_local_overwrite_flag_real_process_restart()->Result<()>{
        let d=tempfile::Builder::new().prefix("cs-vfs-raw-crash-").tempdir()?;
        let base=d.path().canonicalize()?;let root=base.join("storage");let state=base.join("state");
        std::fs::create_dir(&root)?;std::fs::create_dir(&state)?;
        let nonce=uuid::Uuid::new_v4().simple().to_string();
        std::fs::write(base.join("fixture-nonce"),&nonce)?;
        std::fs::write(root.join("unrelated.bin"),b"unrelated old generation")?;
        let child=std::process::Command::new(std::env::current_exe()?)
            .args(["--ignored","--exact","vfs_mount::bridge::tests::legacy_raw_local_overwrite_flag_process_crash_child","--nocapture","--test-threads=1"])
            .env("CLOUDSYNC_VFS_RAW_CRASH_FIXTURE_DIR",&base)
            .env("CLOUDSYNC_VFS_RAW_CRASH_FIXTURE_NONCE",&nonce)
            .status()?;
        assert_eq!(child.code(),Some(73),"fixture did not actually crash with incomplete body");
        assert!(!root.join("crash.bin").exists());
        let c=cloudsync_workspace_state::open_existing(&state)?;
        let(stage,native,phase):(String,String,i64)=c.query_row("SELECT stage,native,phase FROM local_ingress_intent WHERE target='crash.bin'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
        assert_eq!(phase,1);drop(c);
        let old_stage=root.join(&stage);let file=std::fs::File::open(&old_stage)?;
        assert_eq!(cloudsync_store::remote_store::direct_local_file_id(&file)?,native);assert_eq!(file.metadata()?.len(),1<<20);drop(file);
        // Reopen from a different process after the first exited without
        // destructors. Recovery may clean only the known unpublished stage.
        let core=owned_raw_http_fixture(&root,&state)?;
        let c=cloudsync_workspace_state::open_existing(&state)?;
        let phase:i64=c.query_row("SELECT phase FROM local_ingress_intent WHERE target='crash.bin' AND native=?1",[&native],|r|r.get(0))?;
        assert_eq!(phase,5);drop(c);assert!(!old_stage.exists());
        assert_eq!(std::fs::read(root.join("unrelated.bin"))?,b"unrelated old generation");
        fixture_http_put(&core,"crash.bin",9,true,Body::from("new retry")).await.map_err(|e|anyhow!(e.message))?;
        assert_eq!(std::fs::read(root.join("crash.bin"))?,b"new retry");
        assert_eq!(std::fs::read_dir(&root)?.count(),2);
        let c=cloudsync_workspace_state::open_existing(&state)?;
        let counts:(u64,u64)=c.query_row("SELECT sum(CASE WHEN phase=4 THEN 1 ELSE 0 END),sum(CASE WHEN phase=5 THEN 1 ELSE 0 END) FROM local_ingress_intent WHERE target='crash.bin'",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
        assert_eq!(counts,(1,1));
        eprintln!("legacy raw Local process restart: child_exit=73 exact_unpublished_cleanup=true fresh_retry=true old_unrelated_preserved=true");
        Ok(())
    }

    #[cfg(windows)]
    fn http_fixture_block(i:u64)->Vec<u8>{
        let mut block=vec![0u8;1024*1024];
        // The actual adaptive sampler intentionally measures byte entropy,
        // not periodicity. A uniform 251-symbol pattern exceeded its 7.5-bit
        // gate and exercised crypt-only. Use a low-entropy, still varying
        // deterministic payload to exercise the combined zstd+crypt route.
        for (j,b) in block.iter_mut().enumerate(){*b=(j%31) as u8;}
        block[..8].copy_from_slice(&i.to_le_bytes());block
    }
    /// Runs the actual Go VFS writeSession through the actual authenticated
    /// Rust bridge on the fixture's owned standalone native scope. The Go
    /// test executable must be built from the same selected checkout. This
    /// is not an installed WinFsp mount and never accesses a user mount.
    #[cfg(windows)]
    #[test]
    #[ignore="requires same-source Go test executable; explicit integration acceptance"]
    fn real_owned_go_vfs_random_transform_512m_no_helper_spool()->Result<()>{
        let go=std::env::var_os("CLOUDSYNC_OWNED_VFS_GO_TEST_EXE").context("pin the exact Go test executable")?;
        let go=std::path::PathBuf::from(go).canonicalize()?;
        let dir=tempfile::tempdir()?;let base=dir.path().canonicalize()?;let root=base.join("storage");
        cloudsync_base::managed_local_security::create_private(&root)?;
        cloudsync_base::managed_local_security::create_private(&root.join("files"))?;
        let state=base.join("owned-state");let config_path=base.join("config.json");
        let config=Config{backend:"local".into(),processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            options:std::collections::BTreeMap::from([("root".into(),root.to_string_lossy().into_owned()),("transform_compress".into(),"zstd".into()),("transform_encrypt".into(),"true".into()),("transform_crypt_password".into(),"owned-loopback-fixture-password".into())]),credentials:Default::default()};
        std::fs::write(&config_path,serde_json::to_vec(&config)?)?;
        let bridge=start_owned_local(&config_path,"",false,&state,true)?;
        let child=std::process::Command::new(&go)
            .args(["-test.run","^TestOwnedMountBridgeReal$","-test.v","-test.timeout","20m"])
            .env("CLOUDSYNC_OWNED_VFS_FIXTURE","owned-local-loopback-v1")
            .env("CLOUDSYNC_OWNED_VFS_ENDPOINT",&bridge.endpoint)
            .env("CLOUDSYNC_OWNED_VFS_TOKEN",&bridge.token).status()?;
        bridge.shutdown();
        ensure!(child.success(),"actual Go owned VFS fixture failed: {child}");
        let n=512*1024*1024u64;
        let mut expected=blake3::Hasher::new();
        for i in 0..512u64{
            let mut block=http_fixture_block(i);
            if i==0{block[19..26].copy_from_slice(b"overlap");}
            expected.update(&block);
        }
        let expected=expected.finalize().to_hex().to_string();
        let db=cloudsync_workspace_state::open_existing(&state)?;
        let rows:(String,String,String,u64,String,i64,String,String,u64,String,i64)=db.query_row(
          "SELECT a.target,a.stage,a.native,a.len,a.b3,a.phase,b.stage,b.native,b.len,b.b3,b.phase
            FROM local_ingress_intent a JOIN local_ingress_intent b ON a.successor=b.op
            WHERE a.retained_mount_source=1 AND a.mount_logical='payload.bin' AND b.target=a.target",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?,r.get(9)?,r.get(10)?)))?;
        let(version,recipe):(i64,String)=db.query_row("SELECT mount_recipe_version,mount_recipe FROM local_ingress_intent WHERE retained_mount_source=1 AND mount_logical='payload.bin'",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
        let actual_tx=cloudsync_base::storage_transforms::WorkspaceTransforms::from_config(&config.options,&config.credentials)?.context("owned fixture recipe policy")?;
        assert_eq!(version,2);assert_eq!(recipe,cloudsync_base::storage_transforms::WorkspaceTransforms::mounted_source_recipe_v2(Some(&actual_tx),"payload.bin",&rows.0)?);
        assert_eq!(db.query_row("SELECT count(*) FROM local_ingress_intent",[],|r|r.get::<_,u64>(0))?,2);
        assert_eq!((rows.3,rows.4.as_str(),rows.5,rows.10),(n,expected.as_str(),5,4));
        assert_ne!(rows.2,rows.7);assert!(!root.join(&rows.1).exists()&&!root.join(&rows.6).exists());
        assert_eq!(std::fs::read_dir(root.join("files"))?.count(),1);
        let file=std::fs::File::open(cloudsync_store::remote_store::local_path(&root,&rows.0)?)?;
        assert_eq!(cloudsync_store::remote_store::direct_local_file_id(&file)?,rows.7);
        assert_eq!(file.metadata()?.len(),rows.8);assert!(rows.8<n);
        assert_eq!(cloudsync_base::ordinary_file::copy_checked(&mut cloudsync_transfer_io::file::input(&file)?,&mut std::io::sink(),rows.8)?.digest,rows.9);
        struct Digest(blake3::Hasher);
        impl std::io::Write for Digest{
            fn write(&mut self,b:&[u8])->std::io::Result<usize>{self.0.update(b);Ok(b.len())}
            fn flush(&mut self)->std::io::Result<()>{Ok(())}
        }
        let (transforms,_)=load_bridge_policy(&config_path,&config)?;
        let mut decoded=Digest(blake3::Hasher::new());
        let (len,codec)=cloudsync_base::storage_transforms::decode_any_reader_with_logical_limit(transforms.as_deref(),"payload.bin",None,
            cloudsync_transfer_io::file::input(&file)?,rows.8,&mut decoded,Some(n))?;
        assert_eq!(codec,"zstd+crypt");assert_eq!(len,n);assert_eq!(decoded.0.finalize().to_hex().as_str(),expected);
        Ok(())
    }

    /// Production-scale 512 MiB prior + 512 MiB raw O_TRUNC same-inode
    /// replacement via same-source Rust bridge + Go mount-helper. Verifies
    /// Scenarios A, B (concurrent RO/shared opens during slow body & seal),
    /// C (foreign refusal), and E (non-O_TRUNC/append/O_EXCL + provenance hiding).
    #[cfg(windows)]
    #[test]
    #[ignore="requires same-source Go test executable; explicit 512 MiB raw O_TRUNC integration acceptance"]
    fn real_owned_go_vfs_raw_otrunc_512m_same_inode_and_no_long_lock()->Result<()>{
        use std::io::Read;
        use std::os::windows::fs::OpenOptionsExt;
        use std::sync::atomic::{AtomicBool,AtomicU64,Ordering};
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE};
        let go=std::env::var_os("CLOUDSYNC_OWNED_VFS_GO_TEST_EXE").context("pin the exact Go test executable")?;
        let go=std::path::PathBuf::from(go).canonicalize()?;
        let mib:u64=std::env::var("CLOUDSYNC_OWNED_VFS_SIZE_MIB").ok().and_then(|s|s.parse().ok()).unwrap_or(512);
        let n=mib*1024*1024;
        let dir=tempfile::tempdir()?;let base=dir.path().canonicalize()?;let root=base.join("storage");
        cloudsync_base::managed_local_security::create_private(&root)?;
        cloudsync_base::managed_local_security::create_private(&root.join("files"))?;
        let state=base.join("owned-state");let config_path=base.join("config.json");
        let config=Config{backend:"local".into(),processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            options:std::collections::BTreeMap::from([("root".into(),root.to_string_lossy().into_owned())]),credentials:Default::default()};
        std::fs::write(&config_path,serde_json::to_vec(&config)?)?;
        // Scenario C & E fixtures: foreign file with no prior receipt + foreign same-prefix stage file.
        let foreign_file=root.join("files/foreign.bin");
        let foreign_prefix=root.join(format!("files/.cloudsync-localapply-stage-{}.tmp","f".repeat(64)));
        std::fs::write(&foreign_file,b"foreign-untouched")?;
        std::fs::write(&foreign_prefix,b"foreign-prefix-untouched")?;
        let bridge=start_owned_local(&config_path,"",false,&state,true)?;

        // Concurrent monitor thread: observes RO/shared opens on visible payload.bin
        // AND performs stage census (<=1 active candidate payload inode, mid-body native ID/ACL).
        let stop=Arc::new(AtomicBool::new(false));
        let ro_opens=Arc::new(AtomicU64::new(0));
        let ro_failures=Arc::new(AtomicU64::new(0));
        let max_open_us=Arc::new(AtomicU64::new(0));
        let max_stage_inodes=Arc::new(AtomicU64::new(0));
        let peak_stage_bytes=Arc::new(AtomicU64::new(0));
        let census_samples=Arc::new(AtomicU64::new(0));
        let observed_candidate=Arc::new(std::sync::Mutex::new(None::<(String,String)>));
        let (stop_c,ro_c,rof_c,max_us_c,max_st_c,peak_c,samp_c,obs_c,files_c,foreign_leaf)=(
            stop.clone(),ro_opens.clone(),ro_failures.clone(),max_open_us.clone(),
            max_stage_inodes.clone(),peak_stage_bytes.clone(),census_samples.clone(),
            observed_candidate.clone(),root.join("files"),format!(".cloudsync-localapply-stage-{}.tmp","f".repeat(64))
        );
        let monitor=std::thread::spawn(move||{
            let payload_path=files_c.join("payload.bin");
            let mut buf=[0u8;4096];
            while !stop_c.load(Ordering::Relaxed){
                if payload_path.exists(){
                    let t0=std::time::Instant::now();
                    match std::fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE).open(&payload_path){
                        Ok(mut f)=>{
                            let _=f.read(&mut buf);
                            ro_c.fetch_add(1,Ordering::Relaxed);
                            max_us_c.fetch_max(t0.elapsed().as_micros() as u64,Ordering::Relaxed);
                        }
                        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
                        Err(_)=>{rof_c.fetch_add(1,Ordering::Relaxed);}
                    }
                }
                if let Ok(rd)=std::fs::read_dir(&files_c){
                    let mut stage_count=0u64;let mut stage_bytes=0u64;
                    for entry in rd.flatten(){
                        let name=entry.file_name().to_string_lossy().to_string();
                        if name=="payload.bin"||name=="foreign.bin"||name==foreign_leaf{continue}
                        if name.starts_with(".cloudsync-localapply-stage-")||name.starts_with(".cloudsync-local-ingress-"){
                            if let Ok(m)=entry.metadata(){
                                if m.is_file(){
                                    stage_count+=1;stage_bytes+=m.len();
                                    if name.starts_with(".cloudsync-localapply-stage-")&&obs_c.lock().unwrap().is_none(){
                                        use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES,FILE_FLAG_OPEN_REPARSE_POINT};
                                        if let Ok(f)=std::fs::OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES|0x00020000).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(entry.path()){
                                            if let (Ok(id),Ok(acl))=(cloudsync_store::remote_store::direct_local_file_id(&f),cloudsync_base::managed_local_security::acl_fingerprint_handle(&f)){
                                                *obs_c.lock().unwrap()=Some((id,acl));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    max_st_c.fetch_max(stage_count,Ordering::Relaxed);
                    peak_c.fetch_max(stage_bytes,Ordering::Relaxed);
                    samp_c.fetch_add(1,Ordering::Relaxed);
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        });

        let t_start=std::time::Instant::now();
        let child=std::process::Command::new(&go)
            .args(["-test.run","^TestOwnedMountBridgeRawReplaceReal$","-test.v","-test.timeout","20m"])
            .env("CLOUDSYNC_OWNED_VFS_FIXTURE","owned-local-raw-replace-v2")
            .env("CLOUDSYNC_OWNED_VFS_SIZE_MIB",mib.to_string())
            .env("CLOUDSYNC_OWNED_VFS_ENDPOINT",&bridge.endpoint)
            .env("CLOUDSYNC_OWNED_VFS_TOKEN",&bridge.token).status()?;
        stop.store(true,Ordering::Relaxed);
        monitor.join().unwrap();
        let elapsed_ms=t_start.elapsed().as_millis();
        bridge.shutdown();
        ensure!(child.success(),"actual Go owned VFS raw O_TRUNC replacement failed: {child}");

        // Compute independent expected BLAKE3 for old (prior) and new (replacement).
        let mut old_hash=blake3::Hasher::new();
        let mut blk=vec![0u8;1024*1024];
        for (j,b) in blk.iter_mut().enumerate(){*b=((j*7)%251) as u8;}
        for i in 0..mib{
            blk[..8].copy_from_slice(&i.to_le_bytes());
            if i==0{blk[13..19].copy_from_slice(b"prior!");}
            old_hash.update(&blk);
            if i==0{for j in 13..19{blk[j]=((j*7)%251) as u8;}}
        }
        let expected_old_b3=old_hash.finalize().to_hex().to_string();

        let mut new_hash=blake3::Hasher::new();
        for (j,b) in blk.iter_mut().enumerate(){*b=((j*13+5)%251) as u8;}
        for i in 0..mib{
            blk[..8].copy_from_slice(&(i^0x5a5a_5a5a_5a5a_5a5au64).to_le_bytes());
            if i==0{blk[29..36].copy_from_slice(b"newovlp");}
            new_hash.update(&blk);
            if i==0{for j in 29..36{blk[j]=((j*13+5)%251) as u8;}}
        }
        let expected_new_b3=new_hash.finalize().to_hex().to_string();

        // Verify state.db durable receipts & same-inode projection.
        let db=cloudsync_workspace_state::open_existing(&state)?;
        let (prior_native,prior_len,prior_b3):(String,u64,String)=db.query_row(
            "SELECT native,len,b3 FROM local_ingress_intent WHERE retained_mount_source=1 AND mount_logical='payload.bin' AND mount_raw_same_inode=0",
            [],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
        assert_eq!((prior_len,prior_b3.as_str()),(n,expected_old_b3.as_str()));
        let (new_native,new_len,new_b3,final_native,final_codec,raw_flag,current_flag,n_phase):(String,u64,String,String,String,i64,i64,i64)=db.query_row(
            "SELECT i.native,i.len,i.b3,i.mount_final_native,i.mount_final_codec,i.mount_raw_same_inode,i.mount_current,r.phase
             FROM local_ingress_intent i JOIN native_replacement_intent r ON r.scope=i.scope AND r.op=i.mount_replacement_op AND r.target=i.target
             WHERE i.retained_mount_source=1 AND i.mount_logical='payload.bin' AND i.mount_raw_same_inode=1",
            [],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?)))?;
        assert_eq!((new_len,new_b3.as_str(),final_codec.as_str(),raw_flag,current_flag,n_phase),(n,expected_new_b3.as_str(),"plain",1,1,8));
        assert_eq!(new_native,final_native,"same-inode invariant violated");
        assert_ne!(new_native,prior_native,"new inode must differ from old inode");
        if let Some((mid_id,_))=observed_candidate.lock().unwrap().as_ref(){
            assert_eq!(mid_id,&new_native,"final visible inode differs from mid-body candidate inode!");
        }
        // Verify visible new file on disk.
        let vis=std::fs::File::open(root.join("files/payload.bin"))?;
        let vis_id=cloudsync_store::remote_store::direct_local_file_id(&vis)?;
        let vis_acl=cloudsync_base::managed_local_security::acl_fingerprint_handle(&vis)?;
        assert_eq!(vis_id,new_native);assert_eq!(vis.metadata()?.len(),n);
        assert_eq!(cloudsync_base::ordinary_file::copy_checked(&mut cloudsync_transfer_io::file::input(&vis)?,&mut std::io::sink(),n)?.digest,expected_new_b3);
        drop(vis);
        // Verify archived old file in .cloudsync-direct/retired-* has exact old inode & content.
        let retired:Vec<_>=std::fs::read_dir(root.join(".cloudsync-direct"))?.filter_map(|e|e.ok())
            .filter(|e|e.file_name().to_string_lossy().starts_with("retired-")).collect();
        assert_eq!(retired.len(),1,"expected exactly one retired old generation");
        let arch=std::fs::File::open(retired[0].path())?;
        assert_eq!(cloudsync_store::remote_store::direct_local_file_id(&arch)?,prior_native);
        assert_eq!(arch.metadata()?.len(),n);
        assert_eq!(cloudsync_base::ordinary_file::copy_checked(&mut cloudsync_transfer_io::file::input(&arch)?,&mut std::io::sink(),n)?.digest,expected_old_b3);
        drop(arch);
        // Verify foreign files untouched and no lingering stage/quarantine.
        assert_eq!(std::fs::read(&foreign_file)?,b"foreign-untouched");
        assert_eq!(std::fs::read(&foreign_prefix)?,b"foreign-prefix-untouched");
        assert_eq!(std::fs::read_dir(root.join("files"))?.count(),3);
        // Verify census & no-long-lock RO opens.
        assert!(max_stage_inodes.load(Ordering::Relaxed)<=1,"more than 1 concurrent payload stage inode detected!");
        assert_eq!(ro_failures.load(Ordering::Relaxed),0,"concurrent RO/shared opens were blocked!");
        assert!(ro_opens.load(Ordering::Relaxed)>0,"monitor did not observe RO opens on visible file");
        eprintln!("owned Go VFS raw O_TRUNC acceptance: bytes={n} elapsed_ms={elapsed_ms} old_id={prior_native} new_id={new_native} acl={vis_acl} old_b3={expected_old_b3} new_b3={expected_new_b3} ro_opens={} ro_failures=0 max_open_us={} census_samples={} max_stage_inodes={} peak_stage_bytes={}",
            ro_opens.load(Ordering::Relaxed),max_open_us.load(Ordering::Relaxed),
            census_samples.load(Ordering::Relaxed),max_stage_inodes.load(Ordering::Relaxed),
            peak_stage_bytes.load(Ordering::Relaxed));
        Ok(())
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn real_vfs_transformed_create_64m_two_owned_inodes_no_wire_spill()->Result<()>{
        let owned=tempfile::tempdir()?;let state=tempfile::tempdir()?;let root=owned.path().canonicalize()?;
        let core=owned_transform_http_fixture(&root,state.path(),true)?;
        let n=64*1024*1024u64;
        // Generate bounded chunks directly as the real HTTP handler body. No
        // third fixture source file or complete memory payload.
        let stream=futures_util::stream::iter((0..64u64).map(|i|Ok::<_,std::io::Error>(axum::body::Bytes::from(http_fixture_block(i)))));
        fixture_http_put(&core,"payload.bin",n,false,Body::from_stream(stream)).await.map_err(|e|anyhow!("{}",e.message))?;
        let mut expected=blake3::Hasher::new();for i in 0..64u64{expected.update(&http_fixture_block(i));}
        let expected=expected.finalize().to_hex().to_string();
        let db=cloudsync_workspace_state::open(state.path())?;
        // Both actual stage receipts are retained in the existing DB. The
        // logical inlet was removed only after the wire successor committed.
        let rows:(String,String,u64,String,i64,String,String,u64,String,i64)=db.query_row(
          "SELECT a.stage,a.native,a.len,a.b3,a.phase,b.stage,b.native,b.len,b.b3,b.phase
            FROM local_ingress_intent a JOIN local_ingress_intent b ON a.successor=b.op
            WHERE a.target='payload.bin' AND b.target=a.target",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?,r.get(9)?)))?;
        assert_eq!(db.query_row("SELECT count(*) FROM local_ingress_intent",[],|r|r.get::<_,u64>(0))?,2);
        assert_eq!((rows.2,rows.3.as_str(),rows.4),(n,expected.as_str(),5));
        assert_eq!(rows.9,4);assert_ne!(rows.1,rows.6);
        assert!(!root.join(&rows.0).exists()&&!root.join(&rows.5).exists());
        assert_eq!(std::fs::read_dir(&root)?.count(),1);
        let file=std::fs::File::open(root.join("payload.bin"))?;
        assert_eq!(cloudsync_store::remote_store::direct_local_file_id(&file)?,rows.6);
        let stored=cloudsync_base::ordinary_file::copy_checked(&mut cloudsync_transfer_io::file::input(&file)?,&mut std::io::sink(),rows.7)?;
        assert_eq!(stored.digest,rows.8);assert_eq!(file.metadata()?.len(),rows.7);
        assert!(rows.7<n);assert_ne!(rows.8,expected);
        struct Digest(std::io::Sink,blake3::Hasher);
        impl std::io::Write for Digest{
            fn write(&mut self,b:&[u8])->std::io::Result<usize>{self.1.update(b);self.0.write(b)}
            fn flush(&mut self)->std::io::Result<()>{Ok(())}
        }
        let mut output=Digest(std::io::sink(),blake3::Hasher::new());
        let (decoded,codec)=cloudsync_base::storage_transforms::decode_any_reader_with_logical_limit(
            core.transforms.as_deref(),"payload.bin",None,cloudsync_transfer_io::file::input(&file)?,rows.7,&mut output,Some(n))?;
        assert_eq!(codec,"zstd+crypt");assert_eq!(decoded,n);assert_eq!(output.1.finalize().to_hex().as_str(),expected);
        // Transformed overwrite is still unqualified; a foreign target must
        // stay unchanged without even polling the body stream.
        std::fs::write(root.join("foreign.bin"),b"foreign")?;
        for overwrite in [false,true] {
            let unpolled=futures_util::stream::poll_fn(|_|->std::task::Poll<Option<std::result::Result<axum::body::Bytes,std::io::Error>>>{panic!("rejected body polled")});
            let error=fixture_http_put(&core,"foreign.bin",9,overwrite,Body::from_stream(unpolled)).await.err().context("occupied transform accepted")?;
            assert_eq!(error.status,if overwrite{StatusCode::SERVICE_UNAVAILABLE}else{StatusCode::CONFLICT});
            assert_eq!(std::fs::read(root.join("foreign.bin"))?,b"foreign");
        }
        assert_eq!(db.query_row("SELECT count(*) FROM local_ingress_intent",[],|r|r.get::<_,u64>(0))?,2);
        Ok(())
    }
    #[cfg(windows)]
    #[tokio::test]
    async fn real_vfs_adaptive_decline_promotes_original_native_ingress()->Result<()>{
        let owned=tempfile::tempdir()?;let state=tempfile::tempdir()?;let root=owned.path().canonicalize()?;
        let core=owned_transform_http_fixture(&root,state.path(),false)?;
        // The extension allows compression, but the actual entropy sample
        // must decline it. Deterministic incompressible owned fixture.
        let mut bytes=vec![0;1024*1024];let mut seed=0x51ab_37d9u32;
        for b in &mut bytes{seed^=seed<<13;seed^=seed>>17;seed^=seed<<5;*b=seed as u8;}
        assert!(core.transforms.as_ref().unwrap().active_for_path("raw.bin")?);
        let expected=blake3::hash(&bytes).to_hex().to_string();let n=bytes.len() as u64;
        fixture_http_put(&core,"raw.bin",n,false,Body::from(bytes)).await.map_err(|e|anyhow!("{}",e.message))?;
        let db=cloudsync_workspace_state::open(state.path())?;
        let (stage,native,len,b3,phase,successor):(String,String,u64,String,i64,Option<String>)=db.query_row(
          "SELECT stage,native,len,b3,phase,successor FROM local_ingress_intent",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?)))?;
        assert_eq!(db.query_row("SELECT count(*) FROM local_ingress_intent",[],|r|r.get::<_,u64>(0))?,1);
        assert_eq!((len,b3.as_str(),phase,successor),(n,expected.as_str(),4,None));
        assert!(!root.join(stage).exists());assert_eq!(std::fs::read_dir(&root)?.count(),1);
        let file=std::fs::File::open(root.join("raw.bin"))?;
        assert_eq!(cloudsync_store::remote_store::direct_local_file_id(&file)?,native);
        assert_eq!(cloudsync_base::ordinary_file::copy_checked(&mut cloudsync_transfer_io::file::input(&file)?,&mut std::io::sink(),n)?.digest,expected);
        Ok(())
    }

    #[test]
    fn bridge_roundtrip_with_zstd_crypt_ext_rules_and_strm() {
        let (store, dir) = local_store();
        let opts = std::collections::BTreeMap::from([
            ("transform_compress".into(), "zstd".into()),
            ("transform_encrypt".into(), "true".into()),
            ("transform_crypt_password".into(), "bridge-test-passphrase-1234".into()),
            ("extension_rules".into(), "exe".into()),
        ]);
        let tx = cloudsync_base::storage_transforms::WorkspaceTransforms::from_config(&opts, &Default::default())
            .unwrap()
            .map(Arc::new);
        let ext_rules = cloudsync_base::extension_rules::SuffixRules::parse("exe").unwrap();
        let core = BridgeCore {
            store: BridgeStore::new(store),
            prefix: String::new(),
            token: "t".into(),
            read_only: false,
            transforms: tx.clone(),
            ext_rules,
            decoded_sizes: std::sync::Mutex::new(HashMap::new()),
            #[cfg(windows)]
            raw_ingress:None,
            #[cfg(windows)]
            owned_writes:None,
        };

        // Write transformed payload via mapped name `tool.exe.clsy`
        let plain = b"MZ-mount-bridge-zstd-crypt-payload";
        let plain_file = dir.join("plain.exe");
        std::fs::write(&plain_file, plain).unwrap();
        let (enc, _, _) = tx.as_ref().unwrap().encode_for_path("tool.exe", &plain_file, &dir).unwrap().unwrap();
        let stored_rel = core.map_stored_rel("tool.exe").unwrap();
        assert_eq!(stored_rel, "tool.exe.clsy");
        core.with_store(|s| s.publish(&stored_rel, enc.path()).map_err(ApiError::internal)).unwrap();

        // Logical leaf mapping & decoded size
        assert_eq!(core.map_logical_leaf("tool.exe.clsy"), "tool.exe");
        let (resolved_rel, resolved_full) = core.resolve_stored_full_for_read("tool.exe").unwrap();
        assert_eq!(resolved_rel, "tool.exe.clsy");
        let st = core.with_store(|s| s.stat_dir_or_file(&resolved_full).map_err(ApiError::internal)).unwrap().unwrap();
        assert_eq!(core.logical_file_size("tool.exe", &resolved_full, &st).unwrap(), plain.len() as u64);

        // Decoded read matches exact plaintext
        let plan=core.decode_plan("tool.exe",&resolved_full,&st).unwrap().unwrap();
        assert_eq!(plan.logical_len() as usize,plain.len());
        let mut decoded=Vec::new();
        core.replay_decode("tool.exe",&resolved_full,&plan,0,plain.len() as u64,&mut decoded).unwrap();
        assert_eq!(decoded,plain);

        // A .strma payload must never be interpreted as an in-mount root.
        std::fs::write(dir.join("files/native.strma"), b"/tool.exe.clsy\n").unwrap();
        assert_eq!(core.resolve_strm("native.strma").unwrap(), "native.strma");
        // In-root .strm resolves cleanly
        std::fs::write(dir.join("files/link.strm"), b"/tool.exe.clsy\n").unwrap();
        assert_eq!(core.resolve_strm("link.strm").unwrap(), "tool.exe.clsy");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
