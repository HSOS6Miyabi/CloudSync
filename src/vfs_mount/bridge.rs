//! Loopback HTTP bridge between the native WinFsp helper and a CloudSync
//! direct-storage backend. It reuses `remote_store::Store` (S3, WebDAV,
//! SFTP, FTP/FTPS) so `cloudsync mount` can expose a remote tree as a drive
//! without a second storage implementation. Only 127.0.0.1 is bound and every
//! request must carry a random per-mount token.
//!
//! Important runtime rule: `Store` for S3/WebDAV/FTP/FTPS owns a Tokio runtime
//! and calls `runtime.block_on()` internally. Every store call dogfoods that
//! runtime and therefore must run on a blocking thread (`spawn_blocking`),
//! never directly on an async worker thread of the bridge. All handlers below
//! funnel store access through `run_store` (or `spawn_blocking`) and only hold
//! the store mutex inside the blocking closure.

use crate::remote_store::{Config, Stat, Store};
use anyhow::{anyhow, bail, ensure, Context, Result};
use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write as _;
use std::path::Path;
use std::sync::{Arc, Mutex};
use tokio::io::AsyncWriteExt;

/// Maximum bytes read per `Store::read` call while streaming copies and large
/// HTTP read responses. Store reads are capped at 128 MiB; 8 MiB keeps memory
/// bounded and is a multiple of every supported backend's transfer granularity.
const COPY_CHUNK: u64 = 8 * 1024 * 1024;
/// Reads larger than this threshold stream chunks progressively rather than
/// buffering the entire range in memory before responding.
const READ_STREAM_THRESHOLD: u64 = 8 * 1024 * 1024;

pub struct BridgeHandle {
    pub endpoint: String,
    pub token: String,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl BridgeHandle {
    /// Stop accepting requests and wait for the bridge thread to finish.
    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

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
                let guard = mutex
                    .lock()
                    .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "storage bridge lock poisoned"))?;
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
}

type AppState = Arc<BridgeCore>;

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
        let full = if rel.is_empty() { self.prefix.clone() } else { format!("{}/{}", self.prefix, rel) };
        Ok(full)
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
}

/// Run one synchronous store operation on Tokio's blocking pool. Nested
/// `runtime.block_on` inside S3/WebDAV/FTP/FTPS stores is safe there, and the
/// async worker thread that serves the HTTP request never blocks.
async fn run_store<T, F>(core: AppState, f: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce(&BridgeCore) -> Result<T, ApiError> + Send + 'static,
{
    match tokio::task::spawn_blocking(move || f(&core)).await {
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
    let mut rest = &raw[19..];
    let mut frac = 0.0;
    if let Some(stripped) = rest.strip_prefix('.') {
        let digits = stripped.bytes().take_while(|c| c.is_ascii_digit()).count();
        if digits > 0 {
            frac = stripped[..digits].parse::<f64>().ok()? / 10f64.powi(digits as i32);
            rest = &stripped[digits..];
        }
    }
    let mut offset: i64 = 0;
    if rest.starts_with('+') || rest.starts_with('-') {
        let sign = if rest.starts_with('-') { -1 } else { 1 };
        let digits: String = rest[1..].chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() >= 4 {
            let oh: i64 = digits[0..2].parse().ok()?;
            let om: i64 = digits[2..4].parse().ok()?;
            offset = sign * (oh * 3600 + om * 60);
        }
    }
    let secs = days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + s as i64 - offset;
    Some(secs as f64 + frac)
}

fn entry_json(rel: &str, stat: &Stat) -> Value {
    let rel_clean = rel.trim_matches('/');
    let name = entry_name(rel_clean);
    let id = {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(rel_clean.as_bytes());
        let d = h.finalize();
        d.iter().take(16).map(|b| format!("{b:02x}")).collect::<String>()
    };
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
        let full = core.full(&rel)?;
        core.with_store(|store| match store.stat_dir_or_file(&full).map_err(ApiError::internal)? {
            Some(stat) => Ok(entry_json(&rel, &stat)),
            None => Err(ApiError::new(StatusCode::NOT_FOUND, format!("not found: {}", req.path))),
        })
    })
    .await?;
    Ok(Json(value))
}

async fn list_handler(State(core): State<AppState>, headers: HeaderMap, Json(req): Json<PathReq>) -> Result<Json<Value>, ApiError> {
    check_auth(&headers, &core)?;
    let entries = run_store(core, move |core| {
        let rel = validate_rel(&req.path)?;
        let full = core.full(&rel)?;
        let children = core.with_store(|store| store.list_with_stat(&full).map_err(ApiError::internal))?;
        let mut entries = Vec::with_capacity(children.len());
        for (child, stat) in children {
            let child = child.trim_end_matches('/');
            let name = entry_name(child);
            if name.is_empty() || name == "." || name == ".." {
                continue;
            }
            let child_rel = if rel.is_empty() { name } else { format!("{rel}/{name}") };
            entries.push(entry_json(&child_rel, &stat));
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
    let (full, len) = run_store(core.clone(), {
        let raw = raw.clone();
        move |core| {
            let full = core.full(&raw)?;
            let stat = core
                .with_store(|store| store.stat_dir_or_file(&full).map_err(ApiError::internal))?
                .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("not found: {raw}")))?;
            if !stat.file {
                return Err(ApiError::new(StatusCode::BAD_REQUEST, format!("{raw} is a directory")));
            }
            if offset >= stat.size {
                return Ok((full, 0));
            }
            let remaining = stat.size - offset;
            let len = requested.unwrap_or(remaining).min(remaining);
            Ok((full, len))
        }
    })
    .await?;
    if len == 0 {
        let mut response = Body::from(Vec::<u8>::new()).into_response();
        response.headers_mut().insert("Content-Type", "application/octet-stream".parse().unwrap());
        response.headers_mut().insert("Content-Length", "0".parse().unwrap());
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
    tokio::task::spawn_blocking(move || {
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
                    if tx.blocking_send(Ok(bytes::Bytes::from(part))).is_err() {
                        break;
                    }
                    if got != part_len {
                        break;
                    }
                }
                Err(err) => {
                    let _ = tx.blocking_send(Err(std::io::Error::other(err.message)));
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
    core.ensure_writable()?;
    let raw = q.get("path").map(String::as_str).unwrap_or("").to_string();
    let overwrite = q.get("overwrite").map(|v| v == "true").unwrap_or(false);
    // Existence check runs on the blocking pool as well (nested runtime).
    run_store(core.clone(), {
        let raw = raw.clone();
        move |core| {
            let full = core.full(&raw)?;
            core.with_store(|store| {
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
                }
                Ok(())
            })
        }
    })
    .await?;
    let tmp = std::env::temp_dir().join(format!("cloudsync-vfs-upload-{}.part", uuid::Uuid::new_v4().simple()));
    let write_result: Result<u64, ApiError> = async {
        let file = tokio::fs::File::create(&tmp).await.map_err(|e| ApiError::internal(anyhow!(e)))?;
        let mut writer = tokio::io::BufWriter::with_capacity(256 * 1024, file);
        let mut total: u64 = 0;
        let mut stream = body.into_data_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, format!("incomplete upload body: {e}")))?;
            total += chunk.len() as u64;
            writer.write_all(&chunk).await.map_err(|e| ApiError::internal(anyhow!(e)))?;
        }
        writer.flush().await.map_err(|e| ApiError::internal(anyhow!(e)))?;
        let file = writer.into_inner();
        file.sync_all().await.map_err(|e| ApiError::internal(anyhow!(e)))?;
        Ok(total)
    }
    .await;
    let total = match write_result {
        Ok(t) => t,
        Err(e) => {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(e);
        }
    };
    if let Some(expected) = q.get("size").and_then(|v| v.parse::<u64>().ok()) {
        if expected != total {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(ApiError::new(StatusCode::BAD_REQUEST, format!("upload size mismatch: sent {total}, expected {expected}")));
        }
    }
    // `publish` stages and atomically replaces where the backend supports it;
    // the previous object is preserved until the new object is ready.
    let publish_result = run_store(core, {
        let tmp = tmp.clone();
        let raw = raw.clone();
        move |core| {
            let full = core.full(&raw)?;
            core.with_store(|store| store.publish(&full, &tmp).map_err(ApiError::internal))
        }
    })
    .await;
    let _ = tokio::fs::remove_file(&tmp).await;
    publish_result?;
    Ok(Json(json!({"ok": true})))
}

async fn mkdir_handler(State(core): State<AppState>, headers: HeaderMap, Json(req): Json<PathReq>) -> Result<Json<Value>, ApiError> {
    check_auth(&headers, &core)?;
    core.ensure_writable()?;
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
    core.ensure_writable()?;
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

/// Stream one backend object into a local temp file, then publish it to `to`.
/// The read is chunked (8 MiB) so objects larger than Store's 128 MiB single
/// `read` limit (and larger than memory) are handled, and `to` is only touched
/// after every source byte was copied successfully and synced to disk.
fn copy_file_stream(store: &Store, from: &str, to: &str) -> Result<()> {
    let stat = store.stat(from)?.with_context(|| format!("source not found: {from}"))?;
    ensure!(stat.file, "copy source {from} is not a file");
    let tmp = std::env::temp_dir().join(format!("cloudsync-vfs-copy-{}.part", uuid::Uuid::new_v4().simple()));
    let result = (|| -> Result<()> {
        let mut file = std::fs::File::create(&tmp).with_context(|| format!("create copy temp {}", tmp.display()))?;
        let mut offset: u64 = 0;
        while offset < stat.size {
            let len = COPY_CHUNK.min(stat.size - offset);
            let chunk = store.read(from, offset, len).with_context(|| format!("read {from} at offset {offset}"))?;
            ensure!(chunk.len() as u64 == len, "short read while copying {from} at offset {offset}");
            file.write_all(&chunk).with_context(|| format!("write copy temp {}", tmp.display()))?;
            offset += len;
        }
        file.sync_all().with_context(|| format!("sync copy temp {}", tmp.display()))?;
        drop(file);
        store.publish(to, &tmp).with_context(|| format!("publish copied object to {to}"))
    })();
    let _ = std::fs::remove_file(&tmp);
    result
}

/// After a case-only rename on a possibly case-insensitive backend, delete the
/// old spelling only when the parent listing proves both names exist as
/// separate entries (otherwise deleting "old" could delete the new object).
fn remove_old_after_case_rename(store: &Store, old: &str, new: &str) -> Result<()> {
    let (old_parent, old_name) = parent_and_name(old);
    let (_, new_name) = parent_and_name(new);
    if old_name == new_name {
        return Ok(());
    }
    let listed = store.list(&old_parent)?;
    let old_present = listed.iter().any(|p| p.trim_end_matches('/') == old);
    let new_present = listed.iter().any(|p| p.trim_end_matches('/') == new);
    if old_present && new_present {
        match store.stat_dir_or_file(old)? {
            Some(s) if s.file => store.delete_file(old)?,
            Some(_) => store.delete_dir(old)?,
            None => {}
        }
    }
    Ok(())
}

fn copy_tree(store: &Store, from: &str, to: &str, depth: usize) -> Result<()> {
    if depth > 64 {
        bail!("directory nesting exceeds 64 levels");
    }
    let stat = store.stat_dir_or_file(from)?.with_context(|| format!("source vanished: {from}"))?;
    if stat.file {
        return copy_file_stream(store, from, to);
    }
    store.mkdir(to)?;
    for child in store.list(from)? {
        let name = entry_name(&child);
        if name.is_empty() {
            continue;
        }
        copy_tree(store, &child, &format!("{to}/{name}"), depth + 1)?;
    }
    Ok(())
}

/// Rename by streaming copy + delete. Files are copied into a local temp file
/// and published only after a complete read; an existing destination file stays
/// intact until that publish succeeds. When replacing an existing directory,
/// the source tree is first staged into a sibling temp directory, so the old
/// destination remains intact until the staged copy is complete.
fn rename_store(store: &Store, old_full: &str, new_full: &str) -> Result<()> {
    let old_stat = store.stat_dir_or_file(old_full)?.with_context(|| format!("source not found: {old_full}"))?;
    let case_only = old_full.eq_ignore_ascii_case(new_full);
    let new_stat = store.stat_dir_or_file(new_full)?;
    if old_stat.file {
        if let Some(ns) = &new_stat {
            if !ns.file {
                bail!("cannot replace a directory with a file: {new_full}");
            }
            if case_only {
                // Same object on case-insensitive backends; publish overwrites it.
            }
            // Destination file is intentionally NOT deleted first: publish
            // replaces it only after the complete new object is durable.
        }
        copy_file_stream(store, old_full, new_full)?;
        if case_only {
            remove_old_after_case_rename(store, old_full, new_full)?;
        } else {
            store.delete_file(old_full)?;
        }
        return Ok(());
    }
    // Directory source.
    if new_stat.as_ref().is_some_and(|ns| ns.file) {
        bail!("cannot replace a file with a directory: {new_full}");
    }
    if new_stat.is_some() && !case_only {
        // Stage the complete source tree next to the target, keeping the
        // target untouched while the source is being read.
        let (parent, _) = parent_and_name(new_full);
        let staged = if parent.is_empty() {
            format!(".cloudsync-rename-{}", uuid::Uuid::new_v4().simple())
        } else {
            format!("{parent}/.cloudsync-rename-{}", uuid::Uuid::new_v4().simple())
        };
        copy_tree(store, old_full, &staged, 0).with_context(|| format!("stage directory copy for rename to {new_full}"))?;
        // Target is still intact here. Swap it with the staged copy.
        let swap = (|| -> Result<()> {
            store.delete_dir(new_full)?;
            copy_tree(store, &staged, new_full, 0)?;
            Ok(())
        })();
        if let Err(e) = swap {
            // Keep the staged tree for manual recovery and report its path.
            bail!("directory replace of {new_full} failed after staging at {staged}; target may be partially replaced: {e:#}");
        }
        let _ = store.delete_dir(&staged);
        if case_only {
            remove_old_after_case_rename(store, old_full, new_full)?;
        } else {
            store.delete_dir(old_full)?;
        }
        return Ok(());
    }
    // No destination (or case-only rename): copy directly, then remove source.
    copy_tree(store, old_full, new_full, 0)?;
    if case_only {
        remove_old_after_case_rename(store, old_full, new_full)?;
    } else {
        store.delete_dir(old_full)?;
    }
    Ok(())
}

async fn rename_handler(State(core): State<AppState>, headers: HeaderMap, Json(req): Json<RenameReq>) -> Result<Json<Value>, ApiError> {
    check_auth(&headers, &core)?;
    core.ensure_writable()?;
    let old_raw = req.old.clone();
    let new_raw = req.new.clone();
    let old_full = core.full(&old_raw)?;
    let new_full = core.full(&new_raw)?;
    if old_full == core.prefix {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "cannot rename the mounted root"));
    }
    if old_full == new_full {
        return Ok(Json(json!({"ok": true})));
    }
    let result = run_store(core, move |core| {
        core.with_store(|store| match rename_store(store, &old_full, &new_full) {
            Ok(()) => Ok(()),
            Err(e) => {
                let msg = format!("{e:#}");
                let status = if msg.contains("not found") || msg.contains("vanished") {
                    StatusCode::NOT_FOUND
                } else if msg.contains("cannot replace") {
                    StatusCode::CONFLICT
                } else {
                    StatusCode::INTERNAL_SERVER_ERROR
                };
                Err(ApiError::new(status, msg))
            }
        })
    })
    .await;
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
pub fn start(config_path: &Path, remote_path: &str, _driver: &str, read_only: bool) -> Result<BridgeHandle> {
    let config = Config::read(config_path).context("read storage configuration for bridge")?;
    let store = config.open().context("open storage backend for bridge")?;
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
    let token = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").context("bind storage bridge loopback listener")?;
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;
    let core: AppState = Arc::new(BridgeCore { store: BridgeStore::new(store), prefix, token: token.clone(), read_only });
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let join = std::thread::Builder::new()
        .name("cloudsync-vfs-bridge".into())
        .spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build() else { return };
            runtime.block_on(async move {
                let Ok(tokio_listener) = tokio::net::TcpListener::from_std(listener) else { return };
                let app = Router::new()
                    .route("/vfs/stat", post(stat_handler))
                    .route("/vfs/list", post(list_handler))
                    .route("/vfs/read", get(read_handler))
                    .route("/vfs/write", put(write_handler))
                    .route("/vfs/mkdir", post(mkdir_handler))
                    .route("/vfs/remove", post(remove_handler))
                    .route("/vfs/rename", post(rename_handler))
                    .route("/vfs/close", post(close_handler))
                    .with_state(core);
                let _ = axum::serve(tokio_listener, app).with_graceful_shutdown(async move { let _ = rx.await; }).await;
            });
        })
        .context("start storage bridge thread")?;
    let handle = BridgeHandle { endpoint: format!("http://127.0.0.1:{port}"), token, shutdown_tx: Some(tx), join: Some(join) };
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
    use crate::remote_store::Store;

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
    fn rename_file_streams_large_objects_and_preserves_target_on_missing_source() {
        let (store, dir) = local_store();
        // Larger than Store's 128 MiB single read limit: must be streamed in
        // COPY_CHUNK pieces. Sparse source keeps creation cheap; publish writes
        // the real bytes.
        let big = 129 * 1024 * 1024u64;
        let src = dir.join("files/big.bin");
        {
            let f = std::fs::File::create(&src).unwrap();
            f.set_len(big).unwrap();
        }
        let target = dir.join("files/target.bin");
        std::fs::write(&target, b"old target content").unwrap();
        copy_file_stream(&store, "big.bin", "target.bin").unwrap();
        assert_eq!(std::fs::metadata(&target).unwrap().len(), big);
        assert_eq!(std::fs::metadata(&src).unwrap().len(), big);
        let _ = std::fs::remove_file(&target);
        let _ = std::fs::remove_file(&src);

        // Missing source leaves an existing target untouched.
        std::fs::write(&target, b"keep me").unwrap();
        assert!(copy_file_stream(&store, "missing.bin", "target.bin").is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"keep me");

        // A tiny rename still works end to end (copy + delete source).
        std::fs::write(dir.join("files/a.txt"), b"alpha").unwrap();
        rename_store(&store, "a.txt", "b.txt").unwrap();
        assert_eq!(std::fs::read(dir.join("files/b.txt")).unwrap(), b"alpha");
        assert!(!dir.join("files/a.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rename_directory_preserves_existing_target_until_staged() {
        let (store, dir) = local_store();
        std::fs::create_dir_all(dir.join("files/src/sub")).unwrap();
        std::fs::write(dir.join("files/src/a.txt"), b"new a").unwrap();
        std::fs::write(dir.join("files/src/sub/b.txt"), b"new b").unwrap();
        std::fs::create_dir_all(dir.join("files/dst")).unwrap();
        std::fs::write(dir.join("files/dst/old.txt"), b"old").unwrap();
        rename_store(&store, "src", "dst").unwrap();
        assert!(!dir.join("files/src").exists());
        assert_eq!(std::fs::read(dir.join("files/dst/a.txt")).unwrap(), b"new a");
        assert_eq!(std::fs::read(dir.join("files/dst/sub/b.txt")).unwrap(), b"new b");
        assert!(!dir.join("files/dst/old.txt").exists());
        // Staging directory is cleaned up.
        let leftovers: Vec<_> = std::fs::read_dir(dir.join("files")).unwrap().flatten().map(|e| e.file_name().to_string_lossy().to_string()).filter(|n| n.starts_with(".cloudsync-rename-")).collect();
        assert!(leftovers.is_empty(), "leftover staged dirs: {leftovers:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
