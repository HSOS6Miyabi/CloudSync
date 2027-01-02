//! R2-3 — Direct S3 Explicit Opt-In, Post-Transform Pack/Split Automatic Routing,
//! Capability Gating, Zero Raw Fallback, Durable Adapter Seam, and Real CLI Acceptance Suite.
//!
//! 100% deterministic, self-contained, real end-to-end tests against:
//! - Real local HTTP/1.1 SigV4 S3 protocol server (`LocalHttpS3Server`) backed by persistent on-disk storage
//! - Configurable unsupported S3 capability modes (`UnsupportedIgnoreIfNoneMatch`, `UnsupportedReturn200OnRange`)
//! - Real live HTTP WebDAV server (`LiveWebdavGuard`)
//! - Real compiled `cloudsync.exe` CLI binary (`env!("CARGO_BIN_EXE_cloudsync")`)

#![cfg_attr(not(windows), allow(dead_code, unused_imports))]

use cloudsync::remote_store::OpenStore;
use anyhow::{ensure, Context, Result};
use axum::{
    body::{to_bytes, Body},
    extract::Request,
    http::{header, Method, Response, StatusCode},
    Router,
};
use cloudsync::allow_roots::{LocalPolicyStore, Outcome as SelectionOutcome, Proposal, Selection};
use cloudsync::direct::Direct;
use cloudsync::direct_s3_processor_route::{
    Admission, BackendEvidence, ColdReadVerificationReceipt, CommittedLayoutPointer,
    CommittedRouteRecord, DirectS3DurableCatalogAdapter, DirectS3RouteAttachment,
    DirectS3RouteConfig, DirectS3RouteEnableRequest, DirectS3RouteRuntimeStatus, FileRouteOutcome,
    Hold, P6SessionCatalogAdapter, PackGroupCommitOutcome, PreparedPackGroup,
    PreparedSplitCandidate, RouteLimitsConfig, RouteOwnerSnapshot, SplitFileCommitOutcome,
};
use cloudsync::large_file_chunk_policy::{
    LargeFileSplitPolicyV2, SplitFormatV2, SplitRuleV2, SplitSettingV2,
};
use cloudsync::processor_policy::{
    Compression, Effective, Kind, Patch, Policy as ProcessorPolicy, Rule,
};
use cloudsync::remote_store::direct_s3_pack_split::{
    qualify_direct_pack_split_store, DirectPackSplitSupport,
};
use cloudsync::remote_store::Config;
use cloudsync::repository_key_codec::PublicParameters;
use cloudsync::server::Server;
use protocol_digest::{Digest as _, Md5};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{mpsc, Arc, Mutex, Once};

const SHARED_S3_AK_ENV: &str = "R23_TEST_S3_ACCESS_KEY_ID";
const SHARED_S3_SK_ENV: &str = "R23_TEST_S3_SECRET_ACCESS_KEY";
const EVIDENCE_OUTPUT_PATH: &str =
    r"D:\Users\azusa\CloudSync-resume-20261226\r2-evidence\r2-3\r2-3-acceptance-evidence.json";

fn ensure_shared_s3_credentials() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        std::env::set_var(SHARED_S3_AK_ENV, "r23-local-s3-access-key");
        std::env::set_var(SHARED_S3_SK_ENV, "r23-local-s3-secret-key");
    });
}

fn md5_hex(bytes: &[u8]) -> String {
    let mut h = Md5::new();
    h.update(bytes);
    ::hex::encode(h.finalize())
}

fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

fn deterministic_high_entropy_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut i = 0usize;
    while i + 8 <= len {
        x = x.wrapping_add(0xBF58_476D_1CE4_E5B9);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        out[i..i + 8].copy_from_slice(&z.to_le_bytes());
        i += 8;
    }
    while i < len {
        out[i] = ((x >> ((i & 7) * 8)) & 0xFF) as u8;
        i += 1;
    }
    out
}

fn deterministic_repeating_text(tag: &str, target_len: usize) -> Vec<u8> {
    let line = format!(
        "CloudSync R2-3 compressible text payload [{tag}] 0123456789abcdefghijklmnopqrstuvwxyz\n"
    );
    let mut out = Vec::with_capacity(target_len);
    while out.len() < target_len {
        let rem = target_len - out.len();
        let take = rem.min(line.len());
        out.extend_from_slice(&line.as_bytes()[..take]);
    }
    out
}

fn write_file_checked(root: &Path, rel: &str, bytes: &[u8]) -> Result<String> {
    let full = root.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&full, bytes)?;
    Ok(blake3_hex(bytes))
}

fn make_s3_config(
    endpoint: &str,
    bucket: &str,
    root: &str,
    ak_env: &str,
    sk_env: &str,
) -> Config {
    Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "s3".into(),
        options: BTreeMap::from([
            ("endpoint".into(), endpoint.to_owned()),
            ("bucket".into(), bucket.to_owned()),
            ("root".into(), root.to_owned()),
            ("region".into(), "us-east-1".into()),
            ("enable_virtual_host_style".into(), "false".into()),
            ("disable_config_load".into(), "true".into()),
            ("disable_ec2_metadata".into(), "true".into()),
        ]),
        credentials: BTreeMap::from([
            ("access_key_id".into(), ak_env.to_owned()),
            ("secret_access_key".into(), sk_env.to_owned()),
        ]),
    }
}

fn test_route_limits() -> Result<RouteLimitsConfig> {
    RouteLimitsConfig::custom_bounded(
        64 * 1024 * 1024,
        65 * 1024 * 1024,
        32_768,
        8 * 1024 * 1024,
        64,
        1024 * 1024,
    )
}

// ============================================================================
// Real Local HTTP/1.1 SigV4 S3 Server with Persistent On-Disk Object Store
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum S3ServerMode {
    Supported,
    UnsupportedIgnoreIfNoneMatch,
    UnsupportedReturn200OnRange,
}

#[derive(Clone, Debug, Default, Serialize)]
struct WireAuditSnapshot {
    puts: usize,
    conditional_create_puts: usize,
    conditional_update_puts: usize,
    range_206_gets: usize,
    status_412_count: usize,
    raw_files_prefix_puts: usize,
    data_pack_puts: usize,
    data_split_puts: usize,
    put_keys: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredObjectMeta {
    key: String,
    disk_id: String,
    size: u64,
    etag: String,
    last_modified_http: String,
    last_modified_iso: String,
}

struct S3Inner {
    mode: S3ServerMode,
    tick: u64,
    objects: BTreeMap<String, StoredObjectMeta>,
    audit: WireAuditSnapshot,
}

struct S3ServerState {
    bucket: String,
    prefix: String,
    objects_dir: PathBuf,
    inner: Mutex<S3Inner>,
}

impl S3ServerState {
    fn format_timestamps(tick: u64) -> (String, String) {
        let clamped = tick % 43_200; // 12 hours within Sat, 26 Dec 2026 12:00:00..23:59:59 GMT
        let hour = 12 + (clamped / 3600);
        let min = (clamped % 3600) / 60;
        let sec = clamped % 60;
        (
            format!("Sat, 26 Dec 2026 {hour:02}:{min:02}:{sec:02} GMT"),
            format!("2026-12-26T{hour:02}:{min:02}:{sec:02}.000Z"),
        )
    }

    fn bin_path(&self, disk_id: &str) -> PathBuf {
        self.objects_dir.join(format!("{disk_id}.bin"))
    }

    fn meta_path(&self, key_hash: &str) -> PathBuf {
        self.objects_dir.join(format!("{key_hash}.meta.json"))
    }

    fn persist_object(
        &self,
        key_hash: &str,
        meta: &StoredObjectMeta,
        bytes: &[u8],
    ) -> Result<()> {
        use std::io::Write as _;
        let bin_dst = self.bin_path(&meta.disk_id);
        let mut bin_tmp = tempfile::NamedTempFile::new_in(&self.objects_dir)?;
        bin_tmp.write_all(bytes)?;
        bin_tmp.as_file().sync_all()?;
        bin_tmp
            .persist(&bin_dst)
            .map_err(|e| anyhow::anyhow!("persist object body {}: {}", bin_dst.display(), e.error))?;

        let meta_dst = self.meta_path(key_hash);
        let mut meta_tmp = tempfile::NamedTempFile::new_in(&self.objects_dir)?;
        meta_tmp.write_all(&serde_json::to_vec_pretty(meta)?)?;
        meta_tmp.as_file().sync_all()?;
        meta_tmp
            .persist(&meta_dst)
            .map_err(|e| anyhow::anyhow!("persist object meta {}: {}", meta_dst.display(), e.error))?;
        Ok(())
    }

    fn remove_persisted_object(&self, key_hash: &str, disk_id: &str) {
        let _ = fs::remove_file(self.bin_path(disk_id));
        let _ = fs::remove_file(self.meta_path(key_hash));
    }
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn s3_error_response(status: StatusCode, code: &str, message: &str) -> Response<Body> {
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <Error><Code>{}</Code><Message>{}</Message></Error>",
        xml_escape(code),
        xml_escape(message)
    );
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/xml")
        .body(Body::from(xml))
        .unwrap()
}

fn parse_query_params(query: Option<&str>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(q) = query else {
        return out;
    };
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let dk = percent_encoding::percent_decode_str(k)
            .decode_utf8_lossy()
            .into_owned();
        let dv = percent_encoding::percent_decode_str(v)
            .decode_utf8_lossy()
            .into_owned();
        out.insert(dk, dv);
    }
    out
}

fn parse_byte_range(range_header: &str, total: u64) -> Option<(u64, u64)> {
    let spec = range_header.trim().strip_prefix("bytes=")?;
    if spec.contains(',') || total == 0 {
        return None;
    }
    let (start_s, end_s) = spec.split_once('-')?;
    if start_s.is_empty() {
        let suffix = end_s.parse::<u64>().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total.saturating_sub(suffix);
        Some((start, total - 1))
    } else {
        let start = start_s.parse::<u64>().ok()?;
        if start >= total {
            return None;
        }
        let end = if end_s.is_empty() {
            total - 1
        } else {
            end_s.parse::<u64>().ok()?.min(total - 1)
        };
        if end < start {
            return None;
        }
        Some((start, end))
    }
}

fn extract_batch_delete_keys(xml_body: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut rest = xml_body;
    while let Some(start_idx) = rest.find("<Key>") {
        let after_open = &rest[start_idx + 5..];
        let Some(end_idx) = after_open.find("</Key>") else {
            break;
        };
        keys.push(xml_unescape(&after_open[..end_idx]));
        rest = &after_open[end_idx + 6..];
    }
    keys
}

async fn handle_s3_request(state: Arc<S3ServerState>, req: Request) -> Response<Body> {
    let auth_ok = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("AWS4-HMAC-SHA256 "));
    if !auth_ok {
        return s3_error_response(
            StatusCode::FORBIDDEN,
            "AccessDenied",
            "Missing AWS4-HMAC-SHA256 SigV4 Authorization header",
        );
    }

    let method = req.method().clone();
    let raw_path = req.uri().path().to_owned();
    let query_map = parse_query_params(req.uri().query());

    let trimmed = raw_path.strip_prefix('/').unwrap_or(&raw_path);
    let (req_bucket, raw_key_opt) = match trimmed.split_once('/') {
        Some((b, k)) => (b, Some(k)),
        None => (trimmed, None),
    };
    if req_bucket != state.bucket {
        return s3_error_response(
            StatusCode::NOT_FOUND,
            "NoSuchBucket",
            "The specified bucket does not exist",
        );
    }

    let key_opt = raw_key_opt.filter(|k| !k.is_empty()).map(|k| {
        percent_encoding::percent_decode_str(k)
            .decode_utf8_lossy()
            .into_owned()
    });

    // Bucket-level requests: ListObjectsV2, HEAD bucket, POST ?delete
    let Some(key) = key_opt else {
        if method == Method::HEAD {
            return Response::builder()
                .status(StatusCode::OK)
                .body(Body::empty())
                .unwrap();
        }
        if method == Method::GET {
            let prefix = query_map.get("prefix").cloned().unwrap_or_default();
            let delimiter = query_map.get("delimiter").cloned().unwrap_or_default();
            let max_keys = query_map
                .get("max-keys")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(1000)
                .clamp(1, 1000);

            let (contents, common_prefixes) = {
                let guard = state.inner.lock().unwrap();
                let mut contents = Vec::new();
                let mut prefixes = BTreeSet::new();
                for (k, meta) in &guard.objects {
                    if !k.starts_with(&prefix) {
                        continue;
                    }
                    let rest = &k[prefix.len()..];
                    if !delimiter.is_empty() && !rest.is_empty() {
                        if let Some(pos) = rest.find(&delimiter) {
                            let cp = format!("{}{}{}", prefix, &rest[..pos], delimiter);
                            prefixes.insert(cp);
                            continue;
                        }
                    }
                    contents.push(meta.clone());
                }
                (contents, prefixes)
            };

            let key_count = contents.len() + common_prefixes.len();
            let mut xml = String::new();
            xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
            xml.push_str("<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">");
            xml.push_str(&format!("<Name>{}</Name>", xml_escape(&state.bucket)));
            xml.push_str(&format!("<Prefix>{}</Prefix>", xml_escape(&prefix)));
            if !delimiter.is_empty() {
                xml.push_str(&format!(
                    "<Delimiter>{}</Delimiter>",
                    xml_escape(&delimiter)
                ));
            }
            xml.push_str(&format!("<KeyCount>{key_count}</KeyCount>"));
            xml.push_str(&format!("<MaxKeys>{max_keys}</MaxKeys>"));
            xml.push_str("<IsTruncated>false</IsTruncated>");
            for meta in contents {
                xml.push_str("<Contents>");
                xml.push_str(&format!("<Key>{}</Key>", xml_escape(&meta.key)));
                xml.push_str(&format!(
                    "<LastModified>{}</LastModified>",
                    xml_escape(&meta.last_modified_iso)
                ));
                xml.push_str(&format!("<ETag>{}</ETag>", xml_escape(&meta.etag)));
                xml.push_str(&format!("<Size>{}</Size>", meta.size));
                xml.push_str("<StorageClass>STANDARD</StorageClass>");
                xml.push_str("</Contents>");
            }
            for cp in common_prefixes {
                xml.push_str("<CommonPrefixes>");
                xml.push_str(&format!("<Prefix>{}</Prefix>", xml_escape(&cp)));
                xml.push_str("</CommonPrefixes>");
            }
            xml.push_str("</ListBucketResult>");
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/xml")
                .body(Body::from(xml))
                .unwrap();
        }
        if method == Method::POST && query_map.contains_key("delete") {
            let body_bytes = match to_bytes(req.into_body(), 8 * 1024 * 1024).await {
                Ok(b) => b,
                Err(_) => {
                    return s3_error_response(
                        StatusCode::BAD_REQUEST,
                        "MalformedXML",
                        "Failed to read batch delete body",
                    )
                }
            };
            let body_str = String::from_utf8_lossy(&body_bytes);
            let keys = extract_batch_delete_keys(&body_str);
            let mut xml = String::from(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                 <DeleteResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
            );
            {
                let mut guard = state.inner.lock().unwrap();
                for k in keys {
                    if let Some(removed) = guard.objects.remove(&k) {
                        state.remove_persisted_object(&blake3_hex(k.as_bytes()), &removed.disk_id);
                    }
                    xml.push_str(&format!("<Deleted><Key>{}</Key></Deleted>", xml_escape(&k)));
                }
            }
            xml.push_str("</DeleteResult>");
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/xml")
                .body(Body::from(xml))
                .unwrap();
        }
        return s3_error_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "MethodNotAllowed",
            "Unsupported bucket method",
        );
    };

    // Object-level requests
    match method {
        Method::HEAD => {
            let meta_opt = state.inner.lock().unwrap().objects.get(&key).cloned();
            let Some(meta) = meta_opt else {
                return Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Body::empty())
                    .unwrap();
            };
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_LENGTH, meta.size.to_string())
                .header(header::ETAG, meta.etag)
                .header(header::LAST_MODIFIED, meta.last_modified_http)
                .header(header::ACCEPT_RANGES, "bytes")
                .body(Body::empty())
                .unwrap()
        }
        Method::PUT => {
            let if_none_match = req
                .headers()
                .get(header::IF_NONE_MATCH)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let if_match = req
                .headers()
                .get(header::IF_MATCH)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let body = match to_bytes(req.into_body(), 128 * 1024 * 1024).await {
                Ok(b) => b,
                Err(_) => {
                    return s3_error_response(
                        StatusCode::BAD_REQUEST,
                        "IncompleteBody",
                        "Failed to read PUT body",
                    )
                }
            };

            let files_prefix = format!("{}files/", state.prefix);
            let pack_prefix = format!("{}data-pack/", state.prefix);
            let split_prefix = format!("{}data-split/", state.prefix);

            let mut guard = state.inner.lock().unwrap();
            guard.audit.puts += 1;
            guard.audit.put_keys.push(key.clone());
            if key.starts_with(&files_prefix) {
                guard.audit.raw_files_prefix_puts += 1;
            } else if key.starts_with(&pack_prefix) {
                guard.audit.data_pack_puts += 1;
            } else if key.starts_with(&split_prefix) {
                guard.audit.data_split_puts += 1;
            }

            let mode = guard.mode;
            if let Some(inm) = if_none_match.as_deref() {
                if inm == "*" {
                    guard.audit.conditional_create_puts += 1;
                    if mode != S3ServerMode::UnsupportedIgnoreIfNoneMatch
                        && guard.objects.contains_key(&key)
                    {
                        guard.audit.status_412_count += 1;
                        return s3_error_response(
                            StatusCode::PRECONDITION_FAILED,
                            "PreconditionFailed",
                            "Object already exists (If-None-Match: *)",
                        );
                    }
                }
            }
            if let Some(im) = if_match.as_deref() {
                guard.audit.conditional_update_puts += 1;
                let matches = guard
                    .objects
                    .get(&key)
                    .is_some_and(|existing| existing.etag == im);
                if !matches {
                    guard.audit.status_412_count += 1;
                    return s3_error_response(
                        StatusCode::PRECONDITION_FAILED,
                        "PreconditionFailed",
                        "ETag mismatch (If-Match)",
                    );
                }
            }

            guard.tick += 1;
            let (lm_http, lm_iso) = S3ServerState::format_timestamps(guard.tick);
            let etag = format!("\"{}\"", md5_hex(&body));
            let key_hash = blake3_hex(key.as_bytes());
            let disk_id = format!("{}-{}", &key_hash[..32], guard.tick);
            let meta = StoredObjectMeta {
                key: key.clone(),
                disk_id,
                size: body.len() as u64,
                etag: etag.clone(),
                last_modified_http: lm_http,
                last_modified_iso: lm_iso,
            };
            if let Err(err) = state.persist_object(&key_hash, &meta, &body) {
                return s3_error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalError",
                    &format!("disk persistence failed: {err}"),
                );
            }
            if let Some(prev) = guard.objects.insert(key, meta) {
                let _ = fs::remove_file(state.bin_path(&prev.disk_id));
            }

            Response::builder()
                .status(StatusCode::OK)
                .header(header::ETAG, etag)
                .header(header::CONTENT_LENGTH, "0")
                .body(Body::empty())
                .unwrap()
        }
        Method::GET => {
            let if_match = req
                .headers()
                .get(header::IF_MATCH)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let range_hdr = req
                .headers()
                .get(header::RANGE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);

            let (mode, meta) = {
                let mut guard = state.inner.lock().unwrap();
                let Some(meta) = guard.objects.get(&key).cloned() else {
                    return s3_error_response(
                        StatusCode::NOT_FOUND,
                        "NoSuchKey",
                        "The specified key does not exist",
                    );
                };
                if let Some(im) = if_match.as_deref() {
                    if meta.etag != im {
                        guard.audit.status_412_count += 1;
                        return s3_error_response(
                            StatusCode::PRECONDITION_FAILED,
                            "PreconditionFailed",
                            "ETag mismatch on conditional GET",
                        );
                    }
                }
                (guard.mode, meta)
            };

            let bytes = match fs::read(state.bin_path(&meta.disk_id)) {
                Ok(b) => b,
                Err(err) => {
                    return s3_error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "InternalError",
                        &format!("failed to read object from disk: {err}"),
                    )
                }
            };
            let total = bytes.len() as u64;

            if let Some(rh) = range_hdr.as_deref() {
                if mode == S3ServerMode::UnsupportedReturn200OnRange {
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_LENGTH, total.to_string())
                        .header(header::ETAG, meta.etag)
                        .header(header::LAST_MODIFIED, meta.last_modified_http)
                        .body(Body::from(bytes))
                        .unwrap();
                }
                let Some((start, end)) = parse_byte_range(rh, total) else {
                    return s3_error_response(
                        StatusCode::RANGE_NOT_SATISFIABLE,
                        "InvalidRange",
                        "Requested byte range is not satisfiable",
                    );
                };
                let slice = bytes[start as usize..=end as usize].to_vec();
                state.inner.lock().unwrap().audit.range_206_gets += 1;
                return Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header(
                        header::CONTENT_RANGE,
                        format!("bytes {start}-{end}/{total}"),
                    )
                    .header(header::CONTENT_LENGTH, slice.len().to_string())
                    .header(header::ETAG, meta.etag)
                    .header(header::LAST_MODIFIED, meta.last_modified_http)
                    .header(header::ACCEPT_RANGES, "bytes")
                    .body(Body::from(slice))
                    .unwrap();
            }

            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_LENGTH, total.to_string())
                .header(header::ETAG, meta.etag)
                .header(header::LAST_MODIFIED, meta.last_modified_http)
                .header(header::ACCEPT_RANGES, "bytes")
                .body(Body::from(bytes))
                .unwrap()
        }
        Method::DELETE => {
            let if_match = req
                .headers()
                .get(header::IF_MATCH)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let mut guard = state.inner.lock().unwrap();
            if let Some(im) = if_match.as_deref() {
                let matches = guard
                    .objects
                    .get(&key)
                    .is_some_and(|existing| existing.etag == im);
                if !matches {
                    guard.audit.status_412_count += 1;
                    return s3_error_response(
                        StatusCode::PRECONDITION_FAILED,
                        "PreconditionFailed",
                        "ETag mismatch on conditional DELETE",
                    );
                }
            }
            if let Some(removed) = guard.objects.remove(&key) {
                state.remove_persisted_object(&blake3_hex(key.as_bytes()), &removed.disk_id);
            }
            Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(Body::empty())
                .unwrap()
        }
        _ => s3_error_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "MethodNotAllowed",
            "Unsupported HTTP method",
        ),
    }
}

struct LocalHttpS3Server {
    endpoint: String,
    bucket: String,
    prefix: String,
    state: Arc<S3ServerState>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl LocalHttpS3Server {
    fn start(
        backing_dir: &Path,
        bucket: &str,
        root_prefix: &str,
        mode: S3ServerMode,
    ) -> Result<Self> {
        let normalized_prefix = {
            let trimmed = root_prefix.trim_matches('/');
            ensure!(!trimmed.is_empty(), "non-root S3 prefix required");
            format!("{trimmed}/")
        };
        let objects_dir = backing_dir.join("objects");
        fs::create_dir_all(&objects_dir)?;

        // Reload any previously persisted objects from backing_dir
        let mut objects = BTreeMap::new();
        for entry in fs::read_dir(&objects_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".meta.json"))
            {
                let raw = fs::read(&path)?;
                let meta: StoredObjectMeta = serde_json::from_slice(&raw)?;
                objects.insert(meta.key.clone(), meta);
            }
        }

        let state = Arc::new(S3ServerState {
            bucket: bucket.to_owned(),
            prefix: normalized_prefix.clone(),
            objects_dir,
            inner: Mutex::new(S3Inner {
                mode,
                tick: 0,
                objects,
                audit: WireAuditSnapshot::default(),
            }),
        });

        let router_state = state.clone();
        let (tx, rx) = mpsc::channel();
        let (stop, done) = tokio::sync::oneshot::channel();
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async move {
                let router = Router::new().fallback(move |req: Request| {
                    let st = router_state.clone();
                    async move { handle_s3_request(st, req).await }
                });
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                tx.send(format!("http://{addr}")).unwrap();
                axum::serve(cloudsync::listener::low_latency(listener), router)
                    .with_graceful_shutdown(async {
                        let _ = done.await;
                    })
                    .await
                    .unwrap();
            });
        });

        let endpoint = rx.recv().context("LocalHttpS3Server failed to bind")?;
        Ok(Self {
            endpoint,
            bucket: bucket.to_owned(),
            prefix: normalized_prefix,
            state,
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    fn set_mode(&self, mode: S3ServerMode) {
        self.state.inner.lock().unwrap().mode = mode;
    }

    fn config(&self, ak_env: &str, sk_env: &str) -> Config {
        make_s3_config(
            &self.endpoint,
            &self.bucket,
            &format!("/{}", self.prefix),
            ak_env,
            sk_env,
        )
    }

    fn audit(&self) -> WireAuditSnapshot {
        self.state.inner.lock().unwrap().audit.clone()
    }

    fn reset_audit(&self) {
        self.state.inner.lock().unwrap().audit = WireAuditSnapshot::default();
    }

    fn list_relative_keys(&self) -> Vec<String> {
        self.state
            .inner
            .lock()
            .unwrap()
            .objects
            .keys()
            .filter_map(|k| k.strip_prefix(&self.prefix).map(str::to_owned))
            .collect()
    }
}

impl Drop for LocalHttpS3Server {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

// ============================================================================
// Live HTTP WebDAV Guard (aligned with P6 acceptance pattern)
// ============================================================================

#[allow(dead_code)]
struct LiveWebdavGuard {
    endpoint: String,
    server_root: PathBuf,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
}

impl LiveWebdavGuard {
    fn start(work: &Path, collection: &str) -> Result<(Self, Config)> {
        let token = "r23-webdav-live-token";
        let server_root = work.join("webdav-server-root");
        fs::create_dir_all(&server_root)?;
        let server = Server::open(
            &server_root,
            &work.join("webdav-server-state"),
            token.into(),
        )?;
        let router = server.clone();
        let (tx, rx) = mpsc::channel();
        let (stop, done) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                tx.send(format!("http://{}", listener.local_addr().unwrap()))
                    .unwrap();
                axum::serve(cloudsync::listener::low_latency(listener), router.router())
                    .with_graceful_shutdown(async {
                        let _ = done.await;
                    })
                    .await
                    .unwrap();
            });
        });
        let base_url = rx.recv()?;
        let root_store = Config {
            processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "webdav".into(),
            options: BTreeMap::from([
                ("endpoint".into(), format!("{base_url}/dav")),
                ("username".into(), "cloudsync".into()),
                ("password".into(), token.into()),
            ]),
            credentials: BTreeMap::new(),
        }
        .open()?;
        root_store.mkdir(collection)?;

        let cfg = Config {
            processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "webdav".into(),
            options: BTreeMap::from([
                ("endpoint".into(), format!("{base_url}/dav/{collection}")),
                ("username".into(), "cloudsync".into()),
                ("password".into(), token.into()),
            ]),
            credentials: BTreeMap::new(),
        };
        Ok((
            Self {
                endpoint: format!("{base_url}/dav/{collection}"),
                server_root: server_root.join(collection),
                stop: Some(stop),
            },
            cfg,
        ))
    }
}

impl Drop for LiveWebdavGuard {
    fn drop(&mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
    }
}

// ============================================================================
// Test 1: Un-Opted Legacy Direct S3 Workspace Unchanged
// ============================================================================

#[test]
fn r2_3_unopted_legacy_direct_s3_unchanged() -> Result<()> {
    ensure_shared_s3_credentials();
    let tmp = tempfile::tempdir()?;
    let server = LocalHttpS3Server::start(
        &tmp.path().join("s3-disk"),
        "r23-legacy-bucket",
        "/r23-legacy/",
        S3ServerMode::Supported,
    )?;
    let cfg = server.config(SHARED_S3_AK_ENV, SHARED_S3_SK_ENV);

    let root = tmp.path().join("root");
    let state = tmp.path().join("state");
    fs::create_dir_all(&root)?;
    let hello_bytes = b"CloudSync legacy direct S3 file body\n";
    let sub_bytes = b"Nested legacy readme content for regression check\n";
    write_file_checked(&root, "hello.txt", hello_bytes)?;
    write_file_checked(&root, "sub/readme.md", sub_bytes)?;

    assert!(
        !DirectS3RouteConfig::config_path(&state).exists(),
        "opt-in config file must be absent for legacy workspace"
    );

    let mut direct = Direct::open(&root, &state, &cfg, true, false, false)?;
    direct.sync(true)?;

    let status = direct.s3_processor_route_status()?;
    assert!(!status.enrolled);
    assert_eq!(status.admission, Admission::LegacyNotEnrolled);
    assert_eq!(status.committed_count, 0);
    assert_eq!(status.raw_fallback_count, 0);

    let audit = server.audit();
    assert!(
        audit.raw_files_prefix_puts >= 2,
        "legacy Direct S3 must upload files under files/... (got {audit:?})"
    );
    assert_eq!(
        audit.data_pack_puts, 0,
        "legacy Direct S3 must write 0 objects under data-pack/"
    );
    assert_eq!(
        audit.data_split_puts, 0,
        "legacy Direct S3 must write 0 objects under data-split/"
    );

    let keys = server.list_relative_keys();
    assert!(keys.iter().any(|k| k == "files/hello.txt"));
    assert!(keys.iter().any(|k| k == "files/sub/readme.md"));
    assert!(keys.iter().all(|k| !k.starts_with("data-pack/")));
    assert!(keys.iter().all(|k| !k.starts_with("data-split/")));

    let store = cfg.open()?;
    assert_eq!(store.read_all("files/hello.txt")?, hello_bytes);
    assert_eq!(store.read_all("files/sub/readme.md")?, sub_bytes);

    Ok(())
}

// ============================================================================
// Test 2: Full Real Auto-Route (Pack, Split, Post-Transform, Neighbors,
//         Singleton Hold -> Awakening, Cold Readback, JSON Evidence)
// ============================================================================

/// Splits large files, which needs Windows.
#[cfg(windows)]
#[test]
fn r2_3_real_auto_route_pack_split_neighbors_singleton_and_cold_read() -> Result<()> {
    ensure_shared_s3_credentials();
    let tmp = tempfile::tempdir()?;
    let server = LocalHttpS3Server::start(
        &tmp.path().join("s3-disk"),
        "r23-auto-bucket",
        "/r23-auto-route/",
        S3ServerMode::Supported,
    )?;
    let cfg = server.config(SHARED_S3_AK_ENV, SHARED_S3_SK_ENV);

    let root = tmp.path().join("root");
    let state = tmp.path().join("state");
    let cold_dir = tmp.path().join("cold-readback");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(&cold_dir)?;

    let mut direct = Direct::open(&root, &state, &cfg, true, false, false)?;
    let binding = direct.selection_binding().clone();

    // Commit selective sync policy: only alpha/, beta/, solo/ are selected.
    let sel_store = LocalPolicyStore::open(state.clone(), binding.clone())
        .map_err(|e| anyhow::anyhow!("open LocalPolicyStore: {e:?}"))?;
    let sel_outcome = sel_store
        .apply(
            0,
            &binding,
            Proposal::Replace(Selection::Only(vec![
                "alpha".into(),
                "beta".into(),
                "solo".into(),
            ])),
        )
        .map_err(|e| anyhow::anyhow!("apply Selection::Only: {e:?}"))?;
    assert_eq!(sel_outcome, SelectionOutcome::Committed(1));

    // Populate files across selected and unselected directories.
    let mut originals: BTreeMap<String, (Vec<u8>, String)> = BTreeMap::new();
    let mut put_local = |rel: &str, data: Vec<u8>| -> Result<()> {
        let b3 = write_file_checked(&root, rel, &data)?;
        originals.insert(rel.to_owned(), (data, b3));
        Ok(())
    };

    // alpha/: Zstd + Encrypted + Pack, Split OpenListFolder (threshold 128 KiB, part 64 KiB)
    put_local("alpha/small_1.txt", deterministic_repeating_text("alpha-1", 12 * 1024))?;
    put_local("alpha/small_2.txt", deterministic_repeating_text("alpha-2", 14 * 1024))?;
    // 256 KiB before transform (> 128 KiB threshold), ~1 KiB after Zstd+Encrypt (<= 128 KiB) -> Pack!
    put_local(
        "alpha/compressible_post_transform_pack.txt",
        deterministic_repeating_text("post-transform-pack-proof", 256 * 1024),
    )?;
    // 200 KiB high-entropy -> after Zstd+Encrypt > 128 KiB -> Split with >= 2 parts!
    put_local(
        "alpha/large_incompressible.bin",
        deterministic_high_entropy_bytes(0xA1FA_0001, 200 * 1024),
    )?;
    // Rule-excluded sibling file inside alpha/: pack=false, compress=Off, content_crypt=false, split=Off -> Hold(NoSpecialLayout)
    put_local(
        "alpha/no_rule_neighbor.txt",
        deterministic_repeating_text("alpha-no-rule", 6 * 1024),
    )?;

    // beta/: Gzip + Encrypted + Pack, Split RcloneSimpleJson (threshold 128 KiB, part 64 KiB)
    put_local("beta/doc_1.txt", deterministic_repeating_text("beta-1", 10 * 1024))?;
    put_local("beta/doc_2.txt", deterministic_repeating_text("beta-2", 11 * 1024))?;
    put_local(
        "beta/big_rclone.bin",
        deterministic_high_entropy_bytes(0xBE7A_0002, 190 * 1024),
    )?;

    // solo/: Zstd + Encrypted + Pack, initially only 1 file -> Hold(Singleton)
    put_local("solo/only_one.txt", deterministic_repeating_text("solo-1", 8 * 1024))?;

    // unselected_neighbor/: excluded by Selection::Only -> completely untouched
    let neighbor_bytes = deterministic_repeating_text("unselected-secret", 5 * 1024);
    let neighbor_b3_before =
        write_file_checked(&root, "unselected_neighbor/keep_untouched.txt", &neighbor_bytes)?;

    // Build distinct ProcessorPolicy and LargeFileSplitPolicyV2 rules
    let policy = ProcessorPolicy::new(
        binding.clone(),
        Effective::default(),
        vec![
            Rule {
                kind: Kind::Directory,
                path: "alpha".into(),
                patch: Patch {
                    content_crypt: Some(true),
                    compress: Some(Compression::Zstd),
                    pack: Some(true),
                    ..Patch::default()
                },
            },
            Rule {
                kind: Kind::File,
                path: "alpha/no_rule_neighbor.txt".into(),
                patch: Patch {
                    content_crypt: Some(false),
                    compress: Some(Compression::Off),
                    pack: Some(false),
                    ..Patch::default()
                },
            },
            Rule {
                kind: Kind::Directory,
                path: "beta".into(),
                patch: Patch {
                    content_crypt: Some(true),
                    compress: Some(Compression::Gzip),
                    pack: Some(true),
                    ..Patch::default()
                },
            },
            Rule {
                kind: Kind::Directory,
                path: "solo".into(),
                patch: Patch {
                    content_crypt: Some(true),
                    compress: Some(Compression::Zstd),
                    pack: Some(true),
                    ..Patch::default()
                },
            },
        ],
    )?;

    let split = LargeFileSplitPolicyV2::new(
        binding.clone(),
        0,
        SplitSettingV2::Off,
        vec![
            SplitRuleV2 {
                kind: Kind::Directory,
                path: "alpha".into(),
                setting: SplitSettingV2::Configured {
                    format: SplitFormatV2::OpenListFolder,
                    threshold_bytes: 131_072,
                    part_bytes: 65_536,
                },
            },
            SplitRuleV2 {
                kind: Kind::File,
                path: "alpha/no_rule_neighbor.txt".into(),
                setting: SplitSettingV2::Off,
            },
            SplitRuleV2 {
                kind: Kind::Directory,
                path: "beta".into(),
                setting: SplitSettingV2::Configured {
                    format: SplitFormatV2::RcloneSimpleJson,
                    threshold_bytes: 131_072,
                    part_bytes: 65_536,
                },
            },
        ],
    )?;

    let limits = test_route_limits()?;
    let key_params = PublicParameters::generate(1)?;
    let master_key = "r23-auto-route-master-key-test-v1".to_owned();

    let route_cfg = direct.enable_s3_processor_route(DirectS3RouteEnableRequest {
        expected_selection_revision: 1,
        policy,
        split,
        pack_target_bytes: 8 * 1024 * 1024,
        limits,
        key_params: Some(key_params),
        master_key_env: None,
        master_key_override: Some(master_key),
        repo_id: None,
        owner_incarnation: None,
        remote_epoch: None,
    })?;
    assert!(route_cfg.enabled);
    assert!(DirectS3RouteConfig::config_path(&state).is_file());

    // ===================== PASS 1 =====================
    direct.sync(true)?;

    let audit_p1 = server.audit();
    assert_eq!(
        audit_p1.raw_files_prefix_puts, 0,
        "opted-in Direct S3 must have ZERO Raw fallback PUTs under files/ (audit={audit_p1:?})"
    );
    assert!(audit_p1.data_pack_puts > 0, "expected Data Pack PUTs");
    assert!(audit_p1.data_split_puts > 0, "expected Data Split PUTs");

    let report1 = direct
        .last_s3_processor_route_report()
        .context("missing Pass 1 route report")?
        .clone();
    assert_eq!(report1.admission, Admission::ExplicitOptIn);
    assert_eq!(
        report1.backend_evidence,
        BackendEvidence::QualifiedS3Conditional
    );
    assert_eq!(report1.raw_fallback_count, 0);
    assert_eq!(report1.packed_files, 5);
    assert_eq!(report1.split_files, 2);
    assert_eq!(report1.held_singletons, 1);
    assert_eq!(report1.held_other, 1);
    assert!(report1.workspace_hold_reason.is_none());

    // Inspect exact per-file decisions for Pass 1
    let mut alpha_dir_ids = BTreeSet::new();
    let mut alpha_pack_ids = BTreeSet::new();
    let mut beta_dir_ids = BTreeSet::new();
    let mut beta_pack_ids = BTreeSet::new();
    let mut post_transform_pack_verified = false;
    let mut alpha_split_parts = 0usize;
    let mut beta_split_parts = 0usize;
    let mut solo_singleton_held = false;
    let mut no_rule_neighbor_held = false;

    for outcome in &report1.file_outcomes {
        match outcome {
            FileRouteOutcome::Packed {
                relative_path,
                directory_id,
                pack_id,
                logical_bytes,
                wire_bytes,
                peer_count,
                ..
            } => {
                if relative_path.starts_with("alpha/") {
                    assert_eq!(*peer_count, 3, "alpha pack group must contain 3 peers");
                    alpha_dir_ids.insert(directory_id.clone());
                    alpha_pack_ids.insert(pack_id.clone());
                    if relative_path == "alpha/compressible_post_transform_pack.txt" {
                        assert_eq!(*logical_bytes, 256 * 1024);
                        assert!(
                            *logical_bytes > 131_072 && *wire_bytes <= 131_072,
                            "compressible 256 KiB file must route to Pack based on post-transform wire_bytes ({wire_bytes} <= 131072)"
                        );
                        post_transform_pack_verified = true;
                    }
                } else if relative_path.starts_with("beta/") {
                    assert_eq!(*peer_count, 2, "beta pack group must contain 2 peers");
                    beta_dir_ids.insert(directory_id.clone());
                    beta_pack_ids.insert(pack_id.clone());
                } else {
                    panic!("unexpected packed path in Pass 1: {relative_path}");
                }
            }
            FileRouteOutcome::Split {
                relative_path,
                data_parts_count,
                wire_bytes,
                ..
            } => {
                assert!(
                    *data_parts_count >= 2 && *wire_bytes > 131_072,
                    "split file {relative_path} must have >= 2 parts and wire_bytes > 128 KiB"
                );
                if relative_path == "alpha/large_incompressible.bin" {
                    alpha_split_parts = *data_parts_count;
                } else if relative_path == "beta/big_rclone.bin" {
                    beta_split_parts = *data_parts_count;
                } else {
                    panic!("unexpected split path in Pass 1: {relative_path}");
                }
            }
            FileRouteOutcome::Held {
                relative_path,
                hold,
                ..
            } => {
                if relative_path == "solo/only_one.txt" {
                    assert_eq!(*hold, Hold::Singleton);
                    solo_singleton_held = true;
                } else if relative_path == "alpha/no_rule_neighbor.txt" {
                    assert_eq!(*hold, Hold::NoSpecialLayout);
                    no_rule_neighbor_held = true;
                } else {
                    panic!("unexpected held path in Pass 1: {relative_path} ({hold:?})");
                }
            }
            other => panic!("unexpected Pass 1 outcome: {other:?}"),
        }
    }

    assert!(post_transform_pack_verified);
    assert_eq!(alpha_dir_ids.len(), 1);
    assert_eq!(alpha_pack_ids.len(), 1);
    assert_eq!(beta_dir_ids.len(), 1);
    assert_eq!(beta_pack_ids.len(), 1);
    assert_ne!(
        alpha_dir_ids, beta_dir_ids,
        "alpha/ and beta/ must have distinct directory groups"
    );
    assert_ne!(
        alpha_pack_ids, beta_pack_ids,
        "alpha/ and beta/ must not share a Pack container"
    );
    assert!(alpha_split_parts >= 2);
    assert!(beta_split_parts >= 2);
    assert!(solo_singleton_held);
    assert!(no_rule_neighbor_held);

    let status1 = direct.s3_processor_route_status()?;
    assert!(status1.enrolled);
    assert_eq!(status1.committed_count, 7);
    assert_eq!(status1.raw_fallback_count, 0);
    assert!(status1.unresolved_hold.is_none());
    let committed_paths_p1: BTreeSet<String> = status1
        .committed_records
        .iter()
        .map(|r| r.relative_path.clone())
        .collect();
    assert!(!committed_paths_p1.contains("solo/only_one.txt"));
    assert!(!committed_paths_p1.contains("alpha/no_rule_neighbor.txt"));
    assert!(!committed_paths_p1.contains("unselected_neighbor/keep_untouched.txt"));

    // Verify unselected neighbor untouched locally and absent remotely
    let neighbor_after = fs::read(root.join("unselected_neighbor").join("keep_untouched.txt"))?;
    assert_eq!(blake3_hex(&neighbor_after), neighbor_b3_before);
    let remote_keys_p1 = server.list_relative_keys();
    assert!(remote_keys_p1.iter().all(|k| !k.starts_with("files/")));
    assert!(remote_keys_p1
        .iter()
        .all(|k| !k.contains("unselected_neighbor")));

    // ===================== COLD READ ALL 7 COMMITTED FILES =====================
    let pass1_committed_files = [
        "alpha/small_1.txt",
        "alpha/small_2.txt",
        "alpha/compressible_post_transform_pack.txt",
        "alpha/large_incompressible.bin",
        "beta/doc_1.txt",
        "beta/doc_2.txt",
        "beta/big_rclone.bin",
    ];
    let mut cold_receipts_p1 = Vec::new();
    for rel in pass1_committed_files {
        let out_path = cold_dir.join("pass1").join(rel.replace('/', "_"));
        let receipt = direct.cold_read_s3_routed_file(rel, &out_path, None)?;
        assert!(
            receipt.range_206_count >= 1,
            "cold read of {rel} must execute >= 1 verified 206 Range GET"
        );
        let restored = fs::read(&out_path)?;
        let (orig_bytes, orig_b3) = originals.get(rel).unwrap();
        assert_eq!(
            restored, *orig_bytes,
            "cold read bytes mismatch for {rel}"
        );
        assert_eq!(blake3_hex(&restored), *orig_b3);
        assert_eq!(receipt.logical_blake3, *orig_b3);
        cold_receipts_p1.push(receipt);
    }

    // ===================== PASS 2: IDEMPOTENCY + SINGLETON AWAKENING =====================
    let audit_before_p2 = server.audit();
    {
        let data = deterministic_repeating_text("solo-2-awaken", 9 * 1024);
        let b3 = write_file_checked(&root, "solo/second_peer.txt", &data)?;
        originals.insert("solo/second_peer.txt".to_owned(), (data, b3));
    }
    direct.sync(true)?;

    let report2 = direct
        .last_s3_processor_route_report()
        .context("missing Pass 2 route report")?
        .clone();
    assert_eq!(report2.already_committed_files, 7);
    assert_eq!(report2.packed_files, 2);
    assert_eq!(report2.split_files, 0);
    assert_eq!(report2.held_singletons, 0);
    assert_eq!(report2.held_other, 1); // alpha/no_rule_neighbor.txt remains held
    assert_eq!(report2.raw_fallback_count, 0);

    let audit_p2 = server.audit();
    assert_eq!(audit_p2.raw_files_prefix_puts, 0);
    assert_eq!(
        audit_p2.data_split_puts, audit_before_p2.data_split_puts,
        "Pass 2 must not re-upload already committed Split V4 files"
    );
    assert!(
        audit_p2.data_pack_puts > audit_before_p2.data_pack_puts,
        "Pass 2 must publish a new Data Pack generation for awakened solo/ peers"
    );

    // Cold-read BOTH awakened solo/ files
    let mut cold_receipts_p2 = Vec::new();
    for rel in ["solo/only_one.txt", "solo/second_peer.txt"] {
        let out_path = cold_dir.join("pass2").join(rel.replace('/', "_"));
        let receipt = direct.cold_read_s3_routed_file(rel, &out_path, None)?;
        assert!(receipt.range_206_count >= 1);
        let restored = fs::read(&out_path)?;
        let (orig_bytes, orig_b3) = originals.get(rel).unwrap();
        assert_eq!(restored, *orig_bytes);
        assert_eq!(blake3_hex(&restored), *orig_b3);
        assert_eq!(receipt.logical_blake3, *orig_b3);
        cold_receipts_p2.push(receipt);
    }

    let final_audit = server.audit();
    assert_eq!(final_audit.raw_files_prefix_puts, 0);
    assert!(final_audit.range_206_gets >= 9);

    // Write structured JSON acceptance evidence
    let evidence_path = PathBuf::from(EVIDENCE_OUTPUT_PATH);
    if let Some(parent) = evidence_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let evidence = json!({
        "suite": "r2_3_direct_s3_auto_route_acceptance",
        "test": "r2_3_real_auto_route_pack_split_neighbors_singleton_and_cold_read",
        "admission": "explicit_opt_in",
        "selection_revision": 1,
        "post_transform_pack_verified": post_transform_pack_verified,
        "pass_1": report1,
        "pass_2": report2,
        "cold_read_pass_1": cold_receipts_p1,
        "cold_read_pass_2": cold_receipts_p2,
        "unselected_neighbor_blake3_preserved": neighbor_b3_before,
        "wire_audit": {
            "puts": final_audit.puts,
            "conditional_create_puts": final_audit.conditional_create_puts,
            "conditional_update_puts": final_audit.conditional_update_puts,
            "range_206_gets": final_audit.range_206_gets,
            "status_412_count": final_audit.status_412_count,
            "raw_files_prefix_puts": final_audit.raw_files_prefix_puts,
            "data_pack_puts": final_audit.data_pack_puts,
            "data_split_puts": final_audit.data_split_puts,
        },
        "raw_fallback_count": 0,
    });
    fs::write(&evidence_path, serde_json::to_string_pretty(&evidence)?)?;

    Ok(())
}

// ============================================================================
// Test 3: Supported vs Unsupported S3 Capability Modes + Live WebDAV + Zero Raw Fallback
// ============================================================================

#[test]
fn r2_3_capability_supported_vs_unsupported_and_zero_raw_fallback() -> Result<()> {
    ensure_shared_s3_credentials();
    let tmp = tempfile::tempdir()?;

    // 1. Supported S3 qualifies with remote_pack_enabled=true, remote_split_enabled=true
    let srv_ok = LocalHttpS3Server::start(
        &tmp.path().join("s3-ok"),
        "r23-cap-bucket",
        "/r23-cap-ok/",
        S3ServerMode::Supported,
    )?;
    let cfg_ok = srv_ok.config(SHARED_S3_AK_ENV, SHARED_S3_SK_ENV);
    let row_ok = qualify_direct_pack_split_store(&cfg_ok.open()?, "r23-supported-s3");
    assert!(row_ok.remote_pack_enabled);
    assert!(row_ok.remote_split_enabled);
    assert!(!row_ok.implicit_raw_fallback);
    assert!(matches!(
        row_ok.support,
        DirectPackSplitSupport::SupportedRemoteConditional { .. }
    ));

    // 2. Unsupported S3: UnsupportedIgnoreIfNoneMatch
    let srv_no_inm = LocalHttpS3Server::start(
        &tmp.path().join("s3-no-inm"),
        "r23-cap-bucket",
        "/r23-cap-no-inm/",
        S3ServerMode::UnsupportedIgnoreIfNoneMatch,
    )?;
    let cfg_no_inm = srv_no_inm.config(SHARED_S3_AK_ENV, SHARED_S3_SK_ENV);
    {
        let root = tmp.path().join("ws-no-inm-root");
        let state = tmp.path().join("ws-no-inm-state");
        fs::create_dir_all(&root)?;
        let mut d = Direct::open(&root, &state, &cfg_no_inm, true, false, false)?;
        let row_no_inm = d.qualify_s3_pack_split_backend("r23-no-inm");
        assert!(!row_no_inm.remote_pack_enabled);
        assert!(!row_no_inm.remote_split_enabled);
        assert!(!row_no_inm.implicit_raw_fallback);
        assert!(matches!(
            row_no_inm.support,
            DirectPackSplitSupport::ExplicitlyUnsupported { .. }
        ));
        let b = d.selection_binding().clone();
        let policy = ProcessorPolicy::new(
            b.clone(),
            Effective::default(),
            vec![Rule {
                kind: Kind::Directory,
                path: "docs".into(),
                patch: Patch {
                    pack: Some(true),
                    compress: Some(Compression::Zstd),
                    content_crypt: Some(true),
                    ..Patch::default()
                },
            }],
        )?;
        let err = d.enable_s3_processor_route(DirectS3RouteEnableRequest {
            expected_selection_revision: 0,
            policy,
            split: LargeFileSplitPolicyV2::off(b),
            pack_target_bytes: 8 * 1024 * 1024,
            limits: test_route_limits()?,
            key_params: Some(PublicParameters::generate(1)?),
            master_key_env: None,
            master_key_override: Some("r23-key".into()),
            repo_id: None,
            owner_incarnation: None,
            remote_epoch: None,
        });
        assert!(
            err.is_err(),
            "enable_s3_processor_route must reject UnsupportedIgnoreIfNoneMatch"
        );
        assert_eq!(srv_no_inm.audit().raw_files_prefix_puts, 0);
    }

    // 3. Unsupported S3: UnsupportedReturn200OnRange
    let srv_no_206 = LocalHttpS3Server::start(
        &tmp.path().join("s3-no-206"),
        "r23-cap-bucket",
        "/r23-cap-no-206/",
        S3ServerMode::UnsupportedReturn200OnRange,
    )?;
    let cfg_no_206 = srv_no_206.config(SHARED_S3_AK_ENV, SHARED_S3_SK_ENV);
    {
        let root = tmp.path().join("ws-no-206-root");
        let state = tmp.path().join("ws-no-206-state");
        fs::create_dir_all(&root)?;
        let mut d = Direct::open(&root, &state, &cfg_no_206, true, false, false)?;
        let row_no_206 = d.qualify_s3_pack_split_backend("r23-no-206");
        assert!(!row_no_206.remote_pack_enabled);
        assert!(!row_no_206.remote_split_enabled);
        assert!(!row_no_206.implicit_raw_fallback);
        assert!(matches!(
            row_no_206.support,
            DirectPackSplitSupport::ExplicitlyUnsupported { .. }
        ));
        let b = d.selection_binding().clone();
        let policy = ProcessorPolicy::new(b.clone(), Effective::default(), vec![])?;
        let err = d.enable_s3_processor_route(DirectS3RouteEnableRequest {
            expected_selection_revision: 0,
            policy,
            split: LargeFileSplitPolicyV2::off(b),
            pack_target_bytes: 8 * 1024 * 1024,
            limits: test_route_limits()?,
            key_params: Some(PublicParameters::generate(1)?),
            master_key_env: None,
            master_key_override: Some("r23-key".into()),
            repo_id: None,
            owner_incarnation: None,
            remote_epoch: None,
        });
        assert!(
            err.is_err(),
            "enable_s3_processor_route must reject UnsupportedReturn200OnRange"
        );
        assert_eq!(srv_no_206.audit().raw_files_prefix_puts, 0);
    }

    // 4. Already opted-in workspace whose S3 server flips to unsupported between passes -> HOLD, 0 Raw fallback
    {
        let srv_flip = LocalHttpS3Server::start(
            &tmp.path().join("s3-flip"),
            "r23-flip-bucket",
            "/r23-flip/",
            S3ServerMode::Supported,
        )?;
        let cfg_flip = srv_flip.config(SHARED_S3_AK_ENV, SHARED_S3_SK_ENV);
        let root = tmp.path().join("ws-flip-root");
        let state = tmp.path().join("ws-flip-state");
        fs::create_dir_all(&root)?;
        write_file_checked(&root, "docs/a.txt", b"initial peer a payload for flip test")?;
        write_file_checked(&root, "docs/b.txt", b"initial peer b payload for flip test")?;

        {
            let mut d = Direct::open(&root, &state, &cfg_flip, true, false, false)?;
            let b = d.selection_binding().clone();
            let policy = ProcessorPolicy::new(
                b.clone(),
                Effective::default(),
                vec![Rule {
                    kind: Kind::Directory,
                    path: "docs".into(),
                    patch: Patch {
                        pack: Some(true),
                        compress: Some(Compression::Zstd),
                        content_crypt: Some(true),
                        ..Patch::default()
                    },
                }],
            )?;
            d.enable_s3_processor_route(DirectS3RouteEnableRequest {
                expected_selection_revision: 0,
                policy,
                split: LargeFileSplitPolicyV2::off(b),
                pack_target_bytes: 8 * 1024 * 1024,
                limits: test_route_limits()?,
                key_params: Some(PublicParameters::generate(1)?),
                master_key_env: None,
                master_key_override: Some("r23-flip-key".into()),
                repo_id: None,
                owner_incarnation: None,
                remote_epoch: None,
            })?;
            d.sync(true)?;
            assert_eq!(d.last_s3_processor_route_report().unwrap().packed_files, 2);
        }

        // Flip S3 server to UnsupportedReturn200OnRange and add new files
        srv_flip.set_mode(S3ServerMode::UnsupportedReturn200OnRange);
        srv_flip.reset_audit();
        write_file_checked(&root, "docs/c.txt", b"post-flip peer c must not raw fallback")?;
        write_file_checked(&root, "docs/d.txt", b"post-flip peer d must not raw fallback")?;

        let mut reopened = Direct::open(&root, &state, &cfg_flip, false, false, false)?;
        reopened.set_s3_processor_route_master_key(Some("r23-flip-key".into()))?;
        let sync_res = reopened.sync(true);
        assert!(
            sync_res.is_err(),
            "opted-in Direct sync must fail/HOLD when S3 endpoint loses 206 Range support"
        );
        let status = reopened.s3_processor_route_status()?;
        assert!(status.enrolled);
        assert!(status.unresolved_hold.is_some());
        assert_eq!(status.raw_fallback_count, 0);
        let last_pass = status.last_pass.context("missing hold pass report")?;
        assert_eq!(last_pass.backend_evidence, BackendEvidence::Unsupported);
        assert_eq!(last_pass.raw_fallback_count, 0);
        assert!(last_pass.file_outcomes.iter().all(|o| matches!(
            o,
            FileRouteOutcome::Held {
                hold: Hold::UnsupportedBackend,
                ..
            }
        )));
        let flip_audit = srv_flip.audit();
        assert_eq!(
            flip_audit.raw_files_prefix_puts, 0,
            "ZERO PUTs under files/ when S3 flips to unsupported"
        );
        assert_eq!(flip_audit.data_pack_puts, 0);
        assert_eq!(flip_audit.data_split_puts, 0);
    }

    // 5. Live WebDAV backend: ExplicitlyUnsupported for Pack/Split, ordinary sync preserved
    {
        let (_dav_guard, dav_cfg) =
            LiveWebdavGuard::start(&tmp.path().join("dav-work"), "r23-dav-coll")?;
        let dav_store = dav_cfg.open()?;
        let dav_row = qualify_direct_pack_split_store(&dav_store, "r23-live-webdav");
        assert!(!dav_row.remote_pack_enabled);
        assert!(!dav_row.remote_split_enabled);
        assert!(dav_row.ordinary_sync_preserved);
        assert!(!dav_row.implicit_raw_fallback);
        assert!(matches!(
            dav_row.support,
            DirectPackSplitSupport::ExplicitlyUnsupported { .. }
        ));

        let dav_root = tmp.path().join("dav-ws-root");
        let dav_state = tmp.path().join("dav-ws-state");
        fs::create_dir_all(&dav_root)?;
        let ordinary_bytes = b"ordinary Direct WebDAV file preserved intact";
        write_file_checked(&dav_root, "docs/ordinary.txt", ordinary_bytes)?;

        let mut d_dav = Direct::open(&dav_root, &dav_state, &dav_cfg, true, false, false)?;
        let b = d_dav.selection_binding().clone();
        let policy = ProcessorPolicy::new(b.clone(), Effective::default(), vec![])?;
        assert!(
            d_dav
                .enable_s3_processor_route(DirectS3RouteEnableRequest {
                    expected_selection_revision: 0,
                    policy,
                    split: LargeFileSplitPolicyV2::off(b),
                    pack_target_bytes: 8 * 1024 * 1024,
                    limits: test_route_limits()?,
                    key_params: Some(PublicParameters::generate(1)?),
                    master_key_env: None,
                    master_key_override: Some("r23-dav-key".into()),
                    repo_id: None,
                    owner_incarnation: None,
                    remote_epoch: None,
                })
                .is_err(),
            "WebDAV workspace must reject enable_s3_processor_route"
        );

        // Ordinary un-opted Direct WebDAV sync still works normally
        d_dav.sync(true)?;
        assert_eq!(dav_store.read_all("files/docs/ordinary.txt")?, ordinary_bytes);
    }

    Ok(())
}

// ============================================================================
// Test 4: Revision Drift, Missing Master Key, and Custom Durable Adapter Seam
// ============================================================================

#[derive(Default)]
struct CustomAdapterLog {
    verify_owner_calls: Vec<RouteOwnerSnapshot>,
    inspect_unresolved_hold_calls: usize,
    publish_pack_group_calls: Vec<(RouteOwnerSnapshot, String, usize)>,
    publish_split_file_calls: Vec<(RouteOwnerSnapshot, String)>,
    record_runtime_status_calls: usize,
}

struct RecordingDurableCatalogAdapter {
    inner: P6SessionCatalogAdapter,
    log: Arc<Mutex<CustomAdapterLog>>,
}

impl DirectS3DurableCatalogAdapter for RecordingDurableCatalogAdapter {
    fn verify_owner_snapshot(&self, owner: &RouteOwnerSnapshot) -> Result<()> {
        self.log
            .lock()
            .unwrap()
            .verify_owner_calls
            .push(owner.clone());
        self.inner.verify_owner_snapshot(owner)
    }

    fn inspect_unresolved_hold(&self) -> Result<Option<String>> {
        self.log.lock().unwrap().inspect_unresolved_hold_calls += 1;
        self.inner.inspect_unresolved_hold()
    }

    fn lookup_committed(&self, canonical_path: &str) -> Result<Option<CommittedRouteRecord>> {
        self.inner.lookup_committed(canonical_path)
    }

    fn list_committed(&self) -> Result<Vec<CommittedRouteRecord>> {
        self.inner.list_committed()
    }

    fn next_pack_logical_revision(&self, logical_id: &str) -> Result<u64> {
        self.inner.next_pack_logical_revision(logical_id)
    }

    fn publish_pack_group(
        &self,
        owner: &RouteOwnerSnapshot,
        group: &PreparedPackGroup,
    ) -> Result<PackGroupCommitOutcome> {
        self.log.lock().unwrap().publish_pack_group_calls.push((
            owner.clone(),
            group.parent_dir.clone(),
            group.members.len(),
        ));
        self.inner.publish_pack_group(owner, group)
    }

    fn publish_split_file(
        &self,
        owner: &RouteOwnerSnapshot,
        file: &PreparedSplitCandidate,
    ) -> Result<SplitFileCommitOutcome> {
        self.log
            .lock()
            .unwrap()
            .publish_split_file_calls
            .push((owner.clone(), file.relative_path.clone()));
        self.inner.publish_split_file(owner, file)
    }

    fn record_runtime_status(&self, status: &DirectS3RouteRuntimeStatus) -> Result<()> {
        self.log.lock().unwrap().record_runtime_status_calls += 1;
        self.inner.record_runtime_status(status)
    }

    fn load_runtime_status(&self) -> Result<Option<DirectS3RouteRuntimeStatus>> {
        self.inner.load_runtime_status()
    }

    fn cold_read_committed(
        &self,
        record: &CommittedRouteRecord,
        output_path: &Path,
    ) -> Result<ColdReadVerificationReceipt> {
        self.inner.cold_read_committed(record, output_path)
    }
}

/// Splits large files, which needs Windows.
#[cfg(windows)]
#[test]
fn r2_3_revision_drift_missing_key_and_custom_durable_adapter_seam() -> Result<()> {
    ensure_shared_s3_credentials();
    let tmp = tempfile::tempdir()?;

    // Part A: Selection revision drift -> HOLD(BindingOrRevision), 0 data/raw PUTs
    {
        let srv = LocalHttpS3Server::start(
            &tmp.path().join("s3-rev-drift"),
            "r23-t4-bucket",
            "/r23-t4-rev/",
            S3ServerMode::Supported,
        )?;
        let cfg = srv.config(SHARED_S3_AK_ENV, SHARED_S3_SK_ENV);
        let root = tmp.path().join("rev-root");
        let state = tmp.path().join("rev-state");
        fs::create_dir_all(&root)?;
        write_file_checked(&root, "docs/a.txt", b"revision drift test file a")?;
        write_file_checked(&root, "docs/b.txt", b"revision drift test file b")?;

        let mut d = Direct::open(&root, &state, &cfg, true, false, false)?;
        let b = d.selection_binding().clone();
        let policy = ProcessorPolicy::new(
            b.clone(),
            Effective::default(),
            vec![Rule {
                kind: Kind::Directory,
                path: "docs".into(),
                patch: Patch {
                    pack: Some(true),
                    compress: Some(Compression::Zstd),
                    content_crypt: Some(true),
                    ..Patch::default()
                },
            }],
        )?;
        d.enable_s3_processor_route(DirectS3RouteEnableRequest {
            expected_selection_revision: 0,
            policy,
            split: LargeFileSplitPolicyV2::off(b.clone()),
            pack_target_bytes: 8 * 1024 * 1024,
            limits: test_route_limits()?,
            key_params: Some(PublicParameters::generate(1)?),
            master_key_env: None,
            master_key_override: Some("r23-rev-key".into()),
            repo_id: None,
            owner_incarnation: None,
            remote_epoch: None,
        })?;

        // Bump Selection revision to 1 without updating expected_selection_revision
        let sel_store = LocalPolicyStore::open(state.clone(), b.clone())
            .map_err(|e| anyhow::anyhow!("open LocalPolicyStore: {e:?}"))?;
        let out = sel_store
            .apply(
                0,
                &b,
                Proposal::Replace(Selection::Only(vec!["docs".into()])),
            )
            .map_err(|e| anyhow::anyhow!("apply Selection bump: {e:?}"))?;
        assert_eq!(out, SelectionOutcome::Committed(1));

        srv.reset_audit();
        let res = d.sync(true);
        assert!(
            res.is_err(),
            "selection revision drift must HOLD and refuse sync"
        );
        let status = d.s3_processor_route_status()?;
        assert!(status.unresolved_hold.is_some());
        assert_eq!(status.raw_fallback_count, 0);
        let pass = status.last_pass.context("missing revision drift pass report")?;
        assert!(pass.file_outcomes.iter().all(|o| matches!(
            o,
            FileRouteOutcome::Held {
                hold: Hold::BindingOrRevision,
                ..
            }
        )));
        let audit = srv.audit();
        assert_eq!(audit.raw_files_prefix_puts, 0);
        assert_eq!(audit.data_pack_puts, 0);
        assert_eq!(audit.data_split_puts, 0);
    }

    // Part B: Missing master key for encrypted policy -> Held(Policy), 0 data/raw PUTs
    {
        let srv = LocalHttpS3Server::start(
            &tmp.path().join("s3-missing-key"),
            "r23-t4-bucket",
            "/r23-t4-key/",
            S3ServerMode::Supported,
        )?;
        let cfg = srv.config(SHARED_S3_AK_ENV, SHARED_S3_SK_ENV);
        let root = tmp.path().join("key-root");
        let state = tmp.path().join("key-state");
        fs::create_dir_all(&root)?;
        write_file_checked(&root, "enc/f1.txt", b"encrypted file one missing key")?;
        write_file_checked(&root, "enc/f2.txt", b"encrypted file two missing key")?;

        let mut d = Direct::open(&root, &state, &cfg, true, false, false)?;
        let b = d.selection_binding().clone();
        let policy = ProcessorPolicy::new(
            b.clone(),
            Effective::default(),
            vec![Rule {
                kind: Kind::Directory,
                path: "enc".into(),
                patch: Patch {
                    pack: Some(true),
                    compress: Some(Compression::Zstd),
                    content_crypt: Some(true),
                    ..Patch::default()
                },
            }],
        )?;
        d.enable_s3_processor_route(DirectS3RouteEnableRequest {
            expected_selection_revision: 0,
            policy,
            split: LargeFileSplitPolicyV2::off(b),
            pack_target_bytes: 8 * 1024 * 1024,
            limits: test_route_limits()?,
            key_params: Some(PublicParameters::generate(1)?),
            master_key_env: None,
            master_key_override: None,
            repo_id: None,
            owner_incarnation: None,
            remote_epoch: None,
        })?;

        srv.reset_audit();
        d.sync(true)?;
        let report = d
            .last_s3_processor_route_report()
            .context("missing pass report for missing key")?;
        assert_eq!(report.packed_files, 0);
        assert_eq!(report.split_files, 0);
        assert_eq!(report.held_other, 2);
        assert_eq!(report.raw_fallback_count, 0);
        assert_eq!(report.file_outcomes.len(), 2);
        assert!(report.file_outcomes.iter().all(|o| matches!(
            o,
            FileRouteOutcome::Held {
                hold: Hold::Policy,
                ..
            }
        )));
        let audit = srv.audit();
        assert_eq!(audit.raw_files_prefix_puts, 0);
        assert_eq!(audit.data_pack_puts, 0);
        assert_eq!(audit.data_split_puts, 0);
    }

    // Part C: Custom DirectS3DurableCatalogAdapter seam (simulating R2-4 / E SQLite CAS adapter)
    {
        let srv = LocalHttpS3Server::start(
            &tmp.path().join("s3-seam"),
            "r23-t4-bucket",
            "/r23-t4-seam/",
            S3ServerMode::Supported,
        )?;
        let cfg = srv.config(SHARED_S3_AK_ENV, SHARED_S3_SK_ENV);
        let root = tmp.path().join("seam-root");
        let state = tmp.path().join("seam-state");
        let cold_dir = tmp.path().join("seam-cold");
        fs::create_dir_all(&root)?;
        fs::create_dir_all(&cold_dir)?;

        let p1_bytes = deterministic_repeating_text("seam-p1", 10 * 1024);
        let p2_bytes = deterministic_repeating_text("seam-p2", 12 * 1024);
        let big_bytes = deterministic_high_entropy_bytes(0x5EA3_0004, 200 * 1024);
        let p1_b3 = write_file_checked(&root, "vault/p1.txt", &p1_bytes)?;
        let _p2_b3 = write_file_checked(&root, "vault/p2.txt", &p2_bytes)?;
        let big_b3 = write_file_checked(&root, "vault/big.bin", &big_bytes)?;

        let mut d = Direct::open(&root, &state, &cfg, true, false, false)?;
        let b = d.selection_binding().clone();
        let dest_fp = d.destination_fingerprint()?;

        let policy = ProcessorPolicy::new(
            b.clone(),
            Effective::default(),
            vec![Rule {
                kind: Kind::Directory,
                path: "vault".into(),
                patch: Patch {
                    pack: Some(true),
                    compress: Some(Compression::Zstd),
                    content_crypt: Some(true),
                    ..Patch::default()
                },
            }],
        )?;
        let split = LargeFileSplitPolicyV2::new(
            b.clone(),
            0,
            SplitSettingV2::Off,
            vec![SplitRuleV2 {
                kind: Kind::Directory,
                path: "vault".into(),
                setting: SplitSettingV2::Configured {
                    format: SplitFormatV2::OpenListFolder,
                    threshold_bytes: 131_072,
                    part_bytes: 65_536,
                },
            }],
        )?;

        let master_key = "r23-custom-adapter-seam-key".to_owned();
        let req = DirectS3RouteEnableRequest {
            expected_selection_revision: 0,
            policy,
            split,
            pack_target_bytes: 8 * 1024 * 1024,
            limits: test_route_limits()?,
            key_params: Some(PublicParameters::generate(1)?),
            master_key_env: None,
            master_key_override: Some(master_key.clone()),
            repo_id: None,
            owner_incarnation: None,
            remote_epoch: None,
        };
        let route_cfg = req.build_config(&b, &dest_fp)?;
        route_cfg.save_atomic(&state)?;

        let call_log = Arc::new(Mutex::new(CustomAdapterLog::default()));
        let inner = P6SessionCatalogAdapter::new(
            cfg.open()?,
            route_cfg.clone(),
            &state,
            Some(master_key.clone()),
        )?;
        let custom_adapter = Arc::new(RecordingDurableCatalogAdapter {
            inner,
            log: call_log.clone(),
        });
        let attachment = DirectS3RouteAttachment::with_custom_adapter(
            route_cfg.clone(),
            Some(master_key),
            custom_adapter,
        )?;
        d.attach_s3_processor_route(attachment)?;

        d.sync(true)?;

        let log = call_log.lock().unwrap();
        assert!(
            !log.verify_owner_calls.is_empty(),
            "custom adapter verify_owner_snapshot must be invoked"
        );
        assert!(
            log.inspect_unresolved_hold_calls >= 1,
            "custom adapter inspect_unresolved_hold must be invoked"
        );
        assert_eq!(
            log.publish_pack_group_calls.len(),
            1,
            "custom adapter publish_pack_group must be invoked once for vault/"
        );
        assert_eq!(log.publish_pack_group_calls[0].1, "vault");
        assert_eq!(log.publish_pack_group_calls[0].2, 2);
        assert_eq!(
            log.publish_split_file_calls.len(),
            1,
            "custom adapter publish_split_file must be invoked once for vault/big.bin"
        );
        assert_eq!(log.publish_split_file_calls[0].1, "vault/big.bin");
        assert!(
            log.record_runtime_status_calls >= 1,
            "custom adapter record_runtime_status must be invoked"
        );

        let verify_snapshot = |snap: &RouteOwnerSnapshot| {
            assert_eq!(snap.binding, route_cfg.binding);
            assert_eq!(snap.destination_digest, route_cfg.destination_digest);
            assert_eq!(snap.repo_id, route_cfg.repo_id);
            assert_eq!(snap.owner_incarnation, route_cfg.owner_incarnation);
            assert_eq!(snap.remote_epoch, route_cfg.remote_epoch);
            assert_eq!(snap.selection_revision, 0);
            assert_eq!(snap.policy_revision, 0);
            assert_eq!(snap.split_revision, 0);
            assert_eq!(snap.operator_root, "/r23-t4-seam/");
        };
        for snap in &log.verify_owner_calls {
            verify_snapshot(snap);
        }
        verify_snapshot(&log.publish_pack_group_calls[0].0);
        verify_snapshot(&log.publish_split_file_calls[0].0);
        drop(log);

        assert_eq!(srv.audit().raw_files_prefix_puts, 0);

        // Cold-read back through custom adapter
        let out_p1 = cold_dir.join("p1.txt");
        let rec_p1 = d.cold_read_s3_routed_file("vault/p1.txt", &out_p1, None)?;
        assert_eq!(fs::read(&out_p1)?, p1_bytes);
        assert_eq!(rec_p1.logical_blake3, p1_b3);

        let out_big = cold_dir.join("big.bin");
        let rec_big = d.cold_read_s3_routed_file("vault/big.bin", &out_big, None)?;
        assert_eq!(fs::read(&out_big)?, big_bytes);
        assert_eq!(rec_big.logical_blake3, big_b3);
        assert!(matches!(
            d.s3_processor_route_status()?
                .committed_records
                .iter()
                .find(|r| r.relative_path == "vault/big.bin")
                .unwrap()
                .layout,
            CommittedLayoutPointer::DataSplitV4 {
                data_parts_count,
                ..
            } if data_parts_count >= 2
        ));
    }

    Ok(())
}

// ============================================================================
// Test 5: Real Compiled CLI Binary End-to-End Flow
// ============================================================================

fn parse_json_from_stdout(stdout: &str) -> Result<Value> {
    let trimmed = stdout.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return Ok(v);
    }
    if let Some(pos) = trimmed.find('{') {
        if let Ok(v) = serde_json::from_str::<Value>(&trimmed[pos..]) {
            return Ok(v);
        }
    }
    anyhow::bail!("failed to parse JSON from CLI stdout:\n{trimmed}")
}

/// The program with a workspace registry of its own.
fn registered_cli(bin: &str, app: &Path, args: &[&str]) -> Command {
    fs::create_dir_all(app).unwrap();
    let mut command = Command::new(bin);
    command
        .args(["--desktop-profile", "r23-cli", "--processor-family", "cloudsync"])
        .args(args)
        .env("LOCALAPPDATA", app)
        .env("APPDATA", app)
        .env("XDG_STATE_HOME", app)
        .env("HOME", app);
    command
}

/// Splits large files, which needs Windows.
#[cfg(windows)]
#[test]
fn r2_3_real_cli_binary_enable_sync_status_and_cold_read() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let bin = env!("CARGO_BIN_EXE_cloudsync");

    const CLI_AK_ENV: &str = "R23_CLI_S3_ACCESS_KEY";
    const CLI_SK_ENV: &str = "R23_CLI_S3_SECRET_KEY";
    const CLI_MK_ENV: &str = "R23_CLI_MASTER_KEY";

    let srv_ok = LocalHttpS3Server::start(
        &tmp.path().join("cli-s3-ok"),
        "r23-cli-bucket",
        "/r23-cli-ok/",
        S3ServerMode::Supported,
    )?;
    let cfg_ok_path = tmp.path().join("storage-ok.json");
    fs::write(
        &cfg_ok_path,
        serde_json::to_string_pretty(&srv_ok.config(CLI_AK_ENV, CLI_SK_ENV))?,
    )?;

    let srv_bad = LocalHttpS3Server::start(
        &tmp.path().join("cli-s3-bad"),
        "r23-cli-bucket",
        "/r23-cli-bad/",
        S3ServerMode::UnsupportedIgnoreIfNoneMatch,
    )?;
    let cfg_bad_path = tmp.path().join("storage-bad.json");
    fs::write(
        &cfg_bad_path,
        serde_json::to_string_pretty(&srv_bad.config(CLI_AK_ENV, CLI_SK_ENV))?,
    )?;

    let root = tmp.path().join("cli-root");
    let state = tmp.path().join("cli-state");
    let cold_dir = tmp.path().join("cli-cold");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(&cold_dir)?;

    let note1_bytes = deterministic_repeating_text("cli-note-1", 10 * 1024);
    let note2_bytes = deterministic_repeating_text("cli-note-2", 12 * 1024);
    let split_bytes = deterministic_high_entropy_bytes(0xC110_0005, 200 * 1024);
    let solo_bytes = deterministic_repeating_text("cli-solo-1", 8 * 1024);

    let note1_b3 = write_file_checked(&root, "docs/note_1.txt", &note1_bytes)?;
    let _note2_b3 = write_file_checked(&root, "docs/note_2.txt", &note2_bytes)?;
    let split_b3 = write_file_checked(&root, "docs/large_incompressible.bin", &split_bytes)?;
    let _solo_b3 = write_file_checked(&root, "solo/only_one.txt", &solo_bytes)?;

    let run_cli = |args: &[&str]| -> Result<std::process::Output> {
        let out = registered_cli(bin, &tmp.path().join("app"), args)
            .env(CLI_AK_ENV, "r23-cli-ak")
            .env(CLI_SK_ENV, "r23-cli-sk")
            .env(CLI_MK_ENV, "r23-cli-master-key-v1")
            .output()
            .with_context(|| format!("failed to spawn cloudsync CLI: {args:?}"))?;
        Ok(out)
    };

    let root_s = root.to_string_lossy().into_owned();
    let state_s = state.to_string_lossy().into_owned();
    let cfg_ok_s = cfg_ok_path.to_string_lossy().into_owned();
    let cfg_bad_s = cfg_bad_path.to_string_lossy().into_owned();

    // 1. CLI qualify --require-supported against Supported S3
    let q_ok = run_cli(&[
        "direct-s3-route",
        "--root",
        &root_s,
        "--state",
        &state_s,
        "--storage",
        &cfg_ok_s,
        "qualify",
        "--require-supported",
    ])?;
    ensure!(
        q_ok.status.success(),
        "CLI qualify --require-supported failed: stdout={} stderr={}",
        String::from_utf8_lossy(&q_ok.stdout),
        String::from_utf8_lossy(&q_ok.stderr)
    );

    // 2. CLI enable --initialize with pack rules (docs + solo) and split rule (docs)
    let enable_out = run_cli(&[
        "direct-s3-route",
        "--root",
        &root_s,
        "--state",
        &state_s,
        "--storage",
        &cfg_ok_s,
        "enable",
        "--initialize",
        "--enroll-processor-family",
        "--expected-selection-revision",
        "0",
        "--master-key-env",
        CLI_MK_ENV,
        "--pack-rule",
        "dir:docs:zstd:true:true",
        "--pack-rule",
        "dir:solo:zstd:true:true",
        "--split-rule",
        "dir:docs:openlist:131072:65536",
        "--min-part-bytes",
        "32768",
        "--reserve-free-disk-bytes",
        "1048576",
    ])?;
    ensure!(
        enable_out.status.success(),
        "CLI enable failed: stdout={} stderr={}",
        String::from_utf8_lossy(&enable_out.stdout),
        String::from_utf8_lossy(&enable_out.stderr)
    );

    // 3. Normal automatic Direct CLI entrypoint (`cloudsync direct ... --once`)
    let sync_out = run_cli(&[
        "direct",
        "--root",
        &root_s,
        "--state",
        &state_s,
        "--storage",
        &cfg_ok_s,
        "--once",
    ])?;
    ensure!(
        sync_out.status.success(),
        "CLI direct --once failed: stdout={} stderr={}",
        String::from_utf8_lossy(&sync_out.stdout),
        String::from_utf8_lossy(&sync_out.stderr)
    );
    assert_eq!(
        srv_ok.audit().raw_files_prefix_puts,
        0,
        "CLI direct --once must have ZERO Raw fallback PUTs under files/"
    );

    // 4. CLI status (JSON verification)
    let status_out = run_cli(&[
        "direct-s3-route",
        "--root",
        &root_s,
        "--state",
        &state_s,
        "--storage",
        &cfg_ok_s,
        "status",
    ])?;
    ensure!(
        status_out.status.success(),
        "CLI status failed: stdout={} stderr={}",
        String::from_utf8_lossy(&status_out.stdout),
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_json = parse_json_from_stdout(&String::from_utf8_lossy(&status_out.stdout))?;
    assert_eq!(status_json["enrolled"].as_bool(), Some(true));
    assert_eq!(status_json["raw_fallback_count"].as_u64(), Some(0));
    let last_pass = &status_json["last_pass"];
    assert!(
        last_pass["packed_files"].as_u64().unwrap_or(0) >= 2,
        "expected packed_files >= 2 in status JSON: {status_json}"
    );
    assert!(
        last_pass["split_files"].as_u64().unwrap_or(0) >= 1,
        "expected split_files >= 1 in status JSON: {status_json}"
    );
    assert_eq!(
        last_pass["held_singletons"].as_u64(),
        Some(1),
        "expected held_singletons == 1 in status JSON: {status_json}"
    );

    // 5. CLI cold-read for BOTH a packed file and a split file
    let out_packed = cold_dir.join("note_1_restored.txt");
    let out_packed_s = out_packed.to_string_lossy().into_owned();
    let cr_packed = run_cli(&[
        "direct-s3-route",
        "--root",
        &root_s,
        "--state",
        &state_s,
        "--storage",
        &cfg_ok_s,
        "cold-read",
        "--path",
        "docs/note_1.txt",
        "--output",
        &out_packed_s,
    ])?;
    ensure!(
        cr_packed.status.success(),
        "CLI cold-read (packed) failed: stdout={} stderr={}",
        String::from_utf8_lossy(&cr_packed.stdout),
        String::from_utf8_lossy(&cr_packed.stderr)
    );
    let restored_packed = fs::read(&out_packed)?;
    assert_eq!(restored_packed, note1_bytes);
    assert_eq!(blake3_hex(&restored_packed), note1_b3);

    let out_split = cold_dir.join("large_incompressible_restored.bin");
    let out_split_s = out_split.to_string_lossy().into_owned();
    let cr_split = run_cli(&[
        "direct-s3-route",
        "--root",
        &root_s,
        "--state",
        &state_s,
        "--storage",
        &cfg_ok_s,
        "cold-read",
        "--path",
        "docs/large_incompressible.bin",
        "--output",
        &out_split_s,
    ])?;
    ensure!(
        cr_split.status.success(),
        "CLI cold-read (split) failed: stdout={} stderr={}",
        String::from_utf8_lossy(&cr_split.stdout),
        String::from_utf8_lossy(&cr_split.stderr)
    );
    let restored_split = fs::read(&out_split)?;
    assert_eq!(restored_split, split_bytes);
    assert_eq!(blake3_hex(&restored_split), split_b3);

    let cli_audit = srv_ok.audit();
    assert_eq!(cli_audit.raw_files_prefix_puts, 0);
    assert!(cli_audit.range_206_gets >= 2);

    // 6. Negative CLI check: qualify --require-supported against Unsupported S3 exits non-zero
    let bad_root = tmp.path().join("cli-bad-root");
    let bad_state = tmp.path().join("cli-bad-state");
    fs::create_dir_all(&bad_root)?;
    let bad_root_s = bad_root.to_string_lossy().into_owned();
    let bad_state_s = bad_state.to_string_lossy().into_owned();
    let q_bad = run_cli(&[
        "direct-s3-route",
        "--root",
        &bad_root_s,
        "--state",
        &bad_state_s,
        "--storage",
        &cfg_bad_s,
        "qualify",
        "--require-supported",
    ])?;
    assert!(
        !q_bad.status.success(),
        "CLI qualify --require-supported must exit non-zero against unsupported S3"
    );

    Ok(())
}

/// A registered workspace with two packed files.
struct PackedWorkspace {
    tmp: tempfile::TempDir,
    server: LocalHttpS3Server,
}

impl PackedWorkspace {
    fn new() -> Result<Self> {
        let tmp = tempfile::tempdir()?;
        let server = LocalHttpS3Server::start(&tmp.path().join("s3"), "packed", "/packed/", S3ServerMode::Supported)?;
        fs::write(tmp.path().join("storage.json"), serde_json::to_vec(&server.config("R23_PACKED_AK", "R23_PACKED_SK"))?)?;
        write_file_checked(&tmp.path().join("root"), "docs/a.txt", b"first")?;
        write_file_checked(&tmp.path().join("root"), "docs/b.txt", b"second")?;
        let new = Self { tmp, server };
        new.enable(&["--initialize", "--enroll-processor-family", "--default-pack"])?;
        new.sync()?;
        new.restore()?;
        Ok(new)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.tmp.path().join(name)
    }

    /// stdout, or the error the program reported.
    fn run(&self, command: &str, args: &[&str]) -> Result<String> {
        let (root, state, storage) = (self.path("root"), self.path("state"), self.path("storage.json"));
        let mut all = vec![command, "--root", root.to_str().unwrap(), "--state", state.to_str().unwrap(), "--storage", storage.to_str().unwrap()];
        all.extend(args);
        let out = registered_cli(env!("CARGO_BIN_EXE_cloudsync"), &self.path("app"), &all)
            .envs([("R23_PACKED_AK", "ak"), ("R23_PACKED_SK", "sk"), ("R23_PACKED_KEY", "packed master key")])
            .output()?;
        ensure!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn enable(&self, args: &[&str]) -> Result<()> {
        self.run("direct-s3-route", &[&["enable", "--master-key-env", "R23_PACKED_KEY"], args].concat()).map(drop)
    }

    fn sync(&self) -> Result<()> {
        self.run("direct", &["--once"]).map(drop)
    }

    fn restore(&self) -> Result<()> {
        let output = self.path("restored");
        let _ = fs::remove_file(&output);
        self.run("direct-s3-route", &["cold-read", "--path", "docs/a.txt", "--output", output.to_str().unwrap()])?;
        ensure!(fs::read(output)? == fs::read(self.path("root/docs/a.txt"))?, "restored content differs");
        Ok(())
    }

    fn route_file(&self) -> PathBuf {
        DirectS3RouteConfig::config_path(&self.path("state"))
    }

    fn database(&self) -> Result<rusqlite::Connection> {
        Ok(rusqlite::Connection::open(self.path("state/state.db"))?)
    }

    fn stored(&self) -> Result<(Value, Value)> {
        let (p, s): (Vec<u8>, Vec<u8>) =
            self.database()?.query_row("SELECT policy, split FROM processor_policy_bundle", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok((serde_json::from_slice(&p)?, serde_json::from_slice(&s)?))
    }

    /// The stored policy as it was written under the given identity.
    fn store_under(&self, binding: &Value) -> Result<()> {
        let (mut policy, mut split) = self.stored()?;
        policy["policy"]["binding"] = binding.clone();
        split["binding"] = binding.clone();
        let parsed: ProcessorPolicy = serde_json::from_value(policy["policy"].clone())?;
        policy["policy_digest"] = json!(cloudsync::processor_policy::ManagedWriteRecipe::policy_digest(&parsed)?);
        self.database()?.execute(
            "UPDATE processor_policy_bundle SET policy=?1, split=?2",
            (serde_json::to_vec(&policy)?, serde_json::to_vec(&split)?),
        )?;
        Ok(())
    }

    /// Workspaces of versions whose `enable` stored the route file alone.
    fn forget_policy(&self) -> Result<()> {
        Ok(self.database()?.execute_batch(
            "DROP TABLE processor_policy_bundle; DROP TABLE processor_legacy_import;
             DELETE FROM schema_versions WHERE module='processor_policy';",
        )?)
    }

    fn packs(&self) -> BTreeSet<String> {
        self.server.list_relative_keys().into_iter().filter(|k| k.contains("data-pack")).collect()
    }

    fn refuses(&self, step: Result<()>, reason: &str) {
        let (route, packs) = (fs::read(self.route_file()).ok(), self.packs());
        let error = format!("{:#}", step.expect_err("accepted"));
        assert!(error.contains(reason), "{error}");
        assert_eq!(fs::read(self.route_file()).ok(), route);
        assert_eq!(self.packs(), packs);
    }
}

#[test]
fn r2_3_a_route_without_a_stored_policy_opens_and_keeps_its_packs() -> Result<()> {
    let w = PackedWorkspace::new()?;
    let (route, packs) = (fs::read(w.route_file())?, w.packs());
    assert!(!packs.is_empty());
    let recorded = w.stored()?;

    w.forget_policy()?;
    w.restore()?;
    assert_eq!(w.stored()?, recorded);
    // Interrupted after the table was created, before anything was stored.
    w.database()?.execute("UPDATE processor_policy_bundle SET policy=NULL, split=NULL", [])?;
    w.sync()?;
    assert_eq!(w.stored()?, recorded);
    // Nothing was uploaded again, and the old version still finds its route.
    assert_eq!(fs::read(w.route_file())?, route);
    assert_eq!(w.packs(), packs);

    // A single changed file of a folder would wait for a second one.
    fs::write(w.path("root/docs/a.txt"), b"first, changed")?;
    fs::write(w.path("root/docs/b.txt"), b"second, changed")?;
    w.sync()?;
    w.restore()
}

#[test]
fn r2_3_a_policy_stored_under_the_route_moves_to_its_workspace_only() -> Result<()> {
    let w = PackedWorkspace::new()?;
    let recorded = w.stored()?;
    let route: Value = serde_json::from_slice(&fs::read(w.route_file())?)?;

    let mut foreign = route["binding"].clone();
    foreign["instance"] = json!("another-instance");
    w.store_under(&foreign)?;
    let seen = w.stored()?;
    w.refuses(w.sync(), "belongs to another workspace");
    assert_eq!(w.stored()?, seen);

    w.store_under(&route["binding"])?;
    w.sync()?;
    let moved = w.stored()?;
    assert_eq!(moved.0["policy"], recorded.0["policy"]);
    assert_eq!(moved.1, recorded.1);
    assert_eq!(moved.0["control_generation"].as_u64(), recorded.0["control_generation"].as_u64().map(|g| g + 1));
    w.restore()
}

#[test]
fn r2_3_a_route_that_contradicts_the_stored_policy_is_refused() -> Result<()> {
    let w = PackedWorkspace::new()?;
    let recorded = w.stored()?;
    let original = fs::read(w.route_file())?;
    let mut route: Value = serde_json::from_slice(&original)?;
    route["policy"]["default"]["pack"] = json!(false);
    fs::write(w.route_file(), serde_json::to_vec(&route)?)?;
    for step in [w.sync(), w.restore()] {
        let error = format!("{:#}", step.as_ref().expect_err("accepted"));
        assert!(error.contains("pack: false") && error.contains("pack: true"), "{error}");
        w.refuses(step, "differ; nothing was changed");
    }
    assert_eq!(w.stored()?, recorded);
    fs::write(w.route_file(), original)?;
    w.restore()
}

#[test]
fn r2_3_enabling_again_continues_the_same_packs() -> Result<()> {
    let w = PackedWorkspace::new()?;
    let (route, packs) = (fs::read(w.route_file())?, w.packs());
    w.refuses(w.enable(&[]), "already enabled here with other rules");
    let status = parse_json_from_stdout(&w.run("direct-s3-route", &["status"])?)?;
    assert_eq!((status["enrolled"].as_bool(), status["unresolved_hold"].is_null()), (Some(true), true), "{status}");
    assert_eq!(status["committed_count"].as_u64(), Some(2), "{status}");

    w.run("direct-s3-route", &["disable"])?;
    assert!(w.restore().is_err());
    w.enable(&["--default-pack"])?;
    assert_eq!(fs::read(w.route_file())?, route);
    w.restore()?;
    w.sync()?;
    assert_eq!(w.packs(), packs);

    // Other rules are a new revision of the route and of the stored policy.
    w.run("direct-s3-route", &["disable"])?;
    let disabled = fs::read(w.route_file())?;
    w.enable(&["--default-pack", "--default-compress", "zstd"])?;
    // Interrupted after the policy was stored and before the route was written.
    fs::write(w.route_file(), disabled)?;
    w.enable(&["--default-pack", "--default-compress", "zstd"])?;
    w.restore()?;
    w.sync()?;
    w.restore()?;
    let changed: Value = serde_json::from_slice(&fs::read(w.route_file())?)?;
    assert_eq!(changed["expected_policy_revision"], w.stored()?.0["policy"]["revision"]);

    // Older versions removed the identity of the packs when disabling.
    fs::remove_file(w.route_file())?;
    w.refuses(w.enable(&["--default-pack"]), "its identity is no longer stored");
    Ok(())
}

/// Content, length and time of every file below the state folder. The shared
/// memory of a live database also holds the marks of its readers, and a lock
/// file cannot be read on Windows.
fn state_files(dir: &Path, out: &mut BTreeMap<PathBuf, Option<(u64, std::time::SystemTime, Option<Vec<u8>>)>>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            state_files(&path, out)?;
            out.insert(path, None);
        } else if path.to_string_lossy().ends_with("-shm") {
            out.insert(path, None);
        } else {
            let m = fs::metadata(&path)?;
            let content = fs::read(&path).ok();
            out.insert(path, Some((m.len(), m.modified()?, content)));
        }
    }
    Ok(())
}

#[test]
fn r2_3_status_next_to_a_running_sync_changes_nothing() -> Result<()> {
    struct Running(std::process::Child);
    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let w = PackedWorkspace::new()?;
    let (root, state, storage) = (w.path("root"), w.path("state"), w.path("storage.json"));
    let args = ["direct", "--root", root.to_str().unwrap(), "--state", state.to_str().unwrap(), "--storage", storage.to_str().unwrap()];
    let mut sync = Running(registered_cli(env!("CARGO_BIN_EXE_cloudsync"), &w.path("app"), &args)
        .envs([("R23_PACKED_AK", "ak"), ("R23_PACKED_SK", "sk"), ("R23_PACKED_KEY", "packed master key")])
        .stdout(std::process::Stdio::null())
        .spawn()?);
    let status = || parse_json_from_stdout(&w.run("direct-s3-route", &["status"])?);

    // While files are being uploaded.
    for i in 0..40 {
        write_file_checked(&root, &format!("d{i:02}/a.txt"), format!("a{i}").as_bytes())?;
        write_file_checked(&root, &format!("d{i:02}/b.txt"), format!("b{i}").as_bytes())?;
    }
    let (start, mut seen) = (std::time::Instant::now(), BTreeSet::new());
    loop {
        match status() {
            Ok(s) if s["committed_count"].as_u64() == Some(82) => break,
            Ok(s) => seen.insert(format!("{} committed, hold {}", s["committed_count"], s["unresolved_hold"])),
            Err(e) => seen.insert(format!("{e:#}")),
        };
        ensure!(sync.0.try_wait()?.is_none(), "the sync stopped: {seen:?}");
        ensure!(start.elapsed().as_secs() < 90, "the upload did not finish: {seen:?}");
    }
    eprintln!("status during the upload: {seen:?}");

    // While the sync waits for changes. It may still write something itself, so
    // one undisturbed comparison is enough.
    let files = || -> Result<_> {
        let mut out = BTreeMap::new();
        state_files(&state, &mut out)?;
        Ok(out)
    };
    let mut changed = Vec::new();
    for _ in 0..10 {
        std::thread::sleep(std::time::Duration::from_millis(500));
        let Ok(before) = files() else { continue };
        status()?;
        let after = files()?;
        ensure!(sync.0.try_wait()?.is_none(), "the sync stopped");
        if before == after {
            drop(sync);
            return w.restore();
        }
        changed = before.keys().chain(after.keys()).filter(|p| before.get(*p) != after.get(*p)).cloned().collect();
    }
    panic!("status changed the state folder: {changed:?}")
}
