//! Direct Backend Independent Data Pack & Post-Transform Split Publication,
//! Raw S3 Conditional Transport Gates, 4-Boundary Durable Recovery, Cold 206
//! Range Decoding, and Live Multi-Backend Capability Qualification Matrix (P6).
//!
//! Invariants:
//! - Domain isolation:
//!   * Data Pack keys live exclusively under `data-pack/{binding_id}/{repo_id}/...`
//!   * Split V4 keys live exclusively under `data-split/{binding_id}/{repo_id}/...`
//!   * Never touches `preview/...` (P5/S3 preview domain) or `files/...` (ordinary Raw sync).
//! - Capability-gated enablement:
//!   * S3 requires live conditional wire qualification (`If-None-Match: *`, `If-Match`,
//!     strong quoted `ETag`, `206 Partial Content` + exact `Content-Range` + `412` rejection).
//!   * Direct WebDAV and Direct SFTP remain explicitly disabled for Pack/Split,
//!     preserving existing ordinary sync behavior with zero implicit Raw fallback.
//!   * Direct FTP/FTPS remain untested and explicitly disabled.
//! - Zero blind replay:
//!   * Every conditional PUT/GET uses a one-shot non-retrying HTTP transport gate.
//!   * Faults across `PackBody`/`PartBody`, `Manifest`, `Head`, and `Baseline`
//!     persist durable local intent/receipts; reopen performs read-only remote
//!     verification without replaying uncertain writes or falling back to Raw.

use super::s3_data_pack_scope::{
    self, Condition, Head, HistoricalSeal, Owner as DataPackScopeOwner, RangePlan, Scope, Selected,
};
use super::Store;
use cloudsync_formats::s3_data_pack_head::{s3_preview_strong_etag, S3_PREVIEW_MANIFEST_MAX, S3_PREVIEW_PACK_MAX};
use cloudsync_base::allow_roots::Binding;
use cloudsync_base::storage_config::ConnectionSecurity;
use cloudsync_formats::immutable_pack::{
    self, Domain, Entry, Format, GroupMode, Manifest, PackBuilder, PackInfo, Placement, RecordCodec,
};
use cloudsync_base::model::valid_path;
use cloudsync_formats::pack_maintenance::{self, PackUse};
use cloudsync_formats::repository_key_codec::pack_binding;
use anyhow::{bail, ensure, Context, Result};
use axum::http::{self, header};
use futures_util::StreamExt;
use opendal::raw::oio::ReadStream;
use opendal::{
    Buffer, ErrorKind, HttpBody, HttpTransport, HttpTransporter, OperationContext, Operator,
};
use opendal_http_transport_reqwest::ReqwestTransport;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex, OnceLock};
use std::time::Duration;

#[cfg(windows)]
use cloudsync_formats::large_file_streaming_chunk::{
    self, CombinedTransformSpec, ContentKeyMaterial, ExportOutcome, FaultInjection, ImportReceipt,
    LargeChunkManifestCodecV4, LargeChunkManifestV4, LargeScaleLimits, LargeSplitMode,
    PhysicalMemberRecord, PhysicalMemberRole, WireSplitOutcome,
};

pub use cloudsync_engine::direct_s3_route_config::{DirectBackendMatrixRow, DirectPackSplitSupport, PackCapacityHold, S3ConditionalProbeEvidence};
#[path="direct_s3_member_upload.rs"]
mod member_upload;
#[path="direct_s3_prune.rs"]
mod prune;
pub use prune::PackPruneReport;
pub(crate) use prune::{confirmed_time, PruneScope};

const HEAD_POINTER_MAX_BYTES: u64 = 65_536;
const SPLIT_ENVELOPE_MAX_BYTES: u64 = 16 * 1024 * 1024 + 65_536;
const SPLIT_PART_MAX_BYTES: u64 = 64 * 1024 * 1024;
const SPLIT_STREAM_RANGE_CHUNK_BYTES: u64 = 1024 * 1024;

fn read_staged_payload(path: &Path, expected: u64) -> Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    ensure!(file.metadata()?.len() == expected, "staged object changed before read");
    let limit = expected.checked_add(1).context("staged object length overflow")?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(usize::try_from(limit)?)?;
    cloudsync_transfer_io::file::Reader::new(&file, 0)?.take(limit).read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn hash_bytes(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

fn valid_hex64(s: &str) -> bool {
    s3_data_pack_scope::digest(s)
}

fn random_hex32() -> Result<String> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("random id failed: {e}"))?;
    b[0] |= 1;
    Ok(b.iter().map(|v| format!("{v:02x}")).collect())
}

fn write_json_atomic_once<T: Serialize>(path: &Path, value: &T) -> Result<String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(value)?;
    let digest = hash_bytes(&bytes);
    // A kill must never leave a partial journal file under its final name:
    // nothing could then prove what the interrupted publication had done.
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().context("journal parent")?)?;
    tmp.write_all(&bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(path).map_err(|e| e.error)?;
    Ok(digest)
}

fn write_json_atomic_replace<T: Serialize>(path: &Path, value: &T) -> Result<String> {
    let parent = path
        .parent()
        .context("atomic json replace requires parent directory")?;
    fs::create_dir_all(parent)?;
    let bytes = serde_json::to_vec_pretty(value)?;
    let digest = hash_bytes(&bytes);
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(&bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)
        .map_err(|e| anyhow::anyhow!("atomic json persist {}: {}", path.display(), e.error))?;
    Ok(digest)
}

fn read_json_bounded<T: for<'de> Deserialize<'de>>(path: &Path, max_bytes: u64) -> Result<(T, String)> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.is_file() && !meta.file_type().is_symlink() && meta.len() > 0 && meta.len() <= max_bytes,
        "journal file out of bounds: {}",
        path.display()
    );
    let bytes = fs::read(path)?;
    ensure!(bytes.len() as u64 == meta.len(), "journal file changed during read");
    let digest = hash_bytes(&bytes);
    let parsed = serde_json::from_slice(&bytes)?;
    Ok((parsed, digest))
}

fn transport_err(msg: &'static str) -> opendal::Error {
    opendal::Error::new(ErrorKind::Unexpected, msg).set_permanent()
}

fn unique_header<'a>(
    headers: &'a http::HeaderMap,
    name: http::HeaderName,
) -> opendal::Result<Option<&'a str>> {
    let all = headers.get_all(name);
    let mut it = all.iter();
    let first = it
        .next()
        .map(|v| v.to_str())
        .transpose()
        .map_err(|_| transport_err("invalid HTTP header encoding"))?;
    if it.next().is_some() {
        return Err(transport_err("duplicate HTTP header refused"));
    }
    Ok(first)
}

fn build_no_retry_http_client(security:ConnectionSecurity) -> Result<reqwest013::Client> {
    Ok(super::storage_http_builder(security).no_proxy()
        .pool_max_idle_per_host(16)
        .pool_idle_timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .http1_only()
        .build()?)
}

const ACTIVE_QUALIFICATION_OWNER_KEY: &str = ".cloudsync-direct/processor-v1/owner";

fn active_qualification_probe_key(key: &str) -> bool {
    key.strip_prefix(".cloudsync-direct/processor-v1/probe/")
        .and_then(|rest| rest.strip_suffix("/object"))
        .is_some_and(|nonce| {
            nonce.len() == 32
                && nonce
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

fn shared_no_retry_http_client(security:ConnectionSecurity) -> Result<reqwest013::Client> {
    // Strict request scope always forbids redirects, and only a TLS-verified
    // pool is process-wide. Never cache an opt-in bypass globally.
    if security.ignore_tls_certificate_errors{return build_no_retry_http_client(security)}
    static CLIENT: OnceLock<reqwest013::Client> = OnceLock::new();
    if let Some(c) = CLIENT.get() {
        return Ok(c.clone());
    }
    let built = build_no_retry_http_client(security)?;
    Ok(CLIENT.get_or_init(|| built).clone())
}

fn buffer_into_vec(buf: Buffer) -> Vec<u8> {
    let bytes = buf.to_bytes();
    drop(buf);
    Vec::from(bytes)
}

fn verify_dedicated_s3_request_target(
    op: &Operator,
    relative_key: &str,
    uri: &http::Uri,
    active_qualification: bool,
) -> bool {
    if relative_key.is_empty()
        || relative_key.starts_with('/')
        || relative_key.contains("//")
        || relative_key.contains('\\')
        || relative_key.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return false;
    }
    let admitted = if active_qualification {
        relative_key == ACTIVE_QUALIFICATION_OWNER_KEY
            || active_qualification_probe_key(relative_key)
    } else {
        relative_key.starts_with("data-pack/")
            || relative_key.starts_with("data-split/")
            || relative_key.starts_with(".cloudsync-direct/pack-split-probe/")
    };
    if !admitted {
        return false;
    }
    let Some(scheme) = uri.scheme_str() else {
        return false;
    };
    let Some(host) = uri.host() else {
        return false;
    };
    let scheme_ok = scheme == "https"
        || (scheme == "http" && (host == "127.0.0.1" || host == "localhost") && uri.port_u16().is_some());
    if !scheme_ok {
        return false;
    }
    let info = op.info();
    let bucket = info.name();
    let root = info.root();
    if bucket.is_empty() || !root.starts_with('/') || !root.ends_with('/') {
        return false;
    }
    let raw_path = uri.path();
    let decoded_path = percent_encoding::percent_decode_str(raw_path).decode_utf8_lossy();
    let want_path_style = format!("/{bucket}{root}{relative_key}");
    let want_vhost_style = format!("{root}{relative_key}");
    if active_qualification {
        return scheme == "http" && host == "127.0.0.1"
            && uri.port_u16().is_some() && uri.query().is_none()
            && decoded_path == want_path_style;
    }
    decoded_path == want_path_style
        || (host.starts_with(&format!("{bucket}.")) && decoded_path == want_vhost_style)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConditionalPutOutcome {
    Committed { status: u16, etag: String },
    PreconditionFailed { status: u16 },
}

/// The storage provably did not carry out a conditional PUT: the request was
/// never sent, or answered with a refusal. Every other error is an unknown result.
#[derive(Debug)]
pub(crate) struct PutNotApplied(String);

impl std::fmt::Display for PutNotApplied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for PutNotApplied {}

/// A proxy answers 408 and 499 without knowing what the storage did.
fn refuses_put(status: u16) -> bool {
    matches!(status, 400..=498) && status != 408
}

#[derive(Clone)]
struct PutWireObservation {
    status: u16,
    etag: Option<String>,
}

struct OneShotConditionalPutGate<T: HttpTransport> {
    inner: T,
    op_meta: Operator,
    relative_key: String,
    active_qualification: bool,
    condition: Condition,
    expected_len: u64,
    expected_digest: String,
    attempts: Arc<AtomicUsize>,
    sent: Arc<AtomicUsize>,
    observed: Arc<Mutex<Option<PutWireObservation>>>,
}

impl<T: HttpTransport> HttpTransport for OneShotConditionalPutGate<T> {
    async fn fetch(&self, req: http::Request<Buffer>) -> opendal::Result<http::Response<HttpBody>> {
        if req.extensions().get::<opendal::HttpRedirect>().is_some(){return Err(transport_err("cached S3 redirect target refused"))}
        if self.attempts.fetch_add(1, Ordering::SeqCst) != 0 {
            return Err(transport_err("S3 conditional PUT retry refused"));
        }
        if req.method() != http::Method::PUT
            || !verify_dedicated_s3_request_target(&self.op_meta, &self.relative_key, req.uri(), self.active_qualification)
        {
            return Err(transport_err("S3 conditional PUT target or method mismatch"));
        }
        let h = req.headers();
        if unique_header(h, header::PROXY_AUTHORIZATION)?.is_some()
            || unique_header(h, header::AUTHORIZATION)?
                .is_none_or(|v| !v.starts_with("AWS4-HMAC-SHA256 "))
        {
            return Err(transport_err("S3 conditional PUT missing SigV4 authorization"));
        }
        match &self.condition {
            Condition::IfNoneMatchStar => {
                if unique_header(h, header::IF_NONE_MATCH)? != Some("*")
                    || unique_header(h, header::IF_MATCH)?.is_some()
                {
                    return Err(transport_err("S3 conditional create missing If-None-Match: *"));
                }
            }
            Condition::IfMatch(tag) => {
                if unique_header(h, header::IF_MATCH)? != Some(tag.as_str())
                    || unique_header(h, header::IF_NONE_MATCH)?.is_some()
                {
                    return Err(transport_err("S3 conditional update missing exact If-Match"));
                }
            }
        }
        if req.body().len() as u64 != self.expected_len {
            return Err(transport_err("S3 conditional PUT body length mismatch"));
        }
        let mut body_hasher = blake3::Hasher::new();
        for chunk in req.body().clone() {
            body_hasher.update(&chunk);
        }
        if body_hasher.finalize().to_hex().as_str() != self.expected_digest {
            return Err(transport_err("S3 conditional PUT body digest mismatch"));
        }
        self.sent.fetch_add(1, Ordering::SeqCst);
        let resp = self
            .inner
            .fetch(req)
            .await
            .map_err(|e| {
                // Without a connection the request never left this computer.
                if std::error::Error::source(&e).and_then(|s| s.downcast_ref::<reqwest013::Error>()).is_some_and(|e| e.is_connect()) {
                    self.sent.fetch_sub(1, Ordering::SeqCst);
                    return transport_err("no connection to the storage");
                }
                transport_err("S3 conditional PUT transport failed")
            })?;
        let status = resp.status().as_u16();
        let etag = unique_header(resp.headers(), header::ETAG)?.map(str::to_owned);
        if matches!(status, 200 | 201) {
            let Some(ref tag) = etag else {
                return Err(transport_err("S3 conditional PUT 2xx missing ETag"));
            };
            if !s3_preview_strong_etag(tag) {
                return Err(transport_err("S3 conditional PUT returned weak or malformed ETag"));
            }
        }
        *self.observed.lock().unwrap() = Some(PutWireObservation { status, etag });
        Ok(resp)
    }
}

pub(crate) fn s3_conditional_put_once(
    op: &Operator,
    security:ConnectionSecurity,
    runtime: &tokio::runtime::Runtime,
    relative_key: &str,
    body: &[u8],
    condition: &Condition,
) -> Result<ConditionalPutOutcome> {
    s3_conditional_put_owned_once_scoped(op, security, runtime, relative_key, body.to_vec(), None, condition, false)
}

pub(crate) fn s3_active_qualification_put_once(
    op: &Operator,
    security:ConnectionSecurity,
    runtime: &tokio::runtime::Runtime,
    relative_key: &str,
    body: &[u8],
    condition: &Condition,
) -> Result<ConditionalPutOutcome> {
    ensure!(
        active_qualification_probe_key(relative_key)
            || (relative_key == ACTIVE_QUALIFICATION_OWNER_KEY
                && matches!(condition, Condition::IfNoneMatchStar)),
        "active qualification PUT key/condition refused"
    );
    s3_conditional_put_owned_once_scoped(op, security, runtime, relative_key, body.to_vec(), None, condition, true)
}

fn s3_conditional_put_owned_once(
    op: &Operator,
    security:ConnectionSecurity,
    runtime: &tokio::runtime::Runtime,
    relative_key: &str,
    payload: Vec<u8>,
    precomputed_digest: Option<String>,
    condition: &Condition,
) -> Result<ConditionalPutOutcome> {
    s3_conditional_put_owned_once_scoped(op, security, runtime, relative_key, payload, precomputed_digest, condition, false)
}

fn s3_conditional_put_owned_once_scoped(
    op: &Operator,
    security:ConnectionSecurity,
    runtime: &tokio::runtime::Runtime,
    relative_key: &str,
    payload: Vec<u8>,
    precomputed_digest: Option<String>,
    condition: &Condition,
    active_qualification: bool,
) -> Result<ConditionalPutOutcome> {
    s3_conditional_put_buffer_once_scoped(op,security,runtime,relative_key,Buffer::from(payload),precomputed_digest,condition,active_qualification)
}

fn s3_conditional_put_buffer_once_scoped(op:&Operator,security:ConnectionSecurity,runtime:&tokio::runtime::Runtime,relative_key:&str,
    payload:Buffer,precomputed_digest:Option<String>,condition:&Condition,active_qualification:bool)->Result<ConditionalPutOutcome>{
    let info = op.info();
    let cap = info.capability();
    ensure!(
        info.scheme() == "s3"
            && cap.write
            && match condition {
                Condition::IfNoneMatchStar => cap.write_with_if_not_exists,
                Condition::IfMatch(tag) => cap.write_with_if_match && s3_preview_strong_etag(tag),
            },
        "S3 native conditional write capability unavailable"
    );
    let expected_len = payload.len() as u64;
    let expected_digest=precomputed_digest.unwrap_or_else(||{
        let mut h=blake3::Hasher::new();for chunk in payload.clone(){h.update(&chunk);}h.finalize().to_hex().to_string()
    });
    let attempts = Arc::new(AtomicUsize::new(0));
    let sent = Arc::new(AtomicUsize::new(0));
    let observed = Arc::new(Mutex::new(None));
    let gate = OneShotConditionalPutGate {
        inner: ReqwestTransport::new(shared_no_retry_http_client(security)?),
        op_meta: op.clone(),
        relative_key: relative_key.to_owned(),
        active_qualification,
        condition: condition.clone(),
        expected_len,
        expected_digest,
        attempts: attempts.clone(),
        sent: sent.clone(),
        observed: observed.clone(),
    };
    let isolated = op
        .clone()
        .with_context(OperationContext::new().with_http_transport(HttpTransporter::new(gate)));
    let res = cloudsync_transfer_io::wait_on(&runtime, async {
        match condition {
            Condition::IfNoneMatchStar => isolated.write_with(relative_key, payload).if_not_exists(true).await,
            Condition::IfMatch(tag) => isolated.write_with(relative_key, payload).if_match(tag).await,
        }
    });
    let obs = observed.lock().unwrap().clone();
    if sent.load(Ordering::SeqCst) == 0 {
        return Err(PutNotApplied(format!("S3 conditional PUT was not sent: {:?}", res.err())).into());
    }
    ensure!(
        attempts.load(Ordering::SeqCst) == 1 && sent.load(Ordering::SeqCst) == 1,
        "S3 conditional PUT dispatch count invalid (HTTP {:?})", obs.map(|o| o.status)
    );
    match (res, obs) {
        (Ok(_), Some(PutWireObservation { status, etag: Some(tag) }))
            if matches!(status, 200 | 201) && s3_preview_strong_etag(&tag) =>
        {
            Ok(ConditionalPutOutcome::Committed { status, etag: tag })
        }
        (Err(e), Some(PutWireObservation { status, .. }))
            if e.kind() == ErrorKind::ConditionNotMatch || matches!(status, 409 | 412) =>
        {
            Ok(ConditionalPutOutcome::PreconditionFailed { status })
        }
        (Err(e), Some(PutWireObservation { status, .. })) if refuses_put(status) => {
            Err(PutNotApplied(format!("S3 conditional PUT refused with HTTP {status}: {e}")).into())
        }
        (Err(e), None) => Err(anyhow::anyhow!("S3 conditional PUT transport lost before response: {e}")),
        (Err(e), Some(PutWireObservation { status, .. })) => Err(anyhow::anyhow!(
            "S3 conditional PUT failed with HTTP {status}: {e}"
        )),
        (Ok(_), _) => bail!("S3 conditional PUT succeeded without verified strong ETag receipt"),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConditionalReadError {
    PreconditionFailed412,
    IntegrityOrTransport(String),
}

impl std::fmt::Display for ConditionalReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PreconditionFailed412 => f.write_str("S3 conditional GET 412 Precondition Failed"),
            Self::IntegrityOrTransport(s) => f.write_str(s),
        }
    }
}
impl std::error::Error for ConditionalReadError {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedRangeWireReceipt {
    pub http_status: u16,
    pub etag: String,
    pub range_header: String,
    pub content_range_header: String,
    pub bytes_len: u64,
    pub blake3_digest: String,
}

enum ExpectedGetShape {
    Full {
        max_len: u64,
        expected_len: Option<u64>,
        expected_digest: Option<String>,
    },
    Range206 {
        range_header: String,
        content_range_header: String,
        expected_len: u64,
        expected_digest: Option<String>,
    },
}

struct OneShotConditionalGetGate<T: HttpTransport> {
    inner: T,
    op_meta: Operator,
    relative_key: String,
    active_qualification: bool,
    if_match: String,
    shape: ExpectedGetShape,
    verify_only: bool,
    owner_fence: Option<Arc<dyn Fn() -> Result<()> + Send + Sync>>,
    attempts: Arc<AtomicUsize>,
    sent: Arc<AtomicUsize>,
    observed_status: Arc<AtomicUsize>,
    observed_digest: Arc<Mutex<Option<String>>>,
}

impl<T: HttpTransport> HttpTransport for OneShotConditionalGetGate<T> {
    async fn fetch(&self, req: http::Request<Buffer>) -> opendal::Result<http::Response<HttpBody>> {
        if req.extensions().get::<opendal::HttpRedirect>().is_some(){return Err(transport_err("cached S3 redirect target refused"))}
        if self.attempts.fetch_add(1, Ordering::SeqCst) != 0 {
            return Err(transport_err("S3 conditional GET retry refused"));
        }
        if let Some(fence) = &self.owner_fence {
            fence().map_err(|_| transport_err("S3 Data owner changed before GET"))?;
        }
        if req.method() != http::Method::GET
            || !req.body().is_empty()
            || !verify_dedicated_s3_request_target(&self.op_meta, &self.relative_key, req.uri(), self.active_qualification)
        {
            return Err(transport_err("S3 conditional GET target or method mismatch"));
        }
        let h = req.headers();
        if unique_header(h, header::IF_MATCH)? != Some(self.if_match.as_str())
            || unique_header(h, header::IF_NONE_MATCH)?.is_some()
            || unique_header(h, header::IF_MODIFIED_SINCE)?.is_some()
            || unique_header(h, header::IF_UNMODIFIED_SINCE)?.is_some()
            || unique_header(h, header::PROXY_AUTHORIZATION)?.is_some()
            || unique_header(h, header::ACCEPT_ENCODING)?.is_some_and(|v| v != "identity")
            || unique_header(h, header::AUTHORIZATION)?
                .is_none_or(|v| !v.starts_with("AWS4-HMAC-SHA256 "))
        {
            return Err(transport_err("S3 conditional GET signed header shape mismatch"));
        }
        match &self.shape {
            ExpectedGetShape::Full { .. } => {
                if unique_header(h, header::RANGE)?.is_some() {
                    return Err(transport_err("S3 full conditional GET carried unexpected Range"));
                }
            }
            ExpectedGetShape::Range206 { range_header, .. } => {
                if unique_header(h, header::RANGE)? != Some(range_header.as_str()) {
                    return Err(transport_err("S3 range conditional GET Range header mismatch"));
                }
            }
        }
        if let Some(fence) = &self.owner_fence {
            fence().map_err(|_| transport_err("S3 Data owner changed before wire send"))?;
        }
        self.sent.fetch_add(1, Ordering::SeqCst);
        let response = self
            .inner
            .fetch(req)
            .await
            .map_err(|_| transport_err("S3 conditional GET transport failed"))?;
        let (parts, body) = response.into_parts();
        let status = parts.status.as_u16();
        self.observed_status.store(status as usize, Ordering::SeqCst);
        if status == 412 {
            return Ok(http::Response::from_parts(parts, body));
        }
        let rh = &parts.headers;
        if unique_header(rh, header::ETAG)? != Some(self.if_match.as_str())
            || unique_header(rh, header::CONTENT_ENCODING)?.is_some_and(|v| v != "identity")
        {
            return Err(transport_err("S3 conditional GET response ETag mismatch or weak ETag"));
        }
        let (cap_len, exact_len, want_digest, parsed_cl) = match &self.shape {
            ExpectedGetShape::Full {
                max_len,
                expected_len,
                expected_digest,
            } => {
                if status != 200 || unique_header(rh, header::CONTENT_RANGE)?.is_some() {
                    return Err(transport_err("S3 conditional full GET status/Content-Range invalid"));
                }
                let parsed_cl = if let Some(cl) = unique_header(rh, header::CONTENT_LENGTH)? {
                    let parsed = cl
                        .parse::<u64>()
                        .map_err(|_| transport_err("invalid Content-Length"))?;
                    if parsed > *max_len || expected_len.is_some_and(|w| parsed != w) {
                        return Err(transport_err("S3 conditional full GET Content-Length mismatch"));
                    }
                    Some(parsed)
                } else {
                    None
                };
                (*max_len, *expected_len, expected_digest.as_deref(), parsed_cl)
            }
            ExpectedGetShape::Range206 {
                content_range_header,
                expected_len,
                expected_digest,
                ..
            } => {
                if status != 206 {
                    return Err(transport_err("S3 conditional range GET did not return 206 Partial Content"));
                }
                if unique_header(rh, header::CONTENT_RANGE)? != Some(content_range_header.as_str()) {
                    return Err(transport_err("S3 conditional range GET Content-Range mismatch"));
                }
                if let Some(cl) = unique_header(rh, header::CONTENT_LENGTH)? {
                    if cl.parse::<u64>().ok() != Some(*expected_len) {
                        return Err(transport_err("S3 conditional range GET Content-Length mismatch"));
                    }
                }
                (
                    *expected_len,
                    Some(*expected_len),
                    expected_digest.as_deref(),
                    Some(*expected_len),
                )
            }
        };

        if let Some(fence) = &self.owner_fence {
            fence().map_err(|_| transport_err("S3 Data owner changed after headers"))?;
        }
        let mut body = body.map_inner(|stream| {
            Box::new(stream.filter(|v| {
                futures_util::future::ready(v.as_ref().map_or(true, |b| !b.is_empty()))
            }))
        });
        let initial_cap = if self.verify_only {
            0
        } else {
            exact_len.or(parsed_cl).unwrap_or(0).min(cap_len) as usize
        };
        let mut out = Vec::with_capacity(initial_cap);
        let mut total_read = 0u64;
        let mut hasher = blake3::Hasher::new();
        loop {
            let chunk_buf = body
                .read()
                .await
                .map_err(|_| transport_err("S3 conditional GET body truncated or disconnected"))?;
            if chunk_buf.is_empty() {
                break;
            }
            total_read = total_read
                .checked_add(chunk_buf.len() as u64)
                .ok_or_else(|| transport_err("S3 conditional GET body exceeded declared bound"))?;
            if total_read > cap_len {
                return Err(transport_err("S3 conditional GET body exceeded declared bound"));
            }
            for slice in chunk_buf {
                hasher.update(&slice);
                if !self.verify_only {
                    out.extend_from_slice(&slice);
                }
            }
        }
        if let Some(want_len) = exact_len {
            if total_read != want_len {
                return Err(transport_err("S3 conditional GET body truncated before expected length"));
            }
        }
        let got_digest = hasher.finalize().to_hex().to_string();
        if let Some(want_d) = want_digest {
            if got_digest != want_d {
                return Err(transport_err("S3 conditional GET body BLAKE3 digest mismatch"));
            }
        }
        *self.observed_digest.lock().unwrap() = Some(got_digest);
        if let Some(fence) = &self.owner_fence {
            fence().map_err(|_| transport_err("S3 Data owner changed after body verification"))?;
        }
        if self.verify_only {
            let mut parts = parts;
            parts
                .headers
                .insert(header::CONTENT_LENGTH, header::HeaderValue::from_static("0"));
            let stream = futures_util::stream::empty();
            return Ok(http::Response::from_parts(parts, HttpBody::new(stream, Some(0))));
        }
        let len = out.len() as u64;
        let stream = futures_util::stream::iter(vec![Ok(Buffer::from(out))]);
        Ok(http::Response::from_parts(parts, HttpBody::new(stream, Some(len))))
    }
}

pub(crate) fn s3_conditional_get_full_once(
    op: &Operator,
    security:ConnectionSecurity,
    runtime: &tokio::runtime::Runtime,
    relative_key: &str,
    if_match: &str,
    max_len: u64,
    expected_len: Option<u64>,
    expected_digest: Option<&str>,
) -> std::result::Result<Vec<u8>, ConditionalReadError> {
    s3_conditional_get_full_once_scoped(op, security, runtime, relative_key, if_match, max_len, expected_len, expected_digest, false)
}

pub(crate) fn s3_active_qualification_get_full_once(
    op: &Operator,
    security:ConnectionSecurity,
    runtime: &tokio::runtime::Runtime,
    relative_key: &str,
    if_match: &str,
    max_len: u64,
    expected_len: Option<u64>,
    expected_digest: Option<&str>,
) -> std::result::Result<Vec<u8>, ConditionalReadError> {
    if relative_key != ACTIVE_QUALIFICATION_OWNER_KEY && !active_qualification_probe_key(relative_key) {
        return Err(ConditionalReadError::IntegrityOrTransport("active qualification full GET key refused".into()));
    }
    s3_conditional_get_full_once_scoped(op, security, runtime, relative_key, if_match, max_len, expected_len, expected_digest, true)
}

fn s3_conditional_get_full_once_scoped(
    op: &Operator,
    security:ConnectionSecurity,
    runtime: &tokio::runtime::Runtime,
    relative_key: &str,
    if_match: &str,
    max_len: u64,
    expected_len: Option<u64>,
    expected_digest: Option<&str>,
    active_qualification: bool,
) -> std::result::Result<Vec<u8>, ConditionalReadError> {
    if !s3_preview_strong_etag(if_match) {
        return Err(ConditionalReadError::IntegrityOrTransport(
            "strong quoted ETag required for conditional GET".into(),
        ));
    }
    let client = shared_no_retry_http_client(security)
        .map_err(|e| ConditionalReadError::IntegrityOrTransport(e.to_string()))?;
    let attempts = Arc::new(AtomicUsize::new(0));
    let sent = Arc::new(AtomicUsize::new(0));
    let observed_status = Arc::new(AtomicUsize::new(0));
    let observed_digest = Arc::new(Mutex::new(None));
    let gate = OneShotConditionalGetGate {
        inner: ReqwestTransport::new(client),
        op_meta: op.clone(),
        relative_key: relative_key.to_owned(),
        active_qualification,
        if_match: if_match.to_owned(),
        shape: ExpectedGetShape::Full {
            max_len,
            expected_len,
            expected_digest: expected_digest.map(str::to_owned),
        },
        verify_only: false,
        owner_fence: None,
        attempts: attempts.clone(),
        sent: sent.clone(),
        observed_status: observed_status.clone(),
        observed_digest: observed_digest.clone(),
    };
    let isolated = op
        .clone()
        .with_context(OperationContext::new().with_http_transport(HttpTransporter::new(gate)));
    let res = cloudsync_transfer_io::wait_on(&runtime, async { isolated.read_with(relative_key).if_match(if_match).await });
    match res {
        Ok(buf) => {
            if attempts.load(Ordering::SeqCst) != 1 || sent.load(Ordering::SeqCst) != 1 {
                return Err(ConditionalReadError::IntegrityOrTransport(
                    "unexpected GET dispatch count".into(),
                ));
            }
            let bytes = buffer_into_vec(buf);
            if let Some(w) = expected_len {
                if bytes.len() as u64 != w {
                    return Err(ConditionalReadError::IntegrityOrTransport(
                        "conditional full GET length mismatch".into(),
                    ));
                }
            }
            if let Some(d) = expected_digest {
                let got = observed_digest
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or_else(|| hash_bytes(&bytes));
                if got != d {
                    return Err(ConditionalReadError::IntegrityOrTransport(
                        "conditional full GET digest mismatch".into(),
                    ));
                }
            }
            Ok(bytes)
        }
        Err(e)
            if e.kind() == ErrorKind::ConditionNotMatch
                || observed_status.load(Ordering::SeqCst) == 412 =>
        {
            Err(ConditionalReadError::PreconditionFailed412)
        }
        Err(e) => Err(ConditionalReadError::IntegrityOrTransport(e.to_string())),
    }
}

/// Stream-verify an S3 object's exact byte length and BLAKE3 digest in O(1) memory
/// without retaining the full payload buffer.
fn s3_conditional_verify_full_once(
    op: &Operator,
    security:ConnectionSecurity,
    runtime: &tokio::runtime::Runtime,
    relative_key: &str,
    if_match: &str,
    max_len: u64,
    expected_len: u64,
    expected_digest: &str,
) -> std::result::Result<(), ConditionalReadError> {
    if !s3_preview_strong_etag(if_match) {
        return Err(ConditionalReadError::IntegrityOrTransport(
            "strong quoted ETag required for conditional GET verify".into(),
        ));
    }
    let client = shared_no_retry_http_client(security)
        .map_err(|e| ConditionalReadError::IntegrityOrTransport(e.to_string()))?;
    let attempts = Arc::new(AtomicUsize::new(0));
    let sent = Arc::new(AtomicUsize::new(0));
    let observed_status = Arc::new(AtomicUsize::new(0));
    let observed_digest = Arc::new(Mutex::new(None));
    let gate = OneShotConditionalGetGate {
        inner: ReqwestTransport::new(client),
        op_meta: op.clone(),
        relative_key: relative_key.to_owned(),
        active_qualification: false,
        if_match: if_match.to_owned(),
        shape: ExpectedGetShape::Full {
            max_len,
            expected_len: Some(expected_len),
            expected_digest: Some(expected_digest.to_owned()),
        },
        verify_only: true,
        owner_fence: None,
        attempts: attempts.clone(),
        sent: sent.clone(),
        observed_status: observed_status.clone(),
        observed_digest: observed_digest.clone(),
    };
    let isolated = op
        .clone()
        .with_context(OperationContext::new().with_http_transport(HttpTransporter::new(gate)));
    let res = cloudsync_transfer_io::wait_on(&runtime, async { isolated.read_with(relative_key).if_match(if_match).await });
    match res {
        Ok(_) => {
            if attempts.load(Ordering::SeqCst) != 1 || sent.load(Ordering::SeqCst) != 1 {
                return Err(ConditionalReadError::IntegrityOrTransport(
                    "unexpected GET verify dispatch count".into(),
                ));
            }
            if observed_digest.lock().unwrap().as_deref() != Some(expected_digest) {
                return Err(ConditionalReadError::IntegrityOrTransport(
                    "conditional full GET verify digest mismatch".into(),
                ));
            }
            Ok(())
        }
        Err(e)
            if e.kind() == ErrorKind::ConditionNotMatch
                || observed_status.load(Ordering::SeqCst) == 412 =>
        {
            Err(ConditionalReadError::PreconditionFailed412)
        }
        Err(e) => Err(ConditionalReadError::IntegrityOrTransport(e.to_string())),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn s3_conditional_get_range_206_once(
    op: &Operator,
    security:ConnectionSecurity,
    runtime: &tokio::runtime::Runtime,
    relative_key: &str,
    if_match: &str,
    offset: u64,
    len: u64,
    total_object_len: u64,
    expected_digest: Option<&str>,
    owner_fence: Option<Arc<dyn Fn() -> Result<()> + Send + Sync>>,
) -> std::result::Result<(Vec<u8>, VerifiedRangeWireReceipt), ConditionalReadError> {
    s3_conditional_get_range_206_once_scoped(op, security, runtime, relative_key, if_match, offset, len, total_object_len, expected_digest, owner_fence, false)
}

pub(crate) fn s3_active_qualification_get_range_206_once(
    op: &Operator,
    security:ConnectionSecurity,
    runtime: &tokio::runtime::Runtime,
    relative_key: &str,
    if_match: &str,
    offset: u64,
    len: u64,
    total_object_len: u64,
    expected_digest: Option<&str>,
    owner_fence: Option<Arc<dyn Fn() -> Result<()> + Send + Sync>>,
) -> std::result::Result<(Vec<u8>, VerifiedRangeWireReceipt), ConditionalReadError> {
    if !active_qualification_probe_key(relative_key) || owner_fence.is_some() {
        return Err(ConditionalReadError::IntegrityOrTransport("active qualification range GET key/fence refused".into()));
    }
    s3_conditional_get_range_206_once_scoped(op, security, runtime, relative_key, if_match, offset, len, total_object_len, expected_digest, owner_fence, true)
}

fn s3_conditional_get_range_206_once_scoped(
    op: &Operator,
    security:ConnectionSecurity,
    runtime: &tokio::runtime::Runtime,
    relative_key: &str,
    if_match: &str,
    offset: u64,
    len: u64,
    total_object_len: u64,
    expected_digest: Option<&str>,
    owner_fence: Option<Arc<dyn Fn() -> Result<()> + Send + Sync>>,
    active_qualification: bool,
) -> std::result::Result<(Vec<u8>, VerifiedRangeWireReceipt), ConditionalReadError> {
    if !s3_preview_strong_etag(if_match) {
        return Err(ConditionalReadError::IntegrityOrTransport(
            "strong quoted ETag required for conditional 206 range GET".into(),
        ));
    }
    let Some(end_excl) = offset.checked_add(len) else {
        return Err(ConditionalReadError::IntegrityOrTransport(
            "range offset overflow".into(),
        ));
    };
    if len == 0 || end_excl > total_object_len {
        return Err(ConditionalReadError::IntegrityOrTransport(
            "range bounds exceed total object length".into(),
        ));
    }
    let range_header = format!("bytes={}-{}", offset, end_excl - 1);
    let content_range_header = format!("bytes {}-{}/{}", offset, end_excl - 1, total_object_len);
    let client = shared_no_retry_http_client(security)
        .map_err(|e| ConditionalReadError::IntegrityOrTransport(e.to_string()))?;
    let attempts = Arc::new(AtomicUsize::new(0));
    let sent = Arc::new(AtomicUsize::new(0));
    let observed_status = Arc::new(AtomicUsize::new(0));
    let observed_digest = Arc::new(Mutex::new(None));
    let gate = OneShotConditionalGetGate {
        inner: ReqwestTransport::new(client),
        op_meta: op.clone(),
        relative_key: relative_key.to_owned(),
        active_qualification,
        if_match: if_match.to_owned(),
        shape: ExpectedGetShape::Range206 {
            range_header: range_header.clone(),
            content_range_header: content_range_header.clone(),
            expected_len: len,
            expected_digest: expected_digest.map(str::to_owned),
        },
        verify_only: false,
        owner_fence,
        attempts: attempts.clone(),
        sent: sent.clone(),
        observed_status: observed_status.clone(),
        observed_digest: observed_digest.clone(),
    };
    let isolated = op
        .clone()
        .with_context(OperationContext::new().with_http_transport(HttpTransporter::new(gate)));
    let res = cloudsync_transfer_io::wait_on(&runtime, async {
        isolated
            .read_with(relative_key)
            .if_match(if_match)
            .range(offset..end_excl)
            .await
    });
    match res {
        Ok(buf) => {
            if attempts.load(Ordering::SeqCst) != 1
                || sent.load(Ordering::SeqCst) != 1
                || observed_status.load(Ordering::SeqCst) != 206
            {
                return Err(ConditionalReadError::IntegrityOrTransport(
                    "S3 range GET did not complete with single 206 Partial Content response".into(),
                ));
            }
            let bytes = buffer_into_vec(buf);
            if bytes.len() as u64 != len {
                return Err(ConditionalReadError::IntegrityOrTransport(
                    "S3 range GET returned wrong byte count".into(),
                ));
            }
            let digest = observed_digest
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| hash_bytes(&bytes));
            if let Some(want) = expected_digest {
                if digest != want {
                    return Err(ConditionalReadError::IntegrityOrTransport(
                        "S3 range GET BLAKE3 digest mismatch".into(),
                    ));
                }
            }
            Ok((
                bytes,
                VerifiedRangeWireReceipt {
                    http_status: 206,
                    etag: if_match.to_owned(),
                    range_header,
                    content_range_header,
                    bytes_len: len,
                    blake3_digest: digest,
                },
            ))
        }
        Err(e)
            if e.kind() == ErrorKind::ConditionNotMatch
                || observed_status.load(Ordering::SeqCst) == 412 =>
        {
            Err(ConditionalReadError::PreconditionFailed412)
        }
        Err(e) => Err(ConditionalReadError::IntegrityOrTransport(e.to_string())),
    }
}

/// Execute an authorized `s3_data_pack_scope::RangePlan` with strict pre/post owner
/// checks, `206 Partial Content`, unique strong `ETag`, `Content-Range`, and bounded digest.
pub fn execute_authorized_data_pack_range<O: DataPackScopeOwner + Send + Sync + 'static>(
    store: &Store,
    owner: Arc<O>,
    plan: &RangePlan,
) -> Result<(Vec<u8>, VerifiedRangeWireReceipt)> {
    let Store::Remote { op, runtime, .. } = store else {
        bail!("S3 Store required for Data pack range execution");
    };
    let expected_scope = plan.scope().clone();
    let expected_selected = plan.selected().clone();
    let op_for_fence = op.clone();
    let owner_for_fence = owner.clone();
    let fence: Arc<dyn Fn() -> Result<()> + Send + Sync> = Arc::new(move || {
        let cur = s3_data_pack_scope::current(&op_for_fence, owner_for_fence.as_ref())?;
        ensure!(
            cur == expected_scope
                && owner_for_fence.authorizes_selected(
                    &op_for_fence,
                    &expected_scope,
                    &expected_selected
                )?,
            "Data pack selected owner changed during range fetch"
        );
        Ok(())
    });
    fence()?;
    let (bytes, receipt) = s3_conditional_get_range_206_once(
        op,
        store.remote_http_security().context("S3 connection policy unavailable")?,
        runtime,
        plan.pack_key(),
        plan.if_match(),
        plan.selected().entry.offset,
        plan.length(),
        plan.selected().pack.len,
        Some(plan.stored_digest()),
        Some(fence.clone()),
    )
    .map_err(|e| anyhow::anyhow!("Data pack conditional range failed: {e}"))?;
    ensure!(
        receipt.range_header == plan.range()
            && receipt.content_range_header == plan.content_range()
            && receipt.etag == plan.if_match()
            && receipt.bytes_len == plan.length()
            && receipt.blake3_digest == plan.stored_digest(),
        "Data pack range wire receipt differed from RangePlan"
    );
    fence()?;
    Ok((bytes, receipt))
}





pub fn qualify_direct_pack_split_store(
    store: &Store,
    backend_label: &str,
) -> DirectBackendMatrixRow {
    match store {
        Store::Local(_) => DirectBackendMatrixRow {
            backend_label: backend_label.to_owned(),
            backend_scheme: "local".into(),
            remote_pack_enabled: false,
            remote_split_enabled: false,
            ordinary_sync_preserved: true,
            implicit_raw_fallback: false,
            support: DirectPackSplitSupport::SupportedLocalAtomicBaseline {
                note: "Local NTFS uses dedicated LocalManagedRepository atomic PackStore/V4 baseline; remote HTTP CAS adapter not needed".into(),
            },
        },
        Store::Sftp(_) => DirectBackendMatrixRow {
            backend_label: backend_label.to_owned(),
            backend_scheme: "sftp".into(),
            remote_pack_enabled: false,
            remote_split_enabled: false,
            ordinary_sync_preserved: true,
            implicit_raw_fallback: false,
            support: DirectPackSplitSupport::ExplicitlyUnsupported {
                reason: "SFTP v3/OpenSSH lacks HTTP strong-ETag If-None-Match/If-Match head CAS and conditional 206 Content-Range validators; kept explicitly disabled while preserving ordinary Direct SFTP sync".into(),
            },
        },
        Store::GoogleDrive(_) => DirectBackendMatrixRow {
            backend_label: backend_label.to_owned(),
            backend_scheme: "google-drive".into(),
            remote_pack_enabled: false,
            remote_split_enabled: false,
            ordinary_sync_preserved: true,
            implicit_raw_fallback: false,
            support: DirectPackSplitSupport::ExplicitlyUnsupported {
                reason: "Google Drive uses native item IDs and the Drive change feed".into(),
            },
        },
        Store::OneDrive(_) => DirectBackendMatrixRow {
            backend_label: backend_label.to_owned(),
            backend_scheme: "onedrive".into(),
            remote_pack_enabled: false,
            remote_split_enabled: false,
            ordinary_sync_preserved: true,
            implicit_raw_fallback: false,
            support: DirectPackSplitSupport::ExplicitlyUnsupported {
                reason: "OneDrive uses native Graph items and delta synchronization".into(),
            },
        },
        Store::Ftp(_) => DirectBackendMatrixRow {
            backend_label: backend_label.to_owned(),
            backend_scheme: "ftp_ftps".into(),
            remote_pack_enabled: false,
            remote_split_enabled: false,
            ordinary_sync_preserved: true,
            implicit_raw_fallback: false,
            support: DirectPackSplitSupport::UntestedExplicitlyDisabled {
                reason: "FTP/FTPS lacks conditional CAS semantics and is deferred/untested in this release baseline; kept explicitly disabled".into(),
            },
        },
        Store::Remote { op, runtime, connection_security,.. } => {
            let scheme = op.info().scheme().to_owned();
            if scheme == "webdav" {
                return DirectBackendMatrixRow {
                    backend_label: backend_label.to_owned(),
                    backend_scheme: "webdav".into(),
                    remote_pack_enabled: false,
                    remote_split_enabled: false,
                    ordinary_sync_preserved: true,
                    implicit_raw_fallback: false,
                    support: DirectPackSplitSupport::ExplicitlyUnsupported {
                        reason: "Direct WebDAV lacks verified universal atomic If-None-Match/strong-ETag If-Match head CAS and conditional 206 range semantics across WebDAV servers; kept explicitly disabled while preserving ordinary Direct WebDAV MOVE staging sync".into(),
                    },
                };
            }
            if scheme != "s3" {
                return DirectBackendMatrixRow {
                    backend_label: backend_label.to_owned(),
                    backend_scheme: scheme.clone(),
                    remote_pack_enabled: false,
                    remote_split_enabled: false,
                    ordinary_sync_preserved: true,
                    implicit_raw_fallback: false,
                    support: DirectPackSplitSupport::ExplicitlyUnsupported {
                        reason: format!("remote scheme '{scheme}' does not implement conditional S3 CAS"),
                    },
                };
            }
            match run_live_s3_pack_split_wire_probe(op,*connection_security,runtime) {
                Ok(evidence) => DirectBackendMatrixRow {
                    backend_label: backend_label.to_owned(),
                    backend_scheme: "s3".into(),
                    remote_pack_enabled: true,
                    remote_split_enabled: true,
                    ordinary_sync_preserved: true,
                    implicit_raw_fallback: false,
                    support: DirectPackSplitSupport::SupportedRemoteConditional { evidence },
                },
                Err(err) => DirectBackendMatrixRow {
                    backend_label: backend_label.to_owned(),
                    backend_scheme: "s3".into(),
                    remote_pack_enabled: false,
                    remote_split_enabled: false,
                    ordinary_sync_preserved: true,
                    implicit_raw_fallback: false,
                    support: DirectPackSplitSupport::ExplicitlyUnsupported {
                        reason: format!("S3 endpoint failed live conditional CAS/206 range qualification: {err}"),
                    },
                },
            }
        }
    }
}

pub fn qualify_untested_ftp_ftps_row(backend_label: &str) -> DirectBackendMatrixRow {
    DirectBackendMatrixRow {
        backend_label: backend_label.to_owned(),
        backend_scheme: "ftp_ftps".into(),
        remote_pack_enabled: false,
        remote_split_enabled: false,
        ordinary_sync_preserved: true,
        implicit_raw_fallback: false,
        support: DirectPackSplitSupport::UntestedExplicitlyDisabled {
            reason: "FTP/FTPS deferred per baseline acceptance scope; explicitly disabled in Direct Pack/Split".into(),
        },
    }
}

fn run_live_s3_pack_split_wire_probe(
    op: &Operator,
    security:ConnectionSecurity,
    runtime: &tokio::runtime::Runtime,
) -> Result<S3ConditionalProbeEvidence> {
    let info = op.info();
    ensure!(
        info.scheme() == "s3" && info.root().len() > 1,
        "Direct S3 Pack/Split requires a dedicated non-root S3 prefix (e.g. '/prefix/')"
    );
    let nonce = &random_hex32()?[..32];
    let key = format!(".cloudsync-direct/pack-split-probe/{nonce}/object");
    let body_v1 = b"cloudsync-p6-probe-gen1-0123456789abcdef";
    let body_v2 = b"cloudsync-p6-probe-gen2-FEDCBA9876543210-extra";
    let body_rival = b"cloudsync-p6-probe-rival-must-not-overwrite";

    let (create_status, etag_1) = match s3_conditional_put_once(
        op,
        security,
        runtime,
        &key,
        body_v1,
        &Condition::IfNoneMatchStar,
    )? {
        ConditionalPutOutcome::Committed { status, etag } => (status, etag),
        ConditionalPutOutcome::PreconditionFailed { status } => {
            bail!("fresh probe key unexpectedly rejected If-None-Match: * with HTTP {status}")
        }
    };

    let occupied_status = match s3_conditional_put_once(
        op,
        security,
        runtime,
        &key,
        body_rival,
        &Condition::IfNoneMatchStar,
    )? {
        ConditionalPutOutcome::PreconditionFailed { status } => status,
        ConditionalPutOutcome::Committed { .. } => {
            bail!("S3 service ignored If-None-Match: * and overwrote occupied probe key")
        }
    };
    let check_v1 = s3_conditional_get_full_once(
        op,
        security,
        runtime,
        &key,
        &etag_1,
        1024,
        Some(body_v1.len() as u64),
        Some(&hash_bytes(body_v1)),
    )
    .map_err(|e| anyhow::anyhow!("occupied create altered v1 object: {e}"))?;
    ensure!(check_v1 == body_v1, "v1 probe content mutated");

    let (update_status, etag_2) = match s3_conditional_put_once(
        op,
        security,
        runtime,
        &key,
        body_v2,
        &Condition::IfMatch(etag_1.clone()),
    )? {
        ConditionalPutOutcome::Committed { status, etag } => (status, etag),
        ConditionalPutOutcome::PreconditionFailed { status } => {
            bail!("exact If-Match update unexpectedly rejected with HTTP {status}")
        }
    };
    ensure!(etag_2 != etag_1, "S3 service reused identical ETag across distinct content");

    let stale_status = match s3_conditional_put_once(
        op,
        security,
        runtime,
        &key,
        body_rival,
        &Condition::IfMatch(etag_1.clone()),
    )? {
        ConditionalPutOutcome::PreconditionFailed { status } => status,
        ConditionalPutOutcome::Committed { .. } => {
            bail!("S3 service ignored stale If-Match and overwrote newer generation")
        }
    };

    let slice = &body_v2[8..28];
    let (got_slice, range_receipt) = s3_conditional_get_range_206_once(
        op,
        security,
        runtime,
        &key,
        &etag_2,
        8,
        20,
        body_v2.len() as u64,
        Some(&hash_bytes(slice)),
        None,
    )
    .map_err(|e| anyhow::anyhow!("206 conditional range read failed: {e}"))?;
    ensure!(got_slice == slice, "206 range slice bytes differed");

    let wrong_range = s3_conditional_get_range_206_once(
        op,
        security,
        runtime,
        &key,
        &etag_1,
        8,
        20,
        body_v2.len() as u64,
        None,
        None,
    );
    ensure!(
        matches!(wrong_range, Err(ConditionalReadError::PreconditionFailed412)),
        "S3 service did not reject stale If-Match on range GET with 412"
    );

    let cleaned = if op.info().capability().delete_with_if_match {
        cloudsync_transfer_io::wait_on(&runtime, async { op.delete_with(&key).if_match(&etag_2).await })
            .is_ok()
    } else {
        false
    };

    Ok(S3ConditionalProbeEvidence {
        probe_key: key,
        create_status,
        occupied_create_rejected_status: occupied_status,
        update_if_match_status: update_status,
        stale_if_match_rejected_status: stale_status,
        range_206_status: range_receipt.http_status,
        range_content_range: range_receipt.content_range_header,
        wrong_etag_range_rejected_412: true,
        strong_etag_gen1: etag_1,
        strong_etag_gen2: etag_2,
        probe_cleaned_up: cleaned,
    })
}

// ============================================================================
// Direct S3 Data Pack Publication, 4-Boundary Durable Journal & Cold 206 Reader
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogicalPackInput {
    pub relative_path: String,
    pub directory_id: String,
    pub parent_id: String,
    pub logical_id: String,
    pub logical_revision: u64,
    pub policy_revision: u64,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum PackFaultBoundary {
    #[default]
    None,
    DisconnectAfterPackBody,
    DisconnectAfterManifest,
    DisconnectAtHeadBeforeSend,
    DisconnectAtHeadLostResponse,
    DisconnectBeforeBaseline,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteDataPackHeadWire {
    pub schema: u32,
    pub domain: String,
    pub repo_id: String,
    pub binding_id: String,
    pub generation: u64,
    pub manifest: HistoricalSeal,
    pub predecessor_head_etag: Option<String>,
    pub predecessor_manifest_digest: Option<String>,
    pub pack_etags: BTreeMap<String, String>,
    /// Dispatch discriminator only. The sealed/authenticated envelope must
    /// independently verify this exact schema; never fall back to legacy.
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub reference_schema:Option<u32>,
}





// Strong ETags allow printable ASCII including backslashes. Both the quotes
// and every backslash cost two bytes in JSON, in either serialization mode.
pub(crate) fn max_json_etag() -> String {
    format!("\"{}\"", "\\".repeat(cloudsync_formats::s3_data_pack_head::S3_STRONG_ETAG_MAX_BYTES - 2))
}

impl RemoteDataPackHeadWire {
    pub(crate) fn bounded_bytes(&self) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(self)?;
        PackCapacityHold::check("Data pack head", bytes.len() as u64, HEAD_POINTER_MAX_BYTES)?;
        Ok(bytes)
    }

    fn validate(&self, binding_id: &str, repo_id: &str) -> Result<()> {
        ensure!(
            self.schema == 1
                && self.domain == "data-pack-v1"
                && self.reference_schema.is_none_or(|v|v==2)
                && self.binding_id == binding_id
                && self.repo_id == repo_id
                && self.generation == self.manifest.generation
                && self.manifest.valid()
                && self
                    .predecessor_head_etag
                    .as_ref()
                    .is_none_or(|t| s3_preview_strong_etag(t))
                && self
                    .predecessor_manifest_digest
                    .as_ref()
                    .is_none_or(|d| valid_hex64(d))
                // A real successor may unlist its last member. Never
                // accept an initial empty head as an invented generation.
                && (!self.pack_etags.is_empty() || (self.generation>1&&self.predecessor_head_etag.is_some()&&self.predecessor_manifest_digest.is_some()))
                && self
                    .pack_etags
                    .iter()
                    .all(|(id, tag)| valid_hex64(id) && s3_preview_strong_etag(tag)),
            "invalid RemoteDataPackHeadWire"
        );
        Ok(())
    }
    fn require_manifest_pack_closure(&self,manifest:&Manifest)->Result<()>{
        ensure!(manifest.generation==self.generation&&manifest.binding_id==self.binding_id
            &&self.pack_etags.len()==manifest.packs.len()&&manifest.packs.keys().all(|id|self.pack_etags.get(id).is_some_and(|tag|s3_preview_strong_etag(tag))),
            "Data Pack head does not describe authenticated manifest closure");
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PackJournalIntent {
    schema: u32,
    proposal_id: String,
    repo_id: String,
    binding_id: String,
    owner_incarnation: String,
    remote_epoch: String,
    expected_predecessor: Option<Head>,
    next_generation: u64,
    packs: Vec<PackInfo>,
    entries: Vec<Entry>,
    sealed_manifest_digest: String,
    sealed_manifest_bytes: u64,
    held_singleton_paths: Vec<String>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    reference_schema:Option<u32>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    reference_unlist:Option<ReferenceUnlistIntent>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    reference_replace:Option<ReferenceReplaceIntent>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PackJournalBodyReceipt {
    proposal_id: String,
    pack_etags: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PackJournalManifestReceipt {
    proposal_id: String,
    manifest_seal: HistoricalSeal,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PackJournalHeadReceipt {
    proposal_id: String,
    head: Head,
    pack_etags: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackBaselineRecord {
    pub schema: u32,
    pub proposal_id: String,
    pub generation: u64,
    pub head: Head,
    pub pack_etags: BTreeMap<String, String>,
    pub committed_logical_ids: Vec<String>,
}

impl PackBaselineRecord {
    fn check_size(&self) -> Result<()> {
        PackCapacityHold::check("Data pack baseline", serde_json::to_vec_pretty(self)?.len() as u64,
            HEAD_POINTER_MAX_BYTES)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommittedPackGenerationReceipt {
    pub proposal_id: String,
    pub generation: u64,
    pub head: Head,
    pub pack_count: usize,
    pub entry_count: usize,
    pub pack_etags: BTreeMap<String, String>,
    pub held_singleton_paths: Vec<String>,
    pub baseline_digest: String,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub reference_schema:Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum PackPublishOutcome {
    Committed(CommittedPackGenerationReceipt),
    SingletonPendingHold {
        held_singleton_paths: Vec<String>,
    },
    ConflictHold {
        proposal_id: String,
        attempted_generation: u64,
        http_status: u16,
    },
    InterruptedHold {
        proposal_id: String,
        boundary: String,
        reason: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reopen_state", rename_all = "snake_case")]
pub enum PackReopenStatus {
    CleanIdle {
        remote_head: Option<Head>,
        local_baseline_generation: u64,
    },
    HeldAtPackBody {
        proposal_id: String,
        verified_remote_packs: usize,
        expected_packs: usize,
    },
    HeldAtManifest {
        proposal_id: String,
        manifest_verified_on_remote: bool,
    },
    HeldAtHeadUncommitted {
        proposal_id: String,
        remote_head_generation: u64,
    },
    HeldMultiHeadConflict {
        proposal_id: String,
        local_manifest_digest: String,
        remote_head_generation: u64,
        remote_manifest_digest: String,
        rival_generation_digests: Vec<String>,
    },
    ConfirmedRemoteHeadCommittedBaselinePending {
        proposal_id: String,
        confirmed_head: Head,
        pack_etags: BTreeMap<String, String>,
    },
}

/// Authenticated manifest of the current remote head.
pub(crate) struct CurrentPacks {
    pub head: Head,
    pub manifest: Manifest,
    pub pack_etags: BTreeMap<String, String>,
}

/// Settles what a failed head request leaves behind. `marker` is the durable
/// note that the request was sent; without it the upload can be given up.
fn head_request_failed(marker: &Path, error: anyhow::Error) -> anyhow::Error {
    if error.is::<PutNotApplied>() {
        return match fs::remove_file(marker) {
            Ok(()) => error.context("the storage did not accept the upload; the next sync tries again"),
            Err(io) => error.context(format!("the record of the refused upload could not be removed: {io}")),
        };
    }
    // Only the explanation is lost if this note cannot be written.
    if let Ok((mut note, _)) = read_json_bounded::<serde_json::Value>(marker, HEAD_POINTER_MAX_BYTES) {
        note["failure"] = format!("{error:#}").into();
        let _ = write_json_atomic_replace(marker, &note);
    }
    error.context(unknown_head_text(marker))
}

fn unknown_head_text(marker: &Path) -> String {
    let failure = read_json_bounded::<serde_json::Value>(marker, HEAD_POINTER_MAX_BYTES).ok()
        .and_then(|(note, _)| note["failure"].as_str().map(str::to_owned))
        .unwrap_or_else(|| "no answer was recorded".into());
    format!("uploads to this destination are paused: the storage did not say whether it carried out the last \
        step of an upload, which replaces its list of files ({failure}). The list is still the previous one, but \
        the request could take effect later, so nothing more is sent. Local files and earlier uploads are \
        unchanged. Uploading continues by itself once the storage shows the new list")
}

pub(crate) enum InterruptedPack {
    None,
    /// The head request was never sent, or the storage refused it.
    NeverCommitted,
    /// Committed, or lost to another head. Either way this is now current.
    Superseded(Box<CurrentPacks>),
    Unproven(PackReopenStatus),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColdRecordReadReceipt {
    /// Verified by the record decoder before exposing plaintext.
    pub logical_blake3: String,
    pub logical_id: String,
    pub generation: u64,
    pub pack_id: String,
    pub pack_len: u64,
    pub offset: u64,
    pub stored_len: u64,
    pub format: Format,
    pub encrypted: bool,
    pub wire: VerifiedRangeWireReceipt,
    pub plaintext: Vec<u8>,
}

struct AuthenticatedPackSessionOwner {
    scope: Mutex<Scope>,
    authorized_next_digest: Mutex<Option<String>>,
    authorized_selected: Mutex<Option<Selected>>,
}

impl DataPackScopeOwner for AuthenticatedPackSessionOwner {
    fn current(&self, _op: &Operator) -> Result<Option<Scope>> {
        Ok(Some(self.scope.lock().unwrap().clone()))
    }
    fn authorizes_transition(
        &self,
        _op: &Operator,
        scope: &Scope,
        next: &Manifest,
        immutable: &HistoricalSeal,
    ) -> Result<bool> {
        let cur = self.scope.lock().unwrap().clone();
        let want = self.authorized_next_digest.lock().unwrap().clone();
        Ok(scope == &cur
            && want.as_deref() == Some(immutable.digest.as_str())
            && next.generation == immutable.generation
            && next.binding_id == cur.binding_id)
    }
    fn authorizes_reference_transition(&self,op:&Operator,scope:&Scope,next:&immutable_pack::reference_lifecycle::ReferenceManifest,immutable:&HistoricalSeal)->Result<bool>{
        // The retained digest is of the entire authenticated envelope, not
        // only the live projection; legacy owner types default to refusal.
        self.authorizes_transition(op,scope,next.manifest(),immutable)
    }
    fn authorizes_selected(
        &self,
        _op: &Operator,
        scope: &Scope,
        view: &Selected,
    ) -> Result<bool> {
        let cur = self.scope.lock().unwrap().clone();
        let want = self.authorized_selected.lock().unwrap().clone();
        Ok(scope == &cur && want.as_ref() == Some(view))
    }
}

#[cfg(windows)]
struct HeldActiveSession{
    grant:Arc<crate::direct_s3_catalog_enrollment::ActiveS3Grant>,
    state:std::fs::File,id:String,path:PathBuf,
}
#[cfg(windows)]
impl HeldActiveSession{
    fn new(grant:Arc<crate::direct_s3_catalog_enrollment::ActiveS3Grant>,kind:&str,logical:&str)->Result<Self>{
        grant.verify()?;
        let path=grant.create_session_state(kind,logical)?;
        let state=cloudsync_base::model::ordinary_directory_lease(&path)?;
        let id=cloudsync_base::model::ordinary_handle_identity(&state,true)?;
        let out=Self{grant,state,id,path};out.verify()?;Ok(out)
    }
    fn verify(&self)->Result<()>{
        self.grant.verify()?;
        ensure!(self.path.parent()==Some(self.grant.catalog_state()?)
            &&cloudsync_base::model::ordinary_handle_identity(&self.state,true)?==self.id
            &&cloudsync_base::managed_local_security::identity(&self.path,true)?==self.id,"active processor session state changed");
        cloudsync_base::managed_local_security::private_dir(&self.path)?;
        Ok(())
    }
}

#[cfg(windows)]
#[path="direct_s3_p6_intent_v2.rs"]
mod p6_intent_v2;
#[cfg(windows)]
pub(crate) use p6_intent_v2::{P6V2PreparedIntent,P6V2RetainedReceipts};
#[cfg(windows)]
use crate::direct::direct_processor_catalog::catalog_v2::{ArmedV2,DispatchArmedV2};
#[cfg(windows)]
use crate::direct_s3_catalog_enrollment::SessionCreatedWitness;

struct P6Mutation<'a,'w,'s>{
    reference_schema:Option<u32>,
    marker:std::marker::PhantomData<(&'a (),&'w (),&'s ())>,
    #[cfg(windows)]
    v2:Option<p6_intent_v2::P6V2Mutation<'a,'w,'s>>,
}
impl<'a,'w,'s> P6Mutation<'a,'w,'s>{
    fn legacy()->Self{Self{reference_schema:None,marker:std::marker::PhantomData,#[cfg(windows)]v2:None}}
    #[cfg(windows)]
    fn v2(armed:ArmedV2<'a,'w,'s>)->Self{Self{reference_schema:armed.pack_reference_schema(),marker:std::marker::PhantomData,v2:Some(p6_intent_v2::P6V2Mutation::new(armed))}}
    fn is_v2(&self)->bool{#[cfg(windows)]{self.v2.is_some()}#[cfg(not(windows))]{false}}
    fn start_pack(&mut self,path:&Path,intent:&PackJournalIntent)->Result<()>{
        #[cfg(windows)]if let Some(v)=self.v2.as_mut(){return v.start_pack(intent);}
        write_json_atomic_once(path,intent)?;Ok(())
    }
    #[cfg(windows)]
    fn start_split(&mut self,path:&Path,intent:&SplitJournalIntent)->Result<()>{
        if let Some(v)=self.v2.as_mut(){return v.start_split(intent);}
        write_json_atomic_once(path,intent)?;Ok(())
    }
    fn verify_for_put(&self)->Result<()>{
        #[cfg(windows)]if let Some(v)=&self.v2{v.verify_for_put()?;}
        Ok(())
    }
    fn write<T:Serialize>(&mut self,path:&Path,value:&T)->Result<String>{
        #[cfg(windows)]if let Some(v)=self.v2.as_mut(){return v.write(path,value);}
        write_json_atomic_once(path,value)
    }
    #[cfg(windows)]
    fn finish_v2(self)->Result<(DispatchArmedV2<'a,'w,'s>,P6V2RetainedReceipts)>{self.v2.context("v2 P6 mutation mode absent")?.finish()}
}

/// The head holds 64 KiB. Merging starts early enough that one batch of new
/// packs, reserved at the longest ETag, still fits its local baseline.
const RELIEF_START_BYTES: u64 = 44 * 1024;
const RELIEF_STOP_BYTES: u64 = 34 * 1024;
const RELIEF_ROUNDS: usize = 8;
/// Largest directory that may share a pack with its siblings.
const SIBLING_BYTES: u64 = 1024 * 1024;

/// Single transition from an already authenticated reference head. No
/// provider payload operation or source staging can accompany this plan.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReferenceUnlistIntent{
    logical_id:String,revision:u64,relative:String,logical_b3:String,prior_projection_b3:String,
    // None is native packed unlist. Some is the exact CS-owned group;
    // never a provider trash object or a second physical payload.
    #[serde(default,skip_serializing_if="Option::is_none")]
    owned_group_id:Option<String>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    restore_choice:Option<cloudsync_base::remote_history::GroupRestoreChoice>,
}
impl ReferenceUnlistIntent{
    #[doc(hidden)] pub fn logical_id(&self)->&str{&self.logical_id}
    pub(crate) fn revision(&self)->u64{self.revision}
    pub(crate) fn owned_group_id(&self)->Option<&str>{self.owned_group_id.as_deref()}
    pub(crate) fn restore_choice(&self)->Option<&cloudsync_base::remote_history::GroupRestoreChoice>{self.restore_choice.as_ref()}
    pub(crate) fn restore_target(&self)->Option<&str>{
        use cloudsync_base::remote_history::GroupRestoreChoice;
        self.restore_choice.as_ref().map(|choice|match choice{GroupRestoreChoice::Original=>self.relative.as_str(),GroupRestoreChoice::Alternate{relative,..}=>relative.as_str()})
    }
    pub(crate) fn relative(&self)->&str{&self.relative}
    pub(crate) fn logical_b3(&self)->&str{&self.logical_b3}
    pub(crate) fn prior_projection_b3(&self)->&str{&self.prior_projection_b3}
    /// Receipt of exact terminal visibility and the prior local row. The
    /// caller persists this alongside its existing catalog CAS, not a new DB.
    pub(crate) fn projection_receipt(&self,head:&Head)->Result<String>{
        ensure!(head.valid(),"reference metadata terminal head invalid");
        Ok(hash_bytes(&serde_json::to_vec(&("CS/Pack/reference-unlist-projection/v1",self,head))?))
    }
    fn plan(&self,prior:&immutable_pack::reference_lifecycle::ReferenceManifest)->Result<immutable_pack::reference_lifecycle::ReferenceManifest>{
        use immutable_pack::reference_lifecycle::{PackedCurrentManagement,ReferenceClass};
        ensure!(valid_hex64(&self.prior_projection_b3)&&self.prior_projection_b3!="0".repeat(64),"exact prior Pack projection digest required");
        let(member,_)=prior.catalog().select(&self.logical_id,self.revision,&prior.manifest().packs)?;
        ensure!(member.relative==self.relative&&member.member.identity.plain_digest==self.logical_b3,"exact Pack reference predecessor changed");
        if let Some(choice)=&self.restore_choice{
            let group=self.owned_group_id.as_deref().context("owned Pack restore group absent")?;
            ensure!(matches!(&member.class,ReferenceClass::Trash{group_id,was_current:true} if group_id==group),"exact CS-owned group current reference changed");
            return prior.plan_owned_group_restore(prior.catalog().generation(),&self.logical_id,group,choice)
        }
        ensure!(member.class==ReferenceClass::Live,"exact live Pack reference predecessor changed");
        let mode=if let Some(group)=&self.owned_group_id{
            ensure!(valid_hex64(group)&&group!="0".repeat(64).as_str(),"invalid CS-owned Pack group ID");
            PackedCurrentManagement::Owned{capture_history:false,recycle:true}
        }else{PackedCurrentManagement::NativeUnlist};
        prior.plan_current_delete(mode,prior.catalog().generation(),&self.logical_id,self.revision,self.owned_group_id.as_deref())
    }
}
pub(crate) enum ReferenceMetadataRecovery{NoPending,Settled(Head),NeverCommitted,Hold(PackReopenStatus)}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReferenceReplaceIntent{
    logical_id:String,prior_revision:u64,relative:String,prior_b3:String,prior_projection_b3:String,
    source_identity_digest:String,selection_revision:u64,policy_revision:u64,split_revision:u64,
    new_revision:u64,new_b3:String,new_bytes:u64,capture_history:bool,
}
impl ReferenceReplaceIntent{
    #[doc(hidden)] pub fn logical_id(&self)->&str{&self.logical_id}
    pub(crate) fn relative(&self)->&str{&self.relative}
    pub(crate) fn prior_revision(&self)->u64{self.prior_revision}
    pub(crate) fn prior_b3(&self)->&str{&self.prior_b3}
    pub(crate) fn prior_projection_b3(&self)->&str{&self.prior_projection_b3}
    pub(crate) fn source_identity_digest(&self)->&str{&self.source_identity_digest}
    pub(crate) fn selection_revision(&self)->u64{self.selection_revision}
    pub(crate) fn policy_revision(&self)->u64{self.policy_revision}
    pub(crate) fn split_revision(&self)->u64{self.split_revision}
    pub(crate) fn new_revision(&self)->u64{self.new_revision}
    pub(crate) fn new_b3(&self)->&str{&self.new_b3}
    pub(crate) fn new_bytes(&self)->u64{self.new_bytes}
    pub(crate) fn projection_receipt(&self,head:&Head)->Result<String>{
        ensure!(head.valid(),"reference replacement terminal head invalid");
        Ok(hash_bytes(&serde_json::to_vec(&("CS/Pack/reference-replacement-projection/v1",self,head))?))
    }
    fn plan(&self,prior:&immutable_pack::reference_lifecycle::ReferenceManifest,entry:&Entry,pack:&PackInfo)->Result<immutable_pack::reference_lifecycle::ReferenceManifest>{
        use immutable_pack::reference_lifecycle::{PackedCurrentManagement,ReferenceClass,MemberReference};
        ensure!(valid_hex64(&self.prior_projection_b3)&&self.prior_projection_b3!="0".repeat(64)&&valid_hex64(&self.source_identity_digest)&&self.source_identity_digest!="0".repeat(64)&&self.prior_revision.checked_add(1)==Some(self.new_revision)&&self.new_b3!=self.prior_b3&&self.new_bytes>0 ,"reference replacement exact source/projection plan invalid");
        let(old,_)=prior.catalog().select(&self.logical_id,self.prior_revision,&prior.manifest().packs)?;
        ensure!(old.class==ReferenceClass::Live&&old.relative==self.relative&&old.member.identity.plain_digest==self.prior_b3&&entry.identity.logical_id==self.logical_id&&entry.identity.logical_revision==self.new_revision&&entry.identity.policy_revision==self.policy_revision&&entry.identity.plain_digest==self.new_b3&&entry.identity.plain_len==self.new_bytes&&entry.identity.directory_id==old.member.identity.directory_id&&entry.placement==old.member.placement,"reference replacement exact stable member predecessor/result differs");
        let new_live=MemberReference{relative:self.relative.clone(),member:entry.clone(),class:ReferenceClass::Live};
        prior.plan_current_replace(PackedCurrentManagement::Owned{capture_history:self.capture_history,recycle:false},prior.catalog().generation(),&self.logical_id,self.prior_revision,&new_live,pack)
    }
}
enum ReferenceSuccessorAction{Unlist(ReferenceUnlistIntent),Replace(ReferenceReplaceIntent)}
struct ReferenceMetadataSuccessor{
    action:ReferenceSuccessorAction,
    prior:immutable_pack::reference_lifecycle::ReferenceManifest,
    next:immutable_pack::reference_lifecycle::ReferenceManifest,
}
struct GenerationChange {
    reference_successor:Option<ReferenceMetadataSuccessor>,
    reference_paths:Option<BTreeMap<String,String>>,
    stages: Vec<immutable_pack::MemoryPack>,
    entries: Vec<Entry>,
    /// Unchanged records that only move into one of `stages`.
    moved: Vec<Entry>,
    /// Logical IDs that leave the manifest without a tombstone: the ID follows
    /// from the path, and a tombstone would refuse a file restored there.
    dropped: BTreeSet<String>,
    held_singleton_paths: Vec<String>,
}

pub struct DirectS3DataPackSession {
    store: Store,
    binding: Binding,
    binding_id: String,
    repo_id: String,
    owner_incarnation: String,
    remote_epoch: String,
    state_dir: PathBuf,
    head_race_barrier: Option<Arc<Barrier>>,
    #[cfg(windows)]
    active:Option<HeldActiveSession>,
    v2_only:bool,
}

impl DirectS3DataPackSession {
    pub fn open_qualified(
        store: Store,
        binding: Binding,
        repo_id: &str,
        owner_incarnation: &str,
        remote_epoch: &str,
        state_dir: &Path,
    ) -> Result<Self> {
        ensure!(
            valid_hex64(repo_id) && valid_hex64(owner_incarnation) && valid_hex64(remote_epoch),
            "invalid Data pack repository/owner/epoch digest identifiers"
        );
        let row = qualify_direct_pack_split_store(&store, "direct-pack-open");
        ensure!(
            row.support.remote_pack_split_enabled(),
            "Direct Pack disabled for backend '{}': {:?}",
            row.backend_scheme,
            row.support
        );
        let binding_id = pack_binding(&binding)?;
        fs::create_dir_all(state_dir)?;
        Ok(Self {
            store,
            binding,
            binding_id,
            repo_id: repo_id.to_owned(),
            owner_incarnation: owner_incarnation.to_owned(),
            remote_epoch: remote_epoch.to_owned(),
            state_dir: state_dir.to_path_buf(),
            head_race_barrier: None,
            #[cfg(windows)]
            active:None,
            v2_only:false,
        })
    }

    // New actual grant entry: no capability probe on session open, no
    // arbitrary caller-selected repository/state path, old public API retained.
    #[cfg(windows)]
    pub(crate) fn open_from_active(grant:Arc<crate::direct_s3_catalog_enrollment::ActiveS3Grant>,logical:&str)->Result<Self>{
        grant.verify()?;
        let binding=grant.binding().clone();let binding_id=pack_binding(&binding)?;
        let repo_id=grant.repository_id("pack",logical)?;
        let owner_incarnation=grant.owner_incarnation().to_owned();let remote_epoch=grant.remote_epoch().to_owned();
        let store=grant.store()?;let active=HeldActiveSession::new(grant,"pack",logical)?;
        let state_dir=active.path.clone();
        Ok(Self{store,binding,binding_id,repo_id,owner_incarnation,remote_epoch,state_dir,head_race_barrier:None,active:Some(active),v2_only:false})
    }
    #[cfg(windows)]
    fn open_v2(created:&SessionCreatedWitness)->Result<Self>{
        created.verify_current()?;ensure!(created.kind()=="pack","v2 Pack session role");
        let binding=created.binding().clone();let binding_id=pack_binding(&binding)?;
        Ok(Self{store:created.p6_store()?,binding,binding_id,repo_id:created.repository_id().to_owned(),
            owner_incarnation:created.owner_incarnation().to_owned(),remote_epoch:created.remote_epoch().to_owned(),
            state_dir:created.session_path().to_owned(),head_race_barrier:None,active:None,v2_only:true})
    }
    fn verify_active(&self)->Result<()>{
        #[cfg(windows)]
        if let Some(active)=&self.active{active.verify()?;}
        Ok(())
    }

    /// Open a Data Pack session after the caller has already completed live S3
    /// conditional CAS/206 qualification for this `Store` in the current session.
    pub(crate) fn open_prequalified(
        store: Store,
        binding: Binding,
        repo_id: &str,
        owner_incarnation: &str,
        remote_epoch: &str,
        state_dir: &Path,
    ) -> Result<Self> {
        Self::open_scoped_pack_session(store,binding,repo_id,owner_incarnation,remote_epoch,state_dir,true)
    }

    /// Existing metadata-only session. Never runs qualification probes,
    /// creates a stage/directory, repairs a journal, or opens a writer.
    pub(crate) fn open_reference_observer(store:Store,binding:Binding,repo_id:&str,owner_incarnation:&str,remote_epoch:&str,state_dir:&Path)->Result<Self>{
        Self::open_scoped_pack_session(store,binding,repo_id,owner_incarnation,remote_epoch,state_dir,false)
    }

    fn open_scoped_pack_session(store:Store,binding:Binding,repo_id:&str,owner_incarnation:&str,remote_epoch:&str,state_dir:&Path,create:bool)->Result<Self>{
        ensure!(
            valid_hex64(repo_id) && valid_hex64(owner_incarnation) && valid_hex64(remote_epoch),
            "invalid Data pack repository/owner/epoch digest identifiers"
        );
        let Store::Remote { op, .. } = &store else {
            bail!("Direct Pack requires an S3 Store");
        };
        ensure!(
            op.info().scheme() == "s3" && op.info().root().len() > 1,
            "Direct Pack requires a dedicated non-root S3 prefix"
        );
        let binding_id = pack_binding(&binding)?;
        if create{fs::create_dir_all(state_dir)?;}else{
            let meta=fs::symlink_metadata(state_dir)?;
            ensure!(meta.is_dir()&&!meta.file_type().is_symlink(),"existing reference observer state directory required");
            #[cfg(windows)] {cloudsync_base::managed_local_security::ordinary(state_dir,true)?;}
        }
        Ok(Self {
            store,
            binding,
            binding_id,
            repo_id: repo_id.to_owned(),
            owner_incarnation: owner_incarnation.to_owned(),
            remote_epoch: remote_epoch.to_owned(),
            state_dir: state_dir.to_path_buf(),
            head_race_barrier: None,
            #[cfg(windows)]
            active: None,
            v2_only: false,
        })
    }
    pub fn with_head_race_barrier(mut self, barrier: Arc<Barrier>) -> Self {
        self.head_race_barrier = Some(barrier);
        self
    }

    pub fn binding(&self) -> &Binding {
        &self.binding
    }

    pub fn binding_id(&self) -> &str {
        &self.binding_id
    }

    fn s3_parts(&self) -> Result<(&Operator, &Arc<tokio::runtime::Runtime>)> {
        self.verify_active()?;
        let Store::Remote { op, runtime, .. } = &self.store else {
            bail!("S3 Remote Store required");
        };
        Ok((op, runtime))
    }

    fn build_scope(&self, head: Option<Head>) -> Result<Scope> {
        let (op, _) = self.s3_parts()?;
        let s = Scope {
            repo_id: self.repo_id.clone(),
            binding_id: self.binding_id.clone(),
            owner_incarnation: self.owner_incarnation.clone(),
            remote_epoch: self.remote_epoch.clone(),
            operator_name: op.info().name().to_owned(),
            operator_root: op.info().root().to_owned(),
            head,
        };
        ensure!(s.valid(), "invalid Direct S3 Data pack scope");
        Ok(s)
    }

    fn journal_dir(&self) -> PathBuf {
        self.state_dir.join("s3-data-pack-journal")
    }
    fn active_intent_path(&self) -> PathBuf {
        self.journal_dir().join("active-intent.json")
    }
    fn active_body_receipt_path(&self) -> PathBuf {
        self.journal_dir().join("active-pack-body-receipt.json")
    }
    fn active_manifest_receipt_path(&self) -> PathBuf {
        self.journal_dir().join("active-manifest-receipt.json")
    }
    fn active_head_dispatched_path(&self) -> PathBuf {
        self.journal_dir().join("active-head-dispatched.marker")
    }
    fn active_head_receipt_path(&self) -> PathBuf {
        self.journal_dir().join("active-head-receipt.json")
    }
    fn latest_baseline_path(&self) -> PathBuf {
        self.journal_dir().join("latest-baseline.json")
    }

    fn clear_active_journal_after_verified_baseline(&self) -> Result<()> {
        for p in [
            self.active_head_receipt_path(),
            self.active_head_dispatched_path(),
            self.active_manifest_receipt_path(),
            self.active_body_receipt_path(),
            self.active_intent_path(),
        ] {
            if p.exists() {
                fs::remove_file(&p)?;
            }
        }
        Ok(())
    }

    pub fn observe_remote_head_readonly(&self) -> Result<Option<(Head, RemoteDataPackHeadWire)>> {
        let (op, runtime) = self.s3_parts()?;
        let base_scope = self.build_scope(None)?;
        let head_key = base_scope.head_key()?;
        let meta = match cloudsync_transfer_io::wait_on(&runtime, op.stat(&head_key)) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let etag = meta
            .etag()
            .context("remote Data pack head missing strong ETag")?
            .to_owned();
        ensure!(
            meta.is_file()
                && meta.content_length() > 0
                && meta.content_length() <= HEAD_POINTER_MAX_BYTES
                && s3_preview_strong_etag(&etag),
            "remote Data pack head metadata invalid"
        );
        let raw = s3_conditional_get_full_once(
            op,
            self.store.remote_http_security().context("S3 connection policy unavailable")?,
            runtime,
            &head_key,
            &etag,
            HEAD_POINTER_MAX_BYTES,
            Some(meta.content_length()),
            None,
        )
        .map_err(|e| anyhow::anyhow!("read remote Data pack head failed: {e}"))?;
        let wire: RemoteDataPackHeadWire = serde_json::from_slice(&raw)?;
        wire.validate(&self.binding_id, &self.repo_id)?;
        let head = Head {
            etag,
            pointer_digest: hash_bytes(&raw),
            pointer_bytes: raw.len() as u64,
            manifest: wire.manifest.clone(),
        };
        ensure!(head.valid(), "constructed Head failed validation");
        Ok(Some((head, wire)))
    }

    fn list_generation_candidates_readonly(&self, generation: u64) -> Result<Vec<String>> {
        let (op, runtime) = self.s3_parts()?;
        let scope = self.build_scope(None)?;
        let prefix = format!("{}/", scope.generations_prefix(generation)?);
        let entries = match cloudsync_transfer_io::wait_on(&runtime, op.list(&prefix)) {
            Ok(v) => v,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut digests = BTreeSet::new();
        for e in entries {
            let p = e.path().trim_end_matches('/');
            if let Some(leaf) = p.rsplit('/').next() {
                if valid_hex64(leaf) {
                    digests.insert(leaf.to_owned());
                }
            }
        }
        Ok(digests.into_iter().collect())
    }

    fn verify_remote_object_readonly(
        &self,
        key: &str,
        expected_len: u64,
        expected_digest: &str,
        max_len: u64,
    ) -> Result<Option<String>> {
        let (op, runtime) = self.s3_parts()?;
        let meta = match cloudsync_transfer_io::wait_on(&runtime, op.stat(key)) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let Some(etag) = meta.etag().map(str::to_owned) else {
            bail!("remote object {key} missing ETag");
        };
        ensure!(
            meta.is_file()
                && meta.content_length() == expected_len
                && s3_preview_strong_etag(&etag),
            "remote object {key} size/ETag mismatch"
        );
        s3_conditional_verify_full_once(
            op,
            self.store.remote_http_security().context("S3 connection policy unavailable")?,
            runtime,
            key,
            &etag,
            max_len,
            expected_len,
            expected_digest,
        )
        .map_err(|e| anyhow::anyhow!("remote object {key} verification failed: {e}"))?;
        Ok(Some(etag))
    }

    pub fn reopen_inspect_and_confirm(&self, codec: &impl RecordCodec) -> Result<PackReopenStatus> {
        let remote = self.observe_remote_head_readonly()?;
        let local_base_gen = if self.latest_baseline_path().exists() {
            read_json_bounded::<PackBaselineRecord>(&self.latest_baseline_path(), HEAD_POINTER_MAX_BYTES)?
                .0
                .generation
        } else {
            0
        };
        if !self.active_intent_path().exists() {
            return Ok(PackReopenStatus::CleanIdle {
                remote_head: remote.map(|(h, _)| h),
                local_baseline_generation: local_base_gen,
            });
        }

        let (intent, _) =
            read_json_bounded::<PackJournalIntent>(&self.active_intent_path(), S3_PREVIEW_MANIFEST_MAX)?;
        ensure!(
            intent.schema == 1
                && intent.repo_id == self.repo_id
                && intent.binding_id == self.binding_id,
            "active pack intent repository/binding mismatch"
        );
        let scope_empty = self.build_scope(None)?;

        if let Some((ref r_head, ref r_wire)) = remote {
            if r_head.manifest.generation >= intent.next_generation {
                let candidates = self.list_generation_candidates_readonly(intent.next_generation)?;
                if r_head.manifest.generation == intent.next_generation
                    && r_head.manifest.digest == intent.sealed_manifest_digest
                {
                    let m_key = scope_empty.historical_key(&r_head.manifest)?;
                    let (op, runtime) = self.s3_parts()?;
                    let m_wire = s3_conditional_get_full_once(
                        op,
                        self.store.remote_http_security().context("S3 connection policy unavailable")?,
                        runtime,
                        &m_key,
                        &r_head.manifest.etag,
                        S3_PREVIEW_MANIFEST_MAX,
                        Some(r_head.manifest.bytes),
                        Some(&r_head.manifest.digest),
                    )
                    .map_err(|e| anyhow::anyhow!("reopen manifest readback failed: {e}"))?;
                    let scope_with_head = self.build_scope(Some(r_head.clone()))?;
                    ensure!(r_wire.reference_schema==intent.reference_schema,"committed Pack head schema differs from durable intent");
                    let manifest=match intent.reference_schema{
                        None=>s3_data_pack_scope::verify_manifest(&scope_with_head,&r_head.manifest,&m_wire,codec)?,
                        Some(2)=>s3_data_pack_scope::verify_reference_manifest(&scope_with_head,&r_head.manifest,&m_wire,codec)?.manifest().clone(),
                        _=>bail!("unknown Pack reference intent schema"),
                    };
                    r_wire.require_manifest_pack_closure(&manifest)?;
                    if let Some(action)=&intent.reference_replace{
                        ensure!(intent.reference_schema==Some(2)&&intent.reference_unlist.is_none()&&intent.entries.len()==1&&intent.packs.len()==1,"reference replacement durable receipt shape differs");
                        let entry=&intent.entries[0];let pack=&intent.packs[0];
                        ensure!(manifest.entries.get(&format!("data:{}",action.logical_id()))==Some(entry)&&manifest.packs.get(&pack.id)==Some(pack),"reference replacement committed membership differs");
                        let tag=r_wire.pack_etags.get(&pack.id).context("reference replacement committed Pack ETag absent")?;
                        s3_conditional_verify_full_once(op,self.store.remote_http_security().context("S3 connection policy unavailable")?,runtime,&scope_with_head.pack_key(&pack.id)?,tag,S3_PREVIEW_PACK_MAX,pack.len,&pack.id)
                            .map_err(|e|anyhow::anyhow!("reference replacement committed Pack verification failed: {e}"))?;
                        let cold=self.cold_read_with_verified_manifest_kind(&scope_with_head,r_head,&r_head.manifest,&m_wire,&manifest,&r_wire.pack_etags,action.logical_id(),codec,true)?;
                        ensure!(cold.logical_blake3==action.new_b3()&&cold.plaintext.len() as u64==action.new_bytes()&&cold.generation==r_head.manifest.generation,"reference replacement committed logical cold read differs");
                    }else{for entry in &intent.entries {
                        let pack = manifest
                            .packs
                            .get(&entry.pack_id)
                            .context("committed manifest missing intent pack")?;
                        let pack_etag = r_wire
                            .pack_etags
                            .get(&pack.id)
                            .context("committed head wire missing pack ETag")?;
                        let (_, _) = s3_conditional_get_range_206_once(
                            op,
                            self.store.remote_http_security().context("S3 connection policy unavailable")?,
                            runtime,
                            &scope_with_head.pack_key(&pack.id)?,
                            pack_etag,
                            entry.offset,
                            entry.stored_len,
                            pack.len,
                            Some(&entry.stored_digest),
                            None,
                        )
                        .map_err(|e| anyhow::anyhow!("reopen 206 range check failed: {e}"))?;
                    }}
                    return Ok(PackReopenStatus::ConfirmedRemoteHeadCommittedBaselinePending {
                        proposal_id: intent.proposal_id,
                        confirmed_head: r_head.clone(),
                        pack_etags: r_wire.pack_etags.clone(),
                    });
                }
                return Ok(PackReopenStatus::HeldMultiHeadConflict {
                    proposal_id: intent.proposal_id,
                    local_manifest_digest: intent.sealed_manifest_digest,
                    remote_head_generation: r_head.manifest.generation,
                    remote_manifest_digest: r_head.manifest.digest.clone(),
                    rival_generation_digests: candidates,
                });
            }
        }

        let mut verified_packs = 0usize;
        for p in &intent.packs {
            let p_key = scope_empty.pack_key(&p.id)?;
            if self
                .verify_remote_object_readonly(&p_key, p.len, &p.id, S3_PREVIEW_PACK_MAX)?
                .is_some()
            {
                verified_packs += 1;
            }
        }
        if !self.active_body_receipt_path().exists() || verified_packs < intent.packs.len() {
            return Ok(PackReopenStatus::HeldAtPackBody {
                proposal_id: intent.proposal_id,
                verified_remote_packs: verified_packs,
                expected_packs: intent.packs.len(),
            });
        }

        let probe_seal_key = format!(
            "{}/generations/{:020}/{}",
            scope_empty.namespace()?,
            intent.next_generation,
            intent.sealed_manifest_digest
        );
        let manifest_on_remote = self
            .verify_remote_object_readonly(
                &probe_seal_key,
                intent.sealed_manifest_bytes,
                &intent.sealed_manifest_digest,
                S3_PREVIEW_MANIFEST_MAX,
            )?
            .is_some();

        if !self.active_head_dispatched_path().exists() {
            return Ok(PackReopenStatus::HeldAtManifest {
                proposal_id: intent.proposal_id,
                manifest_verified_on_remote: manifest_on_remote,
            });
        }

        let candidates = self.list_generation_candidates_readonly(intent.next_generation)?;
        if candidates.iter().any(|d| d != &intent.sealed_manifest_digest) {
            return Ok(PackReopenStatus::HeldMultiHeadConflict {
                proposal_id: intent.proposal_id,
                local_manifest_digest: intent.sealed_manifest_digest,
                remote_head_generation: remote.as_ref().map_or(0, |(h, _)| h.manifest.generation),
                remote_manifest_digest: remote
                    .as_ref()
                    .map_or_else(String::new, |(h, _)| h.manifest.digest.clone()),
                rival_generation_digests: candidates,
            });
        }

        Ok(PackReopenStatus::HeldAtHeadUncommitted {
            proposal_id: intent.proposal_id,
            remote_head_generation: remote.as_ref().map_or(0, |(h, _)| h.manifest.generation),
        })
    }

    pub fn settle_confirmed_baseline_readonly(
        &self,
        codec: &impl RecordCodec,
    ) -> Result<PackBaselineRecord> {
        self.settle_confirmed(self.reopen_inspect_and_confirm(codec)?)
    }

    /// Explains to the user a publication that is not settled.
    pub(crate) fn hold_text(&self, status: &PackReopenStatus) -> Result<String> {
        let proven = match status {
            PackReopenStatus::ConfirmedRemoteHeadCommittedBaselinePending { .. } => true,
            // An earlier refused attempt can leave another manifest of the same
            // generation. Only a head that moved on proves something.
            PackReopenStatus::HeldMultiHeadConflict { remote_head_generation, .. } => {
                let (intent, _) =
                    read_json_bounded::<PackJournalIntent>(&self.active_intent_path(), S3_PREVIEW_MANIFEST_MAX)?;
                *remote_head_generation >= intent.next_generation
            }
            _ => false,
        };
        let marker = self.active_head_dispatched_path();
        if proven || !marker.exists() {
            return Ok(format!("an upload of packed files was interrupted; the next sync settles it [{status:?}]"));
        }
        Ok(format!("{} [{status:?}]", unknown_head_text(&marker)))
    }

    /// Ends an interrupted publication once the remote head proves its outcome.
    /// Nothing is uploaded again. `before_clear` must make the adopted state
    /// durable; it runs while the journal still guards against a second crash.
    /// An error of the remote read or an unproven outcome keeps the journal.
    pub(crate) fn resolve_interrupted(
        &self,
        codec: &impl RecordCodec,
        before_clear: impl FnOnce(&CurrentPacks) -> Result<()>,
    ) -> Result<InterruptedPack> {
        ensure!(!self.v2_only, "v2 Pack legacy settlement refused");
        let status = self.reopen_inspect_and_confirm(codec)?;
        let (intent, _) = match &status {
            PackReopenStatus::CleanIdle { .. } => return Ok(InterruptedPack::None),
            _ => read_json_bounded::<PackJournalIntent>(&self.active_intent_path(), S3_PREVIEW_MANIFEST_MAX)?,
        };
        ensure!(intent.reference_schema.is_none(),"reference Pack requires explicit projection recovery; HOLD");
        match &status {
            PackReopenStatus::ConfirmedRemoteHeadCommittedBaselinePending {
                confirmed_head, pack_etags, ..
            } => {
                let current = CurrentPacks {
                    manifest: self.observe_manifest_readonly(&confirmed_head.manifest, codec)?,
                    head: confirmed_head.clone(),
                    pack_etags: pack_etags.clone(),
                };
                before_clear(&current)?;
                self.settle_confirmed(status)?;
                Ok(InterruptedPack::Superseded(Box::new(current)))
            }
            // The head left the predecessor this publication was bound to, so
            // its conditional PUT can no longer be applied, late or repeated.
            PackReopenStatus::HeldMultiHeadConflict { remote_head_generation, .. }
                if *remote_head_generation >= intent.next_generation =>
            {
                let (head, wire) = self
                    .observe_remote_head_readonly()?
                    .context("remote Data pack head disappeared during recovery")?;
                let current = CurrentPacks {
                    manifest: self.observe_manifest_readonly(&head.manifest, codec)?,
                    head,
                    pack_etags: wire.pack_etags,
                };
                before_clear(&current)?;
                self.clear_active_journal_after_verified_baseline()?;
                Ok(InterruptedPack::Superseded(Box::new(current)))
            }
            // The marker is durable before the head request, and is removed once
            // the storage refused it. Uploaded packs are only unused objects.
            _ if !self.active_head_dispatched_path().exists() => {
                self.clear_active_journal_after_verified_baseline()?;
                Ok(InterruptedPack::NeverCommitted)
            }
            _ => Ok(InterruptedPack::Unproven(status)),
        }
    }

    /// Positive exact reference successor only. Never adopt a competing
    /// generation, never redispatch, and never manufacture an index baseline.
    /// The actual owner callback must durably settle its exact stable row
    /// projection before the existing P6 intent can be removed.
    pub(crate) fn resolve_reference_interrupted(&self,codec:&impl RecordCodec,before_clear:impl FnOnce(&ReferenceUnlistIntent,&immutable_pack::reference_lifecycle::ReferenceManifest,&Head)->Result<()>)->Result<ReferenceMetadataRecovery>{
        ensure!(!self.v2_only,"v2 fixture Pack legacy settlement refused");
        self.verify_active()?;
        if !self.active_intent_path().exists(){return Ok(ReferenceMetadataRecovery::NoPending)}
        let(intent,_)=read_json_bounded::<PackJournalIntent>(&self.active_intent_path(),S3_PREVIEW_MANIFEST_MAX)?;
        ensure!(intent.reference_schema==Some(2)&&intent.expected_predecessor.is_some()&&intent.packs.is_empty()&&intent.entries.is_empty()&&intent.reference_replace.is_none(),"not an owned reference metadata successor intent");
        let action=intent.reference_unlist.as_ref().context("reference metadata intent missing exact unlist")?;
        let status=self.reopen_inspect_and_confirm(codec)?;
        if let Some((head,wire,prior,combined))=self.reference_terminal_manifests(&intent,&status,codec)?{
            ensure!(action.plan(&prior)?==combined,"actual reference successor differs from exact durable unlist");
            before_clear(action,&combined,&head)?;
            ensure!(self.observe_remote_head_readonly()?.is_some_and(|(h,w)|h==head&&w==wire),"reference head changed before baseline settlement");
            self.settle_confirmed_kind(status,Some(2))?;
            return Ok(ReferenceMetadataRecovery::Settled(head))
        }
        self.reference_unproven_or_unsent(&intent,status)
    }
    fn reference_terminal_manifests(&self,intent:&PackJournalIntent,status:&PackReopenStatus,codec:&impl RecordCodec)->Result<Option<(Head,RemoteDataPackHeadWire,immutable_pack::reference_lifecycle::ReferenceManifest,immutable_pack::reference_lifecycle::ReferenceManifest)>>{
        let PackReopenStatus::ConfirmedRemoteHeadCommittedBaselinePending{confirmed_head,pack_etags,..}=status else{return Ok(None)};
        let(head,wire)=self.observe_remote_head_readonly()?.context("confirmed reference head absent during projection")?;
        ensure!(&head==confirmed_head&&&wire.pack_etags==pack_etags,"confirmed reference head changed before projection");
        let combined=self.read_reference_manifest_for_head(&head,&wire,codec)?;
        let predecessor=intent.expected_predecessor.as_ref().context("reference predecessor absent")?;
        let scope=self.build_scope(Some(predecessor.clone()))?;
        let(op,runtime)=self.s3_parts()?;
        let key=scope.historical_key(&predecessor.manifest)?;
        let prior_wire=s3_conditional_get_full_once(op,self.store.remote_http_security().context("S3 connection policy unavailable")?,runtime,&key,&predecessor.manifest.etag,S3_PREVIEW_MANIFEST_MAX,Some(predecessor.manifest.bytes),Some(&predecessor.manifest.digest))
            .map_err(|e|anyhow::anyhow!("read reference metadata predecessor failed: {e}"))?;
        let prior=s3_data_pack_scope::verify_reference_manifest(&scope,&predecessor.manifest,&prior_wire,codec)?;
        Ok(Some((head,wire,prior,combined)))
    }
    fn reference_unproven_or_unsent(&self,intent:&PackJournalIntent,status:PackReopenStatus)->Result<ReferenceMetadataRecovery>{
        if !self.active_head_dispatched_path().exists(){
            let actual=self.observe_remote_head_readonly()?;
            if actual.as_ref().is_some_and(|(h,w)|Some(h)==intent.expected_predecessor.as_ref()&&w.reference_schema==Some(2)){
                self.clear_active_journal_after_verified_baseline()?;
                return Ok(ReferenceMetadataRecovery::NeverCommitted)
            }
        }
        Ok(ReferenceMetadataRecovery::Hold(status))
    }
    /// Exceptional recovery projects the exact previously published new
    /// version. Reopen already cold-verifies its actual immutable payload;
    /// no upload replay, no old payload read and no source re-hash required.
    pub(crate) fn resolve_reference_replacement_interrupted(&self,codec:&impl RecordCodec,before_clear:impl FnOnce(&ReferenceReplaceIntent,&Head,&Entry,&str)->Result<()>)->Result<ReferenceMetadataRecovery>{
        ensure!(!self.v2_only,"v2 fixture Pack legacy settlement refused");
        self.verify_active()?;
        if !self.active_intent_path().exists(){return Ok(ReferenceMetadataRecovery::NoPending)}
        let(intent,_)=read_json_bounded::<PackJournalIntent>(&self.active_intent_path(),S3_PREVIEW_MANIFEST_MAX)?;
        ensure!(intent.reference_schema==Some(2)&&intent.expected_predecessor.is_some()&&intent.packs.len()==1&&intent.entries.len()==1&&intent.reference_unlist.is_none(),"not an owned reference singleton replacement intent");
        let action=intent.reference_replace.as_ref().context("reference replacement durable action absent")?;
        let status=self.reopen_inspect_and_confirm(codec)?;
        if let Some((head,wire,prior,combined))=self.reference_terminal_manifests(&intent,&status,codec)?{
            let entry=&intent.entries[0];let pack=&intent.packs[0];
            ensure!(action.plan(&prior,entry,pack)?==combined,"actual replacement successor differs from exact durable plan");
            let tag=wire.pack_etags.get(&pack.id).context("reference replacement Pack ETag absent")?;
            before_clear(action,&head,entry,tag)?;
            ensure!(self.observe_remote_head_readonly()?.is_some_and(|(h,w)|h==head&&w==wire),"reference replacement head changed before settlement");
            self.settle_confirmed_kind(status,Some(2))?;
            return Ok(ReferenceMetadataRecovery::Settled(head))
        }
        self.reference_unproven_or_unsent(&intent,status)
    }

    fn settle_confirmed(&self,status:PackReopenStatus)->Result<PackBaselineRecord>{
        self.settle_confirmed_kind(status,None)
    }
    fn settle_confirmed_kind(&self, status: PackReopenStatus,reference_schema:Option<u32>) -> Result<PackBaselineRecord> {
        ensure!(!self.v2_only,"v2 Pack legacy settlement refused");
        let PackReopenStatus::ConfirmedRemoteHeadCommittedBaselinePending {
            proposal_id,
            confirmed_head,
            pack_etags,
        } = status
        else {
            bail!("cannot settle baseline without confirmed remote head commit; current state: {status:?}");
        };
        let (intent, _) =
            read_json_bounded::<PackJournalIntent>(&self.active_intent_path(), S3_PREVIEW_MANIFEST_MAX)?;
        ensure!(intent.reference_schema==reference_schema,"Pack baseline settlement schema does not match actual projection");
        let record = PackBaselineRecord {
            schema: 1,
            proposal_id,
            generation: confirmed_head.manifest.generation,
            head: confirmed_head,
            pack_etags,
            committed_logical_ids: intent
                .entries
                .iter()
                .map(|e| e.identity.logical_id.clone())
                .collect(),
        };
        record.check_size()?;
        write_json_atomic_replace(&self.latest_baseline_path(), &record)?;
        self.clear_active_journal_after_verified_baseline()?;
        Ok(record)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn publish_directory_batch(
        &self,
        inputs: &[LogicalPackInput],
        desired_format: Format,
        encrypted: bool,
        key_version: Option<u32>,
        pack_target_bytes: usize,
        codec: &impl RecordCodec,
        fault: PackFaultBoundary,
    ) -> Result<PackPublishOutcome> {
        let (outcome, _) = self.publish_directory_batch_with_entries(
            inputs, desired_format, encrypted, key_version, pack_target_bytes, codec, fault, None,
        )?;
        Ok(outcome)
    }

    // In-memory handoff only: keep the serialized P6 receipt unchanged and
    // avoid fetching the manifest again after retiring the active journal.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn publish_directory_batch_with_entries(
        &self,
        inputs: &[LogicalPackInput],
        desired_format: Format,
        encrypted: bool,
        key_version: Option<u32>,
        pack_target_bytes: usize,
        codec: &impl RecordCodec,
        fault: PackFaultBoundary,
        policy: Option<&cloudsync_base::processor_policy::Policy>,
    ) -> Result<(PackPublishOutcome, BTreeMap<String, Entry>)> {
        self.publish_directory_batch_with_entries_fenced(inputs,desired_format,encrypted,key_version,pack_target_bytes,codec,fault,policy,None)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn publish_directory_batch_with_entries_fenced(&self,inputs:&[LogicalPackInput],
        desired_format:Format,encrypted:bool,key_version:Option<u32>,pack_target_bytes:usize,
        codec:&impl RecordCodec,fault:PackFaultBoundary,policy:Option<&cloudsync_base::processor_policy::Policy>,
        source_fence:Option<&dyn Fn()->Result<()>>)->Result<(PackPublishOutcome,BTreeMap<String,Entry>)>{
        ensure!(!self.v2_only,"v2 Pack requires the typed SQL dispatch path");
        let mut entries = BTreeMap::new();
        let outcome = self.publish_directory_batch_inner(
            inputs, desired_format, encrypted, key_version, pack_target_bytes, codec, fault,
            &mut P6Mutation::legacy(), &mut entries, policy,source_fence,
        )?;
        Ok((outcome, entries))
    }

    #[cfg(windows)]
    pub(crate) fn publish_directory_batch_v2<'a,'w,'s>(armed:ArmedV2<'a,'w,'s>,inputs:&[LogicalPackInput],codec:&impl RecordCodec)
        ->Result<(Self,CommittedPackGenerationReceipt,DispatchArmedV2<'a,'w,'s>,P6V2RetainedReceipts)>{
        armed.verify_pack_inputs(inputs)?;let session=Self::open_v2(armed.created_witness())?;
        let mut mutation=P6Mutation::v2(armed);
        let result=session.publish_directory_batch_inner(inputs,Format::Raw,false,None,8*1024*1024,codec,PackFaultBoundary::None,&mut mutation,&mut BTreeMap::new(),None,None)?;
        let PackPublishOutcome::Committed(receipt)=result else{bail!("v2 Pack not committed; HOLD")};
        let(gate,retained)=mutation.finish_v2()?;Ok((session,receipt,gate,retained))
    }

    #[allow(clippy::too_many_arguments)]
    fn publish_directory_batch_inner(
        &self,
        inputs: &[LogicalPackInput],
        desired_format: Format,
        encrypted: bool,
        key_version: Option<u32>,
        pack_target_bytes: usize,
        codec: &impl RecordCodec,
        fault: PackFaultBoundary,
        mutation:&mut P6Mutation<'_,'_,'_>,
        committed_entries: &mut BTreeMap<String, Entry>,
        policy: Option<&cloudsync_base::processor_policy::Policy>,
        source_fence:Option<&dyn Fn()->Result<()>>,
    ) -> Result<PackPublishOutcome> {
        if let Some(policy)=policy{immutable_pack::require_legacy_pack_mutation(policy)?;}
        self.verify_active()?;
        ensure!(
            PackBuilder::supports_target(Domain::Data, pack_target_bytes),
            "unsupported Data pack target {pack_target_bytes}"
        );
        ensure!(
            !self.active_intent_path().exists(),
            "unresolved Data pack journal exists; run reopen_inspect_and_confirm (no blind replay)"
        );
        ensure!(!inputs.is_empty(), "empty Data pack batch");

        let mut by_dir: BTreeMap<String, Vec<&LogicalPackInput>> = BTreeMap::new();
        let mut seen_ids = BTreeSet::new();
        let mut seen_paths = BTreeSet::new();
        for item in inputs {
            ensure!(
                valid_path(&item.relative_path)
                    && valid_hex64(&item.directory_id)
                    && valid_hex64(&item.parent_id)
                    && valid_hex64(&item.logical_id)
                    && item.logical_revision > 0
                    && !item.bytes.is_empty()
                    && item.bytes.len() <= immutable_pack::MAX_RECORD
                    && seen_ids.insert(item.logical_id.clone())
                    && seen_paths.insert(item.relative_path.to_ascii_lowercase()),
                "invalid or duplicate LogicalPackInput '{}'",
                item.relative_path
            );
            by_dir.entry(item.directory_id.clone()).or_default().push(item);
        }

        let mut held_singleton_paths = Vec::new();
        let mut qualified_stages = Vec::new();
        let mut qualified_entries = Vec::new();
        let mut id_to_path = BTreeMap::new();

        for (_dir_id, group) in by_dir {
            if group.len() < 2 {
                for single in group {
                    held_singleton_paths.push(single.relative_path.clone());
                }
                continue;
            }
            let mut encoded_group = Vec::with_capacity(group.len());
            for item in &group {
                id_to_path.insert(item.logical_id.clone(), item.relative_path.clone());
                let level = policy.map_or(6, |p| {
                    let n = p.compression_level(&item.relative_path, false);
                    use wps365_sdk::transform::{CompressModeV2, WriteLevels};
                    WriteLevels::encoder(n, match desired_format {
                        Format::Raw => CompressModeV2::Off,
                        Format::Gzip => CompressModeV2::Gzip,
                        Format::Zstd => CompressModeV2::Zstd,
                    })
                });
                let enc = immutable_pack::prepare_scoped_at_level(
                    item.logical_id.clone(),
                    None,
                    item.logical_revision,
                    item.policy_revision,
                    self.binding_id.clone(),
                    item.directory_id.clone(),
                    Placement {
                        parent_id: item.parent_id.clone(),
                        temperature: 1,
                    },
                    Domain::Data,
                    desired_format,
                    encrypted,
                    key_version,
                    &item.bytes,
                    codec,
                    level,
                )?;
                encoded_group.push(enc);
            }
            let (stages, entries) =
                PackBuilder::build_owned_data_parts(pack_target_bytes,encoded_group,GroupMode::Directory,codec)?;
            for st in stages {
                let stage_entries: Vec<Entry> = entries
                    .iter()
                    .filter(|e| e.pack_id == st.info().id)
                    .cloned()
                    .collect();
                if stage_entries.len() < 2 {
                    for se in stage_entries {
                        if let Some(p) = id_to_path.get(&se.identity.logical_id) {
                            held_singleton_paths.push(p.clone());
                        }
                    }
                } else {
                    qualified_stages.push(st);
                    qualified_entries.extend(stage_entries);
                }
            }
        }

        if qualified_stages.is_empty() {
            return Ok(PackPublishOutcome::SingletonPendingHold {
                held_singleton_paths,
            });
        }

        let mut observed_prior = self.observe_remote_head_readonly()?;
        #[cfg(windows)]
        if self.active.is_some()||mutation.is_v2(){ensure!(observed_prior.is_none(),"active fresh Pack publication observed an existing head; HOLD without successor");}
        for _ in 0..RELIEF_ROUNDS {
            let Some(prior) = observed_prior.take_if(|(h, _)| h.pointer_bytes >= RELIEF_START_BYTES) else { break };
            match self.relieve_capacity(&prior, pack_target_bytes, codec, fault, source_fence) {
                Ok(Some(PackPublishOutcome::Committed(_))) => {
                    observed_prior = self.observe_remote_head_readonly()?;
                }
                Ok(Some(held)) => return Ok(held),
                // Nothing can shrink: go on, the exact limit is checked below.
                Ok(None) => {
                    observed_prior = Some(prior);
                    break;
                }
                // Files must still upload while there is room, unless the
                // relief itself is the publication that was interrupted.
                Err(e) => {
                    if self.active_intent_path().exists() {
                        return Err(e);
                    }
                    if let Some(check)=source_fence{check()?;}
                    eprintln!("Direct S3 pack merge postponed: {e:#}");
                    observed_prior = Some(prior);
                    break;
                }
            }
        }
        self.commit_generation(observed_prior, GenerationChange {
            reference_successor:None,reference_paths:mutation.reference_schema.map(|_|id_to_path),
            stages: qualified_stages, entries: qualified_entries, moved: Vec::new(),
            dropped: BTreeSet::new(), held_singleton_paths,
        }, codec, fault, mutation, committed_entries, source_fence, &mut || Ok(()),None,None)
    }

    /// Publishes a generation without these records, given as logical ID to
    /// revision and content. A record that another device changed stays, and so
    /// does the last one, because a head always lists a pack. Stored objects and
    /// older generations are not touched. `settle` learns which records the
    /// head no longer has, before the journal of this publication is cleared.
    pub(crate) fn drop_records(
        &self,
        wanted: &BTreeMap<String, (u64, String)>,
        policy: &cloudsync_base::processor_policy::Policy,
        codec: &impl RecordCodec,
        fault: PackFaultBoundary,
        source_fence: &dyn Fn() -> Result<()>,
        settle: &mut dyn FnMut(&BTreeSet<String>) -> Result<()>,
    ) -> Result<Option<PackPublishOutcome>> {
        immutable_pack::require_legacy_pack_mutation(policy)?;
        ensure!(!self.v2_only, "v2 Pack requires the typed SQL dispatch path");
        self.verify_active()?;
        ensure!(
            !self.active_intent_path().exists(),
            "unresolved Data pack journal exists; run reopen_inspect_and_confirm (no blind replay)"
        );
        let prior = self.observe_remote_head_readonly()?.context("remote Data pack head absent")?;
        let manifest = self.observe_manifest_readonly(&prior.0.manifest, codec)?;
        prior.1.require_manifest_pack_closure(&manifest)?;
        let (mut gone, mut dropped) = (BTreeSet::new(), BTreeSet::new());
        for (id, (revision, content)) in wanted {
            match manifest.entries.get(&format!("data:{id}")) {
                None => { gone.insert(id.clone()); }
                Some(e) if e.identity.logical_revision == *revision && e.identity.plain_digest == *content => {
                    dropped.insert(id.clone());
                }
                Some(_) => {}
            }
        }
        gone.extend(dropped.iter().cloned());
        if dropped.is_empty() {
            source_fence()?;
            settle(&gone)?;
            return Ok(None);
        }
        Ok(Some(self.commit_generation(Some(prior), GenerationChange {
            reference_successor:None,reference_paths:None, stages: Vec::new(), entries: Vec::new(), moved: Vec::new(), dropped, held_singleton_paths: Vec::new(),
        }, codec, fault, &mut P6Mutation::legacy(), &mut BTreeMap::new(), Some(source_fence), &mut || settle(&gone),None,None)?))
    }

    /// Actual native-selected packed current unlist. Existing owner supplies
    /// exact stable committed row and actual selected status; no whole-pack
    /// trash, history creation, data GET, pack PUT or physical DELETE.
    /// A fresh owner-qualified P6 session only; fixture V2 ownership is not
    /// transferable to a legacy session.
    pub(crate) fn publish_reference_current_unlist(&self,
        history:&cloudsync_base::remote_history::HistoryStatus,recycle:&cloudsync_base::remote_recycle::RecycleStatus,
        logical_id:&str,revision:u64,relative:&str,logical_b3:&str,prior_projection_b3:&str,
        codec:&impl RecordCodec,fault:PackFaultBoundary,source_fence:&dyn Fn()->Result<()>,
        settle:&mut dyn FnMut(&ReferenceUnlistIntent,&Head)->Result<()>,
    )->Result<PackPublishOutcome>{
        use immutable_pack::reference_lifecycle::{PackedCurrentManagement,packed_current_management};
        ensure!(packed_current_management(history,recycle)?==PackedCurrentManagement::NativeUnlist,"native selected Pack reference unlist not qualified");
        self.publish_reference_current_removal(None,None,logical_id,revision,relative,logical_b3,prior_projection_b3,codec,fault,source_fence,settle)
    }
    /// Actual selected CS-owned recycle moves every current/history logical
    /// ref into one authenticated group. No provider object trash call.
    /// New random group is persisted in the existing P6 intent before CAS.
    pub(crate) fn publish_reference_current_owned_recycle(&self,
        history:&cloudsync_base::remote_history::HistoryStatus,recycle:&cloudsync_base::remote_recycle::RecycleStatus,
        logical_id:&str,revision:u64,relative:&str,logical_b3:&str,prior_projection_b3:&str,
        codec:&impl RecordCodec,fault:PackFaultBoundary,source_fence:&dyn Fn()->Result<()>,
        settle:&mut dyn FnMut(&ReferenceUnlistIntent,&Head)->Result<()>,
    )->Result<PackPublishOutcome>{
        use immutable_pack::reference_lifecycle::{PackedCurrentManagement,packed_current_management};
        ensure!(matches!(packed_current_management(history,recycle)?,PackedCurrentManagement::Owned{recycle:true,..}),"CS-owned Pack reference recycle not qualified");
        self.publish_reference_current_removal(Some(random_hex32()?),None,logical_id,revision,relative,logical_b3,prior_projection_b3,codec,fault,source_fence,settle)
    }
    /// Restore an exact historical CS-owned group even when new recycle
    /// operations are disabled/changed. Its original origin is immutable;
    /// actual owned restore qualification and target absence must be proven.
    /// No payload read, hydration, native trash call or implicit alternate.
    pub(crate) fn publish_reference_group_restore(&self,
        recycle:&cloudsync_base::remote_recycle::RecycleStatus,
        logical_id:&str,revision:u64,original_relative:&str,logical_b3:&str,group_id:&str,
        choice:cloudsync_base::remote_history::GroupRestoreChoice,target_absence_proof:&str,
        codec:&impl RecordCodec,fault:PackFaultBoundary,target_fence:&dyn Fn()->Result<()>,
        settle:&mut dyn FnMut(&ReferenceUnlistIntent,&Head)->Result<()>,
    )->Result<PackPublishOutcome>{
        use cloudsync_base::remote_recycle::{RecycleRoute,RecycleOpEvidence};
        ensure!(recycle.route!=RecycleRoute::ResticQualificationHold&&recycle.managed_operations.restore==RecycleOpEvidence::Qualified,"actual owned Pack group restore capability not qualified");
        self.publish_reference_current_removal(Some(group_id.into()),Some(choice),logical_id,revision,original_relative,logical_b3,target_absence_proof,codec,fault,target_fence,settle)
    }
    fn publish_reference_current_removal(&self,owned_group_id:Option<String>,restore_choice:Option<cloudsync_base::remote_history::GroupRestoreChoice>,
        logical_id:&str,revision:u64,relative:&str,logical_b3:&str,prior_projection_b3:&str,
        codec:&impl RecordCodec,fault:PackFaultBoundary,source_fence:&dyn Fn()->Result<()>,
        settle:&mut dyn FnMut(&ReferenceUnlistIntent,&Head)->Result<()>,
    )->Result<PackPublishOutcome>{
        ensure!(!self.v2_only,"fixture physical-v2 Pack owner cannot enter legacy successor");
        self.verify_active()?;
        ensure!(!self.active_intent_path().exists(),"unresolved Pack reference intent; HOLD before any successor");
        source_fence()?;
        let(head,wire)=self.observe_remote_head_readonly()?.context("Pack reference current head absent")?;
        let prior=self.read_reference_manifest_for_head(&head,&wire,codec)?;
        let unlist=ReferenceUnlistIntent{logical_id:logical_id.into(),revision,relative:relative.into(),logical_b3:logical_b3.into(),prior_projection_b3:prior_projection_b3.into(),owned_group_id,restore_choice};
        let next=unlist.plan(&prior)?;
        let mut mutation=P6Mutation::legacy();
        mutation.reference_schema=Some(2);
        self.commit_generation(Some((head,wire)),GenerationChange{
            reference_successor:Some(ReferenceMetadataSuccessor{action:ReferenceSuccessorAction::Unlist(unlist),prior,next}),reference_paths:None,stages:Vec::new(),entries:Vec::new(),moved:Vec::new(),dropped:BTreeSet::new(),held_singleton_paths:Vec::new(),
        },codec,fault,&mut mutation,&mut BTreeMap::new(),Some(source_fence),&mut ||Ok(()),Some(settle),None)
    }

    /// A single changed, already-packed stable logical file. No fresh
    /// singleton allocation, no old payload read or pack rewrite.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn publish_reference_current_replacement(&self,
        history:&cloudsync_base::remote_history::HistoryStatus,recycle:&cloudsync_base::remote_recycle::RecycleStatus,
        logical_id:&str,prior_revision:u64,relative:&str,prior_b3:&str,prior_projection_b3:&str,
        source_identity_digest:&str,new_b3:&str,selection_revision:u64,policy_revision:u64,split_revision:u64,desired:Format,encrypted:bool,key_version:Option<u32>,
        level:u32,target:usize,plain:&[u8],codec:&impl RecordCodec,fault:PackFaultBoundary,source_fence:&dyn Fn()->Result<()>,
        settle:&mut dyn FnMut(&ReferenceReplaceIntent,&Head,&Entry,&str)->Result<()>,
    )->Result<PackPublishOutcome>{
        use immutable_pack::reference_lifecycle::{PackedCurrentManagement,packed_current_management};
        ensure!(!self.v2_only,"fixture V2 Pack cannot enter legacy successor owner");
        self.verify_active()?;
        ensure!(!self.active_intent_path().exists(),"unresolved Pack reference intent; HOLD before replacement");
        source_fence()?;
        let mode=packed_current_management(history,recycle)?;
        let(head,wire)=self.observe_remote_head_readonly()?.context("Pack reference current head absent")?;
        let prior=self.read_reference_manifest_for_head(&head,&wire,codec)?;
        let prepared=prior.prepare_current_replacement(mode,prior.catalog().generation(),logical_id,prior_revision,relative,prior_b3,new_b3,policy_revision,desired,encrypted,key_version,level,target,plain,codec)?;
        let(stage,live,next)=prepared.into_parts();
        let action=ReferenceReplaceIntent{logical_id:logical_id.into(),prior_revision,relative:relative.into(),prior_b3:prior_b3.into(),prior_projection_b3:prior_projection_b3.into(),source_identity_digest:source_identity_digest.into(),selection_revision,policy_revision,split_revision,new_revision:live.member.identity.logical_revision,new_b3:new_b3.into(),new_bytes:live.member.identity.plain_len,capture_history:matches!(mode,PackedCurrentManagement::Owned{capture_history:true,..})};
        ensure!(action.plan(&prior,&live.member,stage.info())?==next,"reference replacement prepared successor differs");
        source_fence()?;
        let mut mutation=P6Mutation::legacy();mutation.reference_schema=Some(2);
        self.commit_generation(Some((head,wire)),GenerationChange{
            reference_successor:Some(ReferenceMetadataSuccessor{action:ReferenceSuccessorAction::Replace(action),prior,next}),reference_paths:None,stages:vec![stage],entries:vec![live.member],moved:Vec::new(),dropped:BTreeSet::new(),held_singleton_paths:Vec::new(),
        },codec,fault,&mut mutation,&mut BTreeMap::new(),Some(source_fence),&mut ||Ok(()),None,Some(settle))
    }

    /// Merges small packs of one directory, or of small sibling directories if
    /// that is not enough, so that fewer packs stay listed in the size-limited
    /// head. Copies stored bytes and deletes nothing.
    fn relieve_capacity(
        &self,
        prior: &(Head, RemoteDataPackHeadWire),
        pack_target_bytes: usize,
        codec: &impl RecordCodec,
        fault: PackFaultBoundary,
        source_fence: Option<&dyn Fn() -> Result<()>>,
    ) -> Result<Option<PackPublishOutcome>> {
        let (head, wire) = prior;
        if let Some(check)=source_fence{check()?;}
        let manifest = self.observe_manifest_readonly(&head.manifest, codec)?;
        let mut packs: BTreeMap<String, PackUse<immutable_pack::PackClass>> = manifest.packs.iter()
            .map(|(id, p)| (id.clone(), PackUse { group: p.class.clone(), payload: p.payload_len, live: 0 }))
            .collect();
        for e in manifest.entries.values() {
            packs.get_mut(&e.pack_id).context("missing record pack")?.live += e.stored_len;
        }
        if wire.pack_etags.is_empty(){return Ok(None);}
        let per_pack = head.pointer_bytes / wire.pack_etags.len() as u64 + 1;
        let surplus = (head.pointer_bytes - RELIEF_STOP_BYTES).div_ceil(per_pack) as usize;
        let limits = pack_maintenance::Limits { target: pack_target_bytes as u64, max_bytes: 32 * 1024 * 1024, max_groups: 8 };
        let (mut plan, freed) = pack_maintenance::plan_relief(&packs, surplus, limits);
        if freed < surplus {
            // Too many directories: small ones with the same parent share packs.
            let mut directories: BTreeMap<&str, u64> = BTreeMap::new();
            for e in manifest.entries.values() {
                *directories.entry(&e.identity.directory_id).or_default() += e.stored_len;
            }
            for e in manifest.entries.values() {
                if directories[e.identity.directory_id.as_str()] > SIBLING_BYTES {
                    packs.remove(&e.pack_id);
                }
            }
            packs.values_mut().for_each(|p| p.group.directory_id = None);
            let (shared, more) = pack_maintenance::plan_relief(&packs, surplus, limits);
            if more > freed {
                plan = shared;
            }
        }
        if plan.is_empty() {
            return Ok(None);
        }
        let (mut stages, mut moved) = (Vec::new(), Vec::new());
        for (class, ids) in plan {
            let mut records = Vec::new();
            for id in &ids {
                let mut live: Vec<&Entry> = manifest.entries.values().filter(|e| &e.pack_id == id).collect();
                live.sort_by_key(|e| e.offset);
                records.append(&mut self.read_stored_records(&manifest.packs[id],
                    wire.pack_etags.get(id).context("listed pack has no ETag")?, &live)?);
            }
            let mode = if class.directory_id.is_some() {
                GroupMode::Directory
            } else {
                // The records of one directory stay next to each other.
                records.sort_by(|a, b| a.directory_id().cmp(b.directory_id()));
                GroupMode::SmallSiblings { max_dir_bytes: SIBLING_BYTES as usize }
            };
            let (mut s, mut e) = PackBuilder::build_owned_data_parts(pack_target_bytes, records, mode, codec)?;
            stages.append(&mut s);
            moved.append(&mut e);
        }
        Ok(Some(self.commit_generation(Some(prior.clone()), GenerationChange {
            reference_successor:None,reference_paths:None, stages, entries: Vec::new(), moved, dropped: BTreeSet::new(), held_singleton_paths: Vec::new(),
        }, codec, fault, &mut P6Mutation::legacy(), &mut BTreeMap::new(), source_fence, &mut || Ok(()),None,None)?))
    }

    /// Stored records of one pack, in offset order, with one range per run.
    fn read_stored_records(
        &self,
        pack: &PackInfo,
        etag: &str,
        live: &[&Entry],
    ) -> Result<Vec<immutable_pack::Encoded>> {
        let (op, runtime) = self.s3_parts()?;
        let key = self.build_scope(None)?.pack_key(&pack.id)?;
        let mut out = Vec::with_capacity(live.len());
        let mut rest = live;
        while let Some(first) = rest.first() {
            let (mut n, mut end) = (0, first.offset);
            while let Some(e) = rest.get(n).filter(|e| {
                e.offset == end && (n == 0 || e.offset + e.stored_len - first.offset <= 8 * 1024 * 1024)
            }) {
                (n, end) = (n + 1, end + e.stored_len);
            }
            let (bytes, _) = s3_conditional_get_range_206_once(op, self.store.remote_http_security().context("S3 connection policy unavailable")?, runtime, &key, etag, first.offset,
                end - first.offset, pack.len, None, None)
                .map_err(|e| anyhow::anyhow!("read pack for merge failed: {e}"))?;
            for e in &rest[..n] {
                let at = (e.offset - first.offset) as usize;
                out.push(immutable_pack::Encoded::from_stored(e, bytes[at..at + e.stored_len as usize].to_vec())?);
            }
            rest = &rest[n..];
        }
        Ok(out)
    }

    /// Publishes one generation: immutable packs, sealed manifest, head CAS.
    /// `settle` runs once the head is proven, before the journal is cleared.
    #[allow(clippy::too_many_arguments)]
    fn commit_generation(
        &self,
        observed_prior: Option<(Head, RemoteDataPackHeadWire)>,
        change: GenerationChange,
        codec: &impl RecordCodec,
        fault: PackFaultBoundary,
        mutation: &mut P6Mutation<'_, '_, '_>,
        committed_entries: &mut BTreeMap<String, Entry>,
        source_fence: Option<&dyn Fn() -> Result<()>>,
        settle: &mut dyn FnMut() -> Result<()>,
        reference_settle:Option<&mut dyn FnMut(&ReferenceUnlistIntent,&Head)->Result<()>>,
        replacement_settle:Option<&mut dyn FnMut(&ReferenceReplaceIntent,&Head,&Entry,&str)->Result<()>>,
    ) -> Result<PackPublishOutcome> {
        let GenerationChange {
            reference_successor,reference_paths, stages: qualified_stages, entries: qualified_entries, moved, dropped, held_singleton_paths,
        } = change;
        let (op, runtime) = self.s3_parts()?;
        let (prior_head, prior_manifest, mut all_pack_etags) = match &observed_prior {
            None => (
                None,
                Manifest {
                    generation: 0,
                    binding_id: self.binding_id.clone(),
                    entries: BTreeMap::new(),
                    packs: BTreeMap::new(),
                    tombstones: BTreeMap::new(),
                },
                BTreeMap::new(),
            ),
            Some((h, h_wire)) => {
                let s = self.build_scope(Some(h.clone()))?;
                let m_key = s.historical_key(&h.manifest)?;
                let m_bytes = s3_conditional_get_full_once(
                    op,
                    self.store.remote_http_security().context("S3 connection policy unavailable")?,
                    runtime,
                    &m_key,
                    &h.manifest.etag,
                    S3_PREVIEW_MANIFEST_MAX,
                    Some(h.manifest.bytes),
                    Some(&h.manifest.digest),
                )
                .map_err(|e| anyhow::anyhow!("read prior Data pack manifest failed: {e}"))?;
                let m=if let Some(successor)=&reference_successor{
                    ensure!(h_wire.reference_schema==Some(2),"reference Pack predecessor schema differs");
                    let actual=s3_data_pack_scope::verify_reference_manifest(&s,&h.manifest,&m_bytes,codec)?;
                    ensure!(actual==successor.prior,"reference Pack predecessor changed");
                    actual.manifest().clone()
                }else{
                    ensure!(h_wire.reference_schema.is_none(),"reference Pack requires explicit successor");
                    s3_data_pack_scope::verify_manifest(&s,&h.manifest,&m_bytes,codec)?
                };
                h_wire.require_manifest_pack_closure(&m)?;
                (Some(h.clone()), m, h_wire.pack_etags.clone())
            }
        };

        ensure!(qualified_entries.iter().chain(moved.iter()).all(|e|e.identity.domain==Domain::Data),
            "Direct S3 data-only membership");
        // Relocation may change only pack ID/offset, never the logical revision,
        // encoded placement or authenticated stored bytes. Keep the upstream
        // capacity-relief invariant on top of the shared transition planner.
        for e in &moved {
            let (old,_) = immutable_pack::select_manifest_member(&prior_manifest,&e.identity.logical_id,Domain::Data)?;
            ensure!(old.identity==e.identity&&old.placement==e.placement
                &&old.stored_len==e.stored_len&&old.stored_digest==e.stored_digest,
                "a pack merge must keep the exact stored record");
        }
        let manifest=if let Some(successor)=&reference_successor{
            ensure!(mutation.reference_schema==Some(2)&&!mutation.is_v2()&&!self.v2_only&&prior_head.is_some()&&reference_paths.is_none()&&moved.is_empty()&&dropped.is_empty()&&held_singleton_paths.is_empty(),"reference successor cannot relocate or mix payload");
            ensure!(prior_manifest.generation.checked_add(1)==Some(successor.next.manifest().generation),"reference successor generation differs");
            match &successor.action{
                ReferenceSuccessorAction::Unlist(action)=>{
                    ensure!(qualified_stages.is_empty()&&qualified_entries.is_empty()&&successor.next.manifest().packs.iter().all(|(id,p)|prior_manifest.packs.get(id)==Some(p)),"reference metadata successor cannot create payload");
                    ensure!(action.plan(&successor.prior)?==successor.next,"reference successor exact unlist drift");
                },
                ReferenceSuccessorAction::Replace(action)=>{
                    ensure!(qualified_stages.len()==1&&qualified_entries.len()==1,"reference replacement requires exactly one new bounded member");
                    let pack=qualified_stages[0].info();let entry=&qualified_entries[0];
                    ensure!(!prior_manifest.packs.contains_key(&pack.id)&&successor.next.manifest().packs.iter().all(|(id,p)|prior_manifest.packs.get(id)==Some(p)||id==&pack.id&&p==pack)&&action.plan(&successor.prior,entry,pack)?==successor.next,"reference singleton replacement closure differs");
                },
            }
            successor.next.validate()?;
            successor.next.manifest().clone()
        }else{
            let mut manifest=immutable_pack::plan_manifest_transition(&prior_manifest,
                qualified_stages.iter().map(|p|p.info()),
                qualified_entries.iter().map(immutable_pack::PackManifestEdit::Put)
                    .chain(moved.iter().map(immutable_pack::PackManifestEdit::Relocate)))?;
            for id in &dropped {
                ensure!(manifest.entries.remove(&format!("data:{id}")).is_some(),"a dropped record is not listed");
            }
            // Legacy live-only closure. Reference successor already carries
            // all live/history/trash descriptors, including non-live packs.
            let listed:BTreeSet<String>=manifest.entries.values().map(|e|e.pack_id.clone()).collect();
            manifest.packs.retain(|id,_|listed.contains(id));
            manifest
        };
        all_pack_etags.retain(|id,_|manifest.packs.contains_key(id));
        immutable_pack::validate_manifest(&manifest)?;
        let reference_unlist=reference_successor.as_ref().and_then(|s|match &s.action{ReferenceSuccessorAction::Unlist(v)=>Some(v.clone()),_=>None});
        let reference_replace=reference_successor.as_ref().and_then(|s|match &s.action{ReferenceSuccessorAction::Replace(v)=>Some(v.clone()),_=>None});
        let reference=match (mutation.reference_schema,reference_paths,reference_successor){
            (None,None,None)=>None,
            (Some(2),None,Some(successor))=>Some(successor.next),
            (Some(2),Some(paths),None)=>{
                use immutable_pack::reference_lifecycle::{MemberReference,PackReferenceCatalog,ReferenceClass,ReferenceManifest};
                ensure!(mutation.is_v2()&&prior_head.is_none()&&manifest.generation==1&&moved.is_empty()&&dropped.is_empty()&&held_singleton_paths.is_empty()&&paths.len()==qualified_entries.len(),"reference Pack requires actual complete first publication; existing/partial head HOLD");
                let mut refs=Vec::new();let mut claimed=BTreeSet::new();
                for e in &qualified_entries{
                    ensure!(e.identity.logical_revision==1&&claimed.insert(e.identity.logical_id.clone()),"reference Pack repeated initial identity");
                    refs.push(MemberReference{relative:paths.get(&e.identity.logical_id).context("durable reference Pack path absent")?.clone(),member:e.clone(),class:ReferenceClass::Live});
                }
                let catalog=PackReferenceCatalog::from_complete_observation(manifest.binding_id.clone(),1,1,refs,claimed,&manifest.packs,true)?;
                Some(ReferenceManifest::new(manifest.clone(),catalog)?)
            }
            _=>bail!("reference Pack format not bound to actual P6 plan"),
        };
        let sealed_manifest=if let Some(combined)=&reference{codec.seal_reference_manifest(combined)?}else{codec.seal_manifest(&manifest)?};
        ensure!(
            !sealed_manifest.is_empty() && sealed_manifest.len() as u64 <= S3_PREVIEW_MANIFEST_MAX,
            "sealed Data pack manifest out of bounds"
        );
        let sealed_manifest_digest = hash_bytes(&sealed_manifest);
        let proposal_id = random_hex32()?;
        let scope_now = self.build_scope(prior_head.clone())?;

        // Bound both encodings before creating an intent or uploading anything.
        // All fields except the new ETags and fixed-width head digest are known.
        let mut head_wire = RemoteDataPackHeadWire {
            schema: 1,
            domain: "data-pack-v1".into(),
            repo_id: self.repo_id.clone(),
            binding_id: self.binding_id.clone(),
            generation: manifest.generation,
            manifest: HistoricalSeal {
                generation: manifest.generation,
                digest: sealed_manifest_digest.clone(),
                bytes: sealed_manifest.len() as u64,
                etag: max_json_etag(),
            },
            predecessor_head_etag: prior_head.as_ref().map(|h| h.etag.clone()),
            predecessor_manifest_digest: prior_head.as_ref().map(|h| h.manifest.digest.clone()),
            pack_etags: all_pack_etags.clone(),
            reference_schema:mutation.reference_schema,
        };
        for st in &qualified_stages {
            head_wire.pack_etags.insert(st.info().id.clone(), max_json_etag());
        }
        let mut baseline = PackBaselineRecord {
            schema: 1,
            proposal_id: proposal_id.clone(),
            generation: manifest.generation,
            head: Head {
                etag: max_json_etag(),
                pointer_digest: sealed_manifest_digest.clone(), // same fixed-width hex as head digest
                pointer_bytes: head_wire.bounded_bytes()?.len() as u64,
                manifest: head_wire.manifest.clone(),
            },
            pack_etags: head_wire.pack_etags.clone(),
            committed_logical_ids: qualified_entries
                .iter()
                .map(|e| e.identity.logical_id.clone())
                .collect(),
        };
        baseline.check_size()?;

        let intent = PackJournalIntent {
            schema: 1,
            proposal_id: proposal_id.clone(),
            repo_id: self.repo_id.clone(),
            binding_id: self.binding_id.clone(),
            owner_incarnation: self.owner_incarnation.clone(),
            remote_epoch: self.remote_epoch.clone(),
            expected_predecessor: prior_head.clone(),
            next_generation: manifest.generation,
            packs: qualified_stages.iter().map(|s| s.info().clone()).collect(),
            entries: qualified_entries.clone(),
            sealed_manifest_digest: sealed_manifest_digest.clone(),
            sealed_manifest_bytes: sealed_manifest.len() as u64,
            held_singleton_paths: held_singleton_paths.clone(),
            reference_schema:mutation.reference_schema,
            reference_unlist,reference_replace,
        };
        #[cfg(windows)]
        let allow_probe=self.active.is_none()&&!self.v2_only&&!mutation.is_v2();
        #[cfg(not(windows))]
        let allow_probe=true;
        let multipart=qualified_stages.iter().map(|s|s.info().len).max().and_then(|largest|
            member_upload::qualify(&self.store,largest,allow_probe));
        mutation.start_pack(&self.active_intent_path(), &intent)?;

        for st in &qualified_stages {
            // Immutable bounded final wire segments; no local pack spool.
            let pack_bytes=Buffer::from(st.parts().to_vec());
            ensure!(pack_bytes.len() as u64==st.info().len,"pack extent differs");
            let p_key = scope_now.pack_key(&st.info().id)?;
            self.verify_active()?;
            mutation.verify_for_put()?;
            let etag = match member_upload::upload_buffer(
                op,self.store.remote_http_security().context("S3 connection policy unavailable")?,runtime,&p_key,pack_bytes,&st.info().id,multipart,
            )? {
                ConditionalPutOutcome::Committed { etag, .. } => {
                    s3_conditional_verify_full_once(
                        op,
                        self.store.remote_http_security().context("S3 connection policy unavailable")?,
                        runtime,
                        &p_key,
                        &etag,
                        S3_PREVIEW_PACK_MAX,
                        st.info().len,
                        &st.info().id,
                    )
                    .map_err(|e| anyhow::anyhow!("immutable pack readback failed: {e}"))?;
                    etag
                }
                ConditionalPutOutcome::PreconditionFailed { .. } => self
                    .verify_remote_object_readonly(
                        &p_key,
                        st.info().len,
                        &st.info().id,
                        S3_PREVIEW_PACK_MAX,
                    )?
                    .context("occupied immutable pack disappeared during readback")?,
            };
            all_pack_etags.insert(st.info().id.clone(), etag);
        }
        mutation.write(
            &self.active_body_receipt_path(),
            &PackJournalBodyReceipt {
                proposal_id: proposal_id.clone(),
                pack_etags: all_pack_etags.clone(),
            },
        )?;

        if fault == PackFaultBoundary::DisconnectAfterPackBody {
            return Ok(PackPublishOutcome::InterruptedHold {
                proposal_id,
                boundary: "pack_body".into(),
                reason: "fault injected after pack body upload before immutable manifest".into(),
            });
        }

        let provisional_seal = HistoricalSeal {
            generation: manifest.generation,
            digest: sealed_manifest_digest.clone(),
            bytes: sealed_manifest.len() as u64,
            etag: "\"provisional\"".into(),
        };
        let hist_key = scope_now.historical_key(&provisional_seal)?;
        self.verify_active()?;
        mutation.verify_for_put()?;
        let manifest_etag = match s3_conditional_put_owned_once(
            op,
            self.store.remote_http_security().context("S3 connection policy unavailable")?,
            runtime,
            &hist_key,
            sealed_manifest.clone(),
            Some(sealed_manifest_digest.clone()),
            &Condition::IfNoneMatchStar,
        )? {
            ConditionalPutOutcome::Committed { etag, .. } => {
                s3_conditional_verify_full_once(
                    op,
                    self.store.remote_http_security().context("S3 connection policy unavailable")?,
                    runtime,
                    &hist_key,
                    &etag,
                    S3_PREVIEW_MANIFEST_MAX,
                    sealed_manifest.len() as u64,
                    &sealed_manifest_digest,
                )
                .map_err(|e| anyhow::anyhow!("immutable generation manifest readback failed: {e}"))?;
                etag
            }
            ConditionalPutOutcome::PreconditionFailed { .. } => self
                .verify_remote_object_readonly(
                    &hist_key,
                    sealed_manifest.len() as u64,
                    &sealed_manifest_digest,
                    S3_PREVIEW_MANIFEST_MAX,
                )?
                .context("occupied immutable manifest disappeared")?,
        };
        let verified_seal = HistoricalSeal {
            generation: manifest.generation,
            digest: sealed_manifest_digest.clone(),
            bytes: sealed_manifest.len() as u64,
            etag: manifest_etag,
        };
        mutation.write(
            &self.active_manifest_receipt_path(),
            &PackJournalManifestReceipt {
                proposal_id: proposal_id.clone(),
                manifest_seal: verified_seal.clone(),
            },
        )?;

        if fault == PackFaultBoundary::DisconnectAfterManifest {
            return Ok(PackPublishOutcome::InterruptedHold {
                proposal_id,
                boundary: "manifest".into(),
                reason: "fault injected after immutable manifest upload before head CAS".into(),
            });
        }

        let session_owner = AuthenticatedPackSessionOwner {
            scope: Mutex::new(scope_now.clone()),
            authorized_next_digest: Mutex::new(Some(verified_seal.digest.clone())),
            authorized_selected: Mutex::new(None),
        };
        let head_plan=if reference.is_some(){s3_data_pack_scope::authorize_reference_head(op,&session_owner,&verified_seal,&sealed_manifest,codec)?}
            else{s3_data_pack_scope::authorize_head(op,&session_owner,&verified_seal,&sealed_manifest,codec)?};
        head_wire.manifest = verified_seal.clone();
        head_wire.pack_etags = all_pack_etags.clone();
        head_wire.validate(&self.binding_id, &self.repo_id)?;
        head_wire.require_manifest_pack_closure(&manifest)?;
        let head_wire_bytes = match head_wire.bounded_bytes() {
            Ok(bytes) => bytes,
            Err(err) => {
                // No dispatch marker or head PUT yet. Only immutable orphans
                // can remain remote. Never discard a retained v2 SQL witness.
                if !mutation.is_v2() {
                    fs::remove_file(self.active_manifest_receipt_path())?;
                    fs::remove_file(self.active_body_receipt_path())?;
                    fs::remove_file(self.active_intent_path())?;
                }
                return Err(err);
            }
        };
        let head_wire_digest = hash_bytes(&head_wire_bytes);

        mutation.write(
            &self.active_head_dispatched_path(),
            &serde_json::json!({
                "proposal_id": &proposal_id,
                "generation": manifest.generation,
                "manifest_digest": &verified_seal.digest,
            }),
        )?;

        if fault == PackFaultBoundary::DisconnectAtHeadBeforeSend {
            return Ok(PackPublishOutcome::InterruptedHold {
                proposal_id,
                boundary: "head_before_send".into(),
                reason: "fault injected after head dispatch marker before network PUT".into(),
            });
        }

        if let Some(barrier) = &self.head_race_barrier {
            barrier.wait();
        }

        self.verify_active()?;
        mutation.verify_for_put()?;
        // Actual source content is consumed from an immutable bounded wire
        // plan. Revalidate its independent original B3 immediately before the
        // authenticated head CAS. A changed source retains the durable intent
        // and already-created immutable objects, never publishes the head.
        if let Some(Err(e))=source_fence.map(|check|check()){
            // This process knows that it sent no head request. A marker left
            // here would read as an unknown commit and stop all later uploads.
            if !mutation.is_v2(){fs::remove_file(self.active_head_dispatched_path())?;}
            return Err(e);
        }
        let head_etag = match s3_conditional_put_owned_once(
            op,
            self.store.remote_http_security().context("S3 connection policy unavailable")?,
            runtime,
            head_plan.key(),
            head_wire_bytes.clone(),
            Some(head_wire_digest.clone()),
            head_plan.condition(),
        ) {
            Ok(ConditionalPutOutcome::PreconditionFailed { status }) => {
                // Refused. The next recovery reads the head before it gives up.
                if !mutation.is_v2(){fs::remove_file(self.active_head_dispatched_path())?;}
                return Ok(PackPublishOutcome::ConflictHold {
                    proposal_id,
                    attempted_generation: manifest.generation,
                    http_status: status,
                });
            }
            Ok(ConditionalPutOutcome::Committed { etag, .. }) => etag,
            Err(e) if mutation.is_v2() => return Err(e),
            Err(e) => return Err(head_request_failed(&self.active_head_dispatched_path(), e)),
        };

        if fault == PackFaultBoundary::DisconnectAtHeadLostResponse {
            return Ok(PackPublishOutcome::InterruptedHold {
                proposal_id,
                boundary: "head_lost_response".into(),
                reason: "fault injected after head CAS committed on S3 before local receipt".into(),
            });
        }

        s3_conditional_verify_full_once(
            op,
            self.store.remote_http_security().context("S3 connection policy unavailable")?,
            runtime,
            head_plan.key(),
            &head_etag,
            HEAD_POINTER_MAX_BYTES,
            head_wire_bytes.len() as u64,
            &head_wire_digest,
        )
        .map_err(|e| anyhow::anyhow!("committed head readback failed: {e}"))?;

        let confirmed_head = Head {
            etag: head_etag,
            pointer_digest: head_wire_digest,
            pointer_bytes: head_wire_bytes.len() as u64,
            manifest: verified_seal,
        };
        mutation.write(
            &self.active_head_receipt_path(),
            &PackJournalHeadReceipt {
                proposal_id: proposal_id.clone(),
                head: confirmed_head.clone(),
                pack_etags: all_pack_etags.clone(),
            },
        )?;

        if fault == PackFaultBoundary::DisconnectBeforeBaseline {
            return Ok(PackPublishOutcome::InterruptedHold {
                proposal_id,
                boundary: "baseline".into(),
                reason: "fault injected after head receipt before local baseline settlement".into(),
            });
        }

        // Reuse the already-verified head, manifest wire bytes, and parsed manifest
        // across all entries in this batch (avoiding O(N) redundant head STAT/GET
        // and manifest GET/decrypt round-trips while keeping exact 206 range proof).
        let verified_scope = self.build_scope(Some(confirmed_head.clone()))?;
        for e in &qualified_entries {
            let cold = self.cold_read_with_verified_manifest_kind(
                &verified_scope,
                &confirmed_head,
                &confirmed_head.manifest,
                &sealed_manifest,
                &manifest,
                &all_pack_etags,
                &e.identity.logical_id,
                codec,reference.is_some(),
            )?;
            ensure!(
                cold.plaintext.len() as u64 == e.identity.plain_len
                    && cold.logical_blake3 == e.identity.plain_digest,
                "post-commit 206 cold range verification failed for {}",
                e.identity.logical_id
            );
        }

        baseline.head = confirmed_head.clone();
        baseline.pack_etags = all_pack_etags.clone();
        baseline.check_size()?;
        match (intent.reference_unlist.as_ref(),intent.reference_replace.as_ref(),reference_settle,replacement_settle){
            (None,None,None,None)=>settle()?,
            (Some(action),None,Some(project),None)=>project(action,&confirmed_head)?,
            (None,Some(action),None,Some(project))=>{
                let entry=qualified_entries.first().context("reference replacement terminal entry absent")?;
                let etag=all_pack_etags.get(&entry.pack_id).context("reference replacement terminal Pack ETag absent")?;
                project(action,&confirmed_head,entry,etag)?;
            },
            _=>bail!("reference Pack terminal projection callback differs from durable intent"),
        }
        let baseline_digest = if mutation.is_v2() {
            mutation.write(&self.latest_baseline_path(), &baseline)?
        } else {
            let d = write_json_atomic_replace(&self.latest_baseline_path(), &baseline)?;
            self.clear_active_journal_after_verified_baseline()?;
            d
        };

        *committed_entries = manifest.entries;
        Ok(PackPublishOutcome::Committed(
            CommittedPackGenerationReceipt {
                proposal_id,
                generation: confirmed_head.manifest.generation,
                head: confirmed_head,
                pack_count: qualified_stages.len(),
                entry_count: qualified_entries.len(),
                pack_etags: all_pack_etags,
                held_singleton_paths,
                baseline_digest,
                reference_schema:mutation.reference_schema,
            },
        ))
    }

    /// Explicit authenticated reference head observation. Never falls back to
    /// legacy manifests or activates writes/GC. The fetched bytes and head
    /// seal are the existing provider authority, including all member packs.
    pub(crate) fn observe_reference_head_readonly(&self,codec:&impl RecordCodec)->Result<(Head,immutable_pack::reference_lifecycle::ReferenceManifest)>{
        let (head,wire)=self.observe_remote_head_readonly()?.context("Data reference head absent")?;
        let combined=self.read_reference_manifest_for_head(&head,&wire,codec)?;
        ensure!(self.observe_remote_head_readonly()?.is_some_and(|(actual,actual_wire)|actual==head&&actual_wire==wire),"Data reference head changed during observation");
        Ok((head,combined))
    }
    /// Exact settled local P6 baseline and independently reobserved provider
    /// head/combined manifest. Absence, stale or orphan active evidence is
    /// HOLD. Metadata-only, no provider capability or physical GC assertion.
    pub(crate) fn observe_settled_reference_inventory(&self,codec:&impl RecordCodec)->Result<(Head,immutable_pack::reference_lifecycle::ReferenceManifest)>{
        self.with_settled_reference_inventory(codec,|head,combined|Ok((head,combined)))
    }
    pub(crate) fn with_settled_reference_inventory<T>(&self,codec:&impl RecordCodec,
        read:impl FnOnce(Head,immutable_pack::reference_lifecycle::ReferenceManifest)->Result<T>)->Result<T>{
        let no_pending=||->Result<()>{
            for path in [self.active_intent_path(),self.active_body_receipt_path(),self.active_manifest_receipt_path(),self.active_head_dispatched_path(),self.active_head_receipt_path()]{
                match fs::symlink_metadata(&path){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},_=>bail!("reference observer unresolved physical intent/receipt")}
            }
            Ok(())
        };
        no_pending()?;
        let path=self.latest_baseline_path();
        #[cfg(windows)] {cloudsync_base::managed_local_security::ordinary(&self.journal_dir(),true)?;cloudsync_base::managed_local_security::ordinary(&path,false)?;}
        let(baseline,pin)=read_json_bounded::<PackBaselineRecord>(&path,HEAD_POINTER_MAX_BYTES)?;
        baseline.check_size()?;
        let(head,wire)=self.observe_remote_head_readonly()?.context("reference observer actual head absent")?;
        ensure!(baseline.schema==1&&wire.reference_schema==Some(2)&&baseline.generation==head.manifest.generation&&baseline.head==head&&baseline.pack_etags==wire.pack_etags,"reference observer actual settled baseline/head differs");
        let combined=self.read_reference_manifest_for_head(&head,&wire,codec)?;
        let result=read(head.clone(),combined)?;
        ensure!(self.observe_remote_head_readonly()?.is_some_and(|(h,w)|h==head&&w==wire),"reference observer head changed");
        no_pending()?;
        let(actual,actual_pin)=read_json_bounded::<PackBaselineRecord>(&path,HEAD_POINTER_MAX_BYTES)?;
        ensure!(actual==baseline&&actual_pin==pin,"reference observer local baseline changed");
        Ok(result)
    }
    fn read_reference_manifest_for_head(&self,head:&Head,wire:&RemoteDataPackHeadWire,codec:&impl RecordCodec)->Result<immutable_pack::reference_lifecycle::ReferenceManifest>{
        ensure!(wire.reference_schema==Some(2)&&wire.manifest==head.manifest,"Data Pack reference head discriminator/seal differs");
        let (op,runtime)=self.s3_parts()?;
        let scope=self.build_scope(Some(head.clone()))?;
        let key=scope.historical_key(&head.manifest)?;
        let bytes=s3_conditional_get_full_once(op,self.store.remote_http_security().context("S3 connection policy unavailable")?,runtime,&key,&head.manifest.etag,S3_PREVIEW_MANIFEST_MAX,Some(head.manifest.bytes),Some(&head.manifest.digest))
            .map_err(|e|anyhow::anyhow!("read Data reference manifest failed: {e}"))?;
        let combined=s3_data_pack_scope::verify_reference_manifest(&scope,&head.manifest,&bytes,codec)?;
        ensure!(wire.pack_etags.len()==combined.manifest().packs.len()&&combined.manifest().packs.keys().all(|id|wire.pack_etags.get(id).is_some_and(|etag|s3_preview_strong_etag(etag))),"Data reference head pack ETag closure differs");
        Ok(combined)
    }
    pub fn observe_manifest_readonly(
        &self,
        seal: &HistoricalSeal,
        codec: &impl RecordCodec,
    ) -> Result<Manifest> {
        let (op, runtime) = self.s3_parts()?;
        let scope = self.build_scope(None)?;
        let m_key = scope.historical_key(seal)?;
        let m_wire = s3_conditional_get_full_once(
            op,
            self.store.remote_http_security().context("S3 connection policy unavailable")?,
            runtime,
            &m_key,
            &seal.etag,
            S3_PREVIEW_MANIFEST_MAX,
            Some(seal.bytes),
            Some(&seal.digest),
        )
        .map_err(|e| anyhow::anyhow!("read Data pack manifest failed: {e}"))?;
        s3_data_pack_scope::verify_manifest(&scope, seal, &m_wire, codec)
    }

    pub fn cold_read_current_record(
        &self,
        logical_id: &str,
        codec: &impl RecordCodec,
    ) -> Result<ColdRecordReadReceipt> {
        let (head, wire) = self
            .observe_remote_head_readonly()?
            .context("remote Data pack head absent")?;
        ensure!(wire.reference_schema.is_none(),"reference Pack requires explicit authenticated reader");
        self.cold_read_with_observed_head(&head, &head.manifest, &wire.pack_etags, logical_id, codec)
    }

    /// Exact V2 live-reference cold projection, no legacy fallback and no
    /// whole-pack reconstruction. Explicitly called for V2 only.
    pub(crate) fn cold_read_reference_current_record(&self,logical_id:&str,codec:&impl RecordCodec)->Result<ColdRecordReadReceipt>{
        let(head,wire)=self.observe_remote_head_readonly()?.context("Data Pack reference head absent")?;
        ensure!(wire.reference_schema==Some(2),"Data Pack reference head discriminator absent");
        let(op,runtime)=self.s3_parts()?;
        let scope=self.build_scope(Some(head.clone()))?;
        let key=scope.historical_key(&head.manifest)?;
        let body=s3_conditional_get_full_once(op,self.store.remote_http_security().context("S3 connection policy unavailable")?,runtime,&key,&head.manifest.etag,S3_PREVIEW_MANIFEST_MAX,Some(head.manifest.bytes),Some(&head.manifest.digest))
            .map_err(|e|anyhow::anyhow!("read current Data Pack reference manifest failed: {e}"))?;
        let combined=s3_data_pack_scope::verify_reference_manifest(&scope,&head.manifest,&body,codec)?;
        wire.require_manifest_pack_closure(combined.manifest())?;
        let result=self.cold_read_with_verified_manifest_kind(&scope,&head,&head.manifest,&body,combined.manifest(),&wire.pack_etags,logical_id,codec,true)?;
        ensure!(self.observe_remote_head_readonly()?.is_some_and(|(actual,actual_wire)|actual==head&&actual_wire==wire),"Data Pack reference head changed during cold projection");
        Ok(result)
    }
    /// Exact terminal group-restore selector. The current logical name can
    /// differ from the original authenticated physical placement. The recovery
    /// branch observes metadata only; never rerange a successfully hydrated file.
    pub(crate) fn read_restored_reference_member(&self,terminal:&Head,id:&str,revision:u64,target:&str,b3:&str,codec:&impl RecordCodec,body_required:impl FnOnce(&Entry)->Result<bool>)->Result<(Entry,BTreeMap<String,String>,Option<ColdRecordReadReceipt>)>{
        let(head,wire)=self.observe_remote_head_readonly()?.context("reference restore head absent")?;
        ensure!(&head==terminal&&wire.reference_schema==Some(2),"reference restore exact terminal head changed");
        let(op,runtime)=self.s3_parts()?;
        let scope=self.build_scope(Some(head.clone()))?;
        let key=scope.historical_key(&head.manifest)?;
        let body=s3_conditional_get_full_once(op,self.store.remote_http_security().context("S3 connection policy unavailable")?,runtime,&key,&head.manifest.etag,S3_PREVIEW_MANIFEST_MAX,Some(head.manifest.bytes),Some(&head.manifest.digest))
            .map_err(|e|anyhow::anyhow!("read restored reference manifest failed: {e}"))?;
        let combined=s3_data_pack_scope::verify_reference_manifest(&scope,&head.manifest,&body,codec)?;
        wire.require_manifest_pack_closure(combined.manifest())?;
        let(current,_)=combined.catalog().select(id,revision,&combined.manifest().packs)?;
        ensure!(current.class==cloudsync_formats::immutable_pack::reference_lifecycle::ReferenceClass::Live&&current.relative==target
            &&current.member.identity.plain_digest==b3&&current.member.identity.plain_len<=immutable_pack::MAX_RECORD as u64,
            "reference restored member differs from terminal action");
        let record=current.member.clone();
        let cold=if body_required(&record)?{
            Some(self.cold_read_with_verified_manifest_kind(&scope,&head,&head.manifest,&body,combined.manifest(),&wire.pack_etags,id,codec,true)?)
        }else{None};
        ensure!(self.observe_remote_head_readonly()?.is_some_and(|(actual,actual_wire)|actual==head&&actual_wire==wire),"reference restore terminal head changed during selection");
        Ok((record,wire.pack_etags,cold))
    }
    pub fn cold_read_historical_record(
        &self,
        historical_seal: &HistoricalSeal,
        pack_etags: &BTreeMap<String, String>,
        logical_id: &str,
        codec: &impl RecordCodec,
    ) -> Result<ColdRecordReadReceipt> {
        let (current_head, _) = self
            .observe_remote_head_readonly()?
            .context("remote Data pack head absent")?;
        self.cold_read_with_observed_head(
            &current_head,
            historical_seal,
            pack_etags,
            logical_id,
            codec,
        )
    }

    fn cold_read_with_observed_head(
        &self,
        current_head: &Head,
        target_seal: &HistoricalSeal,
        pack_etags: &BTreeMap<String, String>,
        logical_id: &str,
        codec: &impl RecordCodec,
    ) -> Result<ColdRecordReadReceipt> {
        ensure!(valid_hex64(logical_id), "invalid logical_id");
        let (op, runtime) = self.s3_parts()?;
        let scope = self.build_scope(Some(current_head.clone()))?;
        let m_key = scope.historical_key(target_seal)?;
        let m_wire = s3_conditional_get_full_once(
            op,
            self.store.remote_http_security().context("S3 connection policy unavailable")?,
            runtime,
            &m_key,
            &target_seal.etag,
            S3_PREVIEW_MANIFEST_MAX,
            Some(target_seal.bytes),
            Some(&target_seal.digest),
        )
        .map_err(|e| anyhow::anyhow!("cold manifest conditional read failed: {e}"))?;
        let manifest = s3_data_pack_scope::verify_manifest(&scope, target_seal, &m_wire, codec)?;
        self.cold_read_with_verified_manifest(
            &scope,
            current_head,
            target_seal,
            &m_wire,
            &manifest,
            pack_etags,
            logical_id,
            codec,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn cold_read_with_verified_manifest(
        &self,
        scope: &Scope,
        current_head: &Head,
        target_seal: &HistoricalSeal,
        m_wire: &[u8],
        manifest: &Manifest,
        pack_etags: &BTreeMap<String, String>,
        logical_id: &str,
        codec: &impl RecordCodec,
    ) -> Result<ColdRecordReadReceipt> {
        self.cold_read_with_verified_manifest_kind(scope,current_head,target_seal,m_wire,manifest,pack_etags,logical_id,codec,false)
    }
    #[allow(clippy::too_many_arguments)]
    fn cold_read_with_verified_manifest_kind(&self,scope:&Scope,current_head:&Head,target_seal:&HistoricalSeal,m_wire:&[u8],manifest:&Manifest,pack_etags:&BTreeMap<String,String>,logical_id:&str,codec:&impl RecordCodec,reference:bool)->Result<ColdRecordReadReceipt>{
        ensure!(valid_hex64(logical_id), "invalid logical_id");
        let (op, _) = self.s3_parts()?;
        let(entry,pack)=immutable_pack::select_manifest_member(manifest,logical_id,Domain::Data)?;
        let entry=entry.clone();let pack=pack.clone();
        let pack_etag = pack_etags
            .get(&pack.id)
            .context("pack strong ETag absent for selected record")?
            .clone();
        let selected = Selected {
            catalog_generation: current_head.manifest.generation,
            catalog_seal: current_head.manifest.digest.clone(),
            baseline_seal: current_head.pointer_digest.clone(),
            historical: target_seal.clone(),
            entry: entry.clone(),
            pack: pack.clone(),
            pack_etag,
        };
        let owner = Arc::new(AuthenticatedPackSessionOwner {
            scope: Mutex::new(scope.clone()),
            authorized_next_digest: Mutex::new(None),
            authorized_selected: Mutex::new(Some(selected.clone())),
        });
        let range_plan=if reference{
            s3_data_pack_scope::authorize_reference_current_range(op,owner.as_ref(),&selected,m_wire,codec)?
        }else{s3_data_pack_scope::authorize_range(op,owner.as_ref(),&selected,m_wire,codec)?};
        let (stored_slice, wire_receipt) =
            execute_authorized_data_pack_range(&self.store, owner, &range_plan)?;
        let plaintext =
            immutable_pack::decode_data_record_with_range_digest(
                &entry, &pack, &stored_slice, &wire_receipt.blake3_digest, codec,
            )?;
        Ok(ColdRecordReadReceipt {
            logical_blake3: entry.identity.plain_digest,
            logical_id: logical_id.to_owned(),
            generation: target_seal.generation,
            pack_id: pack.id,
            pack_len: pack.len,
            offset: entry.offset,
            stored_len: entry.stored_len,
            format: entry.identity.format,
            encrypted: entry.identity.encrypted,
            wire: wire_receipt,
            plaintext,
        })
    }
}

// ============================================================================
// Direct S3 Post-Transform Large-File Split V4 Publisher & Streaming 206 Reader
// ============================================================================

#[cfg(windows)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SplitFaultBoundary {
    #[default]
    None,
    DisconnectAfterPartBody,
    DisconnectAfterManifest,
    DisconnectAtHeadLostResponse,
    DisconnectBeforeBaseline,
}

#[cfg(windows)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteSplitMemberObject {
    pub role: PhysicalMemberRole,
    pub index: Option<u32>,
    pub offset_in_wire: u64,
    pub relative_path: String,
    pub s3_key: String,
    pub bytes: u64,
    pub blake3: String,
    pub etag: String,
}

#[cfg(windows)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteSplitGenerationEnvelope {
    pub schema: u32,
    pub domain: String,
    pub repo_id: String,
    pub binding_id: String,
    pub generation: u64,
    pub proposal_id: String,
    pub logical_name: String,
    pub logical_bytes: u64,
    pub logical_blake3: String,
    pub wire_bytes: u64,
    pub outcome: WireSplitOutcome,
    pub sealed_manifest_v4: Vec<u8>,
    pub members: Vec<RemoteSplitMemberObject>,
}

#[cfg(windows)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteSplitHeadWire {
    pub schema: u32,
    pub domain: String,
    pub repo_id: String,
    pub binding_id: String,
    pub generation: u64,
    pub envelope_seal: HistoricalSeal,
    pub predecessor_head_etag: Option<String>,
}

#[cfg(windows)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SplitJournalIntent {
    schema: u32,
    proposal_id: String,
    generation: u64,
    logical_name: String,
    logical_bytes: u64,
    logical_blake3: String,
    envelope_digest: String,
    envelope_bytes: u64,
    members: Vec<RemoteSplitMemberObject>,
    /// This publication writes a marker before its head request. Journals of
    /// older versions do not, so there a missing marker proves nothing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    marks_head_request: bool,
}

#[cfg(windows)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommittedSplitV4Receipt {
    pub proposal_id: String,
    pub generation: u64,
    pub logical_name: String,
    pub logical_bytes: u64,
    pub logical_blake3: String,
    pub wire_bytes: u64,
    pub outcome: WireSplitOutcome,
    pub data_parts_count: usize,
    pub sidecar_present: bool,
    pub head_etag: String,
    pub envelope_seal: HistoricalSeal,
}

#[cfg(windows)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum SplitPublishOutcome {
    Committed(CommittedSplitV4Receipt),
    ConflictHold {
        proposal_id: String,
        attempted_generation: u64,
        http_status: u16,
    },
    InterruptedHold {
        proposal_id: String,
        boundary: String,
        reason: String,
    },
}

#[cfg(windows)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reopen_state", rename_all = "snake_case")]
pub enum SplitReopenStatus {
    CleanIdle {
        remote_generation: u64,
    },
    HeldAtPartBody {
        proposal_id: String,
        verified_members: usize,
        expected_members: usize,
    },
    HeldAtManifest {
        proposal_id: String,
        envelope_on_remote: bool,
    },
    HeldMultiHeadOrUncommitted {
        proposal_id: String,
        remote_generation: u64,
    },
    ConfirmedRemoteCommittedBaselinePending {
        proposal_id: String,
        generation: u64,
        head_etag: String,
    },
}

#[cfg(windows)]
pub struct DirectS3SplitV4Session {
    store: Store,
    binding: Binding,
    binding_id: String,
    repo_id: String,
    state_dir: PathBuf,
    active:Option<HeldActiveSession>,
    v2_only:bool,
}

#[cfg(windows)]
impl DirectS3SplitV4Session {
    pub fn open_qualified(
        store: Store,
        binding: Binding,
        repo_id: &str,
        state_dir: &Path,
    ) -> Result<Self> {
        ensure!(valid_hex64(repo_id), "invalid Split V4 repo_id");
        let row = qualify_direct_pack_split_store(&store, "direct-split-open");
        ensure!(
            row.support.remote_pack_split_enabled(),
            "Direct Split V4 disabled for backend '{}': {:?}",
            row.backend_scheme,
            row.support
        );
        let binding_id = pack_binding(&binding)?;
        fs::create_dir_all(state_dir)?;
        Ok(Self {
            store,
            binding,
            binding_id,
            repo_id: repo_id.to_owned(),
            state_dir: state_dir.to_path_buf(),
            active:None,
            v2_only:false,
        })
    }

    pub(crate) fn open_from_active(grant:Arc<crate::direct_s3_catalog_enrollment::ActiveS3Grant>,logical:&str)->Result<Self>{
        grant.verify()?;let binding=grant.binding().clone();let binding_id=pack_binding(&binding)?;
        let repo_id=grant.repository_id("split",logical)?;let store=grant.store()?;
        let active=HeldActiveSession::new(grant,"split",logical)?;let state_dir=active.path.clone();
        Ok(Self{store,binding,binding_id,repo_id,state_dir,active:Some(active),v2_only:false})
    }
    fn open_v2(created:&SessionCreatedWitness)->Result<Self>{
        created.verify_current()?;ensure!(created.kind()=="split","v2 Split session role");
        let binding=created.binding().clone();let binding_id=pack_binding(&binding)?;
        Ok(Self{store:created.p6_store()?,binding,binding_id,repo_id:created.repository_id().to_owned(),
            state_dir:created.session_path().to_owned(),active:None,v2_only:true})
    }
    fn verify_active(&self)->Result<()>{if let Some(active)=&self.active{active.verify()?;}Ok(())}

    /// Open a Split V4 session after live S3 conditional CAS/206 qualification
    /// has already been verified for this `Store` in the current session.
    pub(crate) fn open_prequalified(
        store: Store,
        binding: Binding,
        repo_id: &str,
        state_dir: &Path,
    ) -> Result<Self> {
        ensure!(valid_hex64(repo_id), "invalid Split V4 repo_id");
        let Store::Remote { op, .. } = &store else {
            bail!("Direct Split V4 requires an S3 Store");
        };
        ensure!(
            op.info().scheme() == "s3" && op.info().root().len() > 1,
            "Direct Split V4 requires a dedicated non-root S3 prefix"
        );
        let binding_id = pack_binding(&binding)?;
        fs::create_dir_all(state_dir)?;
        Ok(Self {
            store,
            binding,
            binding_id,
            repo_id: repo_id.to_owned(),
            state_dir: state_dir.to_path_buf(),
            active: None,
            v2_only: false,
        })
    }

    fn s3_parts(&self) -> Result<(&Operator, &Arc<tokio::runtime::Runtime>)> {
        self.verify_active()?;
        let Store::Remote { op, runtime, .. } = &self.store else {
            bail!("S3 Remote Store required");
        };
        Ok((op, runtime))
    }

    pub fn namespace(&self) -> String {
        format!("data-split/{}/{}", self.binding_id, self.repo_id)
    }
    pub fn head_key(&self) -> String {
        format!("{}/head", self.namespace())
    }
    fn envelope_key(&self, generation: u64, digest: &str) -> String {
        format!("{}/generations/{generation:020}/{digest}", self.namespace())
    }
    fn member_key(&self, proposal_id: &str, idx: usize, blake3: &str) -> String {
        format!(
            "{}/proposals/{proposal_id}/members/{idx:06}-{blake3}",
            self.namespace()
        )
    }
    fn journal_dir(&self) -> PathBuf {
        self.state_dir.join("s3-data-split-journal")
    }
    fn active_intent_path(&self) -> PathBuf {
        self.journal_dir().join("active-split-intent.json")
    }
    fn active_parts_receipt_path(&self) -> PathBuf {
        self.journal_dir().join("active-split-parts-receipt.json")
    }
    fn active_head_dispatched_path(&self) -> PathBuf {
        self.journal_dir().join("active-split-head-dispatched.marker")
    }
    fn active_head_receipt_path(&self) -> PathBuf {
        self.journal_dir().join("active-split-head-receipt.json")
    }
    /// The intent goes last: until then the others still explain it.
    fn clear_active_journal(&self) -> Result<()> {
        for p in [
            self.active_head_receipt_path(),
            self.active_parts_receipt_path(),
            self.active_head_dispatched_path(),
            self.active_intent_path(),
        ] {
            if p.exists() {
                fs::remove_file(&p)?;
            }
        }
        Ok(())
    }
    fn latest_baseline_path(&self) -> PathBuf {
        self.journal_dir().join("latest-split-baseline.json")
    }

    pub fn observe_remote_split_head_readonly(&self) -> Result<Option<(String, RemoteSplitHeadWire)>> {
        let (op, runtime) = self.s3_parts()?;
        let h_key = self.head_key();
        let meta = match cloudsync_transfer_io::wait_on(&runtime, op.stat(&h_key)) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let etag = meta
            .etag()
            .context("remote Split V4 head missing ETag")?
            .to_owned();
        ensure!(
            meta.is_file()
                && meta.content_length() > 0
                && meta.content_length() <= HEAD_POINTER_MAX_BYTES
                && s3_preview_strong_etag(&etag),
            "remote Split V4 head metadata invalid"
        );
        let raw = s3_conditional_get_full_once(
            op,
            self.store.remote_http_security().context("S3 connection policy unavailable")?,
            runtime,
            &h_key,
            &etag,
            HEAD_POINTER_MAX_BYTES,
            Some(meta.content_length()),
            None,
        )
        .map_err(|e| anyhow::anyhow!("read Split V4 head failed: {e}"))?;
        let wire: RemoteSplitHeadWire = serde_json::from_slice(&raw)?;
        ensure!(
            wire.schema == 1
                && wire.domain == "data-split-v4"
                && wire.repo_id == self.repo_id
                && wire.binding_id == self.binding_id
                && wire.envelope_seal.valid()
                && wire.generation == wire.envelope_seal.generation,
            "invalid RemoteSplitHeadWire"
        );
        Ok(Some((etag, wire)))
    }

    pub fn reopen_split_inspect(&self) -> Result<SplitReopenStatus> {
        let remote = self.observe_remote_split_head_readonly()?;
        if !self.active_intent_path().exists() {
            return Ok(SplitReopenStatus::CleanIdle {
                remote_generation: remote.map_or(0, |(_, w)| w.generation),
            });
        }
        let (intent, _) =
            read_json_bounded::<SplitJournalIntent>(&self.active_intent_path(), SPLIT_ENVELOPE_MAX_BYTES)?;
        if let Some((ref etag, ref w)) = remote {
            if w.generation == intent.generation && w.envelope_seal.digest == intent.envelope_digest {
                return Ok(SplitReopenStatus::ConfirmedRemoteCommittedBaselinePending {
                    proposal_id: intent.proposal_id,
                    generation: w.generation,
                    head_etag: etag.clone(),
                });
            }
            if w.generation >= intent.generation {
                return Ok(SplitReopenStatus::HeldMultiHeadOrUncommitted {
                    proposal_id: intent.proposal_id,
                    remote_generation: w.generation,
                });
            }
        }
        let (op, runtime) = self.s3_parts()?;
        let mut verified_members = 0usize;
        for m in &intent.members {
            if let Ok(meta) = cloudsync_transfer_io::wait_on(&runtime, op.stat(&m.s3_key)) {
                if meta.is_file() && meta.content_length() == m.bytes {
                    verified_members += 1;
                }
            }
        }
        if !self.active_parts_receipt_path().exists() || verified_members < intent.members.len() {
            return Ok(SplitReopenStatus::HeldAtPartBody {
                proposal_id: intent.proposal_id,
                verified_members,
                expected_members: intent.members.len(),
            });
        }
        let env_key = self.envelope_key(intent.generation, &intent.envelope_digest);
        let env_present = cloudsync_transfer_io::wait_on(&runtime, op.stat(&env_key))
            .is_ok_and(|m| m.is_file() && m.content_length() == intent.envelope_bytes);
        Ok(SplitReopenStatus::HeldAtManifest {
            proposal_id: intent.proposal_id,
            envelope_on_remote: env_present,
        })
    }

    /// Ends an interrupted publication once its outcome is proven, without any
    /// upload. Returns the state when it is not proven and the journal stays.
    pub(crate) fn resolve_interrupted(&self) -> Result<Option<SplitReopenStatus>> {
        ensure!(!self.v2_only,"v2 Split legacy settlement refused");
        let status = self.reopen_split_inspect()?;
        let proven = match &status {
            SplitReopenStatus::CleanIdle { .. } => return Ok(None),
            SplitReopenStatus::ConfirmedRemoteCommittedBaselinePending { .. } => {
                self.settle_confirmed_split_baseline_readonly()?;
                return Ok(None);
            }
            // The head moved on, so the conditional PUT can no longer apply.
            SplitReopenStatus::HeldMultiHeadOrUncommitted { .. } => true,
            _ => !self.head_request_possible()?,
        };
        if !proven {
            return Ok(Some(status));
        }
        self.clear_active_journal()?;
        Ok(None)
    }

    /// False only if the journal proves that the head request was never sent,
    /// or that the storage refused it.
    fn head_request_possible(&self) -> Result<bool> {
        // The parts receipt is durable before the envelope and the head.
        if !self.active_parts_receipt_path().exists() {
            return Ok(false);
        }
        let (intent, _) =
            read_json_bounded::<SplitJournalIntent>(&self.active_intent_path(), SPLIT_ENVELOPE_MAX_BYTES)?;
        Ok(!intent.marks_head_request || self.active_head_dispatched_path().exists())
    }

    /// Explains to the user a publication that is not settled.
    pub(crate) fn hold_text(&self, status: &SplitReopenStatus) -> Result<String> {
        let proven = matches!(status, SplitReopenStatus::HeldMultiHeadOrUncommitted { .. }
            | SplitReopenStatus::ConfirmedRemoteCommittedBaselinePending { .. });
        if proven || !self.head_request_possible()? {
            return Ok(format!("an upload of a large file was interrupted; the next sync settles it [{status:?}]"));
        }
        Ok(format!("{} [{status:?}]", unknown_head_text(&self.active_head_dispatched_path())))
    }

    pub fn settle_confirmed_split_baseline_readonly(&self) -> Result<()> {
        ensure!(!self.v2_only,"v2 Split legacy settlement refused");
        let st = self.reopen_split_inspect()?;
        let SplitReopenStatus::ConfirmedRemoteCommittedBaselinePending {
            proposal_id,
            generation,
            head_etag,
        } = st
        else {
            bail!("cannot settle Split V4 baseline in state {st:?}");
        };
        write_json_atomic_replace(
            &self.latest_baseline_path(),
            &serde_json::json!({
                "schema": 1,
                "proposal_id": proposal_id,
                "generation": generation,
                "head_etag": head_etag,
            }),
        )?;
        self.clear_active_journal()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn publish_large_file_split_v4(
        &self,
        source_path: &Path,
        logical_name: &str,
        transform: CombinedTransformSpec,
        content_key: Option<&ContentKeyMaterial<'_>>,
        split_mode: &LargeSplitMode,
        limits: LargeScaleLimits,
        manifest_codec: &LargeChunkManifestCodecV4,
        fault: SplitFaultBoundary,
    ) -> Result<SplitPublishOutcome> {
        ensure!(!self.v2_only,"v2 Split requires the typed SQL dispatch path");
        self.publish_large_file_split_v4_inner(source_path,logical_name,transform,content_key,split_mode,limits,manifest_codec,fault,&mut P6Mutation::legacy())
    }

    pub(crate) fn publish_large_file_split_v4_v2<'a,'w,'s>(armed:ArmedV2<'a,'w,'s>,source_path:&Path,logical_name:&str,split_mode:&LargeSplitMode,manifest_codec:&LargeChunkManifestCodecV4)
        ->Result<(Self,CommittedSplitV4Receipt,DispatchArmedV2<'a,'w,'s>,P6V2RetainedReceipts)>{
        ensure!(armed.crypt_split_recipe().is_none()&&armed.zstd_split_recipe().is_none(),"v2 raw Split requires raw durable recipe");
        armed.verify_split_input(source_path,logical_name,split_mode)?;let session=Self::open_v2(armed.created_witness())?;
        let mut mutation=P6Mutation::v2(armed);
        let result=session.publish_large_file_split_v4_inner(source_path,logical_name,CombinedTransformSpec::raw(),None,split_mode,
            LargeScaleLimits::standard_large(),manifest_codec,SplitFaultBoundary::None,&mut mutation)?;
        let SplitPublishOutcome::Committed(receipt)=result else{bail!("v2 Split not committed; HOLD")};
        let(gate,retained)=mutation.finish_v2()?;Ok((session,receipt,gate,retained))
    }

    pub(crate) fn publish_crypt_split_v4_v2<'a,'w,'s>(armed:ArmedV2<'a,'w,'s>,source_path:&Path,logical_name:&str,split_mode:&LargeSplitMode,
        manifest_codec:&LargeChunkManifestCodecV4,master:&str)
        ->Result<(Self,CommittedSplitV4Receipt,DispatchArmedV2<'a,'w,'s>,P6V2RetainedReceipts,crate::direct::direct_processor_dispatch::CryptSplitContentKeyV2)>{
        use crate::direct::direct_processor_dispatch::CryptSplitContentKeyV2;
        armed.verify_split_input(source_path,logical_name,split_mode)?;
        ensure!(armed.zstd_split_recipe().is_none(),"v2 crypt does not admit Zstd");
        let recipe=armed.crypt_split_recipe().context("v2 explicit crypt Split durable recipe required")?;
        let key=CryptSplitContentKeyV2::derive(master,armed.content_key_parameters(),armed.content_binding(),recipe)?;
        let key_version=recipe.key_version();let session=Self::open_v2(armed.created_witness())?;
        let mut mutation=P6Mutation::v2(armed);let material=key.material()?;
        let result=session.publish_large_file_split_v4_inner(source_path,logical_name,CombinedTransformSpec::crypt_only(key_version),Some(&material),split_mode,
            LargeScaleLimits::standard_large(),manifest_codec,SplitFaultBoundary::None,&mut mutation)?;
        let SplitPublishOutcome::Committed(receipt)=result else{bail!("v2 crypt Split not committed; HOLD")};
        drop(material);let(gate,retained)=mutation.finish_v2()?;Ok((session,receipt,gate,retained,key))
    }

    pub(crate) fn publish_zstd_split_v4_v2<'a,'w,'s>(armed:ArmedV2<'a,'w,'s>,source_path:&Path,logical_name:&str,split_mode:&LargeSplitMode,
        manifest_codec:&LargeChunkManifestCodecV4,stage:&crate::direct::direct_processor_dispatch::HeldZstdSplitStageV2<'_>)
        ->Result<(Self,CommittedSplitV4Receipt,DispatchArmedV2<'a,'w,'s>,P6V2RetainedReceipts)>{
        armed.verify_split_input(source_path,logical_name,split_mode)?;
        ensure!(armed.crypt_split_recipe().is_none()&&armed.zstd_split_recipe()==Some(stage.recipe()),
            "v2 Zstd exact staged durable recipe required");
        let(source_id,logical_bytes,logical_b3)=armed.split_source_basis()?;
        let expected=wps365_sdk::transform::ExpectedLogical{len:logical_bytes,blake3:*blake3::Hash::from_hex(&logical_b3)?.as_bytes()};
        let session=Self::open_v2(armed.created_witness())?;
        // Already encoded primary remains the only full wire inode. Measure
        // the exact remote member ranges and seal the manifest without local
        // split-part files; no transform is replayed, no role is copied.
        let limits=LargeScaleLimits::standard_large();
        let prepared=large_file_streaming_chunk::prepare_remote_staged_zstd_split_v4(source_path,&source_id,logical_name,expected,
            split_mode,limits,&session.binding,&session.repo_id,manifest_codec,stage)?;
        let manifest=manifest_codec.open(prepared.sealed(),limits)?;
        ensure!(&manifest==prepared.manifest(),"v2 staged remote Zstd sealed manifest differs");
        let recipe=stage.recipe();let side=manifest.sidecar_group.as_ref().context("v2 Zstd sealed sidecar missing")?;
        ensure!(manifest.logical_bytes==logical_bytes&&manifest.logical_blake3==logical_b3
            &&manifest.data_group.wire_name==recipe.wire_name()&&manifest.data_group.wire_bytes==recipe.wire_bytes()
            &&manifest.data_group.wire_blake3==recipe.wire_blake3()
            &&matches!(manifest.data_group.outcome,WireSplitOutcome::Split{data_parts} if data_parts==recipe.primary_parts())
            &&side.wire_name==recipe.sidecar_name()&&side.wire_bytes==recipe.sidecar_bytes()
            &&side.wire_blake3==recipe.sidecar_blake3()&&matches!(side.outcome,WireSplitOutcome::PassThrough),
            "v2 staged remote Zstd actual layout differs from durable measured recipe");
        let sealed=prepared.sealed().to_vec();let mut mutation=P6Mutation::v2(armed);let mut replay=None;
        let source_fence=||stage.verify_source_for_remote(source_path,&source_id,logical_bytes,&logical_b3);
        let mut member_body=|member:Option<&PhysicalMemberRecord>|->Result<Option<Buffer>>{
            if let Some(member)=member{
                if replay.is_none(){source_fence()?;replay=Some(prepared.start(stage)?);}
                stage.verify_generation()?;
                let body=replay.as_mut().context("v2 staged remote Zstd replay absent")?.read_member(member,SPLIT_PART_MAX_BYTES)?;
                stage.verify_generation()?;Ok(Some(body))
            }else{
                replay.as_mut().context("v2 staged remote Zstd replay never started")?.finish()?;
                stage.verify_generation()?;Ok(None)
            }
        };
        // Exactly one actual bounded remote member in memory; common typed
        // P6 dispatch/conditional PUT/readback/visibility CAS remains authority.
        let result=session.publish_split_manifest_inner(manifest,sealed,limits,SplitFaultBoundary::None,&mut mutation,
            &mut member_body,Some(&source_fence),true)?;
        let SplitPublishOutcome::Committed(receipt)=result else{bail!("v2 Zstd Split not committed; HOLD")};
        stage.verify()?;let(gate,retained)=mutation.finish_v2()?;Ok((session,receipt,gate,retained))
    }

    #[allow(clippy::too_many_arguments)]
    fn publish_large_file_split_v4_inner(
        &self,
        source_path: &Path,
        logical_name: &str,
        transform: CombinedTransformSpec,
        content_key: Option<&ContentKeyMaterial<'_>>,
        split_mode: &LargeSplitMode,
        limits: LargeScaleLimits,
        manifest_codec: &LargeChunkManifestCodecV4,
        fault: SplitFaultBoundary,
        mutation:&mut P6Mutation<'_,'_,'_>,

    ) -> Result<SplitPublishOutcome> {
        self.verify_active()?;
        ensure!(
            !self.active_intent_path().exists(),
            "unresolved Split V4 journal exists; inspect on reopen (no blind replay)"
        );
        let canonical_source = source_path
            .canonicalize()
            .with_context(|| format!("canonicalize Split V4 source_path {}", source_path.display()))?;
        if let Some(stage)=zstd_stage{
            // Direct no-spool downstream path (OUT-22): measure and stream
            // bounded member parts directly from the already-sealed compressed
            // LEAF without creating `cs-p6-split-stage-*` or writing any local
            // member part files on disk.
            ensure!(mutation.is_v2(),"v2 Zstd stage cannot be published by legacy path");
            let prepared=large_file_streaming_chunk::prepare_remote_split_v4_from_zstd_stage(
                &canonical_source,logical_name,split_mode,limits,(&self.binding,&self.repo_id,manifest_codec),stage)?;
            let sealed_v4=prepared.sealed().to_vec();
            let opened_v4:LargeChunkManifestV4=manifest_codec.open(&sealed_v4,limits)?;
            ensure!(&opened_v4==prepared.manifest()&&opened_v4.logical_name==logical_name,
                "v2 Zstd remote Split manifest mismatch");
            let recipe=stage.recipe();
            let side=opened_v4.sidecar_group.as_ref().context("v2 Zstd actual sealed sidecar missing")?;
            ensure!(opened_v4.data_group.wire_name==recipe.wire_name()&&opened_v4.data_group.wire_bytes==recipe.wire_bytes()
                &&opened_v4.data_group.wire_blake3==recipe.wire_blake3()
                &&matches!(opened_v4.data_group.outcome,WireSplitOutcome::Split{data_parts} if data_parts==recipe.primary_parts())
                &&side.wire_name==recipe.sidecar_name()&&side.wire_bytes==recipe.sidecar_bytes()
                &&side.wire_blake3==recipe.sidecar_blake3()&&matches!(side.outcome,WireSplitOutcome::PassThrough),
                "v2 Zstd sealed actual layout differs from durable measured recipe");
            stage.verify()?;
            let mut reader=None;
            let mut member_body=|member:Option<&PhysicalMemberRecord>|->Result<Option<Buffer>>{
                if let Some(member)=member{
                    stage.verify()?;
                    if reader.is_none(){reader=Some(prepared.start_with_data_reader(Box::new(stage.reader()?))?);}
                    Ok(Some(reader.as_mut().context("v2 Zstd remote replay absent")?.read_member(member,SPLIT_PART_MAX_BYTES)?))
                }else{
                    reader.as_mut().context("v2 Zstd remote replay never started")?.finish()?;
                    stage.verify()?;
                    Ok(None)
                }
            };
            let stage_fence=||stage.verify();
            return self.publish_split_manifest_inner(opened_v4,sealed_v4,limits,fault,mutation,&mut member_body,Some(&stage_fence),true);
        }
        let stage_base = tempfile::Builder::new()
            .prefix("cs-p6-split-stage-")
            .tempdir_in(&self.state_dir)?;
        let dest_dir = stage_base.path().join("dest");
        let journal_dir = stage_base.path().join("journal");
        fs::create_dir_all(&dest_dir)?;
        fs::create_dir_all(&journal_dir)?;
        let dest_dir = dest_dir.canonicalize()?;
        let journal_dir = journal_dir.canonicalize()?;

        let export_out = large_file_streaming_chunk::export_large_streaming_recoverable(
            &canonical_source,
            logical_name,
            &dest_dir,
            &journal_dir,
            transform,
            content_key,
            split_mode,
            limits,
            Some((&self.binding, &self.repo_id, manifest_codec)),
            FaultInjection::None,
        )?;
        let ExportOutcome::Committed(export_receipt) = export_out else {
            bail!("local post-transform Split V4 staging did not commit: {export_out:?}");
        };
        let sealed_v4 = export_receipt
            .sealed_manifest_v4
            .clone()
            .context("missing sealed_manifest_v4")?;
        let opened_v4: LargeChunkManifestV4 = manifest_codec.open(&sealed_v4, limits)?;
        ensure!(
            opened_v4.logical_name == logical_name
                && opened_v4.logical_blake3 == export_receipt.logical_blake3,
            "opened V4 manifest mismatch"
        );

        let mut member_body=|member:Option<&PhysicalMemberRecord>|->Result<Option<Buffer>>{
            let Some(member)=member else{return Ok(None)};
            let bytes=read_staged_payload(&dest_dir.join(&member.relative_path),member.bytes)?;
            Ok(Some(Buffer::from(bytes)))
        };
        self.publish_split_manifest_inner(opened_v4,sealed_v4,limits,fault,mutation,&mut member_body,None,false)
    }

    /// Direct remote publish from a known no-spool wire recipe. The first
    /// actual member read is lazy, after the durable complete intent.
    pub(crate) fn publish_remote_split_v4(&self,
        prepared:&large_file_streaming_chunk::PreparedRemoteSplitV4,limits:LargeScaleLimits,
        manifest_codec:&LargeChunkManifestCodecV4,fault:SplitFaultBoundary,
        source_fence:&dyn Fn()->Result<()>)->Result<SplitPublishOutcome>{
        ensure!(!self.v2_only,"v2 Split must use its typed catalog dispatch");
        self.verify_active()?;
        ensure!(!self.active_intent_path().exists(),"unresolved Split V4 journal; HOLD no replay");
        let sealed=prepared.sealed().to_vec();
        let manifest=manifest_codec.open(&sealed,limits)?;
        ensure!(&manifest==prepared.manifest(),"prepared remote Split manifest changed");
        let mut reader=None;
        let mut member_body=|member:Option<&PhysicalMemberRecord>|->Result<Option<Buffer>>{
            if let Some(member)=member{
                if reader.is_none(){reader=Some(prepared.start()?);}
                Ok(Some(reader.as_mut().context("remote replay absent")?.read_member(member,SPLIT_PART_MAX_BYTES)?))
            }else{
                reader.as_mut().context("remote replay never started")?.finish()?;
                Ok(None)
            }
        };
        self.publish_split_manifest_inner(manifest,sealed,limits,fault,&mut P6Mutation::legacy(),
            &mut member_body,Some(source_fence),true)
    }

    #[allow(clippy::too_many_arguments)]
    fn publish_split_manifest_inner(&self,manifest:LargeChunkManifestV4,sealed_v4:Vec<u8>,
        limits:LargeScaleLimits,fault:SplitFaultBoundary,mutation:&mut P6Mutation<'_,'_,'_>,
        member_body:&mut dyn FnMut(Option<&PhysicalMemberRecord>)->Result<Option<Buffer>>,
        source_fence:Option<&dyn Fn()->Result<()>>,sequential_only:bool)->Result<SplitPublishOutcome>{
        self.verify_active()?;
        ensure!(!self.active_intent_path().exists(),"unresolved Split V4 journal; HOLD no replay");
        limits.validate()?;
        let logical_name=manifest.logical_name.as_str();
        let prior = self.observe_remote_split_head_readonly()?;
        if self.active.is_some()||mutation.is_v2(){ensure!(prior.is_none(),"active fresh Split publication observed an existing head; HOLD without successor");}
        let next_gen = prior.as_ref().map_or(1, |(_, w)| w.generation + 1);

        let mut all_local_members: Vec<&PhysicalMemberRecord> =
            manifest.data_group.members.iter().collect();
        if let Some(ref sc) = manifest.sidecar_group {
            all_local_members.extend(sc.members.iter());
        }

        let mut planned_members = Vec::with_capacity(all_local_members.len());
        for (idx, m) in all_local_members.iter().enumerate() {
            ensure!(
                m.bytes > 0 && m.bytes <= SPLIT_PART_MAX_BYTES,
                "split physical member '{}' size {} out of bounds",
                m.relative_path,
                m.bytes
            );
            planned_members.push(RemoteSplitMemberObject {
                role: m.role,
                index: m.index,
                offset_in_wire: m.offset_in_wire,
                relative_path: m.relative_path.clone(),
                s3_key: self.member_key(&manifest.proposal_id, idx, &m.blake3),
                bytes: m.bytes,
                blake3: m.blake3.clone(),
                etag: String::new(),
            });
        }

        let preliminary_intent = SplitJournalIntent {
            schema: 1,
            proposal_id: manifest.proposal_id.clone(),
            generation: next_gen,
            logical_name: logical_name.to_owned(),
            logical_bytes: manifest.logical_bytes,
            logical_blake3: manifest.logical_blake3.clone(),
            envelope_digest: String::new(),
            envelope_bytes: 0,
            members: planned_members.clone(),
            marks_head_request: !mutation.is_v2(),
        };
        // An older version that settled a journal does not know this file.
        if !mutation.is_v2() && self.active_head_dispatched_path().exists() {
            fs::remove_file(self.active_head_dispatched_path())?;
        }
        let multipart=member_upload::qualify(&self.store,
            planned_members.iter().map(|pm|pm.bytes).max().unwrap_or(0),
            self.active.is_none()&&!self.v2_only&&!mutation.is_v2());
        mutation.start_split(&self.active_intent_path(), &preliminary_intent)?;

        let (op, runtime) = self.s3_parts()?;
        // The complete immutable member list has one durable intent. Authorize
        // each bounded window on the SQL owner, drain all concurrent physical
        // writes, then place verified ETags back in exact manifest order.
        let mut pool=cloudsync_base::transfer::FileBatches::default();
        // The sequential SDK replay is held only once and only one bounded
        // final remote member is in RAM at a time. Legacy private local
        // exporter may preserve its existing independent file concurrency.
        let width=if sequential_only{1}else{cloudsync_base::transfer::limits().files};
        for (batch_i,batch) in planned_members.chunks_mut(width).enumerate() {
            let mut bodies=Vec::with_capacity(batch.len());
            for (offset,pm) in batch.iter().enumerate() {
                let member=all_local_members[batch_i*width+offset];
                ensure!(member.relative_path==pm.relative_path&&member.blake3==pm.blake3&&member.bytes==pm.bytes,
                    "remote Split member descriptor differs");
                let bytes=member_body(Some(member))?.context("Split member body absent")?;
                ensure!(bytes.len() as u64==pm.bytes,"Split member actual extent differs");
                bodies.push((pm,bytes));
            }
            self.verify_active()?;
            mutation.verify_for_put()?;
            let receipts=pool.run(bodies, |(pm,bytes)| {
                let etag = match member_upload::upload_buffer(
                    op,self.store.remote_http_security().context("S3 connection policy unavailable")?,runtime,&pm.s3_key,bytes,&pm.blake3,multipart,
                )? {
                    ConditionalPutOutcome::Committed { etag, .. } => {
                        s3_conditional_verify_full_once(
                            op,
                            self.store.remote_http_security().context("S3 connection policy unavailable")?,
                            runtime,
                            &pm.s3_key,
                            &etag,
                            SPLIT_PART_MAX_BYTES,
                            pm.bytes,
                            &pm.blake3,
                        )
                        .map_err(|e| anyhow::anyhow!("split member readback failed: {e}"))?;
                        etag
                    }
                    ConditionalPutOutcome::PreconditionFailed { .. } => {
                        bail!("fresh proposal split member key '{}' unexpectedly occupied", pm.s3_key)
                    }
                };
                Ok(etag)
            })?;
            for (pm,receipt) in batch.iter_mut().zip(receipts){pm.etag=receipt?;}
        }

        ensure!(member_body(None)?.is_none(),"unexpected body after complete remote Split replay");
        let envelope = RemoteSplitGenerationEnvelope {
            schema: 1,
            domain: "data-split-v4".into(),
            repo_id: self.repo_id.clone(),
            binding_id: self.binding_id.clone(),
            generation: next_gen,
            proposal_id: manifest.proposal_id.clone(),
            logical_name: logical_name.to_owned(),
            logical_bytes: manifest.logical_bytes,
            logical_blake3: manifest.logical_blake3.clone(),
            wire_bytes: manifest.data_group.wire_bytes,
            outcome: manifest.data_group.outcome,
            sealed_manifest_v4: sealed_v4,
            members: planned_members.clone(),
        };
        let env_bytes = serde_json::to_vec(&envelope)?;
        let env_len = env_bytes.len() as u64;
        let env_digest = hash_bytes(&env_bytes);

        let updated_intent = SplitJournalIntent {
            envelope_digest: env_digest.clone(),
            envelope_bytes: env_len,
            members: planned_members.clone(),
            ..preliminary_intent
        };
        if mutation.is_v2() {
            mutation.write(&self.active_intent_path(), &updated_intent)?;
        } else {
            // Atomic replace avoids a crash window where deleting active-split-intent.json
            // before recreating it would lose the durable hold on restart.
            write_json_atomic_replace(&self.active_intent_path(), &updated_intent)?;
        }
        if fault == SplitFaultBoundary::DisconnectAfterPartBody {
            return Ok(SplitPublishOutcome::InterruptedHold {
                proposal_id: manifest.proposal_id,
                boundary: "part_body".into(),
                reason: "fault injected at split part body boundary before parts receipt".into(),
            });
        }

        mutation.write(&self.active_parts_receipt_path(), &planned_members)?;

        let env_key = self.envelope_key(next_gen, &env_digest);
        self.verify_active()?;
        mutation.verify_for_put()?;
        let env_etag = match s3_conditional_put_owned_once(
            op,
            self.store.remote_http_security().context("S3 connection policy unavailable")?,
            runtime,
            &env_key,
            env_bytes,
            Some(env_digest.clone()),
            &Condition::IfNoneMatchStar,
        )? {
            ConditionalPutOutcome::Committed { etag, .. } => {
                s3_conditional_verify_full_once(
                    op,
                    self.store.remote_http_security().context("S3 connection policy unavailable")?,
                    runtime,
                    &env_key,
                    &etag,
                    SPLIT_ENVELOPE_MAX_BYTES,
                    env_len,
                    &env_digest,
                )
                .map_err(|e| anyhow::anyhow!("split generation envelope readback failed: {e}"))?;
                etag
            }
            ConditionalPutOutcome::PreconditionFailed { status } => {
                bail!("split generation envelope unexpectedly occupied (HTTP {status})")
            }
        };

        if fault == SplitFaultBoundary::DisconnectAfterManifest {
            return Ok(SplitPublishOutcome::InterruptedHold {
                proposal_id: manifest.proposal_id,
                boundary: "split_manifest".into(),
                reason: "fault injected after split generation envelope before head CAS".into(),
            });
        }

        let env_seal = HistoricalSeal {
            generation: next_gen,
            digest: env_digest,
            bytes: env_len,
            etag: env_etag,
        };
        let head_wire = RemoteSplitHeadWire {
            schema: 1,
            domain: "data-split-v4".into(),
            repo_id: self.repo_id.clone(),
            binding_id: self.binding_id.clone(),
            generation: next_gen,
            envelope_seal: env_seal.clone(),
            predecessor_head_etag: prior.as_ref().map(|(tag, _)| tag.clone()),
        };
        let head_bytes = serde_json::to_vec(&head_wire)?;
        let head_len = head_bytes.len() as u64;
        let head_digest = hash_bytes(&head_bytes);
        let cond = match &prior {
            None => Condition::IfNoneMatchStar,
            Some((tag, _)) => Condition::IfMatch(tag.clone()),
        };
        let marker = self.active_head_dispatched_path();
        if !mutation.is_v2() {
            write_json_atomic_once(&marker, &serde_json::json!({
                "proposal_id": &manifest.proposal_id,
                "generation": next_gen,
            }))?;
        }
        self.verify_active()?;
        mutation.verify_for_put()?;
        // Revalidate the actual original content/owner immediately before
        // the only visibility boundary. No blind replay on a failure.
        if let Some(Err(e))=source_fence.map(|check|check()){
            if !mutation.is_v2(){fs::remove_file(&marker)?;}
            return Err(e);
        }
        let head_etag = match s3_conditional_put_owned_once(
            op,
            self.store.remote_http_security().context("S3 connection policy unavailable")?,
            runtime,
            &self.head_key(),
            head_bytes,
            Some(head_digest.clone()),
            &cond,
        ) {
            Ok(ConditionalPutOutcome::PreconditionFailed { status }) => {
                if !mutation.is_v2(){fs::remove_file(&marker)?;}
                return Ok(SplitPublishOutcome::ConflictHold {
                    proposal_id: manifest.proposal_id,
                    attempted_generation: next_gen,
                    http_status: status,
                });
            }
            Ok(ConditionalPutOutcome::Committed { etag, .. }) => etag,
            Err(e) if mutation.is_v2() => return Err(e),
            Err(e) => return Err(head_request_failed(&marker, e)),
        };

        if fault == SplitFaultBoundary::DisconnectAtHeadLostResponse {
            return Ok(SplitPublishOutcome::InterruptedHold {
                proposal_id: manifest.proposal_id,
                boundary: "split_head_lost_response".into(),
                reason: "fault injected after split head CAS committed on S3 before local receipt".into(),
            });
        }

        s3_conditional_verify_full_once(
            op,
            self.store.remote_http_security().context("S3 connection policy unavailable")?,
            runtime,
            &self.head_key(),
            &head_etag,
            HEAD_POINTER_MAX_BYTES,
            head_len,
            &head_digest,
        )
        .map_err(|e| anyhow::anyhow!("split head readback failed: {e}"))?;

        mutation.write(
            &self.active_head_receipt_path(),
            &serde_json::json!({
                "proposal_id": &manifest.proposal_id,
                "generation": next_gen,
                "head_etag": &head_etag,
            }),
        )?;

        if fault == SplitFaultBoundary::DisconnectBeforeBaseline {
            return Ok(SplitPublishOutcome::InterruptedHold {
                proposal_id: manifest.proposal_id,
                boundary: "split_baseline".into(),
                reason: "fault injected after split head receipt before baseline".into(),
            });
        }

        if mutation.is_v2(){
            let st=self.reopen_split_inspect()?;
            let SplitReopenStatus::ConfirmedRemoteCommittedBaselinePending{proposal_id,generation,head_etag:tag}=st
                else{bail!("v2 Split final baseline readback not confirmed; HOLD")};
            ensure!(proposal_id==manifest.proposal_id&&generation==next_gen&&tag==head_etag,"v2 Split final readback mismatch");
            mutation.write(&self.latest_baseline_path(),&serde_json::json!({"schema":1,"proposal_id":proposal_id,"generation":generation,"head_etag":tag}))?;
        }else{self.settle_confirmed_split_baseline_readonly()?;}
        let data_parts_count = planned_members
            .iter()
            .filter(|m| matches!(m.role, PhysicalMemberRole::DataChunk | PhysicalMemberRole::DataPlain))
            .count();

        Ok(SplitPublishOutcome::Committed(CommittedSplitV4Receipt {
            proposal_id: manifest.proposal_id,
            generation: next_gen,
            logical_name: logical_name.to_owned(),
            logical_bytes: manifest.logical_bytes,
            logical_blake3: manifest.logical_blake3,
            wire_bytes: manifest.data_group.wire_bytes,
            outcome: manifest.data_group.outcome,
            data_parts_count,
            sidecar_present: manifest.sidecar_group.is_some(),
            head_etag,
            envelope_seal: env_seal,
        }))
    }

    // A historical envelope is a physical address/ETag projection, not a
    // substitute for the sealed manifest. Qualify every field and exact
    // deterministic proposal member key before any payload or marker read.
    fn verify_cold_member_projection(&self,env:&RemoteSplitGenerationEnvelope,m:&LargeChunkManifestV4)->Result<()> {
        ensure!(env.wire_bytes==m.data_group.wire_bytes&&env.outcome==m.data_group.outcome,
            "Split V4 envelope wire layout differs from sealed manifest");
        let expected=m.data_group.members.iter().chain(m.sidecar_group.iter().flat_map(|g|g.members.iter()));
        let count=m.data_group.members.len()+m.sidecar_group.as_ref().map_or(0,|g|g.members.len());
        ensure!(env.members.len()==count,"Split V4 envelope member count differs from sealed manifest");
        let mut names=BTreeSet::new();let mut keys=BTreeSet::new();
        for (idx,(sealed,actual)) in expected.zip(&env.members).enumerate(){
            ensure!(sealed.role==actual.role&&sealed.index==actual.index&&sealed.offset_in_wire==actual.offset_in_wire
                &&sealed.relative_path==actual.relative_path&&sealed.bytes==actual.bytes&&sealed.blake3==actual.blake3
                &&names.insert(actual.relative_path.to_lowercase())&&keys.insert(actual.s3_key.as_str())
                &&actual.s3_key==self.member_key(&m.proposal_id,idx,&sealed.blake3)&&s3_preview_strong_etag(&actual.etag),
                "Split V4 envelope member differs from sealed manifest or scoped proposal");
        }
        Ok(())
    }

    // BLAKE3 is authoritative for native logical recovery. Only a declared
    // compatibility marker earns a *verified marker receipt*: actually read
    // the exact small object and qualify its selected legacy metadata field.
    // We never hash the full payload again with a legacy algorithm here.
    fn verify_cold_compatibility_markers(&self,op:&Operator,runtime:&tokio::runtime::Runtime,
        env:&RemoteSplitGenerationEnvelope,m:&LargeChunkManifestV4)->Result<BTreeSet<String>> {
        use cloudsync_formats::large_file_streaming_chunk::{ExternalChunkFormat,OpenListChecksumMarker,RcloneHashMode};
        use cloudsync_base::large_file_chunk::{RcloneMetadata,RCLONE_META_READ_MAX};
        let hex_width=|s:&str,n:usize|s.len()==n&&s.bytes().all(|b|b.is_ascii_hexdigit());
        let mut verified=BTreeSet::new();
        for (group,role) in std::iter::once((&m.data_group,PhysicalMemberRole::CommitMarker))
            .chain(m.sidecar_group.iter().map(|g|(g,PhysicalMemberRole::SidecarCommitMarker))){
            let markers:Vec<_>=env.members.iter().filter(|p|p.role==role).collect();
            if group.outcome==WireSplitOutcome::PassThrough{
                ensure!(markers.is_empty()&&group.wire_md5.is_empty()&&group.wire_sha1.is_empty(),
                    "Split V4 pass-through carries unexpected compatibility evidence");
                continue;
            }
            let LargeSplitMode::Explicit(cfg)=&m.split_mode else{bail!("Split V4 marker without explicit split format")};
            let max=match &cfg.format{
                ExternalChunkFormat::RcloneChunker{hash_mode:RcloneHashMode::None,..}=>{
                    ensure!(group.wire_md5.is_empty()&&group.wire_sha1.is_empty(),"native Off Rclone carries legacy checksum evidence; HOLD");
                    // Native structural marker is declared but not needed by
                    // logical recovery. No extra IO and no verified receipt.
                    continue;
                }
                ExternalChunkFormat::RcloneChunker{hash_mode:RcloneHashMode::Md5,..}=>{
                    ensure!(hex_width(&group.wire_md5,32)&&group.wire_sha1.is_empty(),"Split V4 selected Rclone MD5 differs; HOLD");
                    RCLONE_META_READ_MAX as u64
                }
                ExternalChunkFormat::RcloneChunker{hash_mode:RcloneHashMode::Sha1,..}=>{
                    ensure!(hex_width(&group.wire_sha1,40)&&group.wire_md5.is_empty(),"Split V4 selected Rclone SHA1 differs; HOLD");
                    RCLONE_META_READ_MAX as u64
                }
                ExternalChunkFormat::OpenListFolder{store_hashes:false,checksum_marker:None,..}=>{
                    ensure!(markers.is_empty()&&group.wire_md5.is_empty()&&group.wire_sha1.is_empty(),"native Off OpenList carries legacy marker evidence; HOLD");
                    continue;
                }
                ExternalChunkFormat::OpenListFolder{store_hashes:true,checksum_marker:Some(OpenListChecksumMarker::Sha256),..}=>{
                    ensure!(group.wire_md5.is_empty()&&group.wire_sha1.is_empty(),"Split V4 selected OpenList SHA256 differs; HOLD");1
                }
                // Builds up to 2 January 2027 named three one-byte objects after the MD5,
                // SHA1 and SHA256 of the stored bytes. They are members of the signed
                // manifest, which also holds the BLAKE3 of every part and of the content;
                // that proves the file. Nothing is computed from or taken from the names.
                ExternalChunkFormat::OpenListFolder{store_hashes:true,checksum_marker:None,..}=>{
                    ensure!(markers.len()==3&&markers.iter().all(|m|m.bytes==1)&&hex_width(&group.wire_md5,32)&&hex_width(&group.wire_sha1,40),
                        "Split V4 checksum marks of an older build are incomplete; HOLD");
                    continue;
                }
                ExternalChunkFormat::OpenListFolder{..}=>bail!("Split V4 checksum marks contradict their layout; HOLD"),
            };
            let [marker]=markers.as_slice() else{bail!("Split V4 exact selected compatibility marker missing or ambiguous")};
            ensure!(marker.bytes>0&&marker.bytes<=max,"Split V4 compatibility marker exceeds exact bound");
            self.verify_active()?;
            let bytes=s3_conditional_get_full_once(op,self.store.remote_http_security().context("S3 connection policy unavailable")?,runtime,&marker.s3_key,&marker.etag,max,Some(marker.bytes),Some(&marker.blake3))
                .map_err(|e|anyhow::anyhow!("Split V4 actual compatibility marker read failed: {e}"))?;
            match &cfg.format{
                ExternalChunkFormat::RcloneChunker{hash_mode,txn,..}=>{
                    let meta=RcloneMetadata::parse(&bytes)?;
                    let parts=group.members.iter().filter(|p|p.index.is_some()).count();
                    ensure!(marker.relative_path==group.wire_name&&meta.size==group.wire_bytes&&meta.nchunks as usize==parts
                        &&meta.txn==*txn&&meta.ver==if txn.is_some(){2}else{1}
                        &&meta.blake3.as_deref().is_none_or(|b|b.eq_ignore_ascii_case(&group.wire_blake3))
                        &&match hash_mode{
                            RcloneHashMode::Md5=>meta.sha1.is_none()&&meta.md5.as_deref().is_some_and(|h|h.eq_ignore_ascii_case(&group.wire_md5)),
                            RcloneHashMode::Sha1=>meta.md5.is_none()&&meta.sha1.as_deref().is_some_and(|h|h.eq_ignore_ascii_case(&group.wire_sha1)),
                            RcloneHashMode::None=>false,
                        },"Split V4 actual Rclone compatibility marker differs from sealed selection");
                }
                ExternalChunkFormat::OpenListFolder{prefix,suffix,..}=>{
                    let start=format!("{prefix}{}/hash_sha256_",group.wire_name);
                    ensure!(bytes==[0u8]&&marker.relative_path.strip_prefix(&start).and_then(|p|p.strip_suffix(suffix))
                        .is_some_and(|h|hex_width(h,64)),"Split V4 actual OpenList marker differs from sealed SHA256 selection");
                }
            }
            self.verify_active()?;
            ensure!(verified.insert(marker.s3_key.clone()),"Split V4 duplicate verified compatibility marker");
        }
        Ok(verified)
    }

    pub fn cold_read_split_v4_to_path(
        &self,
        target_seal: Option<&HistoricalSeal>,
        content_key: Option<&ContentKeyMaterial<'_>>,
        manifest_codec: &LargeChunkManifestCodecV4,
        output_path: &Path,
        limits: LargeScaleLimits,
    ) -> Result<(ImportReceipt, Vec<VerifiedRangeWireReceipt>)> {
        let (op, runtime) = self.s3_parts()?;
        let seal = match target_seal {
            Some(s) => {
                ensure!(s.valid(), "invalid target Split V4 historical seal");
                s.clone()
            }
            None => {
                let (_, head_wire) = self
                    .observe_remote_split_head_readonly()?
                    .context("remote Split V4 head absent")?;
                head_wire.envelope_seal
            }
        };
        let env_key = self.envelope_key(seal.generation, &seal.digest);
        let env_raw = s3_conditional_get_full_once(
            op,
            self.store.remote_http_security().context("S3 connection policy unavailable")?,
            runtime,
            &env_key,
            &seal.etag,
            SPLIT_ENVELOPE_MAX_BYTES,
            Some(seal.bytes),
            Some(&seal.digest),
        )
        .map_err(|e| anyhow::anyhow!("read Split V4 generation envelope failed: {e}"))?;
        let env: RemoteSplitGenerationEnvelope = serde_json::from_slice(&env_raw)?;
        ensure!(
            env.schema == 1
                && env.domain == "data-split-v4"
                && env.repo_id == self.repo_id
                && env.binding_id == self.binding_id
                && env.generation == seal.generation,
            "Split V4 generation envelope identity mismatch"
        );
        let opened_m = manifest_codec.open(&env.sealed_manifest_v4, limits)?;
        ensure!(
            opened_m.proposal_id == env.proposal_id
                && opened_m.logical_name == env.logical_name
                && opened_m.logical_bytes == env.logical_bytes
                && opened_m.logical_blake3 == env.logical_blake3,
            "Split V4 envelope disagrees with authenticated V4 manifest"
        );

        self.verify_cold_member_projection(&env,&opened_m)?;
        // Actual selected marker proofs precede output creation and payload
        // reads. Native Off does not perform any additional marker request.
        let verified_markers=self.verify_cold_compatibility_markers(op,runtime,&env,&opened_m)?;

        let mut data_parts: Vec<RemoteSplitMemberObject> = env
            .members
            .iter()
            .filter(|m| matches!(m.role, PhysicalMemberRole::DataChunk | PhysicalMemberRole::DataPlain))
            .cloned()
            .collect();
        data_parts.sort_by_key(|m| (m.offset_in_wire, m.index));
        ensure!(!data_parts.is_empty(), "Split V4 envelope has zero data parts");

        let sidecar_parts: Vec<RemoteSplitMemberObject> = env
            .members
            .iter()
            .filter(|m| matches!(m.role, PhysicalMemberRole::SidecarPlain | PhysicalMemberRole::SidecarChunk))
            .cloned()
            .collect();
        let mut sidecar_wire_buf = Vec::new();
        for sp in &sidecar_parts {
            let b = s3_conditional_get_full_once(
                op,
                self.store.remote_http_security().context("S3 connection policy unavailable")?,
                runtime,
                &sp.s3_key,
                &sp.etag,
                SPLIT_PART_MAX_BYTES,
                Some(sp.bytes),
                Some(&sp.blake3),
            )
            .map_err(|e| anyhow::anyhow!("Split V4 sidecar read failed: {e}"))?;
            sidecar_wire_buf.extend_from_slice(&b);
        }

        // Payload members are verified by the exact conditional streams
        // before decode returns. A structural native Off marker remains
        // declaration-only: do not report it as an actually verified member.
        let verified_member_records: Vec<PhysicalMemberRecord> = env
            .members
            .iter()
            .filter(|m|!matches!(m.role,PhysicalMemberRole::CommitMarker|PhysicalMemberRole::SidecarCommitMarker)
                ||verified_markers.contains(&m.s3_key))
            .map(|m| PhysicalMemberRecord {
                role: m.role,
                index: m.index,
                offset_in_wire: m.offset_in_wire,
                relative_path: m.relative_path.clone(),
                bytes: m.bytes,
                blake3: m.blake3.clone(),
                win32_file_id: format!("s3:{}", m.etag),
            })
            .collect();

        let range_receipts = Arc::new(Mutex::new(Vec::new()));
        let mut data_stream = split_stream::Reader::new(
            op.clone(),self.store.remote_http_security().context("S3 connection policy unavailable")?,runtime.clone(),data_parts,range_receipts.clone(),
        );

        let mut side_cursor = io::Cursor::new(sidecar_wire_buf);
        let side_reader_opt: Option<&mut dyn Read> = if opened_m.sidecar_group.is_some() {
            Some(&mut side_cursor)
        } else {
            None
        };

        let out_parent = output_path
            .parent()
            .context("output_path parent directory required")?;
        let canonical_out_parent = out_parent
            .canonicalize()
            .with_context(|| format!("canonicalize Split V4 output parent {}", out_parent.display()))?;
        let canonical_output_path = canonical_out_parent
            .join(output_path.file_name().context("output_path filename required")?);

        let import_receipt = large_file_streaming_chunk::decode_verified_v4_stream_to_path(
            &env.sealed_manifest_v4,
            manifest_codec,
            content_key,
            side_reader_opt,
            &mut data_stream,
            verified_member_records,
            &canonical_output_path,
            limits,
        )?;
        let collected = range_receipts.lock().unwrap().clone();
        Ok((import_receipt, collected))
    }
}

#[cfg(windows)]
#[path="direct_s3_split_stream.rs"]
mod split_stream;

#[cfg(windows)]
#[path="direct_s3_split_readonly_digest_v2.rs"]
mod split_readonly_digest_v2;
#[cfg(windows)]
#[path="direct_s3_p6_readonly_v2.rs"]
mod p6_readonly_v2;
#[cfg(windows)]
#[doc(hidden)] pub use p6_readonly_v2::{verify_v2_current_group_on_store,recheck_v2_current_group_on_store,CurrentV2ReadOnlyGroupProof,CurrentV2ReadOnlySourceProof,CurrentV2ReadOnlyLayoutFact,CurrentV2PackLayoutFact,CurrentV2SplitLayoutFact};
