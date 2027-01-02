//! Direct S3 Logical Head Namespace Separation, Identity Binding, and One-Shot
//! Conditional CAS Transport Adapter (R2-4).
//!
//! Responsibilities & boundaries:
//! - Strictly separates logical head namespaces across `DataPack` (`data-pack/...`),
//!   `DataSplit` (`data-split/...`), `Preview` (`preview/...`), and ordinary `Raw`
//!   (`files/...`). Processor domains never write into `files/...` or
//!   `.cloudsync-direct/...` and never fall back to `Raw`.
//! - Binds exact backend/repository/path/selection/policy/domain/source identity
//!   and revisions into every immutable manifest and conditional head pointer.
//! - Provides a one-shot non-retrying conditional S3 transport adapter (`If-None-Match: *`,
//!   exact strong `If-Match`, HTTP 412 classification, strict `206 Partial Content`
//!   verified range reads) over `opendal::Operator` without adding any local SQLite
//!   owner or schema (local durable SQLite owner/CAS remains owned by internal E).

use cloudsync_base::model::valid_path;
use crate::remote_store::Store;
use anyhow::{bail, ensure, Context, Result};
use axum::http::{self, header};
use futures_util::StreamExt;
use opendal::raw::oio::ReadStream;
use opendal::{
    Buffer, ErrorKind, HttpBody, HttpTransport, HttpTransporter, OperationContext, Operator,
};
use opendal_http_transport_reqwest::ReqwestTransport;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

pub const MAX_HEAD_POINTER_BYTES: u64 = 65_536;
pub const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_IMMUTABLE_OBJECT_BYTES: u64 = 64 * 1024 * 1024;
pub const COLD_READ_RANGE_CHUNK_BYTES: u64 = 1024 * 1024;

/// Validate a lowercase 64-char hex digest (non-zero).
pub fn is_valid_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes().any(|b| b != b'0')
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validate an RFC 9110 strong quoted ETag (`"..."`), rejecting weak `W/"..."`.
pub fn is_strong_etag(s: &str) -> bool {
    s.len() >= 3
        && s.len() <= 256
        && s.starts_with('"')
        && s.ends_with('"')
        && s[1..s.len() - 1]
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'"')
}

pub fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// Canonicalize and validate a user logical path, rejecting reserved Direct S3
/// internal prefixes and processor namespace prefixes.
pub fn canonicalize_logical_path(path: &str) -> Result<String> {
    ensure!(
        !path.is_empty() && path.len() <= 4096 && valid_path(path),
        "invalid logical path '{path}'"
    );
    let canonical = path.to_ascii_lowercase();
    ensure!(
        valid_path(&canonical),
        "canonical logical path invalid '{path}'"
    );
    let first = canonical.split('/').next().unwrap_or("");
    ensure!(
        !matches!(first, "data-pack" | "data-split" | "preview" | "files")
            && !canonical
                .split('/')
                .any(|c| c == ".cloudsync-direct" || c.starts_with(".cloudsync-upload-")),
        "logical path '{path}' collides with reserved namespace prefix"
    );
    Ok(canonical)
}

/// Independent logical head domains.
///
/// Every domain maps to a strictly disjoint top-level S3 prefix:
/// - `DataPack`  -> `data-pack/...`
/// - `DataSplit` -> `data-split/...`
/// - `Preview`   -> `preview/...`
/// - `Raw`       -> `files/...` (ordinary Direct legacy index contract only)
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogicalHeadDomain {
    DataPack,
    DataSplit,
    Preview,
    Raw,
}

impl LogicalHeadDomain {
    pub const fn namespace_root(self) -> &'static str {
        match self {
            Self::DataPack => "data-pack",
            Self::DataSplit => "data-split",
            Self::Preview => "preview",
            Self::Raw => "files",
        }
    }

    pub const fn schema_tag(self) -> &'static str {
        match self {
            Self::DataPack => "direct-s3-data-pack-v1",
            Self::DataSplit => "direct-s3-data-split-v1",
            Self::Preview => "direct-s3-preview-v1",
            Self::Raw => "direct-s3-raw-legacy",
        }
    }

    pub const fn is_processor_domain(self) -> bool {
        matches!(self, Self::DataPack | Self::DataSplit | Self::Preview)
    }

    pub const fn is_raw(self) -> bool {
        matches!(self, Self::Raw)
    }

    pub fn classify_key(key: &str) -> Option<Self> {
        if key.starts_with("data-pack/") {
            Some(Self::DataPack)
        } else if key.starts_with("data-split/") {
            Some(Self::DataSplit)
        } else if key.starts_with("preview/") {
            Some(Self::Preview)
        } else if key.starts_with("files/") {
            Some(Self::Raw)
        } else {
            None
        }
    }

    pub fn assert_disjoint(self, other: Self) -> Result<()> {
        ensure!(
            self != other && self.namespace_root() != other.namespace_root(),
            "logical head domains {:?} and {:?} are not disjoint",
            self,
            other
        );
        Ok(())
    }

    pub fn assert_key_strictly_owned(self, key: &str) -> Result<()> {
        ensure!(
            self.is_processor_domain(),
            "ordinary Raw domain ('files/') is forbidden in Direct S3 processor publication"
        );
        ensure!(
            !key.is_empty()
                && !key.starts_with('/')
                && !key.contains("//")
                && !key.contains('\\')
                && !key.chars().any(char::is_control)
                && !key
                    .split('/')
                    .any(|seg| seg.is_empty() || seg == "." || seg == ".."),
            "malformed S3 relative key '{key}'"
        );
        ensure!(
            Self::classify_key(key) == Some(self),
            "key '{key}' violates strict domain isolation for {:?}",
            self
        );
        Ok(())
    }
}

/// Authenticated owner & authority snapshot supplied by Internal E's local
/// durable owner/catalog layer (aligned with `HostSnapshot` and R2-3 revisions).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerAuthoritySnapshot {
    pub backend_scheme: String,
    pub operator_name: String,
    pub operator_root: String,
    pub binding_digest: String,
    pub destination_digest: String,
    pub root_identity_digest: String,
    pub state_identity_digest: String,
    pub owner_record_digest: String,
    pub index_epoch_digest: String,
    pub repo_id: String,
    pub qualification_digest: String,
    pub selection_revision: u64,
    pub policy_revision: u64,
    pub domain_revision: u64,
}

impl OwnerAuthoritySnapshot {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.backend_scheme == "s3",
            "Direct S3 namespace CAS requires backend_scheme == 's3', got '{}'",
            self.backend_scheme
        );
        ensure!(
            !self.operator_name.is_empty()
                && self.operator_name.len() <= 255
                && !self.operator_name.chars().any(char::is_control),
            "invalid S3 bucket/operator_name"
        );
        let root = &self.operator_root;
        ensure!(
            root.len() > 2
                && root.len() <= 4096
                && root.starts_with('/')
                && root.ends_with('/')
                && !root.contains("//")
                && !root.contains('\\')
                && !root.chars().any(char::is_control)
                && !root.split('/').any(|p| p == "." || p == "..")
                && root
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.')),
            "dedicated non-root S3 operator_root required, got '{root}'"
        );
        for (field, val) in [
            ("binding_digest", &self.binding_digest),
            ("destination_digest", &self.destination_digest),
            ("root_identity_digest", &self.root_identity_digest),
            ("state_identity_digest", &self.state_identity_digest),
            ("owner_record_digest", &self.owner_record_digest),
            ("index_epoch_digest", &self.index_epoch_digest),
            ("repo_id", &self.repo_id),
            ("qualification_digest", &self.qualification_digest),
        ] {
            ensure!(is_valid_hex64(val), "invalid {field}: must be non-zero 64-hex");
        }
        Ok(())
    }

    /// Stable cryptographic digest of the owning host/repository/operator scope
    /// (excluding monotonically advancing selection/policy/domain revisions).
    pub fn stable_owner_scope_digest(&self) -> Result<String> {
        self.validate()?;
        let bytes = serde_json::to_vec(&(
            "direct-s3-owner-scope-v1",
            &self.backend_scheme,
            &self.operator_name,
            &self.operator_root,
            &self.binding_digest,
            &self.destination_digest,
            &self.root_identity_digest,
            &self.state_identity_digest,
            &self.owner_record_digest,
            &self.index_epoch_digest,
            &self.repo_id,
            &self.qualification_digest,
        ))?;
        Ok(blake3_hex(&bytes))
    }

    /// Verify that a live `opendal::Operator` matches this owner authority and
    /// exposes native conditional S3 read/write capabilities.
    pub fn verify_operator(&self, op: &Operator) -> Result<()> {
        self.validate()?;
        let info = op.info();
        let cap = info.capability();
        ensure!(
            info.scheme() == "s3"
                && info.name() == self.operator_name
                && info.root() == self.operator_root
                && cap.stat
                && cap.read
                && cap.read_with_if_match
                && cap.write
                && cap.write_with_if_match
                && cap.write_with_if_not_exists,
            "S3 Operator identity or conditional CAS capability mismatch (scheme={}, bucket={}, root={})",
            info.scheme(),
            info.name(),
            info.root()
        );
        Ok(())
    }
}

/// Exact logical head identity bound to a domain, path, source identity, and revision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogicalHeadIdentity {
    pub domain: LogicalHeadDomain,
    pub logical_head_id: String,
    pub logical_path: String,
    pub source_identity_digest: String,
    pub logical_revision: u64,
}

impl LogicalHeadIdentity {
    pub fn validate_for_processor_publication(&self) -> Result<String> {
        ensure!(
            self.domain.is_processor_domain(),
            "cannot publish {:?} through Direct S3 processor CAS adapter; ordinary Raw uses legacy sync",
            self.domain
        );
        ensure!(
            is_valid_hex64(&self.logical_head_id),
            "invalid logical_head_id"
        );
        ensure!(
            is_valid_hex64(&self.source_identity_digest),
            "invalid source_identity_digest"
        );
        ensure!(self.logical_revision > 0, "logical_revision must be >= 1");
        canonicalize_logical_path(&self.logical_path)
    }
}

/// Deterministic, domain-isolated S3 object key layout for a single logical head.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamespaceKeyLayout {
    pub domain: LogicalHeadDomain,
    pub binding_digest: String,
    pub repo_id: String,
    pub logical_head_id: String,
}

impl NamespaceKeyLayout {
    pub fn new(
        owner: &OwnerAuthoritySnapshot,
        domain: LogicalHeadDomain,
        logical_head_id: &str,
    ) -> Result<Self> {
        owner.validate()?;
        ensure!(
            domain.is_processor_domain(),
            "processor NamespaceKeyLayout forbids Raw domain"
        );
        ensure!(is_valid_hex64(logical_head_id), "invalid logical_head_id");
        Ok(Self {
            domain,
            binding_digest: owner.binding_digest.clone(),
            repo_id: owner.repo_id.clone(),
            logical_head_id: logical_head_id.to_owned(),
        })
    }

    pub fn namespace_prefix(&self) -> String {
        format!(
            "{}/{}/{}/{}",
            self.domain.namespace_root(),
            self.binding_digest,
            self.repo_id,
            self.logical_head_id
        )
    }

    pub fn head_key(&self) -> Result<String> {
        let key = format!("{}/head", self.namespace_prefix());
        self.domain.assert_key_strictly_owned(&key)?;
        Ok(key)
    }

    pub fn manifest_key(&self, generation: u64, manifest_digest: &str) -> Result<String> {
        ensure!(generation > 0, "generation must be >= 1");
        ensure!(is_valid_hex64(manifest_digest), "invalid manifest_digest");
        let key = format!(
            "{}/generations/{generation:020}/{manifest_digest}",
            self.namespace_prefix()
        );
        self.domain.assert_key_strictly_owned(&key)?;
        Ok(key)
    }

    pub fn immutable_object_key(&self, object_digest: &str) -> Result<String> {
        ensure!(is_valid_hex64(object_digest), "invalid object_digest");
        let key = format!("{}/objects/{object_digest}", self.namespace_prefix());
        self.domain.assert_key_strictly_owned(&key)?;
        Ok(key)
    }
}

/// Conditional S3 PUT precondition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CasCondition {
    IfNoneMatchStar,
    IfMatch(String),
}

impl CasCondition {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::IfNoneMatchStar => Ok(()),
            Self::IfMatch(tag) => {
                ensure!(is_strong_etag(tag), "CasCondition::IfMatch requires strong quoted ETag");
                Ok(())
            }
        }
    }
}

/// Exact outcome of a single non-retrying conditional S3 PUT.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "put_outcome", rename_all = "snake_case")]
pub enum RemotePutOutcome {
    Committed { status: u16, etag: String },
    PreconditionFailed { status: u16 },
    TransportUncertain { reason: String },
}

/// Read-only stat metadata of a remote S3 object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteObjectMeta {
    pub key: String,
    pub bytes: u64,
    pub etag: String,
}

/// Wire-level proof of a strict `206 Partial Content` conditional range read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedRangeProof {
    pub http_status: u16,
    pub etag: String,
    pub range_header: String,
    pub content_range_header: String,
    pub bytes_len: u64,
    pub blake3_digest: String,
}

/// Verified immutable data object reference stored inside a manifest and catalog.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedObjectRef {
    pub ordinal: u32,
    pub object_key: String,
    pub object_digest: String,
    pub bytes: u64,
    pub etag: String,
}

impl VerifiedObjectRef {
    pub fn validate(&self, layout: &NamespaceKeyLayout) -> Result<()> {
        ensure!(
            self.bytes > 0
                && self.bytes <= MAX_IMMUTABLE_OBJECT_BYTES
                && is_valid_hex64(&self.object_digest)
                && is_strong_etag(&self.etag)
                && self.object_key == layout.immutable_object_key(&self.object_digest)?,
            "invalid VerifiedObjectRef for key '{}'",
            self.object_key
        );
        Ok(())
    }
}

/// Authenticated immutable generation manifest uploaded BEFORE conditional head CAS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteManifestPayload {
    pub schema: u32,
    pub domain_tag: String,
    pub domain: LogicalHeadDomain,
    pub proposal_id: String,
    pub binding_digest: String,
    pub repo_id: String,
    pub owner_record_digest: String,
    pub index_epoch_digest: String,
    pub logical_head_id: String,
    pub logical_path: String,
    pub source_identity_digest: String,
    pub generation: u64,
    pub logical_revision: u64,
    pub selection_revision: u64,
    pub policy_revision: u64,
    pub domain_revision: u64,
    pub logical_bytes: u64,
    pub logical_blake3: String,
    pub objects: Vec<VerifiedObjectRef>,
    pub metadata: BTreeMap<String, String>,
}

impl RemoteManifestPayload {
    pub fn validate(
        &self,
        owner: &OwnerAuthoritySnapshot,
        layout: &NamespaceKeyLayout,
    ) -> Result<()> {
        owner.validate()?;
        ensure!(
            self.schema == 1
                && self.domain == layout.domain
                && self.domain_tag == layout.domain.schema_tag()
                && is_valid_hex64(&self.proposal_id)
                && self.binding_digest == owner.binding_digest
                && self.repo_id == owner.repo_id
                && self.owner_record_digest == owner.owner_record_digest
                && self.index_epoch_digest == owner.index_epoch_digest
                && self.logical_head_id == layout.logical_head_id
                && is_valid_hex64(&self.source_identity_digest)
                && self.generation > 0
                && self.logical_revision > 0
                && self.logical_bytes > 0
                && is_valid_hex64(&self.logical_blake3)
                && !self.objects.is_empty(),
            "RemoteManifestPayload identity or bounds invalid"
        );
        canonicalize_logical_path(&self.logical_path)?;
        let mut total_obj_bytes = 0u64;
        for (idx, obj) in self.objects.iter().enumerate() {
            ensure!(obj.ordinal as usize == idx, "manifest object ordinal mismatch");
            obj.validate(layout)?;
            total_obj_bytes = total_obj_bytes
                .checked_add(obj.bytes)
                .context("manifest object byte sum overflow")?;
        }
        ensure!(
            total_obj_bytes == self.logical_bytes,
            "manifest object sum ({total_obj_bytes}) != logical_bytes ({})",
            self.logical_bytes
        );
        Ok(())
    }
}

/// Conditional logical head pointer stored at `{domain}/{binding}/{repo}/{logical_head_id}/head`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteHeadPointer {
    pub schema: u32,
    pub domain_tag: String,
    pub domain: LogicalHeadDomain,
    pub proposal_id: String,
    pub attempt_id: String,
    pub binding_digest: String,
    pub repo_id: String,
    pub owner_record_digest: String,
    pub index_epoch_digest: String,
    pub logical_head_id: String,
    pub logical_path: String,
    pub source_identity_digest: String,
    pub generation: u64,
    pub logical_revision: u64,
    pub selection_revision: u64,
    pub policy_revision: u64,
    pub domain_revision: u64,
    pub manifest_key: String,
    pub manifest_digest: String,
    pub manifest_bytes: u64,
    pub manifest_etag: String,
    pub predecessor_head_etag: Option<String>,
    pub predecessor_manifest_digest: Option<String>,
    pub object_digests: Vec<String>,
}

impl RemoteHeadPointer {
    pub fn validate_shape(&self, layout: &NamespaceKeyLayout) -> Result<()> {
        ensure!(
            self.schema == 1
                && self.domain == layout.domain
                && self.domain_tag == layout.domain.schema_tag()
                && is_valid_hex64(&self.proposal_id)
                && !self.attempt_id.is_empty()
                && self.binding_digest == layout.binding_digest
                && self.repo_id == layout.repo_id
                && is_valid_hex64(&self.owner_record_digest)
                && is_valid_hex64(&self.index_epoch_digest)
                && self.logical_head_id == layout.logical_head_id
                && is_valid_hex64(&self.source_identity_digest)
                && self.generation > 0
                && self.logical_revision > 0
                && is_valid_hex64(&self.manifest_digest)
                && self.manifest_bytes > 0
                && self.manifest_bytes <= MAX_MANIFEST_BYTES
                && is_strong_etag(&self.manifest_etag)
                && self.manifest_key == layout.manifest_key(self.generation, &self.manifest_digest)?
                && self
                    .predecessor_head_etag
                    .as_ref()
                    .is_none_or(|t| is_strong_etag(t))
                && self
                    .predecessor_manifest_digest
                    .as_ref()
                    .is_none_or(|d| is_valid_hex64(d))
                && !self.object_digests.is_empty()
                && self.object_digests.iter().all(|d| is_valid_hex64(d)),
            "RemoteHeadPointer validation failed"
        );
        if self.generation == 1 {
            ensure!(
                self.predecessor_head_etag.is_none() && self.predecessor_manifest_digest.is_none(),
                "generation 1 head pointer must not carry predecessor seals"
            );
        } else {
            ensure!(
                self.predecessor_head_etag.is_some() && self.predecessor_manifest_digest.is_some(),
                "generation > 1 head pointer must carry predecessor seals"
            );
        }
        canonicalize_logical_path(&self.logical_path)?;
        Ok(())
    }
}

/// Independently observed remote logical head (from read-only stat + conditional GET).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedRemoteHead {
    pub head_key: String,
    pub head_etag: String,
    pub pointer_bytes: u64,
    pub pointer_digest: String,
    pub pointer: RemoteHeadPointer,
}

/// Remote S3 conditional publication & verified readback port.
///
/// Production code uses `OpenDalS3PublicationAdapter` directly over a live S3
/// `opendal::Operator`.
pub trait RemoteS3PublicationPort: Send + Sync {
    fn verify_operator_authority(&self, owner: &OwnerAuthoritySnapshot) -> Result<()>;

    fn put_conditional_once(
        &self,
        domain: LogicalHeadDomain,
        relative_key: &str,
        body: &[u8],
        condition: &CasCondition,
    ) -> Result<RemotePutOutcome>;

    fn stat_readonly(
        &self,
        domain: LogicalHeadDomain,
        relative_key: &str,
    ) -> Result<Option<RemoteObjectMeta>>;

    fn get_full_verified_once(
        &self,
        domain: LogicalHeadDomain,
        relative_key: &str,
        if_match: &str,
        max_len: u64,
        expected_len: Option<u64>,
        expected_digest: Option<&str>,
    ) -> Result<Vec<u8>>;

    /// Verify a remote object's full bytes against an exact length and BLAKE3
    /// digest without retaining the full payload in memory.
    fn verify_full_readonly_once(
        &self,
        domain: LogicalHeadDomain,
        relative_key: &str,
        if_match: &str,
        max_len: u64,
        expected_len: u64,
        expected_digest: &str,
    ) -> Result<()> {
        let _ = self.get_full_verified_once(
            domain,
            relative_key,
            if_match,
            max_len,
            Some(expected_len),
            Some(expected_digest),
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn get_range_206_verified_once(
        &self,
        domain: LogicalHeadDomain,
        relative_key: &str,
        if_match: &str,
        offset: u64,
        len: u64,
        total_len: u64,
        expected_digest: Option<&str>,
    ) -> Result<(Vec<u8>, VerifiedRangeProof)>;
}

// ============================================================================
// One-Shot Non-Retrying OpenDAL + Reqwest S3 Conditional HTTP Adapter
// ============================================================================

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

fn build_no_retry_http_client(security:cloudsync_base::storage_config::ConnectionSecurity) -> Result<reqwest013::Client> {
    Ok(crate::remote_store::storage_http_builder(security).no_proxy()
        .pool_max_idle_per_host(16)
        .pool_idle_timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .http1_only()
        .build()?)
}

fn shared_no_retry_http_client(security:cloudsync_base::storage_config::ConnectionSecurity) -> Result<reqwest013::Client> {
    // Only the existing verified default client can be shared process-wide.
    if security!=cloudsync_base::storage_config::ConnectionSecurity::default(){return build_no_retry_http_client(security)}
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

fn verify_domain_request_target(
    op: &Operator,
    domain: LogicalHeadDomain,
    relative_key: &str,
    uri: &http::Uri,
) -> bool {
    if domain.assert_key_strictly_owned(relative_key).is_err() {
        return false;
    }
    let Some(scheme) = uri.scheme_str() else {
        return false;
    };
    let Some(host) = uri.host() else {
        return false;
    };
    let scheme_ok = scheme == "https"
        || (scheme == "http"
            && (host == "127.0.0.1" || host == "localhost")
            && uri.port_u16().is_some());
    if !scheme_ok {
        return false;
    }
    let info = op.info();
    let bucket = info.name();
    let root = info.root();
    if bucket.is_empty() || !root.starts_with('/') || !root.ends_with('/') || root.len() <= 2 {
        return false;
    }
    let decoded_path = percent_encoding::percent_decode_str(uri.path()).decode_utf8_lossy();
    let want_path_style = format!("/{bucket}{root}{relative_key}");
    let want_vhost_style = format!("{root}{relative_key}");
    decoded_path == want_path_style
        || (host.starts_with(&format!("{bucket}.")) && decoded_path == want_vhost_style)
}

#[derive(Clone)]
struct PutWireObservation {
    status: u16,
    etag: Option<String>,
}

struct OneShotCasPutGate<T: HttpTransport> {
    inner: T,
    op_meta: Operator,
    domain: LogicalHeadDomain,
    relative_key: String,
    condition: CasCondition,
    expected_len: u64,
    expected_digest: String,
    attempts: Arc<AtomicUsize>,
    sent: Arc<AtomicUsize>,
    observed: Arc<Mutex<Option<PutWireObservation>>>,
}

impl<T: HttpTransport> HttpTransport for OneShotCasPutGate<T> {
    async fn fetch(&self, req: http::Request<Buffer>) -> opendal::Result<http::Response<HttpBody>> {
        if req.extensions().get::<opendal::HttpRedirect>().is_some(){return Err(transport_err("cached S3 redirect target refused"))}
        if self.attempts.fetch_add(1, Ordering::SeqCst) != 0 {
            return Err(transport_err("S3 conditional PUT retry refused"));
        }
        if req.method() != http::Method::PUT
            || !verify_domain_request_target(&self.op_meta, self.domain, &self.relative_key, req.uri())
        {
            return Err(transport_err("S3 conditional PUT target/domain/method mismatch"));
        }
        let h = req.headers();
        if unique_header(h, header::PROXY_AUTHORIZATION)?.is_some()
            || unique_header(h, header::AUTHORIZATION)?
                .is_none_or(|v| !v.starts_with("AWS4-HMAC-SHA256 "))
        {
            return Err(transport_err("S3 conditional PUT missing SigV4 authorization"));
        }
        match &self.condition {
            CasCondition::IfNoneMatchStar => {
                if unique_header(h, header::IF_NONE_MATCH)? != Some("*")
                    || unique_header(h, header::IF_MATCH)?.is_some()
                {
                    return Err(transport_err("S3 conditional create missing If-None-Match: *"));
                }
            }
            CasCondition::IfMatch(tag) => {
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
        let mut hasher = blake3::Hasher::new();
        for chunk in req.body().clone() {
            hasher.update(&chunk);
        }
        if hasher.finalize().to_hex().as_str() != self.expected_digest {
            return Err(transport_err("S3 conditional PUT body digest mismatch"));
        }
        self.sent.fetch_add(1, Ordering::SeqCst);
        let resp = self
            .inner
            .fetch(req)
            .await
            .map_err(|_| transport_err("S3 conditional PUT transport lost or disconnected"))?;
        let status = resp.status().as_u16();
        let etag = unique_header(resp.headers(), header::ETAG)?.map(str::to_owned);
        if matches!(status, 200 | 201) {
            let Some(ref tag) = etag else {
                return Err(transport_err("S3 conditional PUT 2xx missing strong ETag"));
            };
            if !is_strong_etag(tag) {
                return Err(transport_err("S3 conditional PUT returned weak/malformed ETag"));
            }
        }
        *self.observed.lock().unwrap() = Some(PutWireObservation { status, etag });
        Ok(resp)
    }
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

struct OneShotCasGetGate<T: HttpTransport> {
    inner: T,
    op_meta: Operator,
    domain: LogicalHeadDomain,
    relative_key: String,
    if_match: String,
    shape: ExpectedGetShape,
    verify_only: bool,
    attempts: Arc<AtomicUsize>,
    sent: Arc<AtomicUsize>,
    observed_status: Arc<AtomicUsize>,
    observed_digest: Arc<Mutex<Option<String>>>,
}

impl<T: HttpTransport> HttpTransport for OneShotCasGetGate<T> {
    async fn fetch(&self, req: http::Request<Buffer>) -> opendal::Result<http::Response<HttpBody>> {
        if req.extensions().get::<opendal::HttpRedirect>().is_some(){return Err(transport_err("cached S3 redirect target refused"))}
        if self.attempts.fetch_add(1, Ordering::SeqCst) != 0 {
            return Err(transport_err("S3 conditional GET retry refused"));
        }
        if req.method() != http::Method::GET
            || !req.body().is_empty()
            || !verify_domain_request_target(&self.op_meta, self.domain, &self.relative_key, req.uri())
        {
            return Err(transport_err("S3 conditional GET target/domain/method mismatch"));
        }
        let h = req.headers();
        if unique_header(h, header::IF_MATCH)? != Some(self.if_match.as_str())
            || unique_header(h, header::IF_NONE_MATCH)?.is_some()
            || unique_header(h, header::PROXY_AUTHORIZATION)?.is_some()
            || unique_header(h, header::AUTHORIZATION)?
                .is_none_or(|v| !v.starts_with("AWS4-HMAC-SHA256 "))
        {
            return Err(transport_err("S3 conditional GET header shape mismatch"));
        }
        match &self.shape {
            ExpectedGetShape::Full { .. } => {
                if unique_header(h, header::RANGE)?.is_some() {
                    return Err(transport_err("S3 full GET carried unexpected Range header"));
                }
            }
            ExpectedGetShape::Range206 { range_header, .. } => {
                if unique_header(h, header::RANGE)? != Some(range_header.as_str()) {
                    return Err(transport_err("S3 range GET Range header mismatch"));
                }
            }
        }
        self.sent.fetch_add(1, Ordering::SeqCst);
        let resp = self
            .inner
            .fetch(req)
            .await
            .map_err(|_| transport_err("S3 conditional GET transport failed"))?;
        let (parts, body) = resp.into_parts();
        let status = parts.status.as_u16();
        self.observed_status.store(status as usize, Ordering::SeqCst);
        if status == 412 {
            return Ok(http::Response::from_parts(parts, body));
        }
        let rh = &parts.headers;
        if unique_header(rh, header::ETAG)? != Some(self.if_match.as_str())
            || unique_header(rh, header::CONTENT_ENCODING)?.is_some_and(|v| v != "identity")
        {
            return Err(transport_err("S3 conditional GET response ETag mismatch"));
        }
        let (cap_len, exact_len, want_digest, parsed_cl) = match &self.shape {
            ExpectedGetShape::Full {
                max_len,
                expected_len,
                expected_digest,
            } => {
                if status != 200 || unique_header(rh, header::CONTENT_RANGE)?.is_some() {
                    return Err(transport_err("S3 full GET expected HTTP 200 without Content-Range"));
                }
                let parsed_cl = if let Some(cl) = unique_header(rh, header::CONTENT_LENGTH)? {
                    let parsed = cl
                        .parse::<u64>()
                        .map_err(|_| transport_err("invalid Content-Length"))?;
                    if parsed > *max_len || expected_len.is_some_and(|w| parsed != w) {
                        return Err(transport_err("S3 full GET Content-Length mismatch"));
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
                    return Err(transport_err("S3 range GET did not return 206 Partial Content"));
                }
                if unique_header(rh, header::CONTENT_RANGE)? != Some(content_range_header.as_str()) {
                    return Err(transport_err("S3 range GET Content-Range mismatch"));
                }
                if let Some(cl) = unique_header(rh, header::CONTENT_LENGTH)? {
                    if cl.parse::<u64>().ok() != Some(*expected_len) {
                        return Err(transport_err("S3 range GET Content-Length mismatch"));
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
                .ok_or_else(|| transport_err("S3 conditional GET body exceeded bound"))?;
            if total_read > cap_len {
                return Err(transport_err("S3 conditional GET body exceeded bound"));
            }
            for slice in chunk_buf {
                hasher.update(&slice);
                if !self.verify_only {
                    out.extend_from_slice(&slice);
                }
            }
        }
        if let Some(w) = exact_len {
            if total_read != w {
                return Err(transport_err("S3 conditional GET body length mismatch"));
            }
        }
        let got_digest = hasher.finalize().to_hex().to_string();
        if let Some(want) = want_digest {
            if got_digest != want {
                return Err(transport_err("S3 conditional GET BLAKE3 digest mismatch"));
            }
        }
        *self.observed_digest.lock().unwrap() = Some(got_digest);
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

/// Real live S3 conditional publication adapter backed by `opendal::Operator`.
#[derive(Clone)]
pub struct OpenDalS3PublicationAdapter {
    op: Operator,
    runtime: Arc<tokio::runtime::Runtime>,
    http_client: reqwest013::Client,
}

impl OpenDalS3PublicationAdapter {
    /// Explicit raw Operator entry uses verified default transport only. The
    /// live Store entry carries the complete immutable configuration.
    pub fn new(op: Operator, runtime: Arc<tokio::runtime::Runtime>) -> Result<Self> {
        Self::new_with_security(op,runtime,cloudsync_base::storage_config::ConnectionSecurity::default())
    }
    fn new_with_security(op: Operator,runtime:Arc<tokio::runtime::Runtime>,security:cloudsync_base::storage_config::ConnectionSecurity)->Result<Self>{
        ensure!(
            op.info().scheme() == "s3",
            "OpenDalS3PublicationAdapter requires an 's3' Operator"
        );
        let http_client = shared_no_retry_http_client(security)?;
        Ok(Self {
            op,
            runtime,
            http_client,
        })
    }

    pub fn from_store(store: &Store) -> Result<Self> {
        let Store::Remote { op, runtime, .. } = store else {
            bail!("OpenDalS3PublicationAdapter requires Store::Remote(s3)");
        };
        Self::new_with_security(op.clone(),runtime.clone(),store.remote_http_security().context("S3 connection policy unavailable")?)
    }

    pub fn operator(&self) -> &Operator {
        &self.op
    }
}

impl RemoteS3PublicationPort for OpenDalS3PublicationAdapter {
    fn verify_operator_authority(&self, owner: &OwnerAuthoritySnapshot) -> Result<()> {
        owner.verify_operator(&self.op)
    }

    fn put_conditional_once(
        &self,
        domain: LogicalHeadDomain,
        relative_key: &str,
        body: &[u8],
        condition: &CasCondition,
    ) -> Result<RemotePutOutcome> {
        domain.assert_key_strictly_owned(relative_key)?;
        condition.validate()?;
        let cap = self.op.info().capability();
        ensure!(
            self.op.info().scheme() == "s3"
                && cap.write
                && match condition {
                    CasCondition::IfNoneMatchStar => cap.write_with_if_not_exists,
                    CasCondition::IfMatch(_) => cap.write_with_if_match,
                },
            "S3 native conditional PUT capability unavailable"
        );

        let attempts = Arc::new(AtomicUsize::new(0));
        let sent = Arc::new(AtomicUsize::new(0));
        let observed = Arc::new(Mutex::new(None));
        let gate = OneShotCasPutGate {
            inner: ReqwestTransport::new(self.http_client.clone()),
            op_meta: self.op.clone(),
            domain,
            relative_key: relative_key.to_owned(),
            condition: condition.clone(),
            expected_len: body.len() as u64,
            expected_digest: blake3_hex(body),
            attempts: attempts.clone(),
            sent: sent.clone(),
            observed: observed.clone(),
        };
        let isolated = self
            .op
            .clone()
            .with_context(OperationContext::new().with_http_transport(HttpTransporter::new(gate)));
        let payload = body.to_vec();
        let res = cloudsync_transfer_io::wait_on(&self.runtime, async {
            match condition {
                CasCondition::IfNoneMatchStar => {
                    isolated
                        .write_with(relative_key, payload)
                        .if_not_exists(true)
                        .await
                }
                CasCondition::IfMatch(tag) => {
                    isolated
                        .write_with(relative_key, payload)
                        .if_match(tag)
                        .await
                }
            }
        });
        ensure!(
            attempts.load(Ordering::SeqCst) == 1,
            "S3 conditional PUT unexpectedly attempted {} times",
            attempts.load(Ordering::SeqCst)
        );
        let obs = observed.lock().unwrap().clone();
        match (res, obs) {
            (Ok(_), Some(PutWireObservation { status, etag: Some(tag) }))
                if matches!(status, 200 | 201) && is_strong_etag(&tag) =>
            {
                Ok(RemotePutOutcome::Committed { status, etag: tag })
            }
            (Err(e), Some(PutWireObservation { status, .. }))
                if e.kind() == ErrorKind::ConditionNotMatch || matches!(status, 409 | 412) =>
            {
                Ok(RemotePutOutcome::PreconditionFailed { status })
            }
            (Err(e), None) => Ok(RemotePutOutcome::TransportUncertain {
                reason: format!("conditional PUT lost before verified HTTP response: {e}"),
            }),
            (Err(e), Some(PutWireObservation { status, .. })) => {
                Ok(RemotePutOutcome::TransportUncertain {
                    reason: format!("conditional PUT returned ambiguous HTTP {status}: {e}"),
                })
            }
            (Ok(_), _) => Ok(RemotePutOutcome::TransportUncertain {
                reason: "conditional PUT lacked verified strong ETag receipt".into(),
            }),
        }
    }

    fn stat_readonly(
        &self,
        domain: LogicalHeadDomain,
        relative_key: &str,
    ) -> Result<Option<RemoteObjectMeta>> {
        domain.assert_key_strictly_owned(relative_key)?;
        let meta = match cloudsync_transfer_io::wait_on(&self.runtime, self.op.stat(relative_key)) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let etag = meta
            .etag()
            .context("remote S3 object missing ETag on STAT")?
            .to_owned();
        ensure!(
            meta.is_file() && is_strong_etag(&etag),
            "remote S3 object '{relative_key}' invalid file/ETag metadata"
        );
        Ok(Some(RemoteObjectMeta {
            key: relative_key.to_owned(),
            bytes: meta.content_length(),
            etag,
        }))
    }

    fn get_full_verified_once(
        &self,
        domain: LogicalHeadDomain,
        relative_key: &str,
        if_match: &str,
        max_len: u64,
        expected_len: Option<u64>,
        expected_digest: Option<&str>,
    ) -> Result<Vec<u8>> {
        domain.assert_key_strictly_owned(relative_key)?;
        ensure!(is_strong_etag(if_match), "strong ETag required for full GET");
        let attempts = Arc::new(AtomicUsize::new(0));
        let sent = Arc::new(AtomicUsize::new(0));
        let observed_status = Arc::new(AtomicUsize::new(0));
        let observed_digest = Arc::new(Mutex::new(None));
        let gate = OneShotCasGetGate {
            inner: ReqwestTransport::new(self.http_client.clone()),
            op_meta: self.op.clone(),
            domain,
            relative_key: relative_key.to_owned(),
            if_match: if_match.to_owned(),
            shape: ExpectedGetShape::Full {
                max_len,
                expected_len,
                expected_digest: expected_digest.map(str::to_owned),
            },
            verify_only: false,
            attempts: attempts.clone(),
            sent: sent.clone(),
            observed_status: observed_status.clone(),
            observed_digest: observed_digest.clone(),
        };
        let isolated = self
            .op
            .clone()
            .with_context(OperationContext::new().with_http_transport(HttpTransporter::new(gate)));
        let buf = cloudsync_transfer_io::wait_on(&self.runtime, async { isolated.read_with(relative_key).if_match(if_match).await })
            .with_context(|| format!("conditional full GET failed for '{relative_key}'"))?;
        ensure!(
            attempts.load(Ordering::SeqCst) == 1 && sent.load(Ordering::SeqCst) == 1,
            "unexpected GET dispatch count"
        );
        let bytes = buffer_into_vec(buf);
        if let Some(w) = expected_len {
            ensure!(bytes.len() as u64 == w, "full GET byte count mismatch");
        }
        if let Some(d) = expected_digest {
            let got = observed_digest
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| blake3_hex(&bytes));
            ensure!(got == d, "full GET BLAKE3 digest mismatch");
        }
        Ok(bytes)
    }

    fn verify_full_readonly_once(
        &self,
        domain: LogicalHeadDomain,
        relative_key: &str,
        if_match: &str,
        max_len: u64,
        expected_len: u64,
        expected_digest: &str,
    ) -> Result<()> {
        domain.assert_key_strictly_owned(relative_key)?;
        ensure!(is_strong_etag(if_match), "strong ETag required for full GET verify");
        let attempts = Arc::new(AtomicUsize::new(0));
        let sent = Arc::new(AtomicUsize::new(0));
        let observed_status = Arc::new(AtomicUsize::new(0));
        let observed_digest = Arc::new(Mutex::new(None));
        let gate = OneShotCasGetGate {
            inner: ReqwestTransport::new(self.http_client.clone()),
            op_meta: self.op.clone(),
            domain,
            relative_key: relative_key.to_owned(),
            if_match: if_match.to_owned(),
            shape: ExpectedGetShape::Full {
                max_len,
                expected_len: Some(expected_len),
                expected_digest: Some(expected_digest.to_owned()),
            },
            verify_only: true,
            attempts: attempts.clone(),
            sent: sent.clone(),
            observed_status: observed_status.clone(),
            observed_digest: observed_digest.clone(),
        };
        let isolated = self
            .op
            .clone()
            .with_context(OperationContext::new().with_http_transport(HttpTransporter::new(gate)));
        let _ = cloudsync_transfer_io::wait_on(&self.runtime, async { isolated.read_with(relative_key).if_match(if_match).await })
            .with_context(|| format!("conditional full GET verify failed for '{relative_key}'"))?;
        ensure!(
            attempts.load(Ordering::SeqCst) == 1 && sent.load(Ordering::SeqCst) == 1,
            "unexpected GET verify dispatch count"
        );
        let got = observed_digest
            .lock()
            .unwrap()
            .clone()
            .context("missing verified digest on full GET verify")?;
        ensure!(got == expected_digest, "full GET verify BLAKE3 digest mismatch");
        Ok(())
    }

    fn get_range_206_verified_once(
        &self,
        domain: LogicalHeadDomain,
        relative_key: &str,
        if_match: &str,
        offset: u64,
        len: u64,
        total_len: u64,
        expected_digest: Option<&str>,
    ) -> Result<(Vec<u8>, VerifiedRangeProof)> {
        domain.assert_key_strictly_owned(relative_key)?;
        ensure!(is_strong_etag(if_match), "strong ETag required for 206 range GET");
        let end_excl = offset.checked_add(len).context("range offset overflow")?;
        ensure!(
            len > 0 && end_excl <= total_len,
            "range [{offset}..{end_excl}) out of bounds for total_len={total_len}"
        );
        let range_header = format!("bytes={offset}-{}", end_excl - 1);
        let content_range_header = format!("bytes {offset}-{}/{total_len}", end_excl - 1);
        let attempts = Arc::new(AtomicUsize::new(0));
        let sent = Arc::new(AtomicUsize::new(0));
        let observed_status = Arc::new(AtomicUsize::new(0));
        let observed_digest = Arc::new(Mutex::new(None));
        let gate = OneShotCasGetGate {
            inner: ReqwestTransport::new(self.http_client.clone()),
            op_meta: self.op.clone(),
            domain,
            relative_key: relative_key.to_owned(),
            if_match: if_match.to_owned(),
            shape: ExpectedGetShape::Range206 {
                range_header: range_header.clone(),
                content_range_header: content_range_header.clone(),
                expected_len: len,
                expected_digest: expected_digest.map(str::to_owned),
            },
            verify_only: false,
            attempts: attempts.clone(),
            sent: sent.clone(),
            observed_status: observed_status.clone(),
            observed_digest: observed_digest.clone(),
        };
        let isolated = self
            .op
            .clone()
            .with_context(OperationContext::new().with_http_transport(HttpTransporter::new(gate)));
        let buf = cloudsync_transfer_io::wait_on(&self.runtime, async {
                isolated
                    .read_with(relative_key)
                    .if_match(if_match)
                    .range(offset..end_excl)
                    .await
            })
            .with_context(|| format!("conditional 206 range GET failed for '{relative_key}'"))?;
        ensure!(
            attempts.load(Ordering::SeqCst) == 1
                && sent.load(Ordering::SeqCst) == 1
                && observed_status.load(Ordering::SeqCst) == 206,
            "range GET did not complete with single HTTP 206 Partial Content"
        );
        let bytes = buffer_into_vec(buf);
        ensure!(bytes.len() as u64 == len, "range GET byte length mismatch");
        let got_digest = observed_digest
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| blake3_hex(&bytes));
        if let Some(d) = expected_digest {
            ensure!(got_digest == d, "range GET BLAKE3 digest mismatch");
        }
        Ok((
            bytes,
            VerifiedRangeProof {
                http_status: 206,
                etag: if_match.to_owned(),
                range_header,
                content_range_header,
                bytes_len: len,
                blake3_digest: got_digest,
            },
        ))
    }
}

/// Read-only observation helper: stat + verified conditional GET of a remote head.
pub fn observe_remote_head_readonly(
    port: &dyn RemoteS3PublicationPort,
    layout: &NamespaceKeyLayout,
) -> Result<Option<ObservedRemoteHead>> {
    let head_key = layout.head_key()?;
    let Some(meta) = port.stat_readonly(layout.domain, &head_key)? else {
        return Ok(None);
    };
    ensure!(
        meta.bytes > 0 && meta.bytes <= MAX_HEAD_POINTER_BYTES,
        "remote head '{head_key}' size {} out of bounds",
        meta.bytes
    );
    let raw = port.get_full_verified_once(
        layout.domain,
        &head_key,
        &meta.etag,
        MAX_HEAD_POINTER_BYTES,
        Some(meta.bytes),
        None,
    )?;
    let pointer: RemoteHeadPointer = serde_json::from_slice(&raw)
        .with_context(|| format!("decode RemoteHeadPointer at '{head_key}'"))?;
    pointer.validate_shape(layout)?;
    Ok(Some(ObservedRemoteHead {
        head_key,
        head_etag: meta.etag,
        pointer_bytes: raw.len() as u64,
        pointer_digest: blake3_hex(&raw),
        pointer,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(c: char) -> String {
        c.to_string().repeat(64)
    }

    fn sample_owner() -> OwnerAuthoritySnapshot {
        OwnerAuthoritySnapshot {
            backend_scheme: "s3".into(),
            operator_name: "r2-4-bucket".into(),
            operator_root: "/dedicated-prefix/".into(),
            binding_digest: hex('a'),
            destination_digest: hex('b'),
            root_identity_digest: hex('c'),
            state_identity_digest: hex('d'),
            owner_record_digest: hex('e'),
            index_epoch_digest: hex('f'),
            repo_id: hex('1'),
            qualification_digest: hex('2'),
            selection_revision: 10,
            policy_revision: 20,
            domain_revision: 30,
        }
    }

    #[test]
    fn domains_and_keys_are_strictly_disjoint_and_raw_is_blocked() -> Result<()> {
        let owner = sample_owner();
        let pack = NamespaceKeyLayout::new(&owner, LogicalHeadDomain::DataPack, &hex('3'))?;
        let split = NamespaceKeyLayout::new(&owner, LogicalHeadDomain::DataSplit, &hex('3'))?;
        let preview = NamespaceKeyLayout::new(&owner, LogicalHeadDomain::Preview, &hex('3'))?;

        assert!(NamespaceKeyLayout::new(&owner, LogicalHeadDomain::Raw, &hex('3')).is_err());

        assert!(pack.head_key()?.starts_with("data-pack/"));
        assert!(split.head_key()?.starts_with("data-split/"));
        assert!(preview.head_key()?.starts_with("preview/"));
        assert_ne!(pack.head_key()?, split.head_key()?);
        assert_ne!(pack.head_key()?, preview.head_key()?);
        assert_ne!(split.head_key()?, preview.head_key()?);

        assert!(LogicalHeadDomain::DataPack
            .assert_key_strictly_owned(&split.head_key()?)
            .is_err());
        assert!(LogicalHeadDomain::DataPack
            .assert_key_strictly_owned("files/ordinary.bin")
            .is_err());
        assert!(LogicalHeadDomain::DataPack
            .assert_key_strictly_owned(".cloudsync-direct/owner.json")
            .is_err());
        assert!(canonicalize_logical_path("files/a.bin").is_err());
        assert!(canonicalize_logical_path("data-pack/a.bin").is_err());
        assert!(canonicalize_logical_path(".cloudsync-direct/x").is_err());
        assert_eq!(canonicalize_logical_path("Docs/Report.PDF")?, "docs/report.pdf");
        Ok(())
    }
}
