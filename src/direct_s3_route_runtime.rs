//! Direct S3 Explicit Opt-In, Post-Transform Pack/Split Routing Runtime, and
//! Pluggable Durable Owner/Catalog & Publication Adapter Contract (R2-3).
//!
//! Architectural boundaries:
//! - Opt-in is strictly explicit (`direct-s3-processor-route.json` in `state_dir`).
//!   When absent, `Direct` executes legacy ordinary sync with zero behavior change.
//! - Does NOT introduce a production SQLite schema (reserved for internal E / R2-4)
//!   and does NOT invent a second remote head namespace.
//! - Consumes `DirectS3DurableCatalogAdapter` (aligned with `HostSnapshot` and
//!   `DirectS3DataPackSession` / `DirectS3SplitV4Session`), allowing R2-4 + E to
//!   plug in their durable SQLite CAS & multi-head reconciliation implementation
//!   without modifying routing or CLI wiring.
//! - Zero silent fallback to Raw (`files/...`): unsupported backend capability,
//!   revision drift, missing key, policy/naming mismatch, singleton wait, or
//!   unresolved hold always resolves explicitly to `Hold` or error.

use crate::allow_roots::{Binding, LocalPolicyStore, Scope};
use crate::direct_s3_processor_route::{
    plan, Admission, BackendEvidence, FileInput, Hold, Route, RouteContext, WireObservation,
};
use crate::exclusions::Rules;
use crate::immutable_pack::{Domain, Entry, Format, PackBuilder, MAX_RECORD};
use crate::large_file_chunk::{self, Limits as ChunkLimits};
use crate::large_file_chunk_policy::{
    LargeFileSplitPolicyV2, SplitDecisionV2, SplitFormatV2, SplitSettingV2,
};
use crate::model::valid_path;
use crate::processor_policy::{Compression, Effective, NameMode, Policy as ProcessorPolicy};
use crate::remote_store::direct_s3_pack_split::{
    max_json_etag, qualify_direct_pack_split_store, CurrentPacks, DirectBackendMatrixRow,
    DirectPackSplitSupport, DirectS3DataPackSession, InterruptedPack, LogicalPackInput, PackCapacityHold, PackFaultBoundary, PackPublishOutcome,
    PackPruneReport, PackReopenStatus, PruneScope,
};
#[cfg(windows)]
use crate::remote_store::direct_s3_pack_split::{
    DirectS3SplitV4Session, SplitFaultBoundary, SplitPublishOutcome, SplitReopenStatus,
};
use crate::remote_store::s3_data_pack_scope::{Head, HistoricalSeal};
use crate::remote_store::Store;
use crate::repository_key_codec::{pack_binding, DataPackKeySuite, PublicParameters};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use wps365_sdk::transform::{
    self, CompressModeV2, DecodeStageLimits, RcloneCrypt,
};

#[cfg(windows)]
use crate::large_file_streaming_chunk::{
    CombinedTransformSpec, ContentKeyMaterial, ExternalChunkFormat, LargeChunkManifestCodecV4,
    LargeScaleLimits, LargeSplitConfig, LargeSplitMode,
};

/// Explicit opt-in configuration filename stored inside the Direct workspace `state` directory.
/// Absence of this file means `Admission::LegacyNotEnrolled` (ordinary Direct sync unchanged).
pub const DIRECT_S3_ROUTE_CONFIG_FILE: &str = "direct-s3-processor-route.json";

/// Dedicated state subdirectory for the default P6 session catalog adapter & runtime status.
pub const DIRECT_S3_ROUTE_STATE_DIR: &str = "direct-s3-route-state";
/// Leftovers of a stopped pass, mostly of versions that still staged packs in
/// files. The caller holds the workspace and the destination exclusively.
pub(crate) fn remove_stale_stages(workspace_state_dir: &Path) {
    let root = workspace_state_dir.join(DIRECT_S3_ROUTE_STATE_DIR);
    crate::stale_stages::remove_folders(&root, &["cs-r23-pass-stage-", "cs-r23-pass-probe-"]);
    crate::stale_stages::remove_folders(&root.join("pack-session"), &["cs-p6-pack-stage-"]);
    crate::stale_stages::remove_folders(&root.join("split-session"), &["cs-p6-split-stage-"]);
}

const ROUTE_CONFIG_SCHEMA: u32 = 1;
const ROUTE_CATALOG_SCHEMA: u32 = 1;
const ROUTE_STATUS_SCHEMA: u32 = 1;
const MAX_JSON_FILE_BYTES: u64 = 16 * 1024 * 1024;
const STREAM_IO_BUF: usize = 64 * 1024;

fn hash_b3(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn random_hex64() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("random digest failed: {e}"))?;
    bytes[0] |= 1;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn canonical_logical_path(path: &str) -> Result<String> {
    ensure!(
        !path.is_empty() && path.len() <= 4096 && valid_path(path),
        "invalid selected logical path: {path}"
    );
    let canonical = path.to_lowercase();
    ensure!(
        valid_path(&canonical)
            && !canonical
                .split('/')
                .any(|c| c == ".cloudsync-direct" || c.starts_with(".cloudsync-upload-")),
        "reserved or invalid selected path: {path}"
    );
    Ok(canonical)
}

fn parent_dir_of(canonical_path: &str) -> &str {
    canonical_path.rsplit_once('/').map_or("", |(p, _)| p)
}

fn leaf_name_of(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn derive_directory_id(binding_digest: &str, canonical_parent: &str) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"CloudSync/direct-s3-route/directory-v1\0");
    h.update(binding_digest.as_bytes());
    h.update(b"\0");
    h.update(canonical_parent.as_bytes());
    h.finalize().to_hex().to_string()
}

fn derive_parent_id(binding_digest: &str, canonical_parent: &str) -> String {
    let grandparent = parent_dir_of(canonical_parent);
    let mut h = blake3::Hasher::new();
    h.update(b"CloudSync/direct-s3-route/parent-v1\0");
    h.update(binding_digest.as_bytes());
    h.update(b"\0");
    h.update(grandparent.as_bytes());
    h.finalize().to_hex().to_string()
}

fn derive_logical_id(binding_digest: &str, canonical_path: &str) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"CloudSync/direct-s3-route/logical-v1\0");
    h.update(binding_digest.as_bytes());
    h.update(b"\0");
    h.update(canonical_path.as_bytes());
    h.finalize().to_hex().to_string()
}

fn write_json_atomic_replace<T: Serialize>(path: &Path, value: &T) -> Result<String> {
    let parent = path
        .parent()
        .context("atomic json target requires parent directory")?;
    fs::create_dir_all(parent)?;
    let bytes = serde_json::to_vec_pretty(value)?;
    PackCapacityHold::check("route JSON", bytes.len() as u64, MAX_JSON_FILE_BYTES)?;
    let digest = hash_b3(&bytes);
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(&bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)
        .map_err(|e| anyhow::anyhow!("atomic json persist {}: {}", path.display(), e.error))?;
    Ok(digest)
}

fn read_bounded_json_bytes(path:&Path)->Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.is_file()
            && !meta.file_type().is_symlink()
            && meta.len() > 0
            && meta.len() <= MAX_JSON_FILE_BYTES,
        "json file out of bounds or invalid type: {}",
        path.display()
    );
    let bytes = fs::read(path)?;
    ensure!(bytes.len() as u64 == meta.len(), "json file mutated during read");
    Ok(bytes)
}
fn read_json_bounded<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    Ok(serde_json::from_slice(&read_bounded_json_bytes(path)?)?)
}

fn compression_to_format(c: Compression) -> Format {
    match c {
        Compression::Off => Format::Raw,
        Compression::Gzip => Format::Gzip,
        Compression::Zstd => Format::Zstd,
    }
}

fn compression_to_v2(c: Compression) -> CompressModeV2 {
    match c {
        Compression::Off => CompressModeV2::Off,
        Compression::Gzip => CompressModeV2::Gzip,
        Compression::Zstd => CompressModeV2::Zstd,
    }
}

fn format_to_v2(f: Format) -> CompressModeV2 {
    match f {
        Format::Raw => CompressModeV2::Off,
        Format::Gzip => CompressModeV2::Gzip,
        Format::Zstd => CompressModeV2::Zstd,
    }
}

fn derive_split_content_crypt(
    master: &str,
    params: &PublicParameters,
    binding_digest: &str,
    repo_id: &str,
) -> Result<(RcloneCrypt, String)> {
    ensure!(
        !master.is_empty()
            && master.len() <= 1024
            && params.scheme == 1
            && params.key_version > 0
            && params.salt != [0; 32]
            && is_hex64(binding_digest)
            && is_hex64(repo_id),
        "invalid Direct S3 Split content key parameters"
    );
    let salt_hex = blake3::Hash::from_bytes(params.salt).to_hex();
    let domain = format!(
        "CloudSync/internal-kdf/v1/salt/{salt_hex}/repository/{binding_digest}/local-repository/{repo_id}/key/{}/purpose/content/large-streaming-split-v4",
        params.key_version
    );
    let crypt = RcloneCrypt::new_with_internal_digest_key(master, Some(&domain))?;
    Ok((crypt, domain))
}

// ============================================================================
// Explicit Opt-In Workspace Configuration & Limits
// ============================================================================

/// Serializable bounded limits used for both route planning (`large_file_chunk::Limits`)
/// and Split V4 streaming execution (`LargeScaleLimits`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteLimitsConfig {
    pub max_logical_bytes: u64,
    pub max_wire_bytes: u64,
    pub min_part_bytes: u64,
    pub max_part_bytes: u64,
    pub max_data_parts: u32,
    pub max_sidecar_bytes: usize,
    pub max_manifest_bytes: usize,
    pub max_name_bytes: usize,
    pub reserve_free_disk_bytes: u64,
}

impl RouteLimitsConfig {
    pub fn standard_large() -> Self {
        const MIB: u64 = 1024 * 1024;
        const GIB: u64 = 1024 * MIB;
        Self {
            max_logical_bytes: 64 * GIB,
            max_wire_bytes: 65 * GIB,
            min_part_bytes: 4 * MIB,
            max_part_bytes: 256 * MIB,
            max_data_parts: 4_096,
            max_sidecar_bytes: 8 * 1024 * 1024,
            max_manifest_bytes: 512 * 1024,
            max_name_bytes: 255,
            reserve_free_disk_bytes: 512 * MIB,
        }
    }

    pub fn custom_bounded(
        max_logical_bytes: u64,
        max_wire_bytes: u64,
        min_part_bytes: u64,
        max_part_bytes: u64,
        max_data_parts: u32,
        reserve_free_disk_bytes: u64,
    ) -> Result<Self> {
        let s = Self {
            max_logical_bytes,
            max_wire_bytes,
            min_part_bytes,
            max_part_bytes,
            max_data_parts,
            max_sidecar_bytes: 8 * 1024 * 1024,
            max_manifest_bytes: 512 * 1024,
            max_name_bytes: 255,
            reserve_free_disk_bytes,
        };
        s.validate()?;
        Ok(s)
    }

    pub fn validate(self) -> Result<()> {
        ensure!(
            self.max_logical_bytes > 0
                && self.max_logical_bytes <= i64::MAX as u64
                && self.max_wire_bytes >= self.max_logical_bytes
                && self.max_wire_bytes <= i64::MAX as u64
                && self.min_part_bytes >= 1024
                && self.max_part_bytes >= self.min_part_bytes
                && self.max_data_parts >= 2
                && self.max_data_parts <= 16_384
                && self.max_sidecar_bytes >= 64 * 1024
                && self.max_sidecar_bytes <= 16 * 1024 * 1024
                && self.max_manifest_bytes >= 48 * 1024
                && self.max_manifest_bytes <= 2 * 1024 * 1024
                && (64..=255).contains(&self.max_name_bytes),
            "invalid Direct S3 route limits"
        );
        Ok(())
    }

    pub fn to_chunk_limits(self) -> ChunkLimits {
        ChunkLimits {
            max_object_bytes: self.max_wire_bytes,
            max_part_bytes: self.max_part_bytes,
            max_parts: self.max_data_parts,
            max_name_bytes: self.max_name_bytes,
        }
    }

    #[cfg(windows)]
    pub fn to_large_scale_limits(self) -> Result<LargeScaleLimits> {
        let l = LargeScaleLimits {
            max_logical_bytes: self.max_logical_bytes,
            max_wire_bytes: self.max_wire_bytes,
            min_part_bytes: self.min_part_bytes,
            max_part_bytes: self.max_part_bytes,
            max_data_parts: self.max_data_parts,
            max_sidecar_bytes: self.max_sidecar_bytes,
            max_manifest_bytes: self.max_manifest_bytes,
            max_name_bytes: self.max_name_bytes,
            reserve_free_disk_bytes: self.reserve_free_disk_bytes,
        };
        l.validate()?;
        Ok(l)
    }
}

/// Persisted explicit opt-in workspace binding for Direct S3 Pack/Split routing.
/// Master key secrets are NEVER stored in this file; only public KDF parameters
/// and an optional environment variable name are persisted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectS3RouteConfig {
    pub schema: u32,
    pub enabled: bool,
    pub binding: Binding,
    pub destination_digest: String,
    pub repo_id: String,
    pub owner_incarnation: String,
    pub remote_epoch: String,
    pub expected_selection_revision: u64,
    pub expected_policy_revision: u64,
    pub expected_split_revision: u64,
    pub pack_target_bytes: usize,
    pub limits: RouteLimitsConfig,
    pub policy: ProcessorPolicy,
    pub split: LargeFileSplitPolicyV2,
    pub key_params: Option<PublicParameters>,
    pub master_key_env: Option<String>,
}

impl DirectS3RouteConfig {
    pub fn config_path(state_dir: &Path) -> PathBuf {
        state_dir.join(DIRECT_S3_ROUTE_CONFIG_FILE)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == ROUTE_CONFIG_SCHEMA,
            "unsupported Direct S3 route config schema {}",
            self.schema
        );
        ensure!(
            is_hex64(&self.destination_digest)
                && is_hex64(&self.repo_id)
                && is_hex64(&self.owner_incarnation)
                && is_hex64(&self.remote_epoch),
            "invalid Direct S3 route identity digest"
        );
        ensure!(
            PackBuilder::supports_target(Domain::Data, self.pack_target_bytes),
            "unsupported Direct S3 Data pack_target_bytes {}",
            self.pack_target_bytes
        );
        self.limits.validate()?;
        ensure!(
            self.policy.binding() == &self.binding
                && self.policy.revision() == self.expected_policy_revision,
            "Direct S3 route processor policy binding or revision mismatch"
        );
        ensure!(
            self.split.binding() == &self.binding
                && self.split.revision() == self.expected_split_revision,
            "Direct S3 route split policy binding or revision mismatch"
        );
        if let Some(params) = &self.key_params {
            ensure!(
                params.scheme == 1 && params.key_version > 0 && params.salt != [0; 32],
                "invalid Direct S3 route PublicParameters"
            );
        }
        if let Some(env_name) = &self.master_key_env {
            ensure!(
                !env_name.is_empty()
                    && env_name.len() <= 128
                    && env_name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                "invalid master_key_env identifier"
            );
        }
        Ok(())
    }

    /// These rules as the workspace itself stores them.
    pub(crate) fn stored_policy(&self, owner: &Binding) -> (ProcessorPolicy, LargeFileSplitPolicyV2) {
        (self.policy.for_owner(owner.clone()), self.split.for_owner(owner.clone()))
    }

    /// Whether a stored policy has the same rules and revisions. Files in packs
    /// remember the revision of the route, so an old route keeps its own.
    pub(crate) fn matches_stored(&self, policy: &ProcessorPolicy, split: Option<&LargeFileSplitPolicyV2>) -> bool {
        let own = self.stored_policy(policy.binding());
        own.0.same_projected_policy(policy) && split.is_none_or(|s| own.1.same_projected_policy(s))
    }

    /// The route, unless it was never enabled or is disabled.
    pub(crate) fn load_enabled(state_dir: &Path) -> Result<Option<Self>> {
        Ok(Self::load_if_present(state_dir)?.filter(|c| c.enabled))
    }

    /// Enabling again continues this catalog: its packs can only be read with
    /// the same identity and key parameters.
    pub(crate) fn continue_into(&self, binding: &Binding, destination_fingerprint: &str, request: &mut DirectS3RouteEnableRequest) -> Result<()> {
        ensure!(
            &self.binding == binding && self.destination_digest == hash_b3(destination_fingerprint.as_bytes()),
            "the existing Pack/Split route belongs to another workspace or destination; nothing was changed"
        );
        for (name, own, asked) in [
            ("repo_id", &self.repo_id, &mut request.repo_id),
            ("owner_incarnation", &self.owner_incarnation, &mut request.owner_incarnation),
            ("remote_epoch", &self.remote_epoch, &mut request.remote_epoch),
        ] {
            ensure!(
                asked.as_ref().is_none_or(|v| v == own),
                "this workspace already has a Pack/Split catalog with another {name}: {own}, requested {}; nothing was changed",
                asked.as_deref().unwrap_or_default()
            );
            *asked = Some(own.clone());
        }
        if self.key_params.is_some() {
            request.key_params = self.key_params.clone();
        }
        request.master_key_env = request.master_key_env.take().or_else(|| self.master_key_env.clone());
        let same = self.policy.default_effective() == request.policy.default_effective()
            && self.policy.rules() == request.policy.rules()
            && self.split.default_setting() == request.split.default_setting()
            && self.split.rules() == request.split.rules();
        if same {
            request.policy = self.policy.clone();
            request.split = self.split.clone();
            return Ok(());
        }
        ensure!(!self.enabled, "Pack/Split is already enabled here with other rules; disable it first, then enable it with the new rules");
        let next = |revision: u64| revision.checked_add(1).context("policy revision exhausted");
        request.policy = request.policy.materialize_owner_revision(next(self.policy.revision())?).map_err(|e| anyhow::anyhow!("new processor policy: {e}"))?;
        request.split = LargeFileSplitPolicyV2::new(
            binding.clone(),
            next(self.split.revision())?.max(request.split.revision()),
            request.split.default_setting(),
            request.split.rules().to_vec(),
        )?
        .with_checksum_compatibility_draft(self.split.checksum_compatibility());
        Ok(())
    }

    pub fn save_atomic(&self, state_dir: &Path) -> Result<String> {
        self.validate()?;
        write_json_atomic_replace(&Self::config_path(state_dir), self)
    }

    pub fn load_if_present(state_dir: &Path) -> Result<Option<Self>> {
        let path = Self::config_path(state_dir);
        let meta=match fs::symlink_metadata(&path){
            Ok(m)=>m,Err(e)if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(e.into()),
        };
        ensure!(meta.is_file()&&!meta.file_type().is_symlink(),"Direct route metadata is not ordinary");
        #[cfg(windows)]{
            use std::os::windows::fs::MetadataExt;
            ensure!(meta.file_attributes()&0x400==0,"Direct route metadata is a reparse object");
        }
        let cfg: Self = read_json_bounded(&path)?;
        cfg.validate()?;
        Ok(Some(cfg))
    }
}

/// Request payload to explicitly enable Direct S3 Pack/Split routing on a Direct workspace.
#[derive(Clone, Debug)]
pub struct DirectS3RouteEnableRequest {
    pub expected_selection_revision: u64,
    pub policy: ProcessorPolicy,
    pub split: LargeFileSplitPolicyV2,
    pub pack_target_bytes: usize,
    pub limits: RouteLimitsConfig,
    pub key_params: Option<PublicParameters>,
    pub master_key_env: Option<String>,
    pub master_key_override: Option<String>,
    pub repo_id: Option<String>,
    pub owner_incarnation: Option<String>,
    pub remote_epoch: Option<String>,
}

impl DirectS3RouteEnableRequest {
    pub fn build_config(
        &self,
        binding: &Binding,
        destination_fingerprint: &str,
    ) -> Result<DirectS3RouteConfig> {
        let repo_id = match &self.repo_id {
            Some(v) => v.clone(),
            None => random_hex64()?,
        };
        let owner_incarnation = match &self.owner_incarnation {
            Some(v) => v.clone(),
            None => random_hex64()?,
        };
        let remote_epoch = match &self.remote_epoch {
            Some(v) => v.clone(),
            None => random_hex64()?,
        };
        let cfg = DirectS3RouteConfig {
            schema: ROUTE_CONFIG_SCHEMA,
            enabled: true,
            binding: binding.clone(),
            destination_digest: hash_b3(destination_fingerprint.as_bytes()),
            repo_id,
            owner_incarnation,
            remote_epoch,
            expected_selection_revision: self.expected_selection_revision,
            expected_policy_revision: self.policy.revision(),
            expected_split_revision: self.split.revision(),
            pack_target_bytes: self.pack_target_bytes,
            limits: self.limits,
            policy: self.policy.clone(),
            split: self.split.clone(),
            key_params: self.key_params.clone(),
            master_key_env: self.master_key_env.clone(),
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

// ============================================================================
// Durable Owner / Catalog & Publication Adapter Seam (Aligned with R2-4 / E)
// ============================================================================

/// Complete authenticated owner/binding/revision snapshot aligned 1-to-1 with
/// `direct_s3_host_catalog_contract::HostSnapshot` so R2-4 / internal E can
/// convert losslessly into their SQLite owner/catalog CAS contract.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteOwnerSnapshot {
    pub binding: Binding,
    pub binding_digest: String,
    pub destination_digest: String,
    pub root_identity_digest: String,
    pub state_identity_digest: String,
    pub owner_record_digest: String,
    pub index_epoch_digest: String,
    pub repo_id: String,
    pub owner_incarnation: String,
    pub remote_epoch: String,
    pub qualification_digest: String,
    pub operator_root: String,
    pub selection_revision: u64,
    pub policy_revision: u64,
    pub split_revision: u64,
}

impl RouteOwnerSnapshot {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            is_hex64(&self.binding_digest)
                && is_hex64(&self.destination_digest)
                && is_hex64(&self.root_identity_digest)
                && is_hex64(&self.state_identity_digest)
                && is_hex64(&self.owner_record_digest)
                && is_hex64(&self.index_epoch_digest)
                && is_hex64(&self.repo_id)
                && is_hex64(&self.owner_incarnation)
                && is_hex64(&self.remote_epoch)
                && is_hex64(&self.qualification_digest)
                && self.binding_digest == pack_binding(&self.binding)?,
            "invalid RouteOwnerSnapshot identity digests"
        );
        let prefix = &self.operator_root;
        ensure!(
            prefix.len() > 2
                && prefix.len() <= 4096
                && prefix.starts_with('/')
                && prefix.ends_with('/')
                && !prefix.contains("//")
                && !prefix.contains('\\')
                && !prefix.chars().any(char::is_control)
                && !prefix.split('/').any(|p| p == "." || p == ".."),
            "dedicated non-root S3 operator_root required (got '{}')",
            self.operator_root
        );
        Ok(())
    }
}

/// Physical committed layout reference (strictly separated into P6's
/// `data-pack/...` and `data-split/...` domains; never ordinary `files/...`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "layout", rename_all = "snake_case")]
pub enum CommittedLayoutPointer {
    DataPack {
        logical_id: String,
        logical_revision: u64,
        generation: u64,
        pack_id: String,
        offset: u64,
        stored_len: u64,
        head_etag: String,
        manifest_seal: HistoricalSeal,
        pack_etags: BTreeMap<String, String>,
        format: Format,
        encrypted: bool,
        key_version: Option<u32>,
    },
    DataSplitV4 {
        logical_id: String,
        logical_name: String,
        generation: u64,
        proposal_id: String,
        data_parts_count: usize,
        sidecar_present: bool,
        head_etag: String,
        envelope_seal: HistoricalSeal,
        format: Format,
        encrypted: bool,
        key_version: Option<u32>,
    },
}

/// Durable committed record returned by `DirectS3DurableCatalogAdapter`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommittedRouteRecord {
    pub relative_path: String,
    pub canonical_path: String,
    pub directory_id: String,
    pub logical_id: String,
    pub source_identity_digest: String,
    pub logical_bytes: u64,
    pub logical_blake3: String,
    pub wire_bytes: u64,
    pub selection_revision: u64,
    pub policy_revision: u64,
    pub split_revision: u64,
    pub layout: CommittedLayoutPointer,
}

impl CommittedRouteRecord {
    pub fn matches_source_and_revisions(
        &self,
        logical_bytes: u64,
        logical_blake3: &str,
        selection_revision: u64,
        policy_revision: u64,
        split_revision: u64,
    ) -> bool {
        self.logical_bytes == logical_bytes
            && self.logical_blake3 == logical_blake3
            && self.selection_revision == selection_revision
            && self.policy_revision == policy_revision
            && self.split_revision == split_revision
    }
}

/// Held, verified local source prepared for a Data Pack batch.
#[derive(Clone, Debug)]
pub struct PreparedPackMember {
    pub relative_path: String,
    pub canonical_path: String,
    pub directory_id: String,
    pub parent_id: String,
    pub logical_id: String,
    pub logical_revision: u64,
    pub policy_revision: u64,
    pub source_identity_digest: String,
    pub logical_bytes: u64,
    pub logical_blake3: String,
    pub wire_bytes: u64,
    pub held_source: Arc<RouteHeldSource>,
}

/// At least two files of each directory. One group may cover several
/// directories; `directory_id` and `parent_dir` name the first one.
#[derive(Clone, Debug)]
pub struct PreparedPackGroup {
    pub directory_id: String,
    pub parent_dir: String,
    pub desired_format: Format,
    pub encrypted: bool,
    pub key_version: Option<u32>,
    pub pack_target_bytes: usize,
    pub members: Vec<PreparedPackMember>,
}

/// Held, verified local source prepared for post-transform Split V4 publication.
#[derive(Clone, Debug)]
pub struct PreparedSplitCandidate {
    pub relative_path: String,
    pub canonical_path: String,
    pub logical_name: String,
    pub directory_id: String,
    pub logical_id: String,
    pub source_identity_digest: String,
    pub logical_bytes: u64,
    pub logical_blake3: String,
    pub wire_bytes: u64,
    pub format: Format,
    pub encrypted: bool,
    pub key_version: Option<u32>,
    pub split_setting: SplitSettingV2,
    pub limits: RouteLimitsConfig,
    pub held_source: Arc<RouteHeldSource>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum PackGroupCommitOutcome {
    Committed {
        generation: u64,
        pack_count: usize,
        head_etag: String,
        records: Vec<CommittedRouteRecord>,
        held_singleton_paths: Vec<String>,
    },
    SingletonPendingHold {
        held_singleton_paths: Vec<String>,
    },
    ConflictHold {
        proposal_id: String,
        http_status: u16,
        reason: String,
    },
    InterruptedHold {
        proposal_id: String,
        boundary: String,
        reason: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum SplitFileCommitOutcome {
    Committed {
        record: CommittedRouteRecord,
    },
    /// Not uploaded, and proven to be without effect. Other files may go on.
    Failed {
        reason: String,
    },
    ConflictHold {
        proposal_id: String,
        http_status: u16,
        reason: String,
    },
    InterruptedHold {
        proposal_id: String,
        boundary: String,
        reason: String,
    },
}

/// Verified cold-read receipt proving plaintext BLAKE3 matches the
/// committed record without touching ordinary Raw `files/...` objects.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColdReadVerificationReceipt {
    pub relative_path: String,
    pub layout: String,
    pub generation: u64,
    pub logical_bytes: u64,
    pub logical_blake3: String,
    pub range_206_count: usize,
    pub output_path: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum FileRouteOutcome {
    AlreadyCommitted {
        relative_path: String,
        layout: String,
        logical_blake3: String,
    },
    Packed {
        relative_path: String,
        directory_id: String,
        generation: u64,
        pack_id: String,
        logical_bytes: u64,
        wire_bytes: u64,
        logical_blake3: String,
        peer_count: usize,
    },
    Split {
        relative_path: String,
        generation: u64,
        data_parts_count: usize,
        logical_bytes: u64,
        wire_bytes: u64,
        logical_blake3: String,
    },
    Held {
        relative_path: String,
        hold: Hold,
        reason: String,
    },
    ConflictOrInterruptedHold {
        relative_path: String,
        reason: String,
    },
}

/// Complete per-pass execution report produced by the Direct S3 route engine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectS3RoutePassReport {
    pub admission: Admission,
    pub backend_evidence: BackendEvidence,
    pub qualification: DirectBackendMatrixRow,
    pub selection_revision: u64,
    pub policy_revision: u64,
    pub split_revision: u64,
    pub packed_files: usize,
    pub split_files: usize,
    pub already_committed_files: usize,
    pub held_singletons: usize,
    pub held_other: usize,
    pub raw_fallback_count: usize,
    pub workspace_hold_reason: Option<String>,
    pub file_outcomes: Vec<FileRouteOutcome>,
    #[serde(skip)]
    pub(crate) complete: Option<CompletePass>,
}

/// What a later step of the same pass needs. Never stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CompletePass {
    owner: RouteOwnerSnapshot,
    /// Content of files that have no remote copy under their own name.
    unpublished: BTreeSet<String>,
}

/// Persisted / queryable runtime status for CLI `direct-s3-route status` and APIs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectS3RouteRuntimeStatus {
    pub schema: u32,
    pub enrolled: bool,
    pub admission: Admission,
    pub binding: Option<Binding>,
    pub repo_id: Option<String>,
    pub expected_selection_revision: Option<u64>,
    pub expected_policy_revision: Option<u64>,
    pub expected_split_revision: Option<u64>,
    pub qualification: Option<DirectBackendMatrixRow>,
    pub unresolved_hold: Option<String>,
    pub committed_count: usize,
    pub committed_records: Vec<CommittedRouteRecord>,
    pub last_pass: Option<DirectS3RoutePassReport>,
    pub raw_fallback_count: usize,
}

/// Explicit durable owner/catalog & publication adapter trait consumed by R2-3.
///
/// R2-4 and internal E implement this trait using their durable SQLite owner
/// table, CAS catalog, and remote multi-head reconciler; R2-3 ships
/// `P6SessionCatalogAdapter` backed by the already-merged P6 sessions.
/// Authenticated selected reference metadata only. This does not advertise
/// a provider native history/recycle capability, payload read qualification,
/// mutation permission, or reclaimable physical bytes.
#[derive(Clone,Debug,PartialEq,Eq,Serialize)]
pub struct ReferenceInventoryObservation{
    pub head_generation:u64,pub head_pointer_digest:String,pub selected_history_versions:usize,
    pub selected_trash_groups:usize,pub selected_trash_members:usize,pub complete_for_selected_scope:bool,
}

pub trait DirectS3DurableCatalogAdapter: Send + Sync {
    fn observe_reference_page(&self,_config:&DirectS3RouteConfig,_selection:&crate::allow_roots::Selection,
        _actual_owner_scope:&str,_query:&crate::immutable_pack::reference_readonly::ReferencePageQuery,_cursor:Option<&str>,_limit:u16
    )->Result<Option<crate::immutable_pack::reference_readonly::ReferenceMetadataPage>>{Ok(None)}
    fn observe_reference_inventory(&self,_config:&DirectS3RouteConfig,_selection:&crate::allow_roots::Selection)->Result<Option<ReferenceInventoryObservation>>{Ok(None)}

    fn verify_owner_snapshot(&self, owner: &RouteOwnerSnapshot) -> Result<()>;
    /// Explicit checksum preference editing only. No adapter may infer a
    /// safe catalog from backend name or an absent cache entry.
    #[cfg(windows)]
    fn checksum_projection_readiness(&self,_config:&DirectS3RouteConfig)->Result<[u8;32]>{
        bail!("actual route checksum projection proof unavailable")
    }

    fn inspect_unresolved_hold(&self) -> Result<Option<String>>;
    /// Called at the start of a pass: ends an interrupted publication whose
    /// outcome the remote head proves, and reports a hold for any other.
    fn recover_interrupted(&self) -> Result<Option<String>> {
        self.inspect_unresolved_hold()
    }
    /// Records, without an upload, which of these files the recovered remote
    /// generation already contains.
    fn adopt_recovered(
        &self,
        _owner: &RouteOwnerSnapshot,
        _members: &[PreparedPackMember],
    ) -> Result<Vec<CommittedRouteRecord>> {
        Ok(Vec::new())
    }
    fn lookup_committed(&self, canonical_path: &str) -> Result<Option<CommittedRouteRecord>>;
    fn list_committed(&self) -> Result<Vec<CommittedRouteRecord>>;
    fn next_pack_logical_revision(&self, logical_id: &str) -> Result<u64>;
    fn publish_pack_group(
        &self,
        owner: &RouteOwnerSnapshot,
        group: &PreparedPackGroup,
    ) -> Result<PackGroupCommitOutcome>;
    /// Removes packed files from the current remote generation and returns the
    /// logical IDs it no longer lists. Keeps every stored object.
    fn drop_pack_records(
        &self,
        _owner: &RouteOwnerSnapshot,
        _records: &[CommittedRouteRecord],
        _still_missing: &dyn Fn() -> Result<()>,
    ) -> Result<BTreeSet<String>> {
        Ok(BTreeSet::new())
    }
    fn publish_split_file(
        &self,
        owner: &RouteOwnerSnapshot,
        file: &PreparedSplitCandidate,
    ) -> Result<SplitFileCommitOutcome>;
    fn record_runtime_status(&self, status: &DirectS3RouteRuntimeStatus) -> Result<()>;
    fn load_runtime_status(&self) -> Result<Option<DirectS3RouteRuntimeStatus>>;
    fn cold_read_committed(
        &self,
        record: &CommittedRouteRecord,
        output_path: &Path,
    ) -> Result<ColdReadVerificationReceipt>;
}

// ============================================================================
// Default P6 Session-Backed Catalog Adapter (No New SQLite Schema / Namespace)
// ============================================================================

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedAdapterCatalog {
    schema: u32,
    binding_digest: String,
    repo_id: String,
    records: BTreeMap<String, CommittedRouteRecord>,
    pack_revisions: BTreeMap<String, u64>,
    /// One bounded latest reference projection receipt, atomically recorded
    /// with its existing catalog row removal. No additional database.
    #[serde(default,skip_serializing_if="Option::is_none")]
    reference_projection_receipt:Option<String>,
    // Remote group restore is not a locally hydrated source. Keep exact
    // terminal mapping in the existing catalog, block new mutation until
    // actual local hydration can settle it; never fabricate a live local row.
    #[serde(default,skip_serializing_if="Option::is_none")]
    reference_restore_pending:Option<ReferenceRestorePending>,
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct ReferenceRestorePending{
    logical_id:String,revision:u64,group_id:String,target:String,logical_b3:String,
    target_absence_proof:String,terminal:Head,projection_receipt:String,
}
impl ReferenceRestorePending{
    fn from_action(action:&crate::remote_store::direct_s3_pack_split::ReferenceUnlistIntent,head:&Head)->Result<Self>{
        Ok(Self{logical_id:action.logical_id().into(),revision:action.revision(),group_id:action.owned_group_id().context("reference restore group absent")?.into(),
            target:action.restore_target().context("reference restore target absent")?.into(),logical_b3:action.logical_b3().into(),
            target_absence_proof:action.prior_projection_b3().into(),terminal:head.clone(),projection_receipt:action.projection_receipt(head)?})
    }
    fn require_absent(&self,cat:&PersistedAdapterCatalog)->Result<()>{
        ensure!(!cat.records.contains_key(&canonical_logical_path(&self.target)?)&&!cat.pack_revisions.contains_key(&self.logical_id)&&!cat.records.values().any(|r|r.logical_id==self.logical_id),"reference group restore target or stable logical ID already projected");Ok(())
    }
}

// Size a standalone one-record catalog in the writer's encoding. Summing these
// with the current catalog overcounts headers, replacements and any rollover
// singletons, so even a partial group retaining old full-map records fits.
fn catalog_record_bound(
    relative: &str,
    canonical: &str,
    directory_id: &str,
    logical_id: &str,
    source_identity: &str,
    split_name: Option<&str>,
) -> Result<u64> {
    let hex = "f".repeat(64);
    let seal = HistoricalSeal {
        generation: u64::MAX, digest: hex.clone(), bytes: u64::MAX, etag: max_json_etag(),
    };
    let mut delta = PersistedAdapterCatalog::default();
    let layout = if let Some(name) = split_name {
        CommittedLayoutPointer::DataSplitV4 {
            logical_id: logical_id.into(), logical_name: name.into(), generation: u64::MAX,
            proposal_id: hex.clone(), data_parts_count: usize::MAX, sidecar_present: false,
            head_etag: max_json_etag(), envelope_seal: seal, format: Format::Zstd,
            encrypted: false, key_version: Some(u32::MAX),
        }
    } else {
        delta.pack_revisions.insert(logical_id.into(), u64::MAX);
        CommittedLayoutPointer::DataPack {
            logical_id: logical_id.into(), logical_revision: u64::MAX, generation: u64::MAX,
            pack_id: hex.clone(), offset: u64::MAX, stored_len: u64::MAX,
            head_etag: max_json_etag(), manifest_seal: seal,
            pack_etags: BTreeMap::from([(hex.clone(), max_json_etag())]),
            format: Format::Zstd, encrypted: false, key_version: Some(u32::MAX),
        }
    };
    delta.records.insert(canonical.into(), CommittedRouteRecord {
        relative_path: relative.into(), canonical_path: canonical.into(),
        directory_id: directory_id.into(), logical_id: logical_id.into(),
        source_identity_digest: source_identity.into(), logical_bytes: u64::MAX,
        logical_blake3: hex, wire_bytes: u64::MAX,
        selection_revision: u64::MAX, policy_revision: u64::MAX, split_revision: u64::MAX,
        layout,
    });
    Ok(serde_json::to_vec_pretty(&delta)?.len() as u64)
}

fn pack_record(
    owner: &RouteOwnerSnapshot,
    m: &PreparedPackMember,
    entry: &Entry,
    head: &Head,
    tag: &str,
) -> CommittedRouteRecord {
    CommittedRouteRecord {
        relative_path: m.relative_path.clone(),
        canonical_path: m.canonical_path.clone(),
        directory_id: m.directory_id.clone(),
        logical_id: m.logical_id.clone(),
        source_identity_digest: m.source_identity_digest.clone(),
        logical_bytes: m.logical_bytes,
        logical_blake3: m.logical_blake3.clone(),
        wire_bytes: m.wire_bytes,
        selection_revision: owner.selection_revision,
        policy_revision: owner.policy_revision,
        split_revision: owner.split_revision,
        layout: pack_pointer(entry, head, tag),
    }
}

fn pack_pointer(entry: &Entry, head: &Head, tag: &str) -> CommittedLayoutPointer {
    CommittedLayoutPointer::DataPack {
        logical_id: entry.identity.logical_id.clone(),
        logical_revision: entry.identity.logical_revision,
        generation: head.manifest.generation,
        pack_id: entry.pack_id.clone(),
        offset: entry.offset,
        stored_len: entry.stored_len,
        head_etag: head.etag.clone(),
        manifest_seal: head.manifest.clone(),
        pack_etags: BTreeMap::from([(entry.pack_id.clone(), tag.to_owned())]),
        format: entry.identity.format,
        encrypted: entry.identity.encrypted,
        key_version: entry.identity.key_version,
    }
}

struct CachedAdapterCatalog {
    stamp: Option<(u64, std::time::SystemTime)>,
    catalog: PersistedAdapterCatalog,
}

// Keep the same catalog snapshot locked from the capacity check through CAS
// and local replacement. Dropping a non-committed proposal changes no state.
struct CatalogUpdate<'a> {
    cache: std::sync::MutexGuard<'a, Option<CachedAdapterCatalog>>,
    path: PathBuf,
    catalog: PersistedAdapterCatalog,
    prior_digest: Option<blake3::Hash>,
}

impl PersistedAdapterCatalog {
    fn empty_for(config:&DirectS3RouteConfig,binding_digest:String)->Self{
        Self{schema:ROUTE_CATALOG_SCHEMA,binding_digest,repo_id:config.repo_id.clone(),
            records:BTreeMap::new(),pack_revisions:BTreeMap::new(),
            reference_projection_receipt:None,reference_restore_pending:None}
    }

    /// A file the head does not list counts as never uploaded, so that it is
    /// uploaded again if it comes back.
    fn forget_packed(&mut self, gone: impl Fn(&str) -> bool) {
        self.records.retain(|_, r| {
            !matches!(&r.layout, CommittedLayoutPointer::DataPack { logical_id, .. } if gone(logical_id))
        });
        self.pack_revisions.retain(|id, _| !gone(id));
    }
}

/// Pure mutation of the existing locked catalog snapshot; no second
/// catalog, path-derived allocation, remote action or data copy.
fn remove_exact_reference_projection(cat:&mut PersistedAdapterCatalog,relative:&str,id:&str,revision:u64,b3:&str,expected_prior_b3:&str,terminal_receipt:&str,allow_already_projected:bool)->Result<()>{
    let key=relative.to_lowercase();
    let Some(row)=cat.records.get(&key) else{
        ensure!(allow_already_projected&&cat.reference_projection_receipt.as_deref()==Some(terminal_receipt)&&!cat.pack_revisions.contains_key(id)&&!cat.records.values().any(|r|r.logical_id==id),"reference Pack absent projection lacks exact terminal receipt; HOLD");
        return Ok(())
    };
    let CommittedLayoutPointer::DataPack{logical_id,logical_revision,..}=&row.layout else{bail!("reference Pack projection not ordinary packed member")};
    ensure!(row.relative_path==relative&&row.canonical_path==key&&row.logical_id==id&&logical_id==id&&*logical_revision==revision&&row.logical_blake3==b3
        &&blake3::hash(&serde_json::to_vec(row)?).to_hex().as_str()==expected_prior_b3&&cat.pack_revisions.get(id)==Some(&revision)
        &&cat.records.values().filter(|r|r.logical_id==id).count()==1,"reference Pack projection predecessor changed; HOLD");
    cat.records.remove(&key);cat.pack_revisions.remove(id);cat.reference_projection_receipt=Some(terminal_receipt.into());Ok(())
}

#[cfg(test)]
#[test]
fn reference_absent_projection_requires_exact_terminal_receipt()->Result<()>{
    let mut cat=PersistedAdapterCatalog::default();let id="a".repeat(64);let b3="b".repeat(64);let prior="c".repeat(64);let terminal="d".repeat(64);
    assert!(remove_exact_reference_projection(&mut cat,"file",&id,1,&b3,&prior,&terminal,true).is_err());
    cat.reference_projection_receipt=Some("e".repeat(64));
    assert!(remove_exact_reference_projection(&mut cat,"file",&id,1,&b3,&prior,&terminal,true).is_err());
    cat.reference_projection_receipt=Some(terminal.clone());
    remove_exact_reference_projection(&mut cat,"file",&id,1,&b3,&prior,&terminal,true)?;
    Ok(())
}

fn reference_replacement_record(action:&crate::remote_store::direct_s3_pack_split::ReferenceReplaceIntent,head:&Head,entry:&Entry,etag:&str)->Result<CommittedRouteRecord>{
    ensure!(head.valid()&&!etag.is_empty()&&entry.identity.logical_id==action.logical_id()&&entry.identity.logical_revision==action.new_revision()&&entry.identity.policy_revision==action.policy_revision()&&entry.identity.plain_len==action.new_bytes()&&entry.identity.plain_digest==action.new_b3(),"reference replacement actual terminal pointer differs");
    Ok(CommittedRouteRecord{
        relative_path:action.relative().into(),canonical_path:canonical_logical_path(action.relative())?,directory_id:entry.identity.directory_id.clone(),
        logical_id:action.logical_id().into(),source_identity_digest:action.source_identity_digest().into(),logical_bytes:action.new_bytes(),
        logical_blake3:action.new_b3().into(),wire_bytes:entry.stored_len,selection_revision:action.selection_revision(),
        policy_revision:action.policy_revision(),split_revision:action.split_revision(),layout:pack_pointer(entry,head,etag),
    })
}
fn replace_exact_reference_projection(cat:&mut PersistedAdapterCatalog,action:&crate::remote_store::direct_s3_pack_split::ReferenceReplaceIntent,
    next:&CommittedRouteRecord,terminal:&str,allow_already:bool)->Result<()>{
    let key=canonical_logical_path(action.relative())?;
    let row=cat.records.get(&key).context("reference replacement current index row absent")?;
    ensure!(cat.records.values().filter(|r|r.logical_id==action.logical_id()).count()==1,"reference replacement duplicate stable logical projection");
    if row==next{
        ensure!(allow_already&&cat.reference_projection_receipt.as_deref()==Some(terminal)&&cat.pack_revisions.get(action.logical_id())==Some(&action.new_revision()),"reference replacement new row lacks exact terminal projection receipt");
        return Ok(())
    }
    let CommittedLayoutPointer::DataPack{logical_id,logical_revision,..}=&row.layout else{bail!("reference replacement exact old packed projection absent")};
    ensure!(row.relative_path==action.relative()&&row.canonical_path==key&&row.logical_id==action.logical_id()&&logical_id==action.logical_id()&&*logical_revision==action.prior_revision()&&row.logical_blake3==action.prior_b3()
        &&blake3::hash(&serde_json::to_vec(row)?).to_hex().as_str()==action.prior_projection_b3()&&cat.pack_revisions.get(action.logical_id())==Some(&action.prior_revision()),"reference replacement prior projection drift; HOLD");
    cat.records.insert(key,next.clone());cat.pack_revisions.insert(action.logical_id().into(),action.new_revision());
    cat.reference_projection_receipt=Some(terminal.into());Ok(())
}

impl CatalogUpdate<'_> {
    // The reservation already owns the non-recursive catalog mutex. Recheck
    // the actual reserved state without attempting another lock. Refuse
    // external replacement/content drift rather than overriding the local
    // catalog after an otherwise successful remote conditional publication.
    fn verify_current(&self)->Result<()> {
        match fs::symlink_metadata(&self.path){
            Err(e) if e.kind()==std::io::ErrorKind::NotFound && self.prior_digest.is_none()=>Ok(()),
            Ok(m) if self.prior_digest.is_some() && m.is_file() && !m.file_type().is_symlink()=>{
                let raw=read_bounded_json_bytes(&self.path)?;
                ensure!(Some(blake3::hash(&raw))==self.prior_digest,
                    "reserved Direct S3 catalog raw bytes changed; HOLD");
                Ok(())
            }
            _=>bail!("reserved Direct S3 catalog existence/type changed; HOLD"),
        }
    }
    fn commit(mut self, apply: impl FnOnce(&mut PersistedAdapterCatalog) -> Result<()>) -> Result<()> {
        self.verify_current()?;
        apply(&mut self.catalog)?;
        write_json_atomic_replace(&self.path, &self.catalog)?;
        *self.cache = Some(CachedAdapterCatalog {
            stamp: P6SessionCatalogAdapter::file_stamp(&self.path),
            catalog: self.catalog,
        });
        Ok(())
    }
}

/// Default R2-3 adapter backed strictly by P6 `DirectS3DataPackSession`
/// (`data-pack/{binding_id}/{repo_id}/...`) and `DirectS3SplitV4Session`
/// (`data-split/{binding_id}/{repo_id}/...`).
///
/// Does not touch `direct.db` SQLite schema or create any new remote head namespace.
pub struct P6SessionCatalogAdapter {
    store: Store,
    config: DirectS3RouteConfig,
    state_root: PathBuf,
    master_key: Option<String>,
    qualified: AtomicBool,
    // A receipt-backed or registered initial route must never recreate an expected catalog.
    require_existing_catalog: bool,
    catalog_cache: Mutex<Option<CachedAdapterCatalog>>,
    recovered: Mutex<Option<Box<CurrentPacks>>>,
    pack_keys: std::sync::OnceLock<Arc<DataPackKeySuite>>,
}

impl P6SessionCatalogAdapter {
    /// Exact canonical initial catalog data, written only by the registered
    /// native first-use owner while its explicit catalog enrollment is armed.
    pub(crate) fn initial_empty_catalog_bytes(config:&DirectS3RouteConfig)->Result<Vec<u8>>{
        config.validate()?;
        Ok(serde_json::to_vec_pretty(&PersistedAdapterCatalog::empty_for(config,pack_binding(&config.binding)?))?)
    }
    pub fn new(
        store: Store,
        config: DirectS3RouteConfig,
        workspace_state_dir: &Path,
        master_key: Option<String>,
    ) -> Result<Self> {
        Self::new_with_qualified(store, config, workspace_state_dir, master_key, false)
    }

    pub(crate) fn new_with_qualified(
        store: Store,
        config: DirectS3RouteConfig,
        workspace_state_dir: &Path,
        master_key: Option<String>,
        prequalified: bool,
    ) -> Result<Self> {
        config.validate()?;
        let state_root = workspace_state_dir.join(DIRECT_S3_ROUTE_STATE_DIR);
        fs::create_dir_all(&state_root)?;
        Ok(Self::from_validated_root(store,config,state_root,master_key,prequalified,false))
    }
    /// Caller independently verified the actual durable registered native
    /// catalog receipt. This constructor can never recreate its root.
    pub(crate) fn reopen_registered_catalog_root(store:Store,config:DirectS3RouteConfig,workspace_state_dir:&Path,
        master_key:Option<String>,prequalified:bool)->Result<Self>{
        config.validate()?;
        let root=workspace_state_dir.join(DIRECT_S3_ROUTE_STATE_DIR);
        let m=fs::symlink_metadata(&root).context("registered Direct catalog root absent; exact recovery required")?;
        ensure!(m.is_dir()&&!m.file_type().is_symlink(),"registered Direct catalog root not ordinary");
        #[cfg(windows)]{
            use std::os::windows::fs::MetadataExt;
            ensure!(m.file_attributes()&0x400==0,"registered Direct catalog root is a reparse object");
            crate::model::ordinary_directory_full_identity(&root)?;
        }
        Ok(Self::from_validated_root(store,config,root,master_key,prequalified,true))
    }
    #[cfg(windows)]
    pub(crate) fn reopen_checksum_projection(store:Store,config:DirectS3RouteConfig,workspace_state_dir:&Path,
       master_key:Option<String>,prequalified:bool,readiness:[u8;32])->Result<Self>{
        config.validate()?;let state_root=workspace_state_dir.join(DIRECT_S3_ROUTE_STATE_DIR);
        let adapter=Self::from_validated_root(store,config,state_root,master_key,prequalified,true);
        // No mkdir/recovery or replacing catalog. Existing actual native
        // directory and bounded catalog proof must still match postcommit.
        ensure!(adapter.checksum_projection_readiness(&adapter.config)?==readiness,"settled P6 actual catalog proof changed");
        Ok(adapter)
    }
    fn from_validated_root(store:Store,config:DirectS3RouteConfig,state_root:PathBuf,master_key:Option<String>,prequalified:bool,require_existing_catalog:bool)->Self{
        Self {
            store,
            config,
            state_root,
            master_key,
            qualified: AtomicBool::new(prequalified),
            require_existing_catalog,
            catalog_cache: Mutex::new(None),
            recovered: Mutex::new(None),
            pack_keys: std::sync::OnceLock::new(),
        }
    }

    /// Canonical first catalog bytes, only for actual qualified CREATE_NEW
    /// route authority. Calling this never creates a directory or claims that
    /// an existing missing catalog is empty.
    #[cfg(windows)]
    pub(crate) fn initial_catalog_bytes(config:&DirectS3RouteConfig)->Result<Vec<u8>>{
        config.validate()?;
        let empty=PersistedAdapterCatalog{schema:ROUTE_CATALOG_SCHEMA,binding_digest:pack_binding(&config.binding)?,
            repo_id:config.repo_id.clone(),records:BTreeMap::new(),pack_revisions:BTreeMap::new(),
            reference_projection_receipt:None,reference_restore_pending:None};
        let raw=serde_json::to_vec_pretty(&empty)?;
        ensure!(!raw.is_empty()&&raw.len()as u64<=crate::external_config_edit::CONFIG_CAP,"initial P6 catalog exceeds metadata bound");
        Ok(raw)
    }
    /// No mkdir, no inferred catalog. The caller must have positively settled
    /// the live initial-route receipt and independently held/currently observed
    /// the actual catalog root. Existing known journals stay with the normal
    /// runtime recovery path, rather than being silently wiped or reconstructed.
    #[cfg(windows)]
    pub(crate) fn open_receipted_route(store:Store,config:DirectS3RouteConfig,workspace_state_dir:&Path,
        master_key:Option<String>,prequalified:bool,expected_parent_native:&str,expected_parent_acl:&str)->Result<Self>{
        use crate::managed_local_security as security;
        use std::os::windows::fs::MetadataExt;
        config.validate()?;ensure!(store.is_s3()&&config.enabled,"receipted route requires actual S3 owner");
        let state_root=workspace_state_dir.join(DIRECT_S3_ROUTE_STATE_DIR);
        ensure!(state_root.canonicalize()?==state_root,"receipted catalog root missing or replaced");
        let root=security::wps_replace_directory_lease(&state_root)?;
        ensure!(root.metadata()?.file_attributes()&0x400==0&&security::ordinary(&state_root,true)?.file_attributes()&0x400==0,"receipted catalog root not ordinary");
        ensure!(crate::model::ordinary_directory_full_identity_handle(&root)?==expected_parent_native&&security::wps_replace_directory_acl(&root)?==expected_parent_acl,"receipted catalog root identity or ACL changed");
        security::locked_path_matches(&root,&state_root)?;
        let adapter=Self::from_validated_root(store,config,state_root,master_key,prequalified,true);
        adapter.with_catalog_locked(|_|())?;
        security::locked_path_matches(&root,&adapter.state_root)?;
        ensure!(crate::model::ordinary_directory_full_identity_handle(&root)?==expected_parent_native&&security::wps_replace_directory_acl(&root)?==expected_parent_acl,"receipted catalog root changed during open");
        Ok(adapter)
    }
    #[inline]
    fn ordinary_catalog_metadata(m:&fs::Metadata)->bool{
        #[cfg(windows)] {use std::os::windows::fs::MetadataExt;if m.file_attributes()&(0x400|0x40|0x1000|0x40000|0x100000|0x400000)!=0{return false}}
        m.is_file()&&!m.file_type().is_symlink()
    }
    fn catalog_path(&self) -> PathBuf {
        self.state_root.join("committed-catalog.json")
    }

    fn status_path(&self) -> PathBuf {
        self.state_root.join("runtime-status.json")
    }

    fn pack_state_dir(&self) -> PathBuf {
        self.state_root.join("pack-session")
    }

    #[cfg(windows)]
    fn split_state_dir(&self) -> PathBuf {
        self.state_root.join("split-session")
    }

    fn file_stamp(path: &Path) -> Option<(u64, std::time::SystemTime)> {
        let meta = fs::metadata(path).ok()?;
        let modified = meta.modified().ok()?;
        Some((meta.len(), modified))
    }

    fn with_catalog_locked<T>(
        &self,
        f: impl FnOnce(&PersistedAdapterCatalog) -> T,
    ) -> Result<T> {
        let mut cache_guard = self.catalog_cache.lock().map_err(|_| anyhow::anyhow!("direct s3 catalog cache lock poisoned"))?;
        let p = self.catalog_path();
        let existed=match fs::symlink_metadata(&p){
            Ok(m) if m.is_file()&&!m.file_type().is_symlink()&&(!self.require_existing_catalog||Self::ordinary_catalog_metadata(&m))=>true,
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>false,
            _=>bail!("receipted Direct S3 catalog missing or not ordinary; HOLD"),
        };
        if !existed {
            ensure!(!self.require_existing_catalog,"receipted/registered Direct S3 catalog file missing; never recreate; HOLD");
            let empty=PersistedAdapterCatalog::empty_for(&self.config,pack_binding(&self.config.binding)?);
            *cache_guard = None;
            return Ok(f(&empty));
        }
        let stamp = Self::file_stamp(&p);
        if let Some(cached) = cache_guard.as_ref() {
            if stamp.is_some() && cached.stamp == stamp {
                return Ok(f(&cached.catalog));
            }
        }
        let bind_digest = pack_binding(&self.config.binding)?;
        let cat: PersistedAdapterCatalog = read_json_bounded(&p)?;
        ensure!(
            cat.schema == ROUTE_CATALOG_SCHEMA
                && cat.binding_digest == bind_digest
                && cat.repo_id == self.config.repo_id,
            "Direct S3 route persisted catalog owner mismatch"
        );
        let out = f(&cat);
        *cache_guard = Some(CachedAdapterCatalog {
            stamp,
            catalog: cat,
        });
        Ok(out)
    }

    fn reserve_catalog_update(&self,growth:u64)->Result<CatalogUpdate<'_>>{
        self.reserve_catalog_update_kind(growth,false)
    }
    fn reserve_catalog_update_kind(&self, growth: u64,restore_projection:bool) -> Result<CatalogUpdate<'_>> {
        let cache_guard = self.catalog_cache.lock().map_err(|_| anyhow::anyhow!("direct s3 catalog cache lock poisoned"))?;
        let p = self.catalog_path();
        let bind_digest = pack_binding(&self.config.binding)?;
        let existed=match fs::symlink_metadata(&p){
            Ok(m) if m.is_file()&&!m.file_type().is_symlink()&&(!self.require_existing_catalog||Self::ordinary_catalog_metadata(&m))=>true,
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>false,
            _=>bail!("Direct S3 catalog existence unknown; HOLD"),
        };
        let cat = if !existed {
            ensure!(!self.require_existing_catalog,"receipted/registered Direct S3 catalog file missing; never recreate; HOLD");
            PersistedAdapterCatalog::empty_for(&self.config,bind_digest)
        } else {
            let stamp = Self::file_stamp(&p);
            if let Some(cached) = cache_guard.as_ref() {
                if stamp.is_some() && cached.stamp == stamp {
                    cached.catalog.clone()
                } else {
                    let loaded: PersistedAdapterCatalog = read_json_bounded(&p)?;
                    ensure!(
                        loaded.schema == ROUTE_CATALOG_SCHEMA
                            && loaded.binding_digest == bind_digest
                            && loaded.repo_id == self.config.repo_id,
                        "Direct S3 route persisted catalog owner mismatch"
                    );
                    loaded
                }
            } else {
                let loaded: PersistedAdapterCatalog = read_json_bounded(&p)?;
                ensure!(
                    loaded.schema == ROUTE_CATALOG_SCHEMA
                        && loaded.binding_digest == bind_digest
                        && loaded.repo_id == self.config.repo_id,
                    "Direct S3 route persisted catalog owner mismatch"
                );
                loaded
            }
        };
        ensure!(restore_projection||cat.reference_restore_pending.is_none(),"reference Pack remote restore awaits actual local hydration; HOLD catalog mutation");
        let bytes = serde_json::to_vec_pretty(&cat)?.len() as u64;
        PackCapacityHold::check("committed catalog", bytes.saturating_add(growth), MAX_JSON_FILE_BYTES)?;
        let prior_digest=if existed{
            let raw=read_bounded_json_bytes(&p)?;
            let actual:PersistedAdapterCatalog=serde_json::from_slice(&raw)?;
            ensure!(serde_json::to_vec(&actual)?==serde_json::to_vec(&cat)?,
                "Direct S3 cached catalog differs from actual reserved bytes; HOLD");
            Some(blake3::hash(&raw))
        }else{None};
        let update=CatalogUpdate { cache: cache_guard, path: p, catalog: cat, prior_digest };
        update.verify_current()?;
        Ok(update)
    }

    fn verify_owner_snapshot_fields(&self,owner:&RouteOwnerSnapshot)->Result<()> {
        owner.validate()?;
        ensure!(
            owner.binding == self.config.binding
                && owner.destination_digest == self.config.destination_digest
                && owner.repo_id == self.config.repo_id
                && owner.owner_incarnation == self.config.owner_incarnation
                && owner.remote_epoch == self.config.remote_epoch
                && owner.selection_revision == self.config.expected_selection_revision
                && owner.policy_revision == self.config.expected_policy_revision
                && owner.split_revision == self.config.expected_split_revision,
            "Direct S3 durable catalog owner snapshot mismatch"
        );
        // Caller already proved live S3 qualification and bound `qualification_digest`
        // into the validated `RouteOwnerSnapshot`.
        if self.store.is_s3() {
            self.qualified.store(true, Ordering::Release);
        }
        Ok(())
    }

    fn require_key_material(&self) -> Result<(&str, &PublicParameters)> {
        let params = self
            .config
            .key_params
            .as_ref()
            .context("Direct S3 Pack/Split requires PublicParameters for authenticated manifests")?;
        let master = self
            .master_key
            .as_deref()
            .filter(|k| !k.is_empty())
            .context("Direct S3 Pack/Split requires master key (set master_key_env or pass key)")?;
        Ok((master, params))
    }

    /// Deriving the keys is deliberately slow, so one adapter does it once.
    fn pack_codec(&self) -> Result<&DataPackKeySuite> {
        if let Some(codec) = self.pack_keys.get() {
            return Ok(codec);
        }
        let (master, params) = self.require_key_material()?;
        // Derive with encrypted=true so a single DataPackKeySuite can authenticate
        // manifests/footers and handle both encrypted and clear records in the repo.
        let codec = Arc::new(DataPackKeySuite::new(master, params, &self.config.binding, true)?);
        Ok(self.pack_keys.get_or_init(|| codec))
    }

    fn ensure_qualified_once(&self) -> Result<()> {
        if self.qualified.load(Ordering::Acquire) {
            return Ok(());
        }
        let row = qualify_direct_pack_split_store(&self.store, "p6-adapter-open");
        ensure!(
            row.support.remote_pack_split_enabled(),
            "Direct Pack/Split disabled for backend '{}': {:?}",
            row.backend_scheme,
            row.support
        );
        self.qualified.store(true, Ordering::Release);
        Ok(())
    }

    /// Existing P6 adapter owner + exact stable catalog predecessor.
    /// Called only by a route with independently observed management status;
    /// never infer a native provider route from a filename or a legacy ID.
    pub(crate) fn unlist_reference_current_native(
        &self,owner:&RouteOwnerSnapshot,record:&CommittedRouteRecord,
        history:&cloudsync_base::remote_history::HistoryStatus,recycle:&cloudsync_base::remote_recycle::RecycleStatus,
        still_missing:&dyn Fn()->Result<()>,
    )->Result<()>{
        ensure!(self.remove_reference_current(owner,record,history,recycle,still_missing,false)?.is_none(),"native reference unlist cannot return a CS-owned group");Ok(())
    }
    /// Actual existing P6 owner route. Group identity is returned only after
    /// authenticated remote CAS and exact local catalog projection complete.
    /// This is not a native provider recycle operation or permission to GC.
    pub(crate) fn recycle_reference_current_owned(&self,owner:&RouteOwnerSnapshot,record:&CommittedRouteRecord,
        history:&cloudsync_base::remote_history::HistoryStatus,recycle:&cloudsync_base::remote_recycle::RecycleStatus,
        still_missing:&dyn Fn()->Result<()>,
    )->Result<String>{
        self.remove_reference_current(owner,record,history,recycle,still_missing,true)?.context("confirmed CS-owned Pack group identity absent")
    }
    fn remove_reference_current(&self,owner:&RouteOwnerSnapshot,record:&CommittedRouteRecord,
        history:&cloudsync_base::remote_history::HistoryStatus,recycle:&cloudsync_base::remote_recycle::RecycleStatus,
        still_missing:&dyn Fn()->Result<()>,owned_group:bool,
    )->Result<Option<String>>{
        use cloudsync_base::remote_recycle::{NativeRecyclePresence,RecycleStrategy};
        use crate::immutable_pack::reference_lifecycle::{packed_current_management,PackedCurrentManagement};
        self.verify_owner_snapshot(owner)?;
        ensure!(recycle.requested_strategy==self.config.policy.recycle_strategy()&&recycle.requested==self.config.policy.recycle_enabled()&&history.requested==self.config.policy.history_enabled()&&history.history_strategy==self.config.policy.history_strategy(),"actual Pack management route does not match durable policy");
        let mode=packed_current_management(history,recycle)?;
        if owned_group{
            ensure!(recycle.selected_strategy==Some(RecycleStrategy::MoveToOwnedTrash)&&matches!(mode,PackedCurrentManagement::Owned{recycle:true,..}),"actual CS-owned Pack group recycle not qualified");
        }else{
            ensure!(recycle.selected_strategy==Some(RecycleStrategy::NativeProvider)&&recycle.native_presence==NativeRecyclePresence::Present&&mode==PackedCurrentManagement::NativeUnlist,"actual native Pack unlist not qualified");
        }
        let CommittedLayoutPointer::DataPack{logical_id,logical_revision,..}=&record.layout else{bail!("reference Pack committed member required")};
        ensure!(logical_id==&record.logical_id&&record.canonical_path==record.relative_path.to_lowercase(),"reference Pack exact logical index row differs");
        let row_digest=blake3::hash(&serde_json::to_vec(record)?).to_hex().to_string();
        let codec=self.pack_codec()?;let session=self.open_pack_session()?;
        let reserved=self.reserve_catalog_update(256)?;
        ensure!(reserved.prior_digest.is_some(),"reference Pack existing catalog absent");
        ensure!(reserved.catalog.records.get(&record.canonical_path)==Some(record)&&reserved.catalog.pack_revisions.get(logical_id)==Some(logical_revision),"reference Pack committed index predecessor changed");
        let update=std::cell::RefCell::new(Some(reserved));
        let fence=||->Result<()>{self.verify_owner_snapshot_fields(owner)?;update.borrow().as_ref().context("reference Pack projection already used")?.verify_current()?;still_missing()};
        let mut confirmed_group=None;
        let mut settle=|action:&crate::remote_store::direct_s3_pack_split::ReferenceUnlistIntent,head:&Head|->Result<()>{
            self.verify_owner_snapshot_fields(owner)?;
            ensure!(action.owned_group_id().is_some()==owned_group,"reference Pack terminal action differs from selected route");
            update.borrow_mut().take().context("reference Pack projection already consumed")?.commit(|cat|{
                remove_exact_reference_projection(cat,&record.relative_path,logical_id,*logical_revision,&record.logical_blake3,&row_digest,&action.projection_receipt(head)?,false)
            })?;
            confirmed_group=action.owned_group_id().map(str::to_owned);Ok(())
        };
        let outcome=if owned_group{
            session.publish_reference_current_owned_recycle(history,recycle,logical_id,*logical_revision,&record.relative_path,&record.logical_blake3,&row_digest,codec,PackFaultBoundary::None,&fence,&mut settle)?
        }else{
            session.publish_reference_current_unlist(history,recycle,logical_id,*logical_revision,&record.relative_path,&record.logical_blake3,&row_digest,codec,PackFaultBoundary::None,&fence,&mut settle)?
        };
        ensure!(matches!(outcome,PackPublishOutcome::Committed(_)),"reference metadata Pack successor HOLD");
        Ok(confirmed_group)
    }

    /// Only exact terminal reference evidence can resume a catalog projection.
    /// No live-source absence is asserted again after a confirmed deletion:
    /// a new local file may have appeared, and belongs to the next operation.
    /// The existing catalog CAS removes only the recorded predecessor or
    /// confirms that the same atomic prior projection already finished.
    pub(crate) fn recover_reference_current_unlist(&self,owner:&RouteOwnerSnapshot)->Result<crate::remote_store::direct_s3_pack_split::ReferenceMetadataRecovery>{
        self.recover_reference_current_removal(owner)
    }
    pub(crate) fn recover_reference_current_removal(&self,owner:&RouteOwnerSnapshot)->Result<crate::remote_store::direct_s3_pack_split::ReferenceMetadataRecovery>{
        self.verify_owner_snapshot(owner)?;
        let codec=self.pack_codec()?;let session=self.open_pack_session()?;
        session.resolve_reference_interrupted(codec,|action,combined,head|{
            self.verify_owner_snapshot_fields(owner)?;
            ensure!(action.restore_choice().is_none(),"reference Pack restore requires explicit pending hydration projection");
            ensure!(!combined.catalog().references().iter().any(|r|r.member.identity.logical_id==action.logical_id()&&r.class==crate::immutable_pack::reference_lifecycle::ReferenceClass::Live),"confirmed unlisted Pack logical member still live");
            let receipt=action.projection_receipt(head)?;
            let reserved=self.reserve_catalog_update(256)?;
            ensure!(reserved.prior_digest.is_some(),"reference Pack existing projection catalog absent");
            if !reserved.catalog.records.contains_key(&action.relative().to_lowercase()){
                reserved.verify_current()?;
                ensure!(reserved.catalog.reference_projection_receipt.as_deref()==Some(receipt.as_str())&&!reserved.catalog.pack_revisions.contains_key(action.logical_id())&&!reserved.catalog.records.values().any(|r|r.logical_id==action.logical_id()),"absent reference Pack row lacks exact durable projection receipt");
                return Ok(());
            }
            reserved.commit(|cat|remove_exact_reference_projection(cat,action.relative(),action.logical_id(),action.revision(),action.logical_b3(),action.prior_projection_b3(),&receipt,false))
        })
    }

    /// Existing scoped P6 owner, actual stable held source and exact prior
    /// committed record. A singleton is eligible only through this explicit
    /// reference replacement entry, never through fresh Pack grouping.
    pub(crate) fn replace_reference_current(&self,owner:&RouteOwnerSnapshot,record:&CommittedRouteRecord,held:&RouteHeldSource,
        history:&cloudsync_base::remote_history::HistoryStatus,recycle:&cloudsync_base::remote_recycle::RecycleStatus)->Result<()>{
        use crate::immutable_pack::reference_lifecycle::{packed_current_management,PackedCurrentManagement};
        self.verify_owner_snapshot(owner)?;
        ensure!(recycle.requested_strategy==self.config.policy.recycle_strategy()&&recycle.requested==self.config.policy.recycle_enabled()&&history.requested==self.config.policy.history_enabled()&&history.history_strategy==self.config.policy.history_strategy(),"reference replacement actual management status is not current durable policy");
        let mode=packed_current_management(history,recycle)?;
        if mode==PackedCurrentManagement::NativeUnlist{
            ensure!(recycle.native_presence==cloudsync_base::remote_recycle::NativeRecyclePresence::Present,"reference replacement native route unqualified");
        }
        let CommittedLayoutPointer::DataPack{logical_id,logical_revision,..}=&record.layout else{bail!("reference replacement exact prior packed row required")};
        ensure!(logical_id==&record.logical_id&&record.relative_path==held.relative&&record.canonical_path==canonical_logical_path(&held.relative)?&&path_identity_digest(&held.root)?==owner.root_identity_digest,"reference replacement actual source/owner path differs");
        held.verify()?;
        let new_bytes=held.logical_bytes();let new_b3=held.logical_hash().to_hex().to_string();
        ensure!(new_bytes>0&&new_bytes<=MAX_RECORD as u64&&new_b3!=record.logical_blake3,"reference replacement changed bounded source required");
        let phys=held.original_physical_spelling()?;
        let new_source_b3=hash_b3(format!("{phys}\0{}\0{new_bytes}\0{new_b3}",record.canonical_path).as_bytes());
        let(_,params)=self.require_key_material()?;
        let effective=self.config.policy.resolve(&self.config.binding,&record.relative_path,true,true)?;
        ensure!(effective.pack&&effective.name==NameMode::Plain&&self.config.split.resolve(&self.config.binding,&record.relative_path)?==SplitSettingV2::Off,"reference replacement policy no longer selects ordinary Pack");
        let desired=compression_to_format(effective.compress);
        let encrypted=effective.content_crypt;let key_version=encrypted.then_some(params.key_version);
        let level=wps365_sdk::transform::WriteLevels::encoder(self.config.policy.compression_level(&record.relative_path,false),format_to_v2(desired));
        let row_digest=blake3::hash(&serde_json::to_vec(record)?).to_hex().to_string();
        let codec=self.pack_codec()?;let session=self.open_pack_session()?;
        // Bound the new record and latest projection receipt before sending.
        let growth=catalog_record_bound(&record.relative_path,&record.canonical_path,&record.directory_id,logical_id,&new_source_b3,None)?.saturating_add(256);
        let reserved=self.reserve_catalog_update(growth)?;
        ensure!(reserved.prior_digest.is_some()&&reserved.catalog.records.get(&record.canonical_path)==Some(record)&&reserved.catalog.pack_revisions.get(logical_id)==Some(logical_revision),"reference replacement committed index predecessor drift");
        let update=std::cell::RefCell::new(Some(reserved));
        let source_fence=||->Result<()>{
            self.verify_owner_snapshot_fields(owner)?;update.borrow().as_ref().context("reference replacement projection already consumed")?.verify_current()?;held.verify_no_body()
        };
        let bytes=held.read_small(MAX_RECORD as u64)?;
        let mut settle=|action:&crate::remote_store::direct_s3_pack_split::ReferenceReplaceIntent,head:&Head,entry:&Entry,etag:&str|->Result<()>{
            self.verify_owner_snapshot_fields(owner)?;
            ensure!(action.selection_revision()==owner.selection_revision&&action.policy_revision()==owner.policy_revision&&action.split_revision()==owner.split_revision,"reference replacement owner revisions drift");
            let next=reference_replacement_record(action,head,entry,etag)?;let terminal=action.projection_receipt(head)?;
            update.borrow_mut().take().context("reference replacement projection already consumed")?.commit(|cat|replace_exact_reference_projection(cat,action,&next,&terminal,false))
        };
        let outcome=session.publish_reference_current_replacement(history,recycle,logical_id,*logical_revision,&record.relative_path,&record.logical_blake3,&row_digest,
            &new_source_b3,&new_b3,owner.selection_revision,owner.policy_revision,owner.split_revision,desired,encrypted,key_version,level,self.config.pack_target_bytes,&bytes,
            codec,PackFaultBoundary::None,&source_fence,&mut settle)?;
        ensure!(matches!(outcome,PackPublishOutcome::Committed(_)),"reference singleton replacement HOLD");
        Ok(())
    }

    /// Exact terminal projection only, independent of a later local edit.
    /// A previously projected next row must carry its exact matching receipt.
    pub(crate) fn recover_reference_current_replacement(&self,owner:&RouteOwnerSnapshot)->Result<crate::remote_store::direct_s3_pack_split::ReferenceMetadataRecovery>{
        self.verify_owner_snapshot(owner)?;
        let codec=self.pack_codec()?;let session=self.open_pack_session()?;
        session.resolve_reference_replacement_interrupted(codec,|action,head,entry,etag|{
            self.verify_owner_snapshot_fields(owner)?;
            ensure!(action.selection_revision()==owner.selection_revision&&action.policy_revision()==owner.policy_revision&&action.split_revision()==owner.split_revision,"reference replacement original owner revisions unavailable; HOLD");
            let next=reference_replacement_record(action,head,entry,etag)?;let receipt=action.projection_receipt(head)?;
            let growth=catalog_record_bound(&next.relative_path,&next.canonical_path,&next.directory_id,&next.logical_id,&next.source_identity_digest,None)?.saturating_add(256);
            let reserved=self.reserve_catalog_update(growth)?;
            ensure!(reserved.prior_digest.is_some(),"reference replacement existing projection catalog absent");
            if reserved.catalog.records.get(&next.canonical_path)==Some(&next){
                reserved.verify_current()?;
                ensure!(reserved.catalog.reference_projection_receipt.as_deref()==Some(receipt.as_str())&&reserved.catalog.pack_revisions.get(action.logical_id())==Some(&action.new_revision())&&reserved.catalog.records.values().filter(|r|r.logical_id==action.logical_id()).count()==1,"reference replacement already-current row lacks exact projection receipt");
                return Ok(())
            }
            reserved.commit(|cat|replace_exact_reference_projection(cat,action,&next,&receipt,false))
        })
    }

    /// Restore remote references only. Caller proves actual scoped absence
    /// (local/ordinary remote namespace as well as the packed catalog) and
    /// explicit alternate choice. The durable projection is pending hydration,
    /// not an invented local source record.
    pub(crate) fn restore_reference_group(&self,owner:&RouteOwnerSnapshot,recycle:&cloudsync_base::remote_recycle::RecycleStatus,
        logical_id:&str,revision:u64,original:&str,logical_b3:&str,group_id:&str,choice:cloudsync_base::remote_history::GroupRestoreChoice,
        target_absence:&dyn Fn(&str)->Result<String>,
    )->Result<Head>{
        use cloudsync_base::remote_history::GroupRestoreChoice;
        self.verify_owner_snapshot(owner)?;
        let target=match &choice{GroupRestoreChoice::Original=>original,GroupRestoreChoice::Alternate{relative,explicit_user_choice}=>{ensure!(*explicit_user_choice,"explicit alternate Pack restore target required");relative}};
        let key=canonical_logical_path(target)?;
        let absence=target_absence(target)?;
        ensure!(is_hex64(&absence)&&absence!="0".repeat(64),"reference restore actual target absence proof required");
        let codec=self.pack_codec()?;let session=self.open_pack_session()?;
        let reserved=self.reserve_catalog_update(4096u64.saturating_add(target.len() as u64*8))?;
        ensure!(reserved.prior_digest.is_some()&&!reserved.catalog.records.contains_key(&key)&&!reserved.catalog.pack_revisions.contains_key(logical_id)&&!reserved.catalog.records.values().any(|r|r.logical_id==logical_id),"reference Pack restore exact target or stable ID occupied");
        let update=std::cell::RefCell::new(Some(reserved));
        let fence=||->Result<()>{self.verify_owner_snapshot_fields(owner)?;update.borrow().as_ref().context("reference restore projection consumed")?.verify_current()?;ensure!(target_absence(target)?==absence,"reference restore actual target absence changed");Ok(())};
        let mut confirmed=None;
        let mut settle=|action:&crate::remote_store::direct_s3_pack_split::ReferenceUnlistIntent,head:&Head|->Result<()>{
            self.verify_owner_snapshot_fields(owner)?;
            let pending=ReferenceRestorePending::from_action(action,head)?;
            ensure!(pending.target==target&&pending.group_id==group_id&&pending.target_absence_proof==absence,"reference restore terminal action differs from target proof");
            update.borrow_mut().take().context("reference restore projection consumed")?.commit(|cat|{
                pending.require_absent(cat)?;ensure!(cat.reference_restore_pending.is_none(),"another reference restore awaits hydration");
                cat.reference_projection_receipt=Some(pending.projection_receipt.clone());cat.reference_restore_pending=Some(pending);Ok(())
            })?;
            confirmed=Some(head.clone());Ok(())
        };
        let outcome=session.publish_reference_group_restore(recycle,logical_id,revision,original,logical_b3,group_id,choice.clone(),&absence,codec,PackFaultBoundary::None,&fence,&mut settle)?;
        ensure!(matches!(outcome,PackPublishOutcome::Committed(_)),"reference group restore HOLD");
        confirmed.context("reference restore actual terminal head absent")
    }
    /// Recover only actual confirmed remote restore and its pending hydration
    /// projection. Never retry the reference move or claim local bytes exist.
    pub(crate) fn recover_reference_group_restore(&self,owner:&RouteOwnerSnapshot)->Result<crate::remote_store::direct_s3_pack_split::ReferenceMetadataRecovery>{
        self.verify_owner_snapshot(owner)?;
        let codec=self.pack_codec()?;let session=self.open_pack_session()?;
        session.resolve_reference_interrupted(codec,|action,combined,head|{
            self.verify_owner_snapshot_fields(owner)?;
            let pending=ReferenceRestorePending::from_action(action,head)?;
            let(current,_)=combined.catalog().select(action.logical_id(),action.revision(),&combined.manifest().packs)?;
            ensure!(current.class==crate::immutable_pack::reference_lifecycle::ReferenceClass::Live&&current.relative==pending.target&&current.member.identity.plain_digest==pending.logical_b3,"reference restore actual live projection differs");
            let reserved=self.reserve_catalog_update_kind(4096u64.saturating_add(pending.target.len() as u64*8),true)?;
            ensure!(reserved.prior_digest.is_some(),"reference restore existing catalog absent");
            pending.require_absent(&reserved.catalog)?;
            if let Some(actual)=reserved.catalog.reference_restore_pending.as_ref(){
                reserved.verify_current()?;
                ensure!(actual==&pending&&reserved.catalog.reference_projection_receipt.as_deref()==Some(pending.projection_receipt.as_str()),"reference restore pending projection drift");
                return Ok(())
            }
            reserved.commit(|cat|{
                cat.reference_projection_receipt=Some(pending.projection_receipt.clone());cat.reference_restore_pending=Some(pending);Ok(())
            })
        })
    }

    /// Explicit owner continuation of a confirmed remote group restore.
    /// The only downloaded bytes are the authenticated current member. The
    /// operation-specific shared ingress journal is the native publication
    /// authority; a foreign file even with matching bytes is not adopted.
    /// No active P6 intent may remain. Caller holds the actual workspace owner
    /// and verifies its live registration/selection/ordinary remote namespace.
    #[cfg(windows)]
    pub(crate) fn hydrate_reference_group_restore(&self,owner:&RouteOwnerSnapshot,root:&Path,
        owner_fence:&dyn Fn()->Result<()>,ordinary_remote_absent:&dyn Fn(&str)->Result<()>
    )->Result<CommittedRouteRecord>{
        use crate::local_ingress_journal::RawJournal;
        owner_fence()?;self.verify_owner_snapshot(owner)?;
        let root=root.canonicalize()?;
        let state=self.state_root.parent().context("reference restore workspace state absent")?;
        ensure!(hash_b3(crate::managed_local_security::identity(&root,true)?.as_bytes())==owner.root_identity_digest
            &&hash_b3(crate::managed_local_security::identity(state,true)?.as_bytes())==owner.state_identity_digest,
            "reference restore actual native workspace/state owner differs");
        ensure!(active_journal_files_present(&self.state_root)?.is_empty(),"reference restore P6 intent must settle before hydration");
        let pending=self.with_catalog_locked(|cat|cat.reference_restore_pending.clone())?.context("reference restore pending projection absent")?;
        ensure!(pending.terminal.valid()&&is_hex64(&pending.projection_receipt),"reference restore terminal receipt invalid");
        let canonical=canonical_logical_path(&pending.target)?;
        let check_pending=||->Result<()> {
            owner_fence()?;self.verify_owner_snapshot_fields(owner)?;
            ordinary_remote_absent(&pending.target)?;
            self.with_catalog_locked(|cat|->Result<()>{
                pending.require_absent(cat)?;
                ensure!(cat.reference_restore_pending.as_ref()==Some(&pending)&&cat.reference_projection_receipt.as_deref()==Some(pending.projection_receipt.as_str()),"reference restore pending terminal projection drift");
                Ok(())
            })??;Ok(())
        };
        check_pending()?;
        // Stable, operation-specific existing shared state.db scope. A new
        // attempt is possible only when this scope has never reserved ingress.
        let scope=hash_b3(&serde_json::to_vec(&("reference-restore-local-v1",&owner.root_identity_digest,&owner.state_identity_digest,
            &owner.owner_record_digest,&owner.index_epoch_digest,&owner.binding_digest,&pending.projection_receipt))?);
        let journal=RawJournal::open(state,&root,"",&scope)?;
        let codec=self.pack_codec()?;let session=self.open_pack_session()?;
        let mut final_proof=None;
        let(entry,pack_etags,cold)=session.read_restored_reference_member(&pending.terminal,&pending.logical_id,pending.revision,&pending.target,&pending.logical_b3,codec,|entry|{
            final_proof=journal.inspect_single_publication(&root,&pending.target,entry.identity.plain_len,&pending.logical_b3)?;
            Ok(final_proof.is_none())
        })?;
        let len=entry.identity.plain_len;
        if let Some(cold)=cold{
            ensure!(final_proof.is_none()&&cold.logical_id==pending.logical_id&&cold.generation==pending.terminal.manifest.generation&&cold.logical_blake3==pending.logical_b3&&cold.plaintext.len() as u64==len,"reference restore selected current data differs");
            check_pending()?;
            let stage=crate::local_ingress::LocalIngress::begin(&root,&pending.target,journal.clone())?;
            stage.publish_verified_member(&root,&pending.target,&cold.plaintext,&pending.logical_b3,||{
                check_pending()?;
                ensure!(session.observe_remote_head_readonly()?.is_some_and(|(actual,wire)|actual==pending.terminal&&wire.reference_schema==Some(2)),"reference restore terminal head changed before local publication");
                Ok(())
            })?;
            drop(cold);
            final_proof=journal.inspect_single_publication(&root,&pending.target,len,&pending.logical_b3)?;
        }
        let proof=final_proof.context("reference restore actual committed local native proof absent")?;
        ensure!(!proof.native().is_empty(),"reference restore native identity absent");
        // Match established route source-identity spelling. StableSource keeps
        // the exact held full native identity and verified content separately.
        let(vol,id)=proof.legacy_file_key().split_once(':').context("reference restore local native ID")?;
        let phys=format!("{:08x}:{:016x}",u32::from_str_radix(vol,16)?,u64::from_str_radix(id,16)?);
        let source_identity_digest=hash_b3(format!("{phys}\0{canonical}\0{len}\0{}",pending.logical_b3).as_bytes());
        let row=CommittedRouteRecord{
            relative_path:pending.target.clone(),canonical_path:canonical.clone(),directory_id:derive_directory_id(&owner.binding_digest,parent_dir_of(&canonical)),
            logical_id:pending.logical_id.clone(),source_identity_digest,logical_bytes:len,logical_blake3:pending.logical_b3.clone(),wire_bytes:entry.stored_len,
            selection_revision:owner.selection_revision,policy_revision:owner.policy_revision,split_revision:owner.split_revision,
            layout:CommittedLayoutPointer::DataPack{logical_id:pending.logical_id.clone(),logical_revision:pending.revision,generation:pending.terminal.manifest.generation,
                pack_id:entry.pack_id,offset:entry.offset,stored_len:entry.stored_len,head_etag:pending.terminal.etag.clone(),manifest_seal:pending.terminal.manifest.clone(),pack_etags,
                format:entry.identity.format,encrypted:entry.identity.encrypted,key_version:entry.identity.key_version},
        };
        check_pending()?;
        ensure!(session.observe_remote_head_readonly()?.is_some_and(|(actual,wire)|actual==pending.terminal&&wire.reference_schema==Some(2)),"reference restore terminal head changed before catalog projection");
        let growth=(serde_json::to_vec_pretty(&row)?.len() as u64).saturating_add(1024);
        let reserved=self.reserve_catalog_update_kind(growth,true)?;
        ensure!(reserved.prior_digest.is_some(),"reference restore existing catalog absent");
        proof.verify()?;
        reserved.commit(|cat|{
            pending.require_absent(cat)?;
            ensure!(cat.reference_restore_pending.as_ref()==Some(&pending)&&cat.reference_projection_receipt.as_deref()==Some(pending.projection_receipt.as_str()),"reference restore terminal projection changed");
            cat.records.insert(canonical,row.clone());cat.pack_revisions.insert(pending.logical_id.clone(),pending.revision);
            cat.reference_restore_pending=None;Ok(())
        })?;
        Ok(row)
    }

    fn open_pack_session(&self) -> Result<DirectS3DataPackSession> {
        self.ensure_qualified_once()?;
        DirectS3DataPackSession::open_prequalified(
            self.store.clone(),
            self.config.binding.clone(),
            &self.config.repo_id,
            &self.config.owner_incarnation,
            &self.config.remote_epoch,
            &self.pack_state_dir(),
        )
    }

    #[cfg(windows)]
    fn open_split_session(&self) -> Result<DirectS3SplitV4Session> {
        self.ensure_qualified_once()?;
        DirectS3SplitV4Session::open_prequalified(
            self.store.clone(),
            self.config.binding.clone(),
            &self.config.repo_id,
            &self.split_state_dir(),
        )
    }

    /// Removes packs that only long superseded generations name, or reports them.
    /// `check` has to confirm the exclusive use of the destination.
    ///
    /// OUT-04 S3 Physical Pack GC Audit (EXPLICIT HOLD):
    /// Physical deletion (`apply == true`) MUST remain held via
    /// `require_pack_gc_authority(None)?` until S3 proves ALL 5 `QualifiedPackGc`
    /// conditions in production:
    /// 1. Authenticated V2 `ReferenceManifest` head/CAS witness (current `prune`
    ///    explicitly rejects `v2_only` and only inspects V1 generations).
    /// 2. Complete closure across `live` + `history` + `trash` + `retained` +
    ///    `unknown` refs (current `direct_s3_prune.rs` uses age-based V1
    ///    heuristics and cannot prove absence of unenumerated V2 refs/external devices).
    /// 3. Explicit `UserPermanentDeleteScopeWitness` binding exact dead pack IDs,
    ///    workspace scope, owner ID, and head digest (not a bare `apply: bool`).
    /// 4. Durable `PackGcJournal` intent persisted in `state.db` before delete.
    /// 5. Exact versioned-bucket S3 `VersionId` permanent delete qualification
    ///    (rejecting delete markers and unversioned `if_match` fallback) PLUS
    ///    post-delete positive absence readback.
    pub(crate) fn prune_packs(
        &self,
        keep: std::time::Duration,
        now: std::time::SystemTime,
        apply: bool,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<PackPruneReport> {
        // Before catalog reservation/projection or any remote write.
        // S3 physical permanent GC is audited unqualified (see doc above); hold closed.
        if apply{crate::immutable_pack::require_pack_gc_authority(None)?;}
        ensure!(self.store.is_s3(), "packs can only be pruned on S3");
        ensure!(
            active_journal_files_present(&self.state_root)?.is_empty(),
            "an upload is unresolved; synchronize first, then prune"
        );
        let codec = self.pack_codec()?;
        let session = self.open_pack_session()?;
        let current = session.current_packs(codec)?;
        let mut update = self.reserve_catalog_update(0)?;
        // A record may still point to the generation that uploaded it. If the
        // head holds the same version, read it there and free the old one.
        let mut cited = BTreeSet::new();
        let mut moved = false;
        for record in update.catalog.records.values_mut() {
            let CommittedLayoutPointer::DataPack { logical_id, logical_revision, manifest_seal, .. } = &record.layout else {
                continue;
            };
            let same = current.manifest.entries.get(&format!("data:{logical_id}")).filter(|e| {
                e.identity.logical_revision == *logical_revision && e.identity.plain_digest == record.logical_blake3
            });
            let Some(entry) = same else {
                cited.insert(manifest_seal.digest.clone());
                continue;
            };
            if manifest_seal != &current.head.manifest {
                let tag = current.pack_etags.get(&entry.pack_id).context("listed pack has no ETag")?;
                record.layout = pack_pointer(entry, &current.head, tag);
                moved = true;
            }
        }
        if apply && moved {
            update.commit(|_| Ok(()))?;
        }
        session.prune(&PruneScope { current: &current, cited: &cited, keep, now }, codec, apply, check)
    }

    /// Qualified V2 S3 physical whole-pack permanent GC (`OUT-04`).
    ///
    /// Unlike legacy V1 `prune_packs(..., apply=true)` (which stays `PACK_GC_HOLD`),
    /// this entry point routes exclusively through the shared `QualifiedPackGc` +
    /// `PackGcJournal` + `S3VersionedPhysicalPackGcAdapter` pipeline:
    /// - Refuses while any active upload/split journal exists.
    /// - Requires authenticated V2 `ReferenceManifest` head + complete closure +
    ///   explicit `UserPermanentDeleteScopeWitness` + durable `state.db` intent +
    ///   versioned S3 exact-`VersionId` permanent delete + positive absence readback.
    pub(crate) fn execute_qualified_s3_pack_gc(
        &self,
        workspace_scope: [u8; 32],
        owner_id: [u8; 32],
        reference_manifest: &crate::immutable_pack::reference_lifecycle::ReferenceManifest,
        all_packs: &BTreeMap<String, crate::immutable_pack::PackInfo>,
        pinned_manifests: &[crate::immutable_pack::Manifest],
        pins_complete: bool,
        unknown_exact_pack_ids: Option<&BTreeSet<String>>,
        unknown_head_present: bool,
        intent_id: &str,
        user_confirmation: &crate::immutable_pack::UserPermanentDeleteScopeWitness,
    ) -> Result<crate::immutable_pack::reference_lifecycle::PackGcReceipt> {
        ensure!(self.store.is_s3(), "qualified S3 pack GC requires S3 store");
        ensure!(
            active_journal_files_present(&self.state_root)?.is_empty(),
            "{}: an upload is unresolved; synchronize first before pack GC",
            crate::immutable_pack::PACK_GC_HOLD
        );
        let Store::Remote { op, runtime, .. } = &self.store else {
            bail!("S3 Remote Store required");
        };
        let codec = self.pack_codec()?;
        let session = self.open_pack_session()?;
        let scope = crate::remote_store::s3_data_pack_scope::Scope {
            repo_id: self.config.repo_id.clone(),
            binding_id: pack_binding(&self.config.binding)?,
            owner_incarnation: self.config.owner_incarnation.clone(),
            remote_epoch: self.config.remote_epoch.clone(),
            operator_name: op.info().name().to_owned(),
            operator_root: op.info().root().to_owned(),
            head: None,
        };
        let mut journal = crate::immutable_pack::reference_lifecycle::PackGcJournal::open(
            cloudsync_workspace_state::open(&self.state_root)?,
            workspace_scope,
            owner_id,
        )?;
        let obs = crate::remote_store::s3_qualified_pack_gc::S3QualifiedPackGcObservation {
            workspace_scope,
            owner_id,
            reference_manifest,
            all_packs,
            pinned_manifests,
            pins_complete,
            unknown_exact_pack_ids,
            unknown_head_present,
            intent_id,
            user_confirmation,
        };
        let (receipt, _adapter) =
            crate::remote_store::s3_qualified_pack_gc::execute_s3_qualified_pack_gc(
                &session,
                op.clone(),
                runtime.clone(),
                scope,
                &mut journal,
                &obs,
                codec,
            )?;
        Ok(receipt)
    }
}

fn active_journal_files_present(state_root:&Path)->Result<Vec<&'static str>>{
    let mut active=Vec::new();
    let leaves=&["pack-session/s3-data-pack-journal/active-intent.json",
        #[cfg(windows)] "split-session/s3-data-split-journal/active-split-intent.json"];
    for &leaf in leaves{
        match fs::symlink_metadata(state_root.join(leaf)){
            Ok(_)=>active.push(leaf),
            Err(e)if e.kind()==std::io::ErrorKind::NotFound=>{},
            Err(e)=>return Err(e.into()),
        }
    }
    Ok(active)
}

fn publish_pack_output(
    output_path: &Path,
    write: impl FnOnce(&mut File) -> std::io::Result<()>,
) -> Result<()> {
    let parent = output_path.parent().filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut stage = tempfile::NamedTempFile::new_in(parent)?;
    write(stage.as_file_mut())?;
    stage.as_file().sync_all()?;
    stage.persist(output_path).map_err(|e| e.error)?;
    Ok(())
}

impl P6SessionCatalogAdapter{
    /// Shared actual readonly scope proof for both summary and bounded
    /// pages. Single authenticated selected census + exact live catalog
    /// comparison, no payload and no creation/repair/remote mutation.
    fn with_reference_view<T>(&self,config:&DirectS3RouteConfig,selection:&crate::allow_roots::Selection,actual_owner_scope:&str,
        read:impl FnOnce(&crate::immutable_pack::reference_readonly::ScopedReferenceView<'_>,&Head)->Result<T>)->Result<T>{
        self.with_reference_view_page(config,selection,actual_owner_scope,None,read)
    }
    fn with_reference_view_page<T>(&self,config:&DirectS3RouteConfig,selection:&crate::allow_roots::Selection,actual_owner_scope:&str,
        page_hint:Option<(&crate::immutable_pack::reference_readonly::ReferencePageQuery,Option<&str>)>,
        read:impl FnOnce(&crate::immutable_pack::reference_readonly::ScopedReferenceView<'_>,&Head)->Result<T>)->Result<T>{
        ensure!(config==&self.config&&config.enabled&&self.store.is_s3(),"reference observation actual route differs");
        // Existing actual catalog; never construct a default empty catalog
        // merely because the local file cannot be read.
        let path=self.catalog_path();
        #[cfg(windows)] {crate::managed_local_security::ordinary(&path,false)?;}
        let raw=read_bounded_json_bytes(&path)?;
        let cat:PersistedAdapterCatalog=serde_json::from_slice(&raw)?;
        ensure!(cat.schema==ROUTE_CATALOG_SCHEMA&&cat.binding_digest==pack_binding(&config.binding)?&&cat.repo_id==config.repo_id,"reference observer local catalog differs");
        let codec=self.pack_codec()?;
        let session=DirectS3DataPackSession::open_reference_observer(self.store.clone(),config.binding.clone(),&config.repo_id,&config.owner_incarnation,&config.remote_epoch,&self.pack_state_dir())?;
        session.with_settled_reference_inventory(codec,|head,combined|{
        let scope=hash_b3(&serde_json::to_vec(&("CS/Pack/actual-readonly-route/v1",actual_owner_scope,
            &config.binding,&config.destination_digest,&config.repo_id,&config.owner_incarnation,&config.remote_epoch,
            config.expected_selection_revision,config.expected_policy_revision,config.expected_split_revision))?);
        let mut live=0usize;
        let view=crate::immutable_pack::reference_readonly::ScopedReferenceView::with_live_guard_page(&head,&combined,selection,&scope,page_hint,|r|{
            let id=&r.member.identity.logical_id;
                let key=canonical_logical_path(&r.relative)?;
                let row=cat.records.get(&key).context("reference observer actual live row not projected")?;
                let CommittedLayoutPointer::DataPack{logical_id,logical_revision,pack_id,offset,stored_len,..}=&row.layout else{bail!("reference observer actual row is different layout")};
                ensure!(row.logical_id==*id&&row.relative_path==r.relative&&logical_id==id&&*logical_revision==r.member.identity.logical_revision&&row.logical_blake3==r.member.identity.plain_digest&&row.logical_bytes==r.member.identity.plain_len
                    &&pack_id==&r.member.pack_id&&*offset==r.member.offset&&*stored_len==r.member.stored_len&&cat.pack_revisions.get(id)==Some(logical_revision),
                    "reference observer actual live projection mismatch");
            live+=1;Ok(())
        })?;
        ensure!(live==cat.records.values().filter(|r|matches!(&r.layout,CommittedLayoutPointer::DataPack{..})).count()&&live==cat.pack_revisions.len(),"reference observer local live projection incomplete");
        let result=read(&view,&head)?;
        ensure!(read_bounded_json_bytes(&path)?==raw,"reference observer local catalog changed");
        Ok(result)
        })
    }
}
impl DirectS3DurableCatalogAdapter for P6SessionCatalogAdapter {
    fn observe_reference_inventory(&self,config:&DirectS3RouteConfig,selection:&crate::allow_roots::Selection)->Result<Option<ReferenceInventoryObservation>>{
        // Summary has no exported token. Actual route identity is already
        // verified by the shared view; page tokens additionally bind the
        // actual current registered owner/IPC policy generations.
        let scope=hash_b3(&serde_json::to_vec(&("CS/Pack/readonly-summary", &config.repo_id,&config.owner_incarnation))?);
        self.with_reference_view(config,selection,&scope,|view,head|{
            let(history,groups,members)=view.counts();
            Ok(Some(ReferenceInventoryObservation{head_generation:head.manifest.generation,head_pointer_digest:head.pointer_digest.clone(),
                selected_history_versions:history,selected_trash_groups:groups,selected_trash_members:members,complete_for_selected_scope:true}))
        })
    }
    fn observe_reference_page(&self,config:&DirectS3RouteConfig,selection:&crate::allow_roots::Selection,actual_owner_scope:&str,
        query:&crate::immutable_pack::reference_readonly::ReferencePageQuery,cursor:Option<&str>,limit:u16
    )->Result<Option<crate::immutable_pack::reference_readonly::ReferenceMetadataPage>>{
        ensure!(is_hex64(actual_owner_scope)&&actual_owner_scope!="0".repeat(64),"actual reference page owner scope required");
        query.validate()?;
        self.with_reference_view_page(config,selection,actual_owner_scope,Some((query,cursor)),|view,_|Ok(Some(view.page(query,cursor,limit)?)))
    }

    #[cfg(windows)]
    fn checksum_projection_readiness(&self,config:&DirectS3RouteConfig)->Result<[u8;32]>{
        use crate::managed_local_security as security;
        use std::os::windows::fs::MetadataExt;
        ensure!(self.store.is_s3()&&self.config==*config&&config.enabled,"actual P6 route/config differs");
        let root=self.state_root.canonicalize()?;
        ensure!(root==self.state_root&&security::ordinary(&root,true)?.file_attributes()&0x400==0,"P6 actual state root not ordinary");
        let root_id=crate::model::ordinary_directory_full_identity(&root)?;
        // Existing journals: any file/type/error or unsafe ancestor is HOLD.
        // Missing only at a verified ordinary parent is positive absence.
        let require_absent=|relative:&str|->Result<()>{
            let mut path=root.clone();let mut pieces=relative.split('/').peekable();
            while let Some(piece)=pieces.next(){
                path.push(piece);
                match fs::symlink_metadata(&path){
                    Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(()),
                    Err(e)=>return Err(e.into()),
                    Ok(m)=>{
                        ensure!(pieces.peek().is_some(),"actual P6 operation journal exists; HOLD");
                        ensure!(m.is_dir()&&!m.file_type().is_symlink()&&m.file_attributes()&0x400==0&&path.canonicalize()?==path,"P6 journal parent is unsafe");
                    }
                }
            }bail!("invalid P6 journal path")
        };
        require_absent("pack-session/s3-data-pack-journal/active-intent.json")?;
        require_absent("split-session/s3-data-split-journal/active-split-intent.json")?;
        let path=self.catalog_path();
        let before=fs::symlink_metadata(&path)?;
        ensure!(before.is_file()&&!before.file_type().is_symlink()&&before.file_attributes()&0x400==0&&before.len()>0&&before.len()<=MAX_JSON_FILE_BYTES,"actual existing P6 catalog unavailable");
        // Reuse the actual short metadata lease; no user payload lock.
        let mut file=security::open_preview_metadata_read(&root,&path)?;
        let id=security::full_file_identity_handle(file.file())?;
        let mut raw=Vec::new();file.file().take(MAX_JSON_FILE_BYTES+1).read_to_end(&mut raw)?;
        let after=file.file().metadata()?;file.verify()?;
        ensure!(raw.len()as u64==before.len()&&after.len()==before.len()&&after.modified()?==before.modified()?
            &&security::full_file_identity_handle(file.file())?==id,
            "actual P6 catalog changed during readiness observation");
        let cat:PersistedAdapterCatalog=serde_json::from_slice(&raw)?;
        ensure!(cat.schema==ROUTE_CATALOG_SCHEMA&&cat.binding_digest==pack_binding(&config.binding)?&&cat.repo_id==config.repo_id
            &&cat.reference_restore_pending.is_none(),"P6 catalog owner or retained operation differs");
        require_absent("pack-session/s3-data-pack-journal/active-intent.json")?;
        require_absent("split-session/s3-data-split-journal/active-split-intent.json")?;
        ensure!(crate::model::ordinary_directory_full_identity(&root)?==root_id,"P6 state root changed");
        let mut h=blake3::Hasher::new_derive_key("CS/P6/checksum-reprojection-readiness/v1");
        for value in [root_id.as_bytes(),id.as_bytes(),blake3::hash(&raw).as_bytes(),config.repo_id.as_bytes()]{
            h.update(&(value.len()as u64).to_le_bytes());h.update(value);
        }Ok(*h.finalize().as_bytes())
    }

    fn verify_owner_snapshot(&self, owner: &RouteOwnerSnapshot) -> Result<()> {
        self.verify_owner_snapshot_fields(owner)?;
        self.with_catalog_locked(|_| ())?;
        Ok(())
    }

    fn inspect_unresolved_hold(&self) -> Result<Option<String>> {
        let active_journals = active_journal_files_present(&self.state_root)?;
        if active_journals.is_empty() {
            return Ok(None);
        }
        if !self.store.is_s3() {
            return Ok(Some(format!(
                "unresolved local Direct S3 journal ({}) present on non-S3 store",
                active_journals.join(", ")
            )));
        }
        let pack_intent = self
            .pack_state_dir()
            .join("s3-data-pack-journal")
            .join("active-intent.json");
        if pack_intent.exists() {
            let codec = self.pack_codec()?;
            let session = self.open_pack_session()?;
            let status = session.reopen_inspect_and_confirm(codec)?;
            if !matches!(status, PackReopenStatus::CleanIdle { .. }) {
                return Ok(Some(session.hold_text(&status)?));
            }
        }
        #[cfg(windows)]
        {
            let split_intent = self
                .split_state_dir()
                .join("s3-data-split-journal")
                .join("active-split-intent.json");
            if split_intent.exists() {
                let session = self.open_split_session()?;
                let status = session.reopen_split_inspect()?;
                if !matches!(status, SplitReopenStatus::CleanIdle { .. }) {
                    return Ok(Some(session.hold_text(&status)?));
                }
            }
        }
        Ok(None)
    }

    fn recover_interrupted(&self) -> Result<Option<String>> {
        *self.recovered.lock().unwrap() = None;
        if self.store.is_s3()
            && self.pack_state_dir().join("s3-data-pack-journal").join("active-intent.json").exists()
        {
            let session = self.open_pack_session()?;
            let outcome = session.resolve_interrupted(self.pack_codec()?, |current| {
                // The next publication must continue from the remote revisions.
                self.reserve_catalog_update(0)?.commit(|cat| {
                    cat.forget_packed(|id| !current.manifest.entries.contains_key(&format!("data:{id}")));
                    cat.pack_revisions = current.manifest.entries.values()
                        .map(|e| (e.identity.logical_id.clone(), e.identity.logical_revision))
                        .collect();
                    Ok(())
                })
            })?;
            if let InterruptedPack::Superseded(current) = outcome {
                *self.recovered.lock().unwrap() = Some(current);
            }
        }
        #[cfg(windows)]
        if self.store.is_s3()
            && self.split_state_dir().join("s3-data-split-journal").join("active-split-intent.json").exists()
        {
            self.open_split_session()?.resolve_interrupted()?;
        }
        self.inspect_unresolved_hold()
    }

    fn adopt_recovered(
        &self,
        owner: &RouteOwnerSnapshot,
        members: &[PreparedPackMember],
    ) -> Result<Vec<CommittedRouteRecord>> {
        let Some(current) = self.recovered.lock().unwrap().take() else { return Ok(Vec::new()) };
        let mut growth = 0u64;
        let mut records = Vec::new();
        for m in members {
            let Some(e) = current.manifest.entries.get(&format!("data:{}", m.logical_id)) else { continue };
            if e.identity.plain_digest == m.logical_blake3
                && e.identity.plain_len == m.logical_bytes
                && e.identity.directory_id == m.directory_id
                && e.identity.policy_revision == m.policy_revision
            {
                growth = growth.saturating_add(catalog_record_bound(
                    &m.relative_path, &m.canonical_path, &m.directory_id, &m.logical_id,
                    &m.source_identity_digest, None,
                )?);
                let tag = current.pack_etags.get(&e.pack_id).context("recovered pack has no ETag")?;
                records.push(pack_record(owner, m, e, &current.head, tag));
            }
        }
        if !records.is_empty() {
            self.reserve_catalog_update(growth)?.commit(|cat| {
                for r in &records {
                    cat.records.insert(r.canonical_path.clone(), r.clone());
                }
                Ok(())
            })?;
        }
        Ok(records)
    }

    fn lookup_committed(&self, canonical_path: &str) -> Result<Option<CommittedRouteRecord>> {
        self.with_catalog_locked(|cat| cat.records.get(canonical_path).cloned())
    }

    fn list_committed(&self) -> Result<Vec<CommittedRouteRecord>> {
        self.with_catalog_locked(|cat| cat.records.values().cloned().collect())
    }

    fn next_pack_logical_revision(&self, logical_id: &str) -> Result<u64> {
        let cur = self.with_catalog_locked(|cat| {
            cat.pack_revisions.get(logical_id).copied().unwrap_or(0)
        })?;
        cur.checked_add(1).context("pack logical_revision overflow")
    }

    fn publish_pack_group(
        &self,
        owner: &RouteOwnerSnapshot,
        group: &PreparedPackGroup,
    ) -> Result<PackGroupCommitOutcome> {
        crate::immutable_pack::require_legacy_pack_mutation(&self.config.policy)?;
        self.verify_owner_snapshot(owner)?;
        ensure!(
            group.members.len() >= 2,
            "refusing to publish Pack group with fewer than 2 peers"
        );
        let codec = self.pack_codec()?;
        let session = self.open_pack_session()?;

        let mut growth = 0u64;
        let mut inputs = Vec::with_capacity(group.members.len());
        for m in &group.members {
            let bytes=m.held_source.read_small(MAX_RECORD as u64)?;
            ensure!(
                bytes.len() as u64 == m.logical_bytes
                    && hash_b3(&bytes) == m.logical_blake3,
                "held source drifted before Pack publication: {}",
                m.relative_path
            );
            growth = growth.saturating_add(catalog_record_bound(
                &m.relative_path, &m.canonical_path, &m.directory_id, &m.logical_id,
                &m.source_identity_digest, None,
            )?);
            inputs.push(LogicalPackInput {
                relative_path: m.relative_path.clone(),
                directory_id: m.directory_id.clone(),
                parent_id: m.parent_id.clone(),
                logical_id: m.logical_id.clone(),
                logical_revision: m.logical_revision,
                policy_revision: m.policy_revision,
                bytes,
            });
        }

        let update = self.reserve_catalog_update(growth)?;
        let source_fence=||->Result<()>{
            self.verify_owner_snapshot_fields(owner)?;
            update.verify_current()?;
            for member in &group.members{member.held_source.verify_no_body()?;}
            Ok(())
        };
        let (outcome, entries) = session.publish_directory_batch_with_entries_fenced(
            &inputs,
            group.desired_format,
            group.encrypted,
            group.key_version,
            group.pack_target_bytes,
            codec,
            PackFaultBoundary::None,
            Some(&self.config.policy),
            Some(&source_fence),
        )?;

        match outcome {
            PackPublishOutcome::SingletonPendingHold {
                held_singleton_paths,
            } => Ok(PackGroupCommitOutcome::SingletonPendingHold {
                held_singleton_paths,
            }),
            PackPublishOutcome::ConflictHold {
                proposal_id,
                attempted_generation,
                http_status,
            } => Ok(PackGroupCommitOutcome::ConflictHold {
                proposal_id,
                http_status,
                reason: format!(
                    "Data Pack generation {attempted_generation} CAS conflict (HTTP {http_status})"
                ),
            }),
            PackPublishOutcome::InterruptedHold {
                proposal_id,
                boundary,
                reason,
            } => Ok(PackGroupCommitOutcome::InterruptedHold {
                proposal_id,
                boundary,
                reason,
            }),
            PackPublishOutcome::Committed(receipt) => {
                let held_set: BTreeSet<String> = receipt
                    .held_singleton_paths
                    .iter()
                    .map(|p| p.to_lowercase())
                    .collect();
                let mut committed = Vec::new();
                update.commit(|cat| {
                    for m in &group.members {
                        if held_set.contains(&m.canonical_path) {
                            continue;
                        }
                        let entry = entries
                            .get(&format!("data:{}", m.logical_id))
                            .with_context(|| {
                                format!(
                                    "committed Data Pack manifest missing logical_id {}",
                                    m.logical_id
                                )
                            })?;
                        let tag = receipt.pack_etags.get(&entry.pack_id)
                            .context("committed Data Pack missing selected pack ETag")?;
                        let record = pack_record(owner, m, entry, &receipt.head, tag);
                        cat.pack_revisions
                            .insert(m.logical_id.clone(), m.logical_revision);
                        cat.records.insert(m.canonical_path.clone(), record.clone());
                        committed.push(record);
                    }
                    Ok(())
                })?;
                Ok(PackGroupCommitOutcome::Committed {
                    generation: receipt.generation,
                    pack_count: receipt.pack_count,
                    head_etag: receipt.head.etag,
                    records: committed,
                    held_singleton_paths: receipt.held_singleton_paths,
                })
            }
        }
    }

    fn drop_pack_records(
        &self,
        owner: &RouteOwnerSnapshot,
        records: &[CommittedRouteRecord],
        still_missing: &dyn Fn() -> Result<()>,
    ) -> Result<BTreeSet<String>> {
        let wanted: BTreeMap<String, (u64, String)> = records
            .iter()
            .filter_map(|r| match &r.layout {
                CommittedLayoutPointer::DataPack { logical_id, logical_revision, .. } => {
                    Some((logical_id.clone(), (*logical_revision, r.logical_blake3.clone())))
                }
                CommittedLayoutPointer::DataSplitV4 { .. } => None,
            })
            .collect();
        if wanted.is_empty() {
            return Ok(BTreeSet::new());
        }
        // Before reserving local projection or unlisting remote members.
        crate::immutable_pack::require_legacy_pack_mutation(&self.config.policy)?;
        self.verify_owner_snapshot(owner)?;
        let codec = self.pack_codec()?;
        let session = self.open_pack_session()?;
        let update = std::cell::RefCell::new(Some(self.reserve_catalog_update(0)?));
        let fence = || -> Result<()> {
            self.verify_owner_snapshot_fields(owner)?;
            update.borrow().as_ref().context("catalog update already used")?.verify_current()?;
            still_missing()
        };
        let mut dropped = BTreeSet::new();
        let outcome = session.drop_records(&wanted, &self.config.policy, codec, PackFaultBoundary::None, &fence, &mut |gone| {
            dropped = gone.clone();
            let update = update.borrow_mut().take().context("catalog update already used")?;
            update.commit(|cat| {
                cat.forget_packed(|id| gone.contains(id));
                Ok(())
            })
        })?;
        match outcome {
            None | Some(PackPublishOutcome::Committed(_)) => Ok(dropped),
            Some(held) => bail!("Direct S3 Pack/Split route HOLD while removing deleted files: {held:?}"),
        }
    }

    fn publish_split_file(
        &self,
        owner: &RouteOwnerSnapshot,
        file: &PreparedSplitCandidate,
    ) -> Result<SplitFileCommitOutcome> {
        self.verify_owner_snapshot(owner)?;
        #[cfg(not(windows))]
        {
            let _ = file;
            bail!("Direct S3 Split V4 streaming execution requires Windows x64")
        }
        #[cfg(windows)]
        {
            let (master, params) = self.require_key_material()?;
            let manifest_codec = LargeChunkManifestCodecV4::new(
                master,
                params,
                &self.config.binding,
                &self.config.repo_id,
            )?;
            let split_key_holder = if file.encrypted {
                let (crypt, domain) = derive_split_content_crypt(
                    master,
                    params,
                    &owner.binding_digest,
                    &self.config.repo_id,
                )?;
                Some((crypt, domain))
            } else {
                None
            };
            let content_key=split_key_holder.as_ref().map(|(crypt,_)|ContentKeyMaterial::new(params.key_version,crypt)).transpose()?;
            let transform = CombinedTransformSpec::combined(
                format_to_v2(file.format),
                transform::WriteLevels::encoder(self.config.policy.compression_level(&file.relative_path,false), format_to_v2(file.format)),
                file.encrypted,
                file.key_version,
            );
            let split_mode = match file.split_setting {
                SplitSettingV2::Configured {
                    format,
                    threshold_bytes,
                    part_bytes,
                } => {
                    let ext_fmt = ExternalChunkFormat::for_cloudsync(format,self.config.split.checksum_compatibility());
                    LargeSplitMode::Explicit(LargeSplitConfig {
                        format: ext_fmt,
                        threshold_bytes,
                        part_bytes,
                    })
                }
                SplitSettingV2::Off => {
                    bail!("refusing to publish Split V4 when split setting is Off")
                }
            };
            let limits = file.limits.to_large_scale_limits()?;
            let session = self.open_split_session()?;
            let update = self.reserve_catalog_update(catalog_record_bound(
                &file.relative_path, &file.canonical_path, &file.directory_id, &file.logical_id,
                &file.source_identity_digest, Some(&file.logical_name),
            )?)?;
            let held=file.held_source.clone();let open=held.clone();let guard=held.clone();
            let expected=transform::ExpectedLogical{len:file.logical_bytes,
                blake3:*blake3::Hash::from_hex(&file.logical_blake3)?.as_bytes()};
            let prepared=crate::large_file_streaming_chunk::prepare_remote_split_v4(
                &file.logical_name,expected,transform,content_key.as_ref(),&split_mode,limits,
                &self.config.binding,&self.config.repo_id,&manifest_codec,
                move||open.open_reader(),move||guard.verify())?;
            ensure!(prepared.manifest().data_group.wire_bytes==file.wire_bytes,
                "actual prepared Split wire extent differs from route measurement");
            let check=||->Result<()>{self.verify_owner_snapshot_fields(owner)?;update.verify_current()?;held.verify_no_body()};
            let outcome=match session.publish_remote_split_v4(&prepared,limits,&manifest_codec,SplitFaultBoundary::None,&check){
                Ok(outcome)=>outcome,
                // The owner and the source are still the same, and the head
                // request was never sent or was refused: only this file failed.
                Err(e) if check().is_ok()&&matches!(session.resolve_interrupted(),Ok(None))=>
                    return Ok(SplitFileCommitOutcome::Failed{reason:format!("{e:#}")}),
                Err(e)=>return Err(e),
            };

            match outcome {
                SplitPublishOutcome::ConflictHold {
                    proposal_id,
                    attempted_generation,
                    http_status,
                } => Ok(SplitFileCommitOutcome::ConflictHold {
                    proposal_id,
                    http_status,
                    reason: format!(
                        "Split V4 generation {attempted_generation} CAS conflict (HTTP {http_status})"
                    ),
                }),
                SplitPublishOutcome::InterruptedHold {
                    proposal_id,
                    boundary,
                    reason,
                } => Ok(SplitFileCommitOutcome::InterruptedHold {
                    proposal_id,
                    boundary,
                    reason,
                }),
                SplitPublishOutcome::Committed(receipt) => {
                    ensure!(
                        receipt.logical_bytes == file.logical_bytes
                            && receipt.logical_blake3 == file.logical_blake3,
                        "Split V4 committed digest differed from held source: {}",
                        file.relative_path
                    );
                    let record = CommittedRouteRecord {
                        relative_path: file.relative_path.clone(),
                        canonical_path: file.canonical_path.clone(),
                        directory_id: file.directory_id.clone(),
                        logical_id: file.logical_id.clone(),
                        source_identity_digest: file.source_identity_digest.clone(),
                        logical_bytes: receipt.logical_bytes,
                        logical_blake3: receipt.logical_blake3,
                        wire_bytes: receipt.wire_bytes,
                        selection_revision: owner.selection_revision,
                        policy_revision: owner.policy_revision,
                        split_revision: owner.split_revision,
                        layout: CommittedLayoutPointer::DataSplitV4 {
                            logical_id: file.logical_id.clone(),
                            logical_name: receipt.logical_name,
                            generation: receipt.generation,
                            proposal_id: receipt.proposal_id,
                            data_parts_count: receipt.data_parts_count,
                            sidecar_present: receipt.sidecar_present,
                            head_etag: receipt.head_etag,
                            envelope_seal: receipt.envelope_seal,
                            format: file.format,
                            encrypted: file.encrypted,
                            key_version: file.key_version,
                        },
                    };
                    update.commit(|cat| {
                        cat.records
                            .insert(file.canonical_path.clone(), record.clone());
                        Ok(())
                    })?;
                    Ok(SplitFileCommitOutcome::Committed { record })
                }
            }
        }
    }

    fn record_runtime_status(&self, status: &DirectS3RouteRuntimeStatus) -> Result<()> {
        let _guard = self.catalog_cache.lock().map_err(|_| anyhow::anyhow!("direct s3 catalog cache lock poisoned"))?;
        write_json_atomic_replace(&self.status_path(), status)?;
        Ok(())
    }

    fn load_runtime_status(&self) -> Result<Option<DirectS3RouteRuntimeStatus>> {
        let _guard = self.catalog_cache.lock().map_err(|_| anyhow::anyhow!("direct s3 catalog cache lock poisoned"))?;
        let p = self.status_path();
        if !p.exists() {
            return Ok(None);
        }
        let status: DirectS3RouteRuntimeStatus = read_json_bounded(&p)?;
        ensure!(
            status.schema == ROUTE_STATUS_SCHEMA,
            "unsupported Direct S3 route status schema {}",
            status.schema
        );
        Ok(Some(status))
    }

    fn cold_read_committed(
        &self,
        record: &CommittedRouteRecord,
        output_path: &Path,
    ) -> Result<ColdReadVerificationReceipt> {
        if let Some(parent) = output_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        match &record.layout {
            CommittedLayoutPointer::DataPack {
                logical_id,
                generation,
                manifest_seal,
                pack_etags,
                ..
            } => {
                let codec = self.pack_codec()?;
                let session = self.open_pack_session()?;
                let cold = session.cold_read_historical_record(
                    manifest_seal,
                    pack_etags,
                    logical_id,
                    codec,
                )?;
                let got_b3 = cold.logical_blake3;
                ensure!(
                    cold.plaintext.len() as u64 == record.logical_bytes
                        && got_b3 == record.logical_blake3,
                    "Data Pack cold-read digest mismatch for {}",
                    record.relative_path
                );
                publish_pack_output(output_path, |f| f.write_all(&cold.plaintext))?;
                Ok(ColdReadVerificationReceipt {
                    relative_path: record.relative_path.clone(),
                    layout: "data_pack".into(),
                    generation: *generation,
                    logical_bytes: record.logical_bytes,
                    logical_blake3: got_b3,
                    range_206_count: 1,
                    output_path: output_path.to_string_lossy().into_owned(),
                })
            }
            CommittedLayoutPointer::DataSplitV4 {
                generation,
                envelope_seal,
                encrypted,
                ..
            } => {
                #[cfg(not(windows))]
                {
                    let _ = (generation, envelope_seal, encrypted);
                    bail!("Direct S3 Split V4 cold read requires Windows x64")
                }
                #[cfg(windows)]
                {
                    let (master, params) = self.require_key_material()?;
                    let binding_digest = pack_binding(&self.config.binding)?;
                    let manifest_codec = LargeChunkManifestCodecV4::new(
                        master,
                        params,
                        &self.config.binding,
                        &self.config.repo_id,
                    )?;
                    let split_key_holder = if *encrypted {
                        let (crypt, domain) = derive_split_content_crypt(
                            master,
                            params,
                            &binding_digest,
                            &self.config.repo_id,
                        )?;
                        Some((crypt, domain))
                    } else {
                        None
                    };
                    let content_key=split_key_holder.as_ref().map(|(crypt,_)|ContentKeyMaterial::new(params.key_version,crypt)).transpose()?;
                    let limits = self.config.limits.to_large_scale_limits()?;
                    let session = self.open_split_session()?;
                    let (import_receipt, range_receipts) = session.cold_read_split_v4_to_path(
                        Some(envelope_seal),
                        content_key.as_ref(),
                        &manifest_codec,
                        output_path,
                        limits,
                    )?;
                    ensure!(
                        import_receipt.logical_bytes == record.logical_bytes
                            && import_receipt.logical_blake3 == record.logical_blake3,
                        "Split V4 cold-read digest mismatch for {}",
                        record.relative_path
                    );
                    Ok(ColdReadVerificationReceipt {
                        relative_path: record.relative_path.clone(),
                        layout: "data_split_v4".into(),
                        generation: *generation,
                        logical_bytes: import_receipt.logical_bytes,
                        logical_blake3: import_receipt.logical_blake3,
                        range_206_count: range_receipts.len(),
                        output_path: output_path.to_string_lossy().into_owned(),
                    })
                }
            }
        }
    }
}

// ============================================================================
// Held Local Source & Post-Transform Wire Measurement
// ============================================================================

/// Exact in-root source capability retained through dispatch. This is not a
/// staged copy and never denies concurrent external reads/writes/deletes.
/// The remote publisher must compare the actual consumed B3 with logical_b3
/// and use verify() before committing the remote authenticated head.
#[derive(Debug)]
pub struct RouteHeldSource{
    root:PathBuf,
    relative:String,
    source:crate::upload_source::StableUploadSource,
    logical_b3:blake3::Hash,
}
impl RouteHeldSource{
    fn scope(root:&Path,relative:&str)->Result<PathBuf>{
        canonical_logical_path(relative)?;
        let root=fs::canonicalize(root)?;
        let mut path=root.clone();
        let parts=relative.split('/').collect::<Vec<_>>();
        for part in &parts[..parts.len()-1]{
            path.push(part);
            let m=fs::symlink_metadata(&path)?;
            ensure!(m.is_dir()&&!m.file_type().is_symlink(),"route source ancestor not ordinary");
            #[cfg(windows)]{
                use std::os::windows::fs::MetadataExt;
                ensure!(m.file_attributes()&0x400==0,"route source ancestor reparse point");
            }
        }
        path.push(parts[parts.len()-1]);
        ensure!(fs::canonicalize(&path)?==path,"route source escaped or changed lexical scope");
        Ok(path)
    }
    fn open(root:&Path,relative:&str,max:u64)->Result<Self>{
        let root=fs::canonicalize(root)?;
        let path=Self::scope(&root,relative)?;
        let source=crate::upload_source::StableUploadSource::open(&path)?;
        ensure!(source.len()<=max,"local source exceeds max_logical_bytes");
        let mut reader=source.open_reader()?;
        let mut hasher=blake3::Hasher::new();
        let mut buf=vec![0u8;STREAM_IO_BUF];
        let mut n=0u64;
        loop{
            let got=reader.read(&mut buf)?;
            if got==0{break;}
            #[cfg(all(test,unix))]
            if n==0{if let Some(hook)=tests::AFTER_FIRST_READ.take(){hook();}}
            n=n.checked_add(got as u64).context("source size overflow")?;
            ensure!(n<=source.len(),"source grew during route observation");
            hasher.update(&buf[..got]);
        }
        ensure!(n==source.len(),"source size changed during route observation");
        source.verify_unchanged().context("source drifted during observation")?;
        let out=Self{root,relative:relative.to_owned(),source,logical_b3:hasher.finalize()};
        out.verify()?;Ok(out)
    }
    pub fn verify(&self)->Result<()>{
        ensure!(Self::scope(&self.root,&self.relative)?==self.source.path(),"source scope changed");
        self.source.verify_unchanged().context("source drifted during observation")?;
        Ok(())
    }
    pub fn open_reader(&self)->Result<File>{self.verify()?;Ok(self.source.open_reader()?)}
    pub fn logical_bytes(&self)->u64{self.source.len()}
    pub fn logical_hash(&self)->blake3::Hash{self.logical_b3}
    pub fn verify_no_body(&self)->Result<()>{
        self.verify()?;
        self.source.verify_no_body_content(crate::upload_source::ContentDigest{
            bytes:self.source.len(),blake3:*self.logical_b3.as_bytes()})?;
        Ok(())
    }
    fn read_small(&self,max:u64)->Result<Vec<u8>>{
        ensure!(self.source.len()<=max,"bounded small route source exceeded");
        let mut bytes=Vec::new();
        self.open_reader()?.take(max.saturating_add(1)).read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64==self.source.len()&&blake3::hash(&bytes)==self.logical_b3,
            "actual route source body changed");
        self.verify()?;Ok(bytes)
    }
    fn original_physical_spelling(&self)->Result<String>{
        // Preserve the established source_identity_digest spelling; native
        // strong identity checks are handled by StableUploadSource.
        #[cfg(windows)]{
            let (vol,id)=self.source.legacy_file_key().split_once(':').context("route source ID")?;
            Ok(format!("{:08x}:{:016x}",u32::from_str_radix(vol,16)?,u64::from_str_radix(id,16)?))
        }
        #[cfg(unix)]{
            use std::os::unix::fs::MetadataExt;
            let m=self.open_reader()?.metadata()?;
            Ok(format!("posix:{}:{}:{}:{}:{}:{}:{}",m.dev(),m.ino(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec()))
        }
        #[cfg(not(any(unix,windows)))]{bail!("route source physical identity unsupported")}
    }
}

struct HeldLocalSource{
    relative_path:String,canonical_path:String,parent_dir:String,
    directory_id:String,parent_id:String,logical_id:String,source_identity_digest:String,
    logical_bytes:u64,logical_blake3:String,source:Arc<RouteHeldSource>,
}
fn verify_unchanged_committed_without_staging(
    workspace_root:&Path,relative_path:&str,existing:&CommittedRouteRecord,max_logical_bytes:u64,
    selection_revision:u64,policy_revision:u64,split_revision:u64,
)->Result<bool>{
    if existing.selection_revision!=selection_revision||existing.policy_revision!=policy_revision||existing.split_revision!=split_revision{return Ok(false);}
    let root=fs::canonicalize(workspace_root)?;
    let path=RouteHeldSource::scope(&root,relative_path)?;
    let source=crate::upload_source::StableUploadSource::open(&path)?;
    if source.len()!=existing.logical_bytes||source.len()>max_logical_bytes{return Ok(false);}
    let expected=crate::upload_source::ContentDigest{
        bytes:existing.logical_bytes,blake3:*blake3::Hash::from_hex(&existing.logical_blake3)?.as_bytes()};
    source.verify_no_body_content(expected)?;
    ensure!(RouteHeldSource::scope(&root,relative_path)?==path,"source scope changed");
    Ok(true)
}
fn hold_local_source(workspace_root:&Path,binding_digest:&str,relative_path:&str,max_logical_bytes:u64)->Result<HeldLocalSource>{
    let canonical_path=canonical_logical_path(relative_path)?;
    let source=Arc::new(RouteHeldSource::open(workspace_root,relative_path,max_logical_bytes)?);
    let logical_bytes=source.logical_bytes();
    let logical_blake3=source.logical_hash().to_hex().to_string();
    let phys=source.original_physical_spelling()?;
    source.verify()?;
    let source_identity_digest=hash_b3(format!("{phys}\0{canonical_path}\0{logical_bytes}\0{logical_blake3}").as_bytes());
    let parent_dir=parent_dir_of(&canonical_path).to_owned();
    let directory_id=derive_directory_id(binding_digest,&parent_dir);
    let parent_id=derive_parent_id(binding_digest,&parent_dir);
    let logical_id=derive_logical_id(binding_digest,&canonical_path);
    Ok(HeldLocalSource{relative_path:relative_path.to_owned(),canonical_path,parent_dir,directory_id,parent_id,logical_id,
        source_identity_digest,logical_bytes,logical_blake3,source})
}

struct OwnedWireObservation {
    logical_bytes: u64,
    wire_bytes: u64,
    format: Format,
    encrypted: bool,
    key_version: Option<u32>,
    exact_small_wire: Option<Vec<u8>>,
}

impl OwnedWireObservation {
    fn as_borrowed(&self) -> WireObservation<'_> {
        WireObservation {
            logical_bytes: self.logical_bytes,
            wire_bytes: self.wire_bytes,
            format: self.format,
            encrypted: self.encrypted,
            key_version: self.key_version,
            exact_small_wire: self.exact_small_wire.as_deref(),
        }
    }
}

/// Measures the ACTUAL post-transform wire length (`Compress -> Encrypt`) on the
/// held local source, using the exact same streaming transform codec as Split V4.
fn measure_post_transform_wire(
    held: &HeldLocalSource,
    compression_level: u8,
    effective: Effective,
    split_setting: SplitSettingV2,
    limits: RouteLimitsConfig,
    binding_digest: &str,
    repo_id: &str,
    master_key: Option<&str>,
    key_params: Option<&PublicParameters>,
) -> Result<OwnedWireObservation> {
    let format = compression_to_format(effective.compress);
    let encrypted = effective.content_crypt;
    let key_version = if encrypted {
        let params = key_params.context("encrypted rule missing PublicParameters")?;
        Some(params.key_version)
    } else {
        None
    };

    let needs_rclone_small_bytes = |wire_len: u64| {
        matches!(
            split_setting,
            SplitSettingV2::Configured {
                format: SplitFormatV2::RcloneSimpleJson,
                threshold_bytes,
                ..
            } if wire_len <= threshold_bytes && wire_len <= large_file_chunk::RCLONE_META_READ_MAX as u64
        )
    };

    if effective.compress == Compression::Off {
        let wire_bytes = if encrypted {
            RcloneCrypt::encrypted_size(held.logical_bytes)
        } else {
            held.logical_bytes
        };
        let exact_small_wire = if needs_rclone_small_bytes(wire_bytes) {
            let plain = held.source.read_small(large_file_chunk::RCLONE_META_READ_MAX as u64)?;
            if encrypted {
                let (master, params) = (
                    master_key.context("missing master key for encrypted small wire probe")?,
                    key_params.context("missing PublicParameters")?,
                );
                let (crypt, _) = derive_split_content_crypt(master, params, binding_digest, repo_id)?;
                let mut enc = Vec::new();
                crypt.encrypt(&plain[..], &mut enc)?;
                Some(enc)
            } else {
                Some(plain)
            }
        } else {
            None
        };
        return Ok(OwnedWireObservation {
            logical_bytes: held.logical_bytes,
            wire_bytes,
            format,
            encrypted,
            key_version,
            exact_small_wire,
        });
    }

    // Count and hash the official codec into a bounded sink. If the rule
    // asks to distinguish a small Rclone JSON-like payload, replay only that
    // bounded payload into memory after its measured size is known.
    let limits_sdk=DecodeStageLimits{max_plain:limits.max_logical_bytes,
        max_stored:limits.max_wire_bytes,max_metadata:limits.max_sidecar_bytes};
    let mode=compression_to_v2(effective.compress);
    let pair=transform::plan_new_large_rclone_pair(leaf_name_of(&held.relative_path),
        held.source.open_reader()?,held.logical_bytes,mode,
        transform::WriteLevels::encoder(compression_level,mode),limits_sdk)?;
    ensure!(pair.metadata_struct.blake3.as_deref()==Some(held.logical_blake3.as_str()),
        "route codec measured a different logical body");
    held.source.verify()?;
    let wire_bytes=if encrypted{RcloneCrypt::encrypted_size(pair.data_len)}else{pair.data_len};
    ensure!(wire_bytes<=limits.max_wire_bytes,"measured route wire exceeds configured bound");
    let exact_small_wire=if needs_rclone_small_bytes(wire_bytes){
        let mut wire=Vec::new();
        if encrypted{
            let (master,params)=(master_key.context("missing master key")?,key_params.context("missing key parameters")?);
            let (crypt,_)=derive_split_content_crypt(master,params,binding_digest,repo_id)?;
            pair.write_data(held.source.open_reader()?,&mut wire,Some(&crypt))?;
        }else{pair.write_data(held.source.open_reader()?,&mut wire,None)?;}
        ensure!(wire.len() as u64==wire_bytes,"small replay extent changed");
        held.source.verify()?;Some(wire)
    }else{None};

    Ok(OwnedWireObservation {
        logical_bytes: held.logical_bytes,
        wire_bytes,
        format,
        encrypted,
        key_version,
        exact_small_wire,
    })
}

// ============================================================================
// Direct S3 Automatic Route Attachment & Pass Execution Engine
// ============================================================================

/// Runtime attachment bound to a `Direct` workspace when explicitly opted-in.
pub struct DirectS3RouteAttachment {
    pub config: DirectS3RouteConfig,
    pub master_key: Option<String>,
    pub adapter: Arc<dyn DirectS3DurableCatalogAdapter>,
    pub cached_qualification: Option<DirectBackendMatrixRow>,
    pub last_report: Option<DirectS3RoutePassReport>,
}

impl DirectS3RouteAttachment {
    /// Load explicit opt-in attachment from `state_dir/direct-s3-processor-route.json`
    /// if present. Returns `Ok(None)` when opt-in is not enabled (`LegacyNotEnrolled`).
    pub fn load_default_if_enabled(
        store: &Store,
        state_dir: &Path,
        master_key_override: Option<String>,
    ) -> Result<Option<Self>> {
        Self::load_default_if_enabled_checked(store,state_dir,master_key_override,false,false,|_|Ok(()))
    }
    pub(crate) fn load_default_if_enabled_checked(store:&Store,state_dir:&Path,master_key_override:Option<String>,registered:bool,strict_registered_catalog:bool,verify:impl FnOnce(&DirectS3RouteConfig)->Result<()>)->Result<Option<Self>> {
        let Some(config) = DirectS3RouteConfig::load_if_present(state_dir)? else {
            if registered{
                match fs::symlink_metadata(state_dir.join(DIRECT_S3_ROUTE_STATE_DIR)){
                    Err(e)if e.kind()==std::io::ErrorKind::NotFound=>{},
                    Ok(_)=>anyhow::bail!("Direct packed catalog exists without route metadata (its identity is no longer stored); explicit recovery required"),
                    Err(e)=>return Err(e.into()),
                }
            }
            return Ok(None);
        };
        if !config.enabled {
            return Ok(None);
        }
        verify(&config)?;
        let resolved_key = resolve_master_key(&config, master_key_override);
        let adapter = Arc::new(if strict_registered_catalog{
            // Starting an existing Fresh16-enrolled route is not catalog
            // initialization. Never create an empty replacement when a prior
            // catalog root is lost.
            P6SessionCatalogAdapter::reopen_registered_catalog_root(store.clone(),config.clone(),state_dir,resolved_key.clone(),false)?
        }else{
            P6SessionCatalogAdapter::new(store.clone(),config.clone(),state_dir,resolved_key.clone())?
        });
        Ok(Some(Self {
            config,
            master_key: resolved_key,
            adapter,
            cached_qualification: None,
            last_report: None,
        }))
    }

    /// Construct an explicit opt-in attachment with a caller-supplied durable
    /// catalog/publication adapter (the zero-conflict integration seam for R2-4 / E).
    pub fn with_custom_adapter(
        config: DirectS3RouteConfig,
        master_key: Option<String>,
        adapter: Arc<dyn DirectS3DurableCatalogAdapter>,
    ) -> Result<Self> {
        config.validate()?;
        ensure!(
            config.enabled,
            "DirectS3RouteAttachment requires enabled=true config"
        );
        let resolved_key = resolve_master_key(&config, master_key);
        Ok(Self {
            config,
            master_key: resolved_key,
            adapter,
            cached_qualification: None,
            last_report: None,
        })
    }

    pub fn set_master_key(&mut self, key: Option<String>) {
        self.master_key = resolve_master_key(&self.config, key);
    }

    pub fn has_key_ready(&self) -> bool {
        self.config.key_params.is_some()
            && self
                .master_key
                .as_deref()
                .is_some_and(|k| !k.is_empty() && k.len() <= 1024)
    }
}

pub fn resolve_master_key(
    config: &DirectS3RouteConfig,
    override_key: Option<String>,
) -> Option<String> {
    if let Some(k) = override_key.filter(|v| !v.is_empty()) {
        return Some(k);
    }
    if let Some(env_name) = config.master_key_env.as_deref() {
        if let Ok(v) = std::env::var(env_name) {
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

fn store_operator_root(store: &Store) -> String {
    match store {
        Store::Remote { op, .. } => op.info().root().to_owned(),
        _ => String::new(),
    }
}

fn path_identity_digest(path: &Path) -> Result<String> {
    #[cfg(windows)]
    {
        if let Ok(id) = crate::managed_local_security::identity(path, true) {
            return Ok(hash_b3(id.as_bytes()));
        }
    }
    let canon = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    Ok(hash_b3(canon.to_string_lossy().as_bytes()))
}

fn backend_evidence_from_row(row: &DirectBackendMatrixRow) -> BackendEvidence {
    match &row.support {
        DirectPackSplitSupport::SupportedRemoteConditional { .. } => {
            BackendEvidence::QualifiedS3Conditional
        }
        DirectPackSplitSupport::ExplicitlyUnsupported { .. }
        | DirectPackSplitSupport::SupportedLocalAtomicBaseline { .. } => {
            BackendEvidence::Unsupported
        }
        DirectPackSplitSupport::UntestedExplicitlyDisabled { .. } => BackendEvidence::Unknown,
    }
}

/// Inputs supplied by `Direct::sync_with_journal_boundary` for an opted-in pass.
pub struct DirectPassInputs<'a> {
    pub workspace_root: &'a Path,
    pub state_dir: &'a Path,
    pub store: &'a Store,
    pub selection_binding: &'a Binding,
    pub index_epoch: &'a str,
    pub destination_fingerprint: &'a str,
    pub owner_bytes: &'a [u8],
    pub rules: &'a Rules,
    pub observed_files: &'a [String],
}

/// Limits of one generation: what it reserves in the head, and what it holds
/// in memory while it is published.
const GENERATION_DIRECTORIES: usize = 8;
const GENERATION_BYTES: u64 = 64 * 1024 * 1024;

fn batch_pack_groups(groups: Vec<PreparedPackGroup>) -> VecDeque<PreparedPackGroup> {
    let bytes = |g: &PreparedPackGroup| g.members.iter().map(|m| m.logical_bytes).sum::<u64>();
    let mut out: VecDeque<PreparedPackGroup> = VecDeque::new();
    let (mut directories, mut total) = (0, 0);
    for group in groups {
        let size = bytes(&group);
        match out.back_mut() {
            Some(last)
                if directories < GENERATION_DIRECTORIES
                    && total + size <= GENERATION_BYTES
                    && last.desired_format == group.desired_format
                    && last.encrypted == group.encrypted
                    && last.key_version == group.key_version =>
            {
                last.members.extend(group.members);
                directories += 1;
                total += size;
            }
            _ => {
                out.push_back(group);
                (directories, total) = (1, size);
            }
        }
    }
    out
}

fn split_by_directory(group: &PreparedPackGroup) -> Vec<PreparedPackGroup> {
    group.members.chunk_by(|a, b| a.directory_id == b.directory_id)
        .map(|members| PreparedPackGroup {
            directory_id: members[0].directory_id.clone(),
            parent_dir: parent_dir_of(&members[0].canonical_path).to_owned(),
            members: members.to_vec(),
            ..group.clone()
        })
        .collect()
}

/// Execute one opted-in Direct S3 Pack/Split routing pass.
///
/// Guarantees:
/// - Never writes to ordinary Raw (`files/...`).
/// - Verifies workspace binding, selection/policy/split revisions, live backend
///   qualification, unresolved durable holds, and held local sources before any
///   remote Pack/Split publication.
/// - Routes strictly by ACTUAL post-transform wire length.
/// - Persists structured runtime status via `attachment.adapter`.
pub fn execute_opted_in_direct_s3_pass(
    attachment: &mut DirectS3RouteAttachment,
    inputs: &DirectPassInputs<'_>,
) -> Result<DirectS3RoutePassReport> {
    let cfg = attachment.config.clone();
    cfg.validate()?;

    // 1. Live backend capability qualification (cached per open Direct session once qualified).
    let qualification = match &attachment.cached_qualification {
        Some(row) if row.support.remote_pack_split_enabled() => row.clone(),
        _ => {
            let row = qualify_direct_pack_split_store(inputs.store, "direct-s3-auto-route");
            attachment.cached_qualification = Some(row.clone());
            row
        }
    };
    let backend_evidence = backend_evidence_from_row(&qualification);

    // 2. Load and verify live Selection policy and revisions.
    let sel_store = LocalPolicyStore::open(
        inputs.state_dir.to_path_buf(),
        inputs.selection_binding.clone(),
    )
    .map_err(|e| anyhow::anyhow!("Direct selection store open failed: {e:?}"))?;
    let sel_policy = sel_store
        .load()
        .map_err(|e| anyhow::anyhow!("Direct selection policy load failed: {e:?}"))?;
    let selection = sel_policy.selection().clone();
    let live_selection_rev = sel_policy.revision();
    let live_dest_digest = hash_b3(inputs.destination_fingerprint.as_bytes());

    let record_hold_and_fail = |attachment: &mut DirectS3RouteAttachment,
                                reason: String,
                                hold_kind: Hold|
     -> Result<DirectS3RoutePassReport> {
        let committed = attachment.adapter.list_committed().unwrap_or_default();
        let report = DirectS3RoutePassReport {
            admission: Admission::ExplicitOptIn,
            backend_evidence,
            qualification: qualification.clone(),
            selection_revision: live_selection_rev,
            policy_revision: cfg.policy.revision(),
            split_revision: cfg.split.revision(),
            packed_files: 0,
            split_files: 0,
            already_committed_files: 0,
            held_singletons: 0,
            held_other: inputs.observed_files.len(),
            raw_fallback_count: 0,
            workspace_hold_reason: Some(reason.clone()),
            file_outcomes: inputs
                .observed_files
                .iter()
                .map(|p| FileRouteOutcome::Held {
                    relative_path: p.clone(),
                    hold: hold_kind,
                    reason: reason.clone(),
                })
                .collect(),
            complete: None,
        };
        let status = DirectS3RouteRuntimeStatus {
            schema: ROUTE_STATUS_SCHEMA,
            enrolled: true,
            admission: Admission::ExplicitOptIn,
            binding: Some(cfg.binding.clone()),
            repo_id: Some(cfg.repo_id.clone()),
            expected_selection_revision: Some(cfg.expected_selection_revision),
            expected_policy_revision: Some(cfg.expected_policy_revision),
            expected_split_revision: Some(cfg.expected_split_revision),
            qualification: Some(qualification.clone()),
            unresolved_hold: Some(reason.clone()),
            committed_count: committed.len(),
            committed_records: committed,
            last_pass: Some(report.clone()),
            raw_fallback_count: 0,
        };
        let _ = attachment.adapter.record_runtime_status(&status);
        attachment.last_report = Some(report);
        bail!("Direct S3 Pack/Split route HOLD (0 Raw fallback): {reason}")
    };

    if backend_evidence != BackendEvidence::QualifiedS3Conditional {
        return record_hold_and_fail(
            attachment,
            format!(
                "backend '{}' failed S3 conditional CAS/206 qualification: {:?}",
                qualification.backend_scheme, qualification.support
            ),
            Hold::UnsupportedBackend,
        );
    }

    if inputs.selection_binding != &cfg.binding
        || live_dest_digest != cfg.destination_digest
        || live_selection_rev != cfg.expected_selection_revision
        || cfg.policy.revision() != cfg.expected_policy_revision
        || cfg.split.revision() != cfg.expected_split_revision
    {
        return record_hold_and_fail(
            attachment,
            format!(
                "binding or revision drift (selection live={} expected={}, policy live={} expected={}, split live={} expected={})",
                live_selection_rev,
                cfg.expected_selection_revision,
                cfg.policy.revision(),
                cfg.expected_policy_revision,
                cfg.split.revision(),
                cfg.expected_split_revision
            ),
            Hold::BindingOrRevision,
        );
    }

    // 3. Build RouteOwnerSnapshot & verify durable owner / unresolved holds.
    let qual_digest = match &qualification.support {
        DirectPackSplitSupport::SupportedRemoteConditional { evidence } => {
            hash_b3(&serde_json::to_vec(evidence)?)
        }
        _ => unreachable!(),
    };
    let binding_digest = pack_binding(&cfg.binding)?;
    let owner_snapshot = RouteOwnerSnapshot {
        binding: cfg.binding.clone(),
        binding_digest: binding_digest.clone(),
        destination_digest: live_dest_digest,
        root_identity_digest: path_identity_digest(inputs.workspace_root)?,
        state_identity_digest: path_identity_digest(inputs.state_dir)?,
        owner_record_digest: hash_b3(inputs.owner_bytes),
        index_epoch_digest: hash_b3(inputs.index_epoch.as_bytes()),
        repo_id: cfg.repo_id.clone(),
        owner_incarnation: cfg.owner_incarnation.clone(),
        remote_epoch: cfg.remote_epoch.clone(),
        qualification_digest: qual_digest,
        operator_root: store_operator_root(inputs.store),
        selection_revision: live_selection_rev,
        policy_revision: cfg.policy.revision(),
        split_revision: cfg.split.revision(),
    };
    if let Err(err) = attachment.adapter.verify_owner_snapshot(&owner_snapshot) {
        return record_hold_and_fail(
            attachment,
            format!("durable owner snapshot verification failed: {err}"),
            Hold::BindingOrRevision,
        );
    }
    if let Some(hold_reason) = attachment.adapter.recover_interrupted()? {
        return record_hold_and_fail(attachment, hold_reason, Hold::BindingOrRevision);
    }

    // 4. Hold local sources, skip already-committed unchanged files, and measure
    //    ACTUAL post-transform wire lengths for pending selected files.
    let key_ready = attachment.has_key_ready();
    let mut outcomes: Vec<FileRouteOutcome> = Vec::new();
    let mut already_committed_files = 0usize;
    let mut packed_files = 0usize;
    let mut split_files = 0usize;
    let mut held_singletons = 0usize;
    let mut held_other = 0usize;
    let mut fatal_hold_reason: Option<String> = None;
    let mut failed_split: Option<String> = None;

    struct CandidateItem {
        held: HeldLocalSource,
        excluded: bool,
        split_setting: Option<SplitSettingV2>,
        observation: Option<OwnedWireObservation>,
    }

    let mut candidates: Vec<CandidateItem> = Vec::new();

    for rel_path in inputs.observed_files.iter() {
        let excluded = inputs.rules.excludes(rel_path);
        if selection.classify(rel_path, excluded) != Ok(Scope::Include) {
            // Unselected / excluded neighbor: never touched or published.
            continue;
        }
        // Fast path: check durable catalog BEFORE copying/fsyncing a temp staged file.
        if let Ok(canonical_path) = canonical_logical_path(rel_path) {
            if let Some(existing) = attachment.adapter.lookup_committed(&canonical_path)? {
                if verify_unchanged_committed_without_staging(
                    inputs.workspace_root,
                    rel_path,
                    &existing,
                    cfg.limits.max_logical_bytes,
                    owner_snapshot.selection_revision,
                    cfg.policy.compatible_write_revision(existing.policy_revision),
                    cfg.split.compatible_write_revision(existing.split_revision),
                )
                .unwrap_or(false)
                {
                    already_committed_files += 1;
                    let layout_label = match existing.layout {
                        CommittedLayoutPointer::DataPack { .. } => "data_pack",
                        CommittedLayoutPointer::DataSplitV4 { .. } => "data_split_v4",
                    };
                    outcomes.push(FileRouteOutcome::AlreadyCommitted {
                        relative_path: rel_path.clone(),
                        layout: layout_label.into(),
                        logical_blake3: existing.logical_blake3,
                    });
                    continue;
                }
            }
        }
        let held = match hold_local_source(
            inputs.workspace_root,
            &binding_digest,
            rel_path,
            cfg.limits.max_logical_bytes,
        ) {
            Ok(h) => h,
            Err(err) => {
                held_other += 1;
                outcomes.push(FileRouteOutcome::Held {
                    relative_path: rel_path.clone(),
                    hold: Hold::UnknownWire,
                    reason: format!("failed to hold local source: {err}"),
                });
                continue;
            }
        };

        if let Some(existing) = attachment.adapter.lookup_committed(&held.canonical_path)? {
            if existing.matches_source_and_revisions(
                held.logical_bytes,
                &held.logical_blake3,
                owner_snapshot.selection_revision,
                cfg.policy.compatible_write_revision(existing.policy_revision),
                cfg.split.compatible_write_revision(existing.split_revision),
            ) {
                already_committed_files += 1;
                let layout_label = match existing.layout {
                    CommittedLayoutPointer::DataPack { .. } => "data_pack",
                    CommittedLayoutPointer::DataSplitV4 { .. } => "data_split_v4",
                };
                outcomes.push(FileRouteOutcome::AlreadyCommitted {
                    relative_path: held.relative_path,
                    layout: layout_label.into(),
                    logical_blake3: existing.logical_blake3,
                });
                continue;
            }
        }

        let effective = cfg
            .policy
            .resolve(&cfg.binding, &held.relative_path, true, key_ready)
            .ok();
        let split_setting = cfg.split.resolve(&cfg.binding, &held.relative_path).ok();

        let observation = match (effective, split_setting) {
            (Some(eff), Some(setting)) if eff.name == NameMode::Plain => {
                match measure_post_transform_wire(
                    &held,
                    cfg.policy.compression_level(&held.relative_path,false),
                    eff,
                    setting,
                    cfg.limits,
                    &binding_digest,
                    &cfg.repo_id,
                    attachment.master_key.as_deref(),
                    cfg.key_params.as_ref(),
                ) {
                    Ok(obs) => Some(obs),
                    Err(_) => None,
                }
            }
            _ => None,
        };

        candidates.push(CandidateItem {
            held,
            excluded,
            split_setting,
            observation,
        });
    }

    let prepared = |c: &CandidateItem, wire_bytes: u64, logical_revision: u64| PreparedPackMember {
        relative_path: c.held.relative_path.clone(),
        canonical_path: c.held.canonical_path.clone(),
        directory_id: c.held.directory_id.clone(),
        parent_id: c.held.parent_id.clone(),
        logical_id: c.held.logical_id.clone(),
        logical_revision,
        policy_revision: owner_snapshot.policy_revision,
        source_identity_digest: c.held.source_identity_digest.clone(),
        logical_bytes: c.held.logical_bytes,
        logical_blake3: c.held.logical_blake3.clone(),
        wire_bytes,
        held_source: c.held.source.clone(),
    };
    // An interrupted publication may have committed these files already.
    let pending: Vec<PreparedPackMember> = candidates
        .iter()
        .filter_map(|c| Some(prepared(c, c.observation.as_ref()?.wire_bytes, 0)))
        .collect();
    for record in attachment.adapter.adopt_recovered(&owner_snapshot, &pending)? {
        candidates.retain(|c| c.held.canonical_path != record.canonical_path);
        already_committed_files += 1;
        outcomes.push(FileRouteOutcome::AlreadyCommitted {
            relative_path: record.relative_path,
            layout: "data_pack".into(),
            logical_blake3: record.logical_blake3,
        });
    }

    // 5. Group uncommitted candidates by parent directory into bounded batches (<= 128)
    //    so `plan()` enforces exact batch/duplicate/class invariants without splitting
    //    a directory across batches unnecessarily.
    let mut by_dir: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, c) in candidates.iter().enumerate() {
        by_dir.entry(c.held.parent_dir.clone()).or_default().push(i);
    }

    let mut batches: Vec<Vec<usize>> = Vec::new();
    let mut cur_batch: Vec<usize> = Vec::new();
    for (_dir, indices) in by_dir {
        if indices.len() > 128 {
            if !cur_batch.is_empty() {
                batches.push(std::mem::take(&mut cur_batch));
            }
            // Chunk large directories into <= 128 sub-batches so `plan()` never
            // permanently holds them with `Hold::BatchLimit`. If the remainder
            // would be 1 (e.g. 129 files), rebalance the tail into 127 + 2 so we
            // never manufacture an artificial trailing `Hold::Singleton`.
            let total = indices.len();
            let mut pos = 0usize;
            while pos < total {
                let rem = total - pos;
                let take = if rem > 128 && rem - 128 == 1 {
                    127
                } else {
                    rem.min(128)
                };
                batches.push(indices[pos..pos + take].to_vec());
                pos += take;
            }
            continue;
        }
        if cur_batch.len() + indices.len() > 128 {
            batches.push(std::mem::take(&mut cur_batch));
        }
        cur_batch.extend(indices);
    }
    if !cur_batch.is_empty() {
        batches.push(cur_batch);
    }

    let route_ctx = RouteContext {
        admission: Admission::ExplicitOptIn,
        backend: BackendEvidence::QualifiedS3Conditional,
        binding: &cfg.binding,
        selection: &selection,
        policy: &cfg.policy,
        split: &cfg.split,
        expected_policy_revision: cfg.expected_policy_revision,
        expected_split_revision: cfg.expected_split_revision,
        key_ready,
        pack_target_bytes: cfg.pack_target_bytes,
        limits: cfg.limits.to_chunk_limits(),
    };

    // 6. Execute planned routes strictly (Split -> DataSplitV4, Pack >= 2 -> DataPack, else Hold).
    for batch in batches {
        let inputs_view: Vec<FileInput<'_>> = batch
            .iter()
            .map(|&ci| {
                let c = &candidates[ci];
                FileInput {
                    path: &c.held.relative_path,
                    directory_id: &c.held.directory_id,
                    excluded_by_existing_rules: c.excluded,
                    observation: c.observation.as_ref().map(|o| o.as_borrowed()),
                }
            })
            .collect();

        let planned = plan(&route_ctx, &inputs_view);
        let mut emitted_pack_groups: BTreeSet<Vec<usize>> = BTreeSet::new();
        let mut pack_groups = Vec::new();

        for (local_i, route) in planned.iter().enumerate() {
            let ci = batch[local_i];
            let item = &candidates[ci];
            match route {
                Route::LegacyUnchanged => {
                    // Unreachable under Admission::ExplicitOptIn; fail closed.
                    held_other += 1;
                    outcomes.push(FileRouteOutcome::Held {
                        relative_path: item.held.relative_path.clone(),
                        hold: Hold::BindingOrRevision,
                        reason: "unexpected LegacyUnchanged under explicit opt-in".into(),
                    });
                }
                Route::Hold(hold) => {
                    if *hold == Hold::Singleton {
                        held_singletons += 1;
                    } else {
                        held_other += 1;
                    }
                    outcomes.push(FileRouteOutcome::Held {
                        relative_path: item.held.relative_path.clone(),
                        hold: *hold,
                        reason: format!("route held: {hold:?}"),
                    });
                }
                Route::NonsplitTransformCandidate => {
                    held_other += 1;
                    outcomes.push(FileRouteOutcome::Held {
                        relative_path: item.held.relative_path.clone(),
                        hold: Hold::NoSpecialLayout,
                        reason: "post-transform wire <= split threshold with pack disabled (held; 0 Raw fallback)".into(),
                    });
                }
                Route::SplitCandidate(decision) => {
                    if !key_ready {
                        held_other += 1;
                        outcomes.push(FileRouteOutcome::Held {
                            relative_path: item.held.relative_path.clone(),
                            hold: Hold::Policy,
                            reason: "authenticated Split V4 manifest requires master key".into(),
                        });
                        continue;
                    }
                    let obs = item
                        .observation
                        .as_ref()
                        .context("SplitCandidate missing WireObservation")?;
                    let split_setting = item
                        .split_setting
                        .context("SplitCandidate missing SplitSettingV2")?;
                    if failed_split.is_some() {
                        // Each attempt uploads all parts again, so one is enough.
                        held_other += 1;
                        outcomes.push(FileRouteOutcome::Held {
                            relative_path: item.held.relative_path.clone(),
                            hold: Hold::BatchLimit,
                            reason: "waits for the next sync: the upload of another large file failed".into(),
                        });
                        continue;
                    }
                    let prepared = PreparedSplitCandidate {
                        relative_path: item.held.relative_path.clone(),
                        canonical_path: item.held.canonical_path.clone(),
                        logical_name: leaf_name_of(&item.held.relative_path).to_owned(),
                        directory_id: item.held.directory_id.clone(),
                        logical_id: item.held.logical_id.clone(),
                        source_identity_digest: item.held.source_identity_digest.clone(),
                        logical_bytes: item.held.logical_bytes,
                        logical_blake3: item.held.logical_blake3.clone(),
                        wire_bytes: obs.wire_bytes,
                        format: obs.format,
                        encrypted: obs.encrypted,
                        key_version: obs.key_version,
                        split_setting,
                        limits: cfg.limits,
                        held_source: item.held.source.clone(),
                    };
                    let result = attachment.adapter.publish_split_file(&owner_snapshot, &prepared);
                    if let Some(hold) = result.as_ref().err().and_then(|e| e.downcast_ref::<PackCapacityHold>()) {
                        held_other += 1;
                        outcomes.push(FileRouteOutcome::Held {
                            relative_path: prepared.relative_path,
                            hold: Hold::BatchLimit,
                            reason: hold.to_string(),
                        });
                        continue;
                    }
                    match result? {
                        SplitFileCommitOutcome::Committed { record } => {
                            let (generation, data_parts_count) = match &record.layout {
                                CommittedLayoutPointer::DataSplitV4 {
                                    generation,
                                    data_parts_count,
                                    ..
                                } => (*generation, *data_parts_count),
                                _ => (0, 0),
                            };
                            if let SplitDecisionV2::ProposedSplit { data_parts, .. } = decision {
                                ensure!(
                                    data_parts_count >= 2 && data_parts_count == *data_parts as usize,
                                    "actual Split V4 parts {} disagreed with planned {}",
                                    data_parts_count,
                                    data_parts
                                );
                            }
                            split_files += 1;
                            outcomes.push(FileRouteOutcome::Split {
                                relative_path: record.relative_path,
                                generation,
                                data_parts_count,
                                logical_bytes: record.logical_bytes,
                                wire_bytes: record.wire_bytes,
                                logical_blake3: record.logical_blake3,
                            });
                        }
                        SplitFileCommitOutcome::Failed { reason } => {
                            held_other += 1;
                            failed_split = Some(format!("{}: {reason}", prepared.relative_path));
                            outcomes.push(FileRouteOutcome::ConflictOrInterruptedHold {
                                relative_path: prepared.relative_path,
                                reason,
                            });
                        }
                        SplitFileCommitOutcome::ConflictHold { reason, .. }
                        | SplitFileCommitOutcome::InterruptedHold { reason, .. } => {
                            held_other += 1;
                            fatal_hold_reason = Some(reason.clone());
                            outcomes.push(FileRouteOutcome::ConflictOrInterruptedHold {
                                relative_path: item.held.relative_path.clone(),
                                reason,
                            });
                            break;
                        }
                    }
                }
                Route::PackCandidate { peers } => {
                    let mut sorted_peers = peers.clone();
                    sorted_peers.sort_unstable();
                    if !emitted_pack_groups.insert(sorted_peers.clone()) {
                        continue;
                    }
                    if !key_ready {
                        for &peer_local_i in &sorted_peers {
                            let peer = &candidates[batch[peer_local_i]];
                            held_other += 1;
                            outcomes.push(FileRouteOutcome::Held {
                                relative_path: peer.held.relative_path.clone(),
                                hold: Hold::Policy,
                                reason: "authenticated Data Pack manifest/footer requires master key".into(),
                            });
                        }
                        continue;
                    }
                    let first_obs = item
                        .observation
                        .as_ref()
                        .context("PackCandidate missing WireObservation")?;
                    let mut members = Vec::with_capacity(sorted_peers.len());
                    for &peer_local_i in &sorted_peers {
                        let peer = &candidates[batch[peer_local_i]];
                        let p_obs = peer
                            .observation
                            .as_ref()
                            .context("PackCandidate peer missing WireObservation")?;
                        ensure!(
                            peer.held.logical_bytes <= MAX_RECORD as u64
                                && peer.held.directory_id == item.held.directory_id
                                && p_obs.format == first_obs.format
                                && p_obs.encrypted == first_obs.encrypted
                                && p_obs.key_version == first_obs.key_version,
                            "PackCandidate peer class mismatch"
                        );
                        let logical_revision = attachment
                            .adapter
                            .next_pack_logical_revision(&peer.held.logical_id)?;
                        members.push(prepared(peer, p_obs.wire_bytes, logical_revision));
                    }
                    let group = PreparedPackGroup {
                        directory_id: item.held.directory_id.clone(),
                        parent_dir: item.held.parent_dir.clone(),
                        desired_format: first_obs.format,
                        encrypted: first_obs.encrypted,
                        key_version: first_obs.key_version,
                        pack_target_bytes: cfg.pack_target_bytes,
                        members,
                    };
                    pack_groups.push(group);
                }
            }
        }
        if fatal_hold_reason.is_some() {
            break;
        }

        // 7. One generation, and so one manifest upload, for several directories.
        let mut queue = batch_pack_groups(pack_groups);
        while let Some(group) = queue.pop_front() {
            let result = attachment.adapter.publish_pack_group(&owner_snapshot, &group);
            if let Some(hold) = result.as_ref().err().and_then(|e| e.downcast_ref::<PackCapacityHold>()) {
                let parts = split_by_directory(&group);
                if parts.len() > 1 {
                    // Each directory may still fit on its own.
                    parts.into_iter().rev().for_each(|g| queue.push_front(g));
                    continue;
                }
                held_other += group.members.len();
                for member in group.members {
                    outcomes.push(FileRouteOutcome::Held {
                        relative_path: member.relative_path,
                        hold: Hold::BatchLimit,
                        reason: hold.to_string(),
                    });
                }
                continue;
            }
            match result? {
                PackGroupCommitOutcome::Committed {
                    generation,
                    records,
                    held_singleton_paths,
                    ..
                } => {
                    let mut peers: BTreeMap<String, usize> = BTreeMap::new();
                    for rec in &records {
                        *peers.entry(rec.directory_id.clone()).or_default() += 1;
                    }
                    for rec in records {
                        let pack_id = match &rec.layout {
                            CommittedLayoutPointer::DataPack { pack_id, .. } => pack_id.clone(),
                            _ => String::new(),
                        };
                        packed_files += 1;
                        outcomes.push(FileRouteOutcome::Packed {
                            relative_path: rec.relative_path,
                            peer_count: peers[&rec.directory_id],
                            directory_id: rec.directory_id,
                            generation,
                            pack_id,
                            logical_bytes: rec.logical_bytes,
                            wire_bytes: rec.wire_bytes,
                            logical_blake3: rec.logical_blake3,
                        });
                    }
                    for sp in held_singleton_paths {
                        held_singletons += 1;
                        outcomes.push(FileRouteOutcome::Held {
                            relative_path: sp,
                            hold: Hold::Singleton,
                            reason: "trailing pack rollover singleton held (not published)".into(),
                        });
                    }
                }
                PackGroupCommitOutcome::SingletonPendingHold {
                    held_singleton_paths,
                } => {
                    for sp in held_singleton_paths {
                        held_singletons += 1;
                        outcomes.push(FileRouteOutcome::Held {
                            relative_path: sp,
                            hold: Hold::Singleton,
                            reason: "singleton peer held (not published)".into(),
                        });
                    }
                }
                PackGroupCommitOutcome::ConflictHold { reason, .. }
                | PackGroupCommitOutcome::InterruptedHold { reason, .. } => {
                    held_other += group.members.len();
                    fatal_hold_reason = Some(reason.clone());
                    for member in group.members {
                        outcomes.push(FileRouteOutcome::ConflictOrInterruptedHold {
                            relative_path: member.relative_path,
                            reason: reason.clone(),
                        });
                    }
                    break;
                }
            }
        }
        if fatal_hold_reason.is_some() {
            break;
        }
    }

    // None if the content of one of them is unknown: it could be the only
    // other copy of a file that looks deleted.
    let unpublished = outcomes
        .iter()
        .filter_map(|o| match o {
            FileRouteOutcome::Held { relative_path, .. }
            | FileRouteOutcome::ConflictOrInterruptedHold { relative_path, .. } => Some(
                candidates.iter().find(|c| &c.held.relative_path == relative_path).map(|c| c.held.logical_blake3.clone()),
            ),
            _ => None,
        })
        .collect::<Option<BTreeSet<_>>>();
    let complete = unpublished
        .filter(|_| fatal_hold_reason.is_none())
        .map(|unpublished| CompletePass { owner: owner_snapshot.clone(), unpublished });
    let committed = attachment.adapter.list_committed()?;
    let report = DirectS3RoutePassReport {
        admission: Admission::ExplicitOptIn,
        backend_evidence,
        qualification: qualification.clone(),
        selection_revision: owner_snapshot.selection_revision,
        policy_revision: owner_snapshot.policy_revision,
        split_revision: owner_snapshot.split_revision,
        packed_files,
        split_files,
        already_committed_files,
        held_singletons,
        held_other,
        raw_fallback_count: 0,
        workspace_hold_reason: fatal_hold_reason.clone(),
        file_outcomes: outcomes,
        complete,
    };

    let status = DirectS3RouteRuntimeStatus {
        schema: ROUTE_STATUS_SCHEMA,
        enrolled: true,
        admission: Admission::ExplicitOptIn,
        binding: Some(cfg.binding),
        repo_id: Some(cfg.repo_id),
        expected_selection_revision: Some(cfg.expected_selection_revision),
        expected_policy_revision: Some(cfg.expected_policy_revision),
        expected_split_revision: Some(cfg.expected_split_revision),
        qualification: Some(qualification),
        unresolved_hold: fatal_hold_reason.clone(),
        committed_count: committed.len(),
        committed_records: committed,
        last_pass: Some(report.clone()),
        raw_fallback_count: 0,
    };
    attachment.adapter.record_runtime_status(&status)?;
    attachment.last_report = Some(report.clone());

    if let Some(reason) = fatal_hold_reason {
        bail!("Direct S3 Pack/Split route conflict/interrupted HOLD (0 Raw fallback): {reason}");
    }
    if let Some(reason) = failed_split {
        bail!("a large file was not uploaded and is tried again by the next sync; small files were not affected: {reason}");
    }
    Ok(report)
}

/// Uploaded files that are in scope and no longer in the workspace. Empty unless
/// the pass was complete, and always empty for a workspace without files: an
/// unmounted or unreadable folder looks the same.
pub(crate) fn missing_records(
    attachment: &DirectS3RouteAttachment,
    inputs: &DirectPassInputs<'_>,
    report: &DirectS3RoutePassReport,
) -> Result<Vec<CommittedRouteRecord>> {
    let Some(pass) = report.complete.as_ref().filter(|_| !inputs.observed_files.is_empty()) else {
        return Ok(Vec::new());
    };
    let present = inputs.observed_files.iter().map(|p| canonical_logical_path(p)).collect::<Result<BTreeSet<_>>>()?;
    let mut missing = attachment.adapter.list_committed()?;
    missing.retain(|r| !present.contains(&r.canonical_path) && !pass.unpublished.contains(&r.logical_blake3));
    if missing.is_empty() {
        return Ok(missing);
    }
    let policy = LocalPolicyStore::open(inputs.state_dir.to_path_buf(), inputs.selection_binding.clone())
        .and_then(|store| store.load())
        .map_err(|e| anyhow::anyhow!("Direct selection policy load failed: {e:?}"))?;
    ensure!(policy.revision() == pass.owner.selection_revision, "selection changed during the pass");
    missing.retain(|r| {
        policy.selection().classify(&r.relative_path, inputs.rules.excludes(&r.relative_path)) == Ok(Scope::Include)
    });
    Ok(missing)
}

/// Removes these files from the current remote generation and returns the names
/// it no longer lists. `still_missing` is asked right before the head changes.
pub(crate) fn drop_missing(
    attachment: &DirectS3RouteAttachment,
    report: &DirectS3RoutePassReport,
    records: &[CommittedRouteRecord],
    still_missing: &dyn Fn() -> Result<()>,
) -> Result<Vec<String>> {
    let pass = report.complete.as_ref().context("files can only be dropped after a complete pass")?;
    let gone = attachment.adapter.drop_pack_records(&pass.owner, records, still_missing)?;
    Ok(records.iter().filter(|r| gone.contains(&r.logical_id)).map(|r| r.relative_path.clone()).collect())
}

/// Read-only status query for a Direct workspace (works for both legacy un-enrolled
/// and explicitly opted-in workspaces).
pub fn inspect_workspace_route_status(
    state_dir: &Path,
    store: Option<&Store>,
    _master_key_override: Option<String>,
) -> Result<DirectS3RouteRuntimeStatus> {
    let cfg=DirectS3RouteConfig::load_if_present(state_dir)?;
    inspect_workspace_route_status_with_config(state_dir,store,cfg,false)
}
pub(crate) fn inspect_workspace_route_status_with_config(state_dir:&Path,store:Option<&Store>,
    cfg:Option<DirectS3RouteConfig>,registered:bool)->Result<DirectS3RouteRuntimeStatus>{
    let live_qual=store.map(|s|qualify_direct_pack_split_store(s,"direct-s3-route-status"));
    let Some(cfg)=cfg else{
        match fs::symlink_metadata(state_dir.join(DIRECT_S3_ROUTE_STATE_DIR)){
            Err(e)if e.kind()==std::io::ErrorKind::NotFound=>{},
            Ok(_)=>anyhow::bail!("Direct catalog retained without route metadata; status unknown"),
            Err(e)=>return Err(e.into()),
        }
        return Ok(DirectS3RouteRuntimeStatus {
            schema: ROUTE_STATUS_SCHEMA,
            enrolled: false,
            admission: Admission::LegacyNotEnrolled,
            binding: None,
            repo_id: None,
            expected_selection_revision: None,
            expected_policy_revision: None,
            expected_split_revision: None,
            qualification: live_qual,
            unresolved_hold: None,
            committed_count: 0,
            committed_records: Vec::new(),
            last_pass: None,
            raw_fallback_count: 0,
        });
    };
    if !cfg.enabled {
        return Ok(DirectS3RouteRuntimeStatus {
            schema: ROUTE_STATUS_SCHEMA,
            enrolled: false,
            admission: Admission::LegacyNotEnrolled,
            binding: Some(cfg.binding),
            repo_id: Some(cfg.repo_id),
            expected_selection_revision: Some(cfg.expected_selection_revision),
            expected_policy_revision: Some(cfg.expected_policy_revision),
            expected_split_revision: Some(cfg.expected_split_revision),
            qualification: live_qual,
            unresolved_hold: None,
            committed_count: 0,
            committed_records: Vec::new(),
            last_pass: None,
            raw_fallback_count: 0,
        });
    }

    let state_root = state_dir.join(DIRECT_S3_ROUTE_STATE_DIR);
    let state_meta=fs::symlink_metadata(&state_root).context("Direct catalog root absent; status unknown")?;
    ensure!(state_meta.is_dir()&&!state_meta.file_type().is_symlink(),"Direct catalog root not ordinary");
    #[cfg(windows)]{
        use std::os::windows::fs::MetadataExt;
        ensure!(state_meta.file_attributes()&0x400==0,"Direct catalog root is a reparse object");
    }
    let status_path = state_root.join("runtime-status.json");
    let catalog_path = state_root.join("committed-catalog.json");

    let saved_status:Option<DirectS3RouteRuntimeStatus>=match fs::symlink_metadata(&status_path){
        Ok(_)=>Some(read_json_bounded(&status_path)?),
        Err(e)if e.kind()==std::io::ErrorKind::NotFound=>None,
        Err(e)=>return Err(e.into()),
    };
    let committed_records:Vec<CommittedRouteRecord>=match fs::symlink_metadata(&catalog_path){
        Ok(_)=>{
            let cat:PersistedAdapterCatalog=read_json_bounded(&catalog_path)?;
            ensure!(cat.schema==ROUTE_CATALOG_SCHEMA&&cat.binding_digest==pack_binding(&cfg.binding)?&&cat.repo_id==cfg.repo_id,"Direct catalog status owner differs");
            cat.records.values().cloned().collect()
        },
        Err(e)if e.kind()==std::io::ErrorKind::NotFound=>{
            ensure!(!registered,"registered Direct catalog file missing; status unknown");
            Vec::new()
        },
        Err(e)=>return Err(e.into()),
    };
    let active_journals=active_journal_files_present(&state_root)?;
    let mut unresolved_hold=saved_status.as_ref().and_then(|s|s.unresolved_hold.clone());
    // Status is an observation, not the actual P6 writer recovery boundary.
    // Never instantiate a session, create directories or settle its journal.
    if !active_journals.is_empty(){
        unresolved_hold=Some(format!("unresolved local Direct S3 journal ({}) retained; actual owner recovery required",active_journals.join(", ")));
    }

    Ok(DirectS3RouteRuntimeStatus {
        schema: ROUTE_STATUS_SCHEMA,
        enrolled: true,
        admission: Admission::ExplicitOptIn,
        binding: Some(cfg.binding),
        repo_id: Some(cfg.repo_id),
        expected_selection_revision: Some(cfg.expected_selection_revision),
        expected_policy_revision: Some(cfg.expected_policy_revision),
        expected_split_revision: Some(cfg.expected_split_revision),
        qualification: live_qual.or_else(|| saved_status.as_ref().and_then(|s| s.qualification.clone())),
        unresolved_hold,
        committed_count: committed_records.len(),
        committed_records,
        last_pass: saved_status.and_then(|s| s.last_pass),
        raw_fallback_count: 0,
    })
}

/// Explicitly disable opt-in for a workspace only if no unresolved hold exists.
pub fn disable_workspace_route(
    state_dir: &Path,
    store: Option<&Store>,
    master_key_override: Option<String>,
) -> Result<bool> {
    let Some(mut config) = DirectS3RouteConfig::load_enabled(state_dir)? else {
        return Ok(false);
    };
    let status = inspect_workspace_route_status(state_dir, store, master_key_override)?;
    ensure!(
        status.unresolved_hold.is_none(),
        "refusing to disable Direct S3 route while unresolved hold exists: {:?}",
        status.unresolved_hold
    );
    // Keep the identity and key parameters: without them nothing could read the
    // packs again, not even after the route is enabled once more.
    config.enabled = false;
    config.save_atomic(state_dir)?;
    Ok(true)
}

#[cfg(test)]
#[path = "direct_s3_route_tests.rs"]
pub(crate) mod tests;
