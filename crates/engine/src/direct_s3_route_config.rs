//! The stored configuration of the packed Direct S3 route, and the bounded JSON
//! files that it and the route state are kept in.
use cloudsync_base::allow_roots::Binding;
use cloudsync_formats::immutable_pack::{Domain, PackBuilder};
use cloudsync_base::large_file_chunk::Limits as ChunkLimits;
use cloudsync_formats::large_file_chunk_policy::LargeFileSplitPolicyV2;
#[cfg(windows)]
use cloudsync_formats::large_file_streaming_chunk::LargeScaleLimits;
use cloudsync_base::processor_policy::Policy as ProcessorPolicy;
use cloudsync_formats::repository_key_codec::PublicParameters;
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Explicit opt-in configuration filename stored inside the Direct workspace `state` directory.
/// Absence of this file means `Admission::LegacyNotEnrolled` (ordinary Direct sync unchanged).
pub const DIRECT_S3_ROUTE_CONFIG_FILE: &str = "direct-s3-processor-route.json";
/// Dedicated state subdirectory for the default P6 session catalog adapter & runtime status.
pub const DIRECT_S3_ROUTE_STATE_DIR: &str = "direct-s3-route-state";
#[doc(hidden)] pub const ROUTE_CONFIG_SCHEMA: u32 = 1;
#[doc(hidden)] pub const MAX_JSON_FILE_BYTES: u64 = 16 * 1024 * 1024;
#[doc(hidden)] pub fn hash_b3(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}
#[doc(hidden)] pub fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
#[doc(hidden)] pub fn random_hex64() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("random digest failed: {e}"))?;
    bytes[0] |= 1;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
#[doc(hidden)] pub fn write_json_atomic_replace<T: Serialize>(path: &Path, value: &T) -> Result<String> {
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
#[doc(hidden)] pub fn read_bounded_json_bytes(path:&Path)->Result<Vec<u8>> {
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
#[doc(hidden)] pub fn read_json_bounded<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    Ok(serde_json::from_slice(&read_bounded_json_bytes(path)?)?)
}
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
    pub fn stored_policy(&self, owner: &Binding) -> (ProcessorPolicy, LargeFileSplitPolicyV2) {
        (self.policy.for_owner(owner.clone()), self.split.for_owner(owner.clone()))
    }

    /// Whether a stored policy has the same rules and revisions. Files in packs
    /// remember the revision of the route, so an old route keeps its own.
    pub fn matches_stored(&self, policy: &ProcessorPolicy, split: Option<&LargeFileSplitPolicyV2>) -> bool {
        let own = self.stored_policy(policy.binding());
        own.0.same_projected_policy(policy) && split.is_none_or(|s| own.1.same_projected_policy(s))
    }

    /// The route, unless it was never enabled or is disabled.
    pub fn load_enabled(state_dir: &Path) -> Result<Option<Self>> {
        Ok(Self::load_if_present(state_dir)?.filter(|c| c.enabled))
    }

    /// Enabling again continues this catalog: its packs can only be read with
    /// the same identity and key parameters.
    pub fn continue_into(&self, binding: &Binding, destination_fingerprint: &str, request: &mut DirectS3RouteEnableRequest) -> Result<()> {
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct S3ConditionalProbeEvidence {
    pub probe_key: String,
    pub create_status: u16,
    pub occupied_create_rejected_status: u16,
    pub update_if_match_status: u16,
    pub stale_if_match_rejected_status: u16,
    pub range_206_status: u16,
    pub range_content_range: String,
    pub wrong_etag_range_rejected_412: bool,
    pub strong_etag_gen1: String,
    pub strong_etag_gen2: String,
    pub probe_cleaned_up: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DirectPackSplitSupport {
    SupportedRemoteConditional {
        evidence: S3ConditionalProbeEvidence,
    },
    SupportedLocalAtomicBaseline {
        note: String,
    },
    ExplicitlyUnsupported {
        reason: String,
    },
    UntestedExplicitlyDisabled {
        reason: String,
    },
}
impl DirectPackSplitSupport {
    pub fn remote_pack_split_enabled(&self) -> bool {
        matches!(self, Self::SupportedRemoteConditional { .. })
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectBackendMatrixRow {
    pub backend_label: String,
    pub backend_scheme: String,
    pub remote_pack_enabled: bool,
    pub remote_split_enabled: bool,
    pub ordinary_sync_preserved: bool,
    pub implicit_raw_fallback: bool,
    pub support: DirectPackSplitSupport,
}
#[derive(Debug)]
pub struct PackCapacityHold {
    object: &'static str,
    bytes: u64,
    limit: u64,
}
impl std::fmt::Display for PackCapacityHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Direct S3 {} capacity HOLD: {} bytes exceeds {} byte limit",
            self.object, self.bytes, self.limit)
    }
}
impl std::error::Error for PackCapacityHold {}
impl PackCapacityHold {
    pub fn check(object: &'static str, bytes: u64, limit: u64) -> Result<()> {
        if bytes > limit {
            return Err(Self { object, bytes, limit }.into());
        }
        Ok(())
    }
}
