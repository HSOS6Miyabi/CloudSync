//! Production Direct S3 host catalog contract and typed HOLD taxonomy.
//!
//! All observations must be supplied by an authenticated, held host owner.
//! Equality here is necessary, not proof that a remote observation is true.
//! Ordinary Direct sync and existing P6 keys are never redirected or modified.

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const SPLIT_NAMESPACE: &str = ".cloudsync-direct/processor-v1/s3-split";
pub const PACK_NAMESPACE: &str = ".cloudsync-direct/processor-v1/s3-pack";
pub const MAX_CATALOG_ROWS: usize = 65_536;

/// Typed HOLD categories for Direct S3 local durable owner / catalog CAS.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldKind {
    /// Owner / workspace / repo / endpoint / root / state / epoch / qualification mismatch.
    OwnerBindingMismatch,
    /// Selection revision, policy revision, split revision, or recipe binding drift.
    PolicyOrSelectionDrift,
    /// Invalid or reserved canonical path, case-alias collision, or logical/source identity conflict.
    PathOrIdentityConflict,
    /// Physical source identity or logical digest/bytes drifted after preparation.
    SourceLateDrift,
    /// Catalog predecessor generation or sealed digest changed (CAS conflict).
    CatalogCasConflict,
    /// Pending intent or operation already exists or mismatches (never replay).
    PendingConflictNoReplay,
    /// Observed remote head / manifest / ETag / generation does not prove prepared candidate.
    RemoteEvidenceMismatch,
    /// Remote reply or local SQLite commit/rollback outcome uncertain (never retry/replay).
    UnknownOutcomeHold,
    /// Partial transition or unverified state detected during reconcile.
    PartialStateHold,
    /// SQLite schema, durability pragma, attached DB, TEMP object, BLOB seal, or chain tampered/drifted.
    StorageIntegrityDrift,
    /// SQLite lock contention / busy abort (clean rejection, zero corruption).
    ConcurrencyBusyHold,
    /// Foreign or unsupported database namespace / refused schema migration.
    NamespaceOrMigrationHold,
}

/// Disposition associated with a `CatalogHold`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldDisposition {
    /// Clean pre-commit rejection; prior durable state is provably unchanged.
    RejectClean,
    /// Protective HOLD: must NEVER replay, overwrite old catalog, or fall back to Raw.
    HoldNoReplay,
}

/// Typed error and durable HOLD record returned by contract and SQLite CAS operations.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogHold {
    pub kind: HoldKind,
    pub disposition: HoldDisposition,
    pub operation: Option<String>,
    pub message: String,
}

impl CatalogHold {
    pub fn reject(kind: HoldKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            disposition: HoldDisposition::RejectClean,
            operation: None,
            message: message.into(),
        }
    }

    pub fn reject_op(
        kind: HoldKind,
        operation: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            disposition: HoldDisposition::RejectClean,
            operation: Some(operation.into()),
            message: message.into(),
        }
    }

    pub fn hold_no_replay(
        kind: HoldKind,
        operation: Option<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            disposition: HoldDisposition::HoldNoReplay,
            operation,
            message: message.into(),
        }
    }

    pub fn into_error(self) -> anyhow::Error {
        anyhow::Error::new(self)
    }
}

impl fmt::Display for CatalogHold {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.operation {
            Some(op) => write!(
                f,
                "direct_s3_catalog_hold[{:?}/{:?}] op={}: {}",
                self.kind, self.disposition, op, self.message
            ),
            None => write!(
                f,
                "direct_s3_catalog_hold[{:?}/{:?}]: {}",
                self.kind, self.disposition, self.message
            ),
        }
    }
}

impl std::error::Error for CatalogHold {}

/// Extract a typed `CatalogHold` from an `anyhow::Error` chain.
pub fn extract_hold(err: &anyhow::Error) -> Option<&CatalogHold> {
    err.downcast_ref::<CatalogHold>()
        .or_else(|| err.chain().find_map(|c| c.downcast_ref::<CatalogHold>()))
}

fn hold_ensure(cond: bool, hold: CatalogHold) -> Result<()> {
    if !cond {
        return Err(hold.into_error());
    }
    Ok(())
}

pub fn is_valid_digest_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn is_strong_etag(s: &str) -> bool {
    s.len() >= 3
        && s.len() <= 256
        && s.starts_with('"')
        && s.ends_with('"')
        && s[1..s.len() - 1]
            .bytes()
            .all(|b| b >= 0x21 && b <= 0x7e && b != b'"')
}

fn digest<T: Serialize>(x: &T) -> Result<String> {
    Ok(blake3::hash(&serde_json::to_vec(x)?).to_hex().to_string())
}

pub fn canonical_path(path: &str) -> Result<String> {
    hold_ensure(
        !path.is_empty() && path.len() <= 4096 && cloudsync_base::model::valid_path(path),
        CatalogHold::reject(
            HoldKind::PathOrIdentityConflict,
            "invalid selected logical path",
        ),
    )?;
    let canonical = path.to_lowercase();
    hold_ensure(
        cloudsync_base::model::valid_path(&canonical)
            && !canonical
                .split('/')
                .any(|c| c == ".cloudsync-direct" || c.starts_with(".cloudsync-upload-")),
        CatalogHold::reject(
            HoldKind::PathOrIdentityConflict,
            "reserved or invalid selected path",
        ),
    )?;
    Ok(canonical)
}

/// Separate logical head domain within the Direct S3 processor namespace.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeadDomain {
    DataSplit,
    DataPack,
}

impl HeadDomain {
    pub fn namespace(self) -> &'static str {
        match self {
            Self::DataSplit => SPLIT_NAMESPACE,
            Self::DataPack => PACK_NAMESPACE,
        }
    }
}

/// Explicit policy, selection, and transform recipe digest binding.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRecipeBinding {
    pub domain: HeadDomain,
    pub selection_digest: String,
    pub policy_digest: String,
    pub recipe_digest: String,
}

impl PolicyRecipeBinding {
    pub fn validate(&self) -> Result<()> {
        hold_ensure(
            [
                &self.selection_digest,
                &self.policy_digest,
                &self.recipe_digest,
            ]
            .iter()
            .all(|v| is_valid_digest_hex(v)),
            CatalogHold::reject(
                HoldKind::PolicyOrSelectionDrift,
                "invalid selection/policy/recipe binding digest",
            ),
        )
    }

    pub fn sealed_digest(&self) -> Result<String> {
        self.validate()?;
        digest(&("direct-s3-policy-recipe-v1", self))
    }
}

/// Complete workspace / repository / endpoint / owner-epoch / policy snapshot.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostSnapshot {
    pub binding_digest: String,
    pub destination_digest: String,
    pub root_identity_digest: String,
    pub state_identity_digest: String,
    pub owner_record_digest: String,
    pub index_epoch_digest: String,
    pub repo_id: String,
    pub qualification_digest: String,
    pub operator_root: String,
    pub selection_revision: u64,
    pub policy_revision: u64,
    pub split_revision: u64,
}

impl HostSnapshot {
    pub fn validate(&self) -> Result<()> {
        hold_ensure(
            [
                &self.binding_digest,
                &self.destination_digest,
                &self.root_identity_digest,
                &self.state_identity_digest,
                &self.owner_record_digest,
                &self.index_epoch_digest,
                &self.repo_id,
                &self.qualification_digest,
            ]
            .iter()
            .all(|v| is_valid_digest_hex(v)),
            CatalogHold::reject(HoldKind::OwnerBindingMismatch, "invalid host identity digest"),
        )?;
        let prefix = &self.operator_root;
        hold_ensure(
            prefix.len() > 2
                && prefix.len() <= 4096
                && prefix.starts_with('/')
                && prefix.ends_with('/')
                && !prefix.contains("//")
                && !prefix.contains('\\')
                && !prefix.chars().any(char::is_control)
                && !prefix.split('/').any(|part| part == "." || part == ".."),
            CatalogHold::reject(
                HoldKind::OwnerBindingMismatch,
                "dedicated non-root operator prefix required",
            ),
        )?;
        Ok(())
    }

    pub fn stable_scope(&self) -> Result<String> {
        self.validate()?;
        digest(&(
            "direct-s3-host-catalog-v1",
            &self.binding_digest,
            &self.destination_digest,
            &self.root_identity_digest,
            &self.state_identity_digest,
            &self.owner_record_digest,
            &self.index_epoch_digest,
            &self.repo_id,
            &self.qualification_digest,
            &self.operator_root,
        ))
    }

    pub fn head_key(&self, domain: HeadDomain, logical_id: &str) -> Result<String> {
        self.validate()?;
        hold_ensure(
            is_valid_digest_hex(logical_id),
            CatalogHold::reject(HoldKind::PathOrIdentityConflict, "invalid logical identity"),
        )?;
        Ok(format!(
            "{}/{}/{}/{}/head",
            domain.namespace(),
            self.binding_digest,
            self.repo_id,
            logical_id
        ))
    }

    // Proposed new namespace only. Existing P6 keys are never redirected.
    // A production issuer must separately prove this namespace is excluded
    // from ordinary Direct scans and does not contain unowned existing data.
    pub fn split_head_key(&self, logical_id: &str) -> Result<String> {
        self.head_key(HeadDomain::DataSplit, logical_id)
    }

    pub fn pack_head_key(&self, logical_id: &str) -> Result<String> {
        self.head_key(HeadDomain::DataPack, logical_id)
    }

    /// Compare two `HostSnapshot` instances, returning a typed `CatalogHold`
    /// distinguishing owner/epoch drift from selection/policy/split revision drift.
    pub fn verify_matches(&self, current: &HostSnapshot) -> Result<()> {
        self.validate()?;
        current.validate()?;
        if self == current {
            return Ok(());
        }
        let owner_changed = self.binding_digest != current.binding_digest
            || self.destination_digest != current.destination_digest
            || self.root_identity_digest != current.root_identity_digest
            || self.state_identity_digest != current.state_identity_digest
            || self.owner_record_digest != current.owner_record_digest
            || self.index_epoch_digest != current.index_epoch_digest
            || self.repo_id != current.repo_id
            || self.qualification_digest != current.qualification_digest
            || self.operator_root != current.operator_root;
        if owner_changed {
            return Err(CatalogHold::reject(
                HoldKind::OwnerBindingMismatch,
                "current host owner, workspace, repo, endpoint, or epoch changed",
            )
            .into_error());
        }
        Err(CatalogHold::reject(
            HoldKind::PolicyOrSelectionDrift,
            "current selection, policy, or split revision changed",
        )
        .into_error())
    }
}

// Cold wire strings are checked before retaining their owned allocation.
// serde_json may use bounded scratch space for escaped strings; the enclosing
// input has its own byte cap and exact canonical re-encoding requirement.
fn cold_text<'de, D: serde::Deserializer<'de>>(
    d: D,
    max: usize,
    check: fn(&str) -> bool,
) -> std::result::Result<String, D::Error> {
    struct CheckedText {
        max: usize,
        check: fn(&str) -> bool,
    }
    impl<'de> serde::de::Visitor<'de> for CheckedText {
        type Value = String;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "qualified cold text of at most {} bytes", self.max)
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<String, E> {
            if v.len() > self.max || !(self.check)(v) {
                return Err(E::custom("cold text extent or value"));
            }
            Ok(v.to_owned())
        }
    }
    d.deserialize_str(CheckedText { max, check })
}
fn cold_digest<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    cold_text(d, 64, is_valid_digest_hex)
}
fn cold_path<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    cold_text(d, 4096, |p| canonical_path(p).is_ok())
}
fn cold_key<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    cold_text(d, 256, |k| {
        k.starts_with(SPLIT_NAMESPACE) && k.ends_with("/head")
    })
}
fn cold_etag<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    cold_text(d, 256, is_strong_etag)
}
fn cold_positive<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<u64, D::Error> {
    let n = u64::deserialize(d)?;
    if n == 0 {
        return Err(serde::de::Error::custom("cold positive integer required"));
    }
    Ok(n)
}

/// Prepared generation-1 split candidate for a fresh logical path.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FreshSplit {
    #[serde(deserialize_with = "cold_path")]
    pub path: String,
    #[serde(deserialize_with = "cold_digest")]
    pub logical_id: String,
    #[serde(deserialize_with = "cold_digest")]
    pub source_identity_digest: String,
    #[serde(deserialize_with = "cold_digest")]
    pub logical_digest: String,
    #[serde(deserialize_with = "cold_positive")]
    pub logical_bytes: u64,
    #[serde(deserialize_with = "cold_digest")]
    pub prepared_manifest_digest: String,
    #[serde(deserialize_with = "cold_digest")]
    pub prepared_head_digest: String,
}

impl FreshSplit {
    pub fn validate(&self) -> Result<String> {
        hold_ensure(
            [
                &self.logical_id,
                &self.source_identity_digest,
                &self.logical_digest,
                &self.prepared_manifest_digest,
                &self.prepared_head_digest,
            ]
            .iter()
            .all(|v| is_valid_digest_hex(v))
                && self.logical_bytes > 0,
            CatalogHold::reject(
                HoldKind::SourceLateDrift,
                "invalid held prepared split candidate",
            ),
        )?;
        canonical_path(&self.path)
    }
}

/// Compact verifiable seal of a prior head/manifest/ETag state.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeadSeal {
    pub key: String,
    pub generation: u64,
    pub manifest_digest: String,
    pub head_digest: String,
    pub etag: String,
    pub policy_revision: u64,
    pub split_revision: u64,
}

impl HeadSeal {
    pub fn from_observed(obs: &ObservedSplitHead) -> Self {
        Self {
            key: obs.key.clone(),
            generation: obs.generation,
            manifest_digest: obs.manifest_digest.clone(),
            head_digest: obs.head_digest.clone(),
            etag: obs.etag.clone(),
            policy_revision: obs.policy_revision,
            split_revision: obs.split_revision,
        }
    }

    pub fn validate(&self) -> Result<()> {
        hold_ensure(
            self.generation > 0
                && !self.key.is_empty()
                && is_valid_digest_hex(&self.manifest_digest)
                && is_valid_digest_hex(&self.head_digest)
                && is_strong_etag(&self.etag),
            CatalogHold::reject(HoldKind::RemoteEvidenceMismatch, "invalid head seal"),
        )
    }

    pub fn sealed_digest(&self) -> Result<String> {
        self.validate()?;
        digest(&("direct-s3-head-seal-v1", self))
    }
}

/// Prepared generation N -> N+1 candidate for an existing logical path,
/// binding the exact prior head/manifest/ETag seal and policy/recipe digest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateSplit {
    pub path: String,
    pub logical_id: String,
    pub source_identity_digest: String,
    pub logical_digest: String,
    pub logical_bytes: u64,
    pub prepared_manifest_digest: String,
    pub prepared_head_digest: String,
    pub prior_head: ObservedSplitHead,
    pub recipe: PolicyRecipeBinding,
}

impl UpdateSplit {
    pub fn next_generation(&self) -> Result<u64> {
        self.prior_head.generation.checked_add(1).ok_or_else(|| {
            CatalogHold::reject(
                HoldKind::CatalogCasConflict,
                "split head generation overflow",
            )
            .into_error()
        })
    }

    pub fn prior_seal(&self) -> HeadSeal {
        HeadSeal::from_observed(&self.prior_head)
    }

    pub fn validate(&self, host: &HostSnapshot) -> Result<String> {
        self.recipe.validate()?;
        hold_ensure(
            [
                &self.logical_id,
                &self.source_identity_digest,
                &self.logical_digest,
                &self.prepared_manifest_digest,
                &self.prepared_head_digest,
            ]
            .iter()
            .all(|v| is_valid_digest_hex(v))
                && self.logical_bytes > 0,
            CatalogHold::reject(
                HoldKind::SourceLateDrift,
                "invalid held prepared update candidate",
            ),
        )?;
        let path_key = canonical_path(&self.path)?;
        let prior_path_key = self.prior_head.validate_for_host(host)?;
        hold_ensure(
            prior_path_key == path_key
                && self.prior_head.path == self.path
                && self.prior_head.logical_id == self.logical_id,
            CatalogHold::reject(
                HoldKind::PathOrIdentityConflict,
                "update candidate path or logical identity does not match prior head",
            ),
        )?;
        let _ = self.next_generation()?;
        Ok(path_key)
    }
}

/// Unified prepared candidate for either a fresh generation-1 commit or a
/// generation N -> N+1 update.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CatalogCandidate {
    Fresh(FreshSplit),
    Update(UpdateSplit),
}

/// Authenticated remote split head observation (exact 12-field wire shape
/// preserved for full compatibility with `2f3df7b` and `ba36e7e`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedSplitHead {
    #[serde(deserialize_with = "cold_key")]
    pub key: String,
    #[serde(deserialize_with = "cold_positive")]
    pub generation: u64,
    #[serde(deserialize_with = "cold_path")]
    pub path: String,
    #[serde(deserialize_with = "cold_digest")]
    pub logical_id: String,
    #[serde(deserialize_with = "cold_digest")]
    pub source_identity_digest: String,
    #[serde(deserialize_with = "cold_digest")]
    pub logical_digest: String,
    #[serde(deserialize_with = "cold_positive")]
    pub logical_bytes: u64,
    #[serde(deserialize_with = "cold_digest")]
    pub manifest_digest: String,
    #[serde(deserialize_with = "cold_digest")]
    pub head_digest: String,
    #[serde(deserialize_with = "cold_etag")]
    pub etag: String,
    pub policy_revision: u64,
    pub split_revision: u64,
}

impl ObservedSplitHead {
    pub fn head_seal(&self) -> HeadSeal {
        HeadSeal::from_observed(self)
    }

    pub fn validate_for_host(&self, host: &HostSnapshot) -> Result<String> {
        let expected_key = host.split_head_key(&self.logical_id)?;
        hold_ensure(
            self.generation > 0
                && self.logical_bytes > 0
                && is_strong_etag(&self.etag)
                && [
                    &self.logical_id,
                    &self.source_identity_digest,
                    &self.logical_digest,
                    &self.manifest_digest,
                    &self.head_digest,
                ]
                .iter()
                .all(|v| is_valid_digest_hex(v))
                && self.key == expected_key,
            CatalogHold::reject(
                HoldKind::RemoteEvidenceMismatch,
                "invalid split head observation",
            ),
        )?;
        canonical_path(&self.path)
    }

    /// Zero-allocation host-prefix validation used inside `Catalog::validate`
    /// after `host` has already been validated once.
    fn validate_with_prefix(&self, split_key_prefix: &str) -> Result<String> {
        let key_ok = self
            .key
            .strip_prefix(split_key_prefix)
            .and_then(|rest| rest.strip_suffix("/head"))
            == Some(self.logical_id.as_str());
        hold_ensure(
            self.generation > 0
                && self.logical_bytes > 0
                && is_strong_etag(&self.etag)
                && [
                    &self.logical_id,
                    &self.source_identity_digest,
                    &self.logical_digest,
                    &self.manifest_digest,
                    &self.head_digest,
                ]
                .iter()
                .all(|v| is_valid_digest_hex(v))
                && key_ok,
            CatalogHold::reject(
                HoldKind::RemoteEvidenceMismatch,
                "invalid split head observation",
            ),
        )?;
        canonical_path(&self.path)
    }

    fn validate(&self, host: &HostSnapshot) -> Result<String> {
        self.validate_for_host(host)
    }
}

/// Verified remote HTTP head evidence bridge consumed from R2-4 conditional
/// S3 publication and independent readback.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteHeadEvidence {
    pub observed: ObservedSplitHead,
    pub http_status: u16,
    /// Conditional header verified on the wire, e.g. `If-None-Match: *` or `If-Match: "<etag>"`.
    pub request_condition: String,
    /// Strong quoted `ETag` returned by the S3 HTTP response.
    pub response_etag: String,
    /// BLAKE3 hex digest of the independently read-back remote head body bytes.
    pub verified_head_body_digest: String,
    /// Optional explicit policy & recipe binding verified alongside the head.
    pub recipe: Option<PolicyRecipeBinding>,
}

impl RemoteHeadEvidence {
    pub fn validate(&self, host: &HostSnapshot, prior_etag: Option<&str>) -> Result<()> {
        self.observed.validate_for_host(host)?;
        hold_ensure(
            matches!(self.http_status, 200 | 201),
            CatalogHold::hold_no_replay(
                HoldKind::RemoteEvidenceMismatch,
                None,
                format!("remote HTTP status {} does not prove committed head", self.http_status),
            ),
        )?;
        hold_ensure(
            is_strong_etag(&self.response_etag) && self.response_etag == self.observed.etag,
            CatalogHold::hold_no_replay(
                HoldKind::RemoteEvidenceMismatch,
                None,
                "remote HTTP ETag does not match observed head ETag",
            ),
        )?;
        hold_ensure(
            is_valid_digest_hex(&self.verified_head_body_digest)
                && self.verified_head_body_digest == self.observed.head_digest,
            CatalogHold::hold_no_replay(
                HoldKind::RemoteEvidenceMismatch,
                None,
                "remote HTTP head body digest does not match observed head digest",
            ),
        )?;
        match prior_etag {
            None => {
                hold_ensure(
                    self.observed.generation == 1
                        && self.request_condition == "If-None-Match: *",
                    CatalogHold::hold_no_replay(
                        HoldKind::RemoteEvidenceMismatch,
                        None,
                        "fresh generation-1 remote evidence requires If-None-Match: *",
                    ),
                )?;
            }
            Some(prev) => {
                hold_ensure(
                    is_strong_etag(prev)
                        && self.observed.generation > 1
                        && self.request_condition == format!("If-Match: {prev}"),
                    CatalogHold::hold_no_replay(
                        HoldKind::RemoteEvidenceMismatch,
                        None,
                        "update remote evidence requires exact If-Match on prior strong ETag",
                    ),
                )?;
            }
        }
        if let Some(recipe) = &self.recipe {
            recipe.validate()?;
        }
        Ok(())
    }
}

/// Sealed catalog snapshot bound to a single `HostSnapshot` scope.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    host_scope: String,
    generation: u64,
    rows: BTreeMap<String, ObservedSplitHead>,
}

impl Catalog {
    // Only a draft empty value. Not a provider census and not index creation.
    pub fn empty_draft(host: &HostSnapshot) -> Result<Self> {
        Ok(Self {
            host_scope: host.stable_scope()?,
            generation: 0,
            rows: BTreeMap::new(),
        })
    }

    pub fn host_scope(&self) -> &str {
        &self.host_scope
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn rows(&self) -> &BTreeMap<String, ObservedSplitHead> {
        &self.rows
    }

    pub fn get_path(&self, path: &str) -> Result<Option<&ObservedSplitHead>> {
        let key = canonical_path(path)?;
        Ok(self.rows.get(&key))
    }

    pub fn get_by_logical_id(&self, logical_id: &str) -> Option<&ObservedSplitHead> {
        self.rows.values().find(|row| row.logical_id == logical_id)
    }

    pub fn validate(&self, host: &HostSnapshot) -> Result<()> {
        let expected_scope = host.stable_scope()?;
        hold_ensure(
            self.host_scope == expected_scope,
            CatalogHold::reject(HoldKind::OwnerBindingMismatch, "catalog owner scope mismatch"),
        )?;
        hold_ensure(
            self.rows.len() <= MAX_CATALOG_ROWS,
            CatalogHold::reject(HoldKind::StorageIntegrityDrift, "catalog row bound exceeded"),
        )?;
        hold_ensure(
            (self.generation == 0) == self.rows.is_empty(),
            CatalogHold::reject(
                HoldKind::StorageIntegrityDrift,
                "invalid empty catalog generation",
            ),
        )?;
        let split_key_prefix = format!(
            "{SPLIT_NAMESPACE}/{}/{}/",
            host.binding_digest, host.repo_id
        );
        let mut ids = BTreeSet::new();
        let mut sources = BTreeSet::new();
        for (path, row) in &self.rows {
            let canonical = row.validate_with_prefix(&split_key_prefix)?;
            hold_ensure(
                canonical == *path
                    && ids.insert(&row.logical_id)
                    && sources.insert(&row.source_identity_digest),
                CatalogHold::reject(
                    HoldKind::PathOrIdentityConflict,
                    "duplicate logical/source identity or path projection",
                ),
            )?;
        }
        Ok(())
    }
    // Only the detached fresh-only catalog is restorable. The independently
    // qualified current host is mandatory; serialized identity is not authority.
    #[allow(dead_code)]
    pub(crate) fn recover_cold(
        host: &HostSnapshot,
        raw: &[u8],
        seal: &str,
        generation: i64,
    ) -> Result<Self> {
        #[derive(Deserialize)]
        #[serde(transparent)]
        struct ColdPath(#[serde(deserialize_with = "cold_path")] String);
        struct ColdRows(BTreeMap<String, ObservedSplitHead>);
        impl<'de> Deserialize<'de> for ColdRows {
            fn deserialize<D: serde::Deserializer<'de>>(
                d: D,
            ) -> std::result::Result<Self, D::Error> {
                struct Rows;
                impl<'de> serde::de::Visitor<'de> for Rows {
                    type Value = ColdRows;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        write!(f, "bounded unique canonical fresh rows")
                    }
                    fn visit_map<A: serde::de::MapAccess<'de>>(
                        self,
                        mut map: A,
                    ) -> std::result::Result<Self::Value, A::Error> {
                        let mut rows = BTreeMap::new();
                        while let Some(ColdPath(path)) = map.next_key::<ColdPath>()? {
                            if rows.len() >= MAX_CATALOG_ROWS
                                || rows.contains_key(&path)
                                || canonical_path(&path).ok().as_deref() != Some(path.as_str())
                            {
                                return Err(serde::de::Error::custom(
                                    "cold row count, duplicate or path",
                                ));
                            }
                            let row: ObservedSplitHead = map.next_value()?;
                            if row.generation != 1 {
                                return Err(serde::de::Error::custom(
                                    "cold row not fresh generation",
                                ));
                            }
                            rows.insert(path, row);
                        }
                        Ok(ColdRows(rows))
                    }
                }
                d.deserialize_map(Rows)
            }
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct ColdCatalog {
            #[serde(deserialize_with = "cold_digest")]
            host_scope: String,
            generation: u64,
            rows: ColdRows,
        }
        ensure!(
            !raw.is_empty()
                && raw.len() <= 16 * 1024 * 1024
                && is_valid_digest_hex(seal)
                && blake3::hash(raw).to_hex().as_str() == seal,
            "cold catalog extent/digest mismatch"
        );
        let generation = u64::try_from(generation).context("cold catalog generation invalid")?;
        ensure!(
            generation <= MAX_CATALOG_ROWS as u64,
            "cold catalog generation exceeds bound"
        );
        let wire: ColdCatalog = serde_json::from_slice(raw)?;
        ensure!(
            wire.generation == generation
                && generation == wire.rows.0.len() as u64
                && wire.rows.0.values().all(|r| r.generation == 1),
            "cold fresh-only generation/count mismatch"
        );
        let restored = Self {
            host_scope: wire.host_scope,
            generation: wire.generation,
            rows: wire.rows.0,
        };
        restored.validate(host)?;
        ensure!(
            serde_json::to_vec(&restored)? == raw && restored.sealed_digest(host)? == seal,
            "cold catalog is not exact canonical bytes"
        );
        Ok(restored)
    }

    #[allow(dead_code)]
    pub(crate) fn contains_exact_head(
        &self,
        host: &HostSnapshot,
        observed: &ObservedSplitHead,
    ) -> Result<bool> {
        self.validate(host)?;
        let path = observed.validate(host)?;
        Ok(self.rows.get(&path) == Some(observed))
    }

    pub fn sealed_digest(&self, host: &HostSnapshot) -> Result<String> {
        self.validate(host)?;
        digest(self)
    }

    /// Validate, canonical-serialize once, and compute the BLAKE3 seal in a single pass.
    pub(crate) fn serialize_verified(&self, host: &HostSnapshot) -> Result<(Vec<u8>, String)> {
        self.validate(host)?;
        let raw = serde_json::to_vec(self)?;
        let seal = blake3::hash(&raw).to_hex().to_string();
        Ok((raw, seal))
    }

    /// Cold-reconstruct and cryptographically verify a `Catalog` from persisted
    /// canonical bytes and expected BLAKE3 seal.
    pub fn decode_verified(host: &HostSnapshot, raw: &[u8], expected_seal: &str) -> Result<Self> {
        hold_ensure(
            !raw.is_empty()
                && is_valid_digest_hex(expected_seal)
                && blake3::hash(raw).to_hex().as_str() == expected_seal,
            CatalogHold::hold_no_replay(
                HoldKind::StorageIntegrityDrift,
                None,
                "stored catalog bytes do not match seal",
            ),
        )?;
        let decoded: Self = serde_json::from_slice(raw).map_err(|e| {
            CatalogHold::hold_no_replay(
                HoldKind::StorageIntegrityDrift,
                None,
                format!("stored catalog JSON corrupted: {e}"),
            )
            .into_error()
        })?;
        let reencoded = serde_json::to_vec(&decoded)?;
        hold_ensure(
            reencoded == raw,
            CatalogHold::hold_no_replay(
                HoldKind::StorageIntegrityDrift,
                None,
                "stored catalog bytes are non-canonical",
            ),
        )?;
        // `reencoded == raw` and `blake3(raw) == expected_seal` are already verified above;
        // validating invariants avoids a redundant second JSON serialization + hash.
        decoded.validate(host)?;
        Ok(decoded)
    }
}

/// Planned fresh generation-1 transition bound to exact owner, catalog predecessor, and held source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FreshDraft {
    host: HostSnapshot,
    prior_catalog_digest: String,
    prior_catalog_generation: u64,
    selected: FreshSplit,
    path_key: String,
    head_key: String,
}

impl FreshDraft {
    pub fn host(&self) -> &HostSnapshot {
        &self.host
    }
    pub fn prior_catalog_digest(&self) -> &str {
        &self.prior_catalog_digest
    }
    pub fn prior_catalog_generation(&self) -> u64 {
        self.prior_catalog_generation
    }
    pub fn selected(&self) -> &FreshSplit {
        &self.selected
    }
    pub fn path_key(&self) -> &str {
        &self.path_key
    }
    pub fn head_key(&self) -> &str {
        &self.head_key
    }

    pub(crate) fn plan_with_verified_prior(
        expected: &HostSnapshot,
        current: &HostSnapshot,
        catalog: &Catalog,
        verified_prior_digest: &str,
        expected_catalog_digest: &str,
        selected: FreshSplit,
        observed_head: Option<&ObservedSplitHead>,
    ) -> Result<Self> {
        expected.verify_matches(current)?;
        let path_key = selected.validate()?;
        hold_ensure(
            verified_prior_digest == expected_catalog_digest,
            CatalogHold::reject(HoldKind::CatalogCasConflict, "catalog predecessor changed"),
        )?;
        hold_ensure(
            observed_head.is_none(),
            CatalogHold::reject(
                HoldKind::RemoteEvidenceMismatch,
                "remote head not absent for fresh generation-1 plan",
            ),
        )?;
        hold_ensure(
            catalog.rows.len() < MAX_CATALOG_ROWS
                && !catalog.rows.contains_key(&path_key)
                && !catalog.rows.values().any(|x| {
                    x.logical_id == selected.logical_id
                        || x.source_identity_digest == selected.source_identity_digest
                }),
            CatalogHold::reject(
                HoldKind::PathOrIdentityConflict,
                "fresh path or logical/source identity already has history",
            ),
        )?;
        let head_key = current.split_head_key(&selected.logical_id)?;
        Ok(Self {
            host: current.clone(),
            prior_catalog_digest: verified_prior_digest.to_owned(),
            prior_catalog_generation: catalog.generation,
            selected,
            path_key,
            head_key,
        })
    }

    pub(crate) fn commit_delta_with_verified_prior(
        &self,
        current: &HostSnapshot,
        catalog: &Catalog,
        verified_prior_digest: &str,
        current_selected: &FreshSplit,
        observed: &ObservedSplitHead,
    ) -> Result<(CatalogDelta, Vec<u8>)> {
        self.host.verify_matches(current)?;
        hold_ensure(
            &self.selected == current_selected,
            CatalogHold::hold_no_replay(
                HoldKind::SourceLateDrift,
                None,
                "held source changed between preparation and commit",
            ),
        )?;
        hold_ensure(
            catalog.generation == self.prior_catalog_generation
                && verified_prior_digest == self.prior_catalog_digest,
            CatalogHold::reject(
                HoldKind::CatalogCasConflict,
                "catalog CAS predecessor changed",
            ),
        )?;
        hold_ensure(
            observed.validate(current)? == self.path_key
                && observed.key == self.head_key
                && observed.path == self.selected.path
                && observed.generation == 1
                && observed.logical_id == self.selected.logical_id
                && observed.source_identity_digest == self.selected.source_identity_digest
                && observed.logical_digest == self.selected.logical_digest
                && observed.logical_bytes == self.selected.logical_bytes
                && observed.manifest_digest == self.selected.prepared_manifest_digest
                && observed.head_digest == self.selected.prepared_head_digest
                && observed.policy_revision == current.policy_revision
                && observed.split_revision == current.split_revision,
            CatalogHold::hold_no_replay(
                HoldKind::RemoteEvidenceMismatch,
                None,
                "observed head does not prove the exact prepared generation",
            ),
        )?;
        let mut next = catalog.clone();
        hold_ensure(
            next.rows
                .insert(self.path_key.clone(), observed.clone())
                .is_none(),
            CatalogHold::reject(HoldKind::PathOrIdentityConflict, "fresh path already exists"),
        )?;
        next.generation = next
            .generation
            .checked_add(1)
            .context("catalog generation overflow")?;
        let (next_raw, next_digest) = next.serialize_verified(current)?;
        Ok((
            CatalogDelta {
                expected_catalog_digest: self.prior_catalog_digest.clone(),
                next_digest,
                next,
            },
            next_raw,
        ))
    }

    // Neither an absent head observation nor an empty catalog is authority:
    // the future issuer must independently observe and fence both.
    pub fn plan(
        expected: &HostSnapshot,
        current: &HostSnapshot,
        catalog: &Catalog,
        expected_catalog_digest: &str,
        selected: FreshSplit,
        observed_head: Option<&ObservedSplitHead>,
    ) -> Result<Self> {
        expected.verify_matches(current)?;
        let path_key = selected.validate()?;
        let prior_catalog_digest = catalog.sealed_digest(current)?;
        hold_ensure(
            prior_catalog_digest == expected_catalog_digest,
            CatalogHold::reject(HoldKind::CatalogCasConflict, "catalog predecessor changed"),
        )?;
        hold_ensure(
            observed_head.is_none(),
            CatalogHold::reject(
                HoldKind::RemoteEvidenceMismatch,
                "remote head not absent for fresh generation-1 plan",
            ),
        )?;
        hold_ensure(
            catalog.rows.len() < MAX_CATALOG_ROWS
                && !catalog.rows.contains_key(&path_key)
                && !catalog.rows.values().any(|x| {
                    x.logical_id == selected.logical_id
                        || x.source_identity_digest == selected.source_identity_digest
                }),
            CatalogHold::reject(
                HoldKind::PathOrIdentityConflict,
                "fresh path or logical/source identity already has history",
            ),
        )?;
        let head_key = current.split_head_key(&selected.logical_id)?;
        Ok(Self {
            host: current.clone(),
            prior_catalog_digest,
            prior_catalog_generation: catalog.generation,
            selected,
            path_key,
            head_key,
        })
    }

    // Reconcile only an independently observed exact committed head; this
    // returns a proposed in-memory delta. No SQL, filesystem or provider
    // writes. Caller must CAS prior catalog + pending in one transaction.
    pub fn observed_commit_delta(
        &self,
        current: &HostSnapshot,
        catalog: &Catalog,
        current_selected: &FreshSplit,
        observed: &ObservedSplitHead,
    ) -> Result<CatalogDelta> {
        self.host.verify_matches(current)?;
        hold_ensure(
            &self.selected == current_selected,
            CatalogHold::hold_no_replay(
                HoldKind::SourceLateDrift,
                None,
                "held source changed between preparation and commit",
            ),
        )?;
        hold_ensure(
            catalog.generation == self.prior_catalog_generation
                && catalog.sealed_digest(current)? == self.prior_catalog_digest,
            CatalogHold::reject(
                HoldKind::CatalogCasConflict,
                "catalog CAS predecessor changed",
            ),
        )?;
        hold_ensure(
            observed.validate(current)? == self.path_key
                && observed.key == self.head_key
                && observed.path == self.selected.path
                && observed.generation == 1
                && observed.logical_id == self.selected.logical_id
                && observed.source_identity_digest == self.selected.source_identity_digest
                && observed.logical_digest == self.selected.logical_digest
                && observed.logical_bytes == self.selected.logical_bytes
                && observed.manifest_digest == self.selected.prepared_manifest_digest
                && observed.head_digest == self.selected.prepared_head_digest
                && observed.policy_revision == current.policy_revision
                && observed.split_revision == current.split_revision,
            CatalogHold::hold_no_replay(
                HoldKind::RemoteEvidenceMismatch,
                None,
                "observed head does not prove the exact prepared generation",
            ),
        )?;
        let mut next = catalog.clone();
        hold_ensure(
            next.rows
                .insert(self.path_key.clone(), observed.clone())
                .is_none(),
            CatalogHold::reject(HoldKind::PathOrIdentityConflict, "fresh path already exists"),
        )?;
        next.generation = next
            .generation
            .checked_add(1)
            .context("catalog generation overflow")?;
        let next_digest = next.sealed_digest(current)?;
        Ok(CatalogDelta {
            expected_catalog_digest: self.prior_catalog_digest.clone(),
            next_digest,
            next,
        })
    }
}

/// Planned generation N -> N+1 transition for an existing logical path,
/// fencing exact owner, prior catalog, prior head/manifest/ETag seal, and recipe.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpdateDraft {
    host: HostSnapshot,
    prior_catalog_digest: String,
    prior_catalog_generation: u64,
    selected: UpdateSplit,
    path_key: String,
    head_key: String,
}

impl UpdateDraft {
    pub fn host(&self) -> &HostSnapshot {
        &self.host
    }
    pub fn prior_catalog_digest(&self) -> &str {
        &self.prior_catalog_digest
    }
    pub fn prior_catalog_generation(&self) -> u64 {
        self.prior_catalog_generation
    }
    pub fn selected(&self) -> &UpdateSplit {
        &self.selected
    }
    pub fn path_key(&self) -> &str {
        &self.path_key
    }
    pub fn head_key(&self) -> &str {
        &self.head_key
    }

    pub(crate) fn plan_with_verified_prior(
        expected: &HostSnapshot,
        current: &HostSnapshot,
        catalog: &Catalog,
        verified_prior_digest: &str,
        expected_catalog_digest: &str,
        selected: UpdateSplit,
        observed_prior_head: &ObservedSplitHead,
    ) -> Result<Self> {
        expected.verify_matches(current)?;
        let path_key = selected.validate(current)?;
        hold_ensure(
            verified_prior_digest == expected_catalog_digest,
            CatalogHold::reject(HoldKind::CatalogCasConflict, "catalog predecessor changed"),
        )?;
        let stored_prior = catalog.rows.get(&path_key).ok_or_else(|| {
            CatalogHold::reject(
                HoldKind::PathOrIdentityConflict,
                "update path missing from current catalog",
            )
            .into_error()
        })?;
        hold_ensure(
            stored_prior == &selected.prior_head && observed_prior_head == &selected.prior_head,
            CatalogHold::reject(
                HoldKind::RemoteEvidenceMismatch,
                "observed or catalog prior head/manifest/seal does not match expected predecessor",
            ),
        )?;
        hold_ensure(
            !catalog.rows.iter().any(|(k, row)| {
                k != &path_key
                    && (row.logical_id == selected.logical_id
                        || row.source_identity_digest == selected.source_identity_digest)
            }),
            CatalogHold::reject(
                HoldKind::PathOrIdentityConflict,
                "update logical or source identity collides with another catalog row",
            ),
        )?;
        let head_key = current.split_head_key(&selected.logical_id)?;
        Ok(Self {
            host: current.clone(),
            prior_catalog_digest: verified_prior_digest.to_owned(),
            prior_catalog_generation: catalog.generation,
            selected,
            path_key,
            head_key,
        })
    }

    pub(crate) fn commit_delta_with_verified_prior(
        &self,
        current: &HostSnapshot,
        catalog: &Catalog,
        verified_prior_digest: &str,
        current_selected: &UpdateSplit,
        observed: &ObservedSplitHead,
    ) -> Result<(CatalogDelta, Vec<u8>)> {
        self.host.verify_matches(current)?;
        if self.selected.recipe != current_selected.recipe {
            return Err(CatalogHold::hold_no_replay(
                HoldKind::PolicyOrSelectionDrift,
                None,
                "policy/recipe binding changed between preparation and commit",
            )
            .into_error());
        }
        hold_ensure(
            &self.selected == current_selected,
            CatalogHold::hold_no_replay(
                HoldKind::SourceLateDrift,
                None,
                "held source or prior head binding changed between preparation and commit",
            ),
        )?;
        hold_ensure(
            catalog.generation == self.prior_catalog_generation
                && verified_prior_digest == self.prior_catalog_digest,
            CatalogHold::reject(
                HoldKind::CatalogCasConflict,
                "catalog CAS predecessor changed",
            ),
        )?;
        hold_ensure(
            catalog.rows.get(&self.path_key) == Some(&self.selected.prior_head),
            CatalogHold::reject(
                HoldKind::CatalogCasConflict,
                "catalog prior row changed before update CAS",
            ),
        )?;
        let expected_gen = self.selected.next_generation()?;
        hold_ensure(
            observed.validate(current)? == self.path_key
                && observed.key == self.head_key
                && observed.path == self.selected.path
                && observed.generation == expected_gen
                && observed.logical_id == self.selected.logical_id
                && observed.source_identity_digest == self.selected.source_identity_digest
                && observed.logical_digest == self.selected.logical_digest
                && observed.logical_bytes == self.selected.logical_bytes
                && observed.manifest_digest == self.selected.prepared_manifest_digest
                && observed.head_digest == self.selected.prepared_head_digest
                && observed.policy_revision == current.policy_revision
                && observed.split_revision == current.split_revision,
            CatalogHold::hold_no_replay(
                HoldKind::RemoteEvidenceMismatch,
                None,
                "observed update head does not prove exact next generation",
            ),
        )?;
        let mut next = catalog.clone();
        let replaced = next.rows.insert(self.path_key.clone(), observed.clone());
        hold_ensure(
            replaced.as_ref() == Some(&self.selected.prior_head),
            CatalogHold::reject(
                HoldKind::CatalogCasConflict,
                "replaced catalog row did not match prior head",
            ),
        )?;
        next.generation = next
            .generation
            .checked_add(1)
            .context("catalog generation overflow")?;
        let (next_raw, next_digest) = next.serialize_verified(current)?;
        Ok((
            CatalogDelta {
                expected_catalog_digest: self.prior_catalog_digest.clone(),
                next_digest,
                next,
            },
            next_raw,
        ))
    }

    pub fn plan(
        expected: &HostSnapshot,
        current: &HostSnapshot,
        catalog: &Catalog,
        expected_catalog_digest: &str,
        selected: UpdateSplit,
        observed_prior_head: &ObservedSplitHead,
    ) -> Result<Self> {
        expected.verify_matches(current)?;
        let path_key = selected.validate(current)?;
        let prior_catalog_digest = catalog.sealed_digest(current)?;
        hold_ensure(
            prior_catalog_digest == expected_catalog_digest,
            CatalogHold::reject(HoldKind::CatalogCasConflict, "catalog predecessor changed"),
        )?;
        let stored_prior = catalog.rows.get(&path_key).ok_or_else(|| {
            CatalogHold::reject(
                HoldKind::PathOrIdentityConflict,
                "update path missing from current catalog",
            )
            .into_error()
        })?;
        hold_ensure(
            stored_prior == &selected.prior_head && observed_prior_head == &selected.prior_head,
            CatalogHold::reject(
                HoldKind::RemoteEvidenceMismatch,
                "observed or catalog prior head/manifest/seal does not match expected predecessor",
            ),
        )?;
        hold_ensure(
            !catalog.rows.iter().any(|(k, row)| {
                k != &path_key
                    && (row.logical_id == selected.logical_id
                        || row.source_identity_digest == selected.source_identity_digest)
            }),
            CatalogHold::reject(
                HoldKind::PathOrIdentityConflict,
                "update logical or source identity collides with another catalog row",
            ),
        )?;
        let head_key = current.split_head_key(&selected.logical_id)?;
        Ok(Self {
            host: current.clone(),
            prior_catalog_digest,
            prior_catalog_generation: catalog.generation,
            selected,
            path_key,
            head_key,
        })
    }

    pub fn observed_commit_delta(
        &self,
        current: &HostSnapshot,
        catalog: &Catalog,
        current_selected: &UpdateSplit,
        observed: &ObservedSplitHead,
    ) -> Result<CatalogDelta> {
        self.host.verify_matches(current)?;
        if self.selected.recipe != current_selected.recipe {
            return Err(CatalogHold::hold_no_replay(
                HoldKind::PolicyOrSelectionDrift,
                None,
                "policy/recipe binding changed between preparation and commit",
            )
            .into_error());
        }
        hold_ensure(
            &self.selected == current_selected,
            CatalogHold::hold_no_replay(
                HoldKind::SourceLateDrift,
                None,
                "held source or prior head binding changed between preparation and commit",
            ),
        )?;
        hold_ensure(
            catalog.generation == self.prior_catalog_generation
                && catalog.sealed_digest(current)? == self.prior_catalog_digest,
            CatalogHold::reject(
                HoldKind::CatalogCasConflict,
                "catalog CAS predecessor changed",
            ),
        )?;
        hold_ensure(
            catalog.rows.get(&self.path_key) == Some(&self.selected.prior_head),
            CatalogHold::reject(
                HoldKind::CatalogCasConflict,
                "catalog prior row changed before update CAS",
            ),
        )?;
        let expected_gen = self.selected.next_generation()?;
        hold_ensure(
            observed.validate(current)? == self.path_key
                && observed.key == self.head_key
                && observed.path == self.selected.path
                && observed.generation == expected_gen
                && observed.logical_id == self.selected.logical_id
                && observed.source_identity_digest == self.selected.source_identity_digest
                && observed.logical_digest == self.selected.logical_digest
                && observed.logical_bytes == self.selected.logical_bytes
                && observed.manifest_digest == self.selected.prepared_manifest_digest
                && observed.head_digest == self.selected.prepared_head_digest
                && observed.policy_revision == current.policy_revision
                && observed.split_revision == current.split_revision,
            CatalogHold::hold_no_replay(
                HoldKind::RemoteEvidenceMismatch,
                None,
                "observed update head does not prove exact next generation",
            ),
        )?;
        let mut next = catalog.clone();
        let replaced = next.rows.insert(self.path_key.clone(), observed.clone());
        hold_ensure(
            replaced.as_ref() == Some(&self.selected.prior_head),
            CatalogHold::reject(
                HoldKind::CatalogCasConflict,
                "replaced catalog row did not match prior head",
            ),
        )?;
        next.generation = next
            .generation
            .checked_add(1)
            .context("catalog generation overflow")?;
        let next_digest = next.sealed_digest(current)?;
        Ok(CatalogDelta {
            expected_catalog_digest: self.prior_catalog_digest.clone(),
            next_digest,
            next,
        })
    }
}

/// Verified in-memory CAS transition proposal produced by `FreshDraft` or `UpdateDraft`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CatalogDelta {
    pub expected_catalog_digest: String,
    pub next_digest: String,
    pub next: Catalog,
}

#[cfg(test)]
mod tests {
    use super::*;
    fn h(c: char) -> String {
        c.to_string().repeat(64)
    }
    fn owner() -> HostSnapshot {
        HostSnapshot {
            binding_digest: h('a'),
            destination_digest: h('b'),
            root_identity_digest: h('c'),
            state_identity_digest: h('d'),
            owner_record_digest: h('e'),
            index_epoch_digest: h('f'),
            repo_id: h('1'),
            qualification_digest: h('2'),
            operator_root: "/owned-prefix/".into(),
            selection_revision: 4,
            policy_revision: 5,
            split_revision: 6,
        }
    }
    fn selected(path: &str, id: char) -> FreshSplit {
        FreshSplit {
            path: path.into(),
            logical_id: h(id),
            source_identity_digest: h(id),
            logical_digest: h('4'),
            logical_bytes: 131_089,
            prepared_manifest_digest: h('5'),
            prepared_head_digest: h('6'),
        }
    }
    fn observed(host: &HostSnapshot, s: &FreshSplit) -> Result<ObservedSplitHead> {
        Ok(ObservedSplitHead {
            key: host.split_head_key(&s.logical_id)?,
            generation: 1,
            path: s.path.clone(),
            logical_id: s.logical_id.clone(),
            source_identity_digest: s.source_identity_digest.clone(),
            logical_digest: s.logical_digest.clone(),
            logical_bytes: s.logical_bytes,
            manifest_digest: s.prepared_manifest_digest.clone(),
            head_digest: s.prepared_head_digest.clone(),
            etag: "\"fixture-etag\"".into(),
            policy_revision: host.policy_revision,
            split_revision: host.split_revision,
        })
    }

    #[test]
    fn direct_s3_fresh_split_two_logical_heads_and_catalog_cas() -> Result<()> {
        let host = owner();
        let first = selected("Data/a.bin", '7');
        let second = selected("Data/b.bin", '8');
        let initial = Catalog::empty_draft(&host)?;
        let empty = initial.sealed_digest(&host)?;
        let a = FreshDraft::plan(&host, &host, &initial, &empty, first.clone(), None)?;
        let stale_b = FreshDraft::plan(&host, &host, &initial, &empty, second.clone(), None)?;
        assert_ne!(a.head_key, stale_b.head_key);
        let head_a = observed(&host, &first)?;
        let da = a.observed_commit_delta(&host, &initial, &first, &head_a)?;
        assert_eq!(initial.generation, 0);
        assert!(stale_b
            .observed_commit_delta(&host, &da.next, &second, &observed(&host, &second)?)
            .is_err());
        let b = FreshDraft::plan(&host, &host, &da.next, &da.next_digest, second.clone(), None)?;
        let db = b.observed_commit_delta(&host, &da.next, &second, &observed(&host, &second)?)?;
        assert_eq!(db.next.generation, 2);
        assert_eq!(db.next.rows.get("data/a.bin"), Some(&head_a));
        assert_eq!(db.next.rows.len(), 2);
        assert!(a.observed_commit_delta(&host, &db.next, &first, &head_a).is_err());
        assert!(FreshDraft::plan(
            &host,
            &host,
            &db.next,
            &db.next_digest,
            selected("DATA/A.BIN", '9'),
            None
        )
        .is_err());
        assert!(FreshDraft::plan(
            &host,
            &host,
            &db.next,
            &db.next_digest,
            selected("Data/new.bin", '7'),
            None
        )
        .is_err());
        let mut alias = selected("Data/new.bin", '9');
        alias.source_identity_digest = first.source_identity_digest.clone();
        assert!(FreshDraft::plan(&host, &host, &db.next, &db.next_digest, alias, None).is_err());
        Ok(())
    }

    #[test]
    fn direct_s3_fresh_split_rejects_owner_policy_source_and_head_drift() -> Result<()> {
        let host = owner();
        let s = selected("d/file", '7');
        let catalog = Catalog::empty_draft(&host)?;
        let token = catalog.sealed_digest(&host)?;
        let plan = FreshDraft::plan(&host, &host, &catalog, &token, s.clone(), None)?;
        let head = observed(&host, &s)?;
        assert!(FreshDraft::plan(&host, &host, &catalog, &token, s.clone(), Some(&head)).is_err());
        for i in 0..6 {
            let mut changed = host.clone();
            match i {
                0 => changed.owner_record_digest = h('8'),
                1 => changed.root_identity_digest = h('9'),
                2 => changed.state_identity_digest = h('9'),
                3 => changed.selection_revision += 1,
                4 => changed.policy_revision += 1,
                _ => changed.split_revision += 1,
            }
            assert!(FreshDraft::plan(&host, &changed, &catalog, &token, s.clone(), None).is_err());
            assert!(plan.observed_commit_delta(&changed, &catalog, &s, &head).is_err());
        }
        let mut late = s.clone();
        late.source_identity_digest = h('9');
        assert!(plan.observed_commit_delta(&host, &catalog, &late, &head).is_err());
        for i in 0..6 {
            let mut rival = head.clone();
            match i {
                0 => rival.key = host.split_head_key(&h('8'))?,
                1 => rival.generation = 2,
                2 => rival.manifest_digest = h('8'),
                3 => rival.etag = "W/\"fixture\"".into(),
                4 => rival.policy_revision += 1,
                _ => rival.head_digest = h('8'),
            }
            assert!(plan.observed_commit_delta(&host, &catalog, &s, &rival).is_err());
        }
        assert!(FreshDraft::plan(
            &host,
            &host,
            &catalog,
            &token,
            selected(".cloudsync-direct/processor-v1/s3-split/other", '9'),
            None
        )
        .is_err());
        assert_eq!(catalog.sealed_digest(&host)?, token);
        Ok(())
    }
}
