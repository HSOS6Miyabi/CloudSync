//! Direct S3 Ordered Publication Coordinator, Local Durable Owner/Catalog CAS
//! Contract (consumed from Internal E), Crash/Restart Read-Only Reconciliation,
//! Directory Mutation Guard, and Old/New Generation Cold Reader (R2-4).
//!
//! Boundary invariant:
//! - This module NEVER defines or owns a production SQLite schema. Local
//!   durable intent, unique owner fencing, and expected-catalog SQLite CAS are
//!   injected via `LocalDurablePublicationStore` (owned by Internal E).
//! - R2-3 calls `DirectS3PublicationCoordinator`, `DirectS3Reconciler`, and
//!   `DirectS3ColdReader` through these explicit interfaces.
//! - Failed, conflicted (HTTP 412), or uncertain publications are ALWAYS held
//!   as `retained` / `unknown` and NEVER overwritten, blindly replayed,
//!   auto-cleaned, or downgraded to ordinary `Raw` (`files/...`).

use crate::direct_s3_namespace_cas::{
    blake3_hex, canonicalize_logical_path, is_strong_etag, is_valid_hex64,
    observe_remote_head_readonly, sha256_hex, CasCondition, LogicalHeadDomain, LogicalHeadIdentity,
    NamespaceKeyLayout, ObservedRemoteHead, OwnerAuthoritySnapshot, RemoteHeadPointer,
    RemoteManifestPayload, RemotePutOutcome, RemoteS3PublicationPort, VerifiedObjectRef,
    VerifiedRangeProof, COLD_READ_RANGE_CHUNK_BYTES, MAX_HEAD_POINTER_BYTES,
    MAX_IMMUTABLE_OBJECT_BYTES, MAX_MANIFEST_BYTES,
};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;

fn random_hex32() -> Result<String> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("random id failed: {e}"))?;
    b[0] |= 1;
    Ok(b.iter().map(|v| format!("{v:02x}")).collect())
}

// ============================================================================
// Local Durable Owner / Intent / Expected-Catalog CAS Contract (Internal E)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DurableIntentPhase {
    Prepared,
    ObjectsPublished,
    HeadDispatchArmed,
    HeadObserved,
    Committed,
    Conflict412Retained,
    UncommittedRetained,
    UnknownRetained,
    Rejected,
}

impl DurableIntentPhase {
    pub const fn is_unresolved_for_reconcile(self) -> bool {
        matches!(
            self,
            Self::Prepared | Self::ObjectsPublished | Self::HeadDispatchArmed | Self::HeadObserved | Self::UnknownRetained
        )
    }

    pub const fn blocks_mutation_or_cleanup(self) -> bool {
        matches!(
            self,
            Self::Prepared
                | Self::ObjectsPublished
                | Self::HeadDispatchArmed
                | Self::HeadObserved
                | Self::Conflict412Retained
                | Self::UnknownRetained
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedObjectSpec {
    pub ordinal: u32,
    pub object_key: String,
    pub object_digest: String,
    pub sha256_digest: String,
    pub bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableIntentRecord {
    pub attempt_id: String,
    /// Explicit 64-hex operation identity aligned with Internal E / R3-9
    /// (`ba36e7e`: `cs_s3_pending_v1.operation` / `cs_s3_receipt_v1.operation`).
    pub operation: String,
    pub proposal_id: String,
    pub owner: OwnerAuthoritySnapshot,
    pub identity: LogicalHeadIdentity,
    pub generation: u64,
    pub expected_catalog_generation: u64,
    pub expected_catalog_digest: String,
    pub expected_predecessor_head_etag: Option<String>,
    pub expected_predecessor_manifest_digest: Option<String>,
    pub head_key: String,
    pub manifest_key: String,
    pub manifest_digest: String,
    pub manifest_bytes: u64,
    pub manifest_etag: Option<String>,
    pub head_pointer_digest: Option<String>,
    pub head_pointer_bytes: Option<u64>,
    pub observed_head_etag: Option<String>,
    pub logical_bytes: u64,
    pub logical_blake3: String,
    pub logical_sha256: String,
    pub planned_objects: Vec<PlannedObjectSpec>,
    pub verified_objects: Vec<VerifiedObjectRef>,
    pub phase: DurableIntentPhase,
    pub last_note: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommittedGenerationRecord {
    pub domain: LogicalHeadDomain,
    pub logical_head_id: String,
    pub logical_path: String,
    pub generation: u64,
    pub logical_revision: u64,
    pub source_identity_digest: String,
    pub selection_revision: u64,
    pub policy_revision: u64,
    pub domain_revision: u64,
    pub owner_record_digest: String,
    pub head_key: String,
    pub head_etag: String,
    pub head_pointer_digest: String,
    pub head_pointer_bytes: u64,
    pub manifest_key: String,
    pub manifest_digest: String,
    pub manifest_bytes: u64,
    pub manifest_etag: String,
    pub objects: Vec<VerifiedObjectRef>,
    pub logical_bytes: u64,
    pub logical_blake3: String,
    pub logical_sha256: String,
    pub attempt_id: String,
    pub proposal_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEntryRecord {
    pub canonical_path: String,
    pub display_path: String,
    pub domain: LogicalHeadDomain,
    pub logical_head_id: String,
    pub source_identity_digest: String,
    pub current_generation: u64,
    pub current_logical_revision: u64,
    pub tombstoned: bool,
    pub current: CommittedGenerationRecord,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogStateSnapshot {
    pub owner_scope_digest: String,
    pub catalog_generation: u64,
    pub catalog_digest: String,
    pub entries: BTreeMap<String, CatalogEntryRecord>,
    pub historical_generations: Vec<CommittedGenerationRecord>,
}

impl CatalogStateSnapshot {
    pub fn find_entry_by_head(
        &self,
        domain: LogicalHeadDomain,
        logical_head_id: &str,
    ) -> Option<&CatalogEntryRecord> {
        self.entries
            .values()
            .find(|e| e.domain == domain && e.logical_head_id == logical_head_id)
    }

    pub fn find_generation(
        &self,
        domain: LogicalHeadDomain,
        logical_head_id: &str,
        generation: u64,
    ) -> Option<&CommittedGenerationRecord> {
        self.historical_generations.iter().find(|g| {
            g.domain == domain && g.logical_head_id == logical_head_id && g.generation == generation
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeginIntentRequest {
    /// Explicit 64-hex operation identity aligned with Internal E / R3-9 (`ba36e7e`).
    pub operation: String,
    pub proposal_id: String,
    pub expected_owner: OwnerAuthoritySnapshot,
    pub identity: LogicalHeadIdentity,
    pub generation: u64,
    pub expected_catalog_generation: u64,
    pub expected_catalog_digest: String,
    pub expected_predecessor_head_etag: Option<String>,
    pub expected_predecessor_manifest_digest: Option<String>,
    pub head_key: String,
    pub logical_bytes: u64,
    pub logical_blake3: String,
    pub logical_sha256: String,
    pub planned_objects: Vec<PlannedObjectSpec>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PhaseEvidenceUpdate {
    ObjectsAndManifestPublished {
        verified_objects: Vec<VerifiedObjectRef>,
        manifest_key: String,
        manifest_digest: String,
        manifest_bytes: u64,
        manifest_etag: String,
    },
    HeadDispatchArmed {
        head_pointer_digest: String,
        head_pointer_bytes: u64,
    },
    HeadObserved {
        observed_head_etag: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogCasAckRequest {
    pub attempt_id: String,
    pub operation: String,
    pub proposal_id: String,
    pub expected_owner: OwnerAuthoritySnapshot,
    pub expected_catalog_generation: u64,
    pub expected_catalog_digest: String,
    pub committed: CommittedGenerationRecord,
}

/// Durable single-ack receipt aligned 1-to-1 with Internal E / R3-9
/// `cs_s3_receipt_v1` (`ba36e7e`: `Receipt`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalCommitReceipt {
    pub operation: String,
    pub owner_digest: String,
    pub draft_digest: String,
    pub prior_catalog_digest: String,
    pub prior_generation: u64,
    pub next_catalog_digest: String,
    pub next_generation: u64,
    pub observed_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalCommitAck {
    pub attempt_id: String,
    pub operation: String,
    pub catalog_generation: u64,
    pub new_catalog_digest: String,
    pub acknowledged_generation: u64,
    pub receipt: LocalCommitReceipt,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "intent_outcome", rename_all = "snake_case")]
pub enum DurableIntentOutcome {
    Rejected { reason: String },
    UncommittedRetained { reason: String },
    Conflict412Retained { http_status: u16, reason: String },
    UnknownRetained { reason: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mutation_kind", rename_all = "snake_case")]
pub enum DirectoryMutationKind {
    RenamePath { from_path: String, to_path: String },
    RenameDirectory { from_dir: String, to_dir: String },
    DeletePath { path: String },
    DeleteDirectory { dir: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryMutationRequest {
    pub expected_owner: OwnerAuthoritySnapshot,
    pub expected_catalog_generation: u64,
    pub expected_catalog_digest: String,
    pub mutation: DirectoryMutationKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "directory_outcome", rename_all = "snake_case")]
pub enum DirectoryMutationOutcome {
    Applied {
        new_catalog_generation: u64,
        new_catalog_digest: String,
        affected_heads: Vec<String>,
        historical_objects_preserved: usize,
    },
    ConflictHeld {
        reason: String,
        conflicting_paths: Vec<String>,
        historical_objects_preserved: usize,
    },
    UnknownStateHeld {
        reason: String,
        blocking_attempt_ids: Vec<String>,
        historical_objects_preserved: usize,
    },
    Rejected {
        reason: String,
    },
}

/// Durable local owner / intent / expected-catalog SQLite CAS contract.
///
/// Implemented in production by Internal E's SQLite owner/catalog subsystem,
/// and in R2-4 integration tests by a real persistent SQLite test fixture.
pub trait LocalDurablePublicationStore: Send + Sync {
    fn current_owner(&self) -> Result<OwnerAuthoritySnapshot>;
    fn load_catalog_state(&self) -> Result<CatalogStateSnapshot>;
    fn begin_durable_intent(&self, req: &BeginIntentRequest) -> Result<DurableIntentRecord>;
    fn record_phase_evidence(
        &self,
        attempt_id: &str,
        expected_owner: &OwnerAuthoritySnapshot,
        update: PhaseEvidenceUpdate,
    ) -> Result<()>;
    fn commit_catalog_cas_and_ack(&self, req: &CatalogCasAckRequest) -> Result<LocalCommitAck>;
    fn mark_intent_outcome(
        &self,
        attempt_id: &str,
        expected_owner: &OwnerAuthoritySnapshot,
        outcome: DurableIntentOutcome,
    ) -> Result<()>;
    fn load_intent(&self, attempt_id: &str) -> Result<Option<DurableIntentRecord>>;
    fn load_unresolved_intents(&self) -> Result<Vec<DurableIntentRecord>>;
    /// Read-only exact receipt lookup aligned with Internal E / R3-9
    /// (`ba36e7e`: `inspect_committed` / `cs_s3_receipt_v1`), enabling
    /// zero-replay recovery when a local SQLite commit result was lost.
    fn inspect_committed_receipt(&self, operation: &str) -> Result<Option<LocalCommitReceipt>>;
    fn apply_directory_mutation(
        &self,
        req: &DirectoryMutationRequest,
    ) -> Result<DirectoryMutationOutcome>;
}

// ============================================================================
// Dual-Side Conclusions (Network Side + Local Side)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "network_conclusion", rename_all = "snake_case")]
pub enum NetworkSideConclusion {
    NotDispatched,
    ObjectsPublishedHeadNotSent {
        objects_verified: usize,
        manifest_verified: bool,
    },
    HeadCommittedAndVerified {
        head_key: String,
        generation: u64,
        head_etag: String,
        manifest_etag: String,
        objects_verified: usize,
    },
    PreconditionFailed412 {
        http_status: u16,
        observed_remote_generation: Option<u64>,
        observed_remote_etag: Option<String>,
    },
    TransportUncertain {
        stage: String,
        reason: String,
    },
    ReadOnlyConfirmedCommitted {
        head_key: String,
        generation: u64,
        head_etag: String,
        manifest_verified: bool,
        objects_verified: usize,
    },
    ReadOnlyConfirmedUncommitted {
        head_key: String,
        observed_remote_generation: Option<u64>,
        observed_remote_etag: Option<String>,
    },
    ReadOnlyConfirmedRivalCommitted {
        head_key: String,
        rival_generation: u64,
        rival_proposal_id: String,
        rival_head_etag: String,
    },
    ReadOnlyObjectProofFailed {
        reason: String,
    },
    ReadOnlyRemoteUnreachable {
        reason: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "local_conclusion", rename_all = "snake_case")]
pub enum LocalSideConclusion {
    CatalogCasCommittedSingleAck {
        attempt_id: String,
        catalog_generation: u64,
        new_catalog_digest: String,
    },
    AlreadyCommitted {
        attempt_id: String,
        catalog_generation: u64,
        catalog_digest: String,
    },
    RejectedBeforeRemoteWrite {
        reason: String,
    },
    RetainedUncommitted {
        attempt_id: String,
        catalog_generation: u64,
        catalog_digest: String,
        reason: String,
    },
    RetainedConflict412 {
        attempt_id: String,
        catalog_generation: u64,
        catalog_digest: String,
        reason: String,
    },
    UnknownRetained {
        attempt_id: String,
        catalog_generation: u64,
        catalog_digest: String,
        reason: String,
    },
    CasRejectedRetained {
        attempt_id: String,
        catalog_generation: u64,
        catalog_digest: String,
        reason: String,
    },
    ProvenPendingLocalAck {
        attempt_id: String,
        expected_catalog_generation: u64,
        expected_catalog_digest: String,
    },
}

// ============================================================================
// Publish Request & Structured Report (Explicit R2-3 Interface)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImmutableObjectPayload {
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct PublishRequest {
    pub expected_owner: OwnerAuthoritySnapshot,
    pub identity: LogicalHeadIdentity,
    pub expected_catalog_generation: u64,
    pub expected_catalog_digest: String,
    pub objects: Vec<ImmutableObjectPayload>,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublishStatus {
    Committed,
    Rejected,
    Conflict412Retained,
    UnknownRetained,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishReport {
    pub status: PublishStatus,
    pub attempt_id: Option<String>,
    pub proposal_id: Option<String>,
    pub domain: LogicalHeadDomain,
    pub logical_head_id: String,
    pub logical_path: String,
    pub generation: u64,
    pub network_conclusion: NetworkSideConclusion,
    pub local_conclusion: LocalSideConclusion,
    pub committed_record: Option<CommittedGenerationRecord>,
    pub downgraded_to_raw: bool,
    pub historical_objects_preserved: bool,
}

/// Optional deterministic hook invoked strictly inside tests/diagnostics to
/// verify owner/catalog drift or crash boundaries without bypassing wire HTTP.
pub trait PublicationLifecycleHook: Send + Sync {
    fn before_head_put(&self, _attempt_id: &str, _head_key: &str) -> Result<()> {
        Ok(())
    }
    fn before_local_ack(&self, _attempt_id: &str, _head_key: &str) -> Result<()> {
        Ok(())
    }
}

pub struct NoopLifecycleHook;
impl PublicationLifecycleHook for NoopLifecycleHook {}

/// Ordered Direct S3 publication coordinator consuming Internal E's
/// `LocalDurablePublicationStore` and a live `RemoteS3PublicationPort`.
pub struct DirectS3PublicationCoordinator<'a> {
    remote: &'a dyn RemoteS3PublicationPort,
    local: &'a dyn LocalDurablePublicationStore,
    hook: &'a dyn PublicationLifecycleHook,
}

impl<'a> DirectS3PublicationCoordinator<'a> {
    pub fn new(
        remote: &'a dyn RemoteS3PublicationPort,
        local: &'a dyn LocalDurablePublicationStore,
    ) -> Self {
        static NOOP: NoopLifecycleHook = NoopLifecycleHook;
        Self {
            remote,
            local,
            hook: &NOOP,
        }
    }

    pub fn with_hook(
        remote: &'a dyn RemoteS3PublicationPort,
        local: &'a dyn LocalDurablePublicationStore,
        hook: &'a dyn PublicationLifecycleHook,
    ) -> Self {
        Self {
            remote,
            local,
            hook,
        }
    }

    fn rejected_before_remote(req: &PublishRequest, reason: impl Into<String>) -> PublishReport {
        PublishReport {
            status: PublishStatus::Rejected,
            attempt_id: None,
            proposal_id: None,
            domain: req.identity.domain,
            logical_head_id: req.identity.logical_head_id.clone(),
            logical_path: req.identity.logical_path.clone(),
            generation: 0,
            network_conclusion: NetworkSideConclusion::NotDispatched,
            local_conclusion: LocalSideConclusion::RejectedBeforeRemoteWrite {
                reason: reason.into(),
            },
            committed_record: None,
            downgraded_to_raw: false,
            historical_objects_preserved: true,
        }
    }

    /// Execute strict ordered publication:
    /// 1) Publish remote immutable data objects & manifest (with readback proof)
    /// 2) Confirm conditional head (`If-None-Match: *` or exact `If-Match`)
    /// 3) Execute expected-catalog CAS
    /// 4) Execute single local ack
    pub fn publish(&self, req: &PublishRequest) -> Result<PublishReport> {
        // --- Pre-flight strict validation & authority checks ---
        if !req.identity.domain.is_processor_domain() {
            return Ok(Self::rejected_before_remote(
                req,
                "Raw domain ('files/') cannot use Direct S3 processor publication",
            ));
        }
        if let Err(e) = req.expected_owner.validate() {
            return Ok(Self::rejected_before_remote(req, format!("invalid owner snapshot: {e}")));
        }
        if let Err(e) = self.remote.verify_operator_authority(&req.expected_owner) {
            return Ok(Self::rejected_before_remote(
                req,
                format!("S3 operator authority verification failed: {e}"),
            ));
        }
        let canonical_path = match req.identity.validate_for_processor_publication() {
            Ok(p) => p,
            Err(e) => {
                return Ok(Self::rejected_before_remote(
                    req,
                    format!("invalid logical head identity: {e}"),
                ))
            }
        };
        if req.objects.is_empty() {
            return Ok(Self::rejected_before_remote(
                req,
                "publish request must contain at least one immutable object",
            ));
        }
        let current_owner = self.local.current_owner()?;
        if current_owner != req.expected_owner {
            return Ok(Self::rejected_before_remote(
                req,
                "owner authority or selection/policy/domain revision drifted before publish",
            ));
        }
        let catalog = self.local.load_catalog_state()?;
        if catalog.catalog_generation != req.expected_catalog_generation
            || catalog.catalog_digest != req.expected_catalog_digest
        {
            return Ok(Self::rejected_before_remote(
                req,
                format!(
                    "expected catalog CAS token mismatch (expected gen={}, actual gen={})",
                    req.expected_catalog_generation, catalog.catalog_generation
                ),
            ));
        }

        // Verify no unresolved intent blocks this logical head or path.
        let unresolved = self.local.load_unresolved_intents()?;
        if let Some(blocker) = unresolved.iter().find(|u| {
            u.phase.blocks_mutation_or_cleanup()
                && ((u.identity.domain == req.identity.domain
                    && u.identity.logical_head_id == req.identity.logical_head_id)
                    || canonicalize_logical_path(&u.identity.logical_path).ok().as_deref()
                        == Some(canonical_path.as_str()))
        }) {
            return Ok(Self::rejected_before_remote(
                req,
                format!(
                    "unresolved intent '{}' ({:?}) holds head/path; run read-only reconciliation first (no blind replay)",
                    blocker.attempt_id, blocker.phase
                ),
            ));
        }

        // Determine predecessor head & exact next generation from catalog.
        let existing_for_head = catalog.find_entry_by_head(
            req.identity.domain,
            &req.identity.logical_head_id,
        );
        if let Some(path_owner) = catalog.entries.get(&canonical_path) {
            if !path_owner.tombstoned
                && (path_owner.domain != req.identity.domain
                    || path_owner.logical_head_id != req.identity.logical_head_id)
            {
                return Ok(Self::rejected_before_remote(
                    req,
                    format!(
                        "path '{canonical_path}' already owned by another logical head '{:?}/{}'",
                        path_owner.domain, path_owner.logical_head_id
                    ),
                ));
            }
        }
        let (next_generation, expected_prior_etag, expected_prior_manifest_digest) =
            match existing_for_head {
                None => {
                    if req.identity.logical_revision != 1 {
                        return Ok(Self::rejected_before_remote(
                            req,
                            format!(
                                "fresh logical head requires logical_revision=1, got {}",
                                req.identity.logical_revision
                            ),
                        ));
                    }
                    (1u64, None, None)
                }
                Some(entry) => {
                    if entry.tombstoned {
                        return Ok(Self::rejected_before_remote(
                            req,
                            "cannot overwrite tombstoned logical head without explicit new head",
                        ));
                    }
                    let want_rev = entry
                        .current_logical_revision
                        .checked_add(1)
                        .context("logical_revision overflow")?;
                    if req.identity.logical_revision != want_rev {
                        return Ok(Self::rejected_before_remote(
                            req,
                            format!(
                                "logical_revision mismatch: expected {want_rev}, got {}",
                                req.identity.logical_revision
                            ),
                        ));
                    }
                    let next_gen = entry
                        .current_generation
                        .checked_add(1)
                        .context("generation overflow")?;
                    (
                        next_gen,
                        Some(entry.current.head_etag.clone()),
                        Some(entry.current.manifest_digest.clone()),
                    )
                }
            };

        let layout = NamespaceKeyLayout::new(
            &req.expected_owner,
            req.identity.domain,
            &req.identity.logical_head_id,
        )?;
        let head_key = layout.head_key()?;

        // Compute immutable object digests & overall logical payload digest.
        let mut planned_objects = Vec::with_capacity(req.objects.len());
        let mut logical_b3 = blake3::Hasher::new();
        let mut logical_sha = Sha256::new();
        let mut logical_bytes = 0u64;
        for (idx, obj) in req.objects.iter().enumerate() {
            ensure!(
                !obj.bytes.is_empty() && obj.bytes.len() as u64 <= MAX_IMMUTABLE_OBJECT_BYTES,
                "immutable object #{idx} size out of bounds"
            );
            let obj_digest = blake3_hex(&obj.bytes);
            let obj_sha = sha256_hex(&obj.bytes);
            let obj_key = layout.immutable_object_key(&obj_digest)?;
            logical_b3.update(&obj.bytes);
            logical_sha.update(&obj.bytes);
            logical_bytes = logical_bytes
                .checked_add(obj.bytes.len() as u64)
                .context("logical_bytes overflow")?;
            planned_objects.push(PlannedObjectSpec {
                ordinal: idx as u32,
                object_key: obj_key,
                object_digest: obj_digest,
                sha256_digest: obj_sha,
                bytes: obj.bytes.len() as u64,
            });
        }
        let logical_blake3 = logical_b3.finalize().to_hex().to_string();
        let logical_sha256 = format!("{:x}", logical_sha.finalize());
        let proposal_id = random_hex32()?;
        let operation = random_hex32()?;

        // --- Step 0: Persist durable local intent BEFORE any remote write ---
        let intent = match self.local.begin_durable_intent(&BeginIntentRequest {
            operation: operation.clone(),
            proposal_id: proposal_id.clone(),
            expected_owner: req.expected_owner.clone(),
            identity: req.identity.clone(),
            generation: next_generation,
            expected_catalog_generation: req.expected_catalog_generation,
            expected_catalog_digest: req.expected_catalog_digest.clone(),
            expected_predecessor_head_etag: expected_prior_etag.clone(),
            expected_predecessor_manifest_digest: expected_prior_manifest_digest.clone(),
            head_key: head_key.clone(),
            logical_bytes,
            logical_blake3: logical_blake3.clone(),
            logical_sha256: logical_sha256.clone(),
            planned_objects: planned_objects.clone(),
        }) {
            Ok(i) => i,
            Err(e) => {
                return Ok(Self::rejected_before_remote(
                    req,
                    format!("local durable intent creation rejected: {e}"),
                ))
            }
        };
        let attempt_id = intent.attempt_id.clone();

        // --- Step 1: Publish immutable data objects & immutable manifest + existence proof ---
        let mut verified_objects = Vec::with_capacity(planned_objects.len());
        for (spec, payload) in planned_objects.iter().zip(req.objects.iter()) {
            let put_res = self.remote.put_conditional_once(
                req.identity.domain,
                &spec.object_key,
                &payload.bytes,
                &CasCondition::IfNoneMatchStar,
            )?;
            let verified_etag = match put_res {
                RemotePutOutcome::Committed { etag, .. } => {
                    // Independent readback proof of object existence & exact bytes (O(1) streaming verify).
                    if let Err(e) = self.remote.verify_full_readonly_once(
                        req.identity.domain,
                        &spec.object_key,
                        &etag,
                        MAX_IMMUTABLE_OBJECT_BYTES,
                        spec.bytes,
                        &spec.object_digest,
                    ) {
                        let reason = format!("immutable object readback proof failed: {e}");
                        let _ = self.local.mark_intent_outcome(
                            &attempt_id,
                            &req.expected_owner,
                            DurableIntentOutcome::UnknownRetained {
                                reason: reason.clone(),
                            },
                        );
                        return Ok(PublishReport {
                            status: PublishStatus::UnknownRetained,
                            attempt_id: Some(attempt_id.clone()),
                            proposal_id: Some(proposal_id),
                            domain: req.identity.domain,
                            logical_head_id: req.identity.logical_head_id.clone(),
                            logical_path: req.identity.logical_path.clone(),
                            generation: next_generation,
                            network_conclusion: NetworkSideConclusion::ReadOnlyObjectProofFailed {
                                reason: reason.clone(),
                            },
                            local_conclusion: LocalSideConclusion::UnknownRetained {
                                attempt_id,
                                catalog_generation: catalog.catalog_generation,
                                catalog_digest: catalog.catalog_digest,
                                reason,
                            },
                            committed_record: None,
                            downgraded_to_raw: false,
                            historical_objects_preserved: true,
                        });
                    }
                    etag
                }
                RemotePutOutcome::PreconditionFailed { .. } => {
                    // Content-addressed immutable object already exists: prove exact bytes via read-only GET.
                    let meta = self
                        .remote
                        .stat_readonly(req.identity.domain, &spec.object_key)?;
                    let Some(meta) = meta else {
                        let reason = format!(
                            "occupied immutable object '{}' disappeared during proof check",
                            spec.object_key
                        );
                        let _ = self.local.mark_intent_outcome(
                            &attempt_id,
                            &req.expected_owner,
                            DurableIntentOutcome::UnknownRetained {
                                reason: reason.clone(),
                            },
                        );
                        return Ok(PublishReport {
                            status: PublishStatus::UnknownRetained,
                            attempt_id: Some(attempt_id.clone()),
                            proposal_id: Some(proposal_id),
                            domain: req.identity.domain,
                            logical_head_id: req.identity.logical_head_id.clone(),
                            logical_path: req.identity.logical_path.clone(),
                            generation: next_generation,
                            network_conclusion: NetworkSideConclusion::ReadOnlyObjectProofFailed {
                                reason: reason.clone(),
                            },
                            local_conclusion: LocalSideConclusion::UnknownRetained {
                                attempt_id,
                                catalog_generation: catalog.catalog_generation,
                                catalog_digest: catalog.catalog_digest,
                                reason,
                            },
                            committed_record: None,
                            downgraded_to_raw: false,
                            historical_objects_preserved: true,
                        });
                    };
                    if let Err(e) = self.remote.verify_full_readonly_once(
                        req.identity.domain,
                        &spec.object_key,
                        &meta.etag,
                        MAX_IMMUTABLE_OBJECT_BYTES,
                        spec.bytes,
                        &spec.object_digest,
                    ) {
                        let reason = format!("existing immutable object proof failed: {e}");
                        let _ = self.local.mark_intent_outcome(
                            &attempt_id,
                            &req.expected_owner,
                            DurableIntentOutcome::UnknownRetained {
                                reason: reason.clone(),
                            },
                        );
                        return Ok(PublishReport {
                            status: PublishStatus::UnknownRetained,
                            attempt_id: Some(attempt_id.clone()),
                            proposal_id: Some(proposal_id),
                            domain: req.identity.domain,
                            logical_head_id: req.identity.logical_head_id.clone(),
                            logical_path: req.identity.logical_path.clone(),
                            generation: next_generation,
                            network_conclusion: NetworkSideConclusion::ReadOnlyObjectProofFailed {
                                reason: reason.clone(),
                            },
                            local_conclusion: LocalSideConclusion::UnknownRetained {
                                attempt_id,
                                catalog_generation: catalog.catalog_generation,
                                catalog_digest: catalog.catalog_digest,
                                reason,
                            },
                            committed_record: None,
                            downgraded_to_raw: false,
                            historical_objects_preserved: true,
                        });
                    }
                    meta.etag
                }
                RemotePutOutcome::TransportUncertain { reason } => {
                    let _ = self.local.mark_intent_outcome(
                        &attempt_id,
                        &req.expected_owner,
                        DurableIntentOutcome::UnknownRetained {
                            reason: reason.clone(),
                        },
                    );
                    return Ok(PublishReport {
                        status: PublishStatus::UnknownRetained,
                        attempt_id: Some(attempt_id.clone()),
                        proposal_id: Some(proposal_id),
                        domain: req.identity.domain,
                        logical_head_id: req.identity.logical_head_id.clone(),
                        logical_path: req.identity.logical_path.clone(),
                        generation: next_generation,
                        network_conclusion: NetworkSideConclusion::TransportUncertain {
                            stage: "immutable_object_put".into(),
                            reason: reason.clone(),
                        },
                        local_conclusion: LocalSideConclusion::UnknownRetained {
                            attempt_id,
                            catalog_generation: catalog.catalog_generation,
                            catalog_digest: catalog.catalog_digest,
                            reason,
                        },
                        committed_record: None,
                        downgraded_to_raw: false,
                        historical_objects_preserved: true,
                    });
                }
            };
            verified_objects.push(VerifiedObjectRef {
                ordinal: spec.ordinal,
                object_key: spec.object_key.clone(),
                object_digest: spec.object_digest.clone(),
                sha256_digest: spec.sha256_digest.clone(),
                bytes: spec.bytes,
                etag: verified_etag,
            });
        }

        // Construct & upload immutable generation manifest.
        let manifest_payload = RemoteManifestPayload {
            schema: 1,
            domain_tag: req.identity.domain.schema_tag().to_owned(),
            domain: req.identity.domain,
            proposal_id: proposal_id.clone(),
            binding_digest: req.expected_owner.binding_digest.clone(),
            repo_id: req.expected_owner.repo_id.clone(),
            owner_record_digest: req.expected_owner.owner_record_digest.clone(),
            index_epoch_digest: req.expected_owner.index_epoch_digest.clone(),
            logical_head_id: req.identity.logical_head_id.clone(),
            logical_path: req.identity.logical_path.clone(),
            source_identity_digest: req.identity.source_identity_digest.clone(),
            generation: next_generation,
            logical_revision: req.identity.logical_revision,
            selection_revision: req.expected_owner.selection_revision,
            policy_revision: req.expected_owner.policy_revision,
            domain_revision: req.expected_owner.domain_revision,
            logical_bytes,
            logical_blake3: logical_blake3.clone(),
            logical_sha256: logical_sha256.clone(),
            objects: verified_objects.clone(),
            metadata: req.metadata.clone(),
        };
        manifest_payload.validate(&req.expected_owner, &layout)?;
        let manifest_bytes = serde_json::to_vec(&manifest_payload)?;
        ensure!(
            !manifest_bytes.is_empty() && manifest_bytes.len() as u64 <= MAX_MANIFEST_BYTES,
            "manifest bytes out of bounds"
        );
        let manifest_digest = blake3_hex(&manifest_bytes);
        let manifest_key = layout.manifest_key(next_generation, &manifest_digest)?;

        let manifest_put = self.remote.put_conditional_once(
            req.identity.domain,
            &manifest_key,
            &manifest_bytes,
            &CasCondition::IfNoneMatchStar,
        )?;
        let manifest_etag = match manifest_put {
            RemotePutOutcome::Committed { etag, .. } => {
                if let Err(e) = self.remote.verify_full_readonly_once(
                    req.identity.domain,
                    &manifest_key,
                    &etag,
                    MAX_MANIFEST_BYTES,
                    manifest_bytes.len() as u64,
                    &manifest_digest,
                ) {
                    let reason = format!("immutable manifest readback proof failed: {e}");
                    let _ = self.local.mark_intent_outcome(
                        &attempt_id,
                        &req.expected_owner,
                        DurableIntentOutcome::UnknownRetained {
                            reason: reason.clone(),
                        },
                    );
                    return Ok(PublishReport {
                        status: PublishStatus::UnknownRetained,
                        attempt_id: Some(attempt_id.clone()),
                        proposal_id: Some(proposal_id),
                        domain: req.identity.domain,
                        logical_head_id: req.identity.logical_head_id.clone(),
                        logical_path: req.identity.logical_path.clone(),
                        generation: next_generation,
                        network_conclusion: NetworkSideConclusion::ReadOnlyObjectProofFailed {
                            reason: reason.clone(),
                        },
                        local_conclusion: LocalSideConclusion::UnknownRetained {
                            attempt_id,
                            catalog_generation: catalog.catalog_generation,
                            catalog_digest: catalog.catalog_digest,
                            reason,
                        },
                        committed_record: None,
                        downgraded_to_raw: false,
                        historical_objects_preserved: true,
                    });
                }
                etag
            }
            RemotePutOutcome::PreconditionFailed { status } => {
                let reason = format!("immutable manifest key unexpectedly occupied (HTTP {status})");
                let _ = self.local.mark_intent_outcome(
                    &attempt_id,
                    &req.expected_owner,
                    DurableIntentOutcome::UnknownRetained {
                        reason: reason.clone(),
                    },
                );
                return Ok(PublishReport {
                    status: PublishStatus::UnknownRetained,
                    attempt_id: Some(attempt_id.clone()),
                    proposal_id: Some(proposal_id),
                    domain: req.identity.domain,
                    logical_head_id: req.identity.logical_head_id.clone(),
                    logical_path: req.identity.logical_path.clone(),
                    generation: next_generation,
                    network_conclusion: NetworkSideConclusion::TransportUncertain {
                        stage: "manifest_put".into(),
                        reason: reason.clone(),
                    },
                    local_conclusion: LocalSideConclusion::UnknownRetained {
                        attempt_id,
                        catalog_generation: catalog.catalog_generation,
                        catalog_digest: catalog.catalog_digest,
                        reason,
                    },
                    committed_record: None,
                    downgraded_to_raw: false,
                    historical_objects_preserved: true,
                });
            }
            RemotePutOutcome::TransportUncertain { reason } => {
                let _ = self.local.mark_intent_outcome(
                    &attempt_id,
                    &req.expected_owner,
                    DurableIntentOutcome::UnknownRetained {
                        reason: reason.clone(),
                    },
                );
                return Ok(PublishReport {
                    status: PublishStatus::UnknownRetained,
                    attempt_id: Some(attempt_id.clone()),
                    proposal_id: Some(proposal_id),
                    domain: req.identity.domain,
                    logical_head_id: req.identity.logical_head_id.clone(),
                    logical_path: req.identity.logical_path.clone(),
                    generation: next_generation,
                    network_conclusion: NetworkSideConclusion::TransportUncertain {
                        stage: "manifest_put".into(),
                        reason: reason.clone(),
                    },
                    local_conclusion: LocalSideConclusion::UnknownRetained {
                        attempt_id,
                        catalog_generation: catalog.catalog_generation,
                        catalog_digest: catalog.catalog_digest,
                        reason,
                    },
                    committed_record: None,
                    downgraded_to_raw: false,
                    historical_objects_preserved: true,
                });
            }
        };

        self.local.record_phase_evidence(
            &attempt_id,
            &req.expected_owner,
            PhaseEvidenceUpdate::ObjectsAndManifestPublished {
                verified_objects: verified_objects.clone(),
                manifest_key: manifest_key.clone(),
                manifest_digest: manifest_digest.clone(),
                manifest_bytes: manifest_bytes.len() as u64,
                manifest_etag: manifest_etag.clone(),
            },
        )?;

        // --- Step 2: Confirm Conditional Head (S3 conditional PUT CAS) ---
        let head_pointer = RemoteHeadPointer {
            schema: 1,
            domain_tag: req.identity.domain.schema_tag().to_owned(),
            domain: req.identity.domain,
            proposal_id: proposal_id.clone(),
            attempt_id: attempt_id.clone(),
            binding_digest: req.expected_owner.binding_digest.clone(),
            repo_id: req.expected_owner.repo_id.clone(),
            owner_record_digest: req.expected_owner.owner_record_digest.clone(),
            index_epoch_digest: req.expected_owner.index_epoch_digest.clone(),
            logical_head_id: req.identity.logical_head_id.clone(),
            logical_path: req.identity.logical_path.clone(),
            source_identity_digest: req.identity.source_identity_digest.clone(),
            generation: next_generation,
            logical_revision: req.identity.logical_revision,
            selection_revision: req.expected_owner.selection_revision,
            policy_revision: req.expected_owner.policy_revision,
            domain_revision: req.expected_owner.domain_revision,
            manifest_key: manifest_key.clone(),
            manifest_digest: manifest_digest.clone(),
            manifest_bytes: manifest_bytes.len() as u64,
            manifest_etag: manifest_etag.clone(),
            predecessor_head_etag: expected_prior_etag.clone(),
            predecessor_manifest_digest: expected_prior_manifest_digest.clone(),
            object_digests: verified_objects
                .iter()
                .map(|o| o.object_digest.clone())
                .collect(),
        };
        head_pointer.validate_shape(&layout)?;
        let head_bytes = serde_json::to_vec(&head_pointer)?;
        ensure!(
            !head_bytes.is_empty() && head_bytes.len() as u64 <= MAX_HEAD_POINTER_BYTES,
            "head pointer bytes out of bounds"
        );
        let head_pointer_digest = blake3_hex(&head_bytes);

        // Allow lifecycle hook before arming / sending conditional head PUT.
        self.hook.before_head_put(&attempt_id, &head_key)?;

        // Re-verify owner authority immediately before arming head dispatch!
        if self.local.current_owner()? != req.expected_owner {
            let reason = "owner or revision drifted before conditional head dispatch".to_owned();
            return Ok(PublishReport {
                status: PublishStatus::Rejected,
                attempt_id: Some(attempt_id.clone()),
                proposal_id: Some(proposal_id),
                domain: req.identity.domain,
                logical_head_id: req.identity.logical_head_id.clone(),
                logical_path: req.identity.logical_path.clone(),
                generation: next_generation,
                network_conclusion: NetworkSideConclusion::ObjectsPublishedHeadNotSent {
                    objects_verified: verified_objects.len(),
                    manifest_verified: true,
                },
                local_conclusion: LocalSideConclusion::RetainedUncommitted {
                    attempt_id,
                    catalog_generation: catalog.catalog_generation,
                    catalog_digest: catalog.catalog_digest,
                    reason,
                },
                committed_record: None,
                downgraded_to_raw: false,
                historical_objects_preserved: true,
            });
        }

        // Durably arm head dispatch BEFORE sending the single non-retrying PUT.
        self.local.record_phase_evidence(
            &attempt_id,
            &req.expected_owner,
            PhaseEvidenceUpdate::HeadDispatchArmed {
                head_pointer_digest: head_pointer_digest.clone(),
                head_pointer_bytes: head_bytes.len() as u64,
            },
        )?;

        let head_cond = match &expected_prior_etag {
            None => CasCondition::IfNoneMatchStar,
            Some(prior_etag) => CasCondition::IfMatch(prior_etag.clone()),
        };

        let head_etag = match self.remote.put_conditional_once(
            req.identity.domain,
            &head_key,
            &head_bytes,
            &head_cond,
        )? {
            RemotePutOutcome::PreconditionFailed { status } => {
                // Read-only inspect who won; never overwrite, retry, or downgrade to Raw.
                let rival = observe_remote_head_readonly(self.remote, &layout).ok().flatten();
                let reason = format!(
                    "conditional head PUT rejected with HTTP {status} (precondition failed); preserved without retry or overwrite"
                );
                let _ = self.local.mark_intent_outcome(
                    &attempt_id,
                    &req.expected_owner,
                    DurableIntentOutcome::Conflict412Retained {
                        http_status: status,
                        reason: reason.clone(),
                    },
                );
                return Ok(PublishReport {
                    status: PublishStatus::Conflict412Retained,
                    attempt_id: Some(attempt_id.clone()),
                    proposal_id: Some(proposal_id),
                    domain: req.identity.domain,
                    logical_head_id: req.identity.logical_head_id.clone(),
                    logical_path: req.identity.logical_path.clone(),
                    generation: next_generation,
                    network_conclusion: NetworkSideConclusion::PreconditionFailed412 {
                        http_status: status,
                        observed_remote_generation: rival.as_ref().map(|r| r.pointer.generation),
                        observed_remote_etag: rival.as_ref().map(|r| r.head_etag.clone()),
                    },
                    local_conclusion: LocalSideConclusion::RetainedConflict412 {
                        attempt_id,
                        catalog_generation: catalog.catalog_generation,
                        catalog_digest: catalog.catalog_digest,
                        reason,
                    },
                    committed_record: None,
                    downgraded_to_raw: false,
                    historical_objects_preserved: true,
                });
            }
            RemotePutOutcome::TransportUncertain { reason } => {
                let _ = self.local.mark_intent_outcome(
                    &attempt_id,
                    &req.expected_owner,
                    DurableIntentOutcome::UnknownRetained {
                        reason: reason.clone(),
                    },
                );
                return Ok(PublishReport {
                    status: PublishStatus::UnknownRetained,
                    attempt_id: Some(attempt_id.clone()),
                    proposal_id: Some(proposal_id),
                    domain: req.identity.domain,
                    logical_head_id: req.identity.logical_head_id.clone(),
                    logical_path: req.identity.logical_path.clone(),
                    generation: next_generation,
                    network_conclusion: NetworkSideConclusion::TransportUncertain {
                        stage: "conditional_head_put".into(),
                        reason: reason.clone(),
                    },
                    local_conclusion: LocalSideConclusion::UnknownRetained {
                        attempt_id,
                        catalog_generation: catalog.catalog_generation,
                        catalog_digest: catalog.catalog_digest,
                        reason,
                    },
                    committed_record: None,
                    downgraded_to_raw: false,
                    historical_objects_preserved: true,
                });
            }
            RemotePutOutcome::Committed { etag, .. } => etag,
        };

        // Independent read-back verification of committed conditional head.
        if let Err(e) = self.remote.verify_full_readonly_once(
            req.identity.domain,
            &head_key,
            &head_etag,
            MAX_HEAD_POINTER_BYTES,
            head_bytes.len() as u64,
            &head_pointer_digest,
        ) {
            let reason = format!("post-PUT head readback verification failed: {e}");
            let _ = self.local.mark_intent_outcome(
                &attempt_id,
                &req.expected_owner,
                DurableIntentOutcome::UnknownRetained {
                    reason: reason.clone(),
                },
            );
            return Ok(PublishReport {
                status: PublishStatus::UnknownRetained,
                attempt_id: Some(attempt_id.clone()),
                proposal_id: Some(proposal_id),
                domain: req.identity.domain,
                logical_head_id: req.identity.logical_head_id.clone(),
                logical_path: req.identity.logical_path.clone(),
                generation: next_generation,
                network_conclusion: NetworkSideConclusion::TransportUncertain {
                    stage: "head_readback_verify".into(),
                    reason: reason.clone(),
                },
                local_conclusion: LocalSideConclusion::UnknownRetained {
                    attempt_id,
                    catalog_generation: catalog.catalog_generation,
                    catalog_digest: catalog.catalog_digest,
                    reason,
                },
                committed_record: None,
                downgraded_to_raw: false,
                historical_objects_preserved: true,
            });
        }

        self.local.record_phase_evidence(
            &attempt_id,
            &req.expected_owner,
            PhaseEvidenceUpdate::HeadObserved {
                observed_head_etag: head_etag.clone(),
            },
        )?;

        self.hook.before_local_ack(&attempt_id, &head_key)?;

        // --- Step 3 & Step 4: Expected-Catalog CAS + Single Local Ack ---
        let committed_record = CommittedGenerationRecord {
            domain: req.identity.domain,
            logical_head_id: req.identity.logical_head_id.clone(),
            logical_path: req.identity.logical_path.clone(),
            generation: next_generation,
            logical_revision: req.identity.logical_revision,
            source_identity_digest: req.identity.source_identity_digest.clone(),
            selection_revision: req.expected_owner.selection_revision,
            policy_revision: req.expected_owner.policy_revision,
            domain_revision: req.expected_owner.domain_revision,
            owner_record_digest: req.expected_owner.owner_record_digest.clone(),
            head_key: head_key.clone(),
            head_etag: head_etag.clone(),
            head_pointer_digest,
            head_pointer_bytes: head_bytes.len() as u64,
            manifest_key,
            manifest_digest,
            manifest_bytes: manifest_bytes.len() as u64,
            manifest_etag: manifest_etag.clone(),
            objects: verified_objects.clone(),
            logical_bytes,
            logical_blake3,
            logical_sha256,
            attempt_id: attempt_id.clone(),
            proposal_id: proposal_id.clone(),
        };

        let ack = match self.local.commit_catalog_cas_and_ack(&CatalogCasAckRequest {
            attempt_id: attempt_id.clone(),
            operation: intent.operation.clone(),
            proposal_id: proposal_id.clone(),
            expected_owner: req.expected_owner.clone(),
            expected_catalog_generation: req.expected_catalog_generation,
            expected_catalog_digest: req.expected_catalog_digest.clone(),
            committed: committed_record.clone(),
        }) {
            Ok(a) => a,
            Err(e) => {
                let latest_cat = self.local.load_catalog_state()?;
                return Ok(PublishReport {
                    status: PublishStatus::UnknownRetained,
                    attempt_id: Some(attempt_id.clone()),
                    proposal_id: Some(proposal_id),
                    domain: req.identity.domain,
                    logical_head_id: req.identity.logical_head_id.clone(),
                    logical_path: req.identity.logical_path.clone(),
                    generation: next_generation,
                    network_conclusion: NetworkSideConclusion::HeadCommittedAndVerified {
                        head_key,
                        generation: next_generation,
                        head_etag,
                        manifest_etag,
                        objects_verified: verified_objects.len(),
                    },
                    local_conclusion: LocalSideConclusion::CasRejectedRetained {
                        attempt_id,
                        catalog_generation: latest_cat.catalog_generation,
                        catalog_digest: latest_cat.catalog_digest,
                        reason: format!("expected-catalog CAS / local ack refused: {e}"),
                    },
                    committed_record: None,
                    downgraded_to_raw: false,
                    historical_objects_preserved: true,
                });
            }
        };

        Ok(PublishReport {
            status: PublishStatus::Committed,
            attempt_id: Some(attempt_id),
            proposal_id: Some(proposal_id),
            domain: req.identity.domain,
            logical_head_id: req.identity.logical_head_id.clone(),
            logical_path: req.identity.logical_path.clone(),
            generation: next_generation,
            network_conclusion: NetworkSideConclusion::HeadCommittedAndVerified {
                head_key,
                generation: next_generation,
                head_etag,
                manifest_etag,
                objects_verified: verified_objects.len(),
            },
            local_conclusion: LocalSideConclusion::CatalogCasCommittedSingleAck {
                attempt_id: ack.attempt_id,
                catalog_generation: ack.catalog_generation,
                new_catalog_digest: ack.new_catalog_digest,
            },
            committed_record: Some(committed_record),
            downgraded_to_raw: false,
            historical_objects_preserved: true,
        })
    }

    /// Explicit directory/path rename, delete, and conflict mutation API.
    ///
    /// Never deletes historical remote objects and explicitly refuses mutation
    /// when any unresolved/unknown intent holds an affected head or path.
    pub fn apply_directory_mutation(
        &self,
        req: &DirectoryMutationRequest,
    ) -> Result<DirectoryMutationOutcome> {
        self.local.apply_directory_mutation(req)
    }
}

// ============================================================================
// Crash / Restart Read-Only Reconciliation Engine
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconcileVerdict {
    ProvenCommittedNeedsLocalAck,
    AlreadySettled,
    ConfirmedUncommittedRetained,
    Conflict412Retained,
    UnknownRetained,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileInspection {
    pub attempt_id: String,
    pub proposal_id: String,
    pub domain: LogicalHeadDomain,
    pub logical_head_id: String,
    pub logical_path: String,
    pub generation: u64,
    pub verdict: ReconcileVerdict,
    pub network_conclusion: NetworkSideConclusion,
    pub local_conclusion: LocalSideConclusion,
    pub observed_head: Option<ObservedRemoteHead>,
    pub proven_committed_record: Option<CommittedGenerationRecord>,
    pub manifest_verified: bool,
    pub objects_verified: usize,
    pub objects_expected: usize,
    pub downgraded_to_raw: bool,
    pub historical_objects_preserved: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "resolution", rename_all = "snake_case")]
pub enum ReconcileResolution {
    SettledCommitted {
        attempt_id: String,
        network_conclusion: NetworkSideConclusion,
        local_conclusion: LocalSideConclusion,
        ack: LocalCommitAck,
        committed_record: CommittedGenerationRecord,
        downgraded_to_raw: bool,
        historical_objects_preserved: bool,
    },
    AlreadySettled {
        attempt_id: String,
        network_conclusion: NetworkSideConclusion,
        local_conclusion: LocalSideConclusion,
        downgraded_to_raw: bool,
        historical_objects_preserved: bool,
    },
    RetainedUncommitted {
        attempt_id: String,
        network_conclusion: NetworkSideConclusion,
        local_conclusion: LocalSideConclusion,
        downgraded_to_raw: bool,
        historical_objects_preserved: bool,
    },
    RetainedConflict {
        attempt_id: String,
        network_conclusion: NetworkSideConclusion,
        local_conclusion: LocalSideConclusion,
        downgraded_to_raw: bool,
        historical_objects_preserved: bool,
    },
    RetainedUnknown {
        attempt_id: String,
        network_conclusion: NetworkSideConclusion,
        local_conclusion: LocalSideConclusion,
        downgraded_to_raw: bool,
        historical_objects_preserved: bool,
    },
}

/// Crash/restart read-only reconciler.
///
/// Always performs pure read-only network & local inspection first, and only
/// executes local expected-catalog CAS + single local ack when BOTH remote
/// (head + manifest + every immutable object existence/digest proof) AND local
/// (owner + revisions + expected catalog predecessor) prove exact commit.
pub struct DirectS3Reconciler<'a> {
    remote: &'a dyn RemoteS3PublicationPort,
    local: &'a dyn LocalDurablePublicationStore,
}

impl<'a> DirectS3Reconciler<'a> {
    pub fn new(
        remote: &'a dyn RemoteS3PublicationPort,
        local: &'a dyn LocalDurablePublicationStore,
    ) -> Self {
        Self { remote, local }
    }

    /// Pure read-only reconciliation inspection: ZERO remote writes, ZERO local writes.
    pub fn inspect_attempt_readonly(&self, attempt_id: &str) -> Result<ReconcileInspection> {
        let intent = self
            .local
            .load_intent(attempt_id)?
            .with_context(|| format!("durable intent '{attempt_id}' not found"))?;
        let current_owner = self.local.current_owner()?;
        let catalog = self.local.load_catalog_state()?;
        let layout = NamespaceKeyLayout::new(
            &intent.owner,
            intent.identity.domain,
            &intent.identity.logical_head_id,
        )?;
        let expected_objects = intent.planned_objects.len();

        // Check if already committed in local catalog or exact durable receipt
        // (aligned with Internal E / R3-9 `ba36e7e`: `inspect_committed`).
        let existing_receipt = self.local.inspect_committed_receipt(&intent.operation)?;
        if intent.phase == DurableIntentPhase::Committed || existing_receipt.is_some() {
            if let Some(existing_gen) = catalog
                .find_generation(
                    intent.identity.domain,
                    &intent.identity.logical_head_id,
                    intent.generation,
                )
                .cloned()
            {
                if existing_gen.attempt_id == intent.attempt_id
                    && existing_gen.proposal_id == intent.proposal_id
                {
                    let observed = observe_remote_head_readonly(self.remote, &layout).ok().flatten();
                    return Ok(ReconcileInspection {
                        attempt_id: intent.attempt_id.clone(),
                        proposal_id: intent.proposal_id.clone(),
                        domain: intent.identity.domain,
                        logical_head_id: intent.identity.logical_head_id.clone(),
                        logical_path: intent.identity.logical_path.clone(),
                        generation: intent.generation,
                        verdict: ReconcileVerdict::AlreadySettled,
                        network_conclusion: NetworkSideConclusion::ReadOnlyConfirmedCommitted {
                            head_key: existing_gen.head_key.clone(),
                            generation: existing_gen.generation,
                            head_etag: existing_gen.head_etag.clone(),
                            manifest_verified: true,
                            objects_verified: existing_gen.objects.len(),
                        },
                        local_conclusion: LocalSideConclusion::AlreadyCommitted {
                            attempt_id: intent.attempt_id,
                            catalog_generation: catalog.catalog_generation,
                            catalog_digest: catalog.catalog_digest,
                        },
                        observed_head: observed,
                        proven_committed_record: Some(existing_gen),
                        manifest_verified: true,
                        objects_verified: expected_objects,
                        objects_expected: expected_objects,
                        downgraded_to_raw: false,
                        historical_objects_preserved: true,
                    });
                }
            }
            // Fail closed: receipt or committed phase exists without matching catalog generation;
            // never fall through to re-commit an already-consumed operation identity.
            let reason = "committed receipt or phase disagrees with local catalog generation; retained unknown without replay".to_owned();
            return Ok(ReconcileInspection {
                attempt_id: intent.attempt_id.clone(),
                proposal_id: intent.proposal_id,
                domain: intent.identity.domain,
                logical_head_id: intent.identity.logical_head_id,
                logical_path: intent.identity.logical_path,
                generation: intent.generation,
                verdict: ReconcileVerdict::UnknownRetained,
                network_conclusion: NetworkSideConclusion::NotDispatched,
                local_conclusion: LocalSideConclusion::UnknownRetained {
                    attempt_id: intent.attempt_id,
                    catalog_generation: catalog.catalog_generation,
                    catalog_digest: catalog.catalog_digest,
                    reason,
                },
                observed_head: None,
                proven_committed_record: None,
                manifest_verified: false,
                objects_verified: 0,
                objects_expected: expected_objects,
                downgraded_to_raw: false,
                historical_objects_preserved: true,
            });
        }

        // Verify local owner & revisions haven't drifted.
        if current_owner != intent.owner {
            let reason =
                "current owner authority or selection/policy/domain revision drifted from durable intent"
                    .to_owned();
            return Ok(ReconcileInspection {
                attempt_id: intent.attempt_id.clone(),
                proposal_id: intent.proposal_id,
                domain: intent.identity.domain,
                logical_head_id: intent.identity.logical_head_id,
                logical_path: intent.identity.logical_path,
                generation: intent.generation,
                verdict: ReconcileVerdict::UnknownRetained,
                network_conclusion: NetworkSideConclusion::NotDispatched,
                local_conclusion: LocalSideConclusion::UnknownRetained {
                    attempt_id: intent.attempt_id,
                    catalog_generation: catalog.catalog_generation,
                    catalog_digest: catalog.catalog_digest,
                    reason,
                },
                observed_head: None,
                proven_committed_record: None,
                manifest_verified: false,
                objects_verified: 0,
                objects_expected: expected_objects,
                downgraded_to_raw: false,
                historical_objects_preserved: true,
            });
        }

        // Verify S3 operator authority matches intent owner.
        if let Err(e) = self.remote.verify_operator_authority(&intent.owner) {
            let reason = format!("S3 operator authority mismatch during reconciliation: {e}");
            return Ok(ReconcileInspection {
                attempt_id: intent.attempt_id.clone(),
                proposal_id: intent.proposal_id,
                domain: intent.identity.domain,
                logical_head_id: intent.identity.logical_head_id,
                logical_path: intent.identity.logical_path,
                generation: intent.generation,
                verdict: ReconcileVerdict::UnknownRetained,
                network_conclusion: NetworkSideConclusion::ReadOnlyRemoteUnreachable {
                    reason: reason.clone(),
                },
                local_conclusion: LocalSideConclusion::UnknownRetained {
                    attempt_id: intent.attempt_id,
                    catalog_generation: catalog.catalog_generation,
                    catalog_digest: catalog.catalog_digest,
                    reason,
                },
                observed_head: None,
                proven_committed_record: None,
                manifest_verified: false,
                objects_verified: 0,
                objects_expected: expected_objects,
                downgraded_to_raw: false,
                historical_objects_preserved: true,
            });
        }

        // Observe remote logical head read-only.
        let observed = match observe_remote_head_readonly(self.remote, &layout) {
            Ok(v) => v,
            Err(e) => {
                let reason = format!("read-only remote head inspection failed: {e}");
                return Ok(ReconcileInspection {
                    attempt_id: intent.attempt_id.clone(),
                    proposal_id: intent.proposal_id,
                    domain: intent.identity.domain,
                    logical_head_id: intent.identity.logical_head_id,
                    logical_path: intent.identity.logical_path,
                    generation: intent.generation,
                    verdict: ReconcileVerdict::UnknownRetained,
                    network_conclusion: NetworkSideConclusion::ReadOnlyRemoteUnreachable {
                        reason: reason.clone(),
                    },
                    local_conclusion: LocalSideConclusion::UnknownRetained {
                        attempt_id: intent.attempt_id,
                        catalog_generation: catalog.catalog_generation,
                        catalog_digest: catalog.catalog_digest,
                        reason,
                    },
                    observed_head: None,
                    proven_committed_record: None,
                    manifest_verified: false,
                    objects_verified: 0,
                    objects_expected: expected_objects,
                    downgraded_to_raw: false,
                    historical_objects_preserved: true,
                });
            }
        };

        let Some(remote_head) = observed else {
            // Remote head does not exist at all.
            if intent.generation == 1 {
                let reason = "read-only S3 inspection proved generation-1 head was never committed; retained uncommitted without replay or Raw downgrade".to_owned();
                return Ok(ReconcileInspection {
                    attempt_id: intent.attempt_id.clone(),
                    proposal_id: intent.proposal_id,
                    domain: intent.identity.domain,
                    logical_head_id: intent.identity.logical_head_id,
                    logical_path: intent.identity.logical_path,
                    generation: intent.generation,
                    verdict: ReconcileVerdict::ConfirmedUncommittedRetained,
                    network_conclusion: NetworkSideConclusion::ReadOnlyConfirmedUncommitted {
                        head_key: intent.head_key,
                        observed_remote_generation: None,
                        observed_remote_etag: None,
                    },
                    local_conclusion: LocalSideConclusion::RetainedUncommitted {
                        attempt_id: intent.attempt_id,
                        catalog_generation: catalog.catalog_generation,
                        catalog_digest: catalog.catalog_digest,
                        reason,
                    },
                    observed_head: None,
                    proven_committed_record: None,
                    manifest_verified: false,
                    objects_verified: 0,
                    objects_expected: expected_objects,
                    downgraded_to_raw: false,
                    historical_objects_preserved: true,
                });
            }
            // Generation > 1 expected a predecessor head, yet remote head disappeared -> UNKNOWN!
            let reason = format!(
                "expected predecessor head for generation {} disappeared on S3",
                intent.generation
            );
            return Ok(ReconcileInspection {
                attempt_id: intent.attempt_id.clone(),
                proposal_id: intent.proposal_id,
                domain: intent.identity.domain,
                logical_head_id: intent.identity.logical_head_id,
                logical_path: intent.identity.logical_path,
                generation: intent.generation,
                verdict: ReconcileVerdict::UnknownRetained,
                network_conclusion: NetworkSideConclusion::ReadOnlyObjectProofFailed {
                    reason: reason.clone(),
                },
                local_conclusion: LocalSideConclusion::UnknownRetained {
                    attempt_id: intent.attempt_id,
                    catalog_generation: catalog.catalog_generation,
                    catalog_digest: catalog.catalog_digest,
                    reason,
                },
                observed_head: None,
                proven_committed_record: None,
                manifest_verified: false,
                objects_verified: 0,
                objects_expected: expected_objects,
                downgraded_to_raw: false,
                historical_objects_preserved: true,
            });
        };

        // Case A: Remote head is still at the EXACT expected predecessor generation & ETag -> uncommitted!
        if intent.generation > 1
            && remote_head.pointer.generation == intent.generation - 1
            && intent.expected_predecessor_head_etag.as_deref()
                == Some(remote_head.head_etag.as_str())
        {
            let reason = format!(
                "read-only S3 inspection proved remote head stayed at predecessor generation {} (ETag {}); retained uncommitted without replay",
                remote_head.pointer.generation, remote_head.head_etag
            );
            return Ok(ReconcileInspection {
                attempt_id: intent.attempt_id.clone(),
                proposal_id: intent.proposal_id,
                domain: intent.identity.domain,
                logical_head_id: intent.identity.logical_head_id,
                logical_path: intent.identity.logical_path,
                generation: intent.generation,
                verdict: ReconcileVerdict::ConfirmedUncommittedRetained,
                network_conclusion: NetworkSideConclusion::ReadOnlyConfirmedUncommitted {
                    head_key: intent.head_key,
                    observed_remote_generation: Some(remote_head.pointer.generation),
                    observed_remote_etag: Some(remote_head.head_etag.clone()),
                },
                local_conclusion: LocalSideConclusion::RetainedUncommitted {
                    attempt_id: intent.attempt_id,
                    catalog_generation: catalog.catalog_generation,
                    catalog_digest: catalog.catalog_digest,
                    reason,
                },
                observed_head: Some(remote_head),
                proven_committed_record: None,
                manifest_verified: false,
                objects_verified: 0,
                objects_expected: expected_objects,
                downgraded_to_raw: false,
                historical_objects_preserved: true,
            });
        }

        // Case B: Remote head matches our EXACT attempt/proposal/generation/identity/revisions?
        let ptr = &remote_head.pointer;
        let matches_exact_proposal = ptr.generation == intent.generation
            && ptr.proposal_id == intent.proposal_id
            && ptr.attempt_id == intent.attempt_id
            && ptr.domain == intent.identity.domain
            && ptr.logical_head_id == intent.identity.logical_head_id
            && ptr.logical_path == intent.identity.logical_path
            && ptr.source_identity_digest == intent.identity.source_identity_digest
            && ptr.logical_revision == intent.identity.logical_revision
            && ptr.owner_record_digest == intent.owner.owner_record_digest
            && ptr.index_epoch_digest == intent.owner.index_epoch_digest
            && ptr.selection_revision == intent.owner.selection_revision
            && ptr.policy_revision == intent.owner.policy_revision
            && ptr.domain_revision == intent.owner.domain_revision
            && ptr.manifest_key == intent.manifest_key
            && ptr.manifest_digest == intent.manifest_digest
            && ptr.manifest_bytes == intent.manifest_bytes
            && intent
                .manifest_etag
                .as_deref()
                .is_none_or(|e| e == ptr.manifest_etag)
            && ptr.predecessor_head_etag == intent.expected_predecessor_head_etag
            && ptr.predecessor_manifest_digest == intent.expected_predecessor_manifest_digest
            && intent
                .head_pointer_digest
                .as_deref()
                .is_none_or(|d| d == remote_head.pointer_digest)
            && intent
                .head_pointer_bytes
                .is_none_or(|b| b == remote_head.pointer_bytes);

        if !matches_exact_proposal {
            // Another rival writer committed at >= intent.generation -> Conflict412Retained.
            if ptr.generation >= intent.generation {
                let reason = format!(
                    "rival writer committed remote head at generation {} (proposal '{}', ETag {}); retained conflict without overwrite or replay",
                    ptr.generation, ptr.proposal_id, remote_head.head_etag
                );
                return Ok(ReconcileInspection {
                    attempt_id: intent.attempt_id.clone(),
                    proposal_id: intent.proposal_id,
                    domain: intent.identity.domain,
                    logical_head_id: intent.identity.logical_head_id,
                    logical_path: intent.identity.logical_path,
                    generation: intent.generation,
                    verdict: ReconcileVerdict::Conflict412Retained,
                    network_conclusion: NetworkSideConclusion::ReadOnlyConfirmedRivalCommitted {
                        head_key: intent.head_key,
                        rival_generation: ptr.generation,
                        rival_proposal_id: ptr.proposal_id.clone(),
                        rival_head_etag: remote_head.head_etag.clone(),
                    },
                    local_conclusion: LocalSideConclusion::RetainedConflict412 {
                        attempt_id: intent.attempt_id,
                        catalog_generation: catalog.catalog_generation,
                        catalog_digest: catalog.catalog_digest,
                        reason,
                    },
                    observed_head: Some(remote_head),
                    proven_committed_record: None,
                    manifest_verified: false,
                    objects_verified: 0,
                    objects_expected: expected_objects,
                    downgraded_to_raw: false,
                    historical_objects_preserved: true,
                });
            }

            let reason = format!(
                "remote head state (gen {}, ETag {}) diverges from expected predecessor",
                ptr.generation, remote_head.head_etag
            );
            return Ok(ReconcileInspection {
                attempt_id: intent.attempt_id.clone(),
                proposal_id: intent.proposal_id,
                domain: intent.identity.domain,
                logical_head_id: intent.identity.logical_head_id,
                logical_path: intent.identity.logical_path,
                generation: intent.generation,
                verdict: ReconcileVerdict::UnknownRetained,
                network_conclusion: NetworkSideConclusion::ReadOnlyObjectProofFailed {
                    reason: reason.clone(),
                },
                local_conclusion: LocalSideConclusion::UnknownRetained {
                    attempt_id: intent.attempt_id,
                    catalog_generation: catalog.catalog_generation,
                    catalog_digest: catalog.catalog_digest,
                    reason,
                },
                observed_head: Some(remote_head),
                proven_committed_record: None,
                manifest_verified: false,
                objects_verified: 0,
                objects_expected: expected_objects,
                downgraded_to_raw: false,
                historical_objects_preserved: true,
            });
        }

        // Case C: Remote head matches our exact proposal!
        // NOW independently prove existence & exact integrity of:
        //   1) Immutable manifest at `ptr.manifest_key`
        //   2) Every immutable data object listed in the manifest & durable intent
        let manifest_raw = match self.remote.get_full_verified_once(
            intent.identity.domain,
            &ptr.manifest_key,
            &ptr.manifest_etag,
            MAX_MANIFEST_BYTES,
            Some(ptr.manifest_bytes),
            Some(&ptr.manifest_digest),
        ) {
            Ok(b) => b,
            Err(e) => {
                let reason = format!("manifest existence/integrity proof failed during reconcile: {e}");
                return Ok(ReconcileInspection {
                    attempt_id: intent.attempt_id.clone(),
                    proposal_id: intent.proposal_id,
                    domain: intent.identity.domain,
                    logical_head_id: intent.identity.logical_head_id,
                    logical_path: intent.identity.logical_path,
                    generation: intent.generation,
                    verdict: ReconcileVerdict::UnknownRetained,
                    network_conclusion: NetworkSideConclusion::ReadOnlyObjectProofFailed {
                        reason: reason.clone(),
                    },
                    local_conclusion: LocalSideConclusion::UnknownRetained {
                        attempt_id: intent.attempt_id,
                        catalog_generation: catalog.catalog_generation,
                        catalog_digest: catalog.catalog_digest,
                        reason,
                    },
                    observed_head: Some(remote_head),
                    proven_committed_record: None,
                    manifest_verified: false,
                    objects_verified: 0,
                    objects_expected: expected_objects,
                    downgraded_to_raw: false,
                    historical_objects_preserved: true,
                });
            }
        };

        let manifest: RemoteManifestPayload = match serde_json::from_slice(&manifest_raw) {
            Ok(m) => m,
            Err(e) => {
                let reason = format!("manifest JSON decode failed during reconcile: {e}");
                return Ok(ReconcileInspection {
                    attempt_id: intent.attempt_id.clone(),
                    proposal_id: intent.proposal_id,
                    domain: intent.identity.domain,
                    logical_head_id: intent.identity.logical_head_id,
                    logical_path: intent.identity.logical_path,
                    generation: intent.generation,
                    verdict: ReconcileVerdict::UnknownRetained,
                    network_conclusion: NetworkSideConclusion::ReadOnlyObjectProofFailed {
                        reason: reason.clone(),
                    },
                    local_conclusion: LocalSideConclusion::UnknownRetained {
                        attempt_id: intent.attempt_id,
                        catalog_generation: catalog.catalog_generation,
                        catalog_digest: catalog.catalog_digest,
                        reason,
                    },
                    observed_head: Some(remote_head),
                    proven_committed_record: None,
                    manifest_verified: false,
                    objects_verified: 0,
                    objects_expected: expected_objects,
                    downgraded_to_raw: false,
                    historical_objects_preserved: true,
                });
            }
        };

        if let Err(e) = manifest.validate(&intent.owner, &layout) {
            let reason = format!("manifest identity validation failed during reconcile: {e}");
            return Ok(ReconcileInspection {
                attempt_id: intent.attempt_id.clone(),
                proposal_id: intent.proposal_id,
                domain: intent.identity.domain,
                logical_head_id: intent.identity.logical_head_id,
                logical_path: intent.identity.logical_path,
                generation: intent.generation,
                verdict: ReconcileVerdict::UnknownRetained,
                network_conclusion: NetworkSideConclusion::ReadOnlyObjectProofFailed {
                    reason: reason.clone(),
                },
                local_conclusion: LocalSideConclusion::UnknownRetained {
                    attempt_id: intent.attempt_id,
                    catalog_generation: catalog.catalog_generation,
                    catalog_digest: catalog.catalog_digest,
                    reason,
                },
                observed_head: Some(remote_head),
                proven_committed_record: None,
                manifest_verified: false,
                objects_verified: 0,
                objects_expected: expected_objects,
                downgraded_to_raw: false,
                historical_objects_preserved: true,
            });
        }

        if manifest.objects.len() != intent.planned_objects.len()
            || manifest.logical_bytes != intent.logical_bytes
            || manifest.logical_blake3 != intent.logical_blake3
            || manifest.logical_sha256 != intent.logical_sha256
        {
            let reason = "manifest object set or logical digest disagrees with durable intent".to_owned();
            return Ok(ReconcileInspection {
                attempt_id: intent.attempt_id.clone(),
                proposal_id: intent.proposal_id,
                domain: intent.identity.domain,
                logical_head_id: intent.identity.logical_head_id,
                logical_path: intent.identity.logical_path,
                generation: intent.generation,
                verdict: ReconcileVerdict::UnknownRetained,
                network_conclusion: NetworkSideConclusion::ReadOnlyObjectProofFailed {
                    reason: reason.clone(),
                },
                local_conclusion: LocalSideConclusion::UnknownRetained {
                    attempt_id: intent.attempt_id,
                    catalog_generation: catalog.catalog_generation,
                    catalog_digest: catalog.catalog_digest,
                    reason,
                },
                observed_head: Some(remote_head),
                proven_committed_record: None,
                manifest_verified: false,
                objects_verified: 0,
                objects_expected: expected_objects,
                downgraded_to_raw: false,
                historical_objects_preserved: true,
            });
        }

        // Prove existence & exact integrity of every referenced immutable data object!
        let mut verified_count = 0usize;
        for (m_obj, planned) in manifest.objects.iter().zip(intent.planned_objects.iter()) {
            if m_obj.object_key != planned.object_key
                || m_obj.object_digest != planned.object_digest
                || m_obj.sha256_digest != planned.sha256_digest
                || m_obj.bytes != planned.bytes
            {
                let reason = format!(
                    "manifest object #{} disagrees with planned intent object",
                    planned.ordinal
                );
                return Ok(ReconcileInspection {
                    attempt_id: intent.attempt_id.clone(),
                    proposal_id: intent.proposal_id,
                    domain: intent.identity.domain,
                    logical_head_id: intent.identity.logical_head_id,
                    logical_path: intent.identity.logical_path,
                    generation: intent.generation,
                    verdict: ReconcileVerdict::UnknownRetained,
                    network_conclusion: NetworkSideConclusion::ReadOnlyObjectProofFailed {
                        reason: reason.clone(),
                    },
                    local_conclusion: LocalSideConclusion::UnknownRetained {
                        attempt_id: intent.attempt_id,
                        catalog_generation: catalog.catalog_generation,
                        catalog_digest: catalog.catalog_digest,
                        reason,
                    },
                    observed_head: Some(remote_head),
                    proven_committed_record: None,
                    manifest_verified: true,
                    objects_verified: verified_count,
                    objects_expected: expected_objects,
                    downgraded_to_raw: false,
                    historical_objects_preserved: true,
                });
            }
            if let Err(e) = self.remote.verify_full_readonly_once(
                intent.identity.domain,
                &m_obj.object_key,
                &m_obj.etag,
                MAX_IMMUTABLE_OBJECT_BYTES,
                m_obj.bytes,
                &m_obj.object_digest,
            ) {
                let reason = format!(
                    "immutable object '{}' existence/integrity proof failed: {e}",
                    m_obj.object_key
                );
                return Ok(ReconcileInspection {
                    attempt_id: intent.attempt_id.clone(),
                    proposal_id: intent.proposal_id,
                    domain: intent.identity.domain,
                    logical_head_id: intent.identity.logical_head_id,
                    logical_path: intent.identity.logical_path,
                    generation: intent.generation,
                    verdict: ReconcileVerdict::UnknownRetained,
                    network_conclusion: NetworkSideConclusion::ReadOnlyObjectProofFailed {
                        reason: reason.clone(),
                    },
                    local_conclusion: LocalSideConclusion::UnknownRetained {
                        attempt_id: intent.attempt_id,
                        catalog_generation: catalog.catalog_generation,
                        catalog_digest: catalog.catalog_digest,
                        reason,
                    },
                    observed_head: Some(remote_head),
                    proven_committed_record: None,
                    manifest_verified: true,
                    objects_verified: verified_count,
                    objects_expected: expected_objects,
                    downgraded_to_raw: false,
                    historical_objects_preserved: true,
                });
            }
            verified_count += 1;
        }

        // Check local catalog predecessor matches intent's expected CAS token!
        if catalog.catalog_generation != intent.expected_catalog_generation
            || catalog.catalog_digest != intent.expected_catalog_digest
        {
            let reason = format!(
                "remote head committed, but local catalog CAS predecessor moved (expected gen={}, current gen={})",
                intent.expected_catalog_generation, catalog.catalog_generation
            );
            return Ok(ReconcileInspection {
                attempt_id: intent.attempt_id.clone(),
                proposal_id: intent.proposal_id,
                domain: intent.identity.domain,
                logical_head_id: intent.identity.logical_head_id,
                logical_path: intent.identity.logical_path,
                generation: intent.generation,
                verdict: ReconcileVerdict::UnknownRetained,
                network_conclusion: NetworkSideConclusion::ReadOnlyConfirmedCommitted {
                    head_key: remote_head.head_key.clone(),
                    generation: remote_head.pointer.generation,
                    head_etag: remote_head.head_etag.clone(),
                    manifest_verified: true,
                    objects_verified: verified_count,
                },
                local_conclusion: LocalSideConclusion::CasRejectedRetained {
                    attempt_id: intent.attempt_id,
                    catalog_generation: catalog.catalog_generation,
                    catalog_digest: catalog.catalog_digest,
                    reason,
                },
                observed_head: Some(remote_head),
                proven_committed_record: None,
                manifest_verified: true,
                objects_verified: verified_count,
                objects_expected: expected_objects,
                downgraded_to_raw: false,
                historical_objects_preserved: true,
            });
        }

        // BOTH remote AND local evidence independently prove exact commit!
        let proven_record = CommittedGenerationRecord {
            domain: intent.identity.domain,
            logical_head_id: intent.identity.logical_head_id.clone(),
            logical_path: intent.identity.logical_path.clone(),
            generation: intent.generation,
            logical_revision: intent.identity.logical_revision,
            source_identity_digest: intent.identity.source_identity_digest.clone(),
            selection_revision: intent.owner.selection_revision,
            policy_revision: intent.owner.policy_revision,
            domain_revision: intent.owner.domain_revision,
            owner_record_digest: intent.owner.owner_record_digest.clone(),
            head_key: remote_head.head_key.clone(),
            head_etag: remote_head.head_etag.clone(),
            head_pointer_digest: remote_head.pointer_digest.clone(),
            head_pointer_bytes: remote_head.pointer_bytes,
            manifest_key: ptr.manifest_key.clone(),
            manifest_digest: ptr.manifest_digest.clone(),
            manifest_bytes: ptr.manifest_bytes,
            manifest_etag: ptr.manifest_etag.clone(),
            objects: manifest.objects,
            logical_bytes: intent.logical_bytes,
            logical_blake3: intent.logical_blake3,
            logical_sha256: intent.logical_sha256,
            attempt_id: intent.attempt_id.clone(),
            proposal_id: intent.proposal_id.clone(),
        };

        Ok(ReconcileInspection {
            attempt_id: intent.attempt_id.clone(),
            proposal_id: intent.proposal_id,
            domain: intent.identity.domain,
            logical_head_id: intent.identity.logical_head_id,
            logical_path: intent.identity.logical_path,
            generation: intent.generation,
            verdict: ReconcileVerdict::ProvenCommittedNeedsLocalAck,
            network_conclusion: NetworkSideConclusion::ReadOnlyConfirmedCommitted {
                head_key: remote_head.head_key.clone(),
                generation: remote_head.pointer.generation,
                head_etag: remote_head.head_etag.clone(),
                manifest_verified: true,
                objects_verified: verified_count,
            },
            local_conclusion: LocalSideConclusion::ProvenPendingLocalAck {
                attempt_id: intent.attempt_id,
                expected_catalog_generation: intent.expected_catalog_generation,
                expected_catalog_digest: intent.expected_catalog_digest,
            },
            observed_head: Some(remote_head),
            proven_committed_record: Some(proven_record),
            manifest_verified: true,
            objects_verified: verified_count,
            objects_expected: expected_objects,
            downgraded_to_raw: false,
            historical_objects_preserved: true,
        })
    }

    /// Reconcile an intent after disconnect/crash/restart:
    /// - Performs read-only inspection first.
    /// - Only executes expected-catalog CAS + single local ack if BOTH remote
    ///   and local proofs confirm commit (`ProvenCommittedNeedsLocalAck`).
    /// - Otherwise explicitly preserves as `RetainedUncommitted`,
    ///   `RetainedConflict`, or `RetainedUnknown`. Never replays, never
    ///   overwrites, never downgrades to Raw, never deletes history.
    pub fn reconcile_attempt_after_restart(&self, attempt_id: &str) -> Result<ReconcileResolution> {
        let inspection = self.inspect_attempt_readonly(attempt_id)?;
        let intent = self
            .local
            .load_intent(attempt_id)?
            .with_context(|| format!("durable intent '{attempt_id}' disappeared"))?;

        match inspection.verdict {
            ReconcileVerdict::AlreadySettled => Ok(ReconcileResolution::AlreadySettled {
                attempt_id: inspection.attempt_id,
                network_conclusion: inspection.network_conclusion,
                local_conclusion: inspection.local_conclusion,
                downgraded_to_raw: false,
                historical_objects_preserved: true,
            }),
            ReconcileVerdict::ProvenCommittedNeedsLocalAck => {
                let committed = inspection
                    .proven_committed_record
                    .context("missing proven committed record")?;
                let ack = self.local.commit_catalog_cas_and_ack(&CatalogCasAckRequest {
                    attempt_id: intent.attempt_id.clone(),
                    operation: intent.operation.clone(),
                    proposal_id: intent.proposal_id.clone(),
                    expected_owner: intent.owner.clone(),
                    expected_catalog_generation: intent.expected_catalog_generation,
                    expected_catalog_digest: intent.expected_catalog_digest.clone(),
                    committed: committed.clone(),
                })?;
                Ok(ReconcileResolution::SettledCommitted {
                    attempt_id: inspection.attempt_id,
                    network_conclusion: inspection.network_conclusion,
                    local_conclusion: LocalSideConclusion::CatalogCasCommittedSingleAck {
                        attempt_id: ack.attempt_id.clone(),
                        catalog_generation: ack.catalog_generation,
                        new_catalog_digest: ack.new_catalog_digest.clone(),
                    },
                    ack,
                    committed_record: committed,
                    downgraded_to_raw: false,
                    historical_objects_preserved: true,
                })
            }
            ReconcileVerdict::ConfirmedUncommittedRetained => {
                let reason = match &inspection.local_conclusion {
                    LocalSideConclusion::RetainedUncommitted { reason, .. } => reason.clone(),
                    _ => "confirmed uncommitted on S3; retained".into(),
                };
                self.local.mark_intent_outcome(
                    &intent.attempt_id,
                    &intent.owner,
                    DurableIntentOutcome::UncommittedRetained { reason },
                )?;
                Ok(ReconcileResolution::RetainedUncommitted {
                    attempt_id: inspection.attempt_id,
                    network_conclusion: inspection.network_conclusion,
                    local_conclusion: inspection.local_conclusion,
                    downgraded_to_raw: false,
                    historical_objects_preserved: true,
                })
            }
            ReconcileVerdict::Conflict412Retained => {
                let reason = match &inspection.local_conclusion {
                    LocalSideConclusion::RetainedConflict412 { reason, .. } => reason.clone(),
                    _ => "rival committed on S3; retained conflict".into(),
                };
                self.local.mark_intent_outcome(
                    &intent.attempt_id,
                    &intent.owner,
                    DurableIntentOutcome::Conflict412Retained {
                        http_status: 412,
                        reason,
                    },
                )?;
                Ok(ReconcileResolution::RetainedConflict {
                    attempt_id: inspection.attempt_id,
                    network_conclusion: inspection.network_conclusion,
                    local_conclusion: inspection.local_conclusion,
                    downgraded_to_raw: false,
                    historical_objects_preserved: true,
                })
            }
            ReconcileVerdict::UnknownRetained => {
                // Only update intent note if current owner still matches; if owner drifted, leave untouched.
                if self.local.current_owner().ok().as_ref() == Some(&intent.owner) {
                    let reason = match &inspection.local_conclusion {
                        LocalSideConclusion::UnknownRetained { reason, .. }
                        | LocalSideConclusion::CasRejectedRetained { reason, .. } => reason.clone(),
                        _ => "unknown state retained".into(),
                    };
                    let _ = self.local.mark_intent_outcome(
                        &intent.attempt_id,
                        &intent.owner,
                        DurableIntentOutcome::UnknownRetained { reason },
                    );
                }
                Ok(ReconcileResolution::RetainedUnknown {
                    attempt_id: inspection.attempt_id,
                    network_conclusion: inspection.network_conclusion,
                    local_conclusion: inspection.local_conclusion,
                    downgraded_to_raw: false,
                    historical_objects_preserved: true,
                })
            }
        }
    }

    /// Reconcile every unresolved durable intent discovered after restart.
    pub fn reconcile_all_unresolved_after_restart(&self) -> Result<Vec<ReconcileResolution>> {
        let intents = self.local.load_unresolved_intents()?;
        let mut out = Vec::with_capacity(intents.len());
        for intent in intents {
            if intent.phase.is_unresolved_for_reconcile() {
                out.push(self.reconcile_attempt_after_restart(&intent.attempt_id)?);
            }
        }
        Ok(out)
    }
}

// ============================================================================
// Cold-Read Verifier (Old & New Generations via Strict 206 Conditional Range)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColdReadVerification {
    pub domain: LogicalHeadDomain,
    pub logical_head_id: String,
    pub logical_path: String,
    pub generation: u64,
    pub logical_revision: u64,
    pub manifest_key: String,
    pub manifest_etag: String,
    pub logical_bytes: u64,
    pub logical_blake3: String,
    pub logical_sha256: String,
    pub range_proofs: Vec<VerifiedRangeProof>,
    #[serde(skip)]
    pub payload: Vec<u8>,
}

pub struct DirectS3ColdReader<'a> {
    remote: &'a dyn RemoteS3PublicationPort,
}

impl<'a> DirectS3ColdReader<'a> {
    pub fn new(remote: &'a dyn RemoteS3PublicationPort) -> Self {
        Self { remote }
    }

    /// Independently cold-read and cryptographically verify any committed
    /// generation (old or new, active, renamed, or tombstoned) using strict
    /// `If-Match` manifest readback + `206 Partial Content` conditional range GETs.
    pub fn cold_read_generation(
        &self,
        owner: &OwnerAuthoritySnapshot,
        record: &CommittedGenerationRecord,
    ) -> Result<ColdReadVerification> {
        self.remote.verify_operator_authority(owner)?;
        ensure!(
            record.domain.is_processor_domain()
                && is_valid_hex64(&record.logical_head_id)
                && is_valid_hex64(&record.manifest_digest)
                && is_strong_etag(&record.manifest_etag),
            "invalid CommittedGenerationRecord for cold read"
        );
        let layout = NamespaceKeyLayout::new(owner, record.domain, &record.logical_head_id)?;
        ensure!(
            record.manifest_key == layout.manifest_key(record.generation, &record.manifest_digest)?,
            "cold read manifest key violates domain layout"
        );
        let manifest_raw = self.remote.get_full_verified_once(
            record.domain,
            &record.manifest_key,
            &record.manifest_etag,
            MAX_MANIFEST_BYTES,
            Some(record.manifest_bytes),
            Some(&record.manifest_digest),
        )?;
        let manifest: RemoteManifestPayload = serde_json::from_slice(&manifest_raw)?;
        manifest.validate(owner, &layout)?;
        ensure!(
            manifest.generation == record.generation
                && manifest.logical_revision == record.logical_revision
                && manifest.source_identity_digest == record.source_identity_digest
                && manifest.logical_bytes == record.logical_bytes
                && manifest.logical_blake3 == record.logical_blake3
                && manifest.logical_sha256 == record.logical_sha256
                && manifest.objects == record.objects,
            "cold read manifest disagrees with committed catalog record"
        );

        let mut payload = Vec::with_capacity(record.logical_bytes as usize);
        let mut range_proofs = Vec::new();
        let mut total_b3 = blake3::Hasher::new();
        let mut total_sha = Sha256::new();
        for obj in &manifest.objects {
            let mut obj_b3 = blake3::Hasher::new();
            let mut obj_sha = Sha256::new();
            let mut obj_read = 0u64;
            let mut offset = 0u64;
            while offset < obj.bytes {
                let take = (obj.bytes - offset).min(COLD_READ_RANGE_CHUNK_BYTES);
                let expected_slice_digest = if offset == 0 && take == obj.bytes {
                    Some(obj.object_digest.as_str())
                } else {
                    None
                };
                let (slice, proof) = self.remote.get_range_206_verified_once(
                    record.domain,
                    &obj.object_key,
                    &obj.etag,
                    offset,
                    take,
                    obj.bytes,
                    expected_slice_digest,
                )?;
                ensure!(proof.http_status == 206, "cold read requires HTTP 206");
                obj_b3.update(&slice);
                obj_sha.update(&slice);
                total_b3.update(&slice);
                total_sha.update(&slice);
                payload.extend_from_slice(&slice);
                obj_read += slice.len() as u64;
                range_proofs.push(proof);
                offset += take;
            }
            ensure!(
                obj_read == obj.bytes
                    && obj_b3.finalize().to_hex().as_str() == obj.object_digest
                    && format!("{:x}", obj_sha.finalize()) == obj.sha256_digest,
                "cold read object '{}' integrity check failed",
                obj.object_key
            );
        }

        let got_b3 = total_b3.finalize().to_hex().to_string();
        let got_sha = format!("{:x}", total_sha.finalize());
        ensure!(
            payload.len() as u64 == record.logical_bytes
                && got_b3 == record.logical_blake3
                && got_sha == record.logical_sha256,
            "cold read reassembled payload digest mismatch"
        );

        Ok(ColdReadVerification {
            domain: record.domain,
            logical_head_id: record.logical_head_id.clone(),
            logical_path: record.logical_path.clone(),
            generation: record.generation,
            logical_revision: record.logical_revision,
            manifest_key: record.manifest_key.clone(),
            manifest_etag: record.manifest_etag.clone(),
            logical_bytes: record.logical_bytes,
            logical_blake3: got_b3,
            logical_sha256: got_sha,
            range_proofs,
            payload,
        })
    }
}
