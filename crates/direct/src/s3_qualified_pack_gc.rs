//! Qualified S3 Physical Whole-Pack Permanent GC (`OUT-04`).
//!
//! Wires S3 versioned-bucket exact-`VersionId` permanent deletion into the
//! shared `crates/formats` `QualifiedPackGc` + `PackGcJournal` +
//! `execute_qualified_whole_pack_gc` layer.
//!
//! Hard safety invariants:
//! - NEVER issues a versionless S3 `DELETE` (which creates a delete marker on
//!   versioned buckets or silently unlinks unversioned objects).
//! - Requires bucket versioning enabled AND a positive non-`"null"` `VersionId`
//!   confirmed by both `HEAD ?versionId=` and `GET ?versions` listing.
//! - Requires all 5 `QualifiedPackGc` witnesses: authenticated V2
//!   `ReferenceManifest` head/CAS, complete live/history/trash/retained/unknown
//!   closure via `plan_whole_pack_gc`, explicit `UserPermanentDeleteScopeWitness`,
//!   persisted `PackGcJournal` intent in `state.db`, and exact versioned S3
//!   permanent-delete qualification.
//! - Rechecks live remote head + head `VersionId` fence before persisting intent
//!   AND before every pack delete.
//! - Verifies positive absence readback (`HEAD ?versionId=` -> `404 NotFound`
//!   AND `GET ?versions` confirms zero remaining copies of that `VersionId` and
//!   zero delete markers).
//! - Unversioned buckets, `"null"` version IDs, delete markers, stale/V1/unknown
//!   heads, incomplete pins, concurrent head races, wrong `VersionId`, and
//!   foreign scopes ALWAYS fail closed with `PACK_GC_HOLD`.

use cloudsync_formats::immutable_pack::{
    self,
    reference_lifecycle::{
        execute_qualified_whole_pack_gc, execute_qualified_whole_pack_gc_with_arm_hook,
        ObservedPhysicalPackTarget, PackGcJournal, PackGcPlanInput, PackGcReceipt,
        PackReferenceCatalog, PhysicalPackDeleteReceipt, PhysicalPackGcBackend, ReferenceManifest,
    },
    AuthenticatedHeadWitness, Domain, Manifest, PackInfo, PermanentDeleteBackendWitness,
    PermanentDeletePrimitive, QualifiedPackGc, RecordCodec, UserPermanentDeleteScopeWitness,
};
use crate::remote_store::direct_s3_pack_split::DirectS3DataPackSession;
use crate::remote_store::s3_data_pack_scope::{self, Scope};
use cloudsync_formats::s3_data_pack_head::s3_preview_strong_etag;
use anyhow::{bail, ensure, Context, Result};
use opendal::options::{DeleteOptions, ListOptions, StatOptions};
use opendal::{ErrorKind, Operator};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

fn b3_digest<T: Serialize>(value: &T) -> Result<[u8; 32]> {
    let raw = serde_json::to_vec(value)?;
    Ok(*blake3::hash(&raw).as_bytes())
}

fn require_positive_version_id(version: Option<&str>, context_label: &str) -> Result<String> {
    let Some(v) = version else {
        bail!(
            "{}: {context_label} has no S3 VersionId (unversioned bucket refused)",
            immutable_pack::PACK_GC_HOLD
        );
    };
    ensure!(
        !v.is_empty()
            && !v.eq_ignore_ascii_case("null")
            && v.len() <= 256
            && !v.chars().any(char::is_control),
        "{}: {context_label} has invalid or null S3 VersionId {v:?} (versioning suspended/unversioned refused)",
        immutable_pack::PACK_GC_HOLD
    );
    Ok(v.to_owned())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct S3PackDeleteAudit {
    pub pack_id: String,
    pub key: String,
    pub version_id: String,
    pub stored_bytes: u64,
    pub absence_confirmed: bool,
}

/// Qualified S3 versioned-bucket physical pack GC adapter implementing the
/// shared `PhysicalPackGcBackend` contract.
pub struct S3VersionedPhysicalPackGcAdapter {
    op: Operator,
    runtime: Arc<tokio::runtime::Runtime>,
    scope: Scope,
    workspace_scope: [u8; 32],
    owner_id: [u8; 32],
    backend_scope_id: String,
    delete_audits: Mutex<Vec<S3PackDeleteAudit>>,
}

impl S3VersionedPhysicalPackGcAdapter {
    pub fn new(
        op: Operator,
        runtime: Arc<tokio::runtime::Runtime>,
        scope: Scope,
        workspace_scope: [u8; 32],
        owner_id: [u8; 32],
    ) -> Result<Self> {
        ensure!(
            workspace_scope != [0; 32] && owner_id != [0; 32],
            "{}: S3 pack GC adapter requires non-zero workspace/owner scope",
            immutable_pack::PACK_GC_HOLD
        );
        ensure!(
            scope.valid(),
            "{}: invalid dedicated S3 Data pack scope",
            immutable_pack::PACK_GC_HOLD
        );
        let info = op.info();
        ensure!(
            info.scheme() == "s3"
                && info.name() == scope.operator_name
                && info.root() == scope.operator_root,
            "{}: S3 pack GC operator does not match authenticated scope",
            immutable_pack::PACK_GC_HOLD
        );
        let backend_scope_id = format!(
            "s3-versioned:{}:{}:{}",
            scope.operator_name,
            scope.operator_root,
            scope.namespace()?
        );
        Ok(Self {
            op,
            runtime,
            scope,
            workspace_scope,
            owner_id,
            backend_scope_id,
            delete_audits: Mutex::new(Vec::new()),
        })
    }

    pub fn delete_audits(&self) -> Vec<S3PackDeleteAudit> {
        self.delete_audits
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn dispatched_delete_count(&self) -> usize {
        self.delete_audits
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Proves that the S3 operator supports versioned stat/delete/list AND that
    /// the target bucket is actively versioned (non-`"null"` `VersionId` on the
    /// live head, confirmed by both `HEAD ?versionId=` and `GET ?versions`).
    pub fn verify_bucket_versioning_and_head(&self) -> Result<String> {
        let cap = self.op.info().capability();
        ensure!(
            cap.stat
                && cap.stat_with_version
                && cap.delete
                && cap.delete_with_version
                && cap.list
                && cap.list_with_versions,
            "{}: S3 operator lacks native versioned stat/delete/list capabilities",
            immutable_pack::PACK_GC_HOLD
        );
        let head_key = self.scope.head_key()?;
        let head_meta = cloudsync_transfer_io::wait_on(&self.runtime, self.op.stat(&head_key))
            .with_context(|| {
                format!(
                    "{}: failed to stat remote S3 head {head_key}",
                    immutable_pack::PACK_GC_HOLD
                )
            })?;
        ensure!(
            !head_meta.is_deleted(),
            "{}: remote S3 head is a delete marker",
            immutable_pack::PACK_GC_HOLD
        );
        let head_etag = head_meta.etag().unwrap_or_default();
        ensure!(
            s3_preview_strong_etag(head_etag),
            "{}: remote S3 head lacks strong ETag",
            immutable_pack::PACK_GC_HOLD
        );
        let head_version = require_positive_version_id(head_meta.version(), "remote S3 head")?;

        // Independently verify exact-version HEAD readback for the head object.
        let versioned_meta = cloudsync_transfer_io::wait_on(
            &self.runtime,
            self.op.stat_options(
                &head_key,
                StatOptions {
                    version: Some(head_version.clone()),
                    ..Default::default()
                },
            ),
        )
        .with_context(|| {
            format!(
                "{}: exact-VersionId HEAD probe failed on remote S3 head",
                immutable_pack::PACK_GC_HOLD
            )
        })?;
        ensure!(
            versioned_meta.version() == Some(head_version.as_str())
                && versioned_meta.etag() == Some(head_etag)
                && !versioned_meta.is_deleted(),
            "{}: exact-VersionId HEAD probe drifted on remote S3 head",
            immutable_pack::PACK_GC_HOLD
        );

        // Verify GET ?versions listing returns the exact non-deleted head version.
        let listed_versions = cloudsync_transfer_io::wait_on(
            &self.runtime,
            self.op.list_options(
                &head_key,
                ListOptions {
                    versions: true,
                    ..Default::default()
                },
            ),
        )
        .with_context(|| {
            format!(
                "{}: S3 bucket version listing (?versions) unavailable",
                immutable_pack::PACK_GC_HOLD
            )
        })?;
        let head_listed = listed_versions.iter().any(|entry| {
            entry.path() == head_key
                && entry.metadata().version() == Some(head_version.as_str())
                && !entry.metadata().is_deleted()
        });
        ensure!(
            head_listed,
            "{}: S3 ?versions listing did not confirm active versioned head {head_version}",
            immutable_pack::PACK_GC_HOLD
        );
        Ok(head_version)
    }

    fn list_exact_key_versions(&self, key: &str) -> Result<Vec<(Option<String>, bool)>> {
        let entries = cloudsync_transfer_io::wait_on(
            &self.runtime,
            self.op.list_options(
                key,
                ListOptions {
                    versions: true,
                    ..Default::default()
                },
            ),
        )?;
        Ok(entries
            .into_iter()
            .filter(|e| e.path() == key)
            .map(|e| (e.metadata().version().map(str::to_owned), e.metadata().is_deleted()))
            .collect())
    }
}

impl PhysicalPackGcBackend for S3VersionedPhysicalPackGcAdapter {
    fn primitive(&self) -> PermanentDeletePrimitive {
        PermanentDeletePrimitive::S3VersionedExactPermanentDelete
    }

    fn backend_scope_id(&self) -> &str {
        &self.backend_scope_id
    }

    fn verify_owner_binding(
        &self,
        workspace_scope: [u8; 32],
        owner_id: [u8; 32],
        binding_id: &str,
    ) -> Result<PermanentDeleteBackendWitness> {
        ensure!(
            workspace_scope == self.workspace_scope
                && owner_id == self.owner_id
                && binding_id == self.scope.binding_id,
            "{}: S3 pack GC owner/workspace/binding mismatch (foreign scope refused)",
            immutable_pack::PACK_GC_HOLD
        );
        let head_version = self.verify_bucket_versioning_and_head()?;
        let qualification_digest = b3_digest(&(
            "s3-versioned-pack-gc-qualification-v1",
            workspace_scope,
            owner_id,
            binding_id,
            &self.scope.repo_id,
            &self.scope.owner_incarnation,
            &self.scope.remote_epoch,
            &self.scope.operator_name,
            &self.scope.operator_root,
            &head_version,
            &self.backend_scope_id,
        ))?;
        PermanentDeleteBackendWitness::new(
            PermanentDeletePrimitive::S3VersionedExactPermanentDelete,
            self.backend_scope_id.clone(),
            true,
            true,
            true,
            qualification_digest,
        )
    }

    fn observe_pack_target(
        &self,
        pack_id: &str,
        expected_pack: &PackInfo,
    ) -> Result<ObservedPhysicalPackTarget> {
        ensure!(
            expected_pack.id == pack_id
                && expected_pack.class.binding_id == self.scope.binding_id
                && expected_pack.domain == Domain::Data,
            "{}: S3 pack descriptor binding/domain mismatch",
            immutable_pack::PACK_GC_HOLD
        );
        let namespace = self.scope.namespace()?;
        let pack_key = self.scope.pack_key(pack_id)?;
        let meta = cloudsync_transfer_io::wait_on(&self.runtime, self.op.stat(&pack_key))
            .with_context(|| format!("failed to observe S3 pack target {pack_key}"))?;
        ensure!(
            !meta.is_deleted(),
            "{}: S3 pack target {pack_key} is already a delete marker",
            immutable_pack::PACK_GC_HOLD
        );
        ensure!(
            meta.content_length() == expected_pack.len,
            "{}: S3 pack target {pack_key} length {} differs from descriptor {}",
            immutable_pack::PACK_GC_HOLD,
            meta.content_length(),
            expected_pack.len
        );
        let etag = meta
            .etag()
            .filter(|e| s3_preview_strong_etag(e))
            .with_context(|| {
                format!(
                    "{}: S3 pack target {pack_key} lacks strong ETag",
                    immutable_pack::PACK_GC_HOLD
                )
            })?;
        let version_id = require_positive_version_id(meta.version(), &format!("pack {pack_id}"))?;

        // Independently verify exact VersionId via HEAD ?versionId=<version_id>.
        let vmeta = cloudsync_transfer_io::wait_on(
            &self.runtime,
            self.op.stat_options(
                &pack_key,
                StatOptions {
                    version: Some(version_id.clone()),
                    ..Default::default()
                },
            ),
        )
        .with_context(|| {
            format!(
                "{}: exact-VersionId stat failed for S3 pack {pack_id}",
                immutable_pack::PACK_GC_HOLD
            )
        })?;
        ensure!(
            vmeta.version() == Some(version_id.as_str())
                && vmeta.etag() == Some(etag)
                && vmeta.content_length() == expected_pack.len
                && !vmeta.is_deleted(),
            "{}: exact-VersionId stat drifted for S3 pack {pack_id}",
            immutable_pack::PACK_GC_HOLD
        );

        let observation_digest = b3_digest(&(
            "s3-versioned-pack-observation-v1",
            &pack_key,
            &version_id,
            etag,
            expected_pack.len,
            &namespace,
        ))?;
        Ok(ObservedPhysicalPackTarget {
            pack_id: pack_id.to_owned(),
            native_id: pack_key,
            native_version: version_id,
            stored_bytes: expected_pack.len,
            parent_id: namespace,
            observation_digest,
        })
    }

    fn delete_dead_pack(
        &self,
        authority: &QualifiedPackGc,
        target: &ObservedPhysicalPackTarget,
    ) -> Result<PhysicalPackDeleteReceipt> {
        // 1. Lowest physical delete boundary: require sealed QualifiedPackGc.
        immutable_pack::require_pack_gc_authority(Some(authority))?;
        authority.permits_pack_delete(
            &target.pack_id,
            &self.scope.binding_id,
            self.workspace_scope,
            self.owner_id,
            authority.intent_id(),
            PermanentDeletePrimitive::S3VersionedExactPermanentDelete,
            &self.backend_scope_id,
        )?;
        target.validate()?;

        let expected_key = self.scope.pack_key(&target.pack_id)?;
        ensure!(
            target.native_id == expected_key && target.parent_id == self.scope.namespace()?,
            "{}: target key/parent escaped owned S3 Data pack scope",
            immutable_pack::PACK_GC_HOLD
        );
        let version_id =
            require_positive_version_id(Some(&target.native_version), "delete target")?;

        // 2. Pre-delete exact-VersionId verification (catches wrong/mutated VersionId).
        let pre = cloudsync_transfer_io::wait_on(
            &self.runtime,
            self.op.stat_options(
                &expected_key,
                StatOptions {
                    version: Some(version_id.clone()),
                    ..Default::default()
                },
            ),
        )
        .with_context(|| {
            format!(
                "{}: pre-delete exact-VersionId {version_id} not found for {expected_key}",
                immutable_pack::PACK_GC_HOLD
            )
        })?;
        ensure!(
            pre.version() == Some(version_id.as_str())
                && pre.content_length() == target.stored_bytes
                && !pre.is_deleted(),
            "{}: pre-delete exact-VersionId/extent mismatch for {expected_key}",
            immutable_pack::PACK_GC_HOLD
        );

        // Refuse if any delete marker is already present on this owned pack key.
        let pre_versions = self.list_exact_key_versions(&expected_key)?;
        ensure!(
            !pre_versions.iter().any(|(_, is_dm)| *is_dm),
            "{}: unexpected delete marker already present on {expected_key}",
            immutable_pack::PACK_GC_HOLD
        );

        // 3. Issue exact-VersionId permanent delete (NEVER versionless DELETE).
        cloudsync_transfer_io::wait_on(
            &self.runtime,
            self.op.delete_options(
                &expected_key,
                DeleteOptions {
                    version: Some(version_id.clone()),
                    ..Default::default()
                },
            ),
        )
        .with_context(|| {
            format!("S3 exact-VersionId delete failed for {expected_key}?versionId={version_id}")
        })?;

        // 4. Positive absence readback on the EXACT VersionId.
        //    If the server created a delete marker instead of permanently
        //    deleting this version, HEAD ?versionId=<version_id> will still
        //    return 200 OK (and ?versions will show a delete marker).
        match cloudsync_transfer_io::wait_on(
            &self.runtime,
            self.op.stat_options(
                &expected_key,
                StatOptions {
                    version: Some(version_id.clone()),
                    ..Default::default()
                },
            ),
        ) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Ok(_) => {
                bail!(
                    "{}: positive absence readback FAILED — exact VersionId {version_id} still exists on {expected_key} (delete marker or ignored versionId)",
                    immutable_pack::PACK_GC_HOLD
                );
            }
            Err(e) => {
                bail!(
                    "{}: positive absence readback uncertain for {expected_key}?versionId={version_id}: {e}",
                    immutable_pack::PACK_GC_HOLD
                );
            }
        }

        // 5. Confirm via GET ?versions that neither the deleted VersionId nor
        //    any delete marker exists on this key.
        let post_versions = self.list_exact_key_versions(&expected_key)?;
        ensure!(
            !post_versions
                .iter()
                .any(|(v, _)| v.as_deref() == Some(version_id.as_str())),
            "{}: ?versions readback still lists deleted VersionId {version_id} for {expected_key}",
            immutable_pack::PACK_GC_HOLD
        );
        ensure!(
            !post_versions.iter().any(|(_, is_dm)| *is_dm),
            "{}: S3 delete produced a delete marker instead of permanent VersionId deletion on {expected_key}",
            immutable_pack::PACK_GC_HOLD
        );

        let absence_proof_digest = b3_digest(&(
            "s3-versioned-pack-gc-permanent-absence-v1",
            self.workspace_scope,
            self.owner_id,
            &self.scope.binding_id,
            authority.intent_id(),
            &target.pack_id,
            &expected_key,
            &version_id,
            target.stored_bytes,
            &self.backend_scope_id,
        ))?;

        self.delete_audits
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(S3PackDeleteAudit {
                pack_id: target.pack_id.clone(),
                key: expected_key.clone(),
                version_id: version_id.clone(),
                stored_bytes: target.stored_bytes,
                absence_confirmed: true,
            });

        Ok(PhysicalPackDeleteReceipt {
            pack_id: target.pack_id.clone(),
            deleted_native_id: expected_key,
            deleted_version: version_id,
            deleted_bytes: target.stored_bytes,
            absence_confirmed: true,
            absence_proof_digest,
        })
    }
}

/// Complete S3 V2 observation needed to execute qualified physical pack GC.
pub struct S3QualifiedPackGcObservation<'a> {
    pub workspace_scope: [u8; 32],
    pub owner_id: [u8; 32],
    pub reference_manifest: &'a ReferenceManifest,
    pub all_packs: &'a BTreeMap<String, PackInfo>,
    pub pinned_manifests: &'a [Manifest],
    pub pins_complete: bool,
    pub unknown_exact_pack_ids: Option<&'a BTreeSet<String>>,
    pub unknown_head_present: bool,
    pub intent_id: &'a str,
    pub user_confirmation: &'a UserPermanentDeleteScopeWitness,
}

/// End-to-end qualified S3 physical pack GC orchestrator bound to an active
/// `DirectS3DataPackSession` and shared `PackGcJournal`.
///
/// Enforces:
/// - Active V2 `ReferenceManifest` head with strong ETag + positive `VersionId`.
/// - Complete `packs/` prefix audit: any foreign or unrecognized key in `packs/`
///   sets `external_scope_present = true` and fails closed with `PACK_GC_HOLD`.
/// - Live remote head + `VersionId` fence rechecked before persisting intent AND
///   before every individual S3 permanent delete.
pub fn execute_s3_qualified_pack_gc(
    session: &DirectS3DataPackSession,
    op: Operator,
    runtime: Arc<tokio::runtime::Runtime>,
    scope: Scope,
    journal: &mut PackGcJournal,
    obs: &S3QualifiedPackGcObservation<'_>,
    codec: &impl RecordCodec,
) -> Result<(PackGcReceipt, S3VersionedPhysicalPackGcAdapter)> {
    execute_s3_qualified_pack_gc_inner(session, op, runtime, scope, journal, obs, codec, None)
}

#[allow(clippy::too_many_arguments)]
fn execute_s3_qualified_pack_gc_inner(
    session: &DirectS3DataPackSession,
    op: Operator,
    runtime: Arc<tokio::runtime::Runtime>,
    scope: Scope,
    journal: &mut PackGcJournal,
    obs: &S3QualifiedPackGcObservation<'_>,
    codec: &impl RecordCodec,
    after_arm_hook: Option<&dyn Fn(&str) -> Result<()>>,
) -> Result<(PackGcReceipt, S3VersionedPhysicalPackGcAdapter)> {
    // 1. Observe live remote S3 head and require V2 reference schema.
    let (observed_head, wire) = session
        .observe_remote_head_readonly()?
        .with_context(|| {
            format!(
                "{}: remote S3 Data pack head absent",
                immutable_pack::PACK_GC_HOLD
            )
        })?;
    ensure!(
        wire.reference_schema == Some(2),
        "{}: remote S3 Data pack head is not authenticated V2 ReferenceManifest (schema={:?})",
        immutable_pack::PACK_GC_HOLD,
        wire.reference_schema
    );
    let current_manifest = obs.reference_manifest.manifest();
    let catalog: &PackReferenceCatalog = obs.reference_manifest.catalog();
    obs.reference_manifest.validate()?;
    ensure!(
        observed_head.manifest.generation == current_manifest.generation
            && observed_head.manifest.digest == obs.reference_manifest_seal_digest(session, codec)?,
        "{}: observed remote S3 head does not match authenticated ReferenceManifest",
        immutable_pack::PACK_GC_HOLD
    );

    // 2. Build versioned S3 adapter and verify active bucket versioning on head.
    let adapter = S3VersionedPhysicalPackGcAdapter::new(
        op.clone(),
        runtime.clone(),
        scope.clone(),
        obs.workspace_scope,
        obs.owner_id,
    )?;
    let expected_head_version = adapter.verify_bucket_versioning_and_head()?;

    // 3. Audit `packs/` listing for any foreign or unrecognized keys.
    let packs_prefix = format!("{}/packs/", scope.namespace()?);
    let listed = cloudsync_transfer_io::wait_on(
        &runtime,
        op.list_options(
            &packs_prefix,
            ListOptions {
                recursive: true,
                ..Default::default()
            },
        ),
    )?;
    let mut external_scope_present = false;
    for entry in listed {
        if !entry.metadata().is_file() {
            continue;
        }
        let Some(leaf) = entry.path().strip_prefix(&packs_prefix) else {
            external_scope_present = true;
            break;
        };
        if !s3_data_pack_scope::digest(leaf) || !obs.all_packs.contains_key(leaf) {
            external_scope_present = true;
            break;
        }
    }

    // 4. Construct Condition 1 (AuthenticatedHeadWitness) bound to head ETag + VersionId.
    let head_witness = AuthenticatedHeadWitness::new(
        current_manifest.binding_id.clone(),
        current_manifest.generation,
        catalog.generation(),
        observed_head.manifest.digest.clone(),
        format!("{}@v:{}", observed_head.etag, expected_head_version),
        true,
    )?;

    let plan_input = PackGcPlanInput {
        workspace_scope: obs.workspace_scope,
        owner_id: obs.owner_id,
        reference_schema_version: 2,
        head_witness,
        catalog,
        current: current_manifest,
        all_packs: obs.all_packs,
        pinned_manifests: obs.pinned_manifests,
        pins_complete: obs.pins_complete,
        unknown_exact_pack_ids: obs.unknown_exact_pack_ids,
        unknown_head_present: obs.unknown_head_present,
        external_scope_present,
        intent_id: obs.intent_id,
    };

    // 5. Live generation + VersionId fence rechecked before intent persist AND before each delete.
    let head_key = scope.head_key()?;
    let expected_head = observed_head.clone();
    let op_fence = op.clone();
    let rt_fence = runtime.clone();
    let recheck_live_fence = || -> Result<()> {
        let (now_head, now_wire) = session
            .observe_remote_head_readonly()?
            .context("remote S3 head disappeared during GC")?;
        ensure!(
            now_wire.reference_schema == Some(2) && now_head == expected_head,
            "{}: concurrent S3 head/generation change detected (expected gen {}, got gen {})",
            immutable_pack::PACK_GC_HOLD,
            expected_head.manifest.generation,
            now_head.manifest.generation
        );
        let meta = cloudsync_transfer_io::wait_on(&rt_fence, op_fence.stat(&head_key))?;
        ensure!(
            meta.version() == Some(expected_head_version.as_str())
                && meta.etag() == Some(expected_head.etag.as_str())
                && !meta.is_deleted(),
            "{}: concurrent S3 head VersionId changed during GC",
            immutable_pack::PACK_GC_HOLD
        );
        Ok(())
    };

    let receipt = match after_arm_hook {
        None => execute_qualified_whole_pack_gc(
            journal,
            &adapter,
            &plan_input,
            obs.user_confirmation,
            recheck_live_fence,
        )?,
        Some(hook) => execute_qualified_whole_pack_gc_with_arm_hook(
            journal,
            &adapter,
            &plan_input,
            obs.user_confirmation,
            recheck_live_fence,
            hook,
        )?,
    };

    Ok((receipt, adapter))
}

impl S3QualifiedPackGcObservation<'_> {
    fn reference_manifest_seal_digest(
        &self,
        session: &DirectS3DataPackSession,
        codec: &impl RecordCodec,
    ) -> Result<String> {
        let (head, wire) = session
            .observe_remote_head_readonly()?
            .context("remote S3 head absent")?;
        let verified = session.read_reference_manifest_for_head(&head, &wire, codec)?;
        ensure!(
            verified == *self.reference_manifest,
            "{}: caller ReferenceManifest differs from authenticated remote V2 manifest",
            immutable_pack::PACK_GC_HOLD
        );
        Ok(head.manifest.digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloudsync_base::allow_roots::Binding;
    use cloudsync_formats::immutable_pack::{
        reference_lifecycle::{
            MemberReference, PackGcIntentPhase, PackGcItemState, ReferenceClass, ReferenceEdit,
        },
        Format, Identity, PackClass, Placement,
    };
    use crate::remote_store::direct_s3_pack_split::RemoteDataPackHeadWire;
    use crate::remote_store::Store;
    use cloudsync_formats::repository_key_codec::{pack_binding, DataPackKeySuite, PublicParameters};
    use axum::{
        body::{to_bytes, Body},
        extract::Request,
        http::{Method, Response},
        Router,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    fn hex_id(label: &str) -> String {
        blake3::hash(label.as_bytes()).to_hex().to_string()
    }

    #[derive(Clone, Debug)]
    struct VersionEntry {
        version_id: String,
        bytes: Vec<u8>,
        etag: String,
        is_delete_marker: bool,
    }

    #[derive(Default)]
    struct VersionedS3Oracle {
        /// Map from full URI path (`/fixture/...`) to ordered version history (latest last).
        versions: BTreeMap<String, Vec<VersionEntry>>,
        next_ver: u64,
        /// When true, simulates an unversioned bucket (omits `x-amz-version-id`).
        unversioned: bool,
        /// When true, returns `"null"` as `x-amz-version-id` (suspended versioning).
        null_version_id: bool,
        /// When true, simulates a broken server that inserts a delete marker
        /// instead of permanently deleting the requested `versionId`.
        force_delete_marker_on_versioned_delete: bool,
        /// Recorded DELETE requests: `(path, version_id_query)`.
        deletes: Vec<(String, Option<String>)>,
        /// Optional hook invoked right before the first pack DELETE is processed.
        on_pack_delete: Option<Box<dyn FnOnce(&mut VersionedS3Oracle) + Send>>,
    }

    impl VersionedS3Oracle {
        fn next_version_id(&mut self) -> String {
            self.next_ver += 1;
            format!("v{:06}", self.next_ver)
        }

        fn put_object(&mut self, path: &str, bytes: Vec<u8>) -> (String, Option<String>) {
            let etag = format!("\"{}\"", blake3::hash(&bytes).to_hex());
            let ver = if self.unversioned {
                None
            } else if self.null_version_id {
                Some("null".to_owned())
            } else {
                Some(self.next_version_id())
            };
            let entry = VersionEntry {
                version_id: ver.clone().unwrap_or_else(|| "null".to_owned()),
                bytes,
                etag: etag.clone(),
                is_delete_marker: false,
            };
            if self.unversioned {
                self.versions.insert(path.to_owned(), vec![entry]);
            } else {
                self.versions.entry(path.to_owned()).or_default().push(entry);
            }
            (etag, ver)
        }

        fn latest(&self, path: &str) -> Option<&VersionEntry> {
            self.versions.get(path).and_then(|v| v.last())
        }

        fn find_version(&self, path: &str, ver: &str) -> Option<&VersionEntry> {
            self.versions
                .get(path)
                .and_then(|v| v.iter().find(|e| e.version_id == ver))
        }
    }

    fn query_param<'a>(query: &'a str, key: &str) -> Option<String> {
        query.split('&').find_map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (k == key).then(|| v.replace("%2F", "/").replace("%2f", "/"))
        })
    }

    fn has_query_flag(query: &str, flag: &str) -> bool {
        query.split('&').any(|pair| {
            let k = pair.split_once('=').map_or(pair, |(k, _)| k);
            k == flag
        })
    }

    async fn serve_versioned_s3(
        state: Arc<Mutex<VersionedS3Oracle>>,
        req: Request,
    ) -> Response<Body> {
        let (parts, body) = req.into_parts();
        let bytes = to_bytes(body, 32 * 1024 * 1024).await.unwrap();
        let path = parts.uri.path().to_owned();
        let query = parts.uri.query().unwrap_or("").to_owned();
        let mut s = state.lock().unwrap();
        let res = Response::builder();

        // ListObjectVersions: GET /fixture?versions&prefix=...
        if parts.method == Method::GET && has_query_flag(&query, "versions") {
            let prefix_rel = query_param(&query, "prefix").unwrap_or_default();
            let prefix_full = format!("/fixture/{prefix_rel}");
            let mut xml_items = String::new();
            for (k, vers) in &s.versions {
                if !k.starts_with(&prefix_full) {
                    continue;
                }
                let rel_key = &k["/fixture/".len()..];
                for (idx, v) in vers.iter().enumerate() {
                    let is_latest = idx + 1 == vers.len();
                    if v.is_delete_marker {
                        xml_items.push_str(&format!(
                            "<DeleteMarker><Key>{rel_key}</Key><VersionId>{}</VersionId><IsLatest>{is_latest}</IsLatest><LastModified>2027-01-02T00:00:00.000Z</LastModified></DeleteMarker>",
                            v.version_id
                        ));
                    } else if !s.unversioned {
                        xml_items.push_str(&format!(
                            "<Version><Key>{rel_key}</Key><VersionId>{}</VersionId><IsLatest>{is_latest}</IsLatest><LastModified>2027-01-02T00:00:00.000Z</LastModified><ETag>{}</ETag><Size>{}</Size></Version>",
                            v.version_id, v.etag, v.bytes.len()
                        ));
                    } else {
                        xml_items.push_str(&format!(
                            "<Version><Key>{rel_key}</Key><VersionId>null</VersionId><IsLatest>true</IsLatest><LastModified>2027-01-02T00:00:00.000Z</LastModified><ETag>{}</ETag><Size>{}</Size></Version>",
                            v.etag, v.bytes.len()
                        ));
                    }
                }
            }
            return res
                .header("content-type", "application/xml")
                .body(Body::from(format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListVersionsResult><Name>fixture</Name><Prefix>{prefix_rel}</Prefix><IsTruncated>false</IsTruncated>{xml_items}</ListVersionsResult>"
                )))
                .unwrap();
        }

        // Standard ListObjectsV2: GET /fixture?list-type=2&prefix=...
        if parts.method == Method::GET && query_param(&query, "prefix").is_some() {
            let prefix_rel = query_param(&query, "prefix").unwrap_or_default();
            let prefix_full = format!("/fixture/{prefix_rel}");
            let mut found = String::new();
            for (k, vers) in &s.versions {
                if !k.starts_with(&prefix_full) {
                    continue;
                }
                if let Some(latest) = vers.last() {
                    if latest.is_delete_marker {
                        continue;
                    }
                    let rel_key = &k["/fixture/".len()..];
                    found.push_str(&format!(
                        "<Contents><Key>{rel_key}</Key><LastModified>2027-01-02T00:00:00.000Z</LastModified><ETag>{}</ETag><Size>{}</Size></Contents>",
                        latest.etag, latest.bytes.len()
                    ));
                }
            }
            return res
                .header("content-type", "application/xml")
                .body(Body::from(format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><IsTruncated>false</IsTruncated>{found}</ListBucketResult>"
                )))
                .unwrap();
        }

        if parts.method == Method::PUT {
            let header = |name: &str| parts.headers.get(name).and_then(|h| h.to_str().ok());
            let live_latest = s.latest(&path).filter(|e| !e.is_delete_marker);
            if header("if-none-match") == Some("*") && live_latest.is_some() {
                return res.status(412).body(Body::empty()).unwrap();
            }
            if let Some(expected_etag) = header("if-match") {
                if live_latest.is_none_or(|e| e.etag != expected_etag) {
                    return res.status(412).body(Body::empty()).unwrap();
                }
            }
            let (etag, ver) = s.put_object(&path, bytes.to_vec());
            let mut b = res.header("etag", etag);
            if let Some(v) = ver {
                b = b.header("x-amz-version-id", v);
            }
            return b.body(Body::empty()).unwrap();
        }

        if parts.method == Method::DELETE {
            if path.contains("/packs/") {
                if let Some(hook) = s.on_pack_delete.take() {
                    hook(&mut s);
                }
            }
            let ver_q = query_param(&query, "versionId");
            s.deletes.push((path.clone(), ver_q.clone()));
            match ver_q {
                Some(vid) if !s.force_delete_marker_on_versioned_delete => {
                    if let Some(list) = s.versions.get_mut(&path) {
                        list.retain(|e| e.version_id != vid);
                        if list.is_empty() {
                            s.versions.remove(&path);
                        }
                    }
                    return res
                        .status(204)
                        .header("x-amz-version-id", vid)
                        .body(Body::empty())
                        .unwrap();
                }
                _ => {
                    // Versionless DELETE or simulated buggy server -> insert delete marker!
                    let dm_ver = s.next_version_id();
                    s.versions.entry(path).or_default().push(VersionEntry {
                        version_id: dm_ver.clone(),
                        bytes: Vec::new(),
                        etag: String::new(),
                        is_delete_marker: true,
                    });
                    return res
                        .status(204)
                        .header("x-amz-delete-marker", "true")
                        .header("x-amz-version-id", dm_ver)
                        .body(Body::empty())
                        .unwrap();
                }
            }
        }

        // HEAD / GET (with optional ?versionId=)
        let ver_q = query_param(&query, "versionId");
        let entry = match &ver_q {
            Some(vid) => s.find_version(&path, vid).cloned(),
            None => s.latest(&path).cloned(),
        };
        let Some(e) = entry else {
            return res.status(404).body(Body::empty()).unwrap();
        };
        if e.is_delete_marker {
            return res
                .status(405)
                .header("x-amz-delete-marker", "true")
                .header("x-amz-version-id", e.version_id)
                .body(Body::empty())
                .unwrap();
        }
        if let Some(expected_etag) = parts.headers.get("if-match").and_then(|h| h.to_str().ok()) {
            if e.etag != expected_etag {
                return res.status(412).body(Body::empty()).unwrap();
            }
        }
        let mut b = res
            .header("etag", &e.etag)
            .header("accept-ranges", "bytes");
        if !s.unversioned {
            b = b.header("x-amz-version-id", &e.version_id);
        }
        if parts.method == Method::HEAD {
            return b.header("content-length", e.bytes.len()).body(Body::empty()).unwrap();
        }
        if let Some(range) = parts.headers.get("range").and_then(|h| h.to_str().ok()) {
            let (start, end) = range.strip_prefix("bytes=").unwrap().split_once('-').unwrap();
            let (a, z) = (start.parse::<usize>().unwrap(), end.parse::<usize>().unwrap());
            return b
                .status(206)
                .header("content-range", format!("bytes {a}-{z}/{}", e.bytes.len()))
                .body(Body::from(e.bytes[a..=z].to_vec()))
                .unwrap();
        }
        b.body(Body::from(e.bytes)).unwrap()
    }

    struct VersionedS3Fixture {
        _dir: tempfile::TempDir,
        state_dir: std::path::PathBuf,
        oracle: Arc<Mutex<VersionedS3Oracle>>,
        op: Operator,
        runtime: Arc<tokio::runtime::Runtime>,
        session: DirectS3DataPackSession,
        scope: Scope,
        codec: DataPackKeySuite,
        workspace_scope: [u8; 32],
        owner_id: [u8; 32],
        binding_id: String,
    }

    impl VersionedS3Fixture {
        fn new() -> Result<Self> {
            crate::remote_store::initialize_tls();
            let dir = tempfile::tempdir()?;
            let state_dir = dir.path().join("state");
            std::fs::create_dir_all(&state_dir)?;
            let oracle = Arc::new(Mutex::new(VersionedS3Oracle::default()));
            let runtime = Arc::new(
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()?,
            );
            let listener = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))?;
            let endpoint = format!("http://{}", listener.local_addr()?);
            let shared = oracle.clone();
            runtime.spawn(async move {
                let app = Router::new().fallback(move |req| serve_versioned_s3(shared.clone(), req));
                axum::serve(listener, app).await.unwrap();
            });
            let op = Operator::from_iter::<opendal::services::S3>(
                [
                    ("endpoint", endpoint.as_str()),
                    ("bucket", "fixture"),
                    ("root", "/route/"),
                    ("region", "us-east-1"),
                    ("access_key_id", "local"),
                    ("secret_access_key", "fixture"),
                    ("disable_config_load", "true"),
                    ("disable_ec2_metadata", "true"),
                    ("enable_virtual_host_style", "false"),
                ]
                .into_iter()
                .map(|(k, v)| (k.into(), v.into())),
            )?;
            let client = reqwest013::Client::builder().no_proxy().build()?;
            let transport = opendal::HttpTransporter::new(
                opendal_http_transport_reqwest::ReqwestTransport::new(client),
            );
            let op = op.with_context(opendal::OperationContext::new().with_http_transport(transport));
            let store = Store::Remote {
                op: op.clone(),
                runtime: runtime.clone(),
                multipart: None,
                webdav_empty: None,
                webdav_trust: None,
                connection_security: Default::default(),
                s3_condition_qualification: Default::default(),
            };
            let binding = Binding::new("s3", "fixture", "route")
                .map_err(|e| anyhow::anyhow!("binding failed: {e:?}"))?;
            let binding_id = pack_binding(&binding)?;
            let repo_id = hex_id("s3-gc-repo-v1");
            let owner_incarnation = hex_id("s3-gc-owner-inc");
            let remote_epoch = hex_id("s3-gc-remote-epoch");
            let session = DirectS3DataPackSession::open_qualified(
                store,
                binding.clone(),
                &repo_id,
                &owner_incarnation,
                &remote_epoch,
                &state_dir.join("pack-session"),
            )?;
            // Clear any probe object/delete emitted during `open_qualified` CAS check.
            oracle.lock().unwrap().deletes.clear();
            let scope = Scope {
                repo_id,
                binding_id: binding_id.clone(),
                owner_incarnation,
                remote_epoch,
                operator_name: op.info().name().to_owned(),
                operator_root: op.info().root().to_owned(),
                head: None,
            };
            let params = PublicParameters::generate(1)?;
            let codec = DataPackKeySuite::new("s3-gc-test-master-key", &params, &binding, false)?;
            Ok(Self {
                _dir: dir,
                state_dir,
                oracle,
                op,
                runtime,
                session,
                scope,
                codec,
                workspace_scope: *blake3::hash(b"s3-gc-workspace-scope").as_bytes(),
                owner_id: *blake3::hash(b"s3-gc-owner-id").as_bytes(),
                binding_id,
            })
        }

        fn journal(&self) -> Result<PackGcJournal> {
            PackGcJournal::open(
                cloudsync_workspace_state::open(&self.state_dir)?,
                self.workspace_scope,
                self.owner_id,
            )
        }

        fn upload_pack(&self, payload: &[u8]) -> Result<(PackInfo, String, String)> {
            let mut bytes = payload.to_vec();
            let payload_len = bytes.len() as u64;
            bytes.extend_from_slice(b"PACK_V1_TRAILER!");
            let id = blake3::hash(&bytes).to_hex().to_string();
            let info = PackInfo {
                id: id.clone(),
                domain: Domain::Data,
                class: PackClass {
                    binding_id: self.binding_id.clone(),
                    domain: Domain::Data,
                    parent_id: hex_id("dir-docs"),
                    directory_id: Some(hex_id("dir-docs")),
                    policy_revision: 1,
                    encrypted: false,
                    key_version: None,
                    temperature: 0,
                },
                len: bytes.len() as u64,
                payload_len,
            };
            let key = self.scope.pack_key(&id)?;
            let full_path = format!("/fixture/route/{key}");
            let (etag, ver) = self.oracle.lock().unwrap().put_object(&full_path, bytes);
            Ok((info, etag, ver.unwrap_or_default()))
        }

        fn make_member(
            &self,
            label: &str,
            rev: u64,
            pack: &PackInfo,
            payload: &[u8],
            class: ReferenceClass,
        ) -> MemberReference {
            let plain_digest = blake3::hash(payload).to_hex().to_string();
            MemberReference {
                relative: format!("docs/{label}.txt"),
                member: immutable_pack::Entry {
                    identity: Identity {
                        logical_id: hex_id(&format!("lid-{label}")),
                        logical_revision: rev,
                        policy_revision: 1,
                        source_version: hex_id(&format!("src-{label}-{rev}")),
                        binding_id: self.binding_id.clone(),
                        directory_id: hex_id("dir-docs"),
                        domain: Domain::Data,
                        format: Format::Raw,
                        encrypted: false,
                        key_version: None,
                        plain_len: payload.len() as u64,
                        plain_digest: plain_digest.clone(),
                    },
                    placement: Placement {
                        parent_id: hex_id("dir-docs"),
                        temperature: 0,
                    },
                    pack_id: pack.id.clone(),
                    offset: 0,
                    stored_len: payload.len() as u64,
                    stored_digest: plain_digest,
                },
                class,
            }
        }

        fn publish_v2_head(
            &self,
            ref_manifest: &ReferenceManifest,
            pack_etags: BTreeMap<String, String>,
        ) -> Result<(String, String)> {
            let generation = ref_manifest.manifest().generation;
            let m_wire = self.codec.seal_reference_manifest(ref_manifest)?;
            let m_digest = blake3::hash(&m_wire).to_hex().to_string();
            let seal = cloudsync_formats::s3_data_pack_head::HistoricalSeal {
                generation,
                digest: m_digest.clone(),
                bytes: m_wire.len() as u64,
                etag: format!("\"{m_digest}\""),
            };
            let gen_key = self.scope.historical_key(&seal)?;
            let gen_full = format!("/fixture/route/{gen_key}");
            let (gen_etag, _) = self.oracle.lock().unwrap().put_object(&gen_full, m_wire);
            let seal = cloudsync_formats::s3_data_pack_head::HistoricalSeal {
                etag: gen_etag,
                ..seal
            };
            let head_wire = RemoteDataPackHeadWire {
                schema: 1,
                domain: "data-pack-v1".to_owned(),
                reference_schema: Some(2),
                repo_id: self.scope.repo_id.clone(),
                binding_id: self.scope.binding_id.clone(),
                generation,
                manifest: seal,
                predecessor_head_etag: None,
                predecessor_manifest_digest: None,
                pack_etags,
            };
            let head_bytes = serde_json::to_vec(&head_wire)?;
            let head_key = self.scope.head_key()?;
            let head_full = format!("/fixture/route/{head_key}");
            let (_head_etag, head_ver) = self.oracle.lock().unwrap().put_object(&head_full, head_bytes);
            Ok((m_digest, head_ver.unwrap_or_default()))
        }

        /// Builds a complete V2 scenario with 5 packs:
        /// - `live_pack`: referenced by live member
        /// - `history_pack`: referenced by history member
        /// - `trash_pack`: referenced by trash group member
        /// - `unknown_pack`: unreferenced in manifest, pinned by `unknown_exact_pack_ids`
        /// - `dead_pack`: completely unreferenced -> sole eligible GC target
        fn setup_five_pack_scenario(
            &self,
        ) -> Result<(
            ReferenceManifest,
            BTreeMap<String, PackInfo>,
            String,
            PackInfo,
            PackInfo,
            PackInfo,
            PackInfo,
            PackInfo,
            String,
        )> {
            let (live_pack, live_etag, _) = self.upload_pack(b"s3-live-member-payload-v1")?;
            let (hist_pack, hist_etag, _) = self.upload_pack(b"s3-history-member-payload-v1")?;
            let (trash_pack, trash_etag, _) = self.upload_pack(b"s3-trash-member-payload-v1")?;
            let (unknown_pack, _, _) = self.upload_pack(b"s3-unknown-inflight-payload-v1")?;
            let (dead_pack, _, dead_ver) = self.upload_pack(b"s3-dead-unreferenced-payload-v1")?;

            let live_ref = self.make_member(
                "live",
                2,
                &live_pack,
                b"s3-live-member-payload-v1",
                ReferenceClass::Live,
            );
            let hist_ref = self.make_member(
                "live",
                1,
                &hist_pack,
                b"s3-history-member-payload-v1",
                ReferenceClass::History,
            );
            let trash_ref = self.make_member(
                "trashed",
                1,
                &trash_pack,
                b"s3-trash-member-payload-v1",
                ReferenceClass::Trash {
                    group_id: hex_id("trash-group-1"),
                    was_current: true,
                },
            );

            let mut manifest_packs = BTreeMap::new();
            manifest_packs.insert(live_pack.id.clone(), live_pack.clone());
            manifest_packs.insert(hist_pack.id.clone(), hist_pack.clone());
            manifest_packs.insert(trash_pack.id.clone(), trash_pack.clone());

            let mut claimed = BTreeSet::new();
            claimed.insert(live_ref.member.identity.logical_id.clone());
            claimed.insert(trash_ref.member.identity.logical_id.clone());

            let catalog = PackReferenceCatalog::from_complete_observation(
                self.binding_id.clone(),
                2,
                2,
                vec![live_ref.clone(), hist_ref, trash_ref],
                claimed,
                &manifest_packs,
                true,
            )?;
            let mut entries = BTreeMap::new();
            entries.insert(
                immutable_pack::record_key(&live_ref.member.identity.logical_id, Domain::Data),
                live_ref.member.clone(),
            );
            let manifest = Manifest {
                binding_id: self.binding_id.clone(),
                generation: 2,
                packs: manifest_packs,
                entries,
                tombstones: BTreeMap::new(),
            };
            let ref_manifest = ReferenceManifest::new(manifest, catalog)?;
            let mut etags = BTreeMap::new();
            etags.insert(live_pack.id.clone(), live_etag);
            etags.insert(hist_pack.id.clone(), hist_etag);
            etags.insert(trash_pack.id.clone(), trash_etag);
            let (seal_digest, _) = self.publish_v2_head(&ref_manifest, etags)?;

            let mut all_packs = BTreeMap::new();
            all_packs.insert(live_pack.id.clone(), live_pack.clone());
            all_packs.insert(hist_pack.id.clone(), hist_pack.clone());
            all_packs.insert(trash_pack.id.clone(), trash_pack.clone());
            all_packs.insert(unknown_pack.id.clone(), unknown_pack.clone());
            all_packs.insert(dead_pack.id.clone(), dead_pack.clone());

            Ok((
                ref_manifest,
                all_packs,
                seal_digest,
                live_pack,
                hist_pack,
                trash_pack,
                unknown_pack,
                dead_pack,
                dead_ver,
            ))
        }
    }

    #[test]
    fn s3_qualified_pack_gc_deletes_dead_pack_permanently_and_preserves_live_history_trash_unknown() -> Result<()> {
        let fx = VersionedS3Fixture::new()?;
        let (ref_m, all_packs, seal_digest, live_p, hist_p, trash_p, unknown_p, dead_p, dead_ver) =
            fx.setup_five_pack_scenario()?;
        let pinned = vec![ref_m.manifest().clone()];
        let mut unknown = BTreeSet::new();
        unknown.insert(unknown_p.id.clone());
        let mut dead_set = BTreeSet::new();
        dead_set.insert(dead_p.id.clone());

        let intent_id = hex_id("s3-gc-intent-1");
        let confirm = UserPermanentDeleteScopeWitness::confirm(
            fx.workspace_scope,
            fx.owner_id,
            fx.binding_id.clone(),
            ref_m.manifest().generation,
            seal_digest.clone(),
            dead_set,
            true,
        )?;
        let obs = S3QualifiedPackGcObservation {
            workspace_scope: fx.workspace_scope,
            owner_id: fx.owner_id,
            reference_manifest: &ref_m,
            all_packs: &all_packs,
            pinned_manifests: &pinned,
            pins_complete: true,
            unknown_exact_pack_ids: Some(&unknown),
            unknown_head_present: false,
            intent_id: &intent_id,
            user_confirmation: &confirm,
        };
        let mut journal = fx.journal()?;
        let (receipt, adapter) = execute_s3_qualified_pack_gc(
            &fx.session,
            fx.op.clone(),
            fx.runtime.clone(),
            fx.scope.clone(),
            &mut journal,
            &obs,
            &fx.codec,
        )?;

        // 1. Durable receipt verified in state.db.
        journal.verify_receipt(&receipt)?;
        assert_eq!(receipt.deleted_packs.len(), 1);
        assert_eq!(receipt.deleted_packs[0].pack_id, dead_p.id);
        assert_eq!(receipt.deleted_packs[0].deleted_version, dead_ver);
        assert!(receipt.deleted_packs[0].absence_confirmed);
        assert_eq!(adapter.dispatched_delete_count(), 1);

        // 2. Wire audit: exactly ONE DELETE with exact ?versionId=<dead_ver>, ZERO for live/history/trash/unknown.
        let oracle = fx.oracle.lock().unwrap();
        assert_eq!(oracle.deletes.len(), 1);
        let dead_full_path = format!("/fixture/route/{}", fx.scope.pack_key(&dead_p.id)?);
        assert_eq!(oracle.deletes[0], (dead_full_path.clone(), Some(dead_ver)));
        assert!(!oracle.versions.contains_key(&dead_full_path), "dead pack must be permanently gone with zero delete markers");

        // 3. Live, history, trash, and unknown packs MUST all remain intact.
        for preserved in [&live_p, &hist_p, &trash_p, &unknown_p] {
            let p = format!("/fixture/route/{}", fx.scope.pack_key(&preserved.id)?);
            let latest = oracle.latest(&p).expect("preserved pack missing");
            assert!(!latest.is_delete_marker);
            assert_eq!(latest.bytes.len() as u64, preserved.len);
        }
        Ok(())
    }

    #[test]
    fn s3_qualified_pack_gc_holds_on_unversioned_bucket_and_null_version_id() -> Result<()> {
        for (unversioned, null_ver) in [(true, false), (false, true)] {
            let fx = VersionedS3Fixture::new()?;
            {
                let mut o = fx.oracle.lock().unwrap();
                o.unversioned = unversioned;
                o.null_version_id = null_ver;
            }
            let (ref_m, all_packs, seal_digest, _, _, _, unknown_p, dead_p, _) =
                fx.setup_five_pack_scenario()?;
            let pinned = vec![ref_m.manifest().clone()];
            let mut unknown = BTreeSet::new();
            unknown.insert(unknown_p.id.clone());
            let mut dead_set = BTreeSet::new();
            dead_set.insert(dead_p.id.clone());
            let intent_id = hex_id(&format!("s3-gc-unver-{unversioned}-{null_ver}"));
            let confirm = UserPermanentDeleteScopeWitness::confirm(
                fx.workspace_scope,
                fx.owner_id,
                fx.binding_id.clone(),
                ref_m.manifest().generation,
                seal_digest,
                dead_set,
                true,
            )?;
            let obs = S3QualifiedPackGcObservation {
                workspace_scope: fx.workspace_scope,
                owner_id: fx.owner_id,
                reference_manifest: &ref_m,
                all_packs: &all_packs,
                pinned_manifests: &pinned,
                pins_complete: true,
                unknown_exact_pack_ids: Some(&unknown),
                unknown_head_present: false,
                intent_id: &intent_id,
                user_confirmation: &confirm,
            };
            let mut journal = fx.journal()?;
            let err = execute_s3_qualified_pack_gc(
                &fx.session,
                fx.op.clone(),
                fx.runtime.clone(),
                fx.scope.clone(),
                &mut journal,
                &obs,
                &fx.codec,
            )
            .err()
            .expect("unversioned / null-version bucket MUST fail closed with PACK_GC_HOLD");
            assert!(err.to_string().contains("HOLD"), "unexpected error: {err:#}");
            assert!(fx.oracle.lock().unwrap().deletes.is_empty(), "zero DELETEs permitted on unversioned bucket");
        }
        Ok(())
    }

    #[test]
    fn s3_qualified_pack_gc_holds_and_catches_delete_marker_response() -> Result<()> {
        let fx = VersionedS3Fixture::new()?;
        let (ref_m, all_packs, seal_digest, _, _, _, unknown_p, dead_p, _) =
            fx.setup_five_pack_scenario()?;
        // Simulate a broken S3-compatible server that creates a delete marker
        // instead of permanently removing the requested VersionId.
        fx.oracle.lock().unwrap().force_delete_marker_on_versioned_delete = true;
        let pinned = vec![ref_m.manifest().clone()];
        let mut unknown = BTreeSet::new();
        unknown.insert(unknown_p.id.clone());
        let mut dead_set = BTreeSet::new();
        dead_set.insert(dead_p.id.clone());
        let intent_id = hex_id("s3-gc-delete-marker-catch");
        let confirm = UserPermanentDeleteScopeWitness::confirm(
            fx.workspace_scope,
            fx.owner_id,
            fx.binding_id.clone(),
            ref_m.manifest().generation,
            seal_digest,
            dead_set,
            true,
        )?;
        let obs = S3QualifiedPackGcObservation {
            workspace_scope: fx.workspace_scope,
            owner_id: fx.owner_id,
            reference_manifest: &ref_m,
            all_packs: &all_packs,
            pinned_manifests: &pinned,
            pins_complete: true,
            unknown_exact_pack_ids: Some(&unknown),
            unknown_head_present: false,
            intent_id: &intent_id,
            user_confirmation: &confirm,
        };
        let mut journal = fx.journal()?;
        let err = execute_s3_qualified_pack_gc(
            &fx.session,
            fx.op.clone(),
            fx.runtime.clone(),
            fx.scope.clone(),
            &mut journal,
            &obs,
            &fx.codec,
        )
        .err()
        .expect("delete-marker response MUST fail positive absence readback");
        assert!(err.to_string().contains("HOLD"), "unexpected error: {err:#}");
        // Intent stays InFlight / DispatchedUnknown for inspection; never finalized as Completed!
        let intents = journal.inspect_intents(&fx.binding_id)?;
        assert_eq!(intents.len(), 1);
        assert_eq!(intents[0].phase, PackGcIntentPhase::InFlight);
        assert!(!intents[0].has_receipt);
        assert_eq!(intents[0].items[0].state, PackGcItemState::DispatchedUnknown);
        Ok(())
    }

    #[test]
    fn s3_qualified_pack_gc_holds_on_concurrent_head_generation_race() -> Result<()> {
        let fx = VersionedS3Fixture::new()?;
        let (ref_m, all_packs, seal_digest, _, _, _, unknown_p, dead_p, _) =
            fx.setup_five_pack_scenario()?;
        let (new_pack, new_etag, _) = fx.upload_pack(b"concurrent-writer-new-ref")?;
        let new_live = fx.make_member(
            "concurrent",
            1,
            &new_pack,
            b"concurrent-writer-new-ref",
            ReferenceClass::Live,
        );
        let next_ref_m = ref_m.plan_generation(
            ref_m.catalog().generation(),
            ReferenceEdit::PutNew { new_live: &new_live },
            std::slice::from_ref(&new_pack),
        )?;
        let mut all_with_new = all_packs.clone();
        all_with_new.insert(new_pack.id.clone(), new_pack.clone());

        let pinned = vec![ref_m.manifest().clone()];
        let mut unknown = BTreeSet::new();
        unknown.insert(unknown_p.id.clone());
        let mut dead_set = BTreeSet::new();
        dead_set.insert(dead_p.id.clone());
        let intent_id = hex_id("s3-gc-head-race");
        let confirm = UserPermanentDeleteScopeWitness::confirm(
            fx.workspace_scope,
            fx.owner_id,
            fx.binding_id.clone(),
            ref_m.manifest().generation,
            seal_digest,
            dead_set,
            true,
        )?;

        // Advance the remote S3 head right before the GC runs (simulating concurrent writer
        // publishing generation 3 between observation and live-fence check).
        let mut next_etags = BTreeMap::new();
        next_etags.insert(new_pack.id.clone(), new_etag);
        // Publish gen 3 via oracle directly after observation by hooking? Even simpler:
        // verify both pre-intent race (head advances before execute) AND mid-intent race
        // via `execute_qualified_whole_pack_gc` fence!
        let head_key_full = format!("/fixture/route/{}", fx.scope.head_key()?);
        let m3_wire = fx.codec.seal_reference_manifest(&next_ref_m)?;
        let m3_digest = blake3::hash(&m3_wire).to_hex().to_string();
        let m3_seal = cloudsync_formats::s3_data_pack_head::HistoricalSeal {
            generation: 3,
            digest: m3_digest.clone(),
            bytes: m3_wire.len() as u64,
            etag: format!("\"{m3_digest}\""),
        };
        let gen3_full = format!("/fixture/route/{}", fx.scope.historical_key(&m3_seal)?);
        let (gen3_etag, _) = fx.oracle.lock().unwrap().put_object(&gen3_full, m3_wire);
        let head3_wire = RemoteDataPackHeadWire {
            schema: 1,
            domain: "data-pack-v1".to_owned(),
            reference_schema: Some(2),
            repo_id: fx.scope.repo_id.clone(),
            binding_id: fx.scope.binding_id.clone(),
            generation: 3,
            manifest: cloudsync_formats::s3_data_pack_head::HistoricalSeal {
                etag: gen3_etag,
                ..m3_seal
            },
            predecessor_head_etag: None,
            predecessor_manifest_digest: None,
            pack_etags: next_etags,
        };
        let head3_bytes = serde_json::to_vec(&head3_wire)?;

        // Test live-fence firing right between durable intent persistence and pack delete!
        let raced = AtomicBool::new(false);
        let oracle_for_fence = fx.oracle.clone();
        let adapter = S3VersionedPhysicalPackGcAdapter::new(
            fx.op.clone(),
            fx.runtime.clone(),
            fx.scope.clone(),
            fx.workspace_scope,
            fx.owner_id,
        )?;
        let head_ver = adapter.verify_bucket_versioning_and_head()?;
        let (head2, _) = fx.session.observe_remote_head_readonly()?.unwrap();
        let head_witness = AuthenticatedHeadWitness::new(
            fx.binding_id.clone(),
            ref_m.manifest().generation,
            ref_m.catalog().generation(),
            head2.manifest.digest.clone(),
            format!("{}@v:{head_ver}", head2.etag),
            true,
        )?;
        let plan_input = PackGcPlanInput {
            workspace_scope: fx.workspace_scope,
            owner_id: fx.owner_id,
            reference_schema_version: 2,
            head_witness,
            catalog: ref_m.catalog(),
            current: ref_m.manifest(),
            all_packs: &all_packs,
            pinned_manifests: &pinned,
            pins_complete: true,
            unknown_exact_pack_ids: Some(&unknown),
            unknown_head_present: false,
            external_scope_present: false,
            intent_id: &intent_id,
        };
        let mut journal = fx.journal()?;
        let err = execute_qualified_whole_pack_gc(
            &mut journal,
            &adapter,
            &plan_input,
            &confirm,
            || {
                if raced.swap(true, Ordering::SeqCst) {
                    // Second fence call (right before arming pack delete):
                    // concurrent writer publishes gen 3!
                    oracle_for_fence
                        .lock()
                        .unwrap()
                        .put_object(&head_key_full, head3_bytes.clone());
                }
                let (now_h, _) = fx.session.observe_remote_head_readonly()?.unwrap();
                ensure!(now_h == head2, "concurrent head race detected");
                Ok(())
            },
        )
        .err()
        .expect("concurrent head race MUST abort GC before delete");
        assert!(err.to_string().contains("HOLD"), "unexpected error: {err:#}");
        assert!(fx.oracle.lock().unwrap().deletes.is_empty(), "zero DELETEs permitted after head race");
        let dead_full = format!("/fixture/route/{}", fx.scope.pack_key(&dead_p.id)?);
        assert!(fx.oracle.lock().unwrap().latest(&dead_full).is_some(), "dead pack must remain intact");
        Ok(())
    }

    #[test]
    fn s3_qualified_pack_gc_holds_on_crash_after_durable_arm_and_refuses_blind_replay() -> Result<()> {
        let fx = VersionedS3Fixture::new()?;
        let (ref_m, all_packs, seal_digest, _, _, _, unknown_p, dead_p, _) =
            fx.setup_five_pack_scenario()?;
        let pinned = vec![ref_m.manifest().clone()];
        let mut unknown = BTreeSet::new();
        unknown.insert(unknown_p.id.clone());
        let mut dead_set = BTreeSet::new();
        dead_set.insert(dead_p.id.clone());
        let intent_id = hex_id("s3-gc-crash-after-arm");
        let confirm = UserPermanentDeleteScopeWitness::confirm(
            fx.workspace_scope,
            fx.owner_id,
            fx.binding_id.clone(),
            ref_m.manifest().generation,
            seal_digest.clone(),
            dead_set.clone(),
            true,
        )?;
        let obs = S3QualifiedPackGcObservation {
            workspace_scope: fx.workspace_scope,
            owner_id: fx.owner_id,
            reference_manifest: &ref_m,
            all_packs: &all_packs,
            pinned_manifests: &pinned,
            pins_complete: true,
            unknown_exact_pack_ids: Some(&unknown),
            unknown_head_present: false,
            intent_id: &intent_id,
            user_confirmation: &confirm,
        };
        {
            let mut journal = fx.journal()?;
            let err = execute_s3_qualified_pack_gc_inner(
                &fx.session,
                fx.op.clone(),
                fx.runtime.clone(),
                fx.scope.clone(),
                &mut journal,
                &obs,
                &fx.codec,
                Some(&|_pack_id| bail!("simulated crash right after durable arm")),
            )
            .err()
            .expect("simulated crash must interrupt GC");
            assert!(err.to_string().contains("simulated crash"));
        }
        // Zero DELETEs dispatched before crash.
        assert!(fx.oracle.lock().unwrap().deletes.is_empty());

        // Simulated restart: reopen state.db journal, inspect unresolved intent,
        // and verify any new GC attempt refuses blind replay with HOLD!
        let mut restarted = fx.journal()?;
        let pending = restarted.pending_or_unknown_intents(&fx.binding_id)?;
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].intent_id, intent_id);
        assert_eq!(pending[0].phase, PackGcIntentPhase::InFlight);
        assert_eq!(pending[0].items[0].state, PackGcItemState::DispatchedUnknown);

        let intent_id_2 = hex_id("s3-gc-blind-replay-attempt");
        let obs2 = S3QualifiedPackGcObservation {
            intent_id: &intent_id_2,
            ..obs
        };
        let replay_err = execute_s3_qualified_pack_gc(
            &fx.session,
            fx.op.clone(),
            fx.runtime.clone(),
            fx.scope.clone(),
            &mut restarted,
            &obs2,
            &fx.codec,
        )
        .err()
        .expect("restarted process MUST refuse blind replay while InFlight intent exists");
        assert!(replay_err.to_string().contains("HOLD"));
        assert!(fx.oracle.lock().unwrap().deletes.is_empty());
        Ok(())
    }

    #[test]
    fn s3_qualified_pack_gc_holds_on_foreign_scope_and_foreign_pack_object() -> Result<()> {
        let fx = VersionedS3Fixture::new()?;
        let (ref_m, all_packs, seal_digest, _, _, _, unknown_p, dead_p, _) =
            fx.setup_five_pack_scenario()?;
        let pinned = vec![ref_m.manifest().clone()];
        let mut unknown = BTreeSet::new();
        unknown.insert(unknown_p.id.clone());
        let mut dead_set = BTreeSet::new();
        dead_set.insert(dead_p.id.clone());

        // 1. Foreign object planted under `packs/` prefix -> external_scope_present = true -> HOLD!
        let foreign_path = format!(
            "/fixture/route/{}/packs/foreign-unowned-object.bin",
            fx.scope.namespace()?
        );
        fx.oracle
            .lock()
            .unwrap()
            .put_object(&foreign_path, b"foreign-data".to_vec());

        let intent_id = hex_id("s3-gc-foreign-object");
        let confirm = UserPermanentDeleteScopeWitness::confirm(
            fx.workspace_scope,
            fx.owner_id,
            fx.binding_id.clone(),
            ref_m.manifest().generation,
            seal_digest.clone(),
            dead_set.clone(),
            true,
        )?;
        let obs = S3QualifiedPackGcObservation {
            workspace_scope: fx.workspace_scope,
            owner_id: fx.owner_id,
            reference_manifest: &ref_m,
            all_packs: &all_packs,
            pinned_manifests: &pinned,
            pins_complete: true,
            unknown_exact_pack_ids: Some(&unknown),
            unknown_head_present: false,
            intent_id: &intent_id,
            user_confirmation: &confirm,
        };
        let mut journal = fx.journal()?;
        let err = execute_s3_qualified_pack_gc(
            &fx.session,
            fx.op.clone(),
            fx.runtime.clone(),
            fx.scope.clone(),
            &mut journal,
            &obs,
            &fx.codec,
        )
        .err()
        .expect("foreign object in packs/ MUST trigger PACK_GC_HOLD");
        assert!(err.to_string().contains("HOLD"));
        assert!(fx.oracle.lock().unwrap().deletes.is_empty());

        // 2. Foreign workspace/owner scope binding mismatch -> HOLD!
        fx.oracle.lock().unwrap().versions.remove(&foreign_path);
        let foreign_ws = *blake3::hash(b"foreign-workspace-scope").as_bytes();
        let adapter = S3VersionedPhysicalPackGcAdapter::new(
            fx.op.clone(),
            fx.runtime.clone(),
            fx.scope.clone(),
            fx.workspace_scope,
            fx.owner_id,
        )?;
        assert!(adapter
            .verify_owner_binding(foreign_ws, fx.owner_id, &fx.binding_id)
            .is_err());
        Ok(())
    }

    #[test]
    fn s3_qualified_pack_gc_holds_on_wrong_or_mutated_version_id() -> Result<()> {
        let fx = VersionedS3Fixture::new()?;
        let (ref_m, all_packs, seal_digest, _, _, _, unknown_p, dead_p, _) =
            fx.setup_five_pack_scenario()?;
        let pinned = vec![ref_m.manifest().clone()];
        let mut unknown = BTreeSet::new();
        unknown.insert(unknown_p.id.clone());
        let mut dead_set = BTreeSet::new();
        dead_set.insert(dead_p.id.clone());
        let intent_id = hex_id("s3-gc-wrong-version-id");
        let confirm = UserPermanentDeleteScopeWitness::confirm(
            fx.workspace_scope,
            fx.owner_id,
            fx.binding_id.clone(),
            ref_m.manifest().generation,
            seal_digest,
            dead_set,
            true,
        )?;
        let obs = S3QualifiedPackGcObservation {
            workspace_scope: fx.workspace_scope,
            owner_id: fx.owner_id,
            reference_manifest: &ref_m,
            all_packs: &all_packs,
            pinned_manifests: &pinned,
            pins_complete: true,
            unknown_exact_pack_ids: Some(&unknown),
            unknown_head_present: false,
            intent_id: &intent_id,
            user_confirmation: &confirm,
        };
        // Mutate the dead pack's version in the oracle right after durable arm
        // (removing the observed VersionId and replacing it with a different VersionId)
        // so pre-delete exact-VersionId verification fails closed before issuing DELETE!
        let dead_full = format!("/fixture/route/{}", fx.scope.pack_key(&dead_p.id)?);
        let oracle_mut = fx.oracle.clone();
        let mut journal = fx.journal()?;
        let err = execute_s3_qualified_pack_gc_inner(
            &fx.session,
            fx.op.clone(),
            fx.runtime.clone(),
            fx.scope.clone(),
            &mut journal,
            &obs,
            &fx.codec,
            Some(&move |_pack_id| {
                let mut o = oracle_mut.lock().unwrap();
                o.versions.remove(&dead_full);
                o.put_object(&dead_full, b"replaced-different-version-payload".to_vec());
                Ok(())
            }),
        )
        .err()
        .expect("mutated/wrong VersionId MUST fail closed before issuing DELETE");
        assert!(err.to_string().contains("HOLD"), "unexpected error: {err:#}");
        assert!(fx.oracle.lock().unwrap().deletes.is_empty(), "zero DELETEs permitted when VersionId changed");
        Ok(())
    }
}
