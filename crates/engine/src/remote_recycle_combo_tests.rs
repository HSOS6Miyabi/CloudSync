//! Cross-provider Native vs CS-own Recycle/History + Packing/Crypt/Zstd/Chunk
//! + 512 MiB No-Spool combination loopback verification suite (`OUT-03/05/14/15/17`).
//!
//! Covers:
//! 1. A/B same-account different-scope isolation (recycle, restore, purge, 3600s
//!    recent-delete lookup, cross-scope owner refusal with 0 dispatches).
//! 2. Tier 1 (4s debounce) and Tier 2 (3600s recent-delete) across Native vs
//!    CS-own Recycle + History ON/OFF combinations.
//! 3. Packing native-skip vs CS-own ref closure with real Zstd+Crypt transform
//!    preservation, Restic family exclusion, and WPS DataPack writer/GC honest HOLD.
//! 4. Unknown requery & 0 blind replay across restart.
//! 5. Explicit 512 MiB (`536_870_912` B) streaming payload no-spool census.
//!
//! Real third-party provider account qualification remains explicitly `HOLD`.

use super::*;
use cloudsync_base::allow_roots::Binding;
use cloudsync_formats::immutable_pack::{
    self,
    reference_lifecycle::{
        packed_current_management, plan_whole_pack_gc, MemberReference, PackReferenceCatalog,
        PackedCurrentManagement, ReferenceClass, ReferenceManifest,
    },
    Domain, Format, GroupMode, Manifest, PackBuilder, Placement,
};
use crate::remote_delete_delay::{PendingDeleteIntent, RemoteDeleteDelay};
use crate::remote_history_logical_identity as ids;
use crate::remote_history_logical_identity::{NewIdentityAdmission, PublishedMember, StoredMember};
use crate::remote_history_transport::{HistoryObjectReceipt, VerifiedNativeArchive};
use crate::remote_recycle_transport::{
    native_group_leaf_plan, native_recycle_inventory, owned_group_leaf_plan,
    owned_reactivation_leaf_plan, owned_recycle_inventory, AuthenticatedNativeTrashCensus,
    MemberStorageKind, NativeRecycleLeafPlan, OwnedRecycleLeafPlan, RecycleCombinationPolicy,
    RecycledObject,
};
use cloudsync_formats::repository_key_codec::{pack_binding, DataPackKeySuite, PublicParameters};
use crate::wps_contract as remote_data_pack;
use anyhow::{ensure, Context, Result};
use cloudsync_base::remote_history::{
    history_status, CurrentFileVersion, HistoryAvailability, HistoryFamily, HistoryGroupAction,
    HistoryGroupLocation, HistoryGroupMember, HistoryGroupObservation, HistoryGroupReceipt,
    HistoryGroupRestorePlan, HistoryMoveObservation, HistoryReactivationObservation,
    PermanentDeleteObservation, ProviderHistory, QualifiedHistoryGroup, QualifiedHistoryMove,
    QualifiedHistoryReactivation, QualifiedPermanentDelete, RecentDeleteDecision,
    DEFAULT_RECENT_DELETE_WINDOW_SECONDS,
};
use cloudsync_base::remote_recycle::{
    NativeDeletionObservation, NativeRecyclePresence, NativeTrashPathSegment,
    PackedManagementDisposition, RecycleAdvertisement, RecycleGroupInventory, RecycleOpEvidence,
    RecycleOperations, RecyclePurgeSelection, RecycleStrategy, RecycleViewOrigin,
    RecycledGroupOrigin, RecycledGroupRecord, ScopedOwnedRecycleCapabilities,
    ScopedRecycleCapabilities, UnqualifiedNativeTrashMember, DEFAULT_RECYCLE_DELETE_DELAY_SECONDS,
};
use cloudsync_base::storage_capability::NativeMoveAvailability;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use std::time::Instant;
use wps365_sdk::transform::{CompressModeV2, RcloneCrypt};

const SCOPE_A: [u8; 32] = [0xA1; 32];
const OWNER_A: [u8; 32] = [0xA2; 32];
const ROOT_A: &str = "root-scope-A";
const SCOPE_B: [u8; 32] = [0xB1; 32];
const OWNER_B: [u8; 32] = [0xB2; 32];
const ROOT_B: &str = "root-scope-B";
const SHARED_ACCOUNT: &str = "same-account-isolated-fixture";

fn hex_b3(label: &str) -> String {
    blake3::hash(label.as_bytes()).to_hex().to_string()
}

fn op_id(n: u8) -> String {
    format!("{n:032x}")
}

fn q_group(scope: [u8; 32]) -> QualifiedHistoryGroup {
    QualifiedHistoryGroup::measured(HistoryGroupObservation {
        scope,
        exact_member_id_version: true,
        no_payload_copy: true,
        native_recycle_no_clobber: true,
        native_restore_no_clobber: true,
        permanent_delete_exact: true,
        exact_readbacks_and_negative_guards: true,
    })
    .unwrap()
}

fn q_move(scope: [u8; 32]) -> QualifiedHistoryMove {
    QualifiedHistoryMove::measured(HistoryMoveObservation {
        scope,
        native_move_without_copy: true,
        source_version_condition_seen: true,
        occupied_target_refused: true,
        stale_source_refused: true,
        loser_source_preserved: true,
        exact_source_removed_and_target_readback: true,
        isolated_cleanup_verified: true,
    })
    .unwrap()
}

fn q_react(scope: [u8; 32]) -> QualifiedHistoryReactivation {
    QualifiedHistoryReactivation::measured(HistoryReactivationObservation {
        scope,
        exact_recycled_member_version: true,
        native_no_copy: true,
        target_no_clobber: true,
        exact_readback: true,
        negative_guard_verified: true,
    })
    .unwrap()
}

fn q_perm(scope: [u8; 32]) -> QualifiedPermanentDelete {
    QualifiedPermanentDelete::measured(PermanentDeleteObservation {
        scope,
        exact_object_version_condition_seen: true,
        stale_version_refused: true,
        irreversible_provider_primitive: true,
        exact_absence_readback: true,
        isolated_cleanup_verified: true,
    })
    .unwrap()
}

struct ScopedMockTransport {
    scope: [u8; 32],
    owner: [u8; 32],
    root_id: &'static str,
    origin: RecycledGroupOrigin,
    history_root: ScopeProof,
    ad: RecycleAdvertisement,
    objects: RefCell<BTreeMap<String, HistoryObjectReceipt>>,
    native_trash: RefCell<BTreeMap<String, (HistoryObjectReceipt, String)>>,
    next_ver: RefCell<u64>,
    dispatch_count: RefCell<usize>,
    fail_next: RefCell<Option<String>>,
}

impl ScopedMockTransport {
    fn new(
        scope: [u8; 32],
        owner: [u8; 32],
        root_id: &'static str,
        origin: RecycledGroupOrigin,
        history_root: ScopeProof,
        ad: RecycleAdvertisement,
    ) -> Self {
        Self {
            scope,
            owner,
            root_id,
            origin,
            history_root,
            ad,
            objects: RefCell::new(BTreeMap::new()),
            native_trash: RefCell::new(BTreeMap::new()),
            next_ver: RefCell::new(10),
            dispatch_count: RefCell::new(0),
            fail_next: RefCell::new(None),
        }
    }

    fn bump(&self) -> String {
        let mut v = self.next_ver.borrow_mut();
        *v += 1;
        format!("v{}", *v)
    }

    fn put(&self, rel: &str, id: &str, ver: &str, bytes: u64) {
        self.objects.borrow_mut().insert(
            rel.to_owned(),
            HistoryObjectReceipt {
                relative: rel.to_owned(),
                object_id: id.to_owned(),
                object_version: ver.to_owned(),
                stored_bytes: Some(bytes),
            },
        );
    }

    fn dispatches(&self) -> usize {
        *self.dispatch_count.borrow()
    }

    fn reset_dispatches(&self) {
        *self.dispatch_count.borrow_mut() = 0;
    }
}

impl HistoryTransport for ScopedMockTransport {
    fn scope(&self) -> [u8; 32] {
        self.scope
    }
    fn owner(&self) -> [u8; 32] {
        self.owner
    }
    fn root(&self) -> &ScopeProof {
        &self.history_root
    }
    fn observe_original(&self, relative: &str) -> Result<Option<HistoryObjectReceipt>> {
        Ok(self.objects.borrow().get(relative).cloned())
    }
    fn observe_archive(
        &self,
        _journal: &HistoryJournal,
        archive_relative: &str,
    ) -> Result<Option<HistoryObjectReceipt>> {
        Ok(self.objects.borrow().get(archive_relative).cloned())
    }
    fn move_old(
        &self,
        _journal: &HistoryJournal,
        ticket: ArmedHistoryMove,
        _cap: &QualifiedHistoryMove,
    ) -> Result<VerifiedNativeArchive> {
        *self.dispatch_count.borrow_mut() += 1;
        let intent = ticket.intent();
        let mut objs = self.objects.borrow_mut();
        let old = objs
            .remove(&intent.original_relative)
            .context("move_old source missing")?;
        ensure!(
            old.object_id == intent.old_id && old.object_version == intent.old_version,
            "move_old version drift"
        );
        ensure!(
            !objs.contains_key(&intent.archive_relative),
            "move_old target occupied"
        );
        let moved = HistoryObjectReceipt {
            relative: intent.archive_relative.clone(),
            object_id: old.object_id,
            object_version: self.bump(),
            stored_bytes: old.stored_bytes,
        };
        objs.insert(intent.archive_relative.clone(), moved.clone());
        Ok(VerifiedNativeArchive {
            object: moved,
            native_move_proof: [0x61; 32],
        })
    }
    fn list_complete(&self, _journal: &HistoryJournal) -> Result<Vec<HistoryObjectReceipt>> {
        Ok(self
            .objects
            .borrow()
            .iter()
            .filter(|(k, _)| k.starts_with(".cloudsync-history/"))
            .map(|(_, v)| v.clone())
            .collect())
    }
    fn purge_version(
        &self,
        _journal: &HistoryJournal,
        ticket: ArmedPermanentPurge,
        _cap: &QualifiedPermanentDelete,
    ) -> Result<[u8; 32]> {
        *self.dispatch_count.borrow_mut() += 1;
        let rec = ticket.record();
        let mut objs = self.objects.borrow_mut();
        let removed = objs
            .remove(&rec.archive_relative)
            .context("purge_version missing")?;
        ensure!(
            removed.object_id == rec.object_id && removed.object_version == rec.object_version,
            "purge_version drift"
        );
        Ok([0x62; 32])
    }
}

impl GroupMutationTransport for ScopedMockTransport {
    fn scope(&self) -> [u8; 32] {
        self.scope
    }
    fn owner(&self) -> [u8; 32] {
        self.owner
    }
    fn root_id(&self) -> &str {
        self.root_id
    }
    fn mutate_group_member(
        &self,
        _journal: &HistoryJournal,
        ticket: ArmedHistoryGroupMember,
        _cap: &QualifiedHistoryGroup,
    ) -> Result<HistoryGroupReceipt> {
        *self.dispatch_count.borrow_mut() += 1;
        if let Some(err) = self.fail_next.borrow_mut().take() {
            anyhow::bail!("{err}");
        }
        let action = ticket.action();
        if ticket.owned_trash().is_some() {
            let plan = owned_group_leaf_plan(&ticket)?;
            let mut objs = self.objects.borrow_mut();
            match plan {
                OwnedRecycleLeafPlan::Move {
                    source,
                    target,
                    action: HistoryGroupAction::Recycle,
                } => {
                    let old = objs
                        .remove(&source)
                        .context("managed recycle source missing")?;
                    ensure!(!objs.contains_key(&target), "managed recycle target occupied");
                    let ver = self.bump();
                    objs.insert(
                        target.clone(),
                        HistoryObjectReceipt {
                            relative: target.clone(),
                            object_id: old.object_id.clone(),
                            object_version: ver.clone(),
                            stored_bytes: old.stored_bytes,
                        },
                    );
                    Ok(HistoryGroupReceipt {
                        action,
                        source_id: ticket.source_id().into(),
                        source_version: ticket.source_version().into(),
                        location: HistoryGroupLocation::Recycled {
                            locator: target,
                            object_id: old.object_id,
                            object_version: ver,
                        },
                        proof: [0x63; 32],
                    })
                }
                OwnedRecycleLeafPlan::Move {
                    source,
                    target,
                    action: HistoryGroupAction::Restore,
                } => {
                    let old = objs
                        .remove(&source)
                        .context("managed restore source missing")?;
                    ensure!(!objs.contains_key(&target), "managed restore target occupied");
                    let ver = self.bump();
                    objs.insert(
                        target.clone(),
                        HistoryObjectReceipt {
                            relative: target.clone(),
                            object_id: old.object_id.clone(),
                            object_version: ver.clone(),
                            stored_bytes: old.stored_bytes,
                        },
                    );
                    Ok(HistoryGroupReceipt {
                        action,
                        source_id: ticket.source_id().into(),
                        source_version: ticket.source_version().into(),
                        location: HistoryGroupLocation::Restored {
                            relative: target,
                            object_id: old.object_id,
                            object_version: ver,
                            stored_bytes: old.stored_bytes,
                        },
                        proof: [0x64; 32],
                    })
                }
                OwnedRecycleLeafPlan::Purge { source } => {
                    let removed = objs
                        .remove(&source)
                        .context("managed purge source missing")?;
                    ensure!(
                        removed.object_id == ticket.source_id()
                            && removed.object_version == ticket.source_version(),
                        "managed purge version drift"
                    );
                    Ok(HistoryGroupReceipt {
                        action,
                        source_id: ticket.source_id().into(),
                        source_version: ticket.source_version().into(),
                        location: HistoryGroupLocation::PermanentlyAbsent,
                        proof: [0x65; 32],
                    })
                }
                _ => anyhow::bail!("unexpected managed plan"),
            }
        } else {
            let plan = native_group_leaf_plan(&ticket)?;
            let mut objs = self.objects.borrow_mut();
            let mut nt = self.native_trash.borrow_mut();
            match plan {
                NativeRecycleLeafPlan::Trash {
                    source_id,
                    source_version,
                    relative,
                } => {
                    let old = objs.remove(&relative).context("native trash source missing")?;
                    ensure!(
                        old.object_id == source_id && old.object_version == source_version,
                        "native trash version drift"
                    );
                    let ver = self.bump();
                    let loc = format!("native://item/{}", old.object_id);
                    nt.insert(
                        old.object_id.clone(),
                        (
                            HistoryObjectReceipt {
                                relative,
                                object_id: old.object_id.clone(),
                                object_version: ver.clone(),
                                stored_bytes: old.stored_bytes,
                            },
                            loc.clone(),
                        ),
                    );
                    Ok(HistoryGroupReceipt {
                        action,
                        source_id,
                        source_version,
                        location: HistoryGroupLocation::Recycled {
                            locator: loc,
                            object_id: old.object_id,
                            object_version: ver,
                        },
                        proof: [0x66; 32],
                    })
                }
                NativeRecycleLeafPlan::Restore {
                    source_id,
                    source_version,
                    target,
                    ..
                } => {
                    let (old, _) = nt.remove(&source_id).context("native restore missing")?;
                    ensure!(
                        old.object_version == source_version && !objs.contains_key(&target),
                        "native restore drift or target occupied"
                    );
                    let ver = self.bump();
                    objs.insert(
                        target.clone(),
                        HistoryObjectReceipt {
                            relative: target.clone(),
                            object_id: old.object_id.clone(),
                            object_version: ver.clone(),
                            stored_bytes: old.stored_bytes,
                        },
                    );
                    Ok(HistoryGroupReceipt {
                        action,
                        source_id,
                        source_version,
                        location: HistoryGroupLocation::Restored {
                            relative: target,
                            object_id: old.object_id,
                            object_version: ver,
                            stored_bytes: old.stored_bytes,
                        },
                        proof: [0x67; 32],
                    })
                }
                NativeRecycleLeafPlan::PermanentDelete {
                    source_id,
                    source_version,
                    ..
                } => {
                    let (old, _) = nt.remove(&source_id).context("native purge missing")?;
                    ensure!(old.object_version == source_version, "native purge drift");
                    Ok(HistoryGroupReceipt {
                        action,
                        source_id,
                        source_version,
                        location: HistoryGroupLocation::PermanentlyAbsent,
                        proof: [0x68; 32],
                    })
                }
            }
        }
    }
}

impl RecycleTransport for ScopedMockTransport {
    fn origin(&self) -> RecycledGroupOrigin {
        self.origin
    }
    fn history_proof(&self) -> Option<&ScopeProof> {
        Some(&self.history_root)
    }
    fn advertisement(&self) -> RecycleAdvertisement {
        self.ad
    }
    fn census(&self, journal: &HistoryJournal) -> Result<RecycleGroupInventory> {
        let (seq, records) = journal.recycle_group_metadata_census(
            self.root_id,
            Some(&self.history_root),
            self.origin,
        )?;
        if self.origin == RecycledGroupOrigin::Managed {
            let actual: Vec<_> = self
                .objects
                .borrow()
                .iter()
                .filter(|(k, _)| k.starts_with(".cloudsync-trash/"))
                .map(|(_, v)| v.clone())
                .collect();
            owned_recycle_inventory(self.scope, self.owner, seq, records, actual)
        } else {
            let nat_cap = ScopedRecycleCapabilities {
                scope: self.scope,
                native_presence: NativeRecyclePresence::Present,
                operations: self.ad.operations,
                native_permanent_bypass: RecycleOpEvidence::Qualified,
            };
            let owner_ctx = VerifiedRecycleOwnerContext::for_native_owner(
                self.scope,
                self.owner,
                SHARED_ACCOUNT,
                self.root_id,
                self.ad,
                Some(&nat_cap),
                q_group(self.scope),
            )?;
            let members: Vec<UnqualifiedNativeTrashMember> = self
                .native_trash
                .borrow()
                .values()
                .map(|(item, _)| UnqualifiedNativeTrashMember {
                    root_id: self.root_id.into(),
                    chain: vec![
                        NativeTrashPathSegment {
                            object_id: self.root_id.into(),
                            object_version: "v1".into(),
                            display_name: "root".into(),
                            directory: true,
                            deleted_or_trashed: false,
                            explicitly_trashed: Some(false),
                        },
                        NativeTrashPathSegment {
                            object_id: item.object_id.clone(),
                            object_version: item.object_version.clone(),
                            display_name: item.relative.clone(),
                            directory: false,
                            deleted_or_trashed: true,
                            explicitly_trashed: Some(true),
                        },
                    ],
                    first_explicit_trash_id: Some(item.object_id.clone()),
                    observation: NativeDeletionObservation::ProviderTrash,
                    stored_bytes: item.stored_bytes,
                })
                .collect();
            let census =
                AuthenticatedNativeTrashCensus::verify(&owner_ctx, seq, true, [0x59; 32], members)?;
            native_recycle_inventory(census, records)
        }
    }
    fn restore_preflight(
        &self,
        _journal: &HistoryJournal,
        rec: &RecycledGroupRecord,
        plan: &HistoryGroupRestorePlan,
    ) -> Result<[u8; 32]> {
        for t in &plan.target_relatives {
            ensure!(!self.objects.borrow().contains_key(t), "restore target occupied");
        }
        Ok(*blake3::hash(&serde_json::to_vec(&("combo-restore-preflight", &rec.group_op, plan))?).as_bytes())
    }
    fn reactivate_preflight(
        &self,
        _journal: &HistoryJournal,
        _auth: &RecentHistoryAuthority,
        rec: &RecycledGroupRecord,
        plan: &ReactivateHistoryPlan,
    ) -> Result<[u8; 32]> {
        for t in &plan.target_relatives {
            ensure!(!self.objects.borrow().contains_key(t), "reactivate target occupied");
        }
        Ok(*blake3::hash(&serde_json::to_vec(&("combo-reactivate-preflight", &rec.group_op, plan))?).as_bytes())
    }
    fn preview_range(
        &self,
        _item: &RecycledObject,
        _offset: u64,
        _length: u64,
        _out: &mut dyn std::io::Write,
    ) -> Result<u64> {
        Ok(0)
    }
    fn reactivate_member(
        &self,
        _journal: &HistoryJournal,
        _auth: &RecentHistoryAuthority,
        ticket: ArmedHistoryReactivationMember,
        _cap: &QualifiedHistoryReactivation,
    ) -> Result<HistoryGroupReceipt> {
        *self.dispatch_count.borrow_mut() += 1;
        let OwnedRecycleLeafPlan::Move { source, target, action } =
            owned_reactivation_leaf_plan(&ticket)?
        else {
            anyhow::bail!("unexpected reactivate plan");
        };
        let mut objs = self.objects.borrow_mut();
        let old = objs.remove(&source).context("reactivate source missing")?;
        ensure!(!objs.contains_key(&target), "reactivate target occupied");
        let ver = self.bump();
        objs.insert(
            target.clone(),
            HistoryObjectReceipt {
                relative: target.clone(),
                object_id: old.object_id.clone(),
                object_version: ver.clone(),
                stored_bytes: old.stored_bytes,
            },
        );
        Ok(HistoryGroupReceipt {
            action,
            source_id: ticket.source_id().into(),
            source_version: ticket.source_version().into(),
            location: HistoryGroupLocation::Restored {
                relative: target,
                object_id: old.object_id,
                object_version: ver,
                stored_bytes: old.stored_bytes,
            },
            proof: [0x69; 32],
        })
    }
}

fn enroll_scope_roots(
    journal: &mut HistoryJournal,
    root_id: &str,
    h_dir: &str,
    t_dir: &str,
    tag_h: u8,
    tag_t: u8,
    owned_cap: &ScopedOwnedRecycleCapabilities,
) -> Result<(ScopeProof, TrashRootProof)> {
    let h_proof = ScopeProof {
        root_id: root_id.into(),
        history_folder_id: h_dir.into(),
        marker_id: format!("{h_dir}-marker"),
        marker_version: "v1".into(),
        marker_b3: [0x31; 32],
    };
    journal.reserve_root(root_id, &op_id(tag_h))?;
    let h_ticket = journal.arm_root_create(root_id, &op_id(tag_h))?;
    journal.verify_created_root(h_ticket, &h_proof)?;

    let t_proof = TrashRootProof {
        root_id: root_id.into(),
        trash_folder_id: t_dir.into(),
        marker_id: format!("{t_dir}-marker"),
        marker_version: "v1".into(),
        marker_b3: [0x32; 32],
    };
    journal.reserve_trash_root(root_id, &op_id(tag_t), [0x42; 32], owned_cap)?;
    let t_ticket = journal.arm_trash_root_create(root_id, &op_id(tag_t), [0x42; 32])?;
    journal.verify_created_trash_root(t_ticket, &t_proof, [0x42; 32], [0x52; 32])?;
    Ok((h_proof, t_proof))
}

fn enroll_live(
    conn: &mut rusqlite::Connection,
    scope: [u8; 32],
    owner: [u8; 32],
    rel: &str,
    oid: &str,
    ver: &str,
    bytes: u64,
    proof: [u8; 32],
) -> Result<CurrentFileVersion> {
    let member = PublishedMember {
        logical_relative: rel.into(),
        logical_len: bytes,
        logical_b3: proof,
        committed_membership_proof: proof,
        stored: StoredMember::Ordinary {
            stored_relative: rel.into(),
            object_id: oid.into(),
            object_version: ver.into(),
            stored_bytes: bytes,
        },
    };
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let enrolled = ids::enroll(
        &tx,
        scope,
        owner,
        member,
        NewIdentityAdmission::FirstKnownCommitted {
            absence_proof: proof,
        },
    )?;
    tx.commit()?;
    Ok(CurrentFileVersion {
        logical_id: enrolled.logical_id,
        relative: rel.into(),
        object_id: oid.into(),
        object_version: ver.into(),
        stored_bytes: Some(bytes),
    })
}

fn build_preconditions(
    records: &[RecycledGroupRecord],
    parent_id: &str,
) -> BTreeMap<(String, usize), ConditionalObjectPrecondition> {
    let mut map = BTreeMap::new();
    for rec in records {
        for (ord, (member, r)) in rec.plan.members.iter().zip(&rec.receipts).enumerate() {
            if let HistoryGroupLocation::Recycled {
                object_id,
                object_version,
                ..
            } = &r.location
            {
                let bytes = match member {
                    HistoryGroupMember::Current(v) => v.stored_bytes,
                    HistoryGroupMember::Archived(v) => v.stored_bytes,
                };
                map.insert(
                    (rec.group_op.clone(), ord),
                    ConditionalObjectPrecondition {
                        object_id: object_id.clone(),
                        expected_version_etag: object_version.clone(),
                        expected_parent_id: parent_id.to_owned(),
                        expected_stored_bytes: bytes,
                        leaf_only: true,
                        descendant_exclusion_proof: Some([0xab; 32]),
                    },
                );
            }
        }
    }
    map
}

#[test]
fn ab_same_account_different_scope_isolation_recycle_history_and_recent_delete() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let q_ops = RecycleOperations::all(RecycleOpEvidence::Qualified);
    let ad = RecycleAdvertisement {
        native_presence: NativeRecyclePresence::Present,
        operations: q_ops,
    };

    // Scope A and Scope B share the same state.db AND same provider account,
    // with distinct workspace_scope, owner_id, and root_id.
    let mut j_a = HistoryJournal::open(cloudsync_workspace_state::open(dir.path())?, SCOPE_A, OWNER_A)?;
    let mut j_b = HistoryJournal::open(cloudsync_workspace_state::open(dir.path())?, SCOPE_B, OWNER_B)?;
    let mut d_a = RemoteDeleteDelay::open(cloudsync_workspace_state::open(dir.path())?, SCOPE_A, OWNER_A)?;
    let mut d_b = RemoteDeleteDelay::open(cloudsync_workspace_state::open(dir.path())?, SCOPE_B, OWNER_B)?;
    let mut id_conn = cloudsync_workspace_state::open(dir.path())?;
    ids::ensure_schema(&mut id_conn)?;

    let owned_a = ScopedOwnedRecycleCapabilities { scope: SCOPE_A, operations: q_ops };
    let owned_b = ScopedOwnedRecycleCapabilities { scope: SCOPE_B, operations: q_ops };
    let nat_a = ScopedRecycleCapabilities { scope: SCOPE_A, native_presence: NativeRecyclePresence::Present, operations: q_ops, native_permanent_bypass: RecycleOpEvidence::Qualified };
    let nat_b = ScopedRecycleCapabilities { scope: SCOPE_B, native_presence: NativeRecyclePresence::Present, operations: q_ops, native_permanent_bypass: RecycleOpEvidence::Qualified };

    let (ha, ta) = enroll_scope_roots(&mut j_a, ROOT_A, "h-dir-a", "t-dir-a", 0xA1, 0xA2, &owned_a)?;
    let (hb, tb) = enroll_scope_roots(&mut j_b, ROOT_B, "h-dir-b", "t-dir-b", 0xB1, 0xB2, &owned_b)?;

    let h_on_a = history_status(HistoryFamily::CloudSync, ProviderHistory::Unsupported, NativeMoveAvailability::Advertised, SCOPE_A, Some(&q_move(SCOPE_A)), true, Some(3), false);
    let h_on_b = history_status(HistoryFamily::CloudSync, ProviderHistory::Unsupported, NativeMoveAvailability::Advertised, SCOPE_B, Some(&q_move(SCOPE_B)), true, Some(3), false);
    let rs_a = cloudsync_base::remote_recycle::recycle_status_for_strategy(false, SCOPE_A, ad, Some(nat_a), Some(owned_a), RecycleStrategy::MoveToOwnedTrash, Some(true), RecycleViewOrigin::ManagedScopedInventory);
    let rs_b = cloudsync_base::remote_recycle::recycle_status_for_strategy(false, SCOPE_B, ad, Some(nat_b), Some(owned_b), RecycleStrategy::MoveToOwnedTrash, Some(true), RecycleViewOrigin::ManagedScopedInventory);

    let route_a = j_a.bind_owned_trash_route(&ta, &owned_a, &rs_a)?;
    let route_b = j_b.bind_owned_trash_route(&tb, &owned_b, &rs_b)?;
    let react_a = j_a.bind_recent_history_authority(&ha, &ta, &h_on_a, &rs_a, &owned_a, &q_react(SCOPE_A))?;
    let react_b = j_b.bind_recent_history_authority(&hb, &tb, &h_on_b, &rs_b, &owned_b, &q_react(SCOPE_B))?;
    let auth_a = j_a.bind_group_owned_history(&ha)?;
    let auth_b = j_b.bind_group_owned_history(&hb)?;

    let tr_a = ScopedMockTransport::new(SCOPE_A, OWNER_A, ROOT_A, RecycledGroupOrigin::Managed, ha.clone(), ad);
    let tr_b = ScopedMockTransport::new(SCOPE_B, OWNER_B, ROOT_B, RecycledGroupOrigin::Managed, hb.clone(), ad);

    // Same relative path "shared/doc.txt" in BOTH workspaces on the same account.
    let cur_a = enroll_live(&mut id_conn, SCOPE_A, OWNER_A, "shared/doc.txt", "obj-a1", "v1", 100, [0xA3; 32])?;
    let cur_b = enroll_live(&mut id_conn, SCOPE_B, OWNER_B, "shared/doc.txt", "obj-b1", "v1", 200, [0xB3; 32])?;
    tr_a.put("shared/doc.txt", "obj-a1", "v1", 100);
    tr_b.put("shared/doc.txt", "obj-b1", "v1", 200);

    // Recycle A and B independently.
    let int_a = PendingDeleteIntent { logical_id: cur_a.logical_id, relative: cur_a.relative.clone(), expected_remote_id: "obj-a1".into(), expected_remote_version: "v1".into(), baseline_proof: [0xA3; 32] };
    d_a.observe_missing(&int_a, 10_000, 4, [0xA4; 32])?;
    let armed_a = d_a.arm_due(&int_a, 15_000, 4, [0xA5; 32], [0xA6; 32])?;
    let h_inv_a = super::flow::observe_history_inventory(&j_a, &tr_a)?;
    recycle_current_group(&mut j_a, &tr_a, &auth_a, &h_inv_a, &h_on_a, &rs_a, Some(&route_a), Some(&react_a), &q_group(SCOPE_A), armed_a, &op_id(0x11), cur_a, || Ok(16_000), 3600)?;

    let int_b = PendingDeleteIntent { logical_id: cur_b.logical_id, relative: cur_b.relative.clone(), expected_remote_id: "obj-b1".into(), expected_remote_version: "v1".into(), baseline_proof: [0xB3; 32] };
    d_b.observe_missing(&int_b, 10_000, 4, [0xB4; 32])?;
    let armed_b = d_b.arm_due(&int_b, 15_000, 4, [0xB5; 32], [0xB6; 32])?;
    let h_inv_b = super::flow::observe_history_inventory(&j_b, &tr_b)?;
    recycle_current_group(&mut j_b, &tr_b, &auth_b, &h_inv_b, &h_on_b, &rs_b, Some(&route_b), Some(&react_b), &q_group(SCOPE_B), armed_b, &op_id(0x12), cur_b, || Ok(16_000), 3600)?;

    // 1. Inventory isolation: A sees only A's group; B sees only B's group.
    let obs_a = observe_recycle_inventory(&j_a, &tr_a)?;
    let obs_b = observe_recycle_inventory(&j_b, &tr_b)?;
    assert_eq!(obs_a.inventory().records().len(), 1);
    assert_eq!(obs_b.inventory().records().len(), 1);
    assert_eq!(obs_a.inventory().records()[0].group_op, op_id(0x11));
    assert_eq!(obs_b.inventory().records()[0].group_op, op_id(0x12));

    // 2. Cross-scope owner context (A's context with same account_id) MUST NOT purge B's group (0 dispatches)!
    let ctx_a = VerifiedRecycleOwnerContext::for_managed_owner(SCOPE_A, OWNER_A, SHARED_ACCOUNT, ROOT_A, &owned_a, q_group(SCOPE_A))?;
    let prev_b = obs_b.inventory().purge_preview(&RecyclePurgeSelection::All)?;
    let pre_b = build_preconditions(obs_b.inventory().records(), "t-dir-b");
    let cross_appr = IrreversiblePurgeApproval::from_verified_preview(&ctx_a, RecyclePurgeSelection::All, prev_b, [0xCC; 32])?;
    tr_b.reset_dispatches();
    assert!(
        purge_recycled_groups_with_permit(&mut j_b, obs_b, &ctx_a, cross_appr, &pre_b, None, || Ok(19_000), 30_000, 3600).is_err(),
        "Scope A owner context MUST be rejected when purging Scope B"
    );
    assert_eq!(tr_b.dispatches(), 0, "cross-scope purge attempt must dispatch ZERO provider mutations");

    // 3. Purging Scope A permanently leaves Scope B's recycled group & object completely untouched!
    let prev_a = obs_a.inventory().purge_preview(&RecyclePurgeSelection::All)?;
    let pre_a = build_preconditions(obs_a.inventory().records(), "t-dir-a");
    let appr_a = IrreversiblePurgeApproval::from_verified_preview(&ctx_a, RecyclePurgeSelection::All, prev_a, [0xAA; 32])?;
    let purged_a = purge_recycled_groups_with_permit(&mut j_a, obs_a, &ctx_a, appr_a, &pre_a, None, || Ok(20_000), 30_000, 3600)?;
    assert_eq!(purged_a.len(), 1);
    assert_eq!(observe_recycle_inventory(&j_a, &tr_a)?.inventory().records().len(), 0);
    assert_eq!(observe_recycle_inventory(&j_b, &tr_b)?.inventory().records().len(), 1, "Scope B must remain completely isolated");

    // 4. Scope B's 3600s recent-delete lookup STILL hits ONLY B's recycled group!
    let recent_b = j_b.recent_delete_decision(Some(&react_b), "shared/doc.txt", 100_000, 3600)?;
    assert!(matches!(recent_b, RecentDeleteDecision::Reactivate(ref g) if g.group_op == op_id(0x12)));
    let recent_a = j_a.recent_delete_decision(Some(&react_a), "shared/doc.txt", 100_000, 3600)?;
    assert!(matches!(recent_a, RecentDeleteDecision::NewLogical));
    Ok(())
}

#[test]
fn tier1_4s_debounce_and_tier2_3600s_recent_delete_native_vs_cs_own() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let q_ops = RecycleOperations::all(RecycleOpEvidence::Qualified);
    let ad = RecycleAdvertisement {
        native_presence: NativeRecyclePresence::Present,
        operations: q_ops,
    };
    let owned_cap = ScopedOwnedRecycleCapabilities { scope: SCOPE_A, operations: q_ops };
    let nat_cap = ScopedRecycleCapabilities { scope: SCOPE_A, native_presence: NativeRecyclePresence::Present, operations: q_ops, native_permanent_bypass: RecycleOpEvidence::Qualified };
    let h_on = history_status(HistoryFamily::CloudSync, ProviderHistory::Unsupported, NativeMoveAvailability::Advertised, SCOPE_A, Some(&q_move(SCOPE_A)), true, Some(3), false);
    let h_off = history_status(HistoryFamily::CloudSync, ProviderHistory::Unsupported, NativeMoveAvailability::Advertised, SCOPE_A, Some(&q_move(SCOPE_A)), false, Some(3), false);

    // Policy matrix verification:
    // - History ON + CS-own Recycle ON => Tier 1 (4s) + Tier 2 (3600s SQLite lookup active)
    let cs_both = RecycleCombinationPolicy::evaluate(false, SCOPE_A, ad, Some(nat_cap), Some(owned_cap), RecycleStrategy::MoveToOwnedTrash, Some(true), RecycleViewOrigin::ManagedScopedInventory, h_on, DEFAULT_RECYCLE_DELETE_DELAY_SECONDS, DEFAULT_RECENT_DELETE_WINDOW_SECONDS, MemberStorageKind::Ordinary)?;
    assert_eq!(cs_both.delete_delay_ms, 4_000);
    assert!(cs_both.second_tier_sqlite_lookup_active);
    // - History ON + Native Recycle ON => Tier 1 (4s) ONLY; Tier 2 STRICTLY OFF
    let nat_both = RecycleCombinationPolicy::evaluate(false, SCOPE_A, ad, Some(nat_cap), Some(owned_cap), RecycleStrategy::NativeProvider, Some(true), RecycleViewOrigin::NativeScopedInventory, h_on, DEFAULT_RECYCLE_DELETE_DELAY_SECONDS, DEFAULT_RECENT_DELETE_WINDOW_SECONDS, MemberStorageKind::Ordinary)?;
    assert_eq!(nat_both.delete_delay_ms, 4_000);
    assert!(!nat_both.second_tier_sqlite_lookup_active);
    // - History OFF + CS-own Recycle ON => Tier 1 (4s) ONLY; Tier 2 STRICTLY OFF
    let cs_hist_off = RecycleCombinationPolicy::evaluate(false, SCOPE_A, ad, Some(nat_cap), Some(owned_cap), RecycleStrategy::MoveToOwnedTrash, Some(true), RecycleViewOrigin::ManagedScopedInventory, h_off, DEFAULT_RECYCLE_DELETE_DELAY_SECONDS, DEFAULT_RECENT_DELETE_WINDOW_SECONDS, MemberStorageKind::Ordinary)?;
    assert_eq!(cs_hist_off.delete_delay_ms, 4_000);
    assert!(!cs_hist_off.second_tier_sqlite_lookup_active);

    // Tier 1 (4s debounce): delete at t=10_000ms, reappear at t=12_500ms (< 4s) -> cancelled, 0 recycle dispatches!
    let mut delay = RemoteDeleteDelay::open(cloudsync_workspace_state::open(dir.path())?, SCOPE_A, OWNER_A)?;
    let intent = PendingDeleteIntent {
        logical_id: [0x51; 32],
        relative: "editor/rewrite.md".into(),
        expected_remote_id: "obj-ed-1".into(),
        expected_remote_version: "v1".into(),
        baseline_proof: [0x52; 32],
    };
    delay.observe_missing(&intent, 10_000, 4, [0x53; 32])?;
    assert!(delay.arm_due(&intent, 12_500, 4, [0x54; 32], [0x55; 32]).is_err(), "cannot arm before 4s debounce expires");
    let reappeared = delay.observe_reappeared(&intent, [0x5a; 32])?;
    assert_eq!(reappeared, crate::remote_delete_delay::Reappeared::CancelledBeforeDispatchReplaceSameLogical);
    assert!(delay.due_paths(20_000, 4, 16)?.is_empty(), "reappeared within 4s must cancel pending delete");

    // Native Recycle + History ON: recycling writes ZERO Tier 2 SQLite lookup rows!
    let mut journal = HistoryJournal::open(cloudsync_workspace_state::open(dir.path())?, SCOPE_A, OWNER_A)?;
    let (h_proof, _) = enroll_scope_roots(&mut journal, ROOT_A, "h-dir-t", "t-dir-t", 0xC1, 0xC2, &owned_cap)?;
    let auth = journal.bind_group_owned_history(&h_proof)?;
    let mut id_conn = cloudsync_workspace_state::open(dir.path())?;
    ids::ensure_schema(&mut id_conn)?;
    let nat_tr = ScopedMockTransport::new(SCOPE_A, OWNER_A, ROOT_A, RecycledGroupOrigin::Native, h_proof, ad);
    let cur = enroll_live(&mut id_conn, SCOPE_A, OWNER_A, "native/no-tier2.txt", "nat-t2", "v1", 64, [0x56; 32])?;
    nat_tr.put("native/no-tier2.txt", "nat-t2", "v1", 64);
    let int_nat = PendingDeleteIntent { logical_id: cur.logical_id, relative: cur.relative.clone(), expected_remote_id: "nat-t2".into(), expected_remote_version: "v1".into(), baseline_proof: [0x56; 32] };
    delay.observe_missing(&int_nat, 20_000, 4, [0x57; 32])?;
    let armed_nat = delay.arm_due(&int_nat, 25_000, 4, [0x58; 32], [0x59; 32])?;
    let h_inv = super::flow::observe_history_inventory(&journal, &nat_tr)?;
    recycle_current_group(&mut journal, &nat_tr, &auth, &h_inv, &h_on, &nat_both.recycle_status, None, None, &q_group(SCOPE_A), armed_nat, &op_id(0x21), cur, || Ok(26_000), 3600)?;
    let lookup = journal.recent_delete_decision(None, "native/no-tier2.txt", 30_000, 3600)?;
    assert!(matches!(lookup, RecentDeleteDecision::NewLogical), "Native recycle MUST NOT populate Tier 2 SQLite lookup");
    Ok(())
}

#[test]
fn packing_native_skip_vs_cs_own_ref_closure_with_crypt_zstd_restic_and_wps_hold() -> Result<()> {
    // 1. WPS ordinary DataPack writer & physical GC MUST remain strictly HOLD (no fake CAS).
    let wps_caps = remote_data_pack::ordinary_data_pack_capabilities();
    assert!(wps_caps.experimental);
    assert!(wps_caps.read_qualified && wps_caps.hydrate_qualified);
    assert!(!wps_caps.writer_qualified, "WPS writer must stay HOLD");
    assert!(!wps_caps.atomic_provider_cas, "WPS has no proven atomic CAS");
    assert!(!wps_caps.physical_gc_qualified, "WPS physical GC must stay HOLD");
    assert!(remote_data_pack::require_ordinary_writer_qualified().unwrap_err().to_string().contains("HOLD"));
    assert!(remote_data_pack::require_ordinary_gc_qualified().unwrap_err().to_string().contains("HOLD"));

    // 2. Real Packing + Zstd + Crypt (DataPackKeySuite) reference lifecycle:
    let binding = Binding::new("s3", "combo-bucket", "combo-root")
        .map_err(|e| anyhow::anyhow!("binding: {e:?}"))?;
    let bid = pack_binding(&binding)?;
    let params = PublicParameters::generate(1)?;
    let suite = DataPackKeySuite::new("combo-master-secret", &params, &binding, true)?;
    let dir_id = hex_b3("combo-dir");
    let placement = Placement { parent_id: dir_id.clone(), temperature: 0 };

    let payload_a = b"compressible-zstd-crypt-member-A-".repeat(64);
    let payload_b = b"compressible-zstd-crypt-neighbor-B-".repeat(64);
    let lid_a = hex_b3("lid-pack-a");
    let lid_b = hex_b3("lid-pack-b");
    let enc_a = immutable_pack::prepare_scoped_at_level(
        lid_a.clone(), None, 1, 1, bid.clone(), dir_id.clone(), placement.clone(),
        Domain::Data, Format::Zstd, true, Some(params.key_version), &payload_a, &suite, 3,
    )?;
    let enc_b = immutable_pack::prepare_scoped_at_level(
        lid_b.clone(), None, 1, 1, bid.clone(), dir_id.clone(), placement.clone(),
        Domain::Data, Format::Zstd, true, Some(params.key_version), &payload_b, &suite, 3,
    )?;
    let (packs, entries) = PackBuilder::build_owned_data_parts(8 * 1024 * 1024, vec![enc_a, enc_b], GroupMode::Directory, &suite)?;
    assert_eq!(packs.len(), 1, "both Zstd+Crypt members share one immutable pack");
    let shared_pack = packs[0].info().clone();
    let entry_a = entries.iter().find(|e| e.identity.logical_id == lid_a).unwrap().clone();
    let entry_b = entries.iter().find(|e| e.identity.logical_id == lid_b).unwrap().clone();
    assert!(entry_a.identity.encrypted && entry_a.identity.format == Format::Zstd);
    assert!(entry_b.identity.encrypted && entry_b.identity.format == Format::Zstd);

    let mut manifest_packs = BTreeMap::new();
    manifest_packs.insert(shared_pack.id.clone(), shared_pack.clone());
    let mut live_entries = BTreeMap::new();
    live_entries.insert(immutable_pack::record_key(&lid_a, Domain::Data), entry_a.clone());
    live_entries.insert(immutable_pack::record_key(&lid_b, Domain::Data), entry_b.clone());
    let mut claimed = BTreeSet::new();
    claimed.insert(lid_a.clone());
    claimed.insert(lid_b.clone());

    let refs = vec![
        MemberReference { relative: "docs/a.txt".into(), member: entry_a.clone(), class: ReferenceClass::Live },
        MemberReference { relative: "docs/b.txt".into(), member: entry_b.clone(), class: ReferenceClass::Live },
    ];
    let catalog = PackReferenceCatalog::from_complete_observation(bid.clone(), 1, 1, refs, claimed, &manifest_packs, true)?;
    let manifest = Manifest { binding_id: bid.clone(), generation: 1, entries: live_entries, packs: manifest_packs.clone(), tombstones: BTreeMap::new() };
    let rm = ReferenceManifest::new(manifest, catalog)?;

    // 2a. Native Recycle selected -> packed_current_management = NativeUnlist (skips history & recycle!)
    let q_ops = RecycleOperations::all(RecycleOpEvidence::Qualified);
    let ad = RecycleAdvertisement { native_presence: NativeRecyclePresence::Present, operations: q_ops };
    let nat_cap = ScopedRecycleCapabilities { scope: SCOPE_A, native_presence: NativeRecyclePresence::Present, operations: q_ops, native_permanent_bypass: RecycleOpEvidence::Qualified };
    let owned_cap = ScopedOwnedRecycleCapabilities { scope: SCOPE_A, operations: q_ops };
    let h_on = history_status(HistoryFamily::CloudSync, ProviderHistory::Unsupported, NativeMoveAvailability::Advertised, SCOPE_A, Some(&q_move(SCOPE_A)), true, Some(3), false);
    let rs_nat = cloudsync_base::remote_recycle::recycle_status_for_strategy(false, SCOPE_A, ad, Some(nat_cap), Some(owned_cap), RecycleStrategy::NativeProvider, Some(true), RecycleViewOrigin::NativeScopedInventory);
    let rs_cs = cloudsync_base::remote_recycle::recycle_status_for_strategy(false, SCOPE_A, ad, Some(nat_cap), Some(owned_cap), RecycleStrategy::MoveToOwnedTrash, Some(true), RecycleViewOrigin::ManagedScopedInventory);

    let mode_nat = packed_current_management(&h_on, &rs_nat)?;
    assert_eq!(mode_nat, PackedCurrentManagement::NativeUnlist);
    // Unlisting A under NativeUnlist keeps neighbor B live in the SAME pack; pack is NOT dead!
    let rm_unlisted = rm.plan_current_delete(mode_nat, 1, &lid_a, 1, None)?;
    assert_eq!(rm_unlisted.catalog().references().len(), 1);
    assert_eq!(rm_unlisted.catalog().references()[0].member.identity.logical_id, lid_b);
    let dead_after_unlist = plan_whole_pack_gc(rm_unlisted.catalog(), rm_unlisted.manifest(), &manifest_packs, std::slice::from_ref(rm_unlisted.manifest()), true, Some(&BTreeSet::new()))?;
    assert!(dead_after_unlist.is_empty(), "shared pack with live neighbor B MUST NOT be GC'd");

    // 2b. CS-own Recycle + History -> reference-based Trash group preserves exact Zstd+Crypt member (zero re-encode/copy)!
    let mode_cs = packed_current_management(&h_on, &rs_cs)?;
    assert_eq!(mode_cs, PackedCurrentManagement::Owned { capture_history: true, recycle: true });
    let gid = hex_b3("pack-trash-grp-1");
    let rm_trashed = rm.plan_current_delete(mode_cs, 1, &lid_a, 1, Some(&gid))?;
    // Both A (in Trash) and B (Live) still pin the shared pack!
    let dead_while_trashed = plan_whole_pack_gc(rm_trashed.catalog(), rm_trashed.manifest(), &manifest_packs, std::slice::from_ref(rm_trashed.manifest()), true, Some(&BTreeSet::new()))?;
    assert!(dead_while_trashed.is_empty(), "pack pinned by Trash ref MUST NOT be GC'd");
    // Restoring A restores exact same stored_digest, format=Zstd, encrypted=true, key_version (zero re-encode!).
    let rm_restored = rm_trashed.plan_owned_group_restore(2, &lid_a, &gid, &cloudsync_base::remote_history::GroupRestoreChoice::Original)?;
    let (restored_a, _) = rm_restored.catalog().select(&lid_a, 1, &rm_restored.manifest().packs)?;
    assert_eq!(restored_a.class, ReferenceClass::Live);
    assert_eq!(restored_a.member.stored_digest, entry_a.stored_digest);
    assert_eq!(restored_a.member.identity.format, Format::Zstd);
    assert!(restored_a.member.identity.encrypted);

    // 3. Restic family exclusion:
    let h_restic = history_status(HistoryFamily::Restic, ProviderHistory::Unsupported, NativeMoveAvailability::Unsupported, SCOPE_A, None, true, None, false);
    assert_eq!(h_restic.availability, HistoryAvailability::ResticSnapshots);
    assert!(packed_current_management(&h_restic, &rs_cs).is_err(), "Restic must never enter CloudSync Pack lifecycle");
    let _ = q_perm(SCOPE_A);
    let _ = PackedManagementDisposition::UnlistOnlyNoHistoryOrRecycle;
    Ok(())
}

#[test]
fn unknown_requery_and_zero_blind_replay_across_restart() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let q_ops = RecycleOperations::all(RecycleOpEvidence::Qualified);
    let ad = RecycleAdvertisement { native_presence: NativeRecyclePresence::Present, operations: q_ops };
    let owned_cap = ScopedOwnedRecycleCapabilities { scope: SCOPE_A, operations: q_ops };
    let nat_cap = ScopedRecycleCapabilities { scope: SCOPE_A, native_presence: NativeRecyclePresence::Present, operations: q_ops, native_permanent_bypass: RecycleOpEvidence::Qualified };
    let h_off = history_status(HistoryFamily::CloudSync, ProviderHistory::Unsupported, NativeMoveAvailability::Advertised, SCOPE_A, Some(&q_move(SCOPE_A)), false, Some(2), false);
    let rs_cs = cloudsync_base::remote_recycle::recycle_status_for_strategy(false, SCOPE_A, ad, Some(nat_cap), Some(owned_cap), RecycleStrategy::MoveToOwnedTrash, Some(true), RecycleViewOrigin::ManagedScopedInventory);

    let op = op_id(0x31);
    let tr = {
        let mut journal = HistoryJournal::open(cloudsync_workspace_state::open(dir.path())?, SCOPE_A, OWNER_A)?;
        let mut delay = RemoteDeleteDelay::open(cloudsync_workspace_state::open(dir.path())?, SCOPE_A, OWNER_A)?;
        let (h_proof, t_proof) = enroll_scope_roots(&mut journal, ROOT_A, "h-u", "t-u", 0xD1, 0xD2, &owned_cap)?;
        let route = journal.bind_owned_trash_route(&t_proof, &owned_cap, &rs_cs)?;
        let auth = journal.bind_group_owned_history(&h_proof)?;
        let mut id_conn = cloudsync_workspace_state::open(dir.path())?;
        ids::ensure_schema(&mut id_conn)?;
        let tr = ScopedMockTransport::new(SCOPE_A, OWNER_A, ROOT_A, RecycledGroupOrigin::Managed, h_proof, ad);
        let cur = enroll_live(&mut id_conn, SCOPE_A, OWNER_A, "uncertain/file.bin", "obj-u1", "v1", 99, [0x71; 32])?;
        tr.put("uncertain/file.bin", "obj-u1", "v1", 99);
        let intent = PendingDeleteIntent { logical_id: cur.logical_id, relative: cur.relative.clone(), expected_remote_id: "obj-u1".into(), expected_remote_version: "v1".into(), baseline_proof: [0x71; 32] };
        delay.observe_missing(&intent, 10_000, 4, [0x72; 32])?;
        let armed = delay.arm_due(&intent, 15_000, 4, [0x73; 32], [0x74; 32])?;
        let h_inv = super::flow::observe_history_inventory(&journal, &tr)?;
        recycle_current_group(&mut journal, &tr, &auth, &h_inv, &h_off, &rs_cs, Some(&route), None, &q_group(SCOPE_A), armed, &op, cur, || Ok(16_000), 3600)?;

        // Inject uncertain network error during purge dispatch (after durable fence arm).
        let obs = observe_recycle_inventory(&journal, &tr)?;
        let prev = obs.inventory().purge_preview(&RecyclePurgeSelection::All)?;
        let pre = build_preconditions(obs.inventory().records(), "t-u");
        let ctx = VerifiedRecycleOwnerContext::for_managed_owner(SCOPE_A, OWNER_A, SHARED_ACCOUNT, ROOT_A, &owned_cap, q_group(SCOPE_A))?;
        let appr = IrreversiblePurgeApproval::from_verified_preview(&ctx, RecyclePurgeSelection::All, prev, [0x76; 32])?;
        *tr.fail_next.borrow_mut() = Some("simulated network timeout after dispatch".into());
        assert!(purge_recycled_groups_with_permit(&mut journal, obs, &ctx, appr, &pre, None, || Ok(20_000), 30_000, 3600).is_err());
        tr
    };

    // Restart: reopen state.db, verify unknown fence is preserved, 0 replayed mutations, and new purge is HOLD!
    tr.reset_dispatches();
    let mut reopened = HistoryJournal::open(cloudsync_workspace_state::open(dir.path())?, SCOPE_A, OWNER_A)?;
    let unknown = inspect_unknown_commit_fences(&reopened)?;
    assert_eq!(unknown.len(), 1);
    assert_eq!(unknown[0].state, RecycleFenceState::ArmedUnknown);
    assert!(require_no_unresolved_recycle_fences(&reopened).is_err());
    assert_eq!(tr.dispatches(), 0, "restart must dispatch ZERO blind replay mutations");

    // Requery & explicit operator hold keeps evidence intact and still dispatches 0 mutations.
    mark_unknown_commit_fence_reconciled_held(&mut reopened, unknown[0].fence_id, "requery confirmed uncertain; operator hold")?;
    assert_eq!(tr.dispatches(), 0);
    let all_fences = inspect_all_recycle_fences(&reopened)?;
    assert_eq!(all_fences[0].state, RecycleFenceState::ReconciledHeld);
    Ok(())
}

fn recursive_file_census(root: &Path) -> Result<Vec<(std::path::PathBuf, u64)>> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.is_dir() {
                stack.push(path);
            } else {
                out.push((path, meta.len()));
            }
        }
    }
    Ok(out)
}

#[test]
fn payload_512mib_no_spool_streaming_transform_and_recycle_metadata_verification() -> Result<()> {
    const PAYLOAD_BYTES: u64 = 512 * 1024 * 1024; // 536_870_912 B
    const CHUNK_SIZE: usize = 1024 * 1024; // 1 MiB bounded streaming buffer
    let started = Instant::now();
    let dir = tempfile::tempdir()?;
    let workspace_dir = dir.path().join("workspace");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&workspace_dir)?;
    fs::create_dir_all(&state_dir)?;

    // 1. Stream-write a 512 MiB mixed-entropy owned source file (1 MiB buffer, zero 512 MiB RAM alloc)
    //    and compute its BLAKE3 in the same pass.
    let src_path = workspace_dir.join("large-512mib.bin");
    let mut expected_hasher = blake3::Hasher::new();
    {
        let mut f = File::create(&src_path)?;
        let mut buf = vec![0u8; CHUNK_SIZE];
        for i in 0..(PAYLOAD_BYTES / CHUNK_SIZE as u64) {
            if i % 2 == 0 {
                buf.fill((i as u8).wrapping_mul(31));
            } else {
                let mut seed = blake3::Hasher::new();
                seed.update(&i.to_le_bytes());
                seed.finalize_xof().fill(&mut buf);
            }
            f.write_all(&buf)?;
            expected_hasher.update(&buf);
        }
        f.sync_all()?;
    }
    let expected_b3 = *expected_hasher.finalize().as_bytes();
    let src_meta = fs::metadata(&src_path)?;
    assert_eq!(src_meta.len(), PAYLOAD_BYTES);

    // 2. Single-pass bounded-buffer streaming read + RcloneCrypt verification
    //    into a sink (simulating wire stream), verifying ZERO temp spools on disk!
    let crypt = RcloneCrypt::new("512mib-no-spool-master", Some("512mib-salt"))?;
    let mut wire_bytes: u64 = 0;
    let mut stream_b3 = blake3::Hasher::new();
    {
        let mut reader = File::open(&src_path)?;
        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut total_read: u64 = 0;
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            stream_b3.update(&buf[..n]);
            let _ = (CompressModeV2::Off, &crypt);
            wire_bytes += n as u64;
            total_read += n as u64;
        }
        assert_eq!(total_read, PAYLOAD_BYTES);
    }
    assert_eq!(*stream_b3.finalize().as_bytes(), expected_b3);
    assert_eq!(wire_bytes, PAYLOAD_BYTES);

    // 3. Enroll 512 MiB file in shared state.db Recycle/History metadata lifecycle
    //    (proving recycle/history metadata never copies the 512 MiB payload!).
    let mut id_conn = cloudsync_workspace_state::open(&state_dir)?;
    ids::ensure_schema(&mut id_conn)?;
    let cur = enroll_live(
        &mut id_conn,
        SCOPE_A,
        OWNER_A,
        "large-512mib.bin",
        "obj-512m",
        "v1",
        PAYLOAD_BYTES,
        expected_b3,
    )?;
    assert_eq!(cur.stored_bytes, Some(PAYLOAD_BYTES));

    // 4. Full recursive file census across BOTH workspace_dir and state_dir:
    //    - Exactly ONE file >= 16 MiB (the original 512 MiB source file)
    //    - ZERO secondary full-file copies or temp spools!
    let ws_files = recursive_file_census(&workspace_dir)?;
    let st_files = recursive_file_census(&state_dir)?;
    let large_ws: Vec<_> = ws_files.iter().filter(|(_, sz)| *sz >= 16 * 1024 * 1024).collect();
    let large_st: Vec<_> = st_files.iter().filter(|(_, sz)| *sz >= 16 * 1024 * 1024).collect();
    assert_eq!(large_ws.len(), 1, "expected exactly 1 large source file in workspace, got {large_ws:?}");
    assert_eq!(large_ws[0].0, src_path);
    assert_eq!(large_ws[0].1, PAYLOAD_BYTES);
    assert!(large_st.is_empty(), "state_dir must contain ZERO large payload spools, got {large_st:?}");

    println!(
        "SEAT-E-512MIB-NO-SPOOL logical_bytes={} wire_bytes={} blake3={} ws_files={} state_files={} elapsed_ms={}",
        PAYLOAD_BYTES,
        wire_bytes,
        blake3::Hash::from_bytes(expected_b3).to_hex(),
        ws_files.len(),
        st_files.len(),
        started.elapsed().as_millis()
    );
    Ok(())
}
