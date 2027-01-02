//! Shared logical group lifecycle; only the actual primitive adapter differs.
//! No dispatch decision, retention, per-member journal or strategy fallback
//! lives in a storage driver. Generic static interface, no runtime vtable.
use super::*;
use crate::remote_history_transport::HistoryObjectReceipt;
use crate::remote_recycle_transport::{preflight_recycle_purge_batch,GroupMutationTransport,HistoryPruneContract,HistoryPruneMode,RecycleTransport};
use crate::remote_history_transport::HistoryTransport;
use cloudsync_base::remote_history::{CurrentFileVersion,HistoryInventory,HistoryStatus,HistoryDeleteGroup,HistoryGroupAction,HistoryGroupLocation,GroupDeleteKind,GroupRestoreChoice,QualifiedHistoryGroup,QualifiedHistoryReactivation,QualifiedPermanentDelete,PurgePreview,RecentDeleteDecision,RecentDeletedGroup,ReactivateHistoryPlan,recent_window_ms};
use cloudsync_base::remote_recycle::{RecycleStatus,RecycleRoute,RecycleStrategy,RecycledGroupOrigin,RecycleGroupInventory,RecyclePurgeSelection,RecyclePurgePreview,RecycleOpEvidence,RecentReactivationStatus,SettledGroupActionReceipt,recent_reactivation_status};
use super::flow::{ReplacementSourcePlan,VerifiedReplacement};
fn require_transport<T:GroupMutationTransport>(journal:&HistoryJournal,transport:&T)->Result<()>{
 ensure!(journal.scope==transport.scope()&&journal.owner==transport.owner()&&identity(transport.root_id()),"recycle transport scope/owner/root differs");Ok(())
}
pub(crate) struct ObservedRecycleInventory<'a,T:RecycleTransport>{inventory:RecycleGroupInventory,transport:&'a T}
impl<'a,T:RecycleTransport> ObservedRecycleInventory<'a,T>{
 pub(crate) fn inventory(&self)->&RecycleGroupInventory{&self.inventory}
}
/// Actual owner obtains this once within its current serialized dispatch.
/// Never serialize/store across UI confirmation or return to another owner.
pub(crate) fn observe_recycle_inventory<'a,T:RecycleTransport>(journal:&HistoryJournal,transport:&'a T)->Result<ObservedRecycleInventory<'a,T>>{
 let inventory=require_inventory(journal,transport)?;Ok(ObservedRecycleInventory{inventory,transport})
}
fn require_inventory<T:RecycleTransport>(journal:&HistoryJournal,transport:&T)->Result<RecycleGroupInventory>{
 require_transport(journal,transport)?;
 let inventory=transport.census(journal)?;
 inventory.require_binding(transport.scope(),transport.owner(),transport.origin())?;Ok(inventory)
}
/// Positive actual receipt only. A failing member keeps the durable group
/// and previous receipts; restart performs reconciliation, not re-arm/replay.
fn execute_members<T:GroupMutationTransport>(journal:&mut HistoryJournal,transport:&T,authority:&GroupHistoryAuthority,cap:&QualifiedHistoryGroup,op:&str,plan:&HistoryDeleteGroup)->Result<()>{
 for ordinal in 0..plan.members.len(){
  let ticket=journal.arm_group_member(authority,cap,op,plan,ordinal)?;
  let receipt=transport.mutate_group_member(journal,ticket,cap)?;
  journal.record_group_member(authority,op,plan,ordinal,&receipt)?;
 }
 Ok(())
}
/// Called once after the real per-path delete delay has armed and actual local
/// absence/old remote predecessor have been rechecked. Inventory is the actual
/// history observation, including exact known-zero proof for current-only.
pub(crate) fn recycle_current_group<T:RecycleTransport>(
 journal:&mut HistoryJournal,transport:&T,authority:&GroupHistoryAuthority,history_inventory:&HistoryInventory,
 history_status:&HistoryStatus,recycle_status:&RecycleStatus,owned_route:Option<&OwnedTrashRoute>,recent:Option<&RecentHistoryAuthority>,
 cap:&QualifiedHistoryGroup,delay_ticket:crate::remote_delete_delay::ArmedDelayedDelete,op:&str,current:CurrentFileVersion,confirmed_now_ms:impl FnOnce()->Result<u64>,window_seconds:u32,
)->Result<(HistoryDeleteGroup,[u8;32])>{
 require_transport(journal,transport)?;ensure!(authority.root_id()==transport.root_id(),"group actual root differs");history_inventory.require_binding(journal.scope,journal.owner)?;
 let d=delay_ticket.intent();
 ensure!(delay_ticket.scope()==journal.scope&&delay_ticket.owner()==journal.owner&&d.logical_id==current.logical_id&&d.relative==current.relative&&d.expected_remote_id==current.object_id&&d.expected_remote_version==current.object_version,"current recycle delayed predecessor changed");
 ensure!(recycle_status.effective_enabled==Some(true)&&recycle_status.operations.send==RecycleOpEvidence::Qualified,"recycle route not enabled/qualified");
 recent_window_ms(window_seconds)?;
 let reactivation=recent_reactivation_status(history_status,recycle_status);
 match recycle_status.selected_strategy{
  Some(RecycleStrategy::NativeProvider)=>ensure!(recycle_status.route==RecycleRoute::NativeRequired&&transport.origin()==RecycledGroupOrigin::Native&&owned_route.is_none()&&recent.is_none()&&reactivation==RecentReactivationStatus::NotApplicableNative,"native selected cannot use owned fallback or recent lookup"),
  Some(RecycleStrategy::MoveToOwnedTrash)=>{ensure!(recycle_status.route==RecycleRoute::ManagedEnabled&&transport.origin()==RecycledGroupOrigin::Managed&&owned_route.is_some(),"CS owned route unqualified");
   // Second-layer behavior must be actually available before claiming the
   // enabled combined route. Otherwise HOLD, do not silently downgrade.
   ensure!(history_status.enabled==recent.is_some()&&(!history_status.enabled||reactivation==RecentReactivationStatus::Active),"combined owned history reactivation qualification differs");
  }
  _=>anyhow::bail!("recycle route unknown")
 };
 transport.validate_current_layout(&journal.require_current_ordinary_member(&current)?)?;
 let plan=history_inventory.plan_current_delete_group(current,GroupDeleteKind::Recycle)?;
 journal.reserve_delayed_delete_group(authority,cap,op,&plan,owned_route,&delay_ticket)?;
 execute_members(journal,transport,authority,cap,op,&plan)?;
 journal.finish_group_phase(authority,op,&plan,confirmed_now_ms()?,window_seconds,recent)?;
 // Terminal group and delay receipt are atomically committed. Caller only
 // projects the confirmed receipt into existing baseline, never redispatch.
 Ok((plan,journal.delayed_group_completion_proof(op)?))
}
/// Existing explicit permanent deletion when recycle is disabled, not a
/// synthetic send-to-trash+purge. Provider capability must be actual.
pub(crate) fn permanently_delete_current_group<T:GroupMutationTransport>(
 journal:&mut HistoryJournal,transport:&T,authority:&GroupHistoryAuthority,history_inventory:&HistoryInventory,
 recycle_status:&RecycleStatus,cap:&QualifiedHistoryGroup,delay_ticket:crate::remote_delete_delay::ArmedDelayedDelete,
 op:&str,current:CurrentFileVersion,confirmed_now_ms:impl FnOnce()->Result<u64>,window_seconds:u32,
)->Result<(HistoryDeleteGroup,[u8;32])>{
 require_transport(journal,transport)?;ensure!(authority.root_id()==transport.root_id(),"group actual root differs");history_inventory.require_binding(journal.scope,journal.owner)?;
 let d=delay_ticket.intent();
 ensure!(delay_ticket.scope()==journal.scope&&delay_ticket.owner()==journal.owner&&d.logical_id==current.logical_id&&d.relative==current.relative&&d.expected_remote_id==current.object_id&&d.expected_remote_version==current.object_version,"current permanent delete delayed predecessor changed");
 ensure!(recycle_status.effective_enabled==Some(false)&&matches!(recycle_status.route,RecycleRoute::NativeDisabled|RecycleRoute::ManagedOff)&&recycle_status.limitation==cloudsync_base::remote_recycle::RecycleLimitation::None,"permanent current route not explicitly available");
 cap.require(journal.scope,GroupDeleteKind::Permanent)?;
 transport.validate_current_layout(&journal.require_current_ordinary_member(&current)?)?;
 let plan=history_inventory.plan_current_delete_group(current,GroupDeleteKind::Permanent)?;
 journal.reserve_delayed_delete_group(authority,cap,op,&plan,None,&delay_ticket)?;
 execute_members(journal,transport,authority,cap,op,&plan)?;
 journal.finish_group_phase(authority,op,&plan,confirmed_now_ms()?,window_seconds,None)?;
 Ok((plan,journal.delayed_group_completion_proof(op)?))
}
/// Restore group by exact original or explicitly chosen alternate. The
/// caller's display token is resolved to actual fresh inventory and digest;
/// no implicit same-name adoption. Keeps old origin after route switches.
pub(crate) fn restore_group<T:RecycleTransport>(
 journal:&mut HistoryJournal,transport:&T,cap:&QualifiedHistoryGroup,
 group_op:&str,expected_inventory_digest:&str,expected_preflight:[u8;32],choice:GroupRestoreChoice,confirmed_now_ms:impl FnOnce()->Result<u64>,window_seconds:u32,
)->Result<SettledGroupActionReceipt>{
 let observed=observe_recycle_inventory(journal,transport)?;
 restore_group_from_observed(journal,observed,cap,group_op,expected_inventory_digest,expected_preflight,choice,confirmed_now_ms,window_seconds)
}
pub(crate) fn restore_group_from_observed<T:RecycleTransport>(
 journal:&mut HistoryJournal,observed:ObservedRecycleInventory<'_,T>,cap:&QualifiedHistoryGroup,
 group_op:&str,expected_inventory_digest:&str,expected_preflight:[u8;32],choice:GroupRestoreChoice,confirmed_now_ms:impl FnOnce()->Result<u64>,window_seconds:u32,
)->Result<SettledGroupActionReceipt>{
 restore_group_from_observed_with_local_projection(journal,observed,cap,group_op,expected_inventory_digest,expected_preflight,choice,confirmed_now_ms,window_seconds,None)
}
/// Owner-qualified local projection plan is bound BEFORE any remote member
/// is dispatched. Remote group terminal and local projection phase1 are
/// written in the same authority transaction, never two separate journals.
/// One deterministic confirmation subject for both actual destinations.
/// If local materialization is requested, a remote-only preview cannot
/// authorize it. The same local target proof is persisted with remote arm.
pub(crate) fn local_and_remote_restore_preflight(remote:[u8;32],local:Option<&super::restore_projection::LocalRestorePlan>)->Result<[u8;32]>{
 ensure!(remote!=[0;32],"remote restore preflight absent");
 if let Some(local)=local{local.validate()?;Ok(*blake3::hash(&serde_json::to_vec(&("CS/remote-and-local-restore-preflight/v1",remote,local))?).as_bytes())}else{Ok(remote)}
}
pub(crate) fn restore_group_from_observed_with_local_projection<T:RecycleTransport>(
 journal:&mut HistoryJournal,observed:ObservedRecycleInventory<'_,T>,cap:&QualifiedHistoryGroup,
 group_op:&str,expected_inventory_digest:&str,expected_preflight:[u8;32],choice:GroupRestoreChoice,confirmed_now_ms:impl FnOnce()->Result<u64>,window_seconds:u32,
 local:Option<super::restore_projection::LocalRestorePlan>,
)->Result<SettledGroupActionReceipt>{
 let ObservedRecycleInventory{inventory,transport}=observed;
 require_transport(journal,transport)?;inventory.require_binding(transport.scope(),transport.owner(),transport.origin())?;
 ensure!(inventory.purge_preview(&RecyclePurgeSelection::All)?.digest==expected_inventory_digest,"recycle inventory changed");
 let record=inventory.select_group(group_op)?.clone();
 let authority=journal.resume_group_history_authority(group_op,transport.root_id(),transport.history_proof())?;
 let plan=record.plan.restore_plan(choice)?;
 cap.require(journal.scope,GroupDeleteKind::Recycle)?;
 if let Some(local)=&local{
  let prior=journal.restore_prior_member(&record)?;local.validate()?;
  ensure!(local.scope==journal.scope&&local.owner==journal.owner&&local.group_op==group_op&&local.logical_id==prior.logical_id&&local.bytes==prior.member.logical_len&&local.blake3==prior.member.logical_b3&&plan.target_relatives.last()==Some(&local.relative),"actual local restore subject differs before directory creation");
 }
 let prepared=transport.restore_preparation(journal,&record,&plan)?;
 let confirmed=local_and_remote_restore_preflight(prepared.preview,local.as_ref())?;
 ensure!(confirmed==expected_preflight,"restore preflight changed from confirmed exact absent target/parent proof");
 let(preflight,layout)=if let Some(parents)=prepared.parents{
  ensure!(transport.origin()==RecycledGroupOrigin::Managed,"native provider restore cannot create CS owned archive parents");
  journal.restore_prior_member(&record)?;
  let root=transport.history_proof().context("actual restore history root absent")?;
  parents.validate(transport.scope(),transport.owner(),group_op,root,&plan)?;
  journal.require_owned_root(root)?;
  let mut parent_id=parents.first_parent_id.clone();let mut created=Vec::new();
  // Only after exact confirmation. Each next parent comes from the actual
  // one-use native create receipt, never from a guessed path.
  for relative in &parents.missing{
   let actual=transport.observe_restore_archive_parent(journal,relative)?.context("planned restore directory no longer absent")?;
   ensure!(actual==parent_id,"planned restore archive parent changed");
   journal.reserve_directory(root,relative,&actual)?;
   let ticket=journal.arm_directory_create(root,relative,&actual)?;
   let id=transport.create_restore_archive_parent(journal,&ticket)?;
   journal.verify_created_directory(root,ticket,&id)?;
   created.push((relative.clone(),actual,id.clone()));parent_id=id;
  }
  let after=transport.restore_preparation(journal,&record,&plan)?;
  ensure!(after.parents.is_none()&&after.layout==prepared.layout&&after.current_parent==prepared.current_parent&&after.preview!=[0;32],
   "actual post-create restore targets/current parent differ");
  let fully_bound=*blake3::hash(&serde_json::to_vec(&("CS/restore-confirmed-created-parents/v1",confirmed,&parents,created,after.preview))?).as_bytes();
  (fully_bound,after.layout)
 }else{(confirmed,prepared.layout)};
 journal.begin_group_restore_with_local_projection(&authority,cap,group_op,&record.plan,&plan,preflight,layout,local)?;
 execute_members(journal,transport,&authority,cap,group_op,&record.plan)?;
 journal.finish_group_phase(&authority,group_op,&record.plan,confirmed_now_ms()?,window_seconds,None)?;
 journal.settled_group_action_receipt(group_op,HistoryGroupAction::Restore)
}
/// Per-origin actual complete preview or selected group permanent deletion.
 /// A provider-wide emptyTrash is never an implementation of this workflow.
pub(crate) fn purge_recycled_groups<T:RecycleTransport>(
 journal:&mut HistoryJournal,transport:&T,cap:&QualifiedHistoryGroup,
 selection:&RecyclePurgeSelection,preview:&RecyclePurgePreview,irreversible_confirmed:bool,
 confirmed_now_ms:impl FnMut()->Result<u64>,window_seconds:u32,
)->Result<Vec<SettledGroupActionReceipt>>{
 let observed=observe_recycle_inventory(journal,transport)?;
 purge_recycled_groups_from_observed(journal,observed,cap,selection,preview,irreversible_confirmed,confirmed_now_ms,window_seconds)
}
pub(crate) fn purge_recycled_groups_from_observed<T:RecycleTransport>(
 journal:&mut HistoryJournal,observed:ObservedRecycleInventory<'_,T>,cap:&QualifiedHistoryGroup,
 selection:&RecyclePurgeSelection,preview:&RecyclePurgePreview,irreversible_confirmed:bool,
 mut confirmed_now_ms:impl FnMut()->Result<u64>,window_seconds:u32,
)->Result<Vec<SettledGroupActionReceipt>>{
 let ObservedRecycleInventory{inventory,transport}=observed;
 require_transport(journal,transport)?;inventory.require_binding(transport.scope(),transport.owner(),transport.origin())?;
 cap.require(journal.scope,GroupDeleteKind::Permanent)?;
 let records=inventory.confirmed_purge(selection,preview,irreversible_confirmed)?;
 // Reject predictable locator/origin mismatches in the entire selected
 // batch before arming an earlier irreversible group. Actual leaf capability,
 // same-owner readback and durable per-group receipts remain mandatory.
 preflight_recycle_purge_batch(transport.origin(),&records)?;
 let mut receipts=Vec::new();
 for record in &records{
  let authority=journal.resume_group_history_authority(&record.group_op,transport.root_id(),transport.history_proof())?;
  // Bind independent fresh exact inventory digest and actual group ID; each
  // irreversible member must then verify exact live locator before dispatch.
  let preflight=*blake3::hash(&serde_json::to_vec(&("confirmed-recycle-group-purge-v1",&preview.digest,&record))?).as_bytes();
  journal.begin_group_followup(&authority,cap,&record.group_op,&record.plan,HistoryGroupAction::PurgeRecycle,preflight,irreversible_confirmed)?;
  execute_members(journal,transport,&authority,cap,&record.group_op,&record.plan)?;
  journal.finish_group_phase(&authority,&record.group_op,&record.plan,confirmed_now_ms()?,window_seconds,None)?;
  receipts.push(journal.settled_group_action_receipt(&record.group_op,HistoryGroupAction::PurgeRecycle)?);
 }
 Ok(receipts)
}
pub(crate) struct ReactivatedCurrent{pub plan:ReactivateHistoryPlan,pub current:VerifiedReplacement,pub needs_source_rescan:bool}
/// Only actual CS own + history active. No native provider branch; no raw
/// watcher event; bounded recent SQL match and actual complete group census.
pub(crate) fn reactivate_recent_group<T:RecycleTransport,H:HistoryTransport>(
 journal:&mut HistoryJournal,transport:&T,history_transport:&H,authority:&RecentHistoryAuthority,qualification:&QualifiedHistoryReactivation,
 source:&ReplacementSourcePlan,now_ms:u64,window_seconds:u32,archive_unix_ms:u64,
 source_fence:impl FnMut(&ReplacementSourcePlan)->Result<()>,
 publish_once:impl FnOnce(ArmedHistoryReactivationPublish)->Result<VerifiedReplacement>,
)->Result<Option<ReactivatedCurrent>>{
 Ok(reactivate_recent_group_held(journal,transport,history_transport,authority,qualification,source,now_ms,window_seconds,archive_unix_ms,source_fence,
  |ticket|Ok((publish_once(ticket)?,())),|_,current|history_transport.observe_original(&current.object.relative)?.context("reactivation current absent"))?
  .map(|(outcome,())|outcome))
}
/// Positive native readback lease remains held through durable settlement
/// and the caller's index projection; no path re-open or body copy here.
pub(crate) fn reactivate_recent_group_held<T:RecycleTransport,H:HistoryTransport,L>(
 journal:&mut HistoryJournal,transport:&T,history_transport:&H,authority:&RecentHistoryAuthority,qualification:&QualifiedHistoryReactivation,
 source:&ReplacementSourcePlan,now_ms:u64,window_seconds:u32,archive_unix_ms:u64,
 mut source_fence:impl FnMut(&ReplacementSourcePlan)->Result<()>,
 publish_once:impl FnOnce(ArmedHistoryReactivationPublish)->Result<(VerifiedReplacement,L)>,
 verify_held:impl FnOnce(&L,&VerifiedReplacement)->Result<HistoryObjectReceipt>,
)->Result<Option<(ReactivatedCurrent,L)>>{
 require_transport(journal,transport)?;journal.require_recent_history_authority(authority)?;qualification.require_scope(journal.scope)?;
 ensure!(transport.origin()==RecycledGroupOrigin::Managed&&transport.root_id()==authority.trash().root_id&&history_transport.scope()==journal.scope&&history_transport.owner()==journal.owner&&history_transport.root()==authority.history(),"reactivation transport owner/root/origin differs");
 source_fence(source)?;
 let recent=match journal.recent_delete_decision(Some(authority),&source.relative,now_ms,window_seconds)?{
  RecentDeleteDecision::NewLogical=>return Ok(None),RecentDeleteDecision::Hold=>anyhow::bail!("recent group unresolved"),RecentDeleteDecision::Reactivate(v)=>v};
 let inventory=require_inventory(journal,transport)?;let record=inventory.select_group(&recent.group_op)?.clone();
 ensure!(source.logical_id==recent.logical_id&&identity(&source.native_source_identity)&&source.logical_blake3!=[0;32]&&source.source_proof!=[0;32],"reactivation new logical source binding differs");
 let source_binding=super::group::reactivation_source_binding(source)?;
 let plan=record.plan.plan_reactivate_history(&recent,&source.relative,archive_unix_ms)?;
 let preflight=transport.reactivate_preflight(journal,authority,&record,&plan)?;
 ensure!(preflight!=[0;32],"reactivation exact member/destination proof absent");
 journal.begin_reactivation(authority,qualification,&record.plan,&plan,now_ms,window_seconds,preflight,source)?;
 for ordinal in 0..record.plan.members.len(){
  let ticket=journal.arm_reactivation_member(authority,qualification,&record.plan,&plan,ordinal,source_binding)?;
  let receipt=transport.reactivate_member(journal,authority,ticket,qualification)?;
  journal.record_reactivation_member(authority,&record.plan,&plan,ordinal,source_binding,&receipt)?;
 }
 source_fence(source)?;
 ensure!(history_transport.observe_original(&source.relative)?.is_none(),"reactivation current target occupied");
 // Existing actual no-clobber publisher rechecks source and destination
 // again and yields positive final logical/actual provider receipt.
 let final_preflight=*blake3::hash(&serde_json::to_vec(&("reactivation-publication-v1",&plan,source_binding,preflight))?).as_bytes();
 let ticket=journal.arm_reactivation_publication(authority,&record.plan,&plan,source_binding,final_preflight)?;
 let(current,lease)=publish_once(ticket)?;current.object.validate()?;
 ensure!(current.logical_id==source.logical_id&&current.logical_bytes==source.logical_bytes&&current.logical_blake3==source.logical_blake3&&current.object.relative==source.relative&&current.exact_publication_proof!=[0;32],"reactivation current result differs");
 history_transport.validate_publication_layout(&current.object.relative,&current.stored_relative)?;
 ensure!(verify_held(&lease,&current)?==current.object,"reactivation actual current readback differs");
 let receipt=CurrentFileVersion{logical_id:current.logical_id,relative:current.object.relative.clone(),object_id:current.object.object_id.clone(),object_version:current.object.object_version.clone(),stored_bytes:current.object.stored_bytes};
 journal.finish_reactivation(authority,&record.plan,&plan,source_binding,&receipt,&current)?;
 let needs_source_rescan=source_fence(source).is_err();
 Ok(Some((ReactivatedCurrent{plan,current,needs_source_rescan},lease)))
}

/// Shared two-tier reappearance decision combining:
/// 1) Adjustable first-tier fast debounce (default 4s / 4000ms): same-name
///    reappearance before remote dispatch cancels pending delete and treats
///    the write as Replace/overwrite (archiving old current if history ON).
/// 2) Adjustable second-tier SQLite recent-deletion lookup (default 3600s):
///    ONLY active for `CS-own + history ON`. Native recycle route gets ONLY
///    the first tier and never queries or writes SQLite recent lookup.
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) enum ReappearanceRoute{
 OverwriteSameLogical{archive_old_current:bool},
 ReactivateCsOwnedGroup(RecentDeletedGroup),
 NewLogicalFile,
 Hold,
}
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_reappearance_route(
 delay:&mut crate::remote_delete_delay::RemoteDeleteDelay,
 journal:&mut HistoryJournal,
 intent:&crate::remote_delete_delay::PendingDeleteIntent,
 actual_present_proof:[u8;32],
 history_status:&HistoryStatus,
 recycle_status:&RecycleStatus,
 recent_authority:Option<&RecentHistoryAuthority>,
 now_ms:u64,
 window_seconds:u32,
)->Result<ReappearanceRoute>{
 use crate::remote_delete_delay::Reappeared;
 recent_window_ms(window_seconds)?;
 match delay.observe_reappeared(intent,actual_present_proof)?{
  Reappeared::CancelledBeforeDispatchReplaceSameLogical=>{
   // First tier (default 4s): same-name reappearance treated as overwrite,
   // preserving original logical ID without any remote recycle roundtrip.
   if history_status.requested&&!history_status.enabled{
    return Ok(ReappearanceRoute::Hold);
   }
   Ok(ReappearanceRoute::OverwriteSameLogical{archive_old_current:history_status.enabled})
  }
  Reappeared::PendingDispatchHold|Reappeared::NoPending=>Ok(ReappearanceRoute::Hold),
  Reappeared::ConfirmedDeletionNewOrRecentLogical=>{
   // Only an actual confirmed delayed deletion can reach this planning
   // branch. Explicit non-applicability avoids recent lookup, but a new
   // logical file still requires the independent stable identity admission.
   match recent_reactivation_status(history_status,recycle_status){
    RecentReactivationStatus::Unqualified=>return Ok(ReappearanceRoute::Hold),
    RecentReactivationStatus::NotApplicableNative|RecentReactivationStatus::NotApplicableDisabled=>
     return Ok(ReappearanceRoute::NewLogicalFile),
    RecentReactivationStatus::Active=>{}
   }
   let Some(authority)=recent_authority else{return Ok(ReappearanceRoute::Hold)};
   match journal.recent_delete_decision(Some(authority),&intent.relative,now_ms,window_seconds)?{
    RecentDeleteDecision::Reactivate(group)=>Ok(ReappearanceRoute::ReactivateCsOwnedGroup(group)),
    RecentDeleteDecision::NewLogical=>Ok(ReappearanceRoute::NewLogicalFile),
    RecentDeleteDecision::Hold=>Ok(ReappearanceRoute::Hold),
   }
  }
 }
}

/// One-click prune-old-versions action/contract over CS-owned history.
/// Versioning is toggleable (pruning remains available even while capture is
/// toggled OFF), retention count is configurable, and pruned archived versions
/// are permanently deleted directly without ever entering the recycle bin or
/// affecting current live files / provider native versions.
pub(crate) fn prune_old_history_versions_one_click<T:HistoryTransport>(
 journal:&mut HistoryJournal,
 transport:&T,
 qualification:&QualifiedPermanentDelete,
 history_status:&HistoryStatus,
 contract:HistoryPruneContract,
 preview:&PurgePreview,
 irreversible_confirmed:bool,
 operation_ids:&[String],
)->Result<usize>{
 ensure!(contract.bypasses_recycle_bin,"history prune must permanently delete directly without entering recycle");
 ensure!(contract.versioning_enabled==history_status.enabled,"history prune status differs from observed versioning toggle");
 ensure!(contract.configured_max_versions==history_status.max_versions,"history prune retention setting differs");
 let action=match contract.mode{
  HistoryPruneMode::ExcessAboveLimit(limit)=>super::flow::HistoryPurgeAction::ConfirmedRetention{
   max_versions:limit,preview,irreversible_confirmed,
  },
  HistoryPruneMode::PruneAllOwnedOldVersions=>super::flow::HistoryPurgeAction::ConfirmedAll{
   preview,irreversible_confirmed,
  },
 };
 super::flow::apply_history_purge(journal,transport,qualification,history_status,action,operation_ids)
}

#[cfg(test)]
mod remote_recycle_combination_tests{
 use super::*;
 use crate::remote_delete_delay::{DelayObservation,PendingDeleteIntent,RemoteDeleteDelay};
 use crate::remote_history_logical_identity::{self as ids,NewIdentityAdmission,PublishedMember,StoredMember};
 use crate::remote_history_transport::{HistoryObjectReceipt,HistoryTransport,VerifiedNativeArchive};
 use crate::remote_recycle_transport::{
  forbid_account_wide_empty_trash_locator,native_group_leaf_plan,native_recycle_inventory,owned_group_leaf_plan,owned_reactivation_leaf_plan,
  owned_recycle_inventory,NativeRecycleLeafPlan,OwnedRecycleLeafPlan,PackedReferenceClosure,
  RecycleCombinationPolicy,RecycledObject,
 };
 use cloudsync_base::remote_history::{
  HistoryFamily,HistoryGroupMember,HistoryGroupObservation,HistoryGroupReceipt,HistoryMoveObservation,
  HistoryReactivationObservation,PermanentDeleteObservation,ProviderHistory,QualifiedHistoryMove,
  DEFAULT_RECENT_DELETE_WINDOW_SECONDS,history_status,
 };
 use cloudsync_base::remote_recycle::{
  NativeDeletionObservation,NativeRecyclePresence,NativeTrashPathSegment,
  PackedManagementDisposition,RecycleAdvertisement,RecycleOperations,RecycleViewOrigin,
  ScopedOwnedRecycleCapabilities,ScopedRecycleCapabilities,UnqualifiedNativeTrashMember,
  DEFAULT_RECYCLE_DELETE_DELAY_SECONDS,
 };
 use cloudsync_base::storage_capability::NativeMoveAvailability;
 use std::cell::RefCell;
 use std::collections::BTreeMap;

 const SCOPE:[u8;32]=[0x11;32];
 const OWNER:[u8;32]=[0x22;32];
 const ROOT_ID:&str="root-ws-1";

 fn op_hex(n:u8)->String{format!("{n:032x}")}

 fn qualified_group(scope:[u8;32])->QualifiedHistoryGroup{
  QualifiedHistoryGroup::measured(HistoryGroupObservation{
   scope,exact_member_id_version:true,no_payload_copy:true,
   native_recycle_no_clobber:true,native_restore_no_clobber:true,
   permanent_delete_exact:true,exact_readbacks_and_negative_guards:true,
  }).unwrap()
 }
 fn qualified_move(scope:[u8;32])->QualifiedHistoryMove{
  QualifiedHistoryMove::measured(HistoryMoveObservation{
   scope,native_move_without_copy:true,source_version_condition_seen:true,
   occupied_target_refused:true,stale_source_refused:true,loser_source_preserved:true,
   exact_source_removed_and_target_readback:true,isolated_cleanup_verified:true,
  }).unwrap()
 }
 fn qualified_perm(scope:[u8;32])->QualifiedPermanentDelete{
  QualifiedPermanentDelete::measured(PermanentDeleteObservation{
   scope,exact_object_version_condition_seen:true,stale_version_refused:true,
   irreversible_provider_primitive:true,exact_absence_readback:true,isolated_cleanup_verified:true,
  }).unwrap()
 }
 fn qualified_react(scope:[u8;32])->QualifiedHistoryReactivation{
  QualifiedHistoryReactivation::measured(HistoryReactivationObservation{
   scope,exact_recycled_member_version:true,native_no_copy:true,
   target_no_clobber:true,exact_readback:true,negative_guard_verified:true,
  }).unwrap()
 }

 fn enroll_roots(journal:&mut HistoryJournal,own_cap:&ScopedOwnedRecycleCapabilities)->Result<(ScopeProof,TrashRootProof)>{
  let h_proof=ScopeProof{root_id:ROOT_ID.into(),history_folder_id:"hist-root".into(),marker_id:"hist-marker".into(),marker_version:"v1".into(),marker_b3:[0x31;32]};
  journal.reserve_root(ROOT_ID,&op_hex(0xa1))?;
  let h_ticket=journal.arm_root_create(ROOT_ID,&op_hex(0xa1))?;
  journal.verify_created_root(h_ticket,&h_proof)?;

  let t_proof=TrashRootProof{root_id:ROOT_ID.into(),trash_folder_id:"trash-root".into(),marker_id:"trash-marker".into(),marker_version:"v1".into(),marker_b3:[0x32;32]};
  journal.reserve_trash_root(ROOT_ID,&op_hex(0xa2),[0x42;32],own_cap)?;
  let t_ticket=journal.arm_trash_root_create(ROOT_ID,&op_hex(0xa2),[0x42;32])?;
  journal.verify_created_trash_root(t_ticket,&t_proof,[0x42;32],[0x52;32])?;
  Ok((h_proof,t_proof))
 }

 fn enroll_live_file(conn:&mut rusqlite::Connection,relative:&str,obj_id:&str,obj_ver:&str,bytes:u64,proof:[u8;32])->Result<CurrentFileVersion>{
  let member=PublishedMember{
   logical_relative:relative.into(),logical_len:bytes,logical_b3:[0x77;32],
   committed_membership_proof:proof,
   stored:StoredMember::Ordinary{stored_relative:relative.into(),object_id:obj_id.into(),object_version:obj_ver.into(),stored_bytes:bytes},
  };
  let tx=conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
  let enrolled=ids::enroll(&tx,SCOPE,OWNER,member,NewIdentityAdmission::FirstKnownCommitted{absence_proof:proof})?;
  tx.commit()?;
  Ok(CurrentFileVersion{logical_id:enrolled.logical_id,relative:relative.into(),object_id:obj_id.into(),object_version:obj_ver.into(),stored_bytes:Some(bytes)})
 }

 /// Minimal in-memory mock transport backed by the real SQLite `HistoryJournal`
 /// for testing ordinary CS-owned and native group lifecycles, 4s debounce,
 /// 3600s SQLite recent lookup + expiry rotation, and one-click history pruning.
 struct MockTransport{
  origin:RecycledGroupOrigin,
  history_root:ScopeProof,
  ad:RecycleAdvertisement,
  /// Live + archive + trash objects keyed by path.
  objects:RefCell<BTreeMap<String,HistoryObjectReceipt>>,
  /// Simulated native trash objects keyed by object_id (for Native origin).
  native_trash:RefCell<BTreeMap<String,(HistoryObjectReceipt,String)>>,
  next_ver:RefCell<u64>,
 }
 impl MockTransport{
  fn new(origin:RecycledGroupOrigin,history_root:ScopeProof,ad:RecycleAdvertisement)->Self{
   Self{origin,history_root,ad,objects:RefCell::new(BTreeMap::new()),native_trash:RefCell::new(BTreeMap::new()),next_ver:RefCell::new(10)}
  }
  fn put(&self,relative:&str,id:&str,ver:&str,bytes:u64){
   self.objects.borrow_mut().insert(relative.into(),HistoryObjectReceipt{relative:relative.into(),object_id:id.into(),object_version:ver.into(),stored_bytes:Some(bytes)});
  }
  fn bump_ver(&self)->String{let mut v=self.next_ver.borrow_mut();*v+=1;format!("v{}",*v)}
 }
 impl HistoryTransport for MockTransport{
  fn scope(&self)->[u8;32]{SCOPE}
  fn owner(&self)->[u8;32]{OWNER}
  fn root(&self)->&ScopeProof{&self.history_root}
  fn observe_original(&self,relative:&str)->Result<Option<HistoryObjectReceipt>>{Ok(self.objects.borrow().get(relative).cloned())}
  fn observe_archive(&self,_journal:&HistoryJournal,archive_relative:&str)->Result<Option<HistoryObjectReceipt>>{Ok(self.objects.borrow().get(archive_relative).cloned())}
  fn move_old(&self,_journal:&HistoryJournal,ticket:ArmedHistoryMove,_cap:&QualifiedHistoryMove)->Result<VerifiedNativeArchive>{
   let intent=ticket.intent();
   let mut objs=self.objects.borrow_mut();
   let old=objs.remove(&intent.original_relative).context("move_old source missing")?;
   ensure!(old.object_id==intent.old_id&&old.object_version==intent.old_version,"move_old version drift");
   ensure!(!objs.contains_key(&intent.archive_relative),"move_old target occupied");
   let moved=HistoryObjectReceipt{relative:intent.archive_relative.clone(),object_id:old.object_id,object_version:self.bump_ver(),stored_bytes:old.stored_bytes};
   objs.insert(intent.archive_relative.clone(),moved.clone());
   Ok(VerifiedNativeArchive{object:moved,native_move_proof:[0x61;32]})
  }
  fn list_complete(&self,_journal:&HistoryJournal)->Result<Vec<HistoryObjectReceipt>>{
   Ok(self.objects.borrow().iter().filter(|(k,_)|k.starts_with(".cloudsync-history/")).map(|(_,v)|v.clone()).collect())
  }
  fn purge_version(&self,_journal:&HistoryJournal,ticket:ArmedPermanentPurge,_cap:&QualifiedPermanentDelete)->Result<[u8;32]>{
   let rec=ticket.record();
   let mut objs=self.objects.borrow_mut();
   let removed=objs.remove(&rec.archive_relative).context("purge_version missing")?;
   ensure!(removed.object_id==rec.object_id&&removed.object_version==rec.object_version,"purge_version drift");
   Ok([0x62;32])
  }
 }
 impl GroupMutationTransport for MockTransport{
  fn scope(&self)->[u8;32]{SCOPE}
  fn owner(&self)->[u8;32]{OWNER}
  fn root_id(&self)->&str{ROOT_ID}
  fn mutate_group_member(&self,_journal:&HistoryJournal,ticket:ArmedHistoryGroupMember,_cap:&QualifiedHistoryGroup)->Result<HistoryGroupReceipt>{
   let action=ticket.action();
   if ticket.owned_trash().is_some(){
    let plan=owned_group_leaf_plan(&ticket)?;
    let mut objs=self.objects.borrow_mut();
    match plan{
     OwnedRecycleLeafPlan::Move{source,target,action:HistoryGroupAction::Recycle}=>{
      let old=objs.remove(&source).context("managed recycle source missing")?;
      ensure!(!objs.contains_key(&target),"managed recycle target occupied");
      let ver=self.bump_ver();
      objs.insert(target.clone(),HistoryObjectReceipt{relative:target.clone(),object_id:old.object_id.clone(),object_version:ver.clone(),stored_bytes:old.stored_bytes});
      Ok(HistoryGroupReceipt{action,source_id:ticket.source_id().into(),source_version:ticket.source_version().into(),location:HistoryGroupLocation::Recycled{locator:target,object_id:old.object_id,object_version:ver},proof:[0x63;32]})
     }
     OwnedRecycleLeafPlan::Move{source,target,action:HistoryGroupAction::Restore}=>{
      let old=objs.remove(&source).context("managed restore source missing")?;
      ensure!(!objs.contains_key(&target),"managed restore target occupied");
      let ver=self.bump_ver();
      objs.insert(target.clone(),HistoryObjectReceipt{relative:target.clone(),object_id:old.object_id.clone(),object_version:ver.clone(),stored_bytes:old.stored_bytes});
      Ok(HistoryGroupReceipt{action,source_id:ticket.source_id().into(),source_version:ticket.source_version().into(),location:HistoryGroupLocation::Restored{relative:target,object_id:old.object_id,object_version:ver,stored_bytes:old.stored_bytes},proof:[0x64;32]})
     }
     OwnedRecycleLeafPlan::Purge{source}=>{
      let removed=objs.remove(&source).context("managed purge source missing")?;
      ensure!(removed.object_id==ticket.source_id()&&removed.object_version==ticket.source_version(),"managed purge version drift");
      Ok(HistoryGroupReceipt{action,source_id:ticket.source_id().into(),source_version:ticket.source_version().into(),location:HistoryGroupLocation::PermanentlyAbsent,proof:[0x65;32]})
     }
     _=>anyhow::bail!("unexpected managed plan"),
    }
   }else{
    let plan=native_group_leaf_plan(&ticket)?;
    let mut objs=self.objects.borrow_mut();
    let mut nt=self.native_trash.borrow_mut();
    match plan{
     NativeRecycleLeafPlan::Trash{source_id,source_version,relative}=>{
      let old=objs.remove(&relative).context("native trash source missing")?;
      ensure!(old.object_id==source_id&&old.object_version==source_version,"native trash version drift");
      let ver=self.bump_ver();
      let loc=format!("native://item/{}",old.object_id);
      nt.insert(old.object_id.clone(),(HistoryObjectReceipt{relative:relative.clone(),object_id:old.object_id.clone(),object_version:ver.clone(),stored_bytes:old.stored_bytes},loc.clone()));
      Ok(HistoryGroupReceipt{action,source_id,source_version,location:HistoryGroupLocation::Recycled{locator:loc,object_id:old.object_id,object_version:ver},proof:[0x66;32]})
     }
     NativeRecycleLeafPlan::Restore{source_id,source_version,target,..}=>{
      let(old,_)=nt.remove(&source_id).context("native restore source missing")?;
      ensure!(old.object_version==source_version&&!objs.contains_key(&target),"native restore drift or target occupied");
      let ver=self.bump_ver();
      objs.insert(target.clone(),HistoryObjectReceipt{relative:target.clone(),object_id:old.object_id.clone(),object_version:ver.clone(),stored_bytes:old.stored_bytes});
      Ok(HistoryGroupReceipt{action,source_id,source_version,location:HistoryGroupLocation::Restored{relative:target,object_id:old.object_id,object_version:ver,stored_bytes:old.stored_bytes},proof:[0x67;32]})
     }
     NativeRecycleLeafPlan::PermanentDelete{source_id,source_version,..}=>{
      let(old,_)=nt.remove(&source_id).context("native purge source missing")?;
      ensure!(old.object_version==source_version,"native purge version drift");
      Ok(HistoryGroupReceipt{action,source_id,source_version,location:HistoryGroupLocation::PermanentlyAbsent,proof:[0x68;32]})
     }
    }
   }
  }
 }
 impl RecycleTransport for MockTransport{
  fn origin(&self)->RecycledGroupOrigin{self.origin}
  fn history_proof(&self)->Option<&ScopeProof>{Some(&self.history_root)}
  fn advertisement(&self)->RecycleAdvertisement{self.ad}
  fn census(&self,journal:&HistoryJournal)->Result<RecycleGroupInventory>{
   let(seq,records)=journal.recycle_group_metadata_census(ROOT_ID,Some(&self.history_root),self.origin)?;
   if self.origin==RecycledGroupOrigin::Managed{
    let actual:Vec<_>=self.objects.borrow().iter().filter(|(k,_)|k.starts_with(".cloudsync-trash/")).map(|(_,v)|v.clone()).collect();
    owned_recycle_inventory(SCOPE,OWNER,seq,records,actual)
   }else{
    let observed:Vec<_>=self.native_trash.borrow().values().map(|(item,_)|UnqualifiedNativeTrashMember{
     root_id:ROOT_ID.into(),
     chain:vec![
      NativeTrashPathSegment{object_id:ROOT_ID.into(),object_version:"v1".into(),display_name:"root".into(),directory:true,deleted_or_trashed:false,explicitly_trashed:Some(false)},
      NativeTrashPathSegment{object_id:item.object_id.clone(),object_version:item.object_version.clone(),display_name:item.relative.clone(),directory:false,deleted_or_trashed:true,explicitly_trashed:Some(true)},
     ],
     first_explicit_trash_id:Some(item.object_id.clone()),
     observation:NativeDeletionObservation::ProviderTrash,
     stored_bytes:item.stored_bytes,
    }).collect();
    native_recycle_inventory(SCOPE,OWNER,seq,ROOT_ID,records,observed)
   }
  }
  fn restore_preflight(&self,_journal:&HistoryJournal,record:&cloudsync_base::remote_recycle::RecycledGroupRecord,plan:&cloudsync_base::remote_history::HistoryGroupRestorePlan)->Result<[u8;32]>{
   for t in &plan.target_relatives{ensure!(!self.objects.borrow().contains_key(t),"restore target occupied");}
   Ok(*blake3::hash(&serde_json::to_vec(&("mock-restore-preflight",&record.group_op,plan))?).as_bytes())
  }
  fn reactivate_preflight(&self,_journal:&HistoryJournal,_auth:&RecentHistoryAuthority,record:&cloudsync_base::remote_recycle::RecycledGroupRecord,plan:&ReactivateHistoryPlan)->Result<[u8;32]>{
   for t in &plan.target_relatives{ensure!(!self.objects.borrow().contains_key(t),"reactivate target occupied");}
   Ok(*blake3::hash(&serde_json::to_vec(&("mock-reactivate-preflight",&record.group_op,plan))?).as_bytes())
  }
  fn preview_range(&self,_item:&RecycledObject,_offset:u64,_length:u64,_out:&mut dyn std::io::Write)->Result<u64>{Ok(0)}
  fn reactivate_member(&self,_journal:&HistoryJournal,_auth:&RecentHistoryAuthority,ticket:ArmedHistoryReactivationMember,_cap:&QualifiedHistoryReactivation)->Result<HistoryGroupReceipt>{
   let OwnedRecycleLeafPlan::Move{source,target,action}=owned_reactivation_leaf_plan(&ticket)? else{anyhow::bail!("expected reactivation move")};
   let mut objs=self.objects.borrow_mut();
   let old=objs.remove(&source).context("reactivate source missing")?;
   ensure!(!objs.contains_key(&target),"reactivate target occupied");
   let ver=self.bump_ver();
   objs.insert(target.clone(),HistoryObjectReceipt{relative:target.clone(),object_id:old.object_id.clone(),object_version:ver.clone(),stored_bytes:old.stored_bytes});
   Ok(HistoryGroupReceipt{action,source_id:ticket.source_id().into(),source_version:ticket.source_version().into(),location:HistoryGroupLocation::Restored{relative:target,object_id:old.object_id,object_version:ver,stored_bytes:old.stored_bytes},proof:[0x69;32]})
  }
 }

 #[test]
 fn remote_recycle_defaults_packing_and_empty_trash_guards()->Result<()>{
  let q_ops=RecycleOperations::all(RecycleOpEvidence::Qualified);
  let native_ad=RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,operations:q_ops};
  let non_native_ad=RecycleAdvertisement{native_presence:NativeRecyclePresence::Absent,operations:RecycleOperations::all(RecycleOpEvidence::Unsupported)};
  let native_cap=ScopedRecycleCapabilities{scope:SCOPE,native_presence:NativeRecyclePresence::Present,operations:q_ops,native_permanent_bypass:RecycleOpEvidence::Qualified};
  let owned_cap=ScopedOwnedRecycleCapabilities{scope:SCOPE,operations:q_ops};
  let h_on=history_status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,NativeMoveAvailability::Advertised,SCOPE,Some(&qualified_move(SCOPE)),true,Some(3),false);

  // 1. Native-capable defaults to native (first tier 4s ONLY, packed drops logical ref only).
  let nat_default=RecycleCombinationPolicy::evaluate(false,SCOPE,native_ad,Some(native_cap),Some(owned_cap),RecycleStrategy::ProviderDefault,None,RecycleViewOrigin::NativeScopedInventory,h_on,DEFAULT_RECYCLE_DELETE_DELAY_SECONDS,DEFAULT_RECENT_DELETE_WINDOW_SECONDS,true)?;
  assert_eq!(nat_default.recycle_status.selected_strategy,Some(RecycleStrategy::NativeProvider));
  assert_eq!(nat_default.delete_delay_ms,4000);
  assert!(!nat_default.second_tier_sqlite_lookup_active);
  assert_eq!(nat_default.recent_reactivation,RecentReactivationStatus::NotApplicableNative);
  assert_eq!(nat_default.packed_disposition,PackedManagementDisposition::UnlistOnlyNoHistoryOrRecycle);
  assert_eq!(nat_default.packed_allows_history_or_recycle(),(false,false));
  assert!(!nat_default.allows_ordinary_group_recycle());
  assert!(nat_default.account_wide_empty_trash_forbidden);

  // 2. Native-capable switchable to CS-own; CS-own protects packed versions via reference closure.
  let cs_switch=RecycleCombinationPolicy::evaluate(false,SCOPE,native_ad,Some(native_cap),Some(owned_cap),RecycleStrategy::MoveToOwnedTrash,Some(true),RecycleViewOrigin::ManagedScopedInventory,h_on,DEFAULT_RECYCLE_DELETE_DELAY_SECONDS,DEFAULT_RECENT_DELETE_WINDOW_SECONDS,true)?;
  assert_eq!(cs_switch.recycle_status.selected_strategy,Some(RecycleStrategy::MoveToOwnedTrash));
  assert_eq!(cs_switch.packed_disposition,PackedManagementDisposition::ManagedReferences{history:true,recycle:true});
  assert_eq!(cs_switch.packed_allows_history_or_recycle(),(true,true));
  let mut closure=PackedReferenceClosure{live_refs:0,history_refs:1,trash_refs:1,unknown_or_pending_refs:0,retained_generation_refs:0};
  assert!(!closure.can_gc_physical_pack(true));
  closure.history_refs=0;assert!(!closure.can_gc_physical_pack(true));
  closure.trash_refs=0;closure.unknown_or_pending_refs=1;assert!(!closure.can_gc_physical_pack(true));
  closure.unknown_or_pending_refs=0;assert!(!closure.can_gc_physical_pack(false));
  assert!(closure.can_gc_physical_pack(true));

  // 3. Non-native defaults to CS-own OFF; user can opt in.
  let non_nat_off=RecycleCombinationPolicy::evaluate(false,SCOPE,non_native_ad,None,Some(owned_cap),RecycleStrategy::ProviderDefault,None,RecycleViewOrigin::ManagedScopedInventory,h_on,4,3600,false)?;
  assert!(non_nat_off.is_non_native_default_off());
  assert!(!non_nat_off.second_tier_sqlite_lookup_active);
  let non_nat_on=RecycleCombinationPolicy::evaluate(false,SCOPE,non_native_ad,None,Some(owned_cap),RecycleStrategy::ProviderDefault,Some(true),RecycleViewOrigin::ManagedScopedInventory,h_on,4,3600,false)?;
  assert_eq!(non_nat_on.recycle_status.route,RecycleRoute::ManagedEnabled);
  assert!(non_nat_on.second_tier_sqlite_lookup_active);

  // 4. DeletedFacetOnly observation (OneDrive) cannot qualify a native recycle inventory.
  let deleted_facet=UnqualifiedNativeTrashMember{
   root_id:ROOT_ID.into(),
   chain:vec![
    NativeTrashPathSegment{object_id:ROOT_ID.into(),object_version:"v1".into(),display_name:"root".into(),directory:true,deleted_or_trashed:false,explicitly_trashed:None},
    NativeTrashPathSegment{object_id:"od-1".into(),object_version:"e1".into(),display_name:"a.txt".into(),directory:false,deleted_or_trashed:true,explicitly_trashed:None},
   ],
   first_explicit_trash_id:None,observation:NativeDeletionObservation::DeletedFacetOnly,stored_bytes:Some(10),
  };
  assert!(native_recycle_inventory(SCOPE,OWNER,1,ROOT_ID,vec![],vec![deleted_facet]).is_err());

  // 5. Account-wide emptyTrash locators strictly rejected.
  for bad in ["emptyTrash","empty_trash","/drive/v3/files/trash","native://account/trash","https://fixture.invalid/drive/v3/files/trash/"]{
   assert!(forbid_account_wide_empty_trash_locator(bad).is_err());
  }
  assert!(forbid_account_wide_empty_trash_locator("native://item/emptyTrash-example").is_ok());
  Ok(())
 }

 #[test]
 fn recycle_purge_batch_preflights_entire_selection_and_preserves_managed_user_name()->Result<()>{
  let dir=tempfile::tempdir()?;
  let mut journal=HistoryJournal::open(cloudsync_workspace_state::open(dir.path())?,SCOPE,OWNER)?;
  let mut delay=RemoteDeleteDelay::open(cloudsync_workspace_state::open(dir.path())?,SCOPE,OWNER)?;
  let ops=RecycleOperations::all(RecycleOpEvidence::Qualified);
  let owned_cap=ScopedOwnedRecycleCapabilities{scope:SCOPE,operations:ops};
  let native_cap=ScopedRecycleCapabilities{scope:SCOPE,native_presence:NativeRecyclePresence::Present,operations:ops,native_permanent_bypass:RecycleOpEvidence::Qualified};
  let ad=RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,operations:ops};
  let(h_proof,t_proof)=enroll_roots(&mut journal,&owned_cap)?;
  let historical=history_status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,NativeMoveAvailability::Advertised,SCOPE,Some(&qualified_move(SCOPE)),false,Some(2),false);
  let managed_status=cloudsync_base::remote_recycle::recycle_status_for_strategy(false,SCOPE,ad,Some(native_cap),Some(owned_cap),RecycleStrategy::MoveToOwnedTrash,Some(true),RecycleViewOrigin::ManagedScopedInventory);
  let native_status=cloudsync_base::remote_recycle::recycle_status_for_strategy(false,SCOPE,ad,Some(native_cap),Some(owned_cap),RecycleStrategy::NativeProvider,Some(true),RecycleViewOrigin::NativeScopedInventory);
  let owned_route=journal.bind_owned_trash_route(&t_proof,&owned_cap,&managed_status)?;
  let authority=journal.bind_group_owned_history(&h_proof)?;
  let cap=qualified_group(SCOPE);
  let mut id_conn=cloudsync_workspace_state::open(dir.path())?;
  ids::ensure_schema(&mut id_conn)?;
  let managed=MockTransport::new(RecycledGroupOrigin::Managed,h_proof.clone(),ad);
  let current=enroll_live_file(&mut id_conn,"emptyTrash.txt","managed-user","v1",12,[0x82;32])?;
  managed.put(&current.relative,&current.object_id,&current.object_version,12);
  let intent=PendingDeleteIntent{logical_id:current.logical_id,relative:current.relative.clone(),expected_remote_id:current.object_id.clone(),expected_remote_version:current.object_version.clone(),baseline_proof:[0x82;32]};
  delay.observe_missing(&intent,10_000,4,[0x91;32])?;
  let armed=delay.arm_due(&intent,15_000,4,[0x92;32],[0x93;32])?;
  let inv=super::flow::observe_history_inventory(&journal,&managed)?;
  recycle_current_group(&mut journal,&managed,&authority,&inv,&historical,&managed_status,Some(&owned_route),None,&cap,armed,&op_hex(9),current,||Ok(16_000),3600)?;
  let observed=observe_recycle_inventory(&journal,&managed)?;
  let preview=observed.inventory().purge_preview(&RecyclePurgeSelection::All)?;
  let location=match &observed.inventory().records()[0].receipts[0].location{
   HistoryGroupLocation::Recycled{locator,..}=>locator.clone(),_=>anyhow::bail!("managed fixture missing recycle locator")
  };
  assert!(location.ends_with("/emptyTrash.txt")&&managed.objects.borrow().contains_key(&location));
  assert_eq!(purge_recycled_groups_from_observed(&mut journal,observed,&cap,&RecyclePurgeSelection::All,&preview,true,||Ok(17_000),3600)?.len(),1);
  assert!(!managed.objects.borrow().contains_key(&location));

  let native=MockTransport::new(RecycledGroupOrigin::Native,h_proof,ad);
  let current=enroll_live_file(&mut id_conn,"native.txt","native-valid","v1",17,[0x84;32])?;
  native.put(&current.relative,&current.object_id,&current.object_version,17);
  let intent=PendingDeleteIntent{logical_id:current.logical_id,relative:current.relative.clone(),expected_remote_id:current.object_id.clone(),expected_remote_version:current.object_version.clone(),baseline_proof:[0x84;32]};
  delay.observe_missing(&intent,20_000,4,[0x94;32])?;
  let armed=delay.arm_due(&intent,25_000,4,[0x95;32],[0x96;32])?;
  let inv=super::flow::observe_history_inventory(&journal,&native)?;
  recycle_current_group(&mut journal,&native,&authority,&inv,&historical,&native_status,None,None,&cap,armed,&op_hex(10),current,||Ok(26_000),3600)?;
  let observed=observe_recycle_inventory(&journal,&native)?;
  let mut records=observed.inventory().records().to_vec();
  let mut bad=records[0].clone();bad.group_op=op_hex(255);bad.plan.logical_id=[0x53;32];
  let HistoryGroupMember::Current(member)=&mut bad.plan.members[0] else{anyhow::bail!("native fixture member missing")};
  member.logical_id=bad.plan.logical_id;member.object_id="fixture-invalid-prior".into();member.relative="other.txt".into();
  bad.receipts[0].source_id=member.object_id.clone();
  let HistoryGroupLocation::Recycled{locator,object_id,..}=&mut bad.receipts[0].location else{anyhow::bail!("native invalid fixture location missing")};
  *locator="native://account/trash".into();*object_id="fixture-invalid-trashed".into();
  records.push(bad);
  let counterfeit=RecycleGroupInventory::from_complete_observation(SCOPE,OWNER,observed.inventory().sequence(),RecycledGroupOrigin::Native,records,true)?;
  let preview=counterfeit.purge_preview(&RecyclePurgeSelection::All)?;
  let staged=ObservedRecycleInventory{inventory:counterfeit,transport:&native};
  assert!(purge_recycled_groups_from_observed(&mut journal,staged,&cap,&RecyclePurgeSelection::All,&preview,true,||Ok(27_000),3600).is_err());
  // First group is a real durable group ahead of the malformed second
  // record. It must still have its original trash receipt and object.
  assert!(native.native_trash.borrow().contains_key("native-valid"));
  let again=observe_recycle_inventory(&journal,&native)?;
  assert_eq!(again.inventory().records().len(),1);
  Ok(())
 }

 #[test]
 fn remote_recycle_debounce_sqlite_3600s_rotation_and_one_click_history_prune()->Result<()>{
  let dir=tempfile::tempdir()?;
  let mut journal=HistoryJournal::open(cloudsync_workspace_state::open(dir.path())?,SCOPE,OWNER)?;
  let mut delay=RemoteDeleteDelay::open(cloudsync_workspace_state::open(dir.path())?,SCOPE,OWNER)?;
  let q_ops=RecycleOperations::all(RecycleOpEvidence::Qualified);
  let owned_cap=ScopedOwnedRecycleCapabilities{scope:SCOPE,operations:q_ops};
  let native_cap=ScopedRecycleCapabilities{scope:SCOPE,native_presence:NativeRecyclePresence::Present,operations:q_ops,native_permanent_bypass:RecycleOpEvidence::Qualified};
  let native_ad=RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,operations:q_ops};
  let (h_proof,t_proof)=enroll_roots(&mut journal,&owned_cap)?;

  let h_on=history_status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,NativeMoveAvailability::Advertised,SCOPE,Some(&qualified_move(SCOPE)),true,Some(2),false);
  let rs_cs=cloudsync_base::remote_recycle::recycle_status_for_strategy(false,SCOPE,native_ad,Some(native_cap),Some(owned_cap),RecycleStrategy::MoveToOwnedTrash,Some(true),RecycleViewOrigin::ManagedScopedInventory);
  let rs_nat=cloudsync_base::remote_recycle::recycle_status_for_strategy(false,SCOPE,native_ad,Some(native_cap),Some(owned_cap),RecycleStrategy::NativeProvider,Some(true),RecycleViewOrigin::NativeScopedInventory);
  let owned_route=journal.bind_owned_trash_route(&t_proof,&owned_cap,&rs_cs)?;
  let recent_auth=journal.bind_recent_history_authority(&h_proof,&t_proof,&h_on,&rs_cs,&owned_cap,&qualified_react(SCOPE))?;
  let g_auth=journal.bind_group_owned_history(&h_proof)?;
  let g_cap=qualified_group(SCOPE);

  // --- Part A: Adjustable 4s fast debounce (4000ms) -> same-name reappearance treated as overwrite ---
  let logical_debounce=[0x33;32];
  let intent_fast=PendingDeleteIntent{logical_id:logical_debounce,relative:"doc.txt".into(),expected_remote_id:"obj-fast".into(),expected_remote_version:"v1".into(),baseline_proof:[0x81;32]};
  assert_eq!(evaluate_reappearance_route(&mut delay,&mut journal,&intent_fast,[0x90;32],&h_on,&rs_nat,None,9_000,3600)?,ReappearanceRoute::Hold);
  assert_eq!(delay.observe_missing(&intent_fast,10_000,DEFAULT_RECYCLE_DELETE_DELAY_SECONDS,[0x91;32])?,DelayObservation::Waiting{due_ms:14_000});
  // Reappears within 4s -> Replace/overwrite on BOTH CS-own and Native without any recycle roundtrip.
  let route_fast=evaluate_reappearance_route(&mut delay,&mut journal,&intent_fast,[0x92;32],&h_on,&rs_nat,None,12_000,DEFAULT_RECENT_DELETE_WINDOW_SECONDS)?;
  assert_eq!(route_fast,ReappearanceRoute::OverwriteSameLogical{archive_old_current:true});

  // --- Part B: Native recycle route gets ONLY first tier (4s), NEVER writes SQLite 3600s recent lookup ---
  let native_transport=MockTransport::new(RecycledGroupOrigin::Native,h_proof.clone(),native_ad);
  let mut id_conn=cloudsync_workspace_state::open(dir.path())?;
  let cur_nat=enroll_live_file(&mut id_conn,"native.txt","nat-1","v1",12,[0x82;32])?;
  let logical_nat=cur_nat.logical_id;
  native_transport.put("native.txt","nat-1","v1",12);
  let intent_nat=PendingDeleteIntent{logical_id:logical_nat,relative:"native.txt".into(),expected_remote_id:"nat-1".into(),expected_remote_version:"v1".into(),baseline_proof:[0x82;32]};
  assert_eq!(delay.observe_missing(&intent_nat,20_000,4,[0x93;32])?,DelayObservation::Waiting{due_ms:24_000});
  let armed_nat=delay.arm_due(&intent_nat,25_000,4,[0x94;32],[0x95;32])?;
  let h_inv=super::flow::observe_history_inventory(&journal,&native_transport)?;
  // Native route MUST reject recent_authority if passed.
  assert!(recycle_current_group(&mut journal,&native_transport,&g_auth,&h_inv,&h_on,&rs_nat,None,Some(&recent_auth),&g_cap,armed_nat,&op_hex(1),cur_nat.clone(),||Ok(26_000),3600).is_err());
  // Re-open fresh delay for native recycle with recent=None.
  let cur_nat2=enroll_live_file(&mut id_conn,"native2.txt","nat-2","v1",15,[0x83;32])?;
  let logical_nat2=cur_nat2.logical_id;
  native_transport.put("native2.txt","nat-2","v1",15);
  let intent_nat2=PendingDeleteIntent{logical_id:logical_nat2,relative:"native2.txt".into(),expected_remote_id:"nat-2".into(),expected_remote_version:"v1".into(),baseline_proof:[0x83;32]};
  delay.observe_missing(&intent_nat2,30_000,4,[0x96;32])?;
  let armed_nat2=delay.arm_due(&intent_nat2,35_000,4,[0x97;32],[0x98;32])?;
  let h_inv=super::flow::observe_history_inventory(&journal,&native_transport)?;
  recycle_current_group(&mut journal,&native_transport,&g_auth,&h_inv,&h_on,&rs_nat,None,None,&g_cap,armed_nat2,&op_hex(2),cur_nat2,||Ok(36_000),3600)?;
  let unqualified=cloudsync_base::remote_recycle::recycle_status_for_strategy(false,SCOPE,native_ad,None,None,RecycleStrategy::MoveToOwnedTrash,Some(true),RecycleViewOrigin::Unavailable);
  assert_eq!(evaluate_reappearance_route(&mut delay,&mut journal,&intent_nat2,[0x99;32],&h_on,&unqualified,None,37_000,3600)?,ReappearanceRoute::Hold);
  // Reappearing after confirmed native recycle MUST be NewLogicalFile (no second-tier lookup).
  assert_eq!(evaluate_reappearance_route(&mut delay,&mut journal,&intent_nat2,[0x99;32],&h_on,&rs_nat,Some(&recent_auth),37_000,3600)?,ReappearanceRoute::NewLogicalFile);
  let lookup_count:i64=id_conn.query_row("SELECT count(*) FROM remote_history_recent_lookup",[],|r|r.get(0))?;
  assert_eq!(lookup_count,0,"native recycle must write zero SQLite recent-lookup rows");

  // --- Part C: CS-own + history ON: archive, delete current+history together, 3600s SQLite lookup, expiry rotation WITHOUT deleting data group, restore together, permanent delete together ---
  let cs_transport=MockTransport::new(RecycledGroupOrigin::Managed,h_proof.clone(),native_ad);
  let cur_v1=enroll_live_file(&mut id_conn,"combo.txt","cs-1","v1",20,[0x84;32])?;
  let logical_cs=cur_v1.logical_id;
  cs_transport.put("combo.txt","cs-1","v1",20);
  // Replace once with history ON -> creates archived version for logical_cs.
  let repl_src=ReplacementSourcePlan{logical_id:logical_cs,relative:"combo.txt".into(),native_source_identity:"src-1".into(),logical_bytes:24,logical_blake3:[0x78;32],source_proof:[0x85;32]};
  let repl_out=super::flow::archive_then_replace(&mut journal,&cs_transport,&qualified_move(SCOPE),&h_on,&op_hex(3),&cur_v1,40_000,&repl_src,|_|Ok(()),|_ticket|{
   cs_transport.put("combo.txt","cs-2","v2",24);
   Ok(VerifiedReplacement{logical_id:logical_cs,logical_bytes:24,logical_blake3:[0x78;32],object:HistoryObjectReceipt{relative:"combo.txt".into(),object_id:"cs-2".into(),object_version:"v2".into(),stored_bytes:Some(24)},stored_relative:"combo.txt".into(),exact_publication_proof:[0x86;32]})
  })?;
  let proj=journal.confirmed_history_projection("combo.txt")?.unwrap();
  journal.settle_history_projected(&proj,[0x87;32])?;

  // Delete current + archived history together into CS-owned recycle bin.
  let cur_v2=CurrentFileVersion{logical_id:logical_cs,relative:"combo.txt".into(),object_id:repl_out.current.object.object_id.clone(),object_version:repl_out.current.object.object_version.clone(),stored_bytes:Some(24)};
  let intent_cs=PendingDeleteIntent{logical_id:logical_cs,relative:"combo.txt".into(),expected_remote_id:"cs-2".into(),expected_remote_version:"v2".into(),baseline_proof:[0x86;32]};
  delay.observe_missing(&intent_cs,50_000,4,[0x9a;32])?;
  let armed_cs=delay.arm_due(&intent_cs,55_000,4,[0x9b;32],[0x9c;32])?;
  let h_inv=super::flow::observe_history_inventory(&journal,&cs_transport)?;
  assert_eq!(h_inv.purge_preview()?.count,1);
  let(del_plan,_)=recycle_current_group(&mut journal,&cs_transport,&g_auth,&h_inv,&h_on,&rs_cs,Some(&owned_route),Some(&recent_auth),&g_cap,armed_cs,&op_hex(4),cur_v2,||Ok(56_000),DEFAULT_RECENT_DELETE_WINDOW_SECONDS)?;
  assert_eq!(del_plan.members.len(),2,"current + archived history must recycle together");

  // Within 3600s window -> exact owner/group SQLite lookup hits and preserves original logical ID!
  let hit=evaluate_reappearance_route(&mut delay,&mut journal,&intent_cs,[0x9d;32],&h_on,&rs_cs,Some(&recent_auth),56_000+10_000,DEFAULT_RECENT_DELETE_WINDOW_SECONDS)?;
  match hit{
   ReappearanceRoute::ReactivateCsOwnedGroup(recent)=>{
    assert_eq!(recent.logical_id,logical_cs);
    assert_eq!(recent.group_op,op_hex(4));
   }
   other=>panic!("expected ReactivateCsOwnedGroup, got {other:?}"),
  }

  // After 3600s expiry -> SQLite lookup row rotates away WITHOUT deleting the recycled data group!
  let expired=evaluate_reappearance_route(&mut delay,&mut journal,&intent_cs,[0x9e;32],&h_on,&rs_cs,Some(&recent_auth),56_000+3_600_001,DEFAULT_RECENT_DELETE_WINDOW_SECONDS)?;
  assert_eq!(expired,ReappearanceRoute::NewLogicalFile);
  let remaining_lookup:i64=id_conn.query_row("SELECT count(*) FROM remote_history_recent_lookup",[],|r|r.get(0))?;
  assert_eq!(remaining_lookup,0,"expired lookup row must be rotated out");
  // Recycled data group STILL intact (both current + history members)!
  let obs_after_rot=observe_recycle_inventory(&journal,&cs_transport)?;
  assert_eq!(obs_after_rot.inventory().records().len(),1);
  assert_eq!(obs_after_rot.inventory().records()[0].plan.members.len(),2);

  // Restore current + history group together!
  let rec=obs_after_rot.inventory().select_group(&op_hex(4))?.clone();
  let inv_digest=obs_after_rot.inventory().purge_preview(&RecyclePurgeSelection::All)?.digest;
  let rplan=rec.plan.restore_plan(GroupRestoreChoice::Original)?;
  let rpreflight=cs_transport.restore_preflight(&journal,&rec,&rplan)?;
  let restored_receipt=restore_group(&mut journal,&cs_transport,&g_cap,&op_hex(4),&inv_digest,rpreflight,GroupRestoreChoice::Original,||Ok(56_000+3_601_000),3600)?;
  assert_eq!(restored_receipt.member_count,2,"current + history must restore together");
  assert!(cs_transport.observe_original("combo.txt")?.is_some());
  assert_eq!(super::flow::observe_history_inventory(&journal,&cs_transport)?.purge_preview()?.count,1);

  // --- Part D: Toggle versioning OFF, then one-click prune-old-versions permanently deletes CS history directly (bypassing recycle) ---
  let h_off=history_status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,NativeMoveAvailability::Advertised,SCOPE,Some(&qualified_move(SCOPE)),false,Some(2),false);
  assert!(!h_off.enabled);
  let hist_inv_before_prune=super::flow::observe_history_inventory(&journal,&cs_transport)?;
  let prune_preview=hist_inv_before_prune.purge_preview()?;
  assert_eq!(prune_preview.count,1);
  let contract=HistoryPruneContract::new(false,Some(2),HistoryPruneMode::PruneAllOwnedOldVersions)?;
  let pruned=prune_old_history_versions_one_click(&mut journal,&cs_transport,&qualified_perm(SCOPE),&h_off,contract,&prune_preview,true,&[op_hex(5)])?;
  assert_eq!(pruned,1);
  assert_eq!(super::flow::observe_history_inventory(&journal,&cs_transport)?.purge_preview()?.count,0);
  // Current file untouched & recycle bin received zero pruned history items!
  assert!(cs_transport.observe_original("combo.txt")?.is_some());
  assert_eq!(observe_recycle_inventory(&journal,&cs_transport)?.inventory().records().len(),0);

  // --- Part E: Permanent delete of recycled native group succeeds per-member without emptyTrash ---
  let nat_obs=observe_recycle_inventory(&journal,&native_transport)?;
  let nat_prev=nat_obs.inventory().purge_preview(&RecyclePurgeSelection::All)?;
  assert_eq!(nat_prev.groups,1);
  let purged_nat=purge_recycled_groups_from_observed(&mut journal,nat_obs,&g_cap,&RecyclePurgeSelection::All,&nat_prev,true,||Ok(56_000+3_602_000),3600)?;
  assert_eq!(purged_nat.len(),1);
  assert_eq!(observe_recycle_inventory(&journal,&native_transport)?.inventory().records().len(),0);
  Ok(())
 }
}
