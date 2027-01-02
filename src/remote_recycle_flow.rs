//! Shared logical group lifecycle; only the actual primitive adapter differs.
//! No dispatch decision, retention, per-member journal or strategy fallback
//! lives in a storage driver. Generic static interface, no runtime vtable.
use super::*;
use crate::remote_history_transport::HistoryObjectReceipt;
use crate::remote_recycle_transport::{GroupMutationTransport,RecycleTransport};
use crate::remote_history_transport::HistoryTransport;
use cloudsync_base::remote_history::{CurrentFileVersion,HistoryInventory,HistoryStatus,HistoryDeleteGroup,HistoryGroupAction,GroupDeleteKind,GroupRestoreChoice,QualifiedHistoryGroup,QualifiedHistoryReactivation,RecentDeleteDecision,ReactivateHistoryPlan};
use cloudsync_base::remote_recycle::{RecycleStatus,RecycleRoute,RecycleStrategy,RecycledGroupOrigin,RecycleGroupInventory,RecyclePurgeSelection,RecyclePurgePreview,RecycleOpEvidence,SettledGroupActionReceipt};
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
 match recycle_status.selected_strategy{
  Some(RecycleStrategy::NativeProvider)=>ensure!(recycle_status.route==RecycleRoute::NativeRequired&&transport.origin()==RecycledGroupOrigin::Native&&owned_route.is_none()&&recent.is_none(),"native selected cannot use owned fallback or recent lookup"),
  Some(RecycleStrategy::MoveToOwnedTrash)=>{ensure!(recycle_status.route==RecycleRoute::ManagedEnabled&&transport.origin()==RecycledGroupOrigin::Managed&&owned_route.is_some(),"CS owned route unqualified");
   // Second-layer behavior must be actually available before claiming the
   // enabled combined route. Otherwise HOLD, do not silently downgrade.
   ensure!(history_status.enabled==recent.is_some(),"combined owned history reactivation qualification differs");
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
 let records=inventory.confirmed_purge(selection,preview,irreversible_confirmed)?;let mut receipts=Vec::new();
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
