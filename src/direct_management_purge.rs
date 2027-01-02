//! Actual explicit owned recycle purge/empty. No provider-wide trash action.
use super::*;
use crate::owner_control_ipc::{PolicyEditCommand,PolicyEditWire,RecycleEditWire,RecycleOwnerInventory,RecyclePolicyInput,RecycleMutationReceipt,PolicyResult};
use crate::remote_history_journal::recycle_flow::{observe_recycle_inventory,purge_recycled_groups_from_observed};
use cloudsync_base::remote_recycle::{RecycledGroupOrigin,RecycleViewOrigin};
impl Direct{
 pub(crate) fn service_direct_purge_owner(&self,command:&PolicyEditCommand)->PolicyResult{
  if command.validate_wire().is_err(){return PolicyResult::HeldBeforeAttempt}
  let(preview,origin)=match &command.edit{
   PolicyEditWire::Recycle{request:RecycleEditWire::PreviewPermanentDelete{origin,..}|RecycleEditWire::PreviewEmpty{origin}}=>(true,*origin),
   PolicyEditWire::Recycle{request:RecycleEditWire::PermanentDelete{origin,confirm_irreversible:true,..}|RecycleEditWire::Empty{origin,confirm_irreversible:true,..}}=>(false,*origin),
   _=>return PolicyResult::HeldBeforeAttempt,
  };
  if origin!=RecycledGroupOrigin::Managed{return PolicyResult::HeldBeforeAttempt}
  // A readonly preview must not create a Local lock file, claim a remote
  // writer lock or open recoverable writer SQLite state. The actual
  // noncreating readonly owner snapshot path is not yet connected here.
  // Confirmed mutation below retains exactly its existing owner/lock gate.
  if preview{return PolicyResult::HeldBeforeAttempt}
  let Ok(writer)=self.store.lock(".cloudsync-direct/write.lock")else{return PolicyResult::HeldBeforeAttempt};
  let result=(||->Result<PolicyResult>{
   // Same current actual owner boundary as restore; read-only preview does
   // not provision a root, recover pending mutations or write a journal row.
   let mut pass=self.prepare_management_command(&writer)?.context("actual active management owner absent")?;
   let root=pass.active.trash_root().context("actual active CS owned trash absent")?;
   let(owned_cap,group_cap)=pass.active.managed_recycle()?;let group_cap=*group_cap;
   let owned=pass.journal.require_owned_trash_root(root)?;
   let adapter=LocalOwnedRecycleAdapter::open(&self.store,&pass.journal,&owned,pass.ready.roots().history())?;
   let observed=observe_recycle_inventory(&pass.journal,&adapter)?;
   let scope=pass.active.scope();let owner=pass.active.owner();
   let current=RecyclePolicyInput{recycle_enabled:pass.policy.recycle_enabled(),recycle_strategy:pass.policy.recycle_strategy(),
     recycle_retention:pass.policy.recycle_retention(),recycle_delete_delay_seconds:pass.policy.recycle_delete_delay_seconds()};
   let envelope=RecycleOwnerInventory::from_actual_owner(scope,owner,pass.revisions,RecycledGroupOrigin::Managed,current,self.store.recycle_advertisement(),None,Some(owned_cap),RecycleViewOrigin::ManagedScopedInventory,observed.inventory())?;
   if preview{return Ok(PolicyResult::RecycleObserved{snapshot:serde_json::to_value(envelope.preview_purge(command)?)?})}
   let(selection,confirmed)=envelope.confirmed_purge_plan(command)?;
   let expected_groups=confirmed.groups;let expected_members=confirmed.members;drop(envelope);
   writer.verify()?;self.w.verify()?;
   // Exact fresh selected inventory, explicit irreversible confirmation,
   // one durable terminal receipt per group. No provider-wide empty call.
   let completed=purge_recycled_groups_from_observed(&mut pass.journal,observed,&group_cap,&selection,&confirmed,true,now_ms,pass.policy.history_recent_delete_seconds());
   Ok(match completed{
    Ok(receipts)=>match RecycleMutationReceipt::from_settled(command,scope,owner,expected_groups,expected_members,receipts){
     Ok(receipt)=>PolicyResult::RecycleApplied{receipt},Err(_)=>PolicyResult::UnknownAfterAttempt},
    Err(_)=>PolicyResult::UnknownAfterAttempt
   })
  })().unwrap_or(PolicyResult::HeldBeforeAttempt);
  if writer.release().is_ok(){result}else{PolicyResult::UnknownAfterAttempt}
 }
}

impl Direct{
 pub(crate) fn service_direct_history_purge_owner(&self,command:&PolicyEditCommand)->PolicyResult{
  use crate::owner_control_ipc::{HistoryEditWire,HistoryPurgeOwnerPreview,HistoryPurgeOwnerReceipt};
  use crate::remote_history_journal::flow::{observe_history_inventory,apply_history_purge_from_observed};
  if command.validate_wire().is_err(){return PolicyResult::HeldBeforeAttempt}
  let list=matches!(&command.edit,PolicyEditWire::History{request:HistoryEditWire::ListVersions{..}|HistoryEditWire::PreviewVersion{..}});
  let preview=match &command.edit{
   PolicyEditWire::History{request:HistoryEditWire::ListVersions{..}|HistoryEditWire::PreviewVersion{..}|HistoryEditWire::PreviewPurge}=>true,
   PolicyEditWire::History{request:HistoryEditWire::Purge{confirm_irreversible:true,..}}=>false,
   _=>return PolicyResult::HeldBeforeAttempt,
  };
  // Ordinary history pages and purge preview are read-only. The actual
  // existing owner supplies a borrowed SQLite READONLY snapshot (no recovery
  // or creation) and native root proof; never take the destination writer.
  if preview{
   return self.with_management_read_snapshot(command,|ctx,view|{
    let root=ctx.active.history_root().context("actual readonly active history root absent")?;
    let route=ctx.active.history.as_ref().context("actual readonly history route absent")?;
    let(_,permanent)=route.history()?;permanent.require_scope(ctx.active.scope())?;
    let scope=ctx.active.scope();let owner=ctx.active.owner();
    let transport=LocalHistoryTransport::open_readonly(&self.store,view,root,scope,owner)?;
    let inventory=crate::remote_history_journal::flow::observe_history_inventory_readonly(view,&transport)?;
    if list{
     let mut snapshot=crate::owner_control_ipc::observe_owned_history_versions(command,scope,owner,&inventory)?;
     let subject=crate::owner_control_ipc::ordinary_history_metadata_subject(scope,owner,root,route.stamp())?;
     crate::owner_control_ipc::decorate_ordinary_history_metadata(&mut snapshot,&subject)?;
     return Ok(PolicyResult::HistoryObserved{snapshot})
    }
    let status=ctx.history_status(&self.store);
    let envelope=HistoryPurgeOwnerPreview::from_actual_owner(command,scope,owner,&status,&inventory)?;
    Ok(PolicyResult::HistoryObserved{snapshot:serde_json::to_value(&envelope)?})
   }).unwrap_or(PolicyResult::HeldBeforeAttempt)
  }
  let Ok(writer)=self.store.lock(".cloudsync-direct/write.lock")else{return PolicyResult::HeldBeforeAttempt};
  let result=(||->Result<PolicyResult>{
   let mut pass=self.prepare_management_command(&writer)?.context("actual active management owner absent")?;
   ensure!(pass.revisions==(command.expected_control_generation,command.expected_revision,command.expected_split_revision),"actual history owner generation changed");
   let root=pass.active.history_root().context("actual active CS owned history absent")?;
   let(_,permanent)=pass.active.history()?;let permanent=*permanent;
   let scope=pass.active.scope();let owner=pass.active.owner();
   let transport=LocalHistoryTransport::open(&self.store,&pass.journal,root,scope,owner)?;
   let inventory=observe_history_inventory(&pass.journal,&transport)?;
   let status=pass.history_status(&self.store);
   let envelope=HistoryPurgeOwnerPreview::from_actual_owner(command,scope,owner,&status,&inventory)?;
   // Exact confirmed complete owned archive inventory only, not current
   // objects or recycled groups. Existing common executor owns all dispatch.
   let operations:Vec<String>=(0..envelope.deletion_preview.count).map(|_|uuid::Uuid::new_v4().simple().to_string()).collect();
   writer.verify()?;self.w.verify()?;
   let completed=apply_history_purge_from_observed(&mut pass.journal,&transport,&permanent,&inventory,&envelope.deletion_preview,true,&operations);
   Ok(match completed{
    Ok(receipts)=>match HistoryPurgeOwnerReceipt::from_settled(command,scope,owner,&envelope,receipts){
      Ok(receipt)=>PolicyResult::HistoryPurged{receipt},Err(_)=>PolicyResult::UnknownAfterAttempt},
    Err(_)=>PolicyResult::UnknownAfterAttempt
   })
  })().unwrap_or(PolicyResult::HeldBeforeAttempt);
  if writer.release().is_ok(){result}else{PolicyResult::UnknownAfterAttempt}
 }
}
