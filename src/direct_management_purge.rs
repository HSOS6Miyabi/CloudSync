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
