 //! Actual Direct owner local restore projection. Shared journal/transport
 //! retains all group and local phase evidence; only Existing Direct index
 //! projection and Store primitive adaptation are here.
 use super::*;
 use cloudsync_engine::remote_history_journal::restore_projection::{ConfirmedRestoreProjection,LocalRestorePlan};
 use cloudsync_engine::remote_history_journal::restore_projection::local::{prepare_local_restore_plan,hydrate_confirmed_local_restore};
 use cloudsync_engine::remote_history_transport::HistoryObjectReceipt;
 use cloudsync_engine::remote_history_logical_identity::StoredMember;

 impl DirectManagementPass{
  /// Called only by the actual owner under current selection/rules, before
  /// remote restore arm. Local target must be absent under held exact parent;
  /// user chooses logical name only. Native candidate selection is optional
  /// and cannot supply remote authority.
  pub(super) fn prepare_direct_local_restore(&self,direct:&Direct,writer:&crate::remote_store::StorageLock,
   record:&cloudsync_base::remote_recycle::RecycledGroupRecord,target:&cloudsync_base::remote_history::HistoryGroupRestorePlan)->Result<LocalRestorePlan>{
   writer.verify()?;direct.prepare_direct_local_restore_readonly(&self.journal.read_view(),record,target)
  }
  /// After true remote group settlement (or crash), use the one common local
  /// final stage and existing index writer. No normal upload replay.
  pub(super) fn project_direct_restore(&mut self,direct:&Direct,writer:&crate::remote_store::StorageLock,ticket:ConfirmedRestoreProjection)->Result<cloudsync_engine::remote_history_journal::restore_projection::SettledLocalRestoreProjection>{
   writer.verify()?;direct.w.require_exclusive_owner()?;direct.w.verify()?;
   ensure!(direct.store.direct_owner_marker_matches(OWNER,&direct.owner)?,"restore actual Direct owner differs");
   let p=ticket.plan().relative.clone();
   ensure!(!direct.read_rules()?.excludes(&p)&&!direct.protected_missing(&p)?&&direct.load_oneway_transform(&p)?.is_none(),"restored logical target excluded/protected/transformed");
   if ticket.phase()<6{ensure!(direct.management_baseline(&p)?.is_none(),"pending local restore target index occupied before materialization"); }
   let expected=cloudsync_base::ordinary_file::Identity{size:ticket.plan().bytes,digest: ::hex::encode(ticket.plan().blake3)};
   let StoredMember::Ordinary{stored_relative,object_id,object_version,stored_bytes}=&ticket.current().member.stored else{anyhow::bail!("restored packed member requires catalog")};
   ensure!(Direct::remote_file_path(&p)?==*stored_relative&&*stored_bytes==expected.size,"actual restored encoded current locator differs");
   let stored=stored_relative.clone();
   let committed=HistoryObjectReceipt{relative:p.clone(),object_id:object_id.clone(),object_version:object_version.clone(),stored_bytes:Some(*stored_bytes)};
   let Store::Local(remote)=&direct.store else{anyhow::bail!("actual local restore Store unqualified")};
   // Do not scan or submit a virtual OS Recycle Bin MoveItem while its
   // native move-only/no-copy contract is unqualified. Exact prior native
   // receipts are retained for future qualification, not mutation authority.
   // A previously armed native actor can never fall through to hydration.
   if ticket.phase()==1{
    match cloudsync_engine::os_recycle_lookup::strict_os_recycle_move_qualification(){
     cloudsync_engine::os_recycle_lookup::StrictOsRecycleMoveQualification::UnqualifiedNoMoveOnlyContract=>{},
    }
   }else{ensure!(ticket.actor()==Some("hydrate")&&matches!(ticket.phase(),3|4|5|6),"local restore actor/phase previously unresolved; no hydration fallback")}
   let lease=crate::remote_store::DirectPublishedLease::open_committed_history(remote,&p,&stored,&expected,&committed)?;
   // A new hydration streams to the actual one final stage. Existing exact
   // stage/target recovery instead independently reads the remote digest into
   // a bounded sink. Never materialize another remote/local payload file.
   if ticket.phase()!=1{
    lease.stream_committed_history(remote,&p,&stored,&expected,&committed,&mut std::io::sink())?;
   }
   let(ticket,local)=hydrate_confirmed_local_restore(&direct.w,&mut self.journal,ticket,
    |out|lease.stream_committed_history(remote,&p,&stored,&expected,&committed,out))?;
   let entry=&local.receipt().entry;let stamp=lease.baseline_stamp(&expected)?;
   local.verify()?;
   ensure!(lease.verify_history_publication_receipt(remote,&p,&stored,&expected)?==committed,"restored remote current generation changed");
   if let Some((old,actual_stamp,pin))=direct.management_baseline(&p)?{
    ensure!(old.same(entry)&&old.modified==entry.modified&&actual_stamp==stamp&&pin==committed.object_id&&direct.load_oneway_transform(&p)?.is_none(),"restored index already contains foreign/stale baseline");
   }else{
    // The existing writer projects only the positively restored remote
    // identity, while both local and remote actual native files are pinned.
    direct.commit_publication_with_activity(&p,entry,&Entry::default(),stamp.clone(),None,Some(lease),None,None,None,None,"download")?;
   }
   local.verify()?;
   let(actual,actual_stamp,pin)=direct.management_baseline(&p)?.context("restored index readback absent")?;
   ensure!(actual.same(entry)&&actual.modified==entry.modified&&actual_stamp==stamp&&pin==committed.object_id,"actual local restore index projection differs");
   let settled=self.journal.settle_local_restore_projection(&ticket,proof(("CS/direct-local-restore-index-v1",direct.db.epoch()?,&p,ticket.terminal(),local.receipt(),&actual,&actual_stamp,&pin))?)?;
   if let Ok(observed)=now_ms(){let _=self.journal.record_local_positive_restore(ticket.current(),&local,observed);}

   self.recovered=true;
   Ok(settled)
  }
  pub(super) fn recover_local_restore_projections(&mut self,direct:&Direct,writer:&crate::remote_store::StorageLock)->Result<()>{
   for p in self.journal.pending_local_restore_paths(256)?{
    direct.invalidate_owner_browse_cache();
    let ticket=self.journal.confirmed_local_restore(&p)?.context("local restore projection absent")?;
    self.project_direct_restore(direct,writer,ticket)?;
   }
   Ok(())
  }
 }
impl Direct{
 fn prepare_direct_local_restore_readonly(&self,view:&cloudsync_engine::remote_history_journal::HistoryReadView<'_>,
   record:&cloudsync_base::remote_recycle::RecycledGroupRecord,target:&cloudsync_base::remote_history::HistoryGroupRestorePlan)->Result<LocalRestorePlan>{
   self.w.require_exclusive_owner()?;self.w.verify()?;
   ensure!(self.mode==DirectMode::OneWay&&self.s3_processor_route.is_none()&&self.store.direct_owner_marker_matches(OWNER,&self.owner)?,"local restore actual Direct owner differs");
   let relative=target.target_relatives.last().context("restore current logical destination absent")?;
   ensure!(!self.read_rules()?.excludes(relative)&&!self.protected_missing(relative)?&&self.management_baseline(relative)?.is_none()&&self.load_oneway_transform(relative)?.is_none()&&self.transforms.as_ref().map(|t|t.codec_tag_for_path(relative)).transpose()?.is_none_or(|v|v=="plain"),"local restore destination already indexed or transformed");
   let prior=view.restore_prior_member(record)?;
   ensure!(record.plan.restore_plan(target.choice.clone())?==*target,"local restore target plan differs");
   prepare_local_restore_plan(&self.w,&prior,&record.group_op,relative)
  }
 // Common existing scoped inventory for readonly List/Group/Purge preview.
 // No mutation-capable callback or borrowed snapshot survives this request.
 pub(super) fn with_recycle_read_inventory<T>(&self,command:&cloudsync_engine::owner_control_ipc::PolicyEditCommand,
  callback:impl FnOnce(&cloudsync_engine::owner_control_ipc::RecycleOwnerInventory<'_>,&LocalOwnedRecycleAdapter,&cloudsync_engine::remote_history_journal::HistoryReadView<'_>)->Result<T>)->Result<T>{
  use cloudsync_engine::owner_control_ipc::{RecycleOwnerInventory,RecyclePolicyInput};
  use cloudsync_base::remote_recycle::{RecycledGroupOrigin,RecycleViewOrigin};
  self.with_management_read_snapshot(command,|ctx,view|{
   let root=ctx.active.trash_root().context("actual active owned trash absent")?;
   let(owned_cap,_)=ctx.active.managed_recycle()?;
   let owned=view.require_owned_trash_root(root)?;
   let adapter=LocalOwnedRecycleAdapter::open_readonly(&self.store,view,&owned,ctx.ready.roots().history())?;
   let inventory=adapter.census_readonly(view)?;
   let current=RecyclePolicyInput{recycle_enabled:ctx.policy.recycle_enabled(),recycle_strategy:ctx.policy.recycle_strategy(),
    recycle_retention:ctx.policy.recycle_retention(),recycle_delete_delay_seconds:ctx.policy.recycle_delete_delay_seconds()};
   let envelope=RecycleOwnerInventory::from_actual_owner(ctx.active.scope(),ctx.active.owner(),ctx.revisions,RecycledGroupOrigin::Managed,current,
    self.store.recycle_advertisement(),None,Some(owned_cap),RecycleViewOrigin::ManagedScopedInventory,&inventory)?;
   callback(&envelope,&adapter,view)
  })
 }
 pub(crate) fn service_direct_restore_owner(&self,command:&cloudsync_engine::owner_control_ipc::PolicyEditCommand)->cloudsync_engine::owner_control_ipc::PolicyResult{
  use cloudsync_engine::owner_control_ipc::{PolicyResult,PolicyEditWire,RecycleEditWire,RecycleOwnerInventory,RecyclePolicyInput,RecycleMutationReceipt};
  use cloudsync_engine::remote_history_journal::recycle_flow::{observe_recycle_inventory,restore_group_from_observed_with_local_projection};
  use cloudsync_base::remote_recycle::{RecycledGroupOrigin,RecycleViewOrigin};
  if command.validate_wire().is_err(){return PolicyResult::HeldBeforeAttempt}
  if matches!(&command.edit,PolicyEditWire::Recycle{request:RecycleEditWire::List{origin:RecycledGroupOrigin::Managed,..}|RecycleEditWire::PreviewGroup{origin:RecycledGroupOrigin::Managed,..}|RecycleEditWire::PreviewRestore{origin:RecycledGroupOrigin::Managed,..}}){
   return self.with_recycle_read_inventory(command,|envelope,adapter,view|
    envelope.observe_command(command,|record,plan|{
     let local=self.prepare_direct_local_restore_readonly(view,record,plan)?;
     let remote=adapter.restore_preparation_readonly(view,record,plan)?.preview;
     cloudsync_engine::remote_history_journal::recycle_flow::local_and_remote_restore_preflight(remote,Some(&local))
    }))
    .unwrap_or(PolicyResult::HeldBeforeAttempt)
  }
  // Ordinary Direct has only the Managed restore route below. Reject
  // unsupported operations/origins before locking or preparing that owner.
  if !matches!(&command.edit,PolicyEditWire::Recycle{request:RecycleEditWire::Restore{origin:RecycledGroupOrigin::Managed,..}}){
   return PolicyResult::HeldBeforeAttempt
  }
  let Ok(writer)=self.store.lock(".cloudsync-direct/write.lock") else{return PolicyResult::HeldBeforeAttempt};
  // Preview/observation must not finish any prior operation, provision
  // schema or create directories. Same serialized owner as the ordinary pass.
  let result=(||->Result<PolicyResult>{
   let mut pass=self.prepare_management_command(&writer)?.context("no actual active ownership")?;
   let root=pass.active.trash_root().context("actual active owned trash absent")?;
   let(owned_cap,group_cap)=pass.active.managed_recycle()?;let group_cap=*group_cap;
   let owned=pass.journal.require_owned_trash_root(root)?;
   let adapter=LocalOwnedRecycleAdapter::open(&self.store,&pass.journal,&owned,pass.ready.roots().history())?;
   let observed=observe_recycle_inventory(&pass.journal,&adapter)?;
   let scope=pass.active.scope();let owner=pass.active.owner();
   let current=RecyclePolicyInput{recycle_enabled:pass.policy.recycle_enabled(),recycle_strategy:pass.policy.recycle_strategy(),
    recycle_retention:pass.policy.recycle_retention(),recycle_delete_delay_seconds:pass.policy.recycle_delete_delay_seconds()};
   let envelope=RecycleOwnerInventory::from_actual_owner(scope,owner,pass.revisions,RecycledGroupOrigin::Managed,current,self.store.recycle_advertisement(),None,
    Some(owned_cap),RecycleViewOrigin::ManagedScopedInventory,observed.inventory())?;
   let(record,plan,expected)=envelope.confirmed_restore_intent(command)?;
   let inventory_digest=envelope.inventory_digest().to_owned();drop(envelope);
   // Independently re-observe actual local target and remote preflight once
   // before arm. UI's echoed combined digest is a confirmation, not authority.
   let local=pass.prepare_direct_local_restore(self,&writer,&record,&plan)?;
   let relative=local.relative.clone();let op=record.group_op.clone();let members=record.plan.members.len();
   let window=pass.policy.history_recent_delete_seconds();
   let remote=restore_group_from_observed_with_local_projection(&mut pass.journal,observed,&group_cap,&op,&inventory_digest,expected,
    plan.choice,now_ms,window,Some(local));
   let remote=match remote{Ok(receipt)=>receipt,Err(_)=>{
    // An actual durable local subintent is inserted in the same transaction
    // as remote group arm. Positive absence means no irreversible dispatch.
    return Ok(match pass.journal.local_restore_intent_exists(&op){
     Ok(false) if pass.delay.require_runtime_management_settled().is_ok()=>PolicyResult::HeldBeforeAttempt,
     _=>PolicyResult::UnknownAfterAttempt
    })
   }};
   let result=(||->Result<PolicyResult>{
    let ticket=pass.journal.confirmed_local_restore(&relative)?.context("actual local restore projection absent")?;
    let local=pass.project_direct_restore(self,&writer,ticket)?;
    ensure!(pass.journal.confirmed_local_restore(&relative)?.is_none(),"restored local/index projection remains pending");
    let mut receipt=RecycleMutationReceipt::from_settled(command,scope,owner,1,members,vec![remote.clone()])?;
    receipt.proof_digest=local.bind_owner_receipt(&remote,&receipt.proof_digest)?;
    Ok(PolicyResult::RecycleApplied{receipt})
   })();
   Ok(result.unwrap_or(PolicyResult::UnknownAfterAttempt))
  })().unwrap_or(PolicyResult::HeldBeforeAttempt);
  if writer.release().is_ok(){result}else{PolicyResult::UnknownAfterAttempt}
 }
}
