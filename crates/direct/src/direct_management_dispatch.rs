 //! Actual one-way Direct ordinary-file operation adapters. Only the existing
 //! owner writer pass can call these after positive runtime admission; no
 //! policy selection, native capability inference or fallback.
 use super::*;
 #[path="direct_management_new_publication.rs"] mod new_publication;
 use cloudsync_engine::remote_history_journal::{HistoryJournal,GroupHistoryAuthority,OwnedTrashRoute};
 use cloudsync_engine::remote_history_journal::flow::{archive_then_replace_held,ReplacementSourcePlan,VerifiedReplacement};
 use cloudsync_engine::remote_history_journal::recycle_flow::recycle_current_group;
 use cloudsync_engine::remote_history_transport::local::{BoundOrdinaryCurrent,LocalHistoryTransport,LocalOwnedRecycleAdapter};
 use cloudsync_engine::remote_delete_delay::{PendingDeleteIntent,RemoteDeleteDelay,DelayObservation,Reappeared};
 use cloudsync_base::remote_history::{QualifiedHistoryMove,HistoryStatus,HistoryInventory,QualifiedHistoryGroup,GroupDeleteKind};
 use cloudsync_base::remote_recycle::RecycleStatus;

 pub(super) enum ManagedSingleOutcome{Projected,WaitingUntil(u64),SourceRescan}
 fn proof<T:serde::Serialize>(what:T)->Result<[u8;32]>{Ok(*blake3::hash(&serde_json::to_vec(&what)?).as_bytes())}
 fn now_ms()->Result<u64>{Ok(u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?)}
 impl Direct{
  fn check_ordinary_management_writer(&self,writer:&crate::remote_store::StorageLock,p:&str,old:&Entry)->Result<&Path>{
   self.w.require_exclusive_owner()?;self.w.verify()?;writer.verify()?;
   ensure!(self.mode==DirectMode::OneWay&&self.s3_processor_route.is_none()&&old.kind=="file"&&old.valid()
    &&self.load_oneway_transform(p)?.is_none(),"Direct management only existing ordinary single stored leaf");
   let Store::Local(root)=&self.store else{anyhow::bail!("actual Direct ordinary Local management unavailable")};
   ensure!(self.transforms.as_ref().map(|t|t.codec_tag_for_path(p)).transpose()?.is_none_or(|v|v=="plain"),"transformed current route unqualified");
   ensure!(self.store.direct_owner_marker_matches(OWNER,&self.owner)?,"actual management writer owner marker differs");
   Ok(root)
  }
  fn observe_actual_missing(&self,p:&str)->Result<Option<[u8;32]>>{
   let Some((path,parents))=crate::remote_store::direct_local_path_lease(&self.w.root,p)? else{anyhow::bail!("missing parent/subtree is not a single-file deletion")};
   let parent=cloudsync_base::model::ordinary_directory_full_identity_handle(parents.last().context("actual local parent absent")?)?;
   let root=cloudsync_base::model::ordinary_directory_full_identity(&self.w.root)?;
   match path.symlink_metadata(){
    Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(Some(proof(("CS/direct-single-local-absence/v1",&root,&parent,p))?)),
    Ok(_)=>Ok(None),Err(e)=>Err(e.into())
   }
  }
  /// Actual existing writer pass replacement. Admission must provide the
  /// already verified active root/capability and exact durable bound member;
  /// no constructor in this adapter may mint them from requested policy.
  pub(super) fn dispatch_history_existing_ordinary(&self,writer:&crate::remote_store::StorageLock,
   journal:&mut HistoryJournal,delay:&mut RemoteDeleteDelay,transport:LocalHistoryTransport,
   current:BoundOrdinaryCurrent,qualification:&QualifiedHistoryMove,status:&HistoryStatus,
   p:&str,e:&Entry,old:&Entry,now:u64,gap:Option<&mut ApplyGap>)->Result<ManagedSingleOutcome>{
   let root=self.check_ordinary_management_writer(writer,p,old)?;
   ensure!(e.kind=="file"&&e.valid()&&!old.same(e),"not an ordinary replacement");
   let local=self.w.path(p)?;let meta=local.symlink_metadata()?;
   use std::os::windows::fs::MetadataExt;
   ensure!(meta.is_file()&&meta.file_attributes()&0x400==0,"ordinary management source cannot follow links/placeholders");
   let src=self.source_for_upload(p,e,true)?;
   ensure!(src._generated.is_none()&&src.wire.is_none(),"ordinary management source unexpectedly transformed");
   let old_current=current.current();
   ensure!(old_current.relative==p,"management bound logical path differs");
   let baseline=journal.require_current_ordinary_member(&old_current)?;
   let baseline_proof=baseline.member.committed_membership_proof;
   let delete_intent=PendingDeleteIntent{logical_id:old_current.logical_id,relative:p.into(),expected_remote_id:old_current.object_id.clone(),expected_remote_version:old_current.object_version.clone(),baseline_proof};
   let source_generation=src.held.generation_fingerprint()?;
   let logical_blake3:[u8;32]=::hex::decode(&e.hash)?.try_into().map_err(|_|anyhow::anyhow!("actual source digest extent"))?;
   let present=proof(("CS/direct-single-local-reappearance/v1",p,&source_generation,e.size,logical_blake3))?;
   match delay.observe_reappeared(&delete_intent,present)?{
    Reappeared::NoPending|Reappeared::CancelledBeforeDispatchReplaceSameLogical=>{},
    _=>anyhow::bail!("prior deletion armed/confirmed; ordinary replacement must HOLD"),
   }
   let source=ReplacementSourcePlan{logical_id:old_current.logical_id,relative:p.into(),native_source_identity:source_generation.clone(),logical_bytes:e.size,logical_blake3,source_proof:present};
   let stored=Self::remote_file_path(p)?;
   let op=uuid::Uuid::new_v4().simple().to_string();
   let expected=cloudsync_base::ordinary_file::Identity{size:e.size,digest:e.hash.clone()};
   let transport=transport.with_current(current)?;
   self.invalidate_owner_browse_cache();
   // Root/parent creation uses shared owned create-only ledger before arm.
   let archive=cloudsync_base::remote_history::archive_path(p,now)?;
   let tail=archive.strip_prefix(".cloudsync-history/").context("archive path scope")?;
   let mut prefix=String::new();
   if let Some((parent,_))=tail.rsplit_once('/'){
    for part in parent.split('/'){
     if !prefix.is_empty(){prefix.push('/')}prefix.push_str(part);
     if let Some(id)=transport.observe_fresh_directory(journal,&prefix)?{
      let root_proof=cloudsync_engine::remote_history_transport::HistoryTransport::root(&transport);
      journal.reserve_directory(root_proof,&prefix,&id)?;
      let ticket=journal.arm_directory_create(root_proof,&prefix,&id)?;
      let created=transport.create_owned_directory(journal,&ticket)?;
      journal.verify_created_directory(root_proof,ticket,&created)?;
     }
    }
   }
   self.mutated_in_pass.store(true,Ordering::Relaxed);
   let positive_clock=std::cell::Cell::new(None);
   let(flow,lease)=archive_then_replace_held(journal,&transport,qualification,status,&op,&old_current,now,&source,
    |plan|{writer.verify()?;self.w.verify()?;src.held.verify_unchanged()?;ensure!(src.held.generation_fingerprint()?==plan.native_source_identity,"replacement source generation changed");positive_clock.set(now_ms().ok());Ok(())},
    |ticket|{
     ensure!(ticket.op()==op&&ticket.source()==&source,"replacement armed source differs");
     let dispatch=crate::remote_store::DirectDispatch::default();
     let held=self.store.direct_publish_local_new_checked(&stored,&src.held,&expected,&dispatch)?.context("qualified no-clobber Direct publisher unavailable")?;
     let (held,object)=held.history_publication_receipt(root,p,&stored,&expected)?;
     let exact_publication_proof=proof(("CS/direct-held-history-publication/v1",ticket.scope(),ticket.owner(),ticket.op(),&stored,&object,logical_blake3))?;
     Ok((VerifiedReplacement{logical_id:source.logical_id,logical_bytes:e.size,logical_blake3,object,stored_relative:stored.clone(),exact_publication_proof},held))
    },
    |held,_|held.verify_history_publication_receipt(root,p,&stored,&expected))?;
   let stamp=lease.baseline_stamp(&expected)?;
   self.commit_publication(p,e,old,stamp.clone(),None,Some(lease),None,None,None,gap)?;
   let projected=journal.confirmed_history_projection(p)?.context("actual settled history projection absent")?;
   ensure!(serde_json::to_vec(projected.publication())?==serde_json::to_vec(&flow.current)?,"actual history publication projection differs");
   let(actual_entry,actual_stamp,pin)=self.management_baseline(p)?.context("actual projected current index absent")?;
   ensure!(actual_entry.same(e)&&actual_stamp==stamp&&pin==flow.current.object.object_id,"actual current index projection differs");
   journal.settle_history_projected(&projected,proof(("CS/direct-history-index-projection/v1",self.db.epoch()?,p,&flow.current.object,&stamp,&pin))?)?;
   if !flow.needs_source_rescan{
    if let Some(observed)=positive_clock.get(){
     // Optional OS reuse evidence; failure must not alter a true settled upload.
     let _=journal.record_local_positive_upload(projected.current(),&src.held,&source_generation,observed);
    }
   }
   Ok(if flow.needs_source_rescan{ManagedSingleOutcome::SourceRescan}else{ManagedSingleOutcome::Projected})
  }
  /// Actual single missing ordinary file route; no directory/type conversion,
  /// native recycle fallback, unqualified permanent delete or packed refs.
  pub(super) fn dispatch_recycle_missing_ordinary(&self,writer:&crate::remote_store::StorageLock,
   journal:&mut HistoryJournal,delay:&mut RemoteDeleteDelay,adapter:LocalOwnedRecycleAdapter,
   current:BoundOrdinaryCurrent,authority:&GroupHistoryAuthority,inventory:&HistoryInventory,
   hstatus:&HistoryStatus,rstatus:&RecycleStatus,route:&OwnedTrashRoute,cap:&QualifiedHistoryGroup,recent:Option<&cloudsync_engine::remote_history_journal::RecentHistoryAuthority>,
   p:&str,old:&Entry,delay_seconds:u32,recent_window_seconds:u32,gap:Option<&mut ApplyGap>)->Result<ManagedSingleOutcome>{
   self.check_ordinary_management_writer(writer,p,old)?;
   ensure!(self.delete_remote&&hstatus.enabled==recent.is_some(),"combined reactivation or deletion propagation not qualified");
   let v=current.current();ensure!(v.relative==p,"recycle bound logical path differs");
   let identity=journal.require_current_ordinary_member(&v)?;
   let intent=PendingDeleteIntent{logical_id:v.logical_id,relative:p.into(),expected_remote_id:v.object_id.clone(),expected_remote_version:v.object_version.clone(),baseline_proof:identity.member.committed_membership_proof};
   let first=self.observe_actual_missing(p)?.context("local file reappeared before deletion delay")?;
   current.recheck(&self.store)?;let now=now_ms()?;
   match delay.observe_missing(&intent,now,delay_seconds,first)?{
    DelayObservation::Waiting{due_ms}=>return Ok(ManagedSingleOutcome::WaitingUntil(due_ms)),
    DelayObservation::DueNeedsLiveRecheck=>{},
    _=>anyhow::bail!("prior delayed deletion unresolved or projection pending"),
   }
   let op=uuid::Uuid::new_v4().simple().to_string();
   let plan=inventory.plan_current_delete_group(v.clone(),GroupDeleteKind::Recycle)?;
   let adapter=adapter.with_current(current.clone())?;
   self.invalidate_owner_browse_cache();
   adapter.prepare_group_leaf_parents(journal,&plan,&op,cap)?;
   writer.verify()?;self.w.verify()?;current.recheck(&self.store)?;
   let absent=self.observe_actual_missing(p)?.context("local path reappeared before remote dispatch")?;
   let remote=proof(("CS/direct-single-live-predecessor/v1",&v,identity.member.committed_membership_proof))?;
   let ticket=delay.arm_due(&intent,now_ms()?,delay_seconds,absent,remote)?;
   self.mutated_in_pass.store(true,Ordering::Relaxed);
   let(_,receipt)=recycle_current_group(journal,&adapter,authority,inventory,hstatus,rstatus,Some(route),recent,cap,ticket,&op,v,now_ms,recent_window_seconds)?;
   self.commit_publication(p,&Entry::default(),old,Stat{file:false,size:0,modified:None},None,None,None,None,None,gap)?;
   let projected:bool=self.db.db.query_row("SELECT NOT EXISTS(SELECT 1 FROM direct_files WHERE path=?1) AND NOT EXISTS(SELECT 1 FROM direct_delete_identity WHERE path=?1) AND NOT EXISTS(SELECT 1 FROM client_pending WHERE path=?1)",[p],|r|r.get(0))?;
   ensure!(projected,"actual Direct delete baseline projection differs");
   let projected=delay.confirmed_group_projection(p)?.context("actual settled recycle projection absent")?;
   journal.validate_confirmed_delete_projection(&projected)?;
   delay.settle_projected_group(&projected,proof(("CS/direct-delete-index-projection/v1",self.db.epoch()?,p,receipt))?)?;
   Ok(ManagedSingleOutcome::Projected)
  }
 }

impl Direct{
 fn management_baseline(&self,p:&str)->Result<Option<(Entry,Stat,String)>>{
  let row:Option<(String,String,Option<String>)>=self.db.db.query_row("SELECT d.entry,d.stamp,i.physical FROM direct_files d LEFT JOIN direct_delete_identity i ON i.path=d.path WHERE d.path=?1",[p],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
  row.map(|(entry,stamp,pin)|Ok((serde_json::from_str(&entry)?,serde_json::from_str(&stamp)?,pin.context("actual Direct physical pin missing")?))).transpose()
 }
}

 /// Actual route pair. Scope/owner are already exact from the same active
/// stamp loader. Optional capabilities reflect selected owned roots, not
/// provider advertisements or local policy booleans.
struct ActiveDirectManagementRoutes{
 scope:[u8;32],owner:[u8;32],
 history:Option<cloudsync_engine::remote_history_transport::local::probe::VerifiedActiveManagementRoute>,
 trash:Option<cloudsync_engine::remote_history_transport::local::probe::VerifiedActiveManagementRoute>,
}
impl ActiveDirectManagementRoutes{
 fn scope(&self)->[u8;32]{self.scope}
 fn owner(&self)->[u8;32]{self.owner}
 #[doc(hidden)] pub fn history(&self)->Result<(&QualifiedHistoryMove,&cloudsync_base::remote_history::QualifiedPermanentDelete)>{self.history.as_ref().context("active history root absent")?.history()}
 #[doc(hidden)] pub fn managed_recycle(&self)->Result<(cloudsync_base::remote_recycle::ScopedOwnedRecycleCapabilities,&QualifiedHistoryGroup)>{self.trash.as_ref().context("active trash root absent")?.managed_recycle()}
 #[doc(hidden)] pub fn native_warning_confirmed(&self)->bool{self.history.as_ref().is_some_and(|h|h.native_warning_confirmed())}
 fn history_root(&self)->Option<&cloudsync_engine::remote_history_journal::ScopeProof>{
  use cloudsync_engine::remote_history_journal::EnrolledManagementRoot;
  self.history.as_ref().and_then(|v|match v.root(){EnrolledManagementRoot::History(p)=>Some(p),_=>None})
 }
 fn trash_root(&self)->Option<&cloudsync_engine::remote_history_journal::TrashRootProof>{
  use cloudsync_engine::remote_history_journal::EnrolledManagementRoot;
  self.trash.as_ref().and_then(|v|match v.root(){EnrolledManagementRoot::Trash(p)=>Some(p),_=>None})
 }
 fn qualify_recent(&self,journal:&HistoryJournal,h:&HistoryStatus,r:&RecycleStatus)->Result<Option<(cloudsync_engine::remote_history_journal::RecentHistoryAuthority,cloudsync_base::remote_history::QualifiedHistoryReactivation)>>{
  if !h.enabled||r.effective_enabled!=Some(true){return Ok(None)}
  let cap=*cloudsync_engine::remote_history_transport::local::probe::qualify_active_reactivation(self.history.as_ref().context("combined active history absent")?,self.trash.as_ref().context("combined active trash absent")?)?;
  let(owned,_)=self.managed_recycle()?;
  let authority=journal.bind_recent_history_authority(self.history_root().context("actual active history root absent")?,self.trash_root().context("actual active trash root absent")?,h,r,&owned,&cap)?;
  Ok(Some((authority,cap)))
 }
}
// Read-only command scope. This owns no SQLite connection or destination
// writer lease. Native readiness handles stay live for the bounded callback.
struct DirectManagementReadContext{
 ready:cloudsync_engine::remote_history_transport::local::DirectLocalProbeReadiness,
 active:ActiveDirectManagementRoutes,
 policy:cloudsync_base::processor_policy::Policy,
 revisions:(u64,u64,u64),
}
impl ActiveDirectManagementRoutes{
 fn history_status(&self,store:&Store,policy:&cloudsync_base::processor_policy::Policy)->HistoryStatus{
  use cloudsync_base::remote_history::{history_status,HistoryFamily};
  let ad=store.history_transport_advertisement();
  history_status(HistoryFamily::CloudSync,ad.workspace_native_history,ad.native_move,self.scope(),
   self.history().ok().map(|(move_cap,_)|move_cap),policy.history_enabled(),policy.history_max_versions(),self.native_warning_confirmed())
 }
 fn recycle_status(&self,store:&Store,policy:&cloudsync_base::processor_policy::Policy)->RecycleStatus{
  use cloudsync_base::remote_recycle::{recycle_status_for_strategy,RecycleViewOrigin};
  recycle_status_for_strategy(false,self.scope(),store.recycle_advertisement(),None,
   self.managed_recycle().ok().map(|(cap,_)|cap),policy.recycle_strategy(),policy.recycle_enabled(),RecycleViewOrigin::ManagedScopedInventory)
 }
}

impl DirectManagementReadContext{
 fn history_status(&self,store:&Store)->HistoryStatus{self.active.history_status(store,&self.policy)}
 fn recycle_status(&self,store:&Store)->RecycleStatus{self.active.recycle_status(store,&self.policy)}
}
impl Direct{
 fn with_management_read_snapshot<T>(&self,command:&cloudsync_engine::owner_control_ipc::PolicyEditCommand,
  callback:impl FnOnce(&DirectManagementReadContext,&cloudsync_engine::remote_history_journal::HistoryReadView<'_>)->Result<T>)->Result<T>{
  command.validate_wire()?;
  // Reject remote transports before even observing their owner marker.
  ensure!(matches!(&self.store,Store::Local(_))&&self.mode==DirectMode::OneWay&&self.s3_processor_route.is_none(),
   "actual Local ordinary readonly management unavailable");
  self.w.require_exclusive_owner()?;
  let observed=self.observe_remote_management_owner()?;
  let snapshot=cloudsync_engine::workspace_policy_binding::observe_owned_management_policy_snapshot(
   observed.workspace(),observed.verified(),observed.storage(),observed.config(),observed.config_scope())?;
  let revisions=snapshot.revisions();
  ensure!(revisions==(command.expected_control_generation,command.expected_revision,command.expected_split_revision),"actual readonly owner generation changed");
  let cfg=snapshot.policy();let policy=cfg.policy.clone();
  ensure!(policy.history_enabled()||policy.recycle_enabled()==Some(true),"actual active readonly management absent");
  ensure!(policy.recycle_enabled()!=Some(true)||policy.recycle_strategy()==cloudsync_base::remote_recycle::RecycleStrategy::MoveToOwnedTrash,
   "actual readonly CS owned recycle unqualified");
  let ready=cloudsync_engine::remote_history_transport::local::inspect_direct_local_runtime_readiness(&observed)?;
  let stamp=cloudsync_engine::remote_history_journal::ActiveManagementPolicyStamp{
   control_generation:revisions.0,policy_revision:revisions.1,split_revision:revisions.2,
   policy_digest:cfg.policy_digest.clone(),actual_config_owner_seal:snapshot.seal(),readiness:ready.binding_proof(),
  };
  let scope=ready.scope();let owner=ready.owner();
  let result=cloudsync_engine::workspace_policy_state::with_owned_state_scope(&self.w,|dir,excluded|{
   let (_,result)=cloudsync_workspace_state::inspect_live_or_checkpointed_authority_scoped(dir,excluded,|tx,_|{
    cloudsync_engine::remote_delete_delay::require_delay_policy_transition_settled(tx,scope,owner,true)?;
    let view=cloudsync_engine::remote_history_journal::HistoryReadView::from_settled_snapshot(tx,scope,owner)?;
    let routes=cloudsync_engine::remote_history_transport::local::probe::load_active_management_routes(tx,&ready,&stamp)?;
    let mut active=ActiveDirectManagementRoutes{scope,owner,history:None,trash:None};
    for route in routes{
     use cloudsync_engine::remote_history_journal::EnrolledManagementRoot;
     let target=match route.root(){EnrolledManagementRoot::History(_)=>&mut active.history,EnrolledManagementRoot::Trash(_)=>&mut active.trash};
     ensure!(target.is_none(),"duplicate active readonly management root");*target=Some(route);
    }
    ensure!(active.history.is_some()==policy.history_enabled()&&active.trash.is_some()==(policy.recycle_enabled()==Some(true)),
     "actual active readonly roots differ from requested policy");
    let context=DirectManagementReadContext{ready,active,policy,revisions};
    ensure!(!context.policy.history_enabled()||context.history_status(&self.store).enabled,"actual readonly history status unqualified");
    ensure!(context.policy.recycle_enabled()!=Some(true)||context.recycle_status(&self.store).effective_enabled==Some(true),"actual readonly recycle status unqualified");
    let value=callback(&context,&view)?;
    Ok((value,context.ready))
   })?;Ok(result)
  })?;
  // No snapshot or native lease survives a UI roundtrip; authenticate the
  // same owner/config/root again before returning any observed data.
  let(value,held_ready)=result;
  let after=self.observe_remote_management_owner()?;
  ensure!(after.config_scope()==observed.config_scope(),"readonly management owner changed");
  let after_policy=cloudsync_engine::workspace_policy_binding::observe_owned_management_policy_snapshot(
   after.workspace(),after.verified(),after.storage(),after.config(),after.config_scope())?;
  ensure!(after_policy.revisions()==revisions&&after_policy.seal()==stamp.actual_config_owner_seal,"readonly management policy changed");
  let after_ready=cloudsync_engine::remote_history_transport::local::inspect_direct_local_runtime_readiness(&after)?;
  ensure!(after_ready.binding_proof()==held_ready.binding_proof(),"readonly management native root changed");
  self.w.verify()?;Ok(value)
 }
}
/// Active pass state is constructed only from the actual owner/current policy
 /// and durable resulting activation receipt, never a policy request alone.
 pub(super) struct DirectManagementPass{
  ready:cloudsync_engine::remote_history_transport::local::DirectLocalProbeReadiness,
  active:ActiveDirectManagementRoutes,
  journal:HistoryJournal,delay:RemoteDeleteDelay,policy:cloudsync_base::processor_policy::Policy,revisions:(u64,u64,u64),pub(super) recovered:bool,
 }
 impl Direct{
  /// Initial registered owner load and real served policy/config changes only.
  /// Inactive healthy passes do not re-read state or run management probes.
  pub(super) fn refresh_management_request(&mut self)->Result<()>{
   if self.registered_family.is_none(){self.management_requested=Some(false);return Ok(())}
   let snapshot=cloudsync_engine::workspace_policy_binding::load_workspace_policy_for_bound_owner(&self.w.root,&self.w.state)?;
   let requested=snapshot.as_ref().is_some_and(|p|p.policy.history_enabled()||p.policy.recycle_enabled()==Some(true));
   if requested{self.management_requested=Some(true);return Ok(())}
   // Disabled does not erase already owned history, recycle or an unresolved
   // activation. Preserve current evidence rather than falling through to
   // legacy overwrite or deletion. This is done only at cache invalidation.
   let existing=cloudsync_engine::workspace_policy_state::open_owned_workspace_state(&self.w,false)?;
   let evidence=existing.as_ref().is_some_and(|conn|cloudsync_engine::remote_history_journal::require_no_managed_data_plane_evidence(conn).is_err());
   self.management_requested=Some(evidence);Ok(())
  }
  /// Only a true borrowed owner read scope may advertise ordinary version
  /// metadata readiness. No census here; a queued explicit page independently
  /// performs the same readonly actual native double census.
  pub(super) fn ordinary_history_metadata_readiness(&self,command:&cloudsync_engine::owner_control_ipc::PolicyEditCommand)->Result<String>{
   use cloudsync_engine::owner_control_ipc::{PolicyEditWire,HistoryEditWire};
   ensure!(matches!(&command.edit,PolicyEditWire::History{request:HistoryEditWire::Observe}),"ordinary history readiness observation required");
   self.with_management_read_snapshot(command,|ctx,_view|{
    let root=ctx.active.history_root().context("actual readonly history root absent")?;
    let route=ctx.active.history.as_ref().context("actual readonly history route absent")?;
    let _=route.history()?;
    cloudsync_engine::owner_control_ipc::ordinary_history_metadata_subject(ctx.active.scope(),ctx.active.owner(),root,route.stamp())
   })
  }
  fn history_browse_context_in(ctx:&DirectManagementReadContext,workspace:[u8;32])->Result<cloudsync_engine::owner_control_ipc::HistoryObserveContext>{
   let root=ctx.active.history_root().context("actual readonly history root absent")?;
   let route=ctx.active.history.as_ref().context("actual readonly history route absent")?;
   let _=route.history()?;
   Ok(cloudsync_engine::owner_control_ipc::HistoryObserveContext{owner:ctx.active.owner(),workspace,scope:ctx.active.scope(),revisions:ctx.revisions,
    metadata_subject:cloudsync_engine::owner_control_ipc::ordinary_history_metadata_subject(ctx.active.scope(),ctx.active.owner(),root,route.stamp())?,as_of_unix_ms:now_ms()?})
  }
  pub(super) fn history_browse_context(&self,command:&cloudsync_engine::owner_control_ipc::PolicyEditCommand,workspace:[u8;32])->Result<cloudsync_engine::owner_control_ipc::HistoryObserveContext>{
   use cloudsync_engine::owner_control_ipc::{PolicyEditWire,HistoryEditWire};
   ensure!(workspace!=[0;32]&&matches!(&command.edit,PolicyEditWire::History{request:HistoryEditWire::Observe}),"actual history status request required");
   self.with_management_read_snapshot(command,|ctx,_|Self::history_browse_context_in(ctx,workspace))
  }
  pub(super) fn capture_history_browse(&self,context:&cloudsync_engine::owner_control_ipc::HistoryObserveContext,cancel:&cloudsync_engine::owner_control_ipc::BrowseCancelToken)
   ->Result<cloudsync_engine::remote_history_transport::local::DetachedLocalHistoryRead>{
   use cloudsync_engine::owner_control_ipc::{PolicyEditCommand,PolicyEditWire,HistoryEditWire,same_history_browse_context};
   ensure!(self.encryption_key_admitted()&&!cancel.is_cancelled(),"actual history browse held");
   let command=PolicyEditCommand{expected_control_generation:context.revisions.0,expected_revision:context.revisions.1,
    expected_split_revision:context.revisions.2,target:None,edit:PolicyEditWire::History{request:HistoryEditWire::Observe}};
   self.with_management_read_snapshot(&command,|ctx,view|{
    ensure!(same_history_browse_context(context,&Self::history_browse_context_in(ctx,context.workspace)?)&&!cancel.is_cancelled(),"actual history browse context changed");
    let root=ctx.active.history_root().context("actual readonly history root absent")?;
    LocalHistoryTransport::open_readonly(&self.store,view,root,ctx.active.scope(),ctx.active.owner())?
     .prepare_detached_history_read(view,cloudsync_base::snapshot_policy::BrowseSnapshotLimits::default(),||cancel.is_cancelled())
   })
  }
  pub(super) fn finish_history_browse(&self,context:&cloudsync_engine::owner_control_ipc::HistoryObserveContext,cancel:&cloudsync_engine::owner_control_ipc::BrowseCancelToken,
   completed:cloudsync_engine::remote_history_transport::local::CompletedLocalHistoryRead)->Result<HistoryInventory>{
   use cloudsync_engine::owner_control_ipc::{PolicyEditCommand,PolicyEditWire,HistoryEditWire,same_history_browse_context};
   ensure!(self.encryption_key_admitted()&&!cancel.is_cancelled(),"actual history browse held");
   let command=PolicyEditCommand{expected_control_generation:context.revisions.0,expected_revision:context.revisions.1,
    expected_split_revision:context.revisions.2,target:None,edit:PolicyEditWire::History{request:HistoryEditWire::Observe}};
   self.with_management_read_snapshot(&command,|ctx,view|{
    ensure!(same_history_browse_context(context,&Self::history_browse_context_in(ctx,context.workspace)?)&&!cancel.is_cancelled(),"actual history browse context changed");
    completed.finish(view,||cancel.is_cancelled())
   })
  }
  /// Qualification only: no inventory census, no writer lock, no activation.
  /// The shared status endpoint cannot infer its authority from a desktop
  /// request or from a generic backend advertisement.
  pub(super) fn recycle_status_browse_context(&self,command:&cloudsync_engine::owner_control_ipc::PolicyEditCommand,
   workspace:[u8;32])->Result<cloudsync_engine::owner_control_ipc::RecycleObserveContext>{
   use cloudsync_engine::owner_control_ipc::{PolicyEditWire,RecycleEditWire,RecycleObserveContext};
   ensure!(workspace!=[0;32]&&matches!(&command.edit,PolicyEditWire::Recycle{request:RecycleEditWire::Observe}),"actual recycle status request required");
   self.with_management_read_snapshot(command,|ctx,_|{
    let _=ctx.active.trash_root().context("actual active owned trash absent")?;
    let _=ctx.active.managed_recycle()?;
    ensure!(ctx.recycle_status(&self.store).effective_enabled==Some(true),"actual owned recycle status not enabled");
    Ok(RecycleObserveContext{owner:ctx.active.owner(),workspace,scope:ctx.active.scope(),revisions:ctx.revisions,
     view:cloudsync_base::remote_recycle::RecycleViewOrigin::ManagedScopedInventory,origin_label:"managed".into(),as_of_unix_ms:now_ms()?})
   })
  }
  fn recycle_browse_context_in(&self,ctx:&DirectManagementReadContext,workspace:[u8;32])->Result<cloudsync_engine::owner_control_ipc::RecycleObserveContext>{
   let _=ctx.active.trash_root().context("actual active owned trash absent")?;
   let _=ctx.active.managed_recycle()?;
   ensure!(ctx.recycle_status(&self.store).effective_enabled==Some(true),"actual owned recycle status not enabled");
   Ok(cloudsync_engine::owner_control_ipc::RecycleObserveContext{owner:ctx.active.owner(),workspace,scope:ctx.active.scope(),revisions:ctx.revisions,
    view:cloudsync_base::remote_recycle::RecycleViewOrigin::ManagedScopedInventory,origin_label:"managed".into(),as_of_unix_ms:now_ms()?})
  }
  pub(super) fn capture_recycle_browse(&self,context:&cloudsync_engine::owner_control_ipc::RecycleObserveContext,
   origin:cloudsync_base::remote_recycle::RecycledGroupOrigin,cancel:&cloudsync_engine::owner_control_ipc::BrowseCancelToken)
   ->Result<cloudsync_engine::remote_history_transport::local::DetachedLocalRecycleRead>{
   use cloudsync_engine::owner_control_ipc::{PolicyEditCommand,PolicyEditWire,RecycleEditWire,same_recycle_status_context};
   ensure!(self.encryption_key_admitted()&&!cancel.is_cancelled()&&origin==cloudsync_base::remote_recycle::RecycledGroupOrigin::Managed,
    "actual recycle group browse held");
   let command=PolicyEditCommand{expected_control_generation:context.revisions.0,expected_revision:context.revisions.1,
    expected_split_revision:context.revisions.2,target:None,edit:PolicyEditWire::Recycle{request:RecycleEditWire::Observe}};
   self.with_management_read_snapshot(&command,|ctx,view|{
    ensure!(same_recycle_status_context(context,&self.recycle_browse_context_in(ctx,context.workspace)?)&&!cancel.is_cancelled(),
     "actual recycle browse context changed");
    let root=ctx.active.trash_root().context("actual active owned trash absent")?;
    let owned=view.require_owned_trash_root(root)?;
    LocalOwnedRecycleAdapter::open_readonly(&self.store,view,&owned,ctx.ready.roots().history())?
     .prepare_detached_recycle_read(view,||cancel.is_cancelled())
   })
  }
  pub(super) fn finish_recycle_browse(&self,context:&cloudsync_engine::owner_control_ipc::RecycleObserveContext,
   origin:cloudsync_base::remote_recycle::RecycledGroupOrigin,cancel:&cloudsync_engine::owner_control_ipc::BrowseCancelToken,
   completed:cloudsync_engine::remote_history_transport::local::CompletedLocalRecycleRead)->Result<cloudsync_base::remote_recycle::RecycleGroupInventory>{
   use cloudsync_engine::owner_control_ipc::{PolicyEditCommand,PolicyEditWire,RecycleEditWire,same_recycle_status_context};
   ensure!(self.encryption_key_admitted()&&!cancel.is_cancelled()&&origin==cloudsync_base::remote_recycle::RecycledGroupOrigin::Managed,
    "actual recycle group browse held");
   let command=PolicyEditCommand{expected_control_generation:context.revisions.0,expected_revision:context.revisions.1,
    expected_split_revision:context.revisions.2,target:None,edit:PolicyEditWire::Recycle{request:RecycleEditWire::Observe}};
   self.with_management_read_snapshot(&command,|ctx,view|{
    ensure!(same_recycle_status_context(context,&self.recycle_browse_context_in(ctx,context.workspace)?)&&!cancel.is_cancelled(),
     "actual recycle browse context changed");
    completed.finish(view,||cancel.is_cancelled())
   })
  }
  pub(super) fn prepare_management_pass(&self,writer:&crate::remote_store::StorageLock)->Result<Option<DirectManagementPass>>{
   self.prepare_management_owner(writer,true)
  }
  fn prepare_management_command(&self,writer:&crate::remote_store::StorageLock)->Result<Option<DirectManagementPass>>{
   self.prepare_management_owner(writer,false)
  }
  fn prepare_management_owner(&self,writer:&crate::remote_store::StorageLock,recover:bool)->Result<Option<DirectManagementPass>>{
   if self.registered_family.is_none(){return Ok(None)}
   let requested=self.management_requested.context("registered Direct management policy not admitted")?;
   if !requested{return Ok(None)}
   writer.verify()?;self.w.require_exclusive_owner()?;
   ensure!(self.mode==DirectMode::OneWay&&self.s3_processor_route.is_none(),"actual management mode not ordinary one-way");
   let observed=self.observe_remote_management_owner()?;
   let snapshot=cloudsync_engine::workspace_policy_binding::observe_owned_management_policy_snapshot(
    observed.workspace(),observed.verified(),observed.storage(),observed.config(),observed.config_scope())?;
   let cfg=snapshot.policy();let policy=cfg.policy.clone();
   ensure!(policy.history_enabled()||policy.recycle_enabled()==Some(true),"disabled with existing management evidence needs explicit qualified lifecycle");
   ensure!(policy.recycle_enabled()!=Some(true)||policy.recycle_strategy()==cloudsync_base::remote_recycle::RecycleStrategy::MoveToOwnedTrash,"only selected actual CS owned recycle is qualified here");
   let ready=cloudsync_engine::remote_history_transport::local::inspect_direct_local_runtime_readiness(&observed)?;
   let stamp=cloudsync_engine::remote_history_journal::ActiveManagementPolicyStamp{
    control_generation:cfg.control_generation,policy_revision:cfg.policy.revision(),
    split_revision:snapshot.revisions().2,policy_digest:cfg.policy_digest.clone(),
    actual_config_owner_seal:snapshot.seal(),readiness:ready.binding_proof(),
   };
   let conn=cloudsync_engine::workspace_policy_state::open_owned_workspace_state(&self.w,false)?.context("active management state absent")?;
   let routes=cloudsync_engine::remote_history_transport::local::probe::load_active_management_routes(&conn,&ready,&stamp)?;
   let mut active=ActiveDirectManagementRoutes{scope:ready.scope(),owner:ready.owner(),history:None,trash:None};
   for route in routes{
    use cloudsync_engine::remote_history_journal::EnrolledManagementRoot;
    let target=match route.root(){EnrolledManagementRoot::History(_)=>&mut active.history,EnrolledManagementRoot::Trash(_)=>&mut active.trash};
    ensure!(target.is_none(),"duplicate active management root");*target=Some(route);
   }
   ensure!(active.history.is_some()==policy.history_enabled()&&active.trash.is_some()==(policy.recycle_enabled()==Some(true)),"actual active roots differ from requested policy");
   let delay_conn=cloudsync_engine::workspace_policy_state::open_owned_workspace_state(&self.w,false)?.context("active delete delay authority absent")?;
   let(journal,delay)=if recover{
    (HistoryJournal::open(conn,active.scope(),active.owner())?,RemoteDeleteDelay::open(delay_conn,active.scope(),active.owner())?)
   }else{
    (HistoryJournal::open_for_settled_command(conn,active.scope(),active.owner())?,RemoteDeleteDelay::open_for_settled_command(delay_conn,active.scope(),active.owner())?)
   };
   let mut pass=DirectManagementPass{ready,active,journal,delay,policy,revisions:snapshot.revisions(),recovered:false};
   let hstatus=pass.history_status(&self.store);let rstatus=pass.recycle_status(&self.store);
   ensure!(!pass.policy.history_enabled()||hstatus.enabled,"requested actual history status not qualified");
   ensure!(pass.policy.recycle_enabled()!=Some(true)||rstatus.effective_enabled==Some(true),"requested actual recycle status not qualified");
   let _=pass.active.qualify_recent(&pass.journal,&hstatus,&rstatus)?;
   if recover{
    pass.recover_confirmed_projections(self,writer)?;
    pass.recover_recent_projections(self,writer)?;
    pass.recover_confirmed_new_projections(self,writer)?;
    pass.recover_local_restore_projections(self,writer)?;
   }
   pass.delay.require_runtime_management_settled()?;
   Ok(Some(pass))
  }
 }
 impl DirectManagementPass{
  fn history_status(&self,store:&Store)->HistoryStatus{self.active.history_status(store,&self.policy)}
  fn recycle_status(&self,store:&Store)->RecycleStatus{self.active.recycle_status(store,&self.policy)}
  fn actual_history_inventory(&self,store:&Store)->Result<(GroupHistoryAuthority,HistoryInventory,Vec<cloudsync_base::remote_history::ArchivedVersion>)>{
   let (authority,inventory)=if let Some(root)=self.ready.roots().history(){
    let t=LocalHistoryTransport::open(store,&self.journal,root,self.active.scope(),self.active.owner())?;
    (self.journal.bind_group_owned_history(root)?,cloudsync_engine::remote_history_journal::flow::observe_history_inventory(&self.journal,&t)?)
   }else{
    let id=cloudsync_engine::remote_history_transport::local::observe_fresh_root(store)?.context("history root absence changed")?;
    ensure!(id==self.ready.root_id(),"history absent root identity changed");
    let proof=proof(("CS/direct-actual-no-owned-history/v1",self.active.scope(),self.active.owner(),&id,self.ready.binding_proof()))?;
    let a=self.journal.bind_group_no_owned_history(&id,proof)?;
    let(seq,rows)=self.journal.group_archive_metadata_census(&a)?;
    ensure!(rows.is_empty(),"missing history root cannot have archived objects");
    let inventory=HistoryInventory::from_complete_observation(self.active.scope(),self.active.owner(),seq,rows,true)?;
    (a,inventory)
   };
   let(_,records)=self.journal.group_archive_metadata_census(&authority)?;
   Ok((authority,inventory,records))
  }
  fn bind_existing(&mut self,direct:&Direct,p:&str)->Result<BoundOrdinaryCurrent>{
   let observed=direct.observe_remote_management_owner()?;
   let actual=cloudsync_engine::remote_history_transport::local::inspect_direct_local_ordinary_member(&observed,self.ready.roots(),p)?;
   if self.journal.reobserve_committed_ordinary_identity(&actual)?.is_none(){
    let(_,_,records)=self.actual_history_inventory(&direct.store)?;
    ensure!(!records.iter().any(|v|v.original_relative.eq_ignore_ascii_case(p)),"prior archive logical path needs explicit reconciliation");
    if let Some(root)=self.ready.roots().trash(){
     let owned=self.journal.require_owned_trash_root(root)?;
     let adapter=LocalOwnedRecycleAdapter::open(&direct.store,&self.journal,&owned,self.ready.roots().history())?;
     let census=cloudsync_engine::remote_recycle_transport::RecycleTransport::census(&adapter,&self.journal)?;
     ensure!(!census.records().iter().any(|r|r.plan.members.iter().any(|m|matches!(m,cloudsync_base::remote_history::HistoryGroupMember::Current(v) if v.relative.eq_ignore_ascii_case(p)))),"prior recycled logical path requires explicit admission");
    }
    // Shared ledger transaction independently refuses any previous logical
    // path including old terminal states. Only actual committed predecessor
    // with complete owned origin observation can receive a random new ID.
    let member=actual.published_member()?;
    let absence=proof(("CS/direct-first-committed-ordinary/v1",self.ready.binding_proof(),&member))?;
    self.journal.admit_committed_identity(member,cloudsync_engine::remote_history_logical_identity::NewIdentityAdmission::FirstKnownCommitted{absence_proof:absence})?;
   }
   BoundOrdinaryCurrent::qualify(&direct.store,&self.journal,&actual)
  }
  pub(super) fn dispatch(&mut self,direct:&Direct,writer:&crate::remote_store::StorageLock,p:&str,e:&Entry,old:&Entry,mut gap:Option<&mut ApplyGap>)->Result<ManagedSingleOutcome>{
   let hstatus=self.history_status(&direct.store);let rstatus=self.recycle_status(&direct.store);
   let recent=self.active.qualify_recent(&self.journal,&hstatus,&rstatus)?;
   if !old.exists()&&e.kind=="file"{
    if let Some((authority,cap))=&recent{
     if let Some(result)=self.dispatch_recent_ordinary(direct,writer,authority,cap,p,e,now_ms()?,gap.as_deref_mut())?{return Ok(result)}
    }
    return self.dispatch_first_new_ordinary(direct,writer,p,e);
   }
   // No unqualified create/reappearance, directory/type change, native or
   // packed fallthrough. Initial narrowly qualified ordinary existing-file
   // action only; the product must not advertise full management enabled
   // until remaining user-visible operations are also qualified.
   ensure!(old.kind=="file"&&matches!(e.kind.as_str(),"file"|"")&&old.valid(),"active management requires a qualified existing ordinary file action");
   let current=self.bind_existing(direct,p)?;
   if e.same(old){
    let src=direct.source_for_upload(p,e,true)?;ensure!(src._generated.is_none(),"same-path source not ordinary");
    let v=current.current();let old_id=self.journal.require_current_ordinary_member(&v)?;
    let intent=PendingDeleteIntent{logical_id:v.logical_id,relative:p.into(),expected_remote_id:v.object_id,expected_remote_version:v.object_version,baseline_proof:old_id.member.committed_membership_proof};
    let present=proof(("CS/direct-existing-reappeared/v1",p,src.held.generation_fingerprint()?,e.size,&e.hash))?;
    match self.delay.observe_reappeared(&intent,present)?{
     Reappeared::NoPending|Reappeared::CancelledBeforeDispatchReplaceSameLogical=>{},
     _=>anyhow::bail!("prior armed/confirmed deletion cannot be acknowledged as same logical current"),
    }
    direct.db.db.execute("DELETE FROM client_pending WHERE path=?1",[p])?;
    return Ok(ManagedSingleOutcome::Projected)
   }
   if e.kind=="file"{
    let root=self.active.history_root().context("active history root absent for replacement")?;
    ensure!(hstatus.enabled,"actual history status unqualified");
    let transport=LocalHistoryTransport::open(&direct.store,&self.journal,root,self.active.scope(),self.active.owner())?;
    let(cap,_)=self.active.history()?;
    return direct.dispatch_history_existing_ordinary(writer,&mut self.journal,&mut self.delay,transport,current,cap,&hstatus,p,e,old,now_ms()?,gap);
   }
   if !e.exists(){
    let root=self.active.trash_root().context("active owned trash root absent for deletion")?;
    ensure!(rstatus.effective_enabled==Some(true),"actual owned recycle status unqualified");
    let(owned_cap,cap)=self.active.managed_recycle()?;
    let owned=self.journal.require_owned_trash_root(root)?;
    let route=self.journal.bind_owned_trash_route(root,&owned_cap,&rstatus)?;
    let(authority,inventory,_)=self.actual_history_inventory(&direct.store)?;
    let adapter=LocalOwnedRecycleAdapter::open(&direct.store,&self.journal,&owned,self.ready.roots().history())?;
    return direct.dispatch_recycle_missing_ordinary(writer,&mut self.journal,&mut self.delay,adapter,current,&authority,&inventory,&hstatus,&rstatus,&route,cap,recent.as_ref().map(|(a,_)|a),
     p,old,self.policy.recycle_delete_delay_seconds(),self.policy.history_recent_delete_seconds(),gap);
   }
   anyhow::bail!("actual active route action not yet qualified; no legacy mutation")
  }
 }

impl Direct{
 fn require_projected_semantic_member(&self,p:&str,member:&cloudsync_engine::remote_history_logical_identity::PublishedMember)->Result<Option<(Entry,Stat,String)>>{
  use cloudsync_engine::remote_history_logical_identity::StoredMember;
  let StoredMember::Ordinary{stored_relative,object_id,stored_bytes,..}=&member.stored else{anyhow::bail!("packed projection requires its catalog")};
  ensure!(member.logical_relative==p&&Self::remote_file_path(p)?==*stored_relative,"projection canonical ordinary locator differs");
  let Some((entry,stamp,pin))=self.management_baseline(p)? else{return Ok(None)};
  ensure!(entry.kind=="file"&&entry.valid()&&entry.size==member.logical_len&&entry.hash==::hex::encode(member.logical_b3)
    &&pin==*object_id&&stamp.file&&stamp.size==*stored_bytes&&self.load_oneway_transform(p)?.is_none(),
    "actual Direct baseline differs from durable exact management member");
  Ok(Some((entry,stamp,pin)))
 }
}
impl DirectManagementPass{
 fn recover_confirmed_projections(&mut self,direct:&Direct,writer:&crate::remote_store::StorageLock)->Result<()>{
  // Bounded confirmed recovery only, indexed known paths; unknown/armed
  // attempts remain untouched and post-recovery runtime fence holds.
  for p in self.journal.pending_history_projection_paths(256)?{
   direct.invalidate_owner_browse_cache();
   writer.verify()?;direct.w.verify()?;
   let ticket=self.journal.confirmed_history_projection(&p)?.context("confirmed history projection absent")?;
   let publication=ticket.publication();
   let expected=cloudsync_base::ordinary_file::Identity{size:publication.logical_bytes,digest: ::hex::encode(publication.logical_blake3)};
   let Store::Local(remote)=&direct.store else{anyhow::bail!("confirmed publication Local root absent")};
   let lease=crate::remote_store::DirectPublishedLease::reobserve_committed_history(remote,&p,&publication.stored_relative,&expected,&publication.object)?;
   let stamp=lease.baseline_stamp(&expected)?;
   let actual=direct.management_baseline(&p)?.context("confirmed replacement index predecessor absent")?;
   // If already current, prove the index matches the held remote extent and
   // actual committed metadata. Otherwise prove the exact old baseline and
   // recover the real local Entry only from retained native source generation.
   let current_matches=actual.0.kind=="file"&&actual.0.valid()&&actual.0.hash==expected.digest&&actual.0.size==expected.size&&actual.2==publication.object.object_id;
   if current_matches{
    ensure!(actual.1==stamp&&direct.load_oneway_transform(&p)?.is_none(),"confirmed current index metadata differs");
   }else{
    let(old,_,_)=direct.require_projected_semantic_member(&p,&ticket.prior().member)?.context("confirmed old index predecessor absent")?;
    let plan=ticket.source();
    let local=direct.w.path(&p)?;
    use std::os::windows::fs::MetadataExt;
    let meta=local.symlink_metadata()?;
    ensure!(meta.is_file()&&meta.file_attributes()&0x400==0,"confirmed source is not plain ordinary");
    let source=DirectUploadInput::ordinary(&local,&direct.w.root)?;
    ensure!(source.held.generation_fingerprint()?==plan.native_source_identity,"confirmed source generation changed");
    let entry=direct.w.inspect(&p,None,true)?;
    source.held.verify_unchanged()?;
    ensure!(entry.kind=="file"&&entry.valid()&&entry.size==expected.size&&entry.hash==expected.digest
      &&entry.file_key==source.held.legacy_file_key()&&entry.modified==source.held.modified_ns()
      &&source.held.generation_fingerprint()?==plan.native_source_identity,"confirmed original source Entry differs");
    direct.commit_publication(&p,&entry,&old,stamp.clone(),None,Some(lease),None,None,None,None)?;
    // The previous call consumes and releases the read-only projection lease.
    let projected=direct.management_baseline(&p)?.context("confirmed projection did not persist")?;
    ensure!(projected.0.same(&entry)&&projected.1==stamp&&projected.2==publication.object.object_id,"confirmed history index readback differs");
    self.journal.settle_history_projected(&ticket,proof(("CS/direct-history-recovered-index/v1",direct.db.epoch()?,&p,ticket.op(),&projected.0,&projected.1,&projected.2))?)?;
    self.recovered=true;
    continue;
   }
   self.journal.settle_history_projected(&ticket,proof(("CS/direct-history-recovered-index/v1",direct.db.epoch()?,&p,ticket.op(),&actual.0,&actual.1,&actual.2))?)?;
   self.recovered=true;
  }
  for p in self.delay.pending_group_projection_paths(256)?{
   direct.invalidate_owner_browse_cache();
   writer.verify()?;direct.w.verify()?;
   let ticket=self.delay.confirmed_group_projection(&p)?.context("confirmed group projection absent")?;
   let prior=self.journal.validate_confirmed_delete_projection(&ticket)?;
   let root=self.active.trash_root().context("confirmed recycle projection actual trash root absent")?;
   let owned=self.journal.require_owned_trash_root(root)?;
   let adapter=LocalOwnedRecycleAdapter::open(&direct.store,&self.journal,&owned,self.ready.roots().history())?;
   let census=cloudsync_engine::remote_recycle_transport::RecycleTransport::census(&adapter,&self.journal)?;
   ensure!(census.records().iter().any(|g|g.group_op==ticket.op()),"confirmed group actual physical census differs");
   let cloudsync_engine::remote_history_logical_identity::StoredMember::Ordinary{stored_relative,..}=&prior.member.stored else{anyhow::bail!("projection stored representation differs")};
   let Store::Local(remote)=&direct.store else{anyhow::bail!("projection actual Local root absent")};
   let(path,_parents)=crate::remote_store::direct_local_path_lease(remote,stored_relative)?.context("current remote ancestor unknown")?;
   ensure!(path.symlink_metadata().is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"confirmed recycled current path is occupied");
   if let Some((entry,_,_))=direct.require_projected_semantic_member(&p,&prior.member)?{
    direct.commit_publication(&p,&Entry::default(),&entry,Stat{file:false,size:0,modified:None},None,None,None,None,None,None)?;
   }
   let exact:bool=direct.db.db.query_row("SELECT NOT EXISTS(SELECT 1 FROM direct_files WHERE path=?1) AND NOT EXISTS(SELECT 1 FROM direct_delete_identity WHERE path=?1)",[&p],|r|r.get(0))?;
   ensure!(exact,"confirmed delete index projection differs");
   self.delay.settle_projected_group(&ticket,proof(("CS/direct-recovered-delete-index/v1",direct.db.epoch()?,&p,ticket.op(),ticket.proof()))?)?;
   self.recovered=true;
  }
  Ok(())
 }
}
#[path="direct_recent_management.rs"]
mod direct_recent_management;

#[path="direct_management_restore.rs"]
mod direct_management_restore;
#[path="direct_management_purge.rs"]
mod direct_management_purge;
