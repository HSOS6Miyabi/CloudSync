 //! Actual one-way Direct ordinary-file operation adapters. Only the existing
 //! owner writer pass can call these after positive runtime admission; no
 //! policy selection, native capability inference or fallback.
 use super::*;
 use crate::remote_history_journal::{HistoryJournal,GroupHistoryAuthority,OwnedTrashRoute};
 use crate::remote_history_journal::flow::{archive_then_replace_held,ReplacementSourcePlan,VerifiedReplacement};
 use crate::remote_history_journal::recycle_flow::recycle_current_group;
 use crate::remote_history_transport::local::{BoundOrdinaryCurrent,LocalHistoryTransport,LocalOwnedRecycleAdapter};
 use crate::remote_delete_delay::{PendingDeleteIntent,RemoteDeleteDelay,DelayObservation,Reappeared};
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
   let parent=crate::model::ordinary_directory_full_identity_handle(parents.last().context("actual local parent absent")?)?;
   let root=crate::model::ordinary_directory_full_identity(&self.w.root)?;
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
   let expected=crate::ordinary_file::Identity{size:e.size,digest:e.hash.clone()};
   let transport=transport.with_current(current)?;
   // Root/parent creation uses shared owned create-only ledger before arm.
   let archive=cloudsync_base::remote_history::archive_path(p,now)?;
   let tail=archive.strip_prefix(".cloudsync-history/").context("archive path scope")?;
   let mut prefix=String::new();
   if let Some((parent,_))=tail.rsplit_once('/'){
    for part in parent.split('/'){
     if !prefix.is_empty(){prefix.push('/')}prefix.push_str(part);
     if let Some(id)=transport.observe_fresh_directory(journal,&prefix)?{
      let root_proof=crate::remote_history_transport::HistoryTransport::root(&transport);
      journal.reserve_directory(root_proof,&prefix,&id)?;
      let ticket=journal.arm_directory_create(root_proof,&prefix,&id)?;
      let created=transport.create_owned_directory(journal,&ticket)?;
      journal.verify_created_directory(root_proof,ticket,&created)?;
     }
    }
   }
   self.mutated_in_pass.store(true,Ordering::Relaxed);
   let(flow,lease)=archive_then_replace_held(journal,&transport,qualification,status,&op,&old_current,now,&source,
    |plan|{writer.verify()?;self.w.verify()?;src.held.verify_unchanged()?;ensure!(src.held.generation_fingerprint()?==plan.native_source_identity,"replacement source generation changed");Ok(())},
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
   Ok(if flow.needs_source_rescan{ManagedSingleOutcome::SourceRescan}else{ManagedSingleOutcome::Projected})
  }
  /// Actual single missing ordinary file route; no directory/type conversion,
  /// native recycle fallback, unqualified permanent delete or packed refs.
  pub(super) fn dispatch_recycle_missing_ordinary(&self,writer:&crate::remote_store::StorageLock,
   journal:&mut HistoryJournal,delay:&mut RemoteDeleteDelay,adapter:LocalOwnedRecycleAdapter,
   current:BoundOrdinaryCurrent,authority:&GroupHistoryAuthority,inventory:&HistoryInventory,
   hstatus:&HistoryStatus,rstatus:&RecycleStatus,route:&OwnedTrashRoute,cap:&QualifiedHistoryGroup,
   p:&str,old:&Entry,delay_seconds:u32,recent_window_seconds:u32,gap:Option<&mut ApplyGap>)->Result<ManagedSingleOutcome>{
   self.check_ordinary_management_writer(writer,p,old)?;
   ensure!(self.delete_remote&&!hstatus.enabled,"combined reactivation or deletion propagation not qualified");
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
   adapter.prepare_group_leaf_parents(journal,&plan,&op,cap)?;
   writer.verify()?;self.w.verify()?;current.recheck(&self.store)?;
   let absent=self.observe_actual_missing(p)?.context("local path reappeared before remote dispatch")?;
   let remote=proof(("CS/direct-single-live-predecessor/v1",&v,identity.member.committed_membership_proof))?;
   let ticket=delay.arm_due(&intent,now_ms()?,delay_seconds,absent,remote)?;
   self.mutated_in_pass.store(true,Ordering::Relaxed);
   let(_,receipt)=recycle_current_group(journal,&adapter,authority,inventory,hstatus,rstatus,Some(route),None,cap,ticket,&op,v,now_ms,recent_window_seconds)?;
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
