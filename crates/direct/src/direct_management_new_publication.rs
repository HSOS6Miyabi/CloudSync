//! First-known ordinary new leaf under an already qualified management pass.
use super::*;
use cloudsync_engine::remote_history_journal::new_publication::{NewPublicationPlan,ConfirmedNewProjection};
use cloudsync_engine::remote_history_transport::HistoryObjectReceipt;
use cloudsync_engine::remote_history_logical_identity::StoredMember;
use std::os::windows::fs::MetadataExt;
impl DirectManagementPass{
 pub(super) fn dispatch_first_new_ordinary(&mut self,direct:&Direct,writer:&crate::remote_store::StorageLock,p:&str,e:&Entry)->Result<ManagedSingleOutcome>{
  writer.verify()?;direct.w.require_exclusive_owner()?;direct.w.verify()?;
  ensure!(direct.mode==DirectMode::OneWay&&direct.s3_processor_route.is_none()&&e.kind=="file"&&e.valid()&&direct.load_oneway_transform(p)?.is_none()&&direct.management_baseline(p)?.is_none(),"first ordinary publication baseline unqualified");
  ensure!(direct.transforms.as_ref().map(|t|t.codec_tag_for_path(p)).transpose()?.is_none_or(|v|v=="plain"),"new transformed route unqualified");
  let Store::Local(root)=&direct.store else{anyhow::bail!("actual ordinary Local destination unavailable")};
  ensure!(direct.store.direct_owner_marker_matches(OWNER,&direct.owner)?,"actual management writer marker differs");
  self.delay.require_first_new_path(p)?;
  let stored=Direct::remote_file_path(p)?;
  let Some((dest,parents))=crate::remote_store::direct_local_path_lease(root,&stored)? else{anyhow::bail!("new destination parent lacks actual ordinary namespace proof")};
  let parent_id=cloudsync_base::model::ordinary_directory_full_identity_handle(parents.last().context("new destination parent absent")?)?;
  ensure!(cloudsync_base::model::ordinary_directory_full_identity(root)?==self.ready.root_id(),"new publication root differs");
  match dest.symlink_metadata(){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},Ok(_)=>anyhow::bail!("new destination occupied"),Err(e)=>return Err(e.into())}
  let(_,history,records)=self.actual_history_inventory(&direct.store)?;
  ensure!(!records.iter().any(|v|v.original_relative.eq_ignore_ascii_case(p)),"prior archive path requires explicit admission");
  let history_digest=history.purge_preview()?.digest;
  let mut trash_digest=None;let mut recycled_prior=None;
  if let Some(root)=self.ready.roots().trash(){
   let owned=self.journal.require_owned_trash_root(root)?;
   let adapter=LocalOwnedRecycleAdapter::open(&direct.store,&self.journal,&owned,self.ready.roots().history())?;
   let inventory=cloudsync_engine::remote_recycle_transport::RecycleTransport::census(&adapter,&self.journal)?;
   let matching=inventory.records().iter().any(|r|r.plan.members.iter().any(|m|matches!(m,cloudsync_base::remote_history::HistoryGroupMember::Current(v) if v.relative.eq_ignore_ascii_case(p))));
   if matching{
    // Combined active recent reactivation was already tried. A fresh ID
    // needs positive expiry evidence, not just absent lookup; recycle-only
    // uses its separate actual history-OFF qualification.
    let hstatus=self.history_status(&direct.store);let rstatus=self.recycle_status(&direct.store);
    recycled_prior=if let Some((authority,_))=self.active.qualify_recent(&self.journal,&hstatus,&rstatus)?{
     self.journal.qualify_expired_recycled_new_admission(&authority,p,&hstatus,&rstatus,&inventory,now_ms()?,self.policy.history_recent_delete_seconds())?
    }else{
     self.journal.qualify_recycle_only_new_admission(p,&hstatus,&rstatus,&inventory)?
    };
    ensure!(recycled_prior.is_some(),"actual prior recycled group has no unique terminal identity; HOLD");
   }
   trash_digest=Some(inventory.purge_preview(&cloudsync_base::remote_recycle::RecyclePurgeSelection::All)?.digest);
  }
  let local=direct.w.path(p)?;let meta=local.symlink_metadata()?;
  ensure!(meta.is_file()&&meta.file_attributes()&0x400==0,"new ordinary source cannot follow reparse point");
  let src=direct.source_for_upload(p,e,true)?;ensure!(src._generated.is_none()&&src.wire.is_none(),"new ordinary source transformed");
  let generation=src.held.generation_fingerprint()?;let logical_blake3:[u8;32]=::hex::decode(&e.hash)?.try_into().map_err(|_|anyhow::anyhow!("source digest extent"))?;
  let source_proof=proof(("CS/direct-new-ordinary-source/v1",p,&generation,e.size,logical_blake3))?;
  let absence_proof=proof(("CS/direct-new-ordinary-no-prior/v1",self.ready.scope(),self.ready.owner(),self.ready.root_id(),&parent_id,&stored,p,history_digest,trash_digest))?;
  let plan=NewPublicationPlan{relative:p.into(),stored_relative:stored.clone(),native_source_identity:generation.clone(),logical_bytes:e.size,logical_blake3,source_proof,absence_proof};
  let expected=cloudsync_base::ordinary_file::Identity{size:e.size,digest:e.hash.clone()};let op=uuid::Uuid::new_v4().simple().to_string();
  writer.verify()?;direct.w.verify()?;src.held.verify_unchanged()?;ensure!(src.held.generation_fingerprint()?==generation,"new source changed before arm");
  let ticket=match recycled_prior{
   Some(prior)=>self.journal.arm_recycle_only_new_publication(&op,plan,prior)?,
   None=>self.journal.arm_first_new_publication(&op,plan)?,
  };
  direct.invalidate_owner_browse_cache();
  direct.mutated_in_pass.store(true,Ordering::Relaxed);
  let dispatch=crate::remote_store::DirectDispatch::default();
  let lease=direct.store.direct_publish_local_new_bound_parent(&stored,&parent_id,&src.held,&expected,&dispatch)?;
  let (lease,object)=lease.history_publication_receipt(root,p,&stored,&expected)?;let stamp=lease.baseline_stamp(&expected)?;
  let publication_proof=proof(("CS/direct-held-new-ordinary-publication/v1",self.ready.scope(),self.ready.owner(),&op,&stored,&object,logical_blake3))?;
  let projection=self.journal.confirm_first_new_publication(ticket,object,publication_proof)?;
  writer.verify()?;direct.w.verify()?;ensure!(direct.management_baseline(p)?.is_none(),"new publication index predecessor appeared");
  direct.commit_publication(p,e,&Entry::default(),stamp.clone(),None,Some(lease),None,None,None,None)?;
  self.finish_new_projection(direct,&projection,&stamp)?;
  Ok(if src.held.verify_unchanged().is_err(){ManagedSingleOutcome::SourceRescan}else{ManagedSingleOutcome::Projected})
 }
 fn finish_new_projection(&mut self,direct:&Direct,ticket:&ConfirmedNewProjection,stamp:&Stat)->Result<()>{
  let current=&ticket.current().member;let p=&current.logical_relative;
  let(entry,actual,pin)=direct.require_projected_semantic_member(p,current)?.context("new publication index absent")?;
  ensure!(&actual==stamp,"new publication remote stamp differs");
  self.journal.settle_new_publication_projected(ticket,proof(("CS/direct-new-ordinary-index/v1",direct.db.epoch()?,p,ticket.op(),ticket.terminal(),&entry,&actual,&pin))?)
 }
 pub(super) fn recover_confirmed_new_projections(&mut self,direct:&Direct,writer:&crate::remote_store::StorageLock)->Result<()>{
  for ticket in self.journal.pending_new_publication_projections(256)?{
   direct.invalidate_owner_browse_cache();
   writer.verify()?;direct.w.verify()?;let current=&ticket.current().member;let p=&current.logical_relative;
   let StoredMember::Ordinary{stored_relative,object_id,object_version,stored_bytes}=&current.stored else{anyhow::bail!("new packed projection unqualified")};
   let expected=cloudsync_base::ordinary_file::Identity{size:current.logical_len,digest: ::hex::encode(current.logical_b3)};
   let object=HistoryObjectReceipt{relative:p.clone(),object_id:object_id.clone(),object_version:object_version.clone(),stored_bytes:Some(*stored_bytes)};
   let Store::Local(root)=&direct.store else{anyhow::bail!("new projection Local root unavailable")};
   let lease=crate::remote_store::DirectPublishedLease::reobserve_committed_history(root,p,stored_relative,&expected,&object)?;let stamp=lease.baseline_stamp(&expected)?;
   if direct.management_baseline(p)?.is_none(){
    let local=direct.w.path(p)?;let meta=local.symlink_metadata()?;ensure!(meta.is_file()&&meta.file_attributes()&0x400==0,"new confirmed source not ordinary");
    let src=DirectUploadInput::ordinary(&local,&direct.w.root)?;
    ensure!(src.held.generation_fingerprint()?==ticket.plan().native_source_identity,"new confirmed source generation differs");
    let entry=direct.w.inspect(p,None,true)?;src.held.verify_unchanged()?;
    ensure!(entry.kind=="file"&&entry.valid()&&entry.size==expected.size&&entry.hash==expected.digest&&entry.file_key==src.held.legacy_file_key()&&entry.modified==src.held.modified_ns()&&src.held.generation_fingerprint()?==ticket.plan().native_source_identity,"confirmed original Entry differs");
    direct.commit_publication(p,&entry,&Entry::default(),stamp.clone(),None,Some(lease),None,None,None,None)?;
   }else{
    let(_,actual,_)=direct.require_projected_semantic_member(p,current)?.context("new publication committed baseline differs")?;
    ensure!(actual==stamp,"new publication committed index stamp differs");
   }
   self.finish_new_projection(direct,&ticket,&stamp)?;self.recovered=true;
  }Ok(())
 }
}
