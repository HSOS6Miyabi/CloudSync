 //! Existing Direct reappearance: all history/recycle decisions remain in
 //! the common journal/flow. Native Store only publishes to exact absent
 //! encoded live leaf, with the actual preflight parent identity.
 use super::*;
 use cloudsync_engine::remote_history_journal::RecentHistoryAuthority;
 use cloudsync_engine::remote_history_transport::local::BoundOrdinaryDestination;
 use cloudsync_base::remote_history::QualifiedHistoryReactivation;

 impl DirectManagementPass{
  /// Returns None exclusively for a positively classified non-recent path.
  /// No provider dispatch is attempted when selection is unresolved.
  pub(super) fn dispatch_recent_ordinary(&mut self,direct:&Direct,writer:&crate::remote_store::StorageLock,
   authority:&RecentHistoryAuthority,cap:&QualifiedHistoryReactivation,p:&str,e:&Entry,now:u64,
   gap:Option<&mut ApplyGap>)->Result<Option<ManagedSingleOutcome>>{
   writer.verify()?;direct.w.require_exclusive_owner()?;direct.w.verify()?;
   ensure!(direct.mode==DirectMode::OneWay&&direct.s3_processor_route.is_none()&&direct.delete_remote&&e.kind=="file"&&e.valid()
    &&direct.management_baseline(p)?.is_none()&&direct.load_oneway_transform(p)?.is_none(),"recent Direct ordinary new path not qualified");
   let Store::Local(root)=&direct.store else{anyhow::bail!("recent actual Local root absent")};
   ensure!(direct.store.direct_owner_marker_matches(OWNER,&direct.owner)?,"recent management owner differs");
   let window=self.policy.history_recent_delete_seconds();
   let Some(dest)=BoundOrdinaryDestination::qualify_recent(&direct.store,&mut self.journal,authority,p,now,window)? else{return Ok(None)};
   // A reappearance is not an ordinary update to a live predecessor.
   // The still-recycled logical identity is taken from the durable lookup.
   let local=direct.w.path(p)?;
   use std::os::windows::fs::MetadataExt;
   let meta=local.symlink_metadata()?;
   ensure!(meta.is_file()&&meta.file_attributes()&0x400==0,"recent current source not ordinary");
   ensure!(direct.transforms.as_ref().map(|t|t.codec_tag_for_path(p)).transpose()?.is_none_or(|v|v=="plain"),"recent transformed route not qualified");
   let src=direct.source_for_upload(p,e,true)?;
   ensure!(src._generated.is_none()&&src.wire.is_none(),"recent source unexpectedly transformed");
   let generation=src.held.generation_fingerprint()?;
   let logical_b3:[u8;32]=::hex::decode(&e.hash)?.try_into().map_err(|_|anyhow::anyhow!("recent source digest extent"))?;
   let source=ReplacementSourcePlan{logical_id:dest.logical_id(),relative:p.into(),native_source_identity:generation.clone(),logical_bytes:e.size,logical_blake3:logical_b3,
    source_proof:proof(("CS/direct-recent-source/v1",dest.group_op(),p,&generation,e.size,logical_b3))?};
   let expected=cloudsync_base::ordinary_file::Identity{size:e.size,digest:e.hash.clone()};
   let stored=dest.path(p)?.to_owned();let parent=dest.parent_id().to_owned();
   let history=LocalHistoryTransport::open(&direct.store,&self.journal,authority.history(),authority.scope(),authority.owner())?;
   let owned=self.journal.require_owned_trash_root(authority.trash())?;
   let adapter=LocalOwnedRecycleAdapter::open(&direct.store,&self.journal,&owned,Some(authority.history()))?.with_destination(dest.clone())?;
   // Only the former current's new archive directory can be new. Any
   // older archived target directory must remain exact durable owned.
   let archive=cloudsync_base::remote_history::archive_path(p,now)?;
   let tail=archive.strip_prefix(".cloudsync-history/").context("recent archive scope")?;
   direct.invalidate_owner_browse_cache();
   let mut prefix=String::new();
   if let Some((dirs,_))=tail.rsplit_once('/'){
    for part in dirs.split('/'){
     if !prefix.is_empty(){prefix.push('/')}prefix.push_str(part);
     if let Some(id)=history.observe_fresh_directory(&self.journal,&prefix)?{
      let proof=cloudsync_engine::remote_history_transport::HistoryTransport::root(&history);
      self.journal.reserve_directory(proof,&prefix,&id)?;
      let ticket=self.journal.arm_directory_create(proof,&prefix,&id)?;
      let created=history.create_owned_directory(&self.journal,&ticket)?;
      self.journal.verify_created_directory(proof,ticket,&created)?;
     }
    }
   }
   let history=history.with_destination(dest.clone())?;
   direct.mutated_in_pass.store(true,Ordering::Relaxed);
   let positive_clock=std::cell::Cell::new(None);
   let Some((flow,lease))=cloudsync_engine::remote_history_journal::recycle_flow::reactivate_recent_group_held(&mut self.journal,&adapter,&history,authority,cap,&source,now,window,now,
    |plan|{writer.verify()?;direct.w.verify()?;src.held.verify_unchanged()?;ensure!(src.held.generation_fingerprint()?==plan.native_source_identity,"recent source generation changed");positive_clock.set(now_ms().ok());Ok(())},
    |ticket|{
     ensure!(ticket.plan().group_op==dest.group_op()&&ticket.plan().logical_id==dest.logical_id()&&ticket.plan().new_current_relative==p,"recent armed publication differs");
     let dispatch=crate::remote_store::DirectDispatch::default();
     let held=direct.store.direct_publish_local_new_bound_parent(&stored,&parent,&src.held,&expected,&dispatch)?;
     let(held,object)=held.history_publication_receipt(root,p,&stored,&expected)?;
     let exact_publication_proof=proof(("CS/direct-held-reactivate-publication/v1",authority.scope(),authority.owner(),dest.group_op(),ticket.source_proof(),&stored,&object,logical_b3))?;
     Ok((VerifiedReplacement{logical_id:source.logical_id,logical_bytes:e.size,logical_blake3:logical_b3,object,stored_relative:stored.clone(),exact_publication_proof},held))
    },|held,_|held.verify_history_publication_receipt(root,p,&stored,&expected))?
    else{anyhow::bail!("recent selected group changed after exact destination proof")};
   let stamp=lease.baseline_stamp(&expected)?;
   direct.commit_publication(p,e,&Entry::default(),stamp.clone(),None,Some(lease),None,None,None,gap)?;
   let projected=self.journal.confirmed_reactivation_projection(p)?.context("actual settled reactivation projection absent")?;
   ensure!(serde_json::to_vec(projected.publication())?==serde_json::to_vec(&flow.current)?,"actual reactivation receipt differs");
   let(actual,observed,pin)=direct.management_baseline(p)?.context("actual reactivated current index absent")?;
   ensure!(actual.same(e)&&observed==stamp&&pin==flow.current.object.object_id,"actual reactivated current index differs");
   self.journal.settle_reactivation_projected(&projected,proof(("CS/direct-reactivated-index-v1",direct.db.epoch()?,p,projected.op(),&actual,&observed,&pin))?)?;
   if !flow.needs_source_rescan{if let Some(observed)=positive_clock.get(){
    let _=self.journal.record_local_positive_upload(projected.current(),&src.held,&generation,observed);
   }}
   Ok(Some(if flow.needs_source_rescan{ManagedSingleOutcome::SourceRescan}else{ManagedSingleOutcome::Projected}))
  }
 }
impl DirectManagementPass{
 pub(super) fn recover_recent_projections(&mut self,direct:&Direct,writer:&crate::remote_store::StorageLock)->Result<()>{
  for p in self.journal.pending_reactivation_projection_paths(256)?{
   direct.invalidate_owner_browse_cache();
   writer.verify()?;direct.w.verify()?;
   let ticket=self.journal.confirmed_reactivation_projection(&p)?.context("confirmed recent projection absent")?;
   let publication=ticket.publication();
   let expected=cloudsync_base::ordinary_file::Identity{size:publication.logical_bytes,digest: ::hex::encode(publication.logical_blake3)};
   let Store::Local(remote)=&direct.store else{anyhow::bail!("confirmed recent Local root absent")};
   let lease=crate::remote_store::DirectPublishedLease::reobserve_committed_history(remote,&p,&publication.stored_relative,&expected,&publication.object)?;
   let stamp=lease.baseline_stamp(&expected)?;
   let (entry,actual_stamp,pin)=if let Some(actual)=direct.management_baseline(&p)?{
    // Reactivated predecessor was already projected as deleted: old live
    // baseline is never an admissible recovery case.
    ensure!(actual.0.kind=="file"&&actual.0.valid()&&actual.0.hash==expected.digest&&actual.0.size==expected.size
      &&actual.1==stamp&&actual.2==publication.object.object_id&&direct.load_oneway_transform(&p)?.is_none(),"confirmed recent current index differs");
    actual
   }else{
    let plan=ticket.source();let local=direct.w.path(&p)?;
    use std::os::windows::fs::MetadataExt;
    let meta=local.symlink_metadata()?;
    ensure!(meta.is_file()&&meta.file_attributes()&0x400==0,"confirmed recent source not ordinary");
    let source=DirectUploadInput::ordinary(&local,&direct.w.root)?;
    ensure!(source.held.generation_fingerprint()?==plan.native_source_identity,"confirmed recent source changed");
    let entry=direct.w.inspect(&p,None,true)?;source.held.verify_unchanged()?;
    ensure!(entry.kind=="file"&&entry.valid()&&entry.size==expected.size&&entry.hash==expected.digest
      &&entry.file_key==source.held.legacy_file_key()&&entry.modified==source.held.modified_ns()
      &&source.held.generation_fingerprint()?==plan.native_source_identity,"confirmed recent source Entry differs");
    direct.commit_publication(&p,&entry,&Entry::default(),stamp.clone(),None,Some(lease),None,None,None,None)?;
    let actual=direct.management_baseline(&p)?.context("confirmed recent index readback absent")?;
    ensure!(actual.0.same(&entry)&&actual.1==stamp&&actual.2==publication.object.object_id,"confirmed recent index readback differs");
    actual
   };
   self.journal.settle_reactivation_projected(&ticket,proof(("CS/direct-reactivated-recovered-index/v1",direct.db.epoch()?,&p,ticket.op(),&entry,&actual_stamp,&pin))?)?;
   self.recovered=true;
  }
  Ok(())
 }
}
