 //! Actual Direct owner local restore projection. Shared journal/transport
 //! retains all group and local phase evidence; only Existing Direct index
 //! projection and Store primitive adaptation are here.
 use super::*;
 use crate::remote_history_journal::restore_projection::{ConfirmedRestoreProjection,LocalRestorePlan};
 use crate::remote_history_journal::restore_projection::local::{prepare_local_restore_plan,hydrate_confirmed_local_restore};
 use crate::remote_history_transport::HistoryObjectReceipt;
 use crate::remote_history_logical_identity::StoredMember;

 impl DirectManagementPass{
  /// Called only by the actual owner under current selection/rules, before
  /// remote restore arm. Local target must be absent under held exact parent;
  /// user chooses logical name only. Native candidate selection is optional
  /// and cannot supply remote authority.
  pub(super) fn prepare_direct_local_restore(&self,direct:&Direct,writer:&crate::remote_store::StorageLock,
   record:&cloudsync_base::remote_recycle::RecycledGroupRecord,target:&cloudsync_base::remote_history::HistoryGroupRestorePlan)->Result<LocalRestorePlan>{
   writer.verify()?;direct.w.require_exclusive_owner()?;direct.w.verify()?;
   ensure!(direct.mode==DirectMode::OneWay&&direct.s3_processor_route.is_none()&&direct.store.direct_owner_marker_matches(OWNER,&direct.owner)?,"local restore actual Direct owner differs");
   let relative=target.target_relatives.last().context("restore current logical destination absent")?;
   ensure!(!direct.read_rules()?.excludes(relative)&&!direct.protected_missing(relative)?&&direct.management_baseline(relative)?.is_none()&&direct.load_oneway_transform(relative)?.is_none()&&direct.transforms.as_ref().map(|t|t.codec_tag_for_path(relative)).transpose()?.is_none_or(|v|v=="plain"),"local restore destination already indexed or transformed");
   let prior=self.journal.restore_prior_member(record)?;
   ensure!(record.plan.restore_plan(target.choice.clone())?==*target,"local restore target plan differs");
   prepare_local_restore_plan(&direct.w,&prior,&record.group_op,relative)
  }
  /// After true remote group settlement (or crash), use the one common local
  /// final stage and existing index writer. No normal upload replay.
  pub(super) fn project_direct_restore(&mut self,direct:&Direct,writer:&crate::remote_store::StorageLock,ticket:ConfirmedRestoreProjection)->Result<()>{
   writer.verify()?;direct.w.require_exclusive_owner()?;direct.w.verify()?;
   ensure!(direct.store.direct_owner_marker_matches(OWNER,&direct.owner)?,"restore actual Direct owner differs");
   let p=ticket.plan().relative.clone();
   ensure!(!direct.read_rules()?.excludes(&p)&&!direct.protected_missing(&p)?&&direct.load_oneway_transform(&p)?.is_none(),"restored logical target excluded/protected/transformed");
   if ticket.phase()<6{ensure!(direct.management_baseline(&p)?.is_none(),"pending local restore target index occupied before materialization"); }
   let expected=crate::ordinary_file::Identity{size:ticket.plan().bytes,digest: ::hex::encode(ticket.plan().blake3)};
   let StoredMember::Ordinary{stored_relative,object_id,object_version,stored_bytes}=&ticket.current().member.stored else{anyhow::bail!("restored packed member requires catalog")};
   ensure!(Direct::remote_file_path(&p)?==*stored_relative&&*stored_bytes==expected.size,"actual restored encoded current locator differs");
   let stored=stored_relative.clone();
   let committed=HistoryObjectReceipt{relative:p.clone(),object_id:object_id.clone(),object_version:object_version.clone(),stored_bytes:Some(*stored_bytes)};
   let Store::Local(remote)=&direct.store else{anyhow::bail!("actual local restore Store unqualified")};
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
   self.journal.settle_local_restore_projection(&ticket,proof(("CS/direct-local-restore-index-v1",direct.db.epoch()?,&p,ticket.terminal(),local.receipt(),&actual,&actual_stamp,&pin))?)?;
   self.recovered=true;
   Ok(())
  }
  pub(super) fn recover_local_restore_projections(&mut self,direct:&Direct,writer:&crate::remote_store::StorageLock)->Result<()>{
   for p in self.journal.pending_local_restore_paths(256)?{
    let ticket=self.journal.confirmed_local_restore(&p)?.context("local restore projection absent")?;
    self.project_direct_restore(direct,writer,ticket)?;
   }
   Ok(())
  }
 }
