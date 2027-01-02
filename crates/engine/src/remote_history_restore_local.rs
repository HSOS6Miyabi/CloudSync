 //! Actual Windows local materialization with the existing pinned ordinary
 //! namespace/final inode primitives. No provider policy or catalog.
 use super::*;
 use cloudsync_base::{managed_local_security as security,model::Workspace};
 use std::{fs::{self,File},io::{Read,Write},path::{Path,PathBuf},os::windows::fs::OpenOptionsExt};
 use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_FLAG_OPEN_REPARSE_POINT};

 fn proof<T:serde::Serialize>(value:T)->Result<[u8;32]>{Ok(*blake3::hash(&serde_json::to_vec(&value)?).as_bytes())}
 fn absent(path:&Path)->Result<bool>{match path.symlink_metadata(){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(true),Ok(_)=>Ok(false),Err(e)=>Err(e.into())}}
 fn same_volume(a:&str,b:&str)->bool{
  a.split_once(':').zip(b.split_once(':')).is_some_and(|((v,_),(w,_))|v==w)
 }
 struct LocalPins{
  target:PathBuf,_parents:Vec<File>,_work:File,
 }
 fn local_pins(w:&Workspace,plan:&LocalRestorePlan)->Result<LocalPins>{
  plan.validate()?;w.require_exclusive_owner()?;w.verify()?;
  // The actual ordinary work parent is pinned; CREATE_NEW installs a
  // private ACL on the payload itself before any byte, even if ordinary
  // Direct workspace inheritance is broader. Do not retrofit user ACLs.
  let(work,root)= (cloudsync_base::model::ordinary_directory_lease(&w.work)?,cloudsync_base::model::ordinary_directory_full_identity(&w.root)?);
  ensure!(root==plan.local_root_id&&cloudsync_base::model::ordinary_directory_full_identity_handle(&work)?==plan.local_work_id&&same_volume(&root,&plan.local_work_id),"restore local work/root identity differs");
  let(target,parents)=cloudsync_store::remote_store::direct_local_path_lease(&w.root,&plan.relative)?.context("restore local parent absent")?;
  ensure!(target==w.path(&plan.relative)?&&cloudsync_base::model::ordinary_directory_full_identity_handle(parents.last().context("restore local held parent")?)?==plan.local_parent_id&&same_volume(&root,&plan.local_parent_id),"restore local actual parent differs");
  Ok(LocalPins{target,_parents:parents,_work:work})
 }
 pub fn prepare_local_restore_plan(w:&Workspace,prior:&LogicalIdentity,group_op:&str,relative:&str)->Result<LocalRestorePlan>{
  w.require_exclusive_owner()?;w.verify()?;
  ensure!(prior.state==crate::remote_history_logical_identity::IdentityState::Recycled&&matches!(&prior.member.stored,StoredMember::Ordinary{..}),"local ordinary restore predecessor differs");
  let local_root_id=cloudsync_base::model::ordinary_directory_full_identity(&w.root)?;
  let work=cloudsync_base::model::ordinary_directory_lease(&w.work)?;
  let local_work_id=cloudsync_base::model::ordinary_directory_full_identity_handle(&work)?;
  let(target,parents)=cloudsync_store::remote_store::direct_local_path_lease(&w.root,relative)?.context("restore local parent absent")?;
  let local_parent_id=cloudsync_base::model::ordinary_directory_full_identity_handle(parents.last().context("restore actual local parent")?)?;
  ensure!(target==w.path(relative)?&&same_volume(&local_root_id,&local_work_id)&&same_volume(&local_root_id,&local_parent_id)&&absent(&target)?,"local restore destination occupied/unknown volume");
  let local_absence=proof(("CS/local-restore-absence/v1",prior.scope,prior.owner,group_op,prior.logical_id,relative,&local_root_id,&local_work_id,&local_parent_id))?;
  let p=LocalRestorePlan{scope:prior.scope,owner:prior.owner,group_op:group_op.into(),logical_id:prior.logical_id,relative:relative.into(),
   local_root_id,local_parent_id,local_work_id,bytes:prior.member.logical_len,blake3:prior.member.logical_b3,local_absence};
  p.validate()?;Ok(p)
 }
 fn stage_path(w:&Workspace,plan:&LocalRestorePlan)->PathBuf{w.work.join(format!("restore-{}",plan.group_op))}
 fn stage_digest(file:&cloudsync_transfer_io::file::Exclusive,id:&str,plan:&LocalRestorePlan)->Result<()>{
  ensure!(security::full_file_identity_handle(file)?==id&&file.metadata()?.len()==plan.bytes,"restore owned stage identity/extent differs");
  let digest=cloudsync_base::ordinary_file::copy_checked(&mut file.reader(),&mut std::io::sink(),plan.bytes)?;
  ensure!(digest.size==plan.bytes&&digest.digest==hex(plan.blake3)&&security::full_file_identity_handle(file)?==id,"restore owned stage body differs");Ok(())
 }
 #[doc(hidden)] pub struct LocalRestoreLease{
  _pins:LocalPins,file:File,receipt:LocalRestoreReceipt,
 }
 impl LocalRestoreLease{
  #[doc(hidden)] pub fn receipt(&self)->&LocalRestoreReceipt{&self.receipt}
  #[doc(hidden)] pub fn verify(&self)->Result<()>{
   security::locked_path_matches(&self.file,&self._pins.target)?;
   ensure!(security::full_file_identity_handle(&self.file)?==self.receipt.native_id
    &&cloudsync_transfer_io::source::ordinary_generation_handle(&self.file)?==self.receipt.generation,"actual local restored member changed");Ok(())
  }
 }
 fn readback(pins:LocalPins,plan:&LocalRestorePlan,native_id:&str)->Result<LocalRestoreLease>{
  let mut file=File::options().read(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&pins.target)?;
  security::locked_path_matches(&file,&pins.target)?;
  ensure!(security::full_file_identity_handle(&file)?==native_id,"actual restored local native identity differs");
  let gen=cloudsync_transfer_io::source::ordinary_generation_handle(&file)?;
  let m=file.metadata()?;let digest=cloudsync_base::ordinary_file::copy_checked(&mut file,&mut std::io::sink(),plan.bytes)?;
  ensure!(digest.size==plan.bytes&&digest.digest==hex(plan.blake3)&&cloudsync_transfer_io::source::ordinary_generation_handle(&file)?==gen,"actual restored local bytes changed");
  let modified=m.modified().ok().and_then(|v|v.duration_since(std::time::UNIX_EPOCH).ok()).map(|v|v.as_nanos().min(u64::MAX as u128) as u64).unwrap_or_default();
  let key=cloudsync_base::model::ordinary_handle_identity(&file,false)?;
  let entry=cloudsync_base::model::Entry{kind:"file".into(),size:plan.bytes,hash:hex(plan.blake3),modified,file_key:key,..Default::default()};
  let result=LocalRestoreLease{_pins:pins,file,receipt:LocalRestoreReceipt{native_id:native_id.into(),generation:gen,entry}};
  result.verify()?;Ok(result)
 }
 /// Only a positively settled remote group can create one local final stage.
 /// The caller streams the exact committed logical object once, not a wire
 /// spool. Existing stage resume checks native ID and full B3, never copies
 /// an existing stage or silently replays an unknown final move.
 pub fn hydrate_confirmed_local_restore(w:&Workspace,journal:&mut HistoryJournal,mut ticket:ConfirmedRestoreProjection,
  fill:impl FnOnce(&mut dyn Write)->Result<cloudsync_base::ordinary_file::Identity>)->Result<(ConfirmedRestoreProjection,LocalRestoreLease)>{
  let p=ticket.plan().clone();let pins=local_pins(w,&p)?;
  let path=stage_path(w,&p);
  if ticket.phase()==1{
   ensure!(absent(&pins.target)?&&absent(&path)?,"restore destination or unique final stage already occupied");
   let arm=journal.arm_local_restore(&ticket,LocalRestoreActor::Hydrate)?;
   let stage=security::create_private_final_stage_io(&path)?;
   let id=security::full_file_identity_handle(&stage)?;
   journal.bind_local_restore_stage(&arm,&id)?;
   let actual=fill(&mut stage.writer())?;
   ensure!(actual.size==p.bytes&&actual.digest==hex(p.blake3),"restored remote body differs");
   stage.sync_all()?;stage_digest(&stage,&id,&p)?;
   ticket=journal.confirmed_local_restore(&p.relative)?.context("restore stage binding absent")?;
   journal.seal_local_restore_stage(&ticket,&id,p.bytes,p.blake3)?;
   ticket=journal.confirmed_local_restore(&p.relative)?.context("restore sealed stage absent")?;
   // Keep the original exclusively held stage through dispatch.
   ensure!(absent(&pins.target)?,"restore target occupied after staging");
   w.verify()?;security::locked_path_matches(&stage,&path)?;
   journal.arm_local_restore_publish(&ticket)?;
   security::rename_locked(&stage,&pins.target)?;drop(stage);
   cloudsync_base::model::sync_dir(pins.target.parent().context("local restore target parent")?)?;
   ticket=journal.confirmed_local_restore(&p.relative)?.context("restore final arm absent")?;
  }else if matches!(ticket.phase(),3|4){
   ensure!(ticket.actor()==Some("hydrate")&&absent(&pins.target)?,"restore interrupted stage not safely resumable");
   let id=ticket.stage_id().context("restore stage native identity absent")?.to_owned();
   // Positive same held stage with complete bytes only. Partial or unknown
   // stages remain durable evidence; no new stage or repeat download.
   let stage=security::open_move_io(&path,false)?;
   security::private_file_locked(&stage)?;security::locked_path_matches(&stage,&path)?;
   stage_digest(&stage,&id,&p)?;
   if ticket.phase()==3{
    journal.seal_local_restore_stage(&ticket,&id,p.bytes,p.blake3)?;
    ticket=journal.confirmed_local_restore(&p.relative)?.context("restore sealed stage absent")?;
   }
   ensure!(absent(&pins.target)?,"restore target occupied before resume");
   w.verify()?;journal.arm_local_restore_publish(&ticket)?;
   security::rename_locked(&stage,&pins.target)?;drop(stage);
   cloudsync_base::model::sync_dir(pins.target.parent().context("local restored target parent")?)?;
   ticket=journal.confirmed_local_restore(&p.relative)?.context("restore publication arm absent")?;
  }
  // Phase5 recovery is observation only: if the exact stage has not reached
  // the final name, HOLD. No fallback move or new write. Phase2 unborn/unknown
  // stage and native actor require their own exact owner recovery.
  ensure!(matches!(ticket.phase(),5|6)&&ticket.actor()==Some("hydrate"),"local restore actor/phase unresolved");
  ensure!(absent(&path)?,"restore unique stage retained or conflicting");
  let id=ticket.stage_id().context("local restored native ID absent")?.to_owned();
  let lease=readback(pins,&p,&id)?;
  if ticket.phase()==5{
   journal.confirm_local_restore(&ticket,lease.receipt())?;
   ticket=journal.confirmed_local_restore(&p.relative)?.context("local restore confirmed receipt absent")?;
  }else{ensure!(ticket.local()==Some(lease.receipt()),"local restore positive receipt changed")}
  Ok((ticket,lease))
 }
