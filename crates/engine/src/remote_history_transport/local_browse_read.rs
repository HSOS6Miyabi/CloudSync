//! Detached, cooperative native Local history census. The native worker
//! receives only the owned read-only metadata proof and actual observed
//! root; it holds no SQLite state or writer authority.
use super::*;
use crate::remote_history_journal::{HistoryReadView,detached_read::DetachedHistoryMetadata};
use cloudsync_base::{remote_history::HistoryInventory,snapshot_policy::BrowseSnapshotLimits};
use std::{collections::BTreeMap,time::{Duration,Instant}};

pub struct DetachedLocalHistoryRead{
 transport:LocalHistoryTransport,
 metadata:DetachedHistoryMetadata,
}
pub struct CompletedLocalHistoryRead{
 transport:LocalHistoryTransport,
 metadata:DetachedHistoryMetadata,
}
impl LocalHistoryTransport{
 /// Captured at the actual live owner's already-qualified, readonly
 /// state snapshot. Move this plan into a separate async task only after
 /// the borrow and native proof are established.
 pub fn prepare_detached_history_read(self,journal:&HistoryReadView<'_>,limits:BrowseSnapshotLimits,
  cancelled:impl Fn()->bool)->Result<DetachedLocalHistoryRead>{
  ensure!(self.current.is_none()&&self.destination.is_none()&&
   journal.scope()==self.scope&&journal.owner()==self.owner,"detached history owner or archive mode differs");
  ensure!(!cancelled(),"detached history read cancelled");
  let _root=self.lease()?;
  let metadata=journal.capture_detached_history_metadata(&self.proof,limits,&cancelled)?;
  ensure!(!cancelled(),"detached history read cancelled");
  Ok(DetachedLocalHistoryRead{transport:self,metadata})
 }
}
struct DirectoryFrame{
 inside:String,folder:PathBuf,expected:String,
 _parents:Vec<File>,held:File,entries:fs::ReadDir,
}
impl DetachedLocalHistoryRead{
 fn open_directory(&self,inside:String)->Result<DirectoryFrame>{
  let depth=if inside.is_empty(){0}else{inside.split('/').count()};
  ensure!(depth<=128,"detached history census depth exceeds bound");
  let relative=if inside.is_empty(){HISTORY_ROOT.to_owned()}else{format!("{HISTORY_ROOT}/{inside}")};
  let expected=self.metadata.directory_id(&inside)?.to_owned();
  let(folder,parents)=direct_local_path_lease(&self.transport.root,&relative)?.context("detached archive directory unavailable")?;
  let expected_parent=if inside.is_empty(){self.metadata.proof().root_id.as_str()}else{
   self.metadata.directory_id(inside.rsplit_once('/').map_or("",|(p,_)|p))?
  };
  ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(parents.last().context("detached held archive parent")?)?==expected_parent,
   "detached history parent identity changed");
  let held=cloudsync_base::model::ordinary_directory_lease(&folder)?;
  ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(&held)?==expected,"detached history directory changed");
  let entries=fs::read_dir(&folder)?;
  Ok(DirectoryFrame{inside,folder,expected,_parents:parents,held,entries})
 }
 fn verify_leaf(&self,relative:&str,parent_id:&str,record:&cloudsync_base::remote_history::ArchivedVersion)->Result<()>{
  let declared=self.transport.archive_path(relative)?;
  let(actual,parents)=direct_local_path_lease(&self.transport.root,relative)?.context("detached archive leaf unavailable")?;
  ensure!(actual==declared&&cloudsync_base::model::ordinary_directory_full_identity_handle(parents.last().context("detached leaf parent")?)?==parent_id,
   "detached leaf path or parent changed");
  let held=open_observe(&actual)?;
  let first=receipt(&held,relative)?;
  security::locked_path_matches(&held,&actual)?;
  ensure!(receipt(&held,relative)?==first,"detached archive native generation changed");
  ensure!(first.relative==record.archive_relative&&first.object_id==record.object_id&&first.object_version==record.object_version&&
   first.stored_bytes==record.stored_bytes&&record.stored_bytes.is_some(),"detached native receipt differs from exact recorded archive");
  Ok(())
 }
 /// Every native receipt in each full sweep is matched against the same
 /// committed, length-qualified metadata row. This is equivalent to two
 /// equal native receipt vectors without retaining/cloning either vector.
 /// Yield after a bounded number of metadata operations or a short time
 /// slice; cancellation checks run before native work and after yields.
 /// No Tokio blocking pool, ad-hoc thread, data read, file copy, or SQL
 /// borrow survives into this future.
 pub(crate) async fn sweep(self,cancelled:impl Fn()->bool+Send+Sync)->Result<CompletedLocalHistoryRead>{
  ensure!(!cancelled(),"detached native history cancelled");
  let _root=self.transport.lease()?;
  let versions=self.metadata.versions();
  let mut index=BTreeMap::new();
  for(i,version) in versions.iter().enumerate(){
   ensure!(!cancelled(),"detached history index cancelled");
   ensure!(index.insert(version.archive_relative.as_str(),i).is_none(),"detached history duplicate recorded path");
  }
  for _ in 0..2{
   ensure!(!cancelled(),"detached native history cancelled");
   let mut matched=vec![false;versions.len()];
   let mut seen=0usize;
   let mut stack=vec![self.open_directory(String::new())?];
   let mut operations=0usize;let mut slice=Instant::now();
   while !stack.is_empty(){
    ensure!(!cancelled(),"detached native history cancelled");
    let next=stack.last_mut().context("detached stack unavailable")?.entries.next();
    if let Some(entry)=next{
     let entry=entry?;
     let frame=stack.last().context("detached parent frame unavailable")?;
     let leaf=entry.file_name().into_string().map_err(|_|anyhow::anyhow!("non-Unicode history entry"))?;
     if frame.inside.is_empty()&&leaf==MARKER{continue;}
     seen=seen.checked_add(1).context("detached native census overflow")?;
     ensure!(seen<=MAX_HISTORY_ENTRIES,"detached native census count exceeds bound");
     let child=if frame.inside.is_empty(){leaf}else{format!("{}/{leaf}",frame.inside)};
     ensure!(cloudsync_base::model::valid_path(&child)&&!cloudsync_base::model::has_reserved_dot_segment(&child),"unrecognized history path");
     if entry.file_type()?.is_dir(){
      stack.push(self.open_directory(child)?);
     }else{
      let relative=format!("{HISTORY_ROOT}/{child}");
      let position=*index.get(relative.as_str()).context("native archive absent from detached journal")?;
      ensure!(!matched[position],"duplicate native history leaf");
      #[cfg(test)] crate::remote_history_journal::flow::history_read_meter::native_leaf();
      self.verify_leaf(&relative,&frame.expected,&versions[position])?;
      matched[position]=true;
     }
    }else{
     let frame=stack.pop().context("detached history frame lost")?;
     ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(&frame.held)?==frame.expected&&
      cloudsync_base::model::ordinary_directory_full_identity(&frame.folder)?==frame.expected,"detached directory replaced during census");
    }
    operations+=1;
    if operations>=32||slice.elapsed()>=Duration::from_millis(5){
     tokio::task::yield_now().await;
     ensure!(!cancelled(),"detached native history cancelled");
     operations=0;slice=Instant::now();
    }
   }
   ensure!(matched.into_iter().all(|found|found),"detached archive census missing recorded version");
   let _=self.transport.lease()?;
   #[cfg(test)] crate::remote_history_journal::flow::history_read_meter::native_pass();
  }
  drop(index);
  ensure!(!cancelled(),"detached native history cancelled");
  Ok(CompletedLocalHistoryRead{transport:self.transport,metadata:self.metadata})
 }
}
impl CompletedLocalHistoryRead{
 /// Only after both native passes, re-submit this owned proof to the
 /// actual owner for a fresh authenticated readonly state snapshot.
 /// A stale/cancelled proof never becomes an inventory or mutation receipt.
 pub fn finish(self,journal:&HistoryReadView<'_>,cancelled:impl Fn()->bool)->Result<HistoryInventory>{
  ensure!(!cancelled(),"detached history read cancelled");
  let _root=self.transport.lease()?;
  self.metadata.verify_current(journal,&cancelled)?;
  let _=self.transport.lease()?;
  ensure!(!cancelled(),"detached history read cancelled");
  let scope=self.metadata.scope();let owner=self.metadata.owner();let sequence=self.metadata.sequence();
  HistoryInventory::from_complete_observation(scope,owner,sequence,self.metadata.into_versions(),true)
 }
}

impl crate::owner_control_ipc::DetachedHistoryBrowsePlan for DetachedLocalHistoryRead{
 type Completed=CompletedLocalHistoryRead;
 fn sweep(self,cancel:crate::owner_control_ipc::BrowseCancelToken)->crate::owner_control_ipc::BrowseObserveFuture<Self::Completed>{
  Box::pin(async move{DetachedLocalHistoryRead::sweep(self,||cancel.is_cancelled()).await})
 }
}
