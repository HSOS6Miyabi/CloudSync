//! Detached, cooperative native Local history and recycle-group census.
//! Native workers receive only the owned read-only metadata proof and actual
//! observed root; they hold no SQLite state or writer authority across awaits.
use super::*;
use crate::remote_history_journal::{HistoryReadView,detached_read::DetachedHistoryMetadata};
use cloudsync_base::{
 remote_history::HistoryInventory,
 remote_recycle::{RecycledGroupOrigin,RecycledGroupRecord,RecycleGroupInventory},
 snapshot_policy::BrowseSnapshotLimits,
};
use std::{collections::BTreeMap,time::{Duration,Instant}};
use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY,FILE_ATTRIBUTE_REPARSE_POINT};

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
 canonical_prefix:Vec<u16>,
 _parents:Vec<File>,held:File,entries:BatchDirIter,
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
  let canonical_prefix=canonical_parent_prefix_utf16(&folder)?;
  Ok(DirectoryFrame{inside,folder,expected,canonical_prefix,_parents:parents,held,entries:BatchDirIter::new()})
 }
 fn verify_leaf_in_frame(&self,frame:&DirectoryFrame,leaf_utf16:&[u16],relative:&str,
  record:&cloudsync_base::remote_history::ArchivedVersion,path_buf:&mut Vec<u16>)->Result<()>{
  let first=observe_leaf_in_held_parent(&frame.held,&frame.canonical_prefix,leaf_utf16,relative,path_buf)?;
  ensure!(first.relative==record.archive_relative&&first.object_id==record.object_id&&first.object_version==record.object_version&&
   first.stored_bytes==record.stored_bytes&&record.stored_bytes.is_some(),"detached native receipt differs from exact recorded archive");
  Ok(())
 }
 /// Every native receipt in each full sweep is matched against the same
 /// committed, length-qualified metadata row. Uses native batch directory
 /// enumeration (`FileFullDirectoryInfo`) and parent-handle-relative
 /// `NtCreateFile` leaf observation with cooperative yielding and cancellation.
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
  let mut path_buf=Vec::with_capacity(32768);
  for _ in 0..2{
   ensure!(!cancelled(),"detached native history cancelled");
   let mut matched=vec![false;versions.len()];
   let mut seen=0usize;
   let mut stack=vec![self.open_directory(String::new())?];
   let mut operations=0usize;let mut slice=Instant::now();
   while !stack.is_empty(){
    ensure!(!cancelled(),"detached native history cancelled");
    let next={
     let frame=stack.last_mut().context("detached stack unavailable")?;
     frame.entries.next_entry(&frame.held)?
    };
    if let Some((leaf,leaf_utf16,attrs))=next{
     let frame=stack.last().context("detached parent frame unavailable")?;
     if frame.inside.is_empty()&&leaf==MARKER{continue;}
     ensure!(attrs&FILE_ATTRIBUTE_REPARSE_POINT==0,"detached history encountered reparse point");
     seen=seen.checked_add(1).context("detached native census overflow")?;
     ensure!(seen<=MAX_HISTORY_ENTRIES,"detached native census count exceeds bound");
     let child=if frame.inside.is_empty(){leaf}else{format!("{}/{leaf}",frame.inside)};
     ensure!(cloudsync_base::model::valid_path(&child)&&!cloudsync_base::model::has_reserved_dot_segment(&child),"unrecognized history path");
     if attrs&FILE_ATTRIBUTE_DIRECTORY!=0{
      stack.push(self.open_directory(child)?);
     }else{
      ensure!(attrs&(0x1000|0x40000|0x400000)==0,"detached history encountered nonlocal placeholder");
      let relative=format!("{HISTORY_ROOT}/{child}");
      let position=*index.get(relative.as_str()).context("native archive absent from detached journal")?;
      ensure!(!matched[position],"duplicate native history leaf");
      #[cfg(test)] crate::remote_history_journal::flow::history_read_meter::native_leaf();
      self.verify_leaf_in_frame(frame,&leaf_utf16,&relative,&versions[position],&mut path_buf)?;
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

/// Detached, cooperative native Local CS-owned recycle-group census.
/// Holds no SQLite connection or writer lock across awaits; re-verifies the
/// committed recycle group metadata at the owner's fresh readonly snapshot
/// before building the authoritative `RecycleGroupInventory`.
pub struct DetachedLocalRecycleRead{
 adapter:LocalOwnedRecycleAdapter,
 sequence:u64,
 records:Vec<RecycledGroupRecord>,
 directories:BTreeMap<String,String>,
}
pub struct CompletedLocalRecycleRead{
 adapter:LocalOwnedRecycleAdapter,
 sequence:u64,
 records:Vec<RecycledGroupRecord>,
 leaves:Vec<HistoryObjectReceipt>,
}
impl LocalOwnedRecycleAdapter{
 pub fn prepare_detached_recycle_read(self,journal:&HistoryReadView<'_>,
  cancelled:impl Fn()->bool)->Result<DetachedLocalRecycleRead>{
  ensure!(journal.scope()==self.scope()&&journal.owner()==self.owner(),"detached recycle scope differs");
  ensure!(!cancelled(),"detached recycle read cancelled");
  let(sequence,records)=self.current_records_readonly(journal)?;
  ensure!(!cancelled(),"detached recycle read cancelled");
  let mut directories=BTreeMap::new();
  let root_id=self.trash.verify_directory_readonly(journal,"")?;
  directories.insert(String::new(),root_id);
  let prefix=format!("{}/",LocalOwnedNamespace::Trash.directory());
  for rec in &records{
   ensure!(!cancelled(),"detached recycle directory capture cancelled");
   for receipt in &rec.receipts{
    if let cloudsync_base::remote_history::HistoryGroupLocation::Recycled{locator,..}=&receipt.location{
     let tail=locator.strip_prefix(&prefix).context("detached recycle leaf outside owned trash")?;
     let parent=tail.rsplit_once('/').map_or("",|(p,_)|p);
     if !parent.is_empty()&&!directories.contains_key(parent){
      let mut acc=String::new();
      for seg in parent.split('/'){
       if !acc.is_empty(){acc.push('/');}
       acc.push_str(seg);
       if !directories.contains_key(&acc){
        let dir_id=self.trash.verify_directory_readonly(journal,&acc)?;
        directories.insert(acc.clone(),dir_id);
       }
      }
     }
    }
   }
  }
  Ok(DetachedLocalRecycleRead{adapter:self,sequence,records,directories})
 }
}
impl DetachedLocalRecycleRead{
 fn open_directory(&self,inside:String)->Result<DirectoryFrame>{
  let depth=if inside.is_empty(){0}else{inside.split('/').count()};
  ensure!(depth<=128,"detached recycle census depth exceeds bound");
  let prefix=LocalOwnedNamespace::Trash.directory();
  let relative=if inside.is_empty(){prefix.to_owned()}else{format!("{prefix}/{inside}")};
  let expected=self.directories.get(&inside).context("unrecognized owned trash directory")?.to_owned();
  let(folder,parents)=direct_local_path_lease(&self.adapter.trash.root,&relative)?.context("detached trash directory unavailable")?;
  let expected_parent=if inside.is_empty(){self.adapter.trash.proof.root_id.as_str()}else{
   self.directories.get(inside.rsplit_once('/').map_or("",|(p,_)|p)).context("detached trash parent missing")?.as_str()
  };
  ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(parents.last().context("detached held trash parent")?)?==expected_parent,
   "detached trash parent identity changed");
  let held=cloudsync_base::model::ordinary_directory_lease(&folder)?;
  ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(&held)?==expected,"detached trash directory changed");
  let canonical_prefix=canonical_parent_prefix_utf16(&folder)?;
  Ok(DirectoryFrame{inside,folder,expected,canonical_prefix,_parents:parents,held,entries:BatchDirIter::new()})
 }
 pub(crate) async fn sweep(self,cancelled:impl Fn()->bool+Send+Sync)->Result<CompletedLocalRecycleRead>{
  ensure!(!cancelled(),"detached native recycle cancelled");
  let _root=self.adapter.trash.lease()?;
  let prefix=LocalOwnedNamespace::Trash.directory();
  let marker=LocalOwnedNamespace::Trash.marker();
  let mut path_buf=Vec::with_capacity(32768);
  let mut pass_results:[Option<Vec<HistoryObjectReceipt>>;2]=[None,None];
  for slot in &mut pass_results{
   ensure!(!cancelled(),"detached native recycle cancelled");
   let mut rows=Vec::new();
   let mut seen=0usize;
   let mut stack=vec![self.open_directory(String::new())?];
   let mut operations=0usize;let mut slice=Instant::now();
   while !stack.is_empty(){
    ensure!(!cancelled(),"detached native recycle cancelled");
    let next={
     let frame=stack.last_mut().context("detached recycle stack unavailable")?;
     frame.entries.next_entry(&frame.held)?
    };
    if let Some((leaf,leaf_utf16,attrs))=next{
     let frame=stack.last().context("detached recycle parent frame unavailable")?;
     if frame.inside.is_empty()&&leaf==marker{continue;}
     ensure!(attrs&FILE_ATTRIBUTE_REPARSE_POINT==0,"detached recycle encountered reparse point");
     seen=seen.checked_add(1).context("detached recycle census overflow")?;
     ensure!(seen<=MAX_HISTORY_ENTRIES,"detached recycle census count exceeds bound");
     let child=if frame.inside.is_empty(){leaf}else{format!("{}/{leaf}",frame.inside)};
     if attrs&FILE_ATTRIBUTE_DIRECTORY!=0{
      stack.push(self.open_directory(child)?);
     }else{
      ensure!(!frame.inside.is_empty(),"detached recycle leaf lacks owned group directory");
      ensure!(attrs&(0x1000|0x40000|0x400000)==0,"detached recycle encountered nonlocal placeholder");
      let full=format!("{prefix}/{child}");
      rows.push(observe_leaf_in_held_parent(&frame.held,&frame.canonical_prefix,&leaf_utf16,&full,&mut path_buf)?);
     }
    }else{
     let frame=stack.pop().context("detached recycle frame lost")?;
     ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(&frame.held)?==frame.expected&&
      cloudsync_base::model::ordinary_directory_full_identity(&frame.folder)?==frame.expected,"detached recycle directory replaced during census");
    }
    operations+=1;
    if operations>=32||slice.elapsed()>=Duration::from_millis(5){
     tokio::task::yield_now().await;
     ensure!(!cancelled(),"detached native recycle cancelled");
     operations=0;slice=Instant::now();
    }
   }
   rows.sort_by(|a,b|a.relative.cmp(&b.relative));
   let _=self.adapter.trash.lease()?;
   *slot=Some(rows);
  }
  let first=pass_results[0].take().context("detached recycle first pass missing")?;
  let second=pass_results[1].take().context("detached recycle second pass missing")?;
  ensure!(first==second,"detached recycle census changed");
  ensure!(!cancelled(),"detached native recycle cancelled");
  Ok(CompletedLocalRecycleRead{adapter:self.adapter,sequence:self.sequence,records:self.records,leaves:second})
 }
}
impl CompletedLocalRecycleRead{
 pub fn finish(self,journal:&HistoryReadView<'_>,cancelled:impl Fn()->bool)->Result<RecycleGroupInventory>{
  ensure!(!cancelled(),"detached recycle read cancelled");
  ensure!(journal.scope()==self.adapter.scope()&&journal.owner()==self.adapter.owner(),"detached recycle finish scope differs");
  let after=self.adapter.current_records_readonly(journal)?;
  ensure!(after==(self.sequence,self.records),"detached recycle metadata changed during physical census");
  ensure!(!cancelled(),"detached recycle read cancelled");
  let inventory=owned_recycle_inventory(self.adapter.scope(),self.adapter.owner(),after.0,after.1,self.leaves)?;
  inventory.require_binding(self.adapter.scope(),self.adapter.owner(),RecycledGroupOrigin::Managed)?;
  Ok(inventory)
 }
}

impl crate::owner_control_ipc::DetachedRecycleBrowsePlan for DetachedLocalRecycleRead{
 type Completed=CompletedLocalRecycleRead;
 fn sweep(self,cancel:crate::owner_control_ipc::BrowseCancelToken)->crate::owner_control_ipc::BrowseObserveFuture<Self::Completed>{
  Box::pin(async move{DetachedLocalRecycleRead::sweep(self,||cancel.is_cancelled()).await})
 }
}
