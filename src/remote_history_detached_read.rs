//! Owned, bounded read-only metadata for a detached native history census.
//! Created only inside the existing authenticated READ_ONLY authority
//! snapshot. It contains no connection, transaction, writer token, or
//! dispatch/cleanup authorization and can cross the async worker boundary.
use super::*;
use cloudsync_base::snapshot_policy::BrowseSnapshotLimits;
use std::collections::BTreeMap;

#[derive(PartialEq,Eq)]
struct DirectoryIdentity{ id:String,parent:String }

pub(crate) struct DetachedHistoryMetadata{
 scope:[u8;32],owner:[u8;32],proof:ScopeProof,sequence:u64,
 versions:Vec<ArchivedVersion>,directories:BTreeMap<String,DirectoryIdentity>,
 limits:BrowseSnapshotLimits,
}
fn readonly(view:&HistoryReadView<'_>)->Result<()>{
 let query_only:bool=view.conn.pragma_query_value(None,"query_only",|r|r.get(0))?;
 ensure!(query_only&&view.conn.is_readonly(rusqlite::DatabaseName::Main)?,
  "detached history metadata requires actual read-only authority");
 Ok(())
}
fn extent(version:&ArchivedVersion)->usize{
 [&version.original_relative,&version.archive_relative,&version.object_id,&version.object_version]
  .into_iter().map(String::capacity).fold(0usize,usize::saturating_add)
}
fn directory_visit(view:&HistoryReadView<'_>,proof:&ScopeProof,cancelled:impl Fn()->bool,
 mut visit:impl FnMut(String,DirectoryIdentity)->Result<()>)->Result<()>{
 view.require_owned_root(proof)?;
 let mut stmt=view.conn.prepare("SELECT relative,path_guard,parent_id,directory_id FROM remote_history_directory
  WHERE scope=?1 AND phase=2 ORDER BY path_guard")?;
 let rows=stmt.query_map([hex(view.scope)],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,
  r.get::<_,String>(2)?,r.get::<_,String>(3)?)))?;
 for row in rows{
  ensure!(!cancelled(),"history directory metadata cancelled");
  let(relative,guard,parent,id)=row?;
  ensure!(guard==relative.to_lowercase()&&wps365_sdk::model::valid_path(&relative)&&
   !wps365_sdk::model::has_reserved_dot_segment(&relative)&&
   relative.split('/').count()<=128&&relative.split('/').all(|s|s.encode_utf16().count()<=255)&&
   identity(&parent)&&identity(&id)&&parent!=id,"history directory proof differs");
  visit(relative,DirectoryIdentity{id,parent})?;
 }
 ensure!(!cancelled(),"history directory metadata cancelled");
 Ok(())
}
impl HistoryReadView<'_>{
 /// Capture only the actual committed metadata and exact owned directory
 /// ledger, not file contents or a second archive inventory. Explicit
 /// oversize status is HOLD here; legacy qualified listing remains intact.
 pub(crate) fn capture_detached_history_metadata(&self,proof:&ScopeProof,limits:BrowseSnapshotLimits,
  cancelled:impl Fn()->bool)->Result<DetachedHistoryMetadata>{
  readonly(self)?;limits.validate()?;
  let mut versions=Vec::new();
  let mut strings=0usize;
  let sequence=self.archive_metadata_visit(proof,&cancelled,|version|{
   // A Windows Local physical receipt always has an exact stored length.
   // Do not turn missing metadata into a two-sweep equality assumption.
   ensure!(version.stored_bytes.is_some(),"detached Local history requires exact native length");
   ensure!(versions.len()<limits.max_rows_per_snapshot,"detached history row bound exceeded");
   versions.try_reserve(1)?;
   strings=strings.saturating_add(extent(&version));
   // Include a conservative reserve for the worker's borrowed path index,
   // seen flags, and B-tree bookkeeping. No file inventory clones.
   let bytes=strings.saturating_add(versions.capacity().saturating_mul(std::mem::size_of::<ArchivedVersion>()))
    .saturating_add((versions.len()+1).saturating_mul(128));
   ensure!(bytes<=limits.max_bytes_per_snapshot,"detached history memory bound exceeded");
   versions.push(version);Ok(())
  })?;
  let mut bytes=strings.saturating_add(versions.capacity().saturating_mul(std::mem::size_of::<ArchivedVersion>()))
   .saturating_add(versions.len().saturating_mul(128));
  let mut directories:BTreeMap<String,DirectoryIdentity>=BTreeMap::new();
  directory_visit(self,proof,&cancelled,|relative,entry|{
   ensure!(directories.len()<limits.max_rows_per_snapshot,"detached history directory bound exceeded");
   let parent=relative.rsplit_once('/').map(|(parent,_)|parent).unwrap_or("");
   let actual_parent=if parent.is_empty(){proof.history_folder_id.as_str()}else{
    directories.get(parent).context("owned history parent proof missing")?.id.as_str()
   };
   ensure!(entry.parent==actual_parent,"detached history parent proof differs");
   bytes=bytes.saturating_add(relative.capacity()).saturating_add(entry.id.capacity())
    .saturating_add(entry.parent.capacity()).saturating_add(128);
   ensure!(bytes<=limits.max_bytes_per_snapshot,"detached history directory memory bound exceeded");
   ensure!(directories.insert(relative,entry).is_none(),"duplicate history directory proof");Ok(())
  })?;
  Ok(DetachedHistoryMetadata{scope:self.scope,owner:self.owner,proof:proof.clone(),sequence,
   versions,directories,limits})
 }
}
impl DetachedHistoryMetadata{
 pub(crate) fn scope(&self)->[u8;32]{self.scope}
 pub(crate) fn owner(&self)->[u8;32]{self.owner}
 pub(crate) fn proof(&self)->&ScopeProof{&self.proof}
 pub(crate) fn sequence(&self)->u64{self.sequence}
 pub(crate) fn versions(&self)->&[ArchivedVersion]{&self.versions}
 pub(crate) fn directory_id(&self,relative:&str)->Result<&str>{
  if relative.is_empty(){Ok(&self.proof.history_folder_id)}
  else{Ok(&self.directories.get(relative).context("directory not owned by detached read plan")?.id)}
 }
 /// Independently read the owner-qualified state again after native sweeps.
 /// Compare each actual canonical row directly, not a second retained Vec
 /// or a whole-inventory serialization/hash; directory additions invalidate
 /// the observation even if the archive version count is unchanged.
 pub(crate) fn verify_current(&self,view:&HistoryReadView<'_>,cancelled:impl Fn()->bool)->Result<()>{
  readonly(view)?;
  ensure!(view.scope()==self.scope&&view.owner()==self.owner,"detached history actual owner changed");
  view.require_owned_root(&self.proof)?;
  let mut i=0usize;
  let sequence=view.archive_metadata_visit(&self.proof,&cancelled,|version|{
   ensure!(i<self.limits.max_rows_per_snapshot&&self.versions.get(i)==Some(&version),
    "detached history archive metadata changed");
   i+=1;Ok(())
  })?;
  ensure!(sequence==self.sequence&&i==self.versions.len(),"detached history archive sequence or size changed");
  let mut n=0usize;
  directory_visit(view,&self.proof,&cancelled,|relative,entry|{
   ensure!(n<self.limits.max_rows_per_snapshot&&self.directories.get(&relative)==Some(&entry),
    "detached history directory proof changed");
   n+=1;Ok(())
  })?;
  ensure!(n==self.directories.len(),"detached history directory census changed");
  Ok(())
 }
 pub(crate) fn into_versions(self)->Vec<ArchivedVersion>{self.versions}
}
