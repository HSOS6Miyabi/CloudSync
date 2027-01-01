//! Common remote-root history naming and capability decisions. No I/O or
//! permission to adopt a remote directory is implied by a path string.
use anyhow::{ensure,Context,Result};
use serde::{Deserialize,Serialize};
use crate::storage_capability::NativeMoveAvailability;
use wps365_sdk::model::{valid_path,has_reserved_dot_segment};
pub const HISTORY_ROOT:&str=".cloudsync-history";
/// A strategy is persisted independently of runtime enabled and retention.
/// Future strategies must explicitly define their own durable representation
/// and recovery; an unknown wire value must never fall back to move/archive.
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum HistoryStrategy{#[default] MoveAndArchive}
impl HistoryStrategy{pub fn is_default(&self)->bool{*self==Self::MoveAndArchive}}

#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum ProviderHistory{Native,Unsupported,Unknown}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum HistoryFamily{CloudSync,Restic}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize)]
#[serde(rename_all="snake_case")]
pub enum MoveEvidence{Qualified,AdvertisedOnly,Unsupported,Unknown}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize)]
#[serde(rename_all="snake_case")]
pub enum HistoryAvailability{NativeOptional,ResticSnapshots,Optional,MoveUnqualified,CapabilityUnknown}
/// Measurements are produced by an independently authorized scoped native
/// operation, not by a generic library rename advertisement. The adapter must
/// recheck exact source version, no-clobber destination, and live root at each
/// actual operation. No production adapter is qualified merely by this type.
#[derive(Clone,Copy,Debug)]
pub struct HistoryMoveObservation{
 pub scope:[u8;32],pub native_move_without_copy:bool,pub source_version_condition_seen:bool,
 pub occupied_target_refused:bool,pub stale_source_refused:bool,pub loser_source_preserved:bool,
 pub exact_source_removed_and_target_readback:bool,pub isolated_cleanup_verified:bool,
}
#[derive(Clone,Copy,Debug)]
pub struct QualifiedHistoryMove{scope:[u8;32]}
impl QualifiedHistoryMove{
 pub fn measured(observation:HistoryMoveObservation)->Result<Self>{
  ensure!(observation.scope!=[0;32]&&observation.native_move_without_copy&&observation.source_version_condition_seen
      &&observation.occupied_target_refused&&observation.stale_source_refused&&observation.loser_source_preserved
      &&observation.exact_source_removed_and_target_readback&&observation.isolated_cleanup_verified,
      "native history move not qualified");
  Ok(Self{scope:observation.scope})
 }
 pub fn require_scope(&self,scope:[u8;32])->Result<()>{ensure!(scope!=[0;32]&&self.scope==scope,"history move capability scope changed");Ok(())}
}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize)]
pub struct HistoryStatus{
 pub native_history:ProviderHistory,pub native_move:MoveEvidence,pub availability:HistoryAvailability,
 pub requested:bool,pub enabled:bool,pub max_versions:Option<u32>,pub history_strategy:HistoryStrategy,pub native_duplicate_confirmation_required:bool,
}
pub fn history_status(family:HistoryFamily,native_history:ProviderHistory,advertised:NativeMoveAvailability,
 scope:[u8;32],qualification:Option<&QualifiedHistoryMove>,requested:bool,max_versions:Option<u32>,native_duplicate_confirmed:bool)->HistoryStatus{
 let qualified=advertised==NativeMoveAvailability::Advertised&&qualification.is_some_and(|q|q.require_scope(scope).is_ok());
 let native_move=if qualified{MoveEvidence::Qualified}else{match advertised{
    NativeMoveAvailability::Advertised=>MoveEvidence::AdvertisedOnly,NativeMoveAvailability::Unsupported=>MoveEvidence::Unsupported,NativeMoveAvailability::Unknown=>MoveEvidence::Unknown}};
 let availability=match(family,native_history){
  (HistoryFamily::Restic,_)=>HistoryAvailability::ResticSnapshots,
  (_,ProviderHistory::Native) if qualified=>HistoryAvailability::NativeOptional,
  (_,ProviderHistory::Unknown)=>HistoryAvailability::CapabilityUnknown,
  (_,ProviderHistory::Unsupported) if qualified=>HistoryAvailability::Optional,
  _=>HistoryAvailability::MoveUnqualified,
 };
 let native_duplicate_confirmation_required=family==HistoryFamily::CloudSync&&native_history==ProviderHistory::Native;
 let enabled=requested&&max_versions.is_some_and(|v|v>0)
   &&matches!(availability,HistoryAvailability::Optional|HistoryAvailability::NativeOptional)
   &&(!native_duplicate_confirmation_required||native_duplicate_confirmed);
 HistoryStatus{native_history,native_move,availability,requested,enabled,max_versions,history_strategy:HistoryStrategy::MoveAndArchive,native_duplicate_confirmation_required}
}
/// Existing ordinary path validation, additionally reject every internal
/// dot segment (including a case-alias of HISTORY_ROOT). Do not infer that
/// an existing reserved directory is owned or safe to hide/delete.
fn original_path(path:&str)->Result<()>{
 ensure!(valid_path(path)&&!has_reserved_dot_segment(path),"invalid/reserved history source path");
 ensure!(path.split('/').all(|s|s.encode_utf16().count()<=255),"history path component too long");Ok(())
}
/// Insert UTC Unix milliseconds before the final extension. Leading lone
/// dot (.env) is part of the basename, not an empty stem. No case conversion,
/// no re-encoding and no guessed identity from the formatted name.
pub fn archive_path(relative:&str,unix_ms:u64)->Result<String>{
 original_path(relative)?;
 ensure!(unix_ms<=i64::MAX as u64,"history Unix milliseconds out of range");
 let (parent,name)=relative.rsplit_once('/').unwrap_or(("",relative));
 let leaf=match name.rsplit_once('.'){
  Some((stem,ext)) if !stem.is_empty()&&!ext.is_empty()=>format!("{stem}.{unix_ms}.{ext}"),
  _=>format!("{name}.{unix_ms}"),
 };
 ensure!(leaf.encode_utf16().count()<=255,"history filename exceeds portable component extent");
 let suffix=if parent.is_empty(){leaf}else{format!("{parent}/{leaf}")};
 original_path(&suffix)?;
 let out=format!("{HISTORY_ROOT}/{suffix}");ensure!(valid_path(&out),"history destination extent");Ok(out)
}
/// One record from an independently verified CS-owned history census. IDs
/// are exact adapter receipts, never inferred from a filename. logical_id is
/// the existing owner-bound logical file identity, not a content hash.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchivedVersion{
 pub logical_id:[u8;32],pub original_relative:String,pub archive_relative:String,pub unix_ms:u64,
 pub object_id:String,pub object_version:String,pub stored_bytes:Option<u64>,
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct HistoryInventory{
 scope:[u8;32],owner:[u8;32],sequence:u64,versions:Vec<ArchivedVersion>,
}
impl HistoryInventory{
 /// Caller has actually verified owned marker+remote root, complete listing,
 /// state receipts and each object's current exact identity/version, with no
 /// unresolved pending mutation. Unknown is not a verified empty census.
 pub fn from_complete_observation(scope:[u8;32],owner:[u8;32],sequence:u64,mut versions:Vec<ArchivedVersion>,complete:bool)->Result<Self>{
  ensure!(complete&&scope!=[0;32]&&owner!=[0;32]&&sequence>0,"history census unqualified");
  let mut objects=std::collections::BTreeSet::new();let mut paths=std::collections::BTreeSet::new();let mut chronology=std::collections::BTreeSet::new();
  for v in &versions{
   ensure!(v.logical_id!=[0;32]&&v.archive_relative==archive_path(&v.original_relative,v.unix_ms)?,"history name/receipt differs");
   ensure!([&v.object_id,&v.object_version].iter().all(|s|!s.is_empty()&&s.len()<=2048&&!s.chars().any(char::is_control)),"history exact object/version missing");
   ensure!(objects.insert(v.object_id.as_str())&&paths.insert(v.archive_relative.to_lowercase())&&chronology.insert((v.logical_id,v.unix_ms)),"history duplicate object/path/time; HOLD");
  }
  versions.sort_by_key(|v|(v.logical_id,v.unix_ms));
  Ok(Self{scope,owner,sequence,versions})
 }
 /// Oldest-first per logical file, not a global file count. Independent of
 /// enabled state: a user may reduce retention while new capture is off.
 /// An actual permanent-delete authorization is still needed per record.
 pub fn excess_versions(&self,max_versions:u32)->Result<Vec<ArchivedVersion>>{
  ensure!(max_versions>0,"history maximum version count must be positive");
  let mut groups=std::collections::BTreeMap::<[u8;32],Vec<&ArchivedVersion>>::new();
  for v in &self.versions{groups.entry(v.logical_id).or_default().push(v);}
  Ok(groups.into_values().flat_map(|group|{
   let excess=group.len().saturating_sub(max_versions as usize);group.into_iter().take(excess).cloned()
  }).collect())
 }
 /// Exact count, optional reliable bytes; digest binds whole immutable
 /// observation to a scope/owner/sequence. It is confirmation correlation,
 /// not a credential, permission or proof of permanent deletion.
 pub fn purge_preview(&self)->Result<PurgePreview>{
  let bytes=self.versions.iter().try_fold(0u64,|sum,v|sum.checked_add(v.stored_bytes?));
  let digest=blake3::hash(&serde_json::to_vec(&("CS/remote-history-purge/v1",self.scope,self.owner,self.sequence,&self.versions))?).to_hex().to_string();
  Ok(PurgePreview{count:self.versions.len(),stored_bytes:bytes,digest})
 }
 /// Recreate inventory from fresh live exact observations before accepting a
 /// purge; if anything changed the user must see a new preview. The returned
 /// records cannot themselves execute a physical delete.
 pub fn confirmed_purge(&self,preview:&PurgePreview,irreversible_confirmed:bool)->Result<Vec<ArchivedVersion>>{
  ensure!(irreversible_confirmed&&self.purge_preview()?==*preview,"history purge confirmation missing or inventory changed");
  Ok(self.versions.clone())
 }
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PurgePreview{pub count:usize,pub stored_bytes:Option<u64>,pub digest:String}
/// Separate permanent destruction qualification. A regular delete, recycle,
/// provider version deletion or successful HTTP response is not proof of
/// permanent destruction of this exact CS-owned archived object.
#[derive(Clone,Copy,Debug)]
pub struct PermanentDeleteObservation{
 pub scope:[u8;32],pub exact_object_version_condition_seen:bool,pub stale_version_refused:bool,
 pub irreversible_provider_primitive:bool,pub exact_absence_readback:bool,pub isolated_cleanup_verified:bool,
}
#[derive(Clone,Copy,Debug)]
pub struct QualifiedPermanentDelete{scope:[u8;32]}
impl QualifiedPermanentDelete{
 pub fn measured(o:PermanentDeleteObservation)->Result<Self>{
  ensure!(o.scope!=[0;32]&&o.exact_object_version_condition_seen&&o.stale_version_refused&&o.irreversible_provider_primitive&&o.exact_absence_readback&&o.isolated_cleanup_verified,"history permanent delete not qualified");
  Ok(Self{scope:o.scope})
 }
 pub fn require_scope(&self,scope:[u8;32])->Result<()>{ensure!(scope!=[0;32]&&self.scope==scope,"history permanent delete scope changed");Ok(())}
}
/// Only call following a definitive no-clobber conflict with the original
/// version proved still present and no dispatch effect. A generic timeout,
/// failed response, or listing absence is NOT such a receipt.
pub fn next_collision_timestamp(previous:u64,observed_now:u64,definite_no_move:bool)->Result<u64>{
 ensure!(definite_no_move,"history move outcome unknown; no collision retry");
 let next=previous.checked_add(1).context("history timestamp exhausted")?.max(observed_now);
 ensure!(next<=i64::MAX as u64,"history timestamp exhausted");Ok(next)
}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn history_plain_relative_names_and_timestamp_bounds()->Result<()>{
  assert_eq!(archive_path("Docs/report.tar.gz",1700000123456)?,".cloudsync-history/Docs/report.tar.1700000123456.gz");
  assert_eq!(archive_path("羊/结果.txt",1)?,".cloudsync-history/羊/结果.1.txt");
  assert_eq!(archive_path("README",1)?,".cloudsync-history/README.1");
  assert_eq!(serde_json::to_string(&HistoryStrategy::default())?,r#""move_and_archive""#);assert!(serde_json::from_str::<HistoryStrategy>(r#""future_delta""#).is_err());
  assert_eq!(archive_path(".env",1)?,".cloudsync-history/.env.1");
  assert_eq!(archive_path(".env.local",1)?,".cloudsync-history/.env.1.local");
  for v in ["", "/x", "x/../y", "x//y", r"a\b", "AUX.txt", "x/.CloudSync-History/y", ".cloudsync-history/x","x/y.","x/y "]{
   assert!(archive_path(v,1).is_err(),"{v}");
  }
  assert!(archive_path(&"a".repeat(255),1).is_err());assert!(archive_path("a",u64::MAX).is_err());
  assert_eq!(next_collision_timestamp(20,20,true)?,21);assert_eq!(next_collision_timestamp(20,30,true)?,30);
  assert!(next_collision_timestamp(20,30,false).is_err());assert!(next_collision_timestamp(i64::MAX as u64,0,true).is_err());Ok(())
 }
 #[test]fn max_per_file_and_confirmed_purge_preserve_other_roots_and_unknown()->Result<()>{
  fn item(logical_id:[u8;32],path:&str,t:u64,bytes:Option<u64>)->ArchivedVersion{
   ArchivedVersion{logical_id,original_relative:path.into(),archive_relative:archive_path(path,t).unwrap(),unix_ms:t,object_id:format!("{path}-{t}"),object_version:"v1".into(),stored_bytes:bytes}
  }
  let records=vec![item([1;32],"a.txt",1,Some(10)),item([1;32],"a.txt",3,Some(20)),item([1;32],"a.txt",2,Some(30)),item([2;32],"b",1,None)];
  let observed=HistoryInventory::from_complete_observation([3;32],[4;32],1,records.clone(),true)?;
  assert_eq!(observed.excess_versions(2)?.iter().map(|v|v.unix_ms).collect::<Vec<_>>(),vec![1]);
  assert_eq!(observed.excess_versions(1)?.iter().map(|v|v.unix_ms).collect::<Vec<_>>(),vec![1,2]);
  assert!(observed.excess_versions(0).is_err());
  let preview=observed.purge_preview()?;assert_eq!(preview.count,4);assert_eq!(preview.stored_bytes,None);
  assert!(observed.confirmed_purge(&preview,false).is_err());assert_eq!(observed.confirmed_purge(&preview,true)?.len(),4);
  let changed=HistoryInventory::from_complete_observation([3;32],[4;32],2,records.clone(),true)?;
  assert!(changed.confirmed_purge(&preview,true).is_err());
  assert!(HistoryInventory::from_complete_observation([5;32],[4;32],1,records.clone(),true)?.confirmed_purge(&preview,true).is_err());
  assert!(HistoryInventory::from_complete_observation([3;32],[4;32],1,records,false).is_err());
  let deletion=PermanentDeleteObservation{scope:[3;32],exact_object_version_condition_seen:true,stale_version_refused:true,irreversible_provider_primitive:false,exact_absence_readback:true,isolated_cleanup_verified:true};
  assert!(QualifiedPermanentDelete::measured(deletion).is_err());
  let qualified=QualifiedPermanentDelete::measured(PermanentDeleteObservation{irreversible_provider_primitive:true,..deletion})?;
  assert!(qualified.require_scope([3;32]).is_ok());assert!(qualified.require_scope([4;32]).is_err());Ok(())
 }
 #[test]fn native_and_restic_precede_optional_and_advertised_rename_is_not_safe()->Result<()>{
  let scope=[3;32];let proof=QualifiedHistoryMove::measured(HistoryMoveObservation{scope,native_move_without_copy:true,source_version_condition_seen:true,
   occupied_target_refused:true,stale_source_refused:true,loser_source_preserved:true,exact_source_removed_and_target_readback:true,isolated_cleanup_verified:true})?;
  let status=|family,native,scope,proof,requested|history_status(family,native,NativeMoveAvailability::Advertised,scope,proof,requested,Some(10),false);
  assert_eq!(status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,scope,None,true).availability,HistoryAvailability::MoveUnqualified);
  assert!(!status(HistoryFamily::CloudSync,ProviderHistory::Unknown,scope,Some(&proof),true).enabled);
  assert_eq!(status(HistoryFamily::CloudSync,ProviderHistory::Native,scope,Some(&proof),true).availability,HistoryAvailability::NativeOptional);
  assert!(!status(HistoryFamily::CloudSync,ProviderHistory::Native,scope,Some(&proof),true).enabled);
  assert!(history_status(HistoryFamily::CloudSync,ProviderHistory::Native,NativeMoveAvailability::Advertised,scope,Some(&proof),true,Some(10),true).enabled);
  assert!(!history_status(HistoryFamily::CloudSync,ProviderHistory::Native,NativeMoveAvailability::Advertised,scope,Some(&proof),true,None,true).enabled);

  assert_eq!(status(HistoryFamily::Restic,ProviderHistory::Unsupported,scope,Some(&proof),true).availability,HistoryAvailability::ResticSnapshots);
  assert!(status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,scope,Some(&proof),true).enabled);
  assert!(!status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,scope,Some(&proof),false).enabled);
  assert!(!status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,[4;32],Some(&proof),true).enabled);Ok(())
 }
}
