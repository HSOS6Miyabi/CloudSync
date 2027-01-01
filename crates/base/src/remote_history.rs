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
