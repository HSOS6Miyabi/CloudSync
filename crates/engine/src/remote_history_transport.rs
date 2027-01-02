//! Root common remote-history transport; scoped journal tickets, not driver
//! advertisement. Drivers never depend on this application-level authority.
use anyhow::{ensure,Result};
use cloudsync_base::remote_history::{QualifiedHistoryMove,QualifiedPermanentDelete};
pub use cloudsync_base::remote_history::HistoryObjectReceipt;
use serde::{Deserialize,Serialize};

// Root evidence has a single schema/authority, in the common durable journal.
use crate::remote_history_journal::{ScopeProof,ArmedHistoryMove,ArmedPermanentPurge,HistoryJournal};
#[cfg(windows)] use cloudsync_base::model::{Entry,Workspace};
#[cfg(windows)] use cloudsync_store::remote_store::{Config,Stat,Store};
#[cfg(windows)] use {anyhow::Context,rusqlite::{Connection,OptionalExtension},std::path::Path};
/// Implement only with actual owned-root and marker evidence held throughout.
/// I/O failure, ambiguous completion, unsupported CAS and weak listing return
/// errors; callers preserve armed durable intent, never copy/delete/replay.
pub(crate) struct VerifiedNativeArchive{pub object:HistoryObjectReceipt,pub native_move_proof:[u8;32]}
pub trait HistoryTransport{
 /// Resolve the durable ordinary representation before any irreversible arm.
 /// Root-relative adapters must refuse encoded or packed current objects.
 fn validate_current_layout(&self,current:&crate::remote_history_logical_identity::LogicalIdentity)->Result<()>{
  crate::remote_history_transport::require_root_relative_current(current)
 }

 fn validate_publication_layout(&self,logical:&str,stored:&str)->Result<()>{
  ensure!(logical==stored,"published current layout differs");Ok(())
 }
 fn root(&self)->&ScopeProof;
 fn scope(&self)->[u8;32];
 fn owner(&self)->[u8;32];
 fn observe_original(&self,relative:&str)->Result<Option<HistoryObjectReceipt>>;
 fn observe_archive(&self,journal:&HistoryJournal,relative:&str)->Result<Option<HistoryObjectReceipt>>;
 fn list_complete(&self,journal:&HistoryJournal)->Result<Vec<HistoryObjectReceipt>>;
 /// Destination is derived from original path and timestamp by the common
 /// layout function. No arbitrary caller path or replacement of existing file.
 fn move_old(&self,journal:&HistoryJournal,ticket:ArmedHistoryMove,qualification:&QualifiedHistoryMove)->Result<VerifiedNativeArchive>;
 /// Never purge root/marker/directories, native history or recycle bin. A
 /// positive response without exact absence readback is not a result.
 fn purge_version(&self,journal:&HistoryJournal,ticket:ArmedPermanentPurge,qualification:&QualifiedPermanentDelete)->Result<[u8;32]>;
}


/// Opaque borrowed actual Direct owner observation, constructed only after
/// the registered runtime/config and existing remote owner marker are
/// verified in the current request. Config scope is not an owned history
/// root or capability token. Actual mutation still requires native fences.
#[cfg(windows)]
#[doc(hidden)] pub struct DirectRemoteManagementOwner<'a>{
 pub workspace:&'a Workspace,pub verified:&'a crate::processor_family_gate::VerifiedProcessorFamily,
 pub config:&'a Config,pub store:&'a Store,pub storage:&'a Path,pub owner_marker:&'a [u8],
 pub epoch:String,pub destination:String,pub config_scope:String,
 pub index:&'a Connection,pub one_way:bool,
}
#[cfg(windows)]
impl DirectRemoteManagementOwner<'_>{
 #[doc(hidden)] pub fn workspace(&self)->&Workspace{self.workspace}
 #[doc(hidden)] pub fn verified(&self)->&crate::processor_family_gate::VerifiedProcessorFamily{self.verified}
 #[doc(hidden)] pub fn config(&self)->&Config{self.config}
 #[doc(hidden)] pub fn store(&self)->&Store{self.store}
 #[doc(hidden)] pub fn storage(&self)->&Path{self.storage}
 #[doc(hidden)] pub fn owner_marker(&self)->&[u8]{self.owner_marker}
 #[doc(hidden)] pub fn epoch(&self)->&str{&self.epoch}
 #[doc(hidden)] pub fn destination(&self)->&str{&self.destination}
 #[doc(hidden)] pub fn config_scope(&self)->&str{&self.config_scope}
 /// Committed plain baseline only, never a native movement authorization.
 #[doc(hidden)] pub fn ordinary_plain_baseline(&self,logical:&str)->Result<OrdinaryStoredBaseline>{
   ensure!(self.one_way&&matches!(self.store,Store::Local(_)),"Direct ordinary plain baseline mode is not qualified");
   let (entry,stamp,physical):(String,String,String)=self.index.query_row(
     "SELECT f.entry,f.stamp,i.physical FROM direct_files f JOIN direct_delete_identity i ON i.path=f.path WHERE f.path=?1 AND NOT EXISTS(SELECT 1 FROM direct_oneway_transform_v1 t WHERE t.path=f.path)",
     [logical],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?.context("committed plain Direct baseline absent")?;
   let entry:Entry=serde_json::from_str(&entry)?;let stamp:Stat=serde_json::from_str(&stamp)?;
   ensure!(entry.kind=="file"&&entry.valid()&&stamp.file&&stamp.size==entry.size&&!physical.is_empty(),"Direct ordinary baseline identity is incomplete");
   OrdinaryStoredBaseline::from_direct_plain_index(logical.to_owned(),physical,entry.size,entry.hash,stamp)
 }

}
#[cfg(windows)]
pub mod local;

#[cfg(windows)]
pub fn inspect_direct_management_roots(observed:&DirectRemoteManagementOwner<'_>)->Result<Option<local::DirectLocalManagementRoots>>{
 match observed.store(){cloudsync_store::remote_store::Store::Local(_)=>local::inspect_direct_local_management_roots(observed).map(Some),_=>Ok(None)}
}
#[cfg(windows)]
pub fn inspect_direct_local_probe_readiness(observed:&DirectRemoteManagementOwner<'_>)->Result<local::DirectLocalProbeReadiness>{
 match observed.store(){cloudsync_store::remote_store::Store::Local(_)=>local::inspect_direct_local_probe_readiness(observed),_=>anyhow::bail!("actual Store scoped owned capability probe unavailable")}
}

/// Metadata-only provider observation for an explicit qualification request.
/// None means no adapter, never confirmed absence; no qualification is minted.
#[inline]
pub fn observe_management_existing_object(store:&cloudsync_store::remote_store::Store,path:&str)->Result<Option<cloudsync_base::storage_object_metadata::UnqualifiedStoredObjectObservation>>{
 use cloudsync_store::remote_store::Store;
 match store{
  Store::OneDrive(drive)=>drive.store_observe_existing_object(path).map(|v|Some(v.into())),
  Store::GoogleDrive(drive)=>drive.store_observe_existing_object(path).map(|v|Some(v.into())),
  #[cfg(windows)] Store::Local(root)=>local::observe_local_management_existing_object(root,path,None).map(|v|Some(v.into())),
  Store::Remote{op,runtime,..} if op.info().scheme()=="s3"=>
    cloudsync_transfer_io::wait_on(runtime,cloudsync_store::storage_management_advertisement::observe_s3_key_metadata(op,path,None)).map(|v|Some(v.into())),
  _=>Ok(None),
 }
}

// Shared ordinary stored representation boundary. Actual driver/index adapter
// supplies a previously committed single-object baseline, not policy defaults.
// This baseline by itself cannot authorize a provider mutation, assign a new
// logical ID, or enroll history/recycle scope.
pub struct OrdinaryStoredBaseline{
 logical:String,stored_relative:String,physical_id:String,logical_bytes:u64,logical_b3:String,
 stamp:cloudsync_store::remote_store::Stat,
}
impl OrdinaryStoredBaseline{
 pub(crate) fn from_direct_plain_index(logical:String,physical_id:String,logical_bytes:u64,
  logical_b3:String,stamp:cloudsync_store::remote_store::Stat)->Result<Self>{
  ensure!(cloudsync_base::model::valid_path(&logical)&&!cloudsync_base::model::has_reserved_dot_segment(&logical)&&
   !physical_id.is_empty()&&physical_id.len()<=1024&&!physical_id.chars().any(char::is_control)&&
   cloudsync_base::ordinary_file::valid_digest(&logical_b3)&&stamp.file&&stamp.size==logical_bytes&&stamp.modified.is_some(),
   "committed ordinary stored member baseline incomplete");
  let stored_relative=cloudsync_base::extension_rules::ordinary_files_namespace_path(&logical)?;
  Ok(Self{logical,stored_relative,physical_id,logical_bytes,logical_b3,stamp})
 }
 pub(crate) fn logical(&self)->&str{&self.logical}
 pub(crate) fn stored_relative(&self)->&str{&self.stored_relative}
 pub(crate) fn physical_id(&self)->&str{&self.physical_id}
 pub(crate) fn logical_bytes(&self)->u64{self.logical_bytes}
 pub(crate) fn logical_b3(&self)->&str{&self.logical_b3}
 pub(crate) fn stamp(&self)->&cloudsync_store::remote_store::Stat{&self.stamp}
}
/// Actual one-object membership proof produced by a platform adapter only
/// after matching the committed logical and physical identity + all bytes.
/// Physical stored relative differs from logical relative on Direct. Never
/// treat this native metadata observation as a persistent stable logical ID
/// or as a held destructive namespace lease.
#[derive(Clone,Debug,PartialEq,Eq,serde::Serialize)]
pub struct OrdinaryStoredMember{
 scope:[u8;32],owner:[u8;32],root_id:String,logical:String,
 stored_relative:String,object_id:String,object_version:String,
 stored_bytes:u64,stored_b3:String,
}
impl OrdinaryStoredMember{
 fn from_actual_plain(scope:[u8;32],owner:[u8;32],root_id:&str,baseline:&OrdinaryStoredBaseline,
  actual:&HistoryObjectReceipt,content:&cloudsync_base::ordinary_file::Identity)->Result<Self>{
  ensure!(scope!=[0;32]&&owner!=[0;32]&&!root_id.is_empty()&&
   actual.relative==baseline.stored_relative&&actual.object_id==baseline.physical_id&&
   actual.stored_bytes==Some(baseline.logical_bytes)&&content.size==baseline.logical_bytes&&content.digest==baseline.logical_b3,
   "actual ordinary stored member differs from committed baseline");
  actual.validate()?;
  Ok(Self{scope,owner,root_id:root_id.into(),logical:baseline.logical.clone(),stored_relative:baseline.stored_relative.clone(),
   object_id:actual.object_id.clone(),object_version:actual.object_version.clone(),stored_bytes:content.size,stored_b3:content.digest.clone()})
 }
 pub(crate) fn scope(&self)->[u8;32]{self.scope}
 pub(crate) fn owner(&self)->[u8;32]{self.owner}
 pub(crate) fn root_id(&self)->&str{&self.root_id}
 pub(crate) fn logical(&self)->&str{&self.logical}
 pub(crate) fn stored_relative(&self)->&str{&self.stored_relative}
 pub(crate) fn object_id(&self)->&str{&self.object_id}
 pub(crate) fn object_version(&self)->&str{&self.object_version}
 pub(crate) fn stored_bytes(&self)->u64{self.stored_bytes}
 pub(crate) fn stored_b3(&self)->&str{&self.stored_b3}
}

impl OrdinaryStoredMember{
 /// Actual held content proof becomes a committed-membership candidate for
 /// the one shared durable logical-ID ledger. No path-derived logical ID.
 pub fn published_member(&self)->Result<crate::remote_history_logical_identity::PublishedMember>{
  use crate::remote_history_logical_identity::{PublishedMember,StoredMember};
  let logical_b3:[u8;32]=::hex::decode(&self.stored_b3)?.try_into().map_err(|_|anyhow::anyhow!("ordinary content digest extent"))?;
  let proof=*blake3::hash(&serde_json::to_vec(&("CS/ordinary-committed-membership/v1",self))?).as_bytes();
  Ok(PublishedMember{logical_relative:self.logical.clone(),logical_len:self.stored_bytes,logical_b3,
   stored:StoredMember::Ordinary{stored_relative:self.stored_relative.clone(),object_id:self.object_id.clone(),object_version:self.object_version.clone(),stored_bytes:self.stored_bytes},
   committed_membership_proof:proof})
 }
}

pub(crate) fn require_root_relative_current(current:&crate::remote_history_logical_identity::LogicalIdentity)->Result<()>{
 use crate::remote_history_logical_identity::StoredMember;
 ensure!(matches!(&current.member.stored,StoredMember::Ordinary{stored_relative,..} if stored_relative==&current.member.logical_relative),"ordinary current layout is not root-relative");
 Ok(())
}
