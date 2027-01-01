//! Root common remote-history transport; scoped journal tickets, not driver
//! advertisement. Drivers never depend on this application-level authority.
use anyhow::{ensure,Result};
use cloudsync_base::remote_history::{QualifiedHistoryMove,QualifiedPermanentDelete};
use serde::{Deserialize,Serialize};

// Root evidence has a single schema/authority, in the common durable journal.
use crate::remote_history_journal::{ScopeProof,ArmedHistoryMove,ArmedPermanentPurge,HistoryJournal};
/// Exact provider version, not an inferred hash of path/size. Size may remain
/// absent on weak backends; such a row must not claim a reliable purge total.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
pub(crate) struct HistoryObjectReceipt{
 pub relative:String,pub object_id:String,pub object_version:String,pub stored_bytes:Option<u64>,
}
impl HistoryObjectReceipt{
 pub(crate) fn validate(&self)->Result<()>{
  ensure!(crate::model::valid_path(&self.relative)&&!self.object_id.is_empty()&&self.object_id.len()<=1024
    &&!self.object_version.is_empty()&&self.object_version.len()<=2048,"invalid exact history object receipt");Ok(())
 }
}
/// Implement only with actual owned-root and marker evidence held throughout.
/// I/O failure, ambiguous completion, unsupported CAS and weak listing return
/// errors; callers preserve armed durable intent, never copy/delete/replay.
pub(crate) struct VerifiedNativeArchive{pub object:HistoryObjectReceipt,pub native_move_proof:[u8;32]}
pub(crate) trait HistoryTransport{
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


#[cfg(windows)]
pub(crate) mod local;

#[cfg(windows)]
pub(crate) fn inspect_direct_management_roots(observed:&crate::direct::DirectRemoteManagementOwner<'_>)->Result<Option<local::DirectLocalManagementRoots>>{
 match observed.store(){crate::remote_store::Store::Local(_)=>local::inspect_direct_local_management_roots(observed).map(Some),_=>Ok(None)}
}
#[cfg(windows)]
pub(crate) fn inspect_direct_local_probe_readiness(observed:&crate::direct::DirectRemoteManagementOwner<'_>)->Result<local::DirectLocalProbeReadiness>{
 match observed.store(){crate::remote_store::Store::Local(_)=>local::inspect_direct_local_probe_readiness(observed),_=>anyhow::bail!("actual Store scoped owned capability probe unavailable")}
}
