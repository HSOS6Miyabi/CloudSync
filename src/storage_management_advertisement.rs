//! Thin actual transport advertisement selection. No workspace qualification,
//! durable history root, mutation or extra discovery requests.
use crate::remote_store::Store;
use cloudsync_base::remote_history::{HistoryTransportAdvertisement,NativeHistoryProtocol,PermanentDeleteAvailability,ProviderHistory};
impl Store {
 #[inline]
 pub(crate) fn history_transport_advertisement(&self)->HistoryTransportAdvertisement{
  match self{
   Self::OneDrive(drive)=>drive.history_transport_advertisement(),
   Self::GoogleDrive(drive)=>drive.history_transport_advertisement(),
   _=>HistoryTransportAdvertisement{
    native_move:self.native_move_availability(),
    permanent_delete:match self{
     #[cfg(windows)] Self::Local(_)=>PermanentDeleteAvailability::NativeDocumentedUnqualified,
     _=>PermanentDeleteAvailability::Unknown,
    },
    native_history_protocol:NativeHistoryProtocol::Unknown,
    workspace_native_history:ProviderHistory::Unknown,
   }
  }
 }
}

// Static provider descriptions only. The common processor owner combines
// separately measured scope capability with explicit policy/route selection.
use cloudsync_base::remote_recycle::{RecycleAdvertisement,RecycleOperations,NativeRecyclePresence,RecycleOpEvidence};
impl Store{
 #[inline]
 pub(crate) fn recycle_advertisement(&self)->RecycleAdvertisement{
  use NativeRecyclePresence::{Absent,Unknown};
  match self{
   Self::OneDrive(drive)=>drive.recycle_advertisement(),
   Self::GoogleDrive(drive)=>drive.recycle_advertisement(),
   Self::Ftp(_)|Self::Sftp(_)=>RecycleAdvertisement{native_presence:Absent,operations:RecycleOperations::all(RecycleOpEvidence::Unsupported)},
   Self::Remote{op,..} if op.info().scheme()=="s3"=>RecycleAdvertisement{native_presence:Absent,operations:RecycleOperations::all(RecycleOpEvidence::Unsupported)},
   // Local or generic storage could have a recycle mechanism outside the
   // driver. No actual native-presence observation means Unknown.
   _=>RecycleAdvertisement{native_presence:Unknown,operations:RecycleOperations::all(RecycleOpEvidence::Unknown)},
  }
 }
}
