//! Thin actual transport advertisement selection. No workspace qualification,
//! durable history root, mutation or extra discovery requests.
use crate::remote_store::Store;
use cloudsync_base::remote_history::{HistoryTransportAdvertisement,NativeHistoryProtocol,PermanentDeleteAvailability,ProviderHistory};
impl Store {
 /// Metadata-only provider observation for an explicit qualification request.
 /// None means no adapter, never confirmed absence; no qualification is minted.
 #[inline]
 pub(crate) fn observe_management_existing_object(&self,path:&str)->anyhow::Result<Option<cloudsync_base::storage_object_metadata::UnqualifiedStoredObjectObservation>>{
  match self{
   Self::OneDrive(drive)=>drive.store_observe_existing_object(path).map(|v|Some(v.into())),
   Self::GoogleDrive(drive)=>drive.store_observe_existing_object(path).map(|v|Some(v.into())),
   Self::Remote{op,runtime,..} if op.info().scheme()=="s3"=>
     cloudsync_transfer_io::wait_on(runtime,observe_s3_key_metadata(op,path,None)).map(|v|Some(v.into())),
   _=>Ok(None),
  }
 }
 /// Explicit conditional HEAD only; no body, qualification, probe lock, or
 /// mutation. A matching returned observation is not a provider CAS guarantee.
 #[inline]
 pub(crate) fn reobserve_management_key_object(&self,expected:&cloudsync_base::storage_object_metadata::UnqualifiedKeyObjectMetadata)->anyhow::Result<cloudsync_base::storage_object_metadata::UnqualifiedKeyObjectMetadata>{
  let Self::Remote{op,runtime,..}=self else{anyhow::bail!("key metadata adapter unavailable")};
  cloudsync_transfer_io::wait_on(runtime,observe_s3_key_metadata(op,&expected.relative_key,Some(expected)))
 }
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

// OpenDAL S3 stat is HeadObject, with required file content-length and native
// x-amz-version-id in Metadata::version(). It neither reads nor lists objects.
// Do not call supports_direct_s3_conditional_publish: that path can write a
// synthetic probe, which is not authorized by this observational request.
async fn observe_s3_key_metadata(op:&opendal::Operator,path:&str,
 expected:Option<&cloudsync_base::storage_object_metadata::UnqualifiedKeyObjectMetadata>)
 ->anyhow::Result<cloudsync_base::storage_object_metadata::UnqualifiedKeyObjectMetadata>{
 use anyhow::{ensure,Context};
 use cloudsync_base::storage_object_metadata::UnqualifiedKeyObjectMetadata;
 let info=op.info();
 ensure!(info.scheme()=="s3"&&info.capability().stat,"S3 HEAD metadata unavailable");
 let container=info.name().to_owned();let selected_prefix=info.root().to_owned();
 UnqualifiedKeyObjectMetadata::validate_address(&container,&selected_prefix,path)?;
 let actual=if let Some(prior)=expected{
  prior.validate()?;
  ensure!(prior.container==container&&prior.selected_prefix==selected_prefix&&prior.relative_key==path,
    "S3 conditional HEAD selected namespace differs");
  ensure!(info.capability().stat_with_if_match,"S3 conditional HEAD not advertised");
  let tag=prior.condition().context("S3 concrete conditional HEAD validator unavailable")?;
  op.stat_with(path).if_match(tag).await?
 }else{op.stat(path).await?};
 ensure!(actual.is_file()&&!actual.is_deleted()&&actual.is_current()!=Some(false),"S3 current file metadata unavailable");
 let observed=UnqualifiedKeyObjectMetadata{container,selected_prefix,relative_key:path.into(),stored_bytes:actual.content_length(),
  version_id:actual.version().map(str::to_owned),etag:actual.etag().map(str::to_owned)};
 observed.validate()?;
 if let Some(prior)=expected{ensure!(&observed==prior,"S3 conditional HEAD returned different version, ETag or extent");}
 Ok(observed)
}
