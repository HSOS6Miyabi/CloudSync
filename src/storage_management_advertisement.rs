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
   #[cfg(windows)] Self::Local(root)=>crate::remote_history_transport::local::observe_local_management_existing_object(root,path,None).map(|v|Some(v.into())),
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

#[cfg(test)]
#[test]
fn s3_management_observation_head_only_exact_selected_prefix_and_native_version()->anyhow::Result<()>{
 use anyhow::{ensure,Context};
 use std::io::{BufRead,BufReader,Write};
 use std::time::{Duration,Instant};
 let listener=std::net::TcpListener::bind("127.0.0.1:0")?;
 let endpoint=format!("http://{}",listener.local_addr()?);
 listener.set_nonblocking(true)?;
 let server=std::thread::spawn(move||->anyhow::Result<usize>{
  let mut calls=0;let deadline=Instant::now()+Duration::from_secs(10);
  while calls<6{
   let(mut sock,_)=match listener.accept(){Ok(pair)=>pair,Err(e) if e.kind()==std::io::ErrorKind::WouldBlock&&Instant::now()<deadline=>{
    std::thread::sleep(Duration::from_millis(5));continue},Err(e)=>return Err(e.into())};
   // On Windows the accepted connection inherits the mode of the listener.
   sock.set_nonblocking(false)?;
   sock.set_read_timeout(Some(Duration::from_secs(2)))?;
   let mut input=BufReader::new(&sock);let mut line=String::new();input.read_line(&mut line)?;
   let mut request=line.split_ascii_whitespace();ensure!(request.next()==Some("HEAD"),"S3 observation body/list/mutation requested");
   let expected=if calls<4{"/dot-owned-s3-observation/selected/files/item"}else if calls==4{"/dot-owned-s3-observation/selected/files/null"}else{"/dot-owned-s3-observation/selected/files/weak"};
   ensure!(request.next()==Some(expected),"S3 observation left exact bucket/prefix/key");
   let mut condition=None;loop{line.clear();input.read_line(&mut line)?;if line=="\r\n"||line.is_empty(){break}
    if let Some((name,value))=line.split_once(':'){if name.eq_ignore_ascii_case("if-match"){ensure!(condition.is_none(),"duplicate conditional header");condition=Some(value.trim().to_owned());}}}
   ensure!(condition.as_deref()==if (1..=3).contains(&calls){Some("\"multipart-3\"")}else{None},"S3 HEAD conditional request differs");drop(input);
   if calls==2{write!(sock,"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;}
   else{let version=match calls{0|1=>"native-version-a",3=>"native-version-b",_=>"null"};
    let etag=if calls==5{"W/\"weak\""}else{"\"multipart-3\""};
    write!(sock,"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nETag: {}\r\nx-amz-version-id: {}\r\nConnection: close\r\n\r\n",etag,version)?;}
   sock.flush()?;calls+=1;
  }
  Ok(calls)
 });
 let runtime=tokio::runtime::Builder::new_current_thread().enable_all().build()?;
 let enter=runtime.enter();
 let http=reqwest013::Client::builder().no_proxy().redirect(reqwest013::redirect::Policy::none())
  .retry(reqwest013::retry::never()).connect_timeout(Duration::from_secs(3)).timeout(Duration::from_secs(5)).http1_only().build()?;
 let op=opendal::Operator::from_iter::<opendal::services::S3>([
  ("endpoint",endpoint),("bucket","dot-owned-s3-observation".into()),("root","/selected/".into()),
  ("region","us-east-1".into()),("access_key_id","synthetic-only".into()),("secret_access_key","synthetic-only".into()),
  ("disable_config_load","true".into()),("disable_ec2_metadata","true".into()),("enable_virtual_host_style","false".into()),
 ].into_iter().map(|(k,v)|(k.to_owned(),v)))?;
 let transport=opendal::HttpTransporter::new(opendal_http_transport_reqwest::ReqwestTransport::new(http));
 let op=op.with_context(opendal::OperationContext::new().with_http_transport(transport));drop(enter);
 let first=runtime.block_on(observe_s3_key_metadata(&op,"files/item",None))?;
 assert_eq!(first.container,"dot-owned-s3-observation");assert_eq!(first.selected_prefix,"/selected/");assert_eq!(first.relative_key,"files/item");
 assert_eq!(first.positive_version_id(),Some("native-version-a"));assert_eq!(first.stored_bytes,12);assert_eq!(first.condition(),Some("\"multipart-3\""));
 let mut foreign=first.clone();foreign.selected_prefix="/elsewhere/".into();
 assert!(runtime.block_on(observe_s3_key_metadata(&op,"files/item",Some(&foreign))).is_err());
 assert!(runtime.block_on(observe_s3_key_metadata(&op,"../outside",None)).is_err());
 assert_eq!(runtime.block_on(observe_s3_key_metadata(&op,"files/item",Some(&first)))?,first);
 assert!(runtime.block_on(observe_s3_key_metadata(&op,"files/item",Some(&first))).is_err());
 // Endpoint returns 200 and the same ETag despite different native version.
 assert!(runtime.block_on(observe_s3_key_metadata(&op,"files/item",Some(&first))).is_err());
 let null=runtime.block_on(observe_s3_key_metadata(&op,"files/null",None))?;
 assert_eq!(null.version_id.as_deref(),Some("null"));assert!(null.positive_version_id().is_none());assert!(null.condition().is_some());
 assert!(runtime.block_on(observe_s3_key_metadata(&op,"files/weak",None)).is_err());
 assert_eq!(server.join().expect("S3 synthetic HEAD thread")?,6);
 Ok(())
}
