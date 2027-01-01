 //! Self-hosted thumbnail storage contract. The current authorized index is the
 //! source of truth; no thumbnail request supplies a provider URL, credentials,
 //! file data, or a logical identity. No production provider/renderer is wired.
 use anyhow::{ensure,Context,Result};
 use crate::{desktop_preview::{self,ProfileBinding,Version,Preview,Source},immutable_pack::{self,Domain,Format,Manifest,PackBuilder,PackClass,PackInfo,PackStore,Placement,RecordCodec,GroupMode}};
 use std::{collections::BTreeMap,fs::{self,File},io::{Read,Write},path::Path};
mod pixels;
 #[derive(Clone,Debug,PartialEq,Eq)]
 pub struct CurrentPreview{
  pub profile:ProfileBinding,pub relative_path:String,pub binding_id:String,pub directory_id:String,pub parent_id:String,pub logical_id:String,
  /// Stable source CONTENT version from trusted metadata, unchanged by a mere rename.
  pub content_version:String,pub source:Version,pub policy_revision:u64,pub key_version:u32,
  pub renderer_version:u32,pub max_edge:u32,pub self_hosted:bool,
 }
 #[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum PreviewWorkerAuthority{Ordinary,NativeRequired(Option<[u8;32]>),NotAuthorized}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum PreviewMediaSupport{
 OrdinaryImage,
 NativeWorkerRequired{extension:&'static str},
 Unsupported{reason:&'static str},
}
/// Explicit media support classification for self-hosted preview packs.
/// Keeps unsupported document types (such as `.txt` or legacy binary Office)
/// explicitly separated from native-rendered types so default OS icons are
/// never mistaken for real thumbnails.
pub fn classify_preview_media_support(path:&str)->PreviewMediaSupport{
 match renderer_extension(path).ok().map(str::to_ascii_lowercase).as_deref(){
  Some("png"|"jpg"|"jpeg")=>PreviewMediaSupport::OrdinaryImage,
  Some("pdf")=>PreviewMediaSupport::NativeWorkerRequired{extension:"pdf"},
  Some("mp4")=>PreviewMediaSupport::NativeWorkerRequired{extension:"mp4"},
  Some("docx")=>PreviewMediaSupport::NativeWorkerRequired{extension:"docx"},
  Some("xlsx")=>PreviewMediaSupport::NativeWorkerRequired{extension:"xlsx"},
  Some("pptx")=>PreviewMediaSupport::NativeWorkerRequired{extension:"pptx"},
  Some("txt")=>PreviewMediaSupport::Unsupported{reason:"plain_text_no_native_renderer"},
  Some("doc"|"xls"|"ppt")=>PreviewMediaSupport::Unsupported{reason:"legacy_binary_office_unsupported"},
  _=>PreviewMediaSupport::Unsupported{reason:"extension_not_authorized_for_preview_pack"},
 }
}
#[derive(Clone,Copy,Debug,PartialEq)]
pub struct RenderedPreviewMetrics{
 pub width:u32,
 pub height:u32,
 pub visible_pixels:u64,
 pub luma_min:u8,
 pub luma_max:u8,
 pub luma_spread:u8,
 pub luma_stddev:f64,
}
/// Decode and validate a rendered native document/video thumbnail so blank,
/// all-transparent, or uniform solid-color frames (such as a failed black
/// video decode or blank placeholder) cannot be published as real thumbnails.
pub fn validate_native_rendered_preview(bytes:&[u8],mime:&str,max_edge:u32,extension:&str)->Result<RenderedPreviewMetrics>{
 ensure!(!bytes.is_empty()&&bytes.len()<=desktop_preview::MAX_PREVIEW_BYTES,"invalid or oversized encoded preview");
 let format=match mime{
  "image/png"=>image::ImageFormat::Png,
  "image/jpeg"=>image::ImageFormat::Jpeg,
  _=>anyhow::bail!("unsupported rendered preview mime"),
 };
 ensure!(image::guess_format(bytes).ok()==Some(format),"invalid or oversized encoded preview");
 let mut reader=image::ImageReader::with_format(std::io::Cursor::new(bytes),format);
 let mut limits=image::Limits::default();
 limits.max_image_width=Some(max_edge);
 limits.max_image_height=Some(max_edge);
 limits.max_alloc=Some(32*1024*1024);
 reader.limits(limits);
 let decoded=reader.decode().map_err(|_|anyhow::anyhow!("invalid or oversized encoded preview"))?;
 let (w,h)=(decoded.width(),decoded.height());
 ensure!(w>0&&h>0&&w<=max_edge&&h<=max_edge,"invalid or oversized encoded preview");
 let pixels::Stats{visible,min_luma,max_luma,sum,sum_sq}=match &decoded{
  image::DynamicImage::ImageRgba8(img)=>pixels::measure::<4>(img.as_raw()),
  image::DynamicImage::ImageRgb8(img)=>pixels::measure::<3>(img.as_raw()),
  image::DynamicImage::ImageLuma8(img)=>pixels::measure::<1>(img.as_raw()),
  image::DynamicImage::ImageLumaA8(img)=>pixels::measure::<2>(img.as_raw()),
  _=>pixels::measure::<4>(decoded.to_rgba8().as_raw()),
 };
 ensure!(visible>0,"rendered preview is blank or fully transparent");
 let spread=max_luma.saturating_sub(min_luma);
 let mean=(sum as f64)/(visible as f64);
 let variance=(((sum_sq as f64)/(visible as f64))-(mean*mean)).max(0.0);
 let stddev=variance.sqrt();
 let ext=extension.trim_start_matches('.').to_ascii_lowercase();
 if matches!(ext.as_str(),"mp4"|"pdf"|"docx"|"xlsx"|"pptx"){
  ensure!(spread>2,"rendered native preview is uniform solid color; refusing blank or fallback frame");
 }
 Ok(RenderedPreviewMetrics{width:w,height:h,visible_pixels:visible,luma_min:min_luma,luma_max:max_luma,luma_spread:spread,luma_stddev:stddev})
}
pub trait AuthorizedPreviewIndex{
  /// Must enforce current profile/root/path authorization and supply stable
  /// source content identity. No default authority is granted.
  fn current(&self,_profile:&ProfileBinding,_relative_path:&str)->Option<CurrentPreview>{None}
 // Explicit current package owner reference for native-rendered items only.
 fn current_preview_worker_authority(&self,_profile:&ProfileBinding,path:&str)->PreviewWorkerAuthority{
  match renderer_extension(path).ok().map(str::to_ascii_lowercase).as_deref(){
   Some("png"|"jpg"|"jpeg")=>PreviewWorkerAuthority::Ordinary,
   Some("pdf"|"mp4"|"docx"|"xlsx"|"pptx")=>PreviewWorkerAuthority::NativeRequired(None),
   _=>PreviewWorkerAuthority::NotAuthorized,
  }
 }
 // Local installed worker generation must additionally remain current for
 // publishing. Cold reads use only the separately authenticated shared epoch.
 fn current_native_worker_local_reference(&self,_profile:&ProfileBinding,_path:&str)->Option<[u8;32]>{None}
 }
 pub struct PreviewTicket{current:CurrentPreview}
 impl PreviewTicket{
  pub(crate) fn current_context(&self)->&CurrentPreview{&self.current}
  pub fn request(&self)->desktop_preview::Request{desktop_preview::Request{profile:self.current.profile.profile.clone(),path:self.current.relative_path.clone(),version:self.current.source.clone(),max_edge:self.current.max_edge}}
 }
 fn opaque(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
 fn check_context(c:&CurrentPreview)->Result<()>{
  ensure!(c.self_hosted&&c.key_version>0&&c.renderer_version>0&&(desktop_preview::MIN_EDGE..=desktop_preview::MAX_EDGE).contains(&c.max_edge),"self-hosted preview not enabled or key policy unavailable");
  ensure!(!c.profile.profile.is_empty()&&!c.profile.root_identity.is_empty()&&desktop_preview::valid_path(&c.relative_path)&&desktop_preview::valid_version(&c.source),"invalid current preview scope or version");
  ensure!([&c.binding_id,&c.directory_id,&c.parent_id,&c.logical_id,&c.content_version].into_iter().all(|s|opaque(s)),"invalid stable preview identity");Ok(())
 }
 pub fn capture(index:&impl AuthorizedPreviewIndex,profile:&ProfileBinding,path:&str)->Result<PreviewTicket>{
  ensure!(desktop_preview::valid_path(path),"invalid preview path");let c=index.current(profile,path).context("preview scope not authorized")?;
  ensure!(c.profile==*profile&&c.relative_path==path,"preview scope mismatch");check_context(&c)?;Ok(PreviewTicket{current:c})
 }
 pub(crate) fn recheck(index:&impl AuthorizedPreviewIndex,t:&PreviewTicket)->Result<()>{
  let c=&t.current;ensure!(index.current(&c.profile,&c.relative_path).as_ref()==Some(c),"preview source or authorization changed");Ok(())
 }
 fn renderer_extension(path:&str)->Result<&str>{
  Path::new(path).extension().and_then(|x|x.to_str()).filter(|x|!x.is_empty()&&x.len()<=16&&x.bytes().all(|b|b.is_ascii_alphanumeric())).context("unsupported source extension")
 }
 /// No device-local profile/path/mtime is persisted in this digest. Stable
 /// logical/content identity allows a same-extension rename and cross-device
 /// lookup without downloading the original file. Bind the exact validated
 /// extension supplied to the renderer (case preserved), plus the existing
 /// renderer version. A v1 preview is a cache miss under v2, never source data.
 pub fn source_identity(ticket:&PreviewTicket)->Result<String>{
  let c=&ticket.current;
  let ext=renderer_extension(&c.relative_path)?;
  Ok(blake3::hash(&serde_json::to_vec(&("CloudSync/preview-content/v2",&c.binding_id,&c.logical_id,&c.content_version,c.source.hash.to_ascii_lowercase(),c.source.size,c.policy_revision,c.renderer_version,c.max_edge,ext))?).to_hex().to_string())
 }
 /// Canonical portable generation token. Both the trusted shared owner
/// mapping and the local worker installation must use this exact encoding.
/// This function only encodes already authorized fields; it grants nothing.
pub(crate) fn native_shared_publication_reference(scope:&str,generation:u64,policy:&str,package:&str)->Result<[u8;32]>{
 ensure!(opaque(scope)&&generation>0&&opaque(policy)&&opaque(package),"invalid portable native preview publication reference");
 Ok(*blake3::hash(&serde_json::to_vec(&("CloudSync/native-preview-worker-shared-authority/v1",scope,generation,policy,package))?).as_bytes())
}
pub(crate) fn worker_reference(index:&impl AuthorizedPreviewIndex,t:&PreviewTicket)->Result<Option<[u8;32]>>{
  let ext=renderer_extension(&t.current.relative_path)?.to_ascii_lowercase();
  match index.current_preview_worker_authority(&t.current.profile,&t.current.relative_path){
   PreviewWorkerAuthority::Ordinary if matches!(ext.as_str(),"png"|"jpg"|"jpeg")=>Ok(None),
   PreviewWorkerAuthority::NativeRequired(Some(reference)) if matches!(ext.as_str(),"pdf"|"mp4"|"docx"|"xlsx"|"pptx")&&reference!=[0;32]=>Ok(Some(reference)),
   _=>anyhow::bail!("preview worker authority unavailable or incompatible"),
  }
 }
 pub(crate) fn recheck_worker(index:&impl AuthorizedPreviewIndex,t:&PreviewTicket,expected:Option<[u8;32]>)->Result<()>{
  recheck(index,t)?;ensure!(worker_reference(index,t)?==expected,"native preview worker publication reference changed");Ok(())
 }
 #[derive(Clone,Copy,Debug,PartialEq,Eq)]
 pub struct NativeWorkerPublicationReference{pub local:[u8;32],pub shared:[u8;32]}
 fn recheck_worker_publication(index:&impl AuthorizedPreviewIndex,t:&PreviewTicket,reference:Option<NativeWorkerPublicationReference>)->Result<()>{
  recheck_worker(index,t,reference.map(|r|r.shared))?;
  if let Some(reference)=reference{
   ensure!(index.current_native_worker_local_reference(&t.current.profile,&t.current.relative_path)==Some(reference.local),"native preview local worker approval changed");
  }
  Ok(())
 }
 fn check_render_worker_authority(index:&impl AuthorizedPreviewIndex,t:&PreviewTicket,reference:Option<NativeWorkerPublicationReference>)->Result<()>{
  ensure!(worker_reference(index,t)?==reference.map(|r|r.shared),"preview renderer does not match current shared worker authority");
  recheck_worker_publication(index,t,reference)
 }
 fn source_identity_with_worker_reference(t:&PreviewTicket,reference:Option<[u8;32]>)->Result<String>{
  let base=source_identity(t)?;
  if let Some(reference)=reference{
   Ok(blake3::hash(&serde_json::to_vec(&("CloudSync/native-preview-content/v1",base,reference))?).to_hex().to_string())
  }else{Ok(base)}
 }
 struct Guard<'a,S,I>{store:&'a S,index:&'a I,ticket:&'a PreviewTicket,worker_reference:Option<[u8;32]>,local_reference:Option<[u8;32]>}
 impl<S,I:AuthorizedPreviewIndex> Guard<'_,S,I>{fn check(&self)->Result<()>{
 recheck_worker(self.index,self.ticket,self.worker_reference)?;
 if let Some(local)=self.local_reference{ensure!(self.index.current_native_worker_local_reference(&self.ticket.current.profile,&self.ticket.current.relative_path)==Some(local),"native preview local worker approval changed");}
 Ok(())
}}
 impl<S:PackStore,I:AuthorizedPreviewIndex> PackStore for Guard<'_,S,I>{
  fn verified_range_and_conditional_commit(&self)->bool{self.check().is_ok()&&self.store.verified_range_and_conditional_commit()}
  fn permits(&self,b:&str,d:&str)->bool{self.check().is_ok()&&self.store.permits(b,d)}
  fn permits_selected_record_v1(&self,e:&immutable_pack::Entry,p:&PackInfo)->bool{self.check().is_ok()&&self.store.permits_selected_record_v1(e,p)}
  fn permits_binding(&self,b:&str)->bool{self.check().is_ok()&&self.store.permits_binding(b)}
  fn may_rebuild_index(&self,c:&PackClass)->bool{self.check().is_ok()&&self.store.may_rebuild_index(c)}
  fn create_immutable(&self,p:&PackInfo,source:&Path)->Result<()>{self.check()?;self.store.create_immutable(p,source)}
  fn create_immutable_stage(&self,stage:&immutable_pack::Stage)->Result<()>{self.check()?;self.store.create_immutable_stage(stage)}
  fn read_range(&self,p:&PackInfo,o:u64,n:u64)->Result<Vec<u8>>{self.check()?;self.store.read_range(p,o,n)}
  fn publish_manifest(&self,expected:u64,sealed:&[u8])->Result<()>{self.check()?;self.store.publish_manifest(expected,sealed)}
  fn read_manifest(&self,g:u64)->Result<Vec<u8>>{self.check()?;self.store.read_manifest(g)}
 }
 /// A production implementation must open only an authorized *fully local*
/// source; it must not hydrate placeholders or use a provider URL. Default denies.
pub trait HydratedSource{
 fn open_complete_local(&self,_ticket:&PreviewTicket)->Result<Box<dyn Read>>{anyhow::bail!("fully local source unavailable")}
 /// Explicit trusted in-process renderer input; no path-based plugin may
 /// obtain this lease. Default denies, preserving all native isolation rules.
 fn open_complete_stable_builtin(&self,_ticket:&PreviewTicket)->Result<crate::upload_source::StableUploadSource>{
  anyhow::bail!("stable builtin preview source unavailable")
 }
}
pub struct RenderedBytes{pub bytes:Vec<u8>,pub mime:String}
/// The app supplies a fixed restricted local renderer, never request-controlled
/// handler configuration. The input path is a verified private temporary copy.
pub trait TrustedRenderer{
 fn render_private(&self,input:&Path,max_edge:u32)->Result<RenderedBytes>;
 /// Only a fixed in-process ordinary image renderer can opt in. Never hand
 /// this live user object/path to an external/native renderer process.
 fn supports_stable_builtin(&self)->bool{false}
 fn render_stable_builtin(&self,_input:&std::fs::File,_extension:&str,_max_edge:u32)->Result<RenderedBytes>{
  anyhow::bail!("stable builtin image renderer unavailable")
 }

 #[cfg(all(windows,feature="resident-preview-worker"))]
 fn needs_readonly_stage(&self)->bool{false}
  #[cfg(all(windows,feature="resident-preview-worker"))]
  fn native_worker_publication_reference(&self)->Option<NativeWorkerPublicationReference>{None}
 #[cfg(all(windows,feature="resident-preview-worker"))]
 fn render_verified_readonly(&self,_input:&NativePreviewReadLease<'_>,_max_edge:u32)->Result<RenderedBytes>{
  anyhow::bail!("native readonly renderer unavailable")
 }
}
#[cfg(all(windows,feature="resident-preview-worker"))]
#[path="native_preview_renderer.rs"]
mod native_preview_renderer;
#[cfg(all(windows,feature="resident-preview-worker"))]
pub use native_preview_renderer::NativePreviewReadLease;
#[cfg(all(windows,feature="resident-preview-worker"))]
pub(crate) use native_preview_renderer::{NativeRenderer,TrustedNativeWorkerProvision,worker_blake3_exact};
#[cfg(all(windows,feature="resident-preview-worker"))]
pub use native_preview_renderer::{OwnerNativeWorkerInstall,NativeWorkerInstallReference};
pub struct RenderedPreview{identity:String,preview:Preview,worker_reference:Option<NativeWorkerPublicationReference>}
impl RenderedPreview{pub fn preview(&self)->&Preview{&self.preview}}
fn read_source_digest(mut r:impl Read,mut output:impl Write,limit:u64)->Result<(u64,blake3::Hash)>{
 let mut n=0u64;let mut h=blake3::Hasher::new();let mut buf=[0u8;65536];
 loop{let k=r.read(&mut buf)?;if k==0{break}n=n.checked_add(k as u64).context("source size overflow")?;ensure!(n<=limit,"local source exceeds expected size");h.update(&buf[..k]);output.write_all(&buf[..k])?;}
 Ok((n,h.finalize()))
}
// Plaintext preview input is not safe merely because its staging directory is
// ordinary. Give each render a newly created, proven-private child directory
// before any source read. No recursive cleanup; uncertain paths are retained.
struct PrivateRenderStage{path:std::path::PathBuf,identity:String}
impl PrivateRenderStage{
 #[cfg(windows)]
 fn verified_identity(path:&Path)->Result<String>{
  crate::managed_local_security::private_dir(path)?;
  crate::managed_local_security::identity(path,true)
 }
 #[cfg(unix)]
 fn verified_identity(path:&Path)->Result<String>{
  use std::os::unix::fs::MetadataExt;
  let m=fs::symlink_metadata(path)?;
  ensure!(m.is_dir()&&!m.file_type().is_symlink()&&m.mode()&0o077==0,"invalid private preview directory");
  Ok(format!("{}:{}",m.dev(),m.ino()))
 }
 #[cfg(not(any(windows,unix)))]
 fn verified_identity(_: &Path)->Result<String>{anyhow::bail!("private preview directory unsupported")}
 fn create(parent:&Path)->Result<Self>{
  let m=fs::symlink_metadata(parent)?;
  ensure!(m.is_dir()&&!m.file_type().is_symlink(),"invalid preview staging parent");
  #[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"preview staging reparse point");}
  let path=parent.join(format!("preview-private-{}",uuid::Uuid::new_v4().simple()));
  #[cfg(windows)] crate::managed_local_security::create_private(&path)?;
  #[cfg(unix)] {use std::os::unix::fs::DirBuilderExt;fs::DirBuilder::new().mode(0o700).create(&path)?;}
  #[cfg(not(any(windows,unix)))]{anyhow::bail!("private preview directory unsupported");}
  let identity=Self::verified_identity(&path)?;
  Ok(Self{path,identity})
 }
 fn verify(&self)->Result<()>{
  ensure!(Self::verified_identity(&self.path)?==self.identity,"private preview staging directory replaced");
  Ok(())
 }
 fn create_input(&self,suffix:&str)->Result<PrivateRenderInput<'_>>{
  self.verify()?;
  let mut builder=tempfile::Builder::new();
  builder.prefix("preview-input-").suffix(suffix).disable_cleanup(true);
  #[cfg(windows)]
  let file=builder.make_in(&self.path,crate::managed_local_security::create_preview_render_child)?;
  #[cfg(not(windows))]
  let file=builder.tempfile_in(&self.path)?;
  let input=PrivateRenderInput{stage:self,file:Some(file)};
  self.verify_input_permissions(input.file())?;
  Ok(input)
 }
 fn verify_input_permissions(&self,file:&tempfile::NamedTempFile)->Result<()>{
  self.verify()?;let p=file.path();ensure!(p.parent()==Some(self.path.as_path()),"preview input outside private staging");
  #[cfg(windows)]{
   use crate::managed_local_security as secure;
   secure::private_file_locked(file.as_file())?;
   ensure!(secure::locked_id(file.as_file())?==secure::identity(p,false)?,"preview input identity changed");
  }
  #[cfg(unix)] {
   use std::os::unix::fs::MetadataExt;
   let m=fs::symlink_metadata(p)?;let opened=file.as_file().metadata()?;
   ensure!(m.is_file()&&!m.file_type().is_symlink()&&m.mode()&0o077==0&&m.nlink()==1&&
     (m.dev(),m.ino())==(opened.dev(),opened.ino()),"preview input permissions or identity unverified");
  }
  Ok(())
 }
}
impl Drop for PrivateRenderStage{
 fn drop(&mut self){
  if self.verify().is_ok(){let _=fs::remove_dir(&self.path);}
 }
}
/// An uncertain path must never be removed by the temporary file's path-based Drop.
struct PrivateRenderInput<'a>{stage:&'a PrivateRenderStage,file:Option<tempfile::NamedTempFile>}
impl PrivateRenderInput<'_>{
 fn file(&self)->&tempfile::NamedTempFile{self.file.as_ref().expect("private writer retained")}
 fn file_mut(&mut self)->&mut tempfile::NamedTempFile{self.file.as_mut().expect("private writer retained")}
}
impl Drop for PrivateRenderInput<'_>{
 fn drop(&mut self){
  if let Some(file)=&self.file{
   if self.stage.verify_input_permissions(file).is_err(){return}
   #[cfg(windows)]{let _=crate::managed_local_security::delete_locked(file.as_file());}
   #[cfg(unix)]{let _=fs::remove_file(file.path());}
  }
 }
}
pub fn render_verified(index:&impl AuthorizedPreviewIndex,ticket:&PreviewTicket,source:&impl HydratedSource,renderer:&impl TrustedRenderer,max_source_bytes:u64,stage_dir:&Path)->Result<RenderedPreview>{
 let c=&ticket.current;recheck(index,ticket)?;
 let required_worker=worker_reference(index,ticket)?;
 #[cfg(all(windows,feature="resident-preview-worker"))]
 let required_publication={
  let reference=if renderer.needs_readonly_stage(){
   Some(renderer.native_worker_publication_reference().context("native renderer current local/shared approval unavailable")?)
  }else{None};
  // Exact local and shared approval is checked before any source read or stage.
  check_render_worker_authority(index,ticket,reference)?;reference
 };
 #[cfg(not(all(windows,feature="resident-preview-worker")))]
 ensure!(required_worker.is_none(),"required native preview worker unavailable");
 ensure!(c.source.size<=max_source_bytes,"preview source exceeds configured local rendering limit");
 let m=fs::symlink_metadata(stage_dir)?;ensure!(m.is_dir()&&!m.file_type().is_symlink(),"invalid preview private staging directory");
 #[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"preview staging reparse point");}
 let ext=renderer_extension(&c.relative_path)?;
 if renderer.supports_stable_builtin(){
  ensure!(required_worker.is_none(),"native worker cannot receive a live source object");
  #[cfg(all(windows,feature="resident-preview-worker"))]
  ensure!(!renderer.needs_readonly_stage()&&required_publication.is_none(),"native renderer requires its private readonly stage");
  // Complete identity before and after the trusted in-process decode.
  // Positional readers use the same qualified physical object; source
  // sharing remains noninterfering and content changes fail closed.
  let stable=source.open_complete_stable_builtin(ticket)?;
  ensure!(stable.len()==c.source.size,"stable builtin preview source size changed");
  let held=stable.open_reader()?;
  let (n,h)=read_source_digest(cloudsync_transfer_io::file::Reader::new(&held,0)?,std::io::sink(),c.source.size)?;
  ensure!(n==c.source.size&&h.to_hex().as_str().eq_ignore_ascii_case(&c.source.hash),"stable builtin preview version changed");
  stable.verify_unchanged()?;recheck(index,ticket)?;recheck_worker(index,ticket,None)?;
  let output=renderer.render_stable_builtin(&held,ext,c.max_edge)?;
  stable.verify_unchanged()?;
  let after=read_source_digest(cloudsync_transfer_io::file::Reader::new(&held,0)?,std::io::sink(),c.source.size)?;
  ensure!(after==(n,h),"stable builtin preview source changed during render");
  stable.verify_unchanged()?;
  let(width,height)=image_size(&output.bytes,&output.mime,c.max_edge)?;
  recheck(index,ticket)?;recheck_worker(index,ticket,None)?;
  return Ok(RenderedPreview{identity:source_identity(ticket)?,worker_reference:None,preview:Preview{bytes:output.bytes,mime:output.mime,width,height,source:Source::Local,version:c.source.clone()}})
 }
 let private=PrivateRenderStage::create(stage_dir)?;
 let suffix=format!(".{ext}");let mut input=private.create_input(&suffix)?;
 let (n,h)={
  let copy=input.file_mut();private.verify_input_permissions(copy)?;
  let (n,h)=read_source_digest(source.open_complete_local(ticket)?,
      cloudsync_transfer_io::file::Writer::new(copy.as_file(),0)?,c.source.size)?;
  ensure!(n==c.source.size&&h.to_hex().as_str().eq_ignore_ascii_case(&c.source.hash),"private source does not match authenticated version");
  copy.as_file().sync_all()?;recheck(index,ticket)?;private.verify_input_permissions(copy)?;
  (n,h)
 };
 #[cfg(all(windows,feature="resident-preview-worker"))]
 if renderer.needs_readonly_stage(){
  let mut lease=native_preview_renderer::NativePreviewReadLease::transition(&mut input,ext,n,h)?;
  // Source admission and conversion may be slow. Revalidate both native
  // authorizations immediately before starting the already qualified renderer.
  ensure!(renderer.native_worker_publication_reference()==required_publication,"native worker authority changed before render");
  recheck_worker_publication(index,ticket,required_publication)?;
  let output=renderer.render_verified_readonly(&lease,c.max_edge)?;
  lease.verify_digest(n,h)?;
  let(width,height)=image_size(&output.bytes,&output.mime,c.max_edge)?;
  recheck(index,ticket)?;
  let worker_reference=Some(renderer.native_worker_publication_reference().context("native worker current publication authority unavailable")?);
   ensure!(worker_reference==required_publication&&worker_reference.map(|r|r.shared)==required_worker,"native preview local/shared authority changed during render");
   recheck_worker_publication(index,ticket,worker_reference)?;
   return Ok(RenderedPreview{identity:source_identity_with_worker_reference(ticket,worker_reference.map(|r|r.shared))?,worker_reference,preview:Preview{bytes:output.bytes,mime:output.mime,width,height,source:Source::Local,version:c.source.clone()}})
 }
 let copy=input.file_mut();let output=renderer.render_private(copy.path(),c.max_edge)?;
 private.verify_input_permissions(&copy)?;
 let m=fs::symlink_metadata(copy.path())?;ensure!(m.is_file()&&!m.file_type().is_symlink(),"renderer replaced private source with an unsafe path");
 #[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"renderer replaced private source with reparse point");}
 let after=read_source_digest(cloudsync_transfer_io::file::input(copy.as_file())?,std::io::sink(),c.source.size)?;
 ensure!(after==(n,h),"renderer changed the verified private input");
 let(width,height)=image_size(&output.bytes,&output.mime,c.max_edge)?;
 recheck(index,ticket)?;
 recheck_worker(index,ticket,None)?;
 Ok(RenderedPreview{identity:source_identity(ticket)?,worker_reference:None,preview:Preview{bytes:output.bytes,mime:output.mime,width,height,source:Source::Local,version:c.source.clone()}})
}
pub struct PublishedPreview{pub manifest:Manifest,pub still_current:bool}
 fn image_size(bytes:&[u8],mime:&str,edge:u32)->Result<(u32,u32)>{desktop_preview::validate_image(bytes,mime,edge).map_err(|_|anyhow::anyhow!("invalid or oversized encoded preview"))}
 pub fn publish_preview(store:&impl PackStore,index:&impl AuthorizedPreviewIndex,ticket:&PreviewTicket,rendered:&RenderedPreview,expected_generation:u64,codec:&impl RecordCodec,stage:&Path)->Result<PublishedPreview>{
  let c=&ticket.current;recheck(index,ticket)?;
  recheck_worker_publication(index,ticket,rendered.worker_reference)?;let preview=&rendered.preview;ensure!(rendered.identity==source_identity_with_worker_reference(ticket,rendered.worker_reference.map(|r|r.shared))?,"rendered preview belongs to another source identity");ensure!(preview.source==Source::Local&&preview.version==c.source,"preview not from authorized current local render");
  let dimensions=image_size(&preview.bytes,&preview.mime,c.max_edge)?;ensure!(dimensions==(preview.width,preview.height),"preview dimensions disagree with actual bytes");
  ensure!(store.verified_range_and_conditional_commit()&&store.permits(&c.binding_id,&c.directory_id)&&codec.authenticated(Domain::Preview,c.key_version),"preview backend/key/scope not available");
  let guarded=Guard{store,index,ticket,worker_reference:rendered.worker_reference.map(|r|r.shared),local_reference:rendered.worker_reference.map(|r|r.local)};
  let old=if expected_generation==0{Manifest{generation:0,binding_id:c.binding_id.clone(),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()}}else{immutable_pack::load_manifest(&guarded,&c.binding_id,expected_generation,codec)?};
  let logical_key=format!("preview:{}",c.logical_id);
  ensure!(!old.tombstones.contains_key(&logical_key),"deleted preview identity cannot be revived");
  let revision=old.entries.get(&logical_key).map_or(Some(1),|e|e.identity.logical_revision.checked_add(1)).context("preview revision overflow")?;
  let id=source_identity_with_worker_reference(ticket,rendered.worker_reference.map(|r|r.shared))?;
  let record=immutable_pack::prepare_scoped(c.logical_id.clone(),id,revision,c.policy_revision,c.binding_id.clone(),c.directory_id.clone(),Placement{parent_id:c.parent_id.clone(),temperature:1},Domain::Preview,Format::Raw,true,Some(c.key_version),&preview.bytes,codec)?;
  let (stages,entries)=PackBuilder::new(stage.to_owned(),immutable_pack::DEFAULT_PREVIEW_SOFT)?.build(Domain::Preview,&[record],GroupMode::Directory,codec)?;
  recheck(index,ticket)?;
  let manifest=immutable_pack::append_generation(&guarded,&old,&stages,entries,codec)?;
  // Source may change immediately after the remote CAS. The committed old
  // source version remains valid history, but must not be presented as current.
  Ok(PublishedPreview{manifest,still_current:recheck_worker_publication(index,ticket,rendered.worker_reference).is_ok()&&store.permits(&c.binding_id,&c.directory_id)&&codec.authenticated(Domain::Preview,c.key_version)})
 }
 pub fn read_preview(store:&impl PackStore,index:&impl AuthorizedPreviewIndex,ticket:&PreviewTicket,generation:u64,codec:&impl RecordCodec)->Result<Preview>{
  let c=&ticket.current;recheck(index,ticket)?;
  ensure!(store.permits(&c.binding_id,&c.directory_id)&&codec.authenticated(Domain::Preview,c.key_version),"preview key or scope unavailable");
  let worker_reference=worker_reference(index,ticket)?;
  read_preview_with_worker_reference(store,index,ticket,generation,codec,worker_reference)
 }
 pub(crate) fn read_preview_with_worker_reference(store:&impl PackStore,index:&impl AuthorizedPreviewIndex,ticket:&PreviewTicket,
 generation:u64,codec:&impl RecordCodec,worker_reference:Option<[u8;32]>)->Result<Preview>{
  Ok(read_preview_with_manifest_receipt(store,index,ticket,generation,codec,worker_reference)?.0)
 }
 pub(crate) fn read_preview_with_manifest_receipt(store:&impl PackStore,index:&impl AuthorizedPreviewIndex,ticket:&PreviewTicket,
 generation:u64,codec:&impl RecordCodec,worker_reference:Option<[u8;32]>)->Result<(Preview,[u8;32])>{
  let c=&ticket.current;recheck_worker(index,ticket,worker_reference)?;
  ensure!(store.permits(&c.binding_id,&c.directory_id)&&codec.authenticated(Domain::Preview,c.key_version),"preview key or scope unavailable");
  let guarded=Guard{store,index,ticket,worker_reference,local_reference:None};let verified=immutable_pack::verify_manifest(&guarded,&c.binding_id,generation,codec)?;
  let digest=verified.sealed_digest();
  Ok((read_preview_verified(store,index,ticket,&verified,worker_reference)?,digest))
 }
// Test-only encrypted reference record; never attest renderer provenance.
#[cfg(all(test,windows))]
pub(crate) fn seed_native_reference_preview_for_cold_test(index:&impl AuthorizedPreviewIndex,ticket:&PreviewTicket,png:&[u8],codec:&impl RecordCodec)->Result<immutable_pack::Encoded>{
 let c=&ticket.current;let shared=worker_reference(index,ticket)?.context("fixture native shared authority missing")?;
 image_size(png,"image/png",c.max_edge)?;
 let source=source_identity_with_worker_reference(ticket,Some(shared))?;
 immutable_pack::prepare_scoped(c.logical_id.clone(),source,1,c.policy_revision,c.binding_id.clone(),c.directory_id.clone(),
  Placement{parent_id:c.parent_id.clone(),temperature:1},Domain::Preview,Format::Raw,true,Some(c.key_version),png,codec)
}
#[cfg(all(test,windows))]
pub(crate) fn synthetic_two_page_pdf_for_cold_test()->Vec<u8>{real_local_preview_batch_tests::synthetic_two_page_pdf()}
 fn read_preview_verified<C:RecordCodec>(store:&impl PackStore,index:&impl AuthorizedPreviewIndex,ticket:&PreviewTicket,verified:&immutable_pack::VerifiedManifest<'_,C>,worker_reference:Option<[u8;32]>)->Result<Preview>{
  let c=&ticket.current;recheck_worker(index,ticket,worker_reference)?;let m=verified.manifest();
  ensure!(m.binding_id==c.binding_id&&store.permits(&c.binding_id,&c.directory_id)&&verified.authenticated(Domain::Preview,c.key_version),"preview key or scope unavailable");
  let e=m.entries.get(&format!("preview:{}",c.logical_id)).context("no current preview record")?;
  ensure!(e.identity.source_version==source_identity_with_worker_reference(ticket,worker_reference)?&&e.identity.binding_id==c.binding_id&&e.identity.directory_id==c.directory_id&&e.placement.parent_id==c.parent_id&&e.identity.policy_revision==c.policy_revision&&e.identity.domain==Domain::Preview&&e.identity.encrypted&&e.identity.key_version==Some(c.key_version),"preview record is stale or outside current authority");
  let guarded=Guard{store,index,ticket,worker_reference,local_reference:None};let bytes=verified.read_record(&guarded,&c.logical_id,Domain::Preview)?;
  let mime=match image::guess_format(&bytes)?{image::ImageFormat::Png=>"image/png",image::ImageFormat::Jpeg=>"image/jpeg",_=>anyhow::bail!("unsupported stored preview format")};
  let(width,height)=image_size(&bytes,mime,c.max_edge)?;
  recheck_worker(index,ticket,worker_reference)?;ensure!(store.permits(&c.binding_id,&c.directory_id)&&verified.authenticated(Domain::Preview,c.key_version),"preview authority changed");
  Ok(Preview{bytes,mime:mime.into(),width,height,source:Source::Cloud,version:c.source.clone()})
 }



 // Bounded caller-scheduled batches. No automatic scheduler or untrusted
 // handler selection; source/authorization is verified for every ticket.
 /// What the head manifest already holds for the ticket's current content.
 #[derive(Clone,Copy,Debug,PartialEq,Eq)]
 pub(crate) enum StoredPreview{Current,OtherDirectory,Absent}
 pub(crate) fn stored_preview(index:&impl AuthorizedPreviewIndex,ticket:&PreviewTicket,m:&Manifest)->Result<StoredPreview>{
  let c=&ticket.current;let Some(e)=m.entries.get(&format!("preview:{}",c.logical_id)) else{return Ok(StoredPreview::Absent)};
  let i=&e.identity;
  if i.source_version!=source_identity_with_worker_reference(ticket,worker_reference(index,ticket)?)?||i.policy_revision!=c.policy_revision||i.key_version!=Some(c.key_version){return Ok(StoredPreview::Absent)}
  Ok(if i.directory_id==c.directory_id&&e.placement.parent_id==c.parent_id{StoredPreview::Current}else{StoredPreview::OtherDirectory})
 }
 /// A moved file keeps its content, so its stored preview is encrypted again for
 /// the new directory instead of being rendered from the source.
 pub(crate) fn reuse_stored_preview(store:&impl PackStore,index:&impl AuthorizedPreviewIndex,ticket:&PreviewTicket,m:&Manifest,codec:&impl RecordCodec)->Result<RenderedPreview>{
  ensure!(stored_preview(index,ticket,m)?!=StoredPreview::Absent,"stored preview belongs to other content");
  let c=&ticket.current;
  let reference=worker_reference(index,ticket)?.map(|shared|index.current_native_worker_local_reference(&c.profile,&c.relative_path)
   .map(|local|NativeWorkerPublicationReference{local,shared}).context("native preview local worker approval unavailable")).transpose()?;
  let bytes=immutable_pack::read_loaded_preview(store,m,&c.logical_id,codec)?;
  let mime=match image::guess_format(&bytes)?{image::ImageFormat::Png=>"image/png",image::ImageFormat::Jpeg=>"image/jpeg",_=>anyhow::bail!("unsupported stored preview format")};
  let(width,height)=image_size(&bytes,mime,c.max_edge)?;
  recheck_worker_publication(index,ticket,reference)?;
  Ok(RenderedPreview{identity:source_identity_with_worker_reference(ticket,reference.map(|r|r.shared))?,worker_reference:reference,
   preview:Preview{bytes,mime:mime.into(),width,height,source:Source::Local,version:c.source.clone()}})
 }
 pub(crate) fn still_publishable(index:&impl AuthorizedPreviewIndex,item:&BatchItem<'_>)->bool{recheck_worker_publication(index,item.ticket,item.rendered.worker_reference).is_ok()}
 pub struct BatchItem<'a>{pub ticket:&'a PreviewTicket,pub rendered:&'a RenderedPreview}
 pub struct PublishedBatch{pub manifest:Manifest,pub current:BTreeMap<String,bool>}
 struct BatchGuard<'a,S,I>{store:&'a S,index:&'a I,items:&'a [BatchItem<'a>]}
 impl<S,I:AuthorizedPreviewIndex> BatchGuard<'_,S,I>{fn check(&self)->Result<()>{for it in self.items{recheck_worker_publication(self.index,it.ticket,it.rendered.worker_reference)?;}Ok(())}}
 impl<S:PackStore,I:AuthorizedPreviewIndex> PackStore for BatchGuard<'_,S,I>{
  fn verified_range_and_conditional_commit(&self)->bool{self.check().is_ok()&&self.store.verified_range_and_conditional_commit()}
  fn permits(&self,b:&str,d:&str)->bool{self.check().is_ok()&&self.store.permits(b,d)}
  fn permits_selected_record_v1(&self,e:&immutable_pack::Entry,p:&PackInfo)->bool{self.check().is_ok()&&self.store.permits_selected_record_v1(e,p)}
  fn permits_binding(&self,b:&str)->bool{self.check().is_ok()&&self.store.permits_binding(b)}
  fn may_rebuild_index(&self,c:&PackClass)->bool{self.check().is_ok()&&self.store.may_rebuild_index(c)}
  fn create_immutable(&self,p:&PackInfo,s:&Path)->Result<()>{self.check()?;self.store.create_immutable(p,s)}
  fn create_immutable_stage(&self,stage:&immutable_pack::Stage)->Result<()>{self.check()?;self.store.create_immutable_stage(stage)}
  fn read_range(&self,p:&PackInfo,o:u64,n:u64)->Result<Vec<u8>>{self.check()?;self.store.read_range(p,o,n)}
  fn publish_manifest(&self,g:u64,b:&[u8])->Result<()>{self.check()?;self.store.publish_manifest(g,b)}
  fn read_manifest(&self,g:u64)->Result<Vec<u8>>{self.check()?;self.store.read_manifest(g)}
 }
 pub fn publish_preview_batch(store:&impl PackStore,index:&impl AuthorizedPreviewIndex,items:&[BatchItem<'_>],expected:u64,codec:&impl RecordCodec,stage:&Path)->Result<PublishedBatch>{
  use std::collections::BTreeSet;
  ensure!(!items.is_empty()&&items.len()<=128,"preview batch count out of range");
  let binding=&items[0].ticket.current.binding_id;let mut ids=BTreeSet::new();let mut total=0usize;
  ensure!(store.verified_range_and_conditional_commit(),"preview backend unavailable");
  for it in items{
   let c=&it.ticket.current;let p=&it.rendered.preview;recheck_worker_publication(index,it.ticket,it.rendered.worker_reference)?;
   ensure!(&c.binding_id==binding&&ids.insert(&c.logical_id),"duplicate or cross-repository batch item");
   total=total.checked_add(p.bytes.len()).context("preview batch bytes overflow")?;ensure!(total<=8*1024*1024,"preview batch byte limit");
   ensure!(it.rendered.identity==source_identity_with_worker_reference(it.ticket,it.rendered.worker_reference.map(|r|r.shared))?&&p.source==Source::Local&&p.version==c.source,"rendered preview source identity mismatch");
   ensure!(image_size(&p.bytes,&p.mime,c.max_edge)?==(p.width,p.height)&&store.permits(binding,&c.directory_id)&&codec.authenticated(Domain::Preview,c.key_version),"preview image or scope/key invalid");
  }
  let g=BatchGuard{store,index,items};
  let old=if expected==0{Manifest{generation:0,binding_id:binding.clone(),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()}}else{immutable_pack::load_manifest(&g,binding,expected,codec)?};
  let mut groups=BTreeMap::<(String,String,u64,u32),Vec<immutable_pack::Encoded>>::new();for it in items{let c=&it.ticket.current;let p=&it.rendered.preview;
   let logical_key=format!("preview:{}",c.logical_id);ensure!(!old.tombstones.contains_key(&logical_key),"deleted preview identity cannot be revived");
   let revision=old.entries.get(&logical_key).map_or(Some(1),|e|e.identity.logical_revision.checked_add(1)).context("preview revision overflow")?;
   groups.entry((c.directory_id.clone(),c.parent_id.clone(),c.policy_revision,c.key_version)).or_default().push(immutable_pack::prepare_scoped(c.logical_id.clone(),source_identity_with_worker_reference(it.ticket,it.rendered.worker_reference.map(|r|r.shared))?,revision,c.policy_revision,c.binding_id.clone(),c.directory_id.clone(),Placement{parent_id:c.parent_id.clone(),temperature:1},Domain::Preview,Format::Raw,true,Some(c.key_version),&p.bytes,codec)?);
  }
  let builder=PackBuilder::new(stage.to_owned(),immutable_pack::DEFAULT_PREVIEW_SOFT)?;let(mut packs,mut entries)=(Vec::new(),Vec::new());for group in groups.values(){let(p,e)=builder.build(Domain::Preview,group,GroupMode::Directory,codec)?;packs.extend(p);entries.extend(e);}
  g.check()?;let manifest=immutable_pack::append_generation(&g,&old,&packs,entries,codec)?;
  let current=items.iter().map(|it|{let c=&it.ticket.current;(c.logical_id.clone(),recheck_worker_publication(index,it.ticket,it.rendered.worker_reference).is_ok()&&store.permits(&c.binding_id,&c.directory_id)&&codec.authenticated(Domain::Preview,c.key_version))}).collect();Ok(PublishedBatch{manifest,current})
 }

 // Directory viewport read: fetch authenticated manifest once, merge only
 // contiguous requested record byte ranges (never gaps/unrequested records),
 // then feed existing per-record verification. No provider-specific cache or
 // local index is required. Current ticket authority is checked at every I/O.
 // Exactly one selected span can reuse the complete owned range response.
 // No authority is granted here; callers have already checked the current
 // ticket and later consume the same range through normal record verification.
 fn memoize_single_viewport_record(memo:&mut BTreeMap<(String,u64,u64),Vec<u8>>,id:&str,start:u64,end:u64,span:(u64,u64),actual:Vec<u8>)->Result<()>{
  let len=end.checked_sub(start).context("viewport range overflow")?;
  ensure!(len>0&&span==(start,len)&&actual.len() as u64==len,"viewport slice missing");
  let std::collections::btree_map::Entry::Vacant(slot)=memo.entry((id.to_owned(),start,len))else{anyhow::bail!("duplicate viewport range")};
  slot.insert(actual);Ok(())
 }
 #[cfg(test)]
 #[test]
 fn singleton_viewport_memo_reuses_owned_range_and_rejects_invalid_or_duplicate()->Result<()>{
  let mut memo=BTreeMap::new();let id="synthetic pack";let original=vec![3,1,4,1,5];let address=original.as_ptr();
  memoize_single_viewport_record(&mut memo,id,7,12,(7,5),original)?;
  let key=(id.to_owned(),7,5);let stored=memo.get(&key).context("selected range missing")?;
  assert_eq!(stored.as_ptr(),address);assert_eq!(stored.as_slice(),&[3,1,4,1,5]);
  for (start,end,span,actual) in [(8,12,(8,4),vec![1,2,3]),(7,12,(8,4),vec![0;5]),(12,7,(12,1),vec![1]),(7,7,(7,0),vec![]),(7,12,(7,5),vec![9;6]),(7,12,(7,5),vec![9;5])]{
   assert!(memoize_single_viewport_record(&mut memo,id,start,end,span,actual).is_err());
   assert_eq!(memo.len(),1);assert_eq!(memo.get(&key).unwrap().as_ptr(),address);assert_eq!(memo.get(&key).unwrap().as_slice(),&[3,1,4,1,5]);
  }
  let consumed=memo.remove(&key).context("selected range missing")?;assert_eq!(consumed.as_ptr(),address);assert!(memo.is_empty());
  Ok(())
 }
 struct ReadMemo<'a,S,I>{
  store:&'a S,index:&'a I,tickets:&'a [&'a PreviewTicket],worker_references:Vec<Option<[u8;32]>>,generation:u64,sealed:std::cell::RefCell<Option<Vec<u8>>>,
  ranges:std::cell::RefCell<BTreeMap<(String,u64,u64),Vec<u8>>>,
 }
 impl<S,I:AuthorizedPreviewIndex> ReadMemo<'_,S,I>{fn check(&self)->Result<()>{for (t,reference) in self.tickets.iter().zip(&self.worker_references){recheck_worker(self.index,t,*reference)?;}Ok(())}}
 impl<S:PackStore,I:AuthorizedPreviewIndex> PackStore for ReadMemo<'_,S,I>{
  fn permits(&self,b:&str,d:&str)->bool{self.check().is_ok()&&self.store.permits(b,d)}
  fn permits_selected_record_v1(&self,e:&immutable_pack::Entry,p:&PackInfo)->bool{self.check().is_ok()&&self.store.permits_selected_record_v1(e,p)}
  fn permits_binding(&self,b:&str)->bool{self.check().is_ok()&&self.store.permits_binding(b)}
  fn may_rebuild_index(&self,c:&PackClass)->bool{self.check().is_ok()&&self.store.may_rebuild_index(c)}
  fn create_immutable(&self,_:&PackInfo,_:&Path)->Result<()>{anyhow::bail!("read-only viewport")}
  fn read_range(&self,p:&PackInfo,o:u64,n:u64)->Result<Vec<u8>>{self.check()?;ensure!(self.store.permits_binding(&p.class.binding_id),"preview pack not authorized");self.ranges.borrow_mut().remove(&(p.id.clone(),o,n)).context("viewport range not prefetched or already consumed")}
  fn publish_manifest(&self,_:u64,_:&[u8])->Result<()>{anyhow::bail!("read-only viewport")}
  fn read_manifest(&self,g:u64)->Result<Vec<u8>>{self.check()?;ensure!(g==self.generation,"wrong viewport generation");self.sealed.borrow_mut().take().context("viewport manifest already consumed")}
 }
 // Preflight both the transport memo and retained decoded preview batch. The
 // current renderer writes Raw, but authenticated older/provider records may
 // carry a transform. Do not infer their decoded size from the stored span.
 fn account_viewport_record_bytes(stored:&mut u64,decoded:&mut u64,e:&immutable_pack::Entry)->Result<()> {
  let next_stored=stored.checked_add(e.stored_len).context("viewport bytes overflow")?;
  ensure!(next_stored<=8*1024*1024,"viewport range bytes limit");
  let next_decoded=decoded.checked_add(e.identity.plain_len).context("viewport decoded bytes overflow")?;
  ensure!(next_decoded<=8*1024*1024,"viewport decoded bytes limit");
  *stored=next_stored;*decoded=next_decoded;Ok(())
 }
 #[test]
 fn viewport_preflight_limits_mixed_record_decoded_bytes_without_allocating()->Result<()> {
  const MIB:u64=1024*1024;
  let record=|format,stored_len,plain_len|immutable_pack::Entry{
   identity:immutable_pack::Identity{logical_id:"a".repeat(64),source_version:"b".repeat(64),logical_revision:1,
    binding_id:"c".repeat(64),directory_id:"d".repeat(64),policy_revision:1,domain:Domain::Preview,format,encrypted:true,
    key_version:Some(1),plain_len,plain_digest:"e".repeat(64)},placement:Placement{parent_id:"f".repeat(64),temperature:1},
   pack_id:"1".repeat(64),offset:0,stored_len,stored_digest:"2".repeat(64),
  };
  // Synthetic authenticated-metadata shape only; no record content allocated.
  let (mut stored,mut decoded)=(0,0);
  account_viewport_record_bytes(&mut stored,&mut decoded,&record(Format::Raw,MIB/2+32,MIB/2))?;
  account_viewport_record_bytes(&mut stored,&mut decoded,&record(Format::Zstd,4096,15*MIB/2))?;
  assert_eq!((stored,decoded),(MIB/2+32+4096,8*MIB));
  let prior=(stored,decoded);
  assert!(account_viewport_record_bytes(&mut stored,&mut decoded,&record(Format::Gzip,64,1)).is_err());
  assert_eq!((stored,decoded),prior);
  let (mut stored,mut decoded)=(0,0);
  for _ in 0..16 {account_viewport_record_bytes(&mut stored,&mut decoded,&record(Format::Raw,MIB/2,MIB/2-32))?;}
  assert_eq!(stored,8*MIB);
  assert!(account_viewport_record_bytes(&mut stored,&mut decoded,&record(Format::Raw,1,1)).is_err());
  assert_eq!((stored,decoded),(8*MIB,8*MIB-16*32));
  let (mut stored,mut decoded)=(0,u64::MAX);
  assert!(account_viewport_record_bytes(&mut stored,&mut decoded,&record(Format::Gzip,1,1)).is_err());
  assert_eq!((stored,decoded),(0,u64::MAX));
  let (mut stored,mut decoded)=(u64::MAX,0);
  assert!(account_viewport_record_bytes(&mut stored,&mut decoded,&record(Format::Raw,1,1)).is_err());
  assert_eq!((stored,decoded),(u64::MAX,0));
  Ok(())
 }
 pub fn read_preview_batch(store:&impl PackStore,index:&impl AuthorizedPreviewIndex,tickets:&[&PreviewTicket],generation:u64,codec:&impl RecordCodec)->Result<BTreeMap<String,Preview>>{
  use std::collections::BTreeSet;
  ensure!(!tickets.is_empty()&&tickets.len()<=128&&generation>0,"invalid viewport batch");
  let binding=&tickets[0].current.binding_id;let mut ids=BTreeSet::new();for t in tickets{let c=&t.current;recheck(index,t)?;ensure!(&c.binding_id==binding&&ids.insert(&c.logical_id)&&store.permits(binding,&c.directory_id)&&codec.authenticated(Domain::Preview,c.key_version),"viewport scope/key mismatch");}
  ensure!(store.permits_binding(binding)&&codec.authenticated_manifest(),"viewport manifest unavailable");
  let worker_references=tickets.iter().map(|t|worker_reference(index,t)).collect::<Result<Vec<_>>>()?;
  let sealed=store.read_manifest(generation)?;ensure!(sealed.len()<=16*1024*1024+65536,"viewport manifest bound");
  let mut memo=ReadMemo{store,index,tickets,worker_references,generation,sealed:std::cell::RefCell::new(Some(sealed)),ranges:std::cell::RefCell::new(BTreeMap::new())};let verified=immutable_pack::verify_manifest(&memo,binding,generation,codec)?;let m=verified.manifest();ensure!(memo.sealed.borrow().is_none(),"viewport manifest not consumed");
  let mut by_pack=BTreeMap::<String,Vec<(u64,u64)>>::new();let(mut bytes,mut decoded_bytes)=(0u64,0u64);
  for (i,t) in tickets.iter().enumerate(){let c=&t.current;let e=m.entries.get(&format!("preview:{}",c.logical_id)).context("no current viewport preview")?;
   ensure!(e.identity.source_version==source_identity_with_worker_reference(t,memo.worker_references[i])?&&e.identity.binding_id==*binding&&e.identity.directory_id==c.directory_id&&e.placement.parent_id==c.parent_id&&e.identity.policy_revision==c.policy_revision&&e.identity.domain==Domain::Preview&&e.identity.encrypted&&e.identity.key_version==Some(c.key_version),"viewport preview version/scope mismatch");
   let p=m.packs.get(&e.pack_id).context("viewport pack missing")?;ensure!(p.domain==Domain::Preview&&p.len<=1024*1024&&e.stored_len>0&&e.offset.checked_add(e.stored_len).is_some_and(|x|x<=p.payload_len),"viewport range invalid");
   ensure!(store.permits_selected_record_v1(e,p),"viewport selected record not authorized");
   account_viewport_record_bytes(&mut bytes,&mut decoded_bytes,e)?;by_pack.entry(e.pack_id.clone()).or_default().push((e.offset,e.stored_len));
  }
  for (id,mut ranges)in by_pack{ranges.sort_unstable();let p=m.packs.get(&id).context("viewport pack missing")?;let mut cursor=0;
   while cursor<ranges.len(){let first=cursor;let start=ranges[cursor].0;let mut end=start.checked_add(ranges[cursor].1).context("range overflow")?;cursor+=1;
    while cursor<ranges.len()&&ranges[cursor].0==end{end=end.checked_add(ranges[cursor].1).context("range overflow")?;ensure!(end-start<=1024*1024,"viewport run exceeds bound");cursor+=1;}
    if cursor<ranges.len(){ensure!(ranges[cursor].0>=end,"overlapping viewport ranges");}
    memo.check()?;let actual=store.read_range(p,start,end-start)?;ensure!(actual.len() as u64==end-start,"viewport short range");memo.check()?;
    if cursor-first==1{
     memoize_single_viewport_record(memo.ranges.get_mut(),&id,start,end,ranges[first],actual)?;
    }else{
    for (off,len) in &ranges[first..cursor]{let lo=usize::try_from(*off-start)?;let hi=lo.checked_add(usize::try_from(*len)?).context("viewport index overflow")?;let b=actual.get(lo..hi).context("viewport slice missing")?.to_vec();ensure!(memo.ranges.get_mut().insert((id.clone(),*off,*len),b).is_none(),"duplicate viewport range");}
    }
   }
  }
  let mut result=BTreeMap::new();for (i,t) in tickets.iter().enumerate(){let p=read_preview_verified(&memo,index,t,&verified,memo.worker_references[i])?;result.insert(t.current.logical_id.clone(),p);}
  ensure!(memo.ranges.borrow().is_empty(),"unused viewport ranges");memo.check()?;for t in tickets{let c=&t.current;ensure!(store.permits(&c.binding_id,&c.directory_id)&&codec.authenticated(Domain::Preview,c.key_version),"viewport authority changed");}Ok(result)
 }


#[cfg(test)]
mod private_stage_tests{
 use super::*;
 #[test]fn preview_source_identity_v2_binds_renderer_extension_and_version(){
  let h=blake3::hash(b"synthetic unchanged document bytes").to_hex().to_string();
  let c=CurrentPreview{profile:ProfileBinding{profile:"device-a".into(),root_identity:"owned-a".into()},
   relative_path:"folder/document.pdf".into(),binding_id:h.clone(),directory_id:h.clone(),parent_id:h.clone(),logical_id:h.clone(),
   content_version:h.clone(),source:Version{modified:"1".into(),size:34,hash:h.clone()},policy_revision:1,key_version:1,
   renderer_version:1,max_edge:256,self_hosted:true};
  let first=source_identity(&PreviewTicket{current:c.clone()}).unwrap();
  let legacy=blake3::hash(&serde_json::to_vec(&("CloudSync/preview-content/v1",&c.binding_id,&c.logical_id,&c.content_version,c.source.hash.to_ascii_lowercase(),c.source.size,c.policy_revision,c.renderer_version,c.max_edge)).unwrap()).to_hex().to_string();
  assert_ne!(legacy,first);
  let mut renamed=c.clone();renamed.profile=ProfileBinding{profile:"device-b".into(),root_identity:"owned-b".into()};
  renamed.relative_path="other/renamed.pdf".into();renamed.source.modified="2".into();
  assert_eq!(source_identity(&PreviewTicket{current:renamed.clone()}).unwrap(),first);
  assert_eq!(renderer_extension(&renamed.relative_path).unwrap(),"pdf");
  for ext in ["mp4","PDF"]{
   let mut changed=renamed.clone();changed.relative_path=format!("other/renamed.{ext}");
   assert_eq!(renderer_extension(&changed.relative_path).unwrap(),ext);
   assert_ne!(source_identity(&PreviewTicket{current:changed}).unwrap(),first);
  }
  let mut changed=renamed.clone();changed.renderer_version+=1;
  assert_ne!(source_identity(&PreviewTicket{current:changed}).unwrap(),first);
  let mut invalid=renamed;invalid.relative_path="other/no-extension".into();
  assert!(source_identity(&PreviewTicket{current:invalid}).is_err());
 }
 #[test]fn native_preview_publication_reference_revocation_changes_packed_identity(){
  use std::cell::Cell;
  struct I{c:CurrentPreview,reference:Cell<Option<[u8;32]>>,local:Cell<Option<[u8;32]>>}
  impl AuthorizedPreviewIndex for I{
   fn current(&self,p:&ProfileBinding,path:&str)->Option<CurrentPreview>{(&self.c.profile==p&&self.c.relative_path==path).then(||self.c.clone())}
   fn current_preview_worker_authority(&self,_:&ProfileBinding,_:&str)->PreviewWorkerAuthority{PreviewWorkerAuthority::NativeRequired(self.reference.get())}
   fn current_native_worker_local_reference(&self,_:&ProfileBinding,_:&str)->Option<[u8;32]>{self.local.get()}
  }
  let h=blake3::hash(b"synthetic fixture").to_hex().to_string();
  let c=CurrentPreview{profile:ProfileBinding{profile:"fixture".into(),root_identity:"fixture-root".into()},relative_path:"docs/item.pdf".into(),
   binding_id:h.clone(),directory_id:h.clone(),parent_id:h.clone(),logical_id:h.clone(),content_version:h.clone(),
   source:Version{modified:"1".into(),size:1,hash:h},policy_revision:1,key_version:1,renderer_version:1,max_edge:64,self_hosted:true};
  let index=I{c:c.clone(),reference:Cell::new(Some([1;32])),local:Cell::new(Some([3;32]))};let t=capture(&index,&c.profile,&c.relative_path).unwrap();
  let original=source_identity_with_worker_reference(&t,Some([1;32])).unwrap();
  assert!(recheck_worker(&index,&t,Some([1;32])).is_ok());
  let approved=Some(NativeWorkerPublicationReference{shared:[1;32],local:[3;32]});
  assert!(recheck_worker_publication(&index,&t,approved).is_ok());
  // The same authenticated shared publication generation remains readable from
  // a different synthetic profile/root and a different qualified local token.
  // The producing device's local approval cannot authorize that device.
  let mut other=c.clone();other.profile=ProfileBinding{profile:"other-fixture".into(),root_identity:"other-root".into()};
  let device=I{c:other.clone(),reference:Cell::new(Some([1;32])),local:Cell::new(Some([4;32]))};
  let other_ticket=capture(&device,&other.profile,&other.relative_path).unwrap();
  assert_eq!(source_identity_with_worker_reference(&other_ticket,Some([1;32])).unwrap(),original);
  assert!(recheck_worker(&device,&other_ticket,Some([1;32])).is_ok());
  assert!(recheck_worker_publication(&device,&other_ticket,approved).is_err());
  assert!(recheck_worker_publication(&device,&other_ticket,Some(NativeWorkerPublicationReference{shared:[1;32],local:[4;32]})).is_ok());
  device.reference.set(Some([2;32]));assert!(recheck_worker(&device,&other_ticket,Some([1;32])).is_err());
  assert_ne!(source_identity_with_worker_reference(&other_ticket,Some([2;32])).unwrap(),original);
  index.local.set(None);assert!(recheck_worker_publication(&index,&t,approved).is_err());
  assert!(recheck_worker(&index,&t,Some([1;32])).is_ok());
  index.reference.set(None);assert!(recheck_worker(&index,&t,Some([1;32])).is_err());
  assert_ne!(source_identity_with_worker_reference(&t,None).unwrap(),original);
  index.reference.set(Some([2;32]));assert!(recheck_worker(&index,&t,Some([1;32])).is_err());
  assert_ne!(source_identity_with_worker_reference(&t,Some([2;32])).unwrap(),original);
 }
 #[test]fn native_preview_required_extension_and_local_preflight_refuse_before_source(){
  struct I{c:CurrentPreview,authority:PreviewWorkerAuthority,local:Option<[u8;32]>}
  impl AuthorizedPreviewIndex for I{
   fn current(&self,p:&ProfileBinding,path:&str)->Option<CurrentPreview>{(&self.c.profile==p&&self.c.relative_path==path).then(||self.c.clone())}
   fn current_preview_worker_authority(&self,_:&ProfileBinding,_:&str)->PreviewWorkerAuthority{self.authority}
   fn current_native_worker_local_reference(&self,_:&ProfileBinding,_:&str)->Option<[u8;32]>{self.local}
  }
  let h=blake3::hash(b"synthetic source").to_hex().to_string();
  let c=CurrentPreview{profile:ProfileBinding{profile:"fixture".into(),root_identity:"root".into()},relative_path:"docs/item.pdf".into(),
   binding_id:h.clone(),directory_id:h.clone(),parent_id:h.clone(),logical_id:h.clone(),content_version:h.clone(),
   source:Version{modified:"1".into(),size:1,hash:h},policy_revision:1,key_version:1,renderer_version:1,max_edge:64,self_hosted:true};
  let reference=Some(NativeWorkerPublicationReference{shared:[1;32],local:[2;32]});
  let mut i=I{c:c.clone(),authority:PreviewWorkerAuthority::NativeRequired(Some([1;32])),local:Some([2;32])};
  let t=capture(&i,&i.c.profile,&i.c.relative_path).unwrap();
  assert!(check_render_worker_authority(&i,&t,reference).is_ok());
  i.local=None;assert!(check_render_worker_authority(&i,&t,reference).is_err());
  i.local=Some([3;32]);assert!(check_render_worker_authority(&i,&t,reference).is_err());
  i.local=Some([2;32]);i.authority=PreviewWorkerAuthority::NativeRequired(None);assert!(check_render_worker_authority(&i,&t,reference).is_err());
  i.authority=PreviewWorkerAuthority::NativeRequired(Some([1;32]));i.c.relative_path="docs/item.exe".into();
  let unsupported=capture(&i,&i.c.profile,&i.c.relative_path).unwrap();assert!(worker_reference(&i,&unsupported).is_err());
  i.c.relative_path="docs/item.mp4".into();let video=capture(&i,&i.c.profile,&i.c.relative_path).unwrap();
  assert!(check_render_worker_authority(&i,&video,reference).is_ok());
  // OOXML Office formats (DOCX/XLSX/PPTX) require the same live shared + local
  // native worker authorization as PDF/MP4, while Ordinary/absent grants and
  // legacy binary formats (.doc/.xls/.ppt) remain strictly rejected before stage.
  for office_ext in ["docx","xlsx","pptx"]{
   i.c.relative_path=format!("docs/item.{office_ext}");
   i.local=Some([2;32]);
   i.authority=PreviewWorkerAuthority::NativeRequired(Some([1;32]));
   let office=capture(&i,&i.c.profile,&i.c.relative_path).unwrap();
   assert_eq!(worker_reference(&i,&office).unwrap(),Some([1;32]));
   assert!(check_render_worker_authority(&i,&office,reference).is_ok());
   i.local=None;
   assert!(check_render_worker_authority(&i,&office,reference).is_err());
   i.local=Some([2;32]);
   i.authority=PreviewWorkerAuthority::Ordinary;
   assert!(worker_reference(&i,&office).is_err());
   assert!(check_render_worker_authority(&i,&office,None).is_err());
   i.authority=PreviewWorkerAuthority::NativeRequired(None);
   assert!(worker_reference(&i,&office).is_err());
   assert!(check_render_worker_authority(&i,&office,reference).is_err());
  }
  for legacy_ext in ["doc","xls","ppt"]{
   i.c.relative_path=format!("docs/item.{legacy_ext}");
   i.local=Some([2;32]);
   i.authority=PreviewWorkerAuthority::NativeRequired(Some([1;32]));
   let legacy=capture(&i,&i.c.profile,&i.c.relative_path).unwrap();
   assert!(worker_reference(&i,&legacy).is_err());
   assert!(check_render_worker_authority(&i,&legacy,reference).is_err());
  }
  i.c.relative_path="docs/item.jpg".into();i.authority=PreviewWorkerAuthority::Ordinary;
  let ordinary=capture(&i,&i.c.profile,&i.c.relative_path).unwrap();assert!(check_render_worker_authority(&i,&ordinary,None).is_ok());
 }
 #[cfg(all(windows,feature="resident-preview-worker"))]
 #[test]fn native_preview_revocation_during_source_read_refuses_before_render_call()->Result<()>{
  use std::cell::Cell;
  use std::io::Cursor;
  let payload=b"synthetic local source";
  let hash=blake3::hash(payload).to_hex().to_string();
  let c=CurrentPreview{profile:ProfileBinding{profile:"fixture".into(),root_identity:"fixture-root".into()},relative_path:"docs/item.pdf".into(),binding_id:hash.clone(),directory_id:hash.clone(),parent_id:hash.clone(),logical_id:hash.clone(),content_version:hash.clone(),source:Version{modified:"1".into(),size:payload.len() as u64,hash},policy_revision:1,key_version:1,renderer_version:1,max_edge:64,self_hosted:true};
  struct I{c:CurrentPreview,shared:Cell<Option<[u8;32]>>,local:Cell<Option<[u8;32]>>}
  impl AuthorizedPreviewIndex for I{
   fn current(&self,p:&ProfileBinding,path:&str)->Option<CurrentPreview>{(&self.c.profile==p&&self.c.relative_path==path).then(||self.c.clone())}
   fn current_preview_worker_authority(&self,_:&ProfileBinding,_:&str)->PreviewWorkerAuthority{PreviewWorkerAuthority::NativeRequired(self.shared.get())}
   fn current_native_worker_local_reference(&self,_:&ProfileBinding,_:&str)->Option<[u8;32]>{self.local.get()}
  }
  struct Source<'a>{index:&'a I,bytes:Vec<u8>,mode:u8,opens:Cell<usize>}
  impl HydratedSource for Source<'_>{
   fn open_complete_local(&self,_:&PreviewTicket)->Result<Box<dyn Read>>{
    self.opens.set(self.opens.get()+1);
    match self.mode{1=>self.index.shared.set(None),2=>self.index.local.set(None),3=>self.index.shared.set(Some([8;32])),4=>self.index.local.set(Some([9;32])),_=>{}}
    Ok(Box::new(Cursor::new(self.bytes.clone())))
   }
  }
  struct Renderer{calls:Cell<usize>}
  impl TrustedRenderer for Renderer{
   fn render_private(&self,_:&Path,_:u32)->Result<RenderedBytes>{anyhow::bail!("ordinary path forbidden")}
   fn needs_readonly_stage(&self)->bool{true}
   fn native_worker_publication_reference(&self)->Option<NativeWorkerPublicationReference>{Some(NativeWorkerPublicationReference{shared:[1;32],local:[2;32]})}
   fn render_verified_readonly(&self,_:&NativePreviewReadLease<'_>,_:u32)->Result<RenderedBytes>{self.calls.set(self.calls.get()+1);anyhow::bail!("synthetic render callback only; no worker")}
  }
  let parent=tempfile::tempdir()?;
  for mode in 0..=4{
   let i=I{c:c.clone(),shared:Cell::new(Some([1;32])),local:Cell::new(Some([2;32]))};
   let ticket=capture(&i,&i.c.profile,&i.c.relative_path)?;
   let source=Source{index:&i,bytes:payload.to_vec(),mode,opens:Cell::new(0)};let r=Renderer{calls:Cell::new(0)};
   assert!(render_verified(&i,&ticket,&source,&r,payload.len() as u64,parent.path()).is_err());
   assert_eq!(source.opens.get(),1);
   assert_eq!(r.calls.get(),if mode==0{1}else{0},"stale native authorization reached renderer mode={mode}");
  }
  Ok(())
 }
 #[test]fn preview_plaintext_stage_created_private_before_source_bytes(){
  let parent=tempfile::tempdir().unwrap();
  let private=PrivateRenderStage::create(parent.path()).unwrap();
  private.verify().unwrap();
  let input=private.create_input(".txt").unwrap();let file=input.file();
  private.verify_input_permissions(&file).unwrap();
  assert_eq!(file.as_file().metadata().unwrap().len(),0);
  // An input outside the proven private child must be rejected.
  let other=tempfile::NamedTempFile::new_in(parent.path()).unwrap();
  assert!(private.verify_input_permissions(&other).is_err());
  let path=file.path().to_owned();drop(input);
  assert!(!path.exists(),"verified self-created input must clean up normally");
 }
 #[test]fn preview_uncertain_input_identity_keeps_owned_fixture_and_replacement(){
  let parent=tempfile::tempdir().unwrap();
  let private=PrivateRenderStage::create(parent.path()).unwrap();
  let mut input=private.create_input(".txt").unwrap();
  input.file_mut().as_file_mut().write_all(b"synthetic staged source").unwrap();
  input.file().as_file().sync_all().unwrap();
  let original=input.file().path().to_owned();
  let moved=private.path.join("synthetic-old.txt");
  fs::rename(&original,&moved).unwrap();
  fs::OpenOptions::new().write(true).create_new(true).open(&original).unwrap().write_all(b"synthetic replacement sentinel").unwrap();
  assert!(private.verify_input_permissions(input.file()).is_err());
  drop(input);
  assert_eq!(fs::read(&original).unwrap(),b"synthetic replacement sentinel");
  assert_eq!(fs::read(&moved).unwrap(),b"synthetic staged source");
  drop(private);
  assert_eq!(fs::read(&original).unwrap(),b"synthetic replacement sentinel");
  assert_eq!(fs::read(&moved).unwrap(),b"synthetic staged source");
 }
}

#[cfg(all(test,windows))]
mod real_local_preview_batch_tests {
 use super::*;
 use crate::{allow_roots::Binding,local_managed_repository::{Authority,LocalManagedRepository},managed_local_security as security,repository_key_codec::{self,KeySuite,PublicParameters}};
 use std::{cell::Cell,io::Cursor,path::PathBuf};

 // This authority is limited to the freshly created ordinary fixture and the
 // exact binding. It cannot authorize an existing repository or a provider.
 struct FixtureAuthority{binding:Binding,repo_id:String,repo:PathBuf,enabled:Cell<bool>}
 impl Authority for FixtureAuthority{
  fn root(&self,b:&Binding,id:&str,path:&Path)->bool{
   self.enabled.get()&&b==&self.binding&&id==self.repo_id&&path==self.repo&&
    (if path.exists(){security::private_dir(path).is_ok()}else{security::local_ntfs(path).is_ok()})
  }
  fn local_atomic(&self,path:&Path)->bool{self.enabled.get()&&path==self.repo&&security::local_ntfs(path).is_ok()}
  fn create_repository_root(&self,path:&Path)->Result<()>{
   ensure!(path==self.repo&&self.enabled.get()&&!path.exists(),"fixture root already exists");
   security::create_private(path)
  }
  fn all_packs(&self,b:&Binding)->bool{self.enabled.get()&&b==&self.binding}
 }
 struct FixtureIndex{contexts:BTreeMap<String,CurrentPreview>}
 impl AuthorizedPreviewIndex for FixtureIndex{
  fn current(&self,p:&ProfileBinding,path:&str)->Option<CurrentPreview>{self.contexts.get(path).filter(|c|&c.profile==p).cloned()}
 }
 struct FixtureSources{bytes:BTreeMap<String,Vec<u8>>,opens:Cell<usize>}
 impl HydratedSource for FixtureSources{
  fn open_complete_local(&self,t:&PreviewTicket)->Result<Box<dyn Read>>{
   let data=self.bytes.get(&t.current.relative_path).context("fixture source absent")?;
   self.opens.set(self.opens.get()+1);Ok(Box::new(Cursor::new(data.clone())))
  }
 }
 // Only the synthetic PNG fixture is decoded; normal private-stage and
 // authenticated source checks run in render_verified, not in this test shim.
 struct FixturePngRenderer;
 impl TrustedRenderer for FixturePngRenderer{
  fn render_private(&self,input:&Path,edge:u32)->Result<RenderedBytes>{
   let source=image::open(input)?;let resized=source.resize_exact(edge,edge,image::imageops::FilterType::Nearest);
   let mut out=Cursor::new(Vec::new());resized.write_to(&mut out,image::ImageFormat::Png)?;
   Ok(RenderedBytes{bytes:out.into_inner(),mime:"image/png".into()})
  }
 }
 fn hash(b:&[u8])->String{blake3::hash(b).to_hex().to_string()}
 fn png_fixture(seed:u8)->Result<Vec<u8>>{
  let src=image::RgbaImage::from_fn(128,128,|x,y|image::Rgba([(x as u8).wrapping_add(seed),y as u8,seed,255]));
  let mut out=Cursor::new(Vec::new());image::DynamicImage::ImageRgba8(src).write_to(&mut out,image::ImageFormat::Png)?;Ok(out.into_inner())
 }

 #[test]
 fn builtin_preview_uses_stable_original_without_private_payload_copy()->Result<()>{
  let tmp=tempfile::tempdir()?;let root=tmp.path().canonicalize()?;
  let source_path=root.join("source.png");let stage=root.join("stage");
  security::create_private(&stage)?;
  let bytes=png_fixture(17)?;fs::write(&source_path,&bytes)?;
  let profile=ProfileBinding{profile:"builtin-stable".into(),root_identity:"synthetic-root".into()};
  let digest=hash(&bytes);
  let c=CurrentPreview{profile:profile.clone(),relative_path:"source.png".into(),binding_id:hash(b"binding"),directory_id:hash(b"dir"),parent_id:hash(b"parent"),logical_id:hash(b"logical"),content_version:hash(b"version"),source:Version{modified:"1".into(),size:bytes.len() as u64,hash:digest.clone()},policy_revision:1,key_version:1,renderer_version:1,max_edge:64,self_hosted:true};
  let index=FixtureIndex{contexts:BTreeMap::from([("source.png".into(),c)])};
  let ticket=capture(&index,&profile,"source.png")?;
  struct DirectSource(PathBuf);
  impl HydratedSource for DirectSource{
   fn open_complete_stable_builtin(&self,_:&PreviewTicket)->Result<crate::upload_source::StableUploadSource>{
    Ok(crate::upload_source::StableUploadSource::open(&self.0)?)
   }
  }
  struct DirectRenderer{mutate:Option<PathBuf>}
  impl TrustedRenderer for DirectRenderer{
   fn render_private(&self,_:&Path,_:u32)->Result<RenderedBytes>{anyhow::bail!("private stage forbidden in builtin fixture")}
   fn supports_stable_builtin(&self)->bool{true}
   fn render_stable_builtin(&self,file:&std::fs::File,ext:&str,edge:u32)->Result<RenderedBytes>{
    let mut held=file.try_clone()?;use std::io::{Seek,SeekFrom};
    held.seek(SeekFrom::Start(0))?;
    let decoded=image::ImageReader::with_format(std::io::BufReader::new(held),image::ImageFormat::from_extension(ext).unwrap()).decode()?;
    let mut out=Cursor::new(Vec::new());decoded.thumbnail(edge,edge).write_to(&mut out,image::ImageFormat::Png)?;
    if let Some(path)=self.mutate.as_ref(){fs::write(path,b"synthetic changed original")?;}
    Ok(RenderedBytes{bytes:out.into_inner(),mime:"image/png".into()})
   }
  }
  let source=DirectSource(source_path.clone());
  let rendered=render_verified(&index,&ticket,&source,&DirectRenderer{mutate:None},bytes.len() as u64,&stage)?;
  assert_eq!(rendered.preview().width,64);assert_eq!(rendered.preview().height,64);
  assert_eq!(hash(&fs::read(&source_path)?),digest);
  assert_eq!(fs::read_dir(&stage)?.count(),0);
  assert!(render_verified(&index,&ticket,&source,&DirectRenderer{mutate:Some(source_path.clone())},bytes.len() as u64,&stage).is_err());
  assert_eq!(fs::read_dir(&stage)?.count(),0);
  assert_eq!(fs::read(&source_path)?,b"synthetic changed original");
  Ok(())
 }

 #[test]
 fn old_unbound_native_preview_denied_while_ordinary_v2_png_remains_readable()->Result<()>{
  let temp=tempfile::tempdir()?;let root=temp.path().canonicalize()?;security::local_ntfs(&root)?;
  let repo_path=root.join("repo");let stage=root.join("stage");security::create_private(&stage)?;
  let repo_id=hash(b"synthetic unbound preview compatibility fixture");
  let binding=Binding::new("managed-local",&repo_id,&repo_id).map_err(|_|anyhow::anyhow!("fixture binding"))?;
  let binding_id=repository_key_codec::pack_binding(&binding)?;
  let authority=FixtureAuthority{binding:binding.clone(),repo_id:repo_id.clone(),repo:repo_path.clone(),enabled:Cell::new(true)};
  let repo=LocalManagedRepository::initialize(&repo_path,binding.clone(),&repo_id,&authority)?;
  let params=PublicParameters{scheme:1,salt:[41;32],key_version:1};
  let key=KeySuite::new("synthetic compatibility fixture key only",&params,&binding)?;
  let profile=ProfileBinding{profile:"fixture-profile".into(),root_identity:"fixture-root".into()};
  let mut index=FixtureIndex{contexts:BTreeMap::new()};let mut encoded=Vec::new();
  let png=png_fixture(9)?;
  let mut jpeg=Cursor::new(Vec::new());image::DynamicImage::ImageRgb8(image::RgbImage::from_pixel(128,128,image::Rgb([20,40,60]))).write_to(&mut jpeg,image::ImageFormat::Jpeg)?;
  let jpeg=jpeg.into_inner();
  for (path,preview_bytes) in [("docs/sub/old.pdf",&png),("docs/sub/ordinary.png",&png),("docs/sub/ordinary.jpg",&jpeg)]{
   let c=CurrentPreview{profile:profile.clone(),relative_path:path.into(),binding_id:binding_id.clone(),
    directory_id:hash(b"docs/sub"),parent_id:hash(b"docs"),logical_id:hash(path.as_bytes()),content_version:hash(path.as_bytes()),
    source:Version{modified:"1".into(),size:1,hash:hash(b"x")},policy_revision:1,key_version:1,renderer_version:1,max_edge:128,self_hosted:true};
   let t=PreviewTicket{current:c.clone()};
   encoded.push(immutable_pack::prepare_scoped(c.logical_id.clone(),source_identity(&t)?,1,c.policy_revision,c.binding_id.clone(),c.directory_id.clone(),
    Placement{parent_id:c.parent_id.clone(),temperature:1},Domain::Preview,Format::Raw,true,Some(c.key_version),preview_bytes,&key)?);
   index.contexts.insert(path.into(),c);
  }
  let (packs,entries)=PackBuilder::new(stage,immutable_pack::DEFAULT_PREVIEW_SOFT)?.build(Domain::Preview,&encoded,GroupMode::Directory,&key)?;
  let zero=Manifest{generation:0,binding_id,entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
  let old=immutable_pack::append_generation(&repo,&zero,&packs,entries,&key)?;
  assert_eq!(old.generation,1);assert_eq!(old.entries.len(),3);
  let denied=capture(&index,&profile,"docs/sub/old.pdf")?;
  assert_eq!(old.entries[&format!("preview:{}",denied.current.logical_id)].identity.source_version,source_identity(&denied)?);
  assert!(worker_reference(&index,&denied).is_err());assert!(read_preview(&repo,&index,&denied,1,&key).is_err());
  let ordinary=capture(&index,&profile,"docs/sub/ordinary.png")?;
  assert_eq!(worker_reference(&index,&ordinary)?,None);assert_eq!(read_preview(&repo,&index,&ordinary,1,&key)?.bytes,png);
  let ordinary_jpeg=capture(&index,&profile,"docs/sub/ordinary.jpg")?;
  assert_eq!(worker_reference(&index,&ordinary_jpeg)?,None);assert_eq!(read_preview(&repo,&index,&ordinary_jpeg,1,&key)?.bytes,jpeg);
  struct Incorrect<'a>(&'a FixtureIndex);
  impl AuthorizedPreviewIndex for Incorrect<'_>{
   fn current(&self,p:&ProfileBinding,path:&str)->Option<CurrentPreview>{self.0.current(p,path)}
   fn current_preview_worker_authority(&self,_:&ProfileBinding,_:&str)->PreviewWorkerAuthority{PreviewWorkerAuthority::Ordinary}
  }
  assert!(read_preview(&repo,&Incorrect(&index),&denied,1,&key).is_err());
  Ok(())
 }

 #[test]
 fn local_repository_two_directory_preview_batch_reopen_resize_and_retention()->Result<()>{
  let temp=tempfile::tempdir()?;let root=temp.path().canonicalize()?;security::local_ntfs(&root)?;
  let repo_path=root.join("repo");let stage=root.join("stage");security::create_private(&stage)?;
  let repo_id=hash(b"synthetic preview integration fixture");
  let binding=Binding::new("managed-local",&repo_id,&repo_id).map_err(|_|anyhow::anyhow!("fixture binding"))?;
  let binding_id=repository_key_codec::pack_binding(&binding)?;
  let authority=FixtureAuthority{binding:binding.clone(),repo_id:repo_id.clone(),repo:repo_path.clone(),enabled:Cell::new(true)};
  let repo=LocalManagedRepository::initialize(&repo_path,binding.clone(),&repo_id,&authority)?;
  let params=PublicParameters{scheme:1,salt:[31;32],key_version:1};
  let key=KeySuite::new("synthetic preview test key only",&params,&binding)?;
  let a=ProfileBinding{profile:"synthetic-a".into(),root_identity:"owned-a".into()};
  let b=ProfileBinding{profile:"synthetic-b".into(),root_identity:"owned-b".into()};
  let mut sources=FixtureSources{bytes:BTreeMap::new(),opens:Cell::new(0)};
  let mut ia=FixtureIndex{contexts:BTreeMap::new()};
  for (i,path) in ["alpha/one.png","alpha/two.png","beta/one.png","beta/two.png"].iter().enumerate(){
   let path=path.to_string();let data=png_fixture(i as u8)?;let folder=path.split('/').next().unwrap();
   let c=CurrentPreview{profile:a.clone(),relative_path:path.clone(),binding_id:binding_id.clone(),directory_id:hash(folder.as_bytes()),
    parent_id:hash(b"synthetic parent"),logical_id:hash(path.as_bytes()),content_version:hash(&data),
    source:Version{modified:"1".into(),size:data.len() as u64,hash:hash(&data)},policy_revision:1,key_version:1,renderer_version:1,max_edge:64,self_hosted:true};
   sources.bytes.insert(path.clone(),data);ia.contexts.insert(path,c);
  }
  let paths:Vec<_>=ia.contexts.keys().cloned().collect();
  let tickets:Vec<_>=paths.iter().map(|p|capture(&ia,&a,p)).collect::<Result<_>>()?;
  let imgs:Vec<_>=tickets.iter().map(|t|render_verified(&ia,t,&sources,&FixturePngRenderer,1024*1024,&stage)).collect::<Result<_>>()?;
  let items:Vec<_>=tickets.iter().zip(&imgs).map(|(ticket,rendered)|BatchItem{ticket,rendered}).collect();
  assert_eq!(repo.latest_pack()?,0);
  let published=publish_preview_batch(&repo,&ia,&items,0,&key,&stage)?;
  let m1=published.manifest;assert_eq!(m1.generation,1);assert_eq!(repo.latest_pack()?,1);
  assert_eq!(m1.entries.len(),4);assert_eq!(m1.packs.len(),2);assert!(published.current.values().all(|x|*x));
  for info in m1.packs.values(){
   assert_eq!(info.domain,Domain::Preview);assert!(info.len<=immutable_pack::DEFAULT_PREVIEW_HARD as u64);
   let members:Vec<_>=m1.entries.values().filter(|e|e.pack_id==info.id).collect();assert_eq!(members.len(),2);
   assert!(members.iter().all(|e|Some(&e.identity.directory_id)==info.class.directory_id.as_ref()&&e.identity.encrypted));
  }
  drop(repo);
  let remote=LocalManagedRepository::open(&repo_path,binding.clone(),&repo_id,&authority)?;
  let reader_key=KeySuite::new("synthetic preview test key only",&params,&binding)?;
  let mut ib=FixtureIndex{contexts:ia.contexts.clone()};
  for c in ib.contexts.values_mut(){c.profile=b.clone();c.source.modified="2".into();}
  let bt:Vec<_>=paths.iter().map(|p|capture(&ib,&b,p)).collect::<Result<_>>()?;
  let refs:Vec<_>=bt.iter().collect();let opens=sources.opens.get();
  // A directory grant alone is not sufficient when a store denies the
  // already selected authenticated entry. Verify both wrapper forwarding and
  // the viewport coalescing path before any stored range could be fetched.
  struct DeniedSelected<'a,S>{inner:&'a S,ranges:Cell<usize>}
  impl<S:PackStore> PackStore for DeniedSelected<'_,S>{
   fn permits(&self,b:&str,d:&str)->bool{self.inner.permits(b,d)}
   fn permits_selected_record_v1(&self,_:&immutable_pack::Entry,_:&PackInfo)->bool{false}
   fn permits_binding(&self,b:&str)->bool{self.inner.permits_binding(b)}
   fn create_immutable(&self,_:&PackInfo,_:&Path)->Result<()>{anyhow::bail!("readonly")}
   fn read_range(&self,p:&PackInfo,o:u64,n:u64)->Result<Vec<u8>>{self.ranges.set(self.ranges.get()+1);self.inner.read_range(p,o,n)}
   fn publish_manifest(&self,_:u64,_:&[u8])->Result<()>{anyhow::bail!("readonly")}
   fn read_manifest(&self,g:u64)->Result<Vec<u8>>{self.inner.read_manifest(g)}
  }
  let denied=DeniedSelected{inner:&remote,ranges:Cell::new(0)};
  assert!(denied.permits(&binding_id,&bt[0].current.directory_id));
  assert!(read_preview(&denied,&ib,&bt[0],1,&reader_key).is_err());
  assert!(read_preview_batch(&denied,&ib,&refs,1,&reader_key).is_err());
  assert_eq!(denied.ranges.get(),0);
  let previews=read_preview_batch(&remote,&ib,&refs,1,&reader_key)?;
  assert_eq!(previews.len(),4);assert_eq!(sources.opens.get(),opens);
  for (t,img) in bt.iter().zip(&imgs){let got=&previews[&t.current.logical_id];assert_eq!(got.bytes,img.preview().bytes);assert_eq!((got.width,got.height),(64,64));assert_eq!(got.source,Source::Cloud);}
  // Same logical source and renderer, different authorized directory: the
  // committed old-folder preview is not the current-folder record.
  let mut moved=bt[0].current.clone();
  let old_directory=moved.directory_id.clone();
  let new_directory=bt[2].current.directory_id.clone();
  assert_ne!(old_directory,new_directory);
  moved.relative_path="beta/moved-from-alpha.png".into();
  assert!(!ib.contexts.contains_key(&moved.relative_path));
  moved.directory_id=new_directory.clone();
  let moved_path=moved.relative_path.clone();
  let moved_index=FixtureIndex{contexts:BTreeMap::from([(moved_path.clone(),moved)])};
  let moved_ticket=capture(&moved_index,&b,&moved_path)?;
  assert_eq!(source_identity(&moved_ticket)?,source_identity(&bt[0])?);
  assert!(remote.permits(&binding_id,&old_directory)&&remote.permits(&binding_id,&new_directory));
  assert_eq!(m1.entries[&format!("preview:{}",bt[0].current.logical_id)].identity.directory_id,old_directory);
  let single_error=read_preview(&remote,&moved_index,&moved_ticket,1,&reader_key).err().context("wrong-directory single preview must fail")?;
  assert_eq!(single_error.to_string(),"preview record is stale or outside current authority");
  let batch_error=read_preview_batch(&remote,&moved_index,&[&moved_ticket],1,&reader_key).err().context("wrong-directory batch preview must fail")?;
  assert_eq!(batch_error.to_string(),"viewport preview version/scope mismatch");
  assert_eq!(read_preview(&remote,&ib,&bt[0],1,&reader_key)?.bytes,imgs[0].preview().bytes);
  assert_eq!(read_preview(&remote,&ib,&bt[2],1,&reader_key)?.bytes,imgs[2].preview().bytes);
  assert_eq!(remote.latest_pack()?,1);assert_eq!(sources.opens.get(),opens);
  let changed=&paths[0];let old_id=bt[0].current.logical_id.clone();let old_bytes=imgs[0].preview().bytes.clone();
  ib.contexts.get_mut(changed).unwrap().max_edge=32;
  assert!(read_preview(&remote,&ib,&bt[0],1,&reader_key).is_err());
  let resized=capture(&ib,&b,changed)?;
  assert!(read_preview(&remote,&ib,&resized,1,&reader_key).is_err());
  assert!(publish_preview(&remote,&ib,&resized,&imgs[0],1,&reader_key,&stage).is_err());
  assert_eq!(remote.latest_pack()?,1);
  let new_img=render_verified(&ib,&resized,&sources,&FixturePngRenderer,1024*1024,&stage)?;
  let m2=publish_preview(&remote,&ib,&resized,&new_img,1,&reader_key,&stage)?.manifest;
  assert_eq!(m2.generation,2);assert_eq!(remote.latest_pack()?,2);
  let current=read_preview(&remote,&ib,&resized,2,&reader_key)?;
  assert_eq!((current.width,current.height),(32,32));assert_eq!(current.bytes,new_img.preview().bytes);assert_ne!(current.bytes,old_bytes);
  // Synthetic codec availability is distinct from successful key authentication.
  let wrong_version_params=PublicParameters{scheme:params.scheme,salt:params.salt,key_version:2};
  let wrong_version=KeySuite::new("synthetic preview test key only",&wrong_version_params,&binding)?;
  let wrong_master=KeySuite::new("synthetic-preview-unrelated-master-for-negative-only",&params,&binding)?;
  assert!(reader_key.authenticated(Domain::Preview,1));
  assert!(!wrong_version.authenticated(Domain::Preview,1));
  assert!(wrong_master.authenticated(Domain::Preview,1));
  let opens_before_key_misses=sources.opens.get();
  assert!(read_preview(&remote,&ib,&resized,2,&wrong_version).is_err());
  assert!(immutable_pack::verify_manifest(&remote,&binding_id,2,&wrong_master).is_err());
  assert!(read_preview(&remote,&ib,&resized,2,&wrong_master).is_err());
  assert_eq!(sources.opens.get(),opens_before_key_misses);
  assert_eq!(remote.latest_pack()?,2);
  assert_eq!(read_preview(&remote,&ib,&resized,2,&reader_key)?.bytes,new_img.preview().bytes);
  // A historical record remains readable under the explicit root-wide fixture
  // authority but cannot be presented as a current thumbnail after resize.
  assert_eq!(immutable_pack::read_committed_record(&remote,&binding_id,1,&old_id,Domain::Preview,&reader_key)?,old_bytes);
  assert!(read_preview(&remote,&ib,&resized,1,&reader_key).is_err());
  // Revocation must refuse even the unchanged, correctly authenticated pack.
  authority.enabled.set(false);
  assert!(read_preview(&remote,&ib,&resized,2,&reader_key).is_err());
  authority.enabled.set(true);
  assert_eq!(read_preview(&remote,&ib,&resized,2,&reader_key)?.bytes,new_img.preview().bytes);
  Ok(())
 }

// Future real native worker integration helper. It is deliberately not an
// ignored runnable test: no owner-qualified AppContainer installation exists.
// The separately reviewed fixture owner must supply an actual installed worker
// grant and private ordinary fixture parent. No path/SID from a UI request.
pub(super) fn synthetic_two_page_pdf()->Vec<u8>{
 let first="1 0 0 rg 0 0 32 48 re f\n0 0 1 rg 32 0 32 48 re f\n";
 let second="0 1 0 rg 0 0 64 48 re f\n";
 let objects=[
  "<< /Type /Catalog /Pages 2 0 R >>".to_owned(),
  "<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>".to_owned(),
  "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 64 48] /Resources << >> /Contents 5 0 R >>".to_owned(),
  "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 64 48] /Resources << >> /Contents 6 0 R >>".to_owned(),
  format!("<< /Length {} >>\nstream\n{}endstream",first.len(),first),
  format!("<< /Length {} >>\nstream\n{}endstream",second.len(),second),
 ];
 let mut pdf=b"%PDF-1.4\n".to_vec();let mut offsets=Vec::new();
 for (i,o) in objects.iter().enumerate(){offsets.push(pdf.len());pdf.extend_from_slice(format!("{} 0 obj\n{}\nendobj\n",i+1,o).as_bytes());}
 let xref=pdf.len();pdf.extend_from_slice(b"xref\n0 7\n0000000000 65535 f \n");
 for offset in offsets{pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());}
 pdf.extend_from_slice(format!("trailer\n<< /Size 7 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n").as_bytes());pdf
}
#[cfg(feature="resident-preview-worker")]
fn fixture_png_crc32(bytes:&[u8])->u32{crc32fast::hash(bytes)}
#[cfg(feature="resident-preview-worker")]
fn verify_fixture_png_chunks(bytes:&[u8])->Result<()>{
 ensure!(bytes.len()<=desktop_preview::MAX_PREVIEW_BYTES&&bytes.starts_with(b"\x89PNG\r\n\x1a\n"),"fixture PNG envelope");
 let mut at=8usize;let mut chunks=0usize;let mut idat=false;let mut end=false;
 while at<bytes.len(){
  ensure!(at.checked_add(12).is_some_and(|z|z<=bytes.len())&&chunks<4096,"fixture PNG chunk bound");
  let len=u32::from_be_bytes(bytes[at..at+4].try_into()?) as usize;
  let stop=at.checked_add(12).and_then(|z|z.checked_add(len)).context("fixture PNG chunk overflow")?;
  ensure!(stop<=bytes.len(),"fixture PNG chunk truncated");let kind=&bytes[at+4..at+8];
  ensure!(chunks!=0||kind==b"IHDR"&&len==13,"fixture PNG IHDR missing");
  ensure!(fixture_png_crc32(&bytes[at+4..stop-4])==u32::from_be_bytes(bytes[stop-4..stop].try_into()?),"fixture PNG CRC mismatch");
  if kind==b"IDAT"{idat=true}
  if kind==b"IEND"{ensure!(len==0&&stop==bytes.len(),"fixture PNG IEND invalid");end=true;}
  at=stop;chunks+=1;
 }
 ensure!(chunks>1&&idat&&end,"fixture PNG image incomplete");Ok(())
}
#[cfg(feature="resident-preview-worker")]
pub(super) fn verify_fixture_render_pixels(bytes:&[u8],pdf:bool)->Result<()>{
 verify_fixture_png_chunks(bytes)?;let(w,h)=image_size(bytes,"image/png",64)?;
 // PDF page dimensions can be expressed in DIPs by the system decoder.
 // The expected 4:3 output allows only a one-pixel flooring difference.
 if pdf&&std::env::var("CLOUDSYNC_NATIVE_FIXTURE_ARM").as_deref()==Ok("c1e5ee6b408254b2")&&!((63..=64).contains(&w)&&(47..=48).contains(&h)){anyhow::bail!("synthetic PDF fixture aspect or edge mismatch: width={} height={} aspect_delta={}",w,h,(i64::from(w)*3-i64::from(h)*4).abs());}
 if pdf&&std::env::var("CLOUDSYNC_NATIVE_FIXTURE_ARM").as_deref()==Ok("4f067321ecbb6536")&&!((63..=64).contains(&w)&&(47..=48).contains(&h)){anyhow::bail!("synthetic PDF fixture aspect or edge mismatch: width={} height={} aspect_delta={}",w,h,(i64::from(w)*3-i64::from(h)*4).abs());}
 ensure!((63..=64).contains(&w)&&(47..=48).contains(&h),"fixture aspect or edge mismatch");
 let image=image::load_from_memory_with_format(bytes,image::ImageFormat::Png)?.to_rgba8();
 ensure!(image.width()==w&&image.height()==h,"fixture decoded dimensions mismatch");
 let dominant=|pixel:&image::Rgba<u8>,channel:usize|{
  let other=[0usize,1,2].into_iter().filter(|i|*i!=channel).all(|i|i16::from(pixel[channel])>i16::from(pixel[i])+40);
  other&&pixel[3]>=240
 };
 if pdf{
  ensure!(dominant(image.get_pixel(w/4,h/2),0)&&dominant(image.get_pixel(w*3/4,h/2),2),"fixture PDF first page pattern absent");
 }else{
  verify_fixture_mp4_pattern(&image)?;
 }
 Ok(())
}
#[cfg(feature="resident-preview-worker")]
fn verify_fixture_mp4_pattern(image:&image::RgbaImage)->Result<()>{
 let (w,h)=image.dimensions();
 ensure!((63..=64).contains(&w)&&(47..=48).contains(&h)&&
  (i64::from(w)*3-i64::from(h)*4).abs()<=4,"fixture MP4 native aspect mismatch");
 let red=|p:&image::Rgba<u8>|p[0]>=192&&p[1]<=64&&p[2]<=64&&p[3]>=240;
 let dark=|p:&image::Rgba<u8>|p[0]<=48&&p[1]<=48&&p[2]<=48&&p[3]>=240;
 let mut left=(0u32,0u32);let mut right=(0u32,0u32);let mut rows=(0u32,0u32);
 for y in 0..h{
  let v=(f64::from(y)+0.5)/f64::from(h);
  if !(0.20..=0.80).contains(&v){continue}
  let mut row_left=(0u32,0u32);let mut last_red=None;
  for x in 0..w{
   let u=(f64::from(x)+0.5)/f64::from(w);let p=image.get_pixel(x,y);let is_red=red(p);
   if (0.15..=0.45).contains(&u){left.1+=1;left.0+=u32::from(is_red);}
   if (0.78..=0.90).contains(&u){right.1+=1;right.0+=u32::from(dark(p));}
   if u<=0.50{row_left.1+=1;row_left.0+=u32::from(is_red);}
   if is_red{last_red=Some(u);}
  }
  rows.1+=1;
  if row_left.1>0&&100*row_left.0>=90*row_left.1&&last_red.is_some_and(|u|(0.55..=0.70).contains(&u)){rows.0+=1;}
 }
 let pass=|(hits,total):(u32,u32)|total>0&&100*hits>=90*total;
 ensure!(red(image.get_pixel(w/2,h/2))&&pass(left)&&pass(right)&&pass(rows),
    "fixture MP4 red-left dark-right first visual frame pattern absent");
 // Pixel evidence identifies the initial visual class (n0–2 identical), not
 // the exact PTS/frame index. The actual worker's first-sample control path
 // and source/output binding remain separately required.
 Ok(())
}
#[cfg(feature="resident-preview-worker")]
#[test]
fn native_fixture_mp4_initial_pattern_rejects_blank_later_and_forged_center()->Result<()>{
 let red=image::Rgba([253,0,0,255]);let blue=image::Rgba([0,0,254,255]);let black=image::Rgba([0,0,0,255]);
 let good=image::RgbaImage::from_fn(64,48,|x,_|if x<40{red}else{black});
 verify_fixture_mp4_pattern(&good)?;
 for wrong in [
  image::RgbaImage::from_fn(64,48,|x,_|if x>=24{blue}else{black}),
  image::RgbaImage::from_pixel(64,48,black),image::RgbaImage::from_pixel(64,48,red),
  image::RgbaImage::from_fn(64,48,|x,_|if x<40{red}else{blue}),
  image::RgbaImage::from_fn(64,48,|x,y|if x==32&&y==24{red}else{black}),
  image::RgbaImage::from_fn(64,48,|x,_|if x>=24{red}else{black}),
  image::RgbaImage::from_fn(64,48,|x,_|if x<40{red}else{image::Rgba([0,0,0,0])}),
  image::RgbaImage::from_pixel(32,32,red)
 ]{assert!(verify_fixture_mp4_pattern(&wrong).is_err());}
 Ok(())
}
#[cfg(feature="resident-preview-worker")]
#[test]
fn native_renderer_fixture_default_owner_denies_and_png_crc_guard_is_exact()->Result<()>{
 struct Absent;impl TrustedNativeWorkerProvision for Absent{}
 assert!(NativeRenderer::from_owner(&Absent).is_err());
 let pdf=synthetic_two_page_pdf();assert!(pdf.starts_with(b"%PDF-1.4\n")&&pdf.ends_with(b"%%EOF\n"));
 let good=png_fixture(7)?;verify_fixture_png_chunks(&good)?;
 let mut damaged=good.clone();damaged[19]^=1;assert!(verify_fixture_png_chunks(&damaged).is_err());
 Ok(())
}
#[cfg(feature="resident-preview-worker")]
#[allow(dead_code)]
struct NativeFixtureIndex<'a>{inner:FixtureIndex,local_owner:Option<&'a dyn TrustedNativeWorkerProvision>,shared_owner:&'a dyn NativeFixtureSharedAuthority}
#[cfg(feature="resident-preview-worker")]
pub(super) trait NativeFixtureSharedAuthority{
 fn current_shared_reference(&self,_:&ProfileBinding,_:&str)->Option<[u8;32]>{None}
}
#[cfg(feature="resident-preview-worker")]
impl AuthorizedPreviewIndex for NativeFixtureIndex<'_>{
 fn current(&self,p:&ProfileBinding,path:&str)->Option<CurrentPreview>{self.inner.current(p,path)}
 fn current_preview_worker_authority(&self,p:&ProfileBinding,path:&str)->PreviewWorkerAuthority{
  if self.inner.current(p,path).is_none(){return PreviewWorkerAuthority::NotAuthorized}
  PreviewWorkerAuthority::NativeRequired(self.shared_owner.current_shared_reference(p,path))
 }
 fn current_native_worker_local_reference(&self,p:&ProfileBinding,path:&str)->Option<[u8;32]>{
  self.inner.current(p,path)?;self.local_owner?.current_native_worker_reference()?.local_publication_reference().ok()
 }
}
#[cfg(feature="resident-preview-worker")]
#[derive(Clone,Copy)]
enum NativeFixtureMedia{Pdf,Mp4,Both}
#[cfg(feature="resident-preview-worker")]
#[allow(dead_code)]
pub(super) fn qualified_native_pdf_mp4_publish_and_cold_read_fixture(
 owner:&impl TrustedNativeWorkerProvision,shared_owner:&impl NativeFixtureSharedAuthority,qualified_parent:&Path,mp4_bytes:Vec<u8>,media:NativeFixtureMedia
)->Result<()>{
 // MP4 must come only from the separately qualified synthetic generator:
 // 64x48, fixed 25fps, first three red frames then blue, no audio.
 ensure!(matches!(media,NativeFixtureMedia::Pdf)||(!mp4_bytes.is_empty()&&mp4_bytes.len()<=1024*1024),"synthetic MP4 source unavailable");
 security::private_dir(qualified_parent)?;
 let renderer=NativeRenderer::from_owner(owner)?;
 ensure!(renderer.needs_readonly_stage(),"native fixture requires read lease");
 let temp=tempfile::tempdir_in(qualified_parent)?;let root=temp.path().canonicalize()?;security::local_ntfs(&root)?;
 let repo_path=root.join("repo");let stage=root.join("stage");security::create_private(&stage)?;
 let repo_id=hash(b"synthetic qualified native fixture");let binding=Binding::new("managed-local",&repo_id,&repo_id).map_err(|_|anyhow::anyhow!("fixture binding"))?;
 let binding_id=repository_key_codec::pack_binding(&binding)?;
 let authority=FixtureAuthority{binding:binding.clone(),repo_id:repo_id.clone(),repo:repo_path.clone(),enabled:Cell::new(true)};
 let repo=LocalManagedRepository::initialize(&repo_path,binding.clone(),&repo_id,&authority)?;
 let params=PublicParameters{scheme:1,salt:[37;32],key_version:1};
 let key=KeySuite::new("synthetic native preview test key only",&params,&binding)?;
 let a=ProfileBinding{profile:"synthetic-native-a".into(),root_identity:"owned-a".into()};
 let b=ProfileBinding{profile:"synthetic-native-b".into(),root_identity:"owned-b".into()};
 let mut sources=FixtureSources{bytes:BTreeMap::new(),opens:Cell::new(0)};
 let mut ia=NativeFixtureIndex{inner:FixtureIndex{contexts:BTreeMap::new()},local_owner:Some(owner),shared_owner};
 let mut selected=Vec::new();
 if matches!(media,NativeFixtureMedia::Pdf|NativeFixtureMedia::Both){selected.push(("docs/sub/first.pdf",synthetic_two_page_pdf()));}
 if matches!(media,NativeFixtureMedia::Mp4|NativeFixtureMedia::Both){selected.push(("videos/sub/first.mp4",mp4_bytes));}
 let selected_count=if matches!(media,NativeFixtureMedia::Both){2}else{1};
 ensure!(selected.len()==selected_count,"fixture media selection mismatch");
 for (path,data) in selected{
  let dir=path.rsplit_once('/').context("fixture directory")?.0;
  ia.inner.contexts.insert(path.into(),CurrentPreview{profile:a.clone(),relative_path:path.into(),binding_id:binding_id.clone(),
   directory_id:hash(dir.as_bytes()),parent_id:hash(dir.rsplit_once('/').context("fixture parent")?.0.as_bytes()),
   logical_id:hash(path.as_bytes()),content_version:hash(&data),source:Version{modified:"1".into(),size:data.len() as u64,hash:hash(&data)},
   policy_revision:1,key_version:1,renderer_version:1,max_edge:64,self_hosted:true});
  sources.bytes.insert(path.into(),data);
 }
 let paths:Vec<_>=ia.inner.contexts.keys().cloned().collect();
 let tickets:Vec<_>=paths.iter().map(|p|capture(&ia,&a,p)).collect::<Result<_>>()?;
 let imgs:Vec<_>=tickets.iter().map(|t|render_verified(&ia,t,&sources,&renderer,1024*1024,&stage)).collect::<Result<_>>()?;
 ensure!(sources.opens.get()==selected_count,"fixture original source open count mismatch");
 for (path,img) in paths.iter().zip(&imgs){verify_fixture_render_pixels(&img.preview().bytes,path.ends_with(".pdf"))?;}
 let items:Vec<_>=tickets.iter().zip(&imgs).map(|(ticket,rendered)|BatchItem{ticket,rendered}).collect();
 let published=publish_preview_batch(&repo,&ia,&items,0,&key,&stage)?;
 ensure!(published.manifest.generation==1&&published.manifest.entries.len()==selected_count&&
  published.manifest.entries.values().all(|e|e.identity.encrypted&&e.identity.domain==Domain::Preview)&&
  published.current.values().all(|v|*v),"fixture packed previews incomplete");
 // Original source bytes become unavailable entirely before the second profile
 // opens the immutable encrypted packs. No source opener is passed to read.
 sources.bytes.clear();drop(repo);
 let remote=LocalManagedRepository::open(&repo_path,binding.clone(),&repo_id,&authority)?;
 let reader_key=KeySuite::new("synthetic native preview test key only",&params,&binding)?;
 let mut ib=NativeFixtureIndex{inner:FixtureIndex{contexts:ia.inner.contexts.clone()},local_owner:None,shared_owner};for c in ib.inner.contexts.values_mut(){c.profile=b.clone();}
 let bt:Vec<_>=paths.iter().map(|p|capture(&ib,&b,p)).collect::<Result<_>>()?;
 let refs:Vec<_>=bt.iter().collect();let previews=read_preview_batch(&remote,&ib,&refs,1,&reader_key)?;
 ensure!(previews.len()==selected_count&&sources.opens.get()==selected_count&&sources.bytes.is_empty(),"cold preview source access unexpected");
 for (t,img) in bt.iter().zip(&imgs){
  let got=previews.get(&t.current.logical_id).context("fixture cold preview missing")?;
  ensure!(got.source==Source::Cloud&&got.bytes==img.preview().bytes,"fixture encrypted cold PNG differs");
  verify_fixture_png_chunks(&got.bytes)?;
 }
 // Outer owner must additionally verify actual worker token, Job0, output
 // deadline, cleanup and retained stage proof. This is not production mapping.
 Ok(())
}

// Test-only adapter. The separately reviewed outer fixture provision must
// CREATE the exact new profile and directories (never adopt an existing one).
// This ignored selector cannot activate any production owner.
#[cfg(feature="resident-preview-worker")]
mod qualified_native_fixture_owner {
 use super::*;
 use std::{io::Read,os::windows::{ffi::OsStrExt,fs::OpenOptionsExt,io::AsRawHandle},ptr::null_mut};
 use protocol_digest::{Digest,Sha256};
 use windows_sys::Win32::{
  Foundation::{HANDLE,LocalFree},
  Security::{PSID,IsValidSid,GetLengthSid,EqualSid,IsWellKnownSid,WinLocalSystemSid,GetAce,GetSecurityDescriptorControl,ACL,ACE_HEADER,ACCESS_ALLOWED_ACE,OWNER_SECURITY_INFORMATION,DACL_SECURITY_INFORMATION,SE_DACL_PROTECTED},
  Security::Authorization::{GetSecurityInfo,SE_FILE_OBJECT},
  Storage::FileSystem::{FILE_GENERIC_READ,FILE_READ_ATTRIBUTES,READ_CONTROL,FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_FLAG_BACKUP_SEMANTICS,FILE_FLAG_OPEN_REPARSE_POINT,GetFileInformationByHandleEx,FileIdInfo,FILE_ID_INFO},
  System::SystemServices::ACCESS_ALLOWED_ACE_TYPE,
 };
 const ARM:&str="eb73874898f74dec";
 const PROFILE:&str="Dot.CloudSync.NativeFixture.eb73874898f74dec";
 const WORKER_SHA:&str="5f438e323ae008b2ce12472c13f0254ebedef627978ea54cb665eda35437538c";
 struct FixtureScope{arm:&'static str,profile:&'static str,worker_sha:&'static str,worker_bytes:u64}
 static LEGACY:FixtureScope=FixtureScope{arm:ARM,profile:PROFILE,worker_sha:WORKER_SHA,worker_bytes:77312};
 static PDF_SCOPE:FixtureScope=FixtureScope{arm:"1fae818bff9341e2",profile:"Dot.CloudSync.NativeFixture.1fae818bff9341e2",worker_sha:"94b3545fcc19d6c89230e18d91579ac8f8d244d23493d1da92ba2b82d96152fb",worker_bytes:76288};
 static MP4_SCOPE:FixtureScope=FixtureScope{arm:"9472f7f1b7fd4b97",profile:"Dot.CloudSync.NativeFixture.9472f7f1b7fd4b97",worker_sha:"94b3545fcc19d6c89230e18d91579ac8f8d244d23493d1da92ba2b82d96152fb",worker_bytes:76288};
 static DIAGNOSTIC_PDF_SCOPE:FixtureScope=FixtureScope{arm:"706e03178c824cbf",profile:"Dot.CloudSync.NativeFixture.706e03178c824cbf",worker_sha:"5fa7845be35f1d8a5187a9081f0987cbac193ee715c989502078547414dd1532",worker_bytes:77312};
 static DIAGNOSTIC_MP4_SCOPE:FixtureScope=FixtureScope{arm:"a6a25459fa2047f6",profile:"Dot.CloudSync.NativeFixture.a6a25459fa2047f6",worker_sha:"5fa7845be35f1d8a5187a9081f0987cbac193ee715c989502078547414dd1532",worker_bytes:77312};
 static FIXED_PDF_SCOPE:FixtureScope=FixtureScope{arm:"d1820caef4d5aca9",profile:"Dot.CloudSync.NativeFixture.d1820caef4d5aca9",worker_sha:"3c0366b89ebfd1ca1778b8c20d82ba88d02a537173a144672716651f8642dcdc",worker_bytes:77312};
 static FIXED_MP4_SCOPE:FixtureScope=FixtureScope{arm:"a5feaa7de5aa2226",profile:"Dot.CloudSync.NativeFixture.a5feaa7de5aa2226",worker_sha:"3c0366b89ebfd1ca1778b8c20d82ba88d02a537173a144672716651f8642dcdc",worker_bytes:77312};
 static FIXED_STAGE_DIAG_PDF_SCOPE:FixtureScope=FixtureScope{arm:"da2891aabbd7bd86",profile:"Dot.CloudSync.NativeFixture.da2891aabbd7bd86",worker_sha:"8a4c3f91045d998191d8ae0f37a697bd22a30d15ee5bae06c24891a1f3c8f012",worker_bytes:80384};
 static FIXED_STAGE_DIAG_MP4_SCOPE:FixtureScope=FixtureScope{arm:"e1542ca6aec47c86",profile:"Dot.CloudSync.NativeFixture.e1542ca6aec47c86",worker_sha:"8a4c3f91045d998191d8ae0f37a697bd22a30d15ee5bae06c24891a1f3c8f012",worker_bytes:80384};
 static MP4_BOUNDED_FALLBACK_SCOPE:FixtureScope=FixtureScope{arm:"2886e83799028717",profile:"Dot.CloudSync.NativeFixture.2886e83799028717",worker_sha:"66f094e9a232d09e7f1af616e34a65cdde54dcede8b6406ef50c75fea1ec3f60",worker_bytes:79360};
 static PDF_VALIDATOR_DETAIL_SCOPE:FixtureScope=FixtureScope{arm:"8c0f7f1bcfbcb994",profile:"Dot.CloudSync.NativeFixture.8c0f7f1bcfbcb994",worker_sha:"3886c69106575a9c86d50d338b24c273f75ee3b38a730ab19f4cf2f5c0b4c253",worker_bytes:80384};
 static PDF_BOUNDED_DIP_SCOPE:FixtureScope=FixtureScope{arm:"b35f65c02849b9f6",profile:"Dot.CloudSync.NativeFixture.b35f65c02849b9f6",worker_sha:"763f6bee3ec909e688d983fa3326f6d537c70adf3d0ebb7bbbf00e1e5ef89b7a",worker_bytes:80384};
 static MP4_BOUNDED_DIP_REGRESSION_SCOPE:FixtureScope=FixtureScope{arm:"b8a415c01eea71b9",profile:"Dot.CloudSync.NativeFixture.b8a415c01eea71b9",worker_sha:"763f6bee3ec909e688d983fa3326f6d537c70adf3d0ebb7bbbf00e1e5ef89b7a",worker_bytes:80384};
 static PDF_BOUNDED_DIP_NUMERIC_DETAIL_SCOPE:FixtureScope=FixtureScope{arm:"c1e5ee6b408254b2",profile:"Dot.CloudSync.NativeFixture.c1e5ee6b408254b2",worker_sha:"763f6bee3ec909e688d983fa3326f6d537c70adf3d0ebb7bbbf00e1e5ef89b7a",worker_bytes:80384};
 static PDF_SHORT_AXIS_CEIL_SCOPE:FixtureScope=FixtureScope{arm:"4f067321ecbb6536",profile:"Dot.CloudSync.NativeFixture.4f067321ecbb6536",worker_sha:"cf73b33aa302b9ff1175e2f6b6bfb584262553bc3d94e590b68b099a1725af49",worker_bytes:80896};
 const MP4_SHA:&str="42a1493f6de538d6608dc31e80d4bb40296c44441e10fe1e1833414bebe1a69f";
 #[link(name="userenv")]
 extern "system" {fn DeriveAppContainerSidFromAppContainerName(name:*const u16,sid:*mut PSID)->i32;}
 #[link(name="advapi32")]
 extern "system" {fn FreeSid(sid:PSID)->*mut std::ffi::c_void;}
 struct Sid(PSID);
 impl Drop for Sid{fn drop(&mut self){if !self.0.is_null(){unsafe{FreeSid(self.0);}}}}
 struct Sd(*mut std::ffi::c_void);
 impl Drop for Sd{fn drop(&mut self){if !self.0.is_null(){unsafe{LocalFree(self.0);}}}}
 fn hex(bytes:&[u8])->String{bytes.iter().map(|x|format!("{x:02x}")).collect()}
 fn file_digest(file:&File,expected:u64)->Result<[u8;32]>{
  let mut reader=file;use std::io::{Seek,SeekFrom};reader.seek(SeekFrom::Start(0))?;
  ensure!(reader.metadata()?.len()==expected,"fixture file length mismatch");
  let mut bytes=Vec::new();reader.take(expected.checked_add(1).context("fixture bound")?).read_to_end(&mut bytes)?;
  ensure!(bytes.len() as u64==expected,"fixture file incomplete");Ok(Sha256::digest(&bytes).into())
 }
 fn full_id(file:&File)->Result<[u8;24]>{
  let mut id:FILE_ID_INFO=unsafe{std::mem::zeroed()};
  ensure!(unsafe{GetFileInformationByHandleEx(file.as_raw_handle() as HANDLE,FileIdInfo,(&mut id as *mut FILE_ID_INFO).cast(),std::mem::size_of::<FILE_ID_INFO>() as u32)}!=0&&
   id.VolumeSerialNumber!=0&&id.FileId.Identifier!=[0;16],"fixture exact physical identity unavailable");
  let mut out=[0;24];out[..8].copy_from_slice(&id.VolumeSerialNumber.to_le_bytes());out[8..].copy_from_slice(&id.FileId.Identifier);Ok(out)
 }
 fn derived_sid(scope:&FixtureScope)->Result<Vec<u8>>{
  let name:Vec<u16>=std::ffi::OsStr::new(scope.profile).encode_wide().chain(Some(0)).collect();let mut slot=null_mut();
  let hr=unsafe{DeriveAppContainerSidFromAppContainerName(name.as_ptr(),&mut slot)};let sid=Sid(slot);
  ensure!(hr==0&&!sid.0.is_null()&&unsafe{IsValidSid(sid.0)}!=0,"fixture package SID unavailable");
  let n=unsafe{GetLengthSid(sid.0)} as usize;ensure!((16..=68).contains(&n),"fixture SID bound");
  Ok(unsafe{std::slice::from_raw_parts(sid.0.cast::<u8>(),n)}.to_vec())
 }
 // ACL readback from actual held object: exact owner and SYSTEM full access,
 // exact package RX only. No broader principal, write/delete or inherited ACE.
 // Current-user owner is independently checked by the existing ACL fingerprint API.
 fn qualified_install_acl(file:&File,sid:&[u8])->Result<()>{
  let _=security::acl_fingerprint_handle(file)?;
  ensure!((16..=68).contains(&sid.len()),"fixture package SID bound");
  let mut aligned=[0u32;17];
  unsafe{std::ptr::copy_nonoverlapping(sid.as_ptr(),aligned.as_mut_ptr().cast::<u8>(),sid.len());}
  let package=aligned.as_mut_ptr().cast();
  unsafe{
   ensure!(IsValidSid(package)!=0,"fixture package SID invalid");
   let(mut owner,mut acl,mut sd):(PSID,*mut ACL,*mut std::ffi::c_void)=(null_mut(),null_mut(),null_mut());
   let err=GetSecurityInfo(file.as_raw_handle() as _,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&mut owner,null_mut(),&mut acl,null_mut(),&mut sd);
   let _sd=Sd(sd);ensure!(err==0&&!owner.is_null()&&!acl.is_null()&&!sd.is_null(),"fixture install ACL unavailable");
   let(mut control,mut revision)=(0u16,0u32);
   ensure!(GetSecurityDescriptorControl(sd,&mut control,&mut revision)!=0&&control&SE_DACL_PROTECTED!=0&&(*acl).AceCount==3,"fixture install ACL not exact/protected");
   let(mut own,mut system,mut app)=(0,0,0);
   for i in 0..3{
    let mut ptr=null_mut();ensure!(GetAce(acl,i,&mut ptr)!=0&&!ptr.is_null(),"fixture install ACE unavailable");
    let header=&*(ptr as *const ACE_HEADER);
    ensure!(header.AceType as u32==ACCESS_ALLOWED_ACE_TYPE&&header.AceFlags==0&&header.AceSize as usize>=std::mem::size_of::<ACCESS_ALLOWED_ACE>(),"fixture install ACE shape");
    let ace=&*(ptr as *const ACCESS_ALLOWED_ACE);let who=std::ptr::addr_of!(ace.SidStart).cast_mut().cast();
    ensure!(IsValidSid(who)!=0&&GetLengthSid(who) as usize+std::mem::offset_of!(ACCESS_ALLOWED_ACE,SidStart)<=header.AceSize as usize,"fixture install ACE SID bound");
    if EqualSid(who,owner)!=0{ensure!(ace.Mask==0x1f01ff,"fixture owner mask mismatch");own+=1}
    else if IsWellKnownSid(who,WinLocalSystemSid)!=0{ensure!(ace.Mask==0x1f01ff,"fixture SYSTEM mask mismatch");system+=1}
    else if EqualSid(who,package)!=0{ensure!(ace.Mask==0x1200a9,"fixture package is not exact RX");app+=1}
    else{anyhow::bail!("fixture unrelated principal");}
   }
   ensure!((own,system,app)==(1,1,1),"fixture ACL principals mismatch");
  }Ok(())
 }
 #[derive(serde::Deserialize)]
 #[serde(deny_unknown_fields)]
 struct ProvisionReceipt{schema:u32,arm:String,profile:String,created_new:bool,zero_requested_capabilities:bool,loopback_exempt:bool,
  sid_hex:String,root_identity:String,worker_id_hex:String,worker_sha256:String,worker_bytes:u64,mp4_sha256:String,mp4_bytes:u64}
 fn ordinary_ancestors(path:&Path,dir:bool)->Result<()>{
  security::ordinary(path,dir)?;security::local_ntfs(path)?;
  for p in path.ancestors().skip(1).filter(|p|p.has_root()){security::ordinary(p,true)?;}
  Ok(())
 }
 // Test-only layout explicitly staged by an independently qualified fixture owner.
 // No developer path, previous scope, or default external media is ever inferred.
 struct FixturePaths{install:std::path::PathBuf,private:std::path::PathBuf,mp4:std::path::PathBuf}
 impl FixturePaths{
  fn new(scope:&FixtureScope)->Result<Self>{
   let root=std::path::PathBuf::from(std::env::var_os("CLOUDSYNC_NATIVE_FIXTURE_ROOT").context("explicit fresh fixture root unavailable")?);
   ensure!(root.is_absolute()&&root.parent().is_some(),"fixture root must be absolute and non-volume");
   ordinary_ancestors(&root,true)?;
   let root=root.canonicalize()?;
   let arm_root=root.join(scope.arm);
   let install=arm_root.join("install");let private=arm_root.join("private");
   // Reject redirects before any receipt or worker is opened.
   for path in [&arm_root,&install,&private]{
    ordinary_ancestors(path,true)?;
    ensure!(path.canonicalize()?==*path,"fixture layout changed or redirected");
   }
   security::private_dir(&private)?;
   Ok(Self{install,private,mp4:arm_root.join("owned.mp4")})
  }
 }
 struct FixtureOwner{reference:NativeWorkerInstallReference,receipt_bytes:Vec<u8>,scope:&'static FixtureScope,paths:FixturePaths}
 impl FixtureOwner{
  fn read_receipt(paths:&FixturePaths)->Result<Vec<u8>>{
   let dir=paths.private.as_path();ordinary_ancestors(dir,true)?;security::private_dir(dir)?;
   let p=dir.join("provision.json");let f=security::private_archive_locked(&p)?;
   ensure!(f.metadata()?.len()<=4096,"fixture receipt cap");let mut b=Vec::new();f.take(4097).read_to_end(&mut b)?;
   ensure!(b.len()<=4096,"fixture receipt cap");Ok(b)
  }
  fn live_install(reference:&NativeWorkerInstallReference,paths:&FixturePaths)->Result<File>{
   let fixed=paths.install.as_path();ordinary_ancestors(fixed,true)?;
   let root=&reference.install_root;
   ensure!(fixed.canonicalize()?==*root&&root.canonicalize()?==*root&&security::identity(root,true)?==reference.install_root_identity,"fixture install root changed");
   let dir=fs::OpenOptions::new().read(true).access_mode(FILE_READ_ATTRIBUTES|READ_CONTROL).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
    .custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).open(root)?;
   qualified_install_acl(&dir,&reference.approved_sid)?;
   let path=root.join("CloudSyncResidentWorker.exe");security::ordinary(&path,false)?;
   let file=fs::OpenOptions::new().read(true).access_mode(FILE_GENERIC_READ).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path)?;
   let _=security::locked_id(&file)?;qualified_install_acl(&file,&reference.approved_sid)?;
   ensure!(path.canonicalize()?==path&&full_id(&file)?==reference.executable_id&&worker_blake3_exact(&file,reference.executable_len)?==reference.executable_blake3,
    "fixture immutable worker changed");Ok(file)
  }
  fn new(scope:&'static FixtureScope)->Result<Self>{
   let paths=FixturePaths::new(scope)?;let bytes=Self::read_receipt(&paths)?;let receipt:ProvisionReceipt=serde_json::from_slice(&bytes)?;
   // Actual creation and network-exemption check are outer independent gates;
   // this receipt records their exact values, not a production grant.
   ensure!(receipt.schema==1&&receipt.arm==scope.arm&&receipt.profile==scope.profile&&receipt.created_new&&receipt.zero_requested_capabilities&&!receipt.loopback_exempt&&
    receipt.worker_sha256==scope.worker_sha&&receipt.worker_bytes==scope.worker_bytes&&receipt.mp4_sha256==MP4_SHA&&receipt.mp4_bytes==1803,"fixture owner receipt mismatch");
   let sid=derived_sid(scope)?;ensure!(hex(&sid)==receipt.sid_hex,"fixture actual package SID mismatch");
   let fixed=paths.install.as_path();ordinary_ancestors(fixed,true)?;
   let root=fixed.canonicalize()?;let path=root.join("CloudSyncResidentWorker.exe");
   let file=fs::OpenOptions::new().read(true).access_mode(FILE_GENERIC_READ).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path)?;
   let id=full_id(&file)?;let digest=file_digest(&file,scope.worker_bytes)?;
   ensure!(hex(&id)==receipt.worker_id_hex&&hex(&digest)==scope.worker_sha&&security::identity(&root,true)?==receipt.root_identity,"fixture installation proof mismatch");
   // The historical fixture receipt pins the original worker by SHA-256.
   // Production admission and the simulated grant always use its actual BLAKE3.
   let executable_blake3=worker_blake3_exact(&file,scope.worker_bytes)?;
   let reference=NativeWorkerInstallReference{owner_incarnation:hash(scope.arm.as_bytes()),package_digest:hex(&executable_blake3),package_generation:1,
    shared_publication_scope:hash(format!("synthetic fixture scope {}",scope.arm).as_bytes()),shared_publication_generation:1,shared_policy_digest:hash(format!("synthetic fixture only no network {}",scope.arm).as_bytes()),
    install_root:root,install_root_identity:receipt.root_identity,executable_id:id,executable_len:scope.worker_bytes,executable_blake3,approved_sid:sid,
    deadline_ms:30000,memory_limit:512*1024*1024,max_source_bytes:1024*1024,max_decoded_bytes:1024*1024};
   let _=Self::live_install(&reference,&paths)?;Ok(Self{reference,receipt_bytes:bytes,scope,paths})
  }
 }
 impl TrustedNativeWorkerProvision for FixtureOwner{
  fn current_native_worker_reference(&self)->Option<NativeWorkerInstallReference>{
   if Self::read_receipt(&self.paths).ok()?.as_slice()!=self.receipt_bytes.as_slice(){return None}
   if derived_sid(self.scope).ok()?.as_slice()!=self.reference.approved_sid.as_slice(){return None}
   let _=Self::live_install(&self.reference,&self.paths).ok()?;Some(self.reference.clone())
  }
  fn approved_native_worker(&self)->Option<OwnerNativeWorkerInstall>{
   let r=self.current_native_worker_reference()?;let executable=Self::live_install(&r,&self.paths).ok()?;
   Some(OwnerNativeWorkerInstall{executable,executable_blake3:r.executable_blake3,executable_len:r.executable_len,approved_sid:r.approved_sid,
    deadline_ms:r.deadline_ms,memory_limit:r.memory_limit,max_source_bytes:r.max_source_bytes,max_decoded_bytes:r.max_decoded_bytes})
  }
 }
 // This synthetic shared grant is separately retained for the two fixture
 // profiles. Cold read authority does not require the local worker grant.
 struct FixtureShared{reference:Cell<Option<[u8;32]>>}
 impl NativeFixtureSharedAuthority for FixtureShared{
  fn current_shared_reference(&self,p:&ProfileBinding,path:&str)->Option<[u8;32]>{
   if !matches!((p.profile.as_str(),p.root_identity.as_str()),("synthetic-native-a","owned-a")|("synthetic-native-b","owned-b"))||
      !matches!(path,"docs/sub/first.pdf"|"videos/sub/first.mp4"){return None}
   self.reference.get()
  }
 }
 fn run_native_owned_media(media:NativeFixtureMedia)->Result<()>{
  ensure!(std::env::var("CLOUDSYNC_NATIVE_FIXTURE_ARM").as_deref()==Ok(ARM)&&std::env::var("CLOUDSYNC_USN_ACCESS").as_deref()==Ok("off"),
   "fixture explicit owner scope unavailable");
  let owner=FixtureOwner::new(&LEGACY)?;
  let mut bytes=Vec::new();
  if !matches!(media,NativeFixtureMedia::Pdf){
  let p=owner.paths.mp4.as_path();ordinary_ancestors(p,false)?;
  let f=fs::OpenOptions::new().read(true).access_mode(FILE_GENERIC_READ).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(p)?;
  ensure!(hex(&file_digest(&f,1803)?)==MP4_SHA,"fixture MP4 digest mismatch");
  let mut r=&f;use std::io::{Seek,SeekFrom};r.seek(SeekFrom::Start(0))?;r.take(1804).read_to_end(&mut bytes)?;
  ensure!(bytes.len()==1803&&hex(&Sha256::digest(&bytes))==MP4_SHA,"fixture MP4 actual bytes mismatch");
  drop(f);
  }
  let shared=FixtureShared{reference:Cell::new(Some(owner.reference.shared_publication_reference()?))};
  qualified_native_pdf_mp4_publish_and_cold_read_fixture(&owner,&shared,owner.paths.private.as_path(),bytes,media)
 }
 #[test]
 #[ignore = "requires separately approved exact new synthetic AppContainer/root provision and immutable worker"]
 fn native_owned_pdf_render_pack_and_cold_read()->Result<()>{run_native_owned_media(NativeFixtureMedia::Pdf)}
 #[test]
 #[ignore = "requires separately approved exact new synthetic AppContainer/root provision and immutable worker"]
 fn native_owned_mp4_render_pack_and_cold_read()->Result<()>{run_native_owned_media(NativeFixtureMedia::Mp4)}
 #[test]
 #[ignore = "requires separately approved exact new synthetic AppContainer/root provision and immutable worker"]
 fn native_owned_pdf_mp4_render_pack_and_cold_read()->Result<()>{run_native_owned_media(NativeFixtureMedia::Both)}
 // Fixed per-media new scope; one durable attempt, never replay on uncertainty.
 fn run_managed_fresh(scope:&'static FixtureScope,pdf:bool)->Result<()>{
  use std::io::Write;
  ensure!(std::env::var("CLOUDSYNC_NATIVE_FIXTURE_ARM").as_deref()==Ok(scope.arm)&&std::env::var("CLOUDSYNC_USN_ACCESS").as_deref()==Ok("off"),"fresh fixture explicit scope unavailable");
  let owner=FixtureOwner::new(scope)?;
  let bytes=if pdf{None}else{
   let p=owner.paths.mp4.as_path();ordinary_ancestors(p,false)?;
   let f=fs::OpenOptions::new().read(true).access_mode(FILE_GENERIC_READ).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(p)?;
   ensure!(hex(&file_digest(&f,1803)?)==MP4_SHA,"fixture MP4 digest mismatch");
   let mut r=&f;use std::io::{Seek,SeekFrom};r.seek(SeekFrom::Start(0))?;let mut bytes=Vec::new();r.take(1804).read_to_end(&mut bytes)?;
   ensure!(bytes.len()==1803&&hex(&Sha256::digest(&bytes))==MP4_SHA,"fixture MP4 actual bytes mismatch");Some(bytes)
  };
  let marker=owner.paths.private.as_path().join("managed-media-attempt-unknown.txt");
  let mut f=fs::OpenOptions::new().write(true).create_new(true).share_mode(0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&marker)?;
  f.write_all(b"single synthetic managed native media attempt; no replay on failure or uncertainty")?;f.sync_all()?;
  crate::local_managed_repository::managed_preview_auth_adapter_tests::qualified_managed_native_media_cold_read(&owner,owner.paths.private.as_path(),bytes)
 }
 #[test]
 #[ignore = "requires independently provisioned exact fresh PDF owner fixture; never legacy or live account"]
 fn native_managed_fresh_pdf_render_pack_cold_read()->Result<()>{run_managed_fresh(&PDF_SCOPE,true)}
 #[test]
 #[ignore = "requires independently provisioned exact fresh MP4 owner fixture; never legacy or live account"]
 fn native_managed_fresh_mp4_render_pack_cold_read()->Result<()>{run_managed_fresh(&MP4_SCOPE,false)}
 #[test]
 #[ignore = "diagnostic status-only worker; independently provisioned fresh synthetic PDF owner; no legacy/live account"]
 fn native_managed_diagnostic_pdf_render_pack_cold_read()->Result<()>{run_managed_fresh(&DIAGNOSTIC_PDF_SCOPE,true)}
 #[test]
 #[ignore = "diagnostic status-only worker; independently provisioned fresh synthetic MP4 owner; no legacy/live account"]
 fn native_managed_diagnostic_mp4_render_pack_cold_read()->Result<()>{run_managed_fresh(&DIAGNOSTIC_MP4_SCOPE,false)}
 #[test]
 #[ignore = "fixed ordinary worker; independently provisioned exact fresh synthetic PDF owner; never legacy/live account"]
 fn native_managed_fixed_pdf_render_pack_cold_read()->Result<()>{run_managed_fresh(&FIXED_PDF_SCOPE,true)}
 #[test]
 #[ignore = "fixed ordinary worker; independently provisioned exact fresh synthetic MP4 owner; never legacy/live account"]
 fn native_managed_fixed_mp4_render_pack_cold_read()->Result<()>{run_managed_fresh(&FIXED_MP4_SCOPE,false)}
 #[test]
 #[ignore = "fixed stage diagnostic-only worker; independently provisioned new synthetic PDF scope"]
 fn native_managed_fixed_stage_diagnostic_pdf_render_pack_cold_read()->Result<()>{run_managed_fresh(&FIXED_STAGE_DIAG_PDF_SCOPE,true)}
 #[test]
 #[ignore = "fixed stage diagnostic-only worker; independently provisioned new synthetic MP4 scope"]
 fn native_managed_fixed_stage_diagnostic_mp4_render_pack_cold_read()->Result<()>{run_managed_fresh(&FIXED_STAGE_DIAG_MP4_SCOPE,false)}
 #[test]
 #[ignore = "normal-mp4; independently provisioned fresh synthetic scope"]
 fn native_managed_mp4_bounded_fallback_render_pack_cold_read()->Result<()>{run_managed_fresh(&MP4_BOUNDED_FALLBACK_SCOPE,false)}
 #[test]
 #[ignore = "diagnostic-pdf; independently provisioned fresh synthetic scope"]
 fn native_managed_pdf_validator_detail_render_pack_cold_read()->Result<()>{run_managed_fresh(&PDF_VALIDATOR_DETAIL_SCOPE,true)}
 #[test]
 #[ignore = "fresh normal combined worker pdf isolated synthetic scope"]
 fn native_managed_pdf_bounded_dip_render_pack_cold_read()->Result<()>{run_managed_fresh(&PDF_BOUNDED_DIP_SCOPE,true)}
 #[test]
 #[ignore = "fresh normal combined worker mp4 isolated synthetic scope"]
 fn native_managed_mp4_bounded_dip_regression_render_pack_cold_read()->Result<()>{run_managed_fresh(&MP4_BOUNDED_DIP_REGRESSION_SCOPE,false)}
 #[test]
 #[ignore = "fresh synthetic PDF numeric detail only on strict failure"]
 fn native_managed_pdf_bounded_dip_numeric_detail_cold_read()->Result<()>{run_managed_fresh(&PDF_BOUNDED_DIP_NUMERIC_DETAIL_SCOPE,true)}
 #[test]
 #[ignore = "fresh normal PDF short axis ceil independently provisioned synthetic scope"]
 fn native_managed_pdf_short_axis_ceil_render_pack_cold_read()->Result<()>{run_managed_fresh(&PDF_SHORT_AXIS_CEIL_SCOPE,true)}

}
}

#[cfg(all(test,windows,feature="resident-preview-worker"))]
pub(crate) fn verify_managed_native_fixture_pixels(bytes:&[u8],pdf:bool)->Result<()>{
 real_local_preview_batch_tests::verify_fixture_render_pixels(bytes,pdf)
}
#[cfg(test)]
#[test]
fn preview_media_support_and_native_frame_authenticity_contract()->Result<()>{
 use std::io::Cursor;
 assert_eq!(classify_preview_media_support("a/photo.png"),PreviewMediaSupport::OrdinaryImage);
 assert_eq!(classify_preview_media_support("a/doc.PDF"),PreviewMediaSupport::NativeWorkerRequired{extension:"pdf"});
 assert_eq!(classify_preview_media_support("a/clip.mp4"),PreviewMediaSupport::NativeWorkerRequired{extension:"mp4"});
 assert_eq!(classify_preview_media_support("a/book.docx"),PreviewMediaSupport::NativeWorkerRequired{extension:"docx"});
 assert_eq!(classify_preview_media_support("a/notes.txt"),PreviewMediaSupport::Unsupported{reason:"plain_text_no_native_renderer"});
 assert_eq!(classify_preview_media_support("a/old.doc"),PreviewMediaSupport::Unsupported{reason:"legacy_binary_office_unsupported"});
 assert_eq!(classify_preview_media_support("a/tool.exe"),PreviewMediaSupport::Unsupported{reason:"extension_not_authorized_for_preview_pack"});
 let encode=|img:&image::RgbaImage|->Result<Vec<u8>>{
  let mut out=Vec::new();
  img.write_to(&mut Cursor::new(&mut out),image::ImageFormat::Png)?;
  Ok(out)
 };
 let black_mp4=encode(&image::RgbaImage::from_pixel(64,36,image::Rgba([0,0,0,255])))?;
 assert!(validate_native_rendered_preview(&black_mp4,"image/png",256,"mp4").is_err());
 let blank_pdf=encode(&image::RgbaImage::from_pixel(64,84,image::Rgba([255,255,255,255])))?;
 assert!(validate_native_rendered_preview(&blank_pdf,"image/png",256,"pdf").is_err());
 let transparent=encode(&image::RgbaImage::from_pixel(64,36,image::Rgba([0,0,0,0])))?;
 assert!(validate_native_rendered_preview(&transparent,"image/png",256,"mp4").is_err());
 let solid_png=encode(&image::RgbaImage::from_pixel(64,32,image::Rgba([200,30,30,255])))?;
 let solid_metrics=validate_native_rendered_preview(&solid_png,"image/png",256,"png")?;
 assert_eq!((solid_metrics.width,solid_metrics.height),(64,32));
 let real_mp4=encode(&image::RgbaImage::from_fn(64,36,|x,y|if x<32{image::Rgba([220,40,40,255])}else if y<18{image::Rgba([30,180,60,255])}else{image::Rgba([30,60,220,255])}))?;
 let metrics=validate_native_rendered_preview(&real_mp4,"image/png",256,"mp4")?;
 assert_eq!((metrics.width,metrics.height),(64,36));
 assert!(metrics.luma_spread>40&&metrics.luma_stddev>10.0);
 Ok(())
}
#[cfg(all(test,windows))]
#[path="preview_http_viewport_fixture.rs"]
mod preview_http_viewport_fixture;
