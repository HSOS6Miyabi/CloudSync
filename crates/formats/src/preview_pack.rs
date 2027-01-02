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
 pub struct PreviewTicket{#[doc(hidden)] pub current:CurrentPreview}
 impl PreviewTicket{
  #[doc(hidden)] pub fn current_context(&self)->&CurrentPreview{&self.current}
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
 #[doc(hidden)] pub fn recheck(index:&impl AuthorizedPreviewIndex,t:&PreviewTicket)->Result<()>{
  let c=&t.current;ensure!(index.current(&c.profile,&c.relative_path).as_ref()==Some(c),"preview source or authorization changed");Ok(())
 }
 #[doc(hidden)] pub fn renderer_extension(path:&str)->Result<&str>{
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
#[doc(hidden)] pub fn native_shared_publication_reference(scope:&str,generation:u64,policy:&str,package:&str)->Result<[u8;32]>{
 ensure!(opaque(scope)&&generation>0&&opaque(policy)&&opaque(package),"invalid portable native preview publication reference");
 Ok(*blake3::hash(&serde_json::to_vec(&("CloudSync/native-preview-worker-shared-authority/v1",scope,generation,policy,package))?).as_bytes())
}
#[doc(hidden)] pub fn worker_reference(index:&impl AuthorizedPreviewIndex,t:&PreviewTicket)->Result<Option<[u8;32]>>{
  let ext=renderer_extension(&t.current.relative_path)?.to_ascii_lowercase();
  match index.current_preview_worker_authority(&t.current.profile,&t.current.relative_path){
   PreviewWorkerAuthority::Ordinary if matches!(ext.as_str(),"png"|"jpg"|"jpeg")=>Ok(None),
   PreviewWorkerAuthority::NativeRequired(Some(reference)) if matches!(ext.as_str(),"pdf"|"mp4"|"docx"|"xlsx"|"pptx")&&reference!=[0;32]=>Ok(Some(reference)),
   _=>anyhow::bail!("preview worker authority unavailable or incompatible"),
  }
 }
 #[doc(hidden)] pub fn recheck_worker(index:&impl AuthorizedPreviewIndex,t:&PreviewTicket,expected:Option<[u8;32]>)->Result<()>{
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
 #[doc(hidden)] pub fn source_identity_with_worker_reference(t:&PreviewTicket,reference:Option<[u8;32]>)->Result<String>{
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
 fn open_complete_stable_builtin(&self,_ticket:&PreviewTicket)->Result<cloudsync_base::upload_source::StableUploadSource>{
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
#[doc(hidden)] pub use native_preview_renderer::{NativeRenderer,TrustedNativeWorkerProvision,worker_blake3_exact};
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
  cloudsync_base::managed_local_security::private_dir(path)?;
  cloudsync_base::managed_local_security::identity(path,true)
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
  #[cfg(windows)] cloudsync_base::managed_local_security::create_private(&path)?;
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
  let file=builder.make_in(&self.path,cloudsync_base::managed_local_security::create_preview_render_child)?;
  #[cfg(not(windows))]
  let file=builder.tempfile_in(&self.path)?;
  let input=PrivateRenderInput{stage:self,file:Some(file)};
  self.verify_input_permissions(input.file())?;
  Ok(input)
 }
 fn verify_input_permissions(&self,file:&tempfile::NamedTempFile)->Result<()>{
  self.verify()?;let p=file.path();ensure!(p.parent()==Some(self.path.as_path()),"preview input outside private staging");
  #[cfg(windows)]{
   use cloudsync_base::managed_local_security as secure;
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
   #[cfg(windows)]{let _=cloudsync_base::managed_local_security::delete_locked(file.as_file());}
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
 #[doc(hidden)] pub fn image_size(bytes:&[u8],mime:&str,edge:u32)->Result<(u32,u32)>{desktop_preview::validate_image(bytes,mime,edge).map_err(|_|anyhow::anyhow!("invalid or oversized encoded preview"))}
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
 #[doc(hidden)] pub fn read_preview_with_worker_reference(store:&impl PackStore,index:&impl AuthorizedPreviewIndex,ticket:&PreviewTicket,
 generation:u64,codec:&impl RecordCodec,worker_reference:Option<[u8;32]>)->Result<Preview>{
  Ok(read_preview_with_manifest_receipt(store,index,ticket,generation,codec,worker_reference)?.0)
 }
 #[doc(hidden)] pub fn read_preview_with_manifest_receipt(store:&impl PackStore,index:&impl AuthorizedPreviewIndex,ticket:&PreviewTicket,
 generation:u64,codec:&impl RecordCodec,worker_reference:Option<[u8;32]>)->Result<(Preview,[u8;32])>{
  let c=&ticket.current;recheck_worker(index,ticket,worker_reference)?;
  ensure!(store.permits(&c.binding_id,&c.directory_id)&&codec.authenticated(Domain::Preview,c.key_version),"preview key or scope unavailable");
  let guarded=Guard{store,index,ticket,worker_reference,local_reference:None};let verified=immutable_pack::verify_manifest(&guarded,&c.binding_id,generation,codec)?;
  let digest=verified.sealed_digest();
  Ok((read_preview_verified(store,index,ticket,&verified,worker_reference)?,digest))
 }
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
 #[doc(hidden)] pub enum StoredPreview{Current,OtherDirectory,Absent}
 #[doc(hidden)] pub fn stored_preview(index:&impl AuthorizedPreviewIndex,ticket:&PreviewTicket,m:&Manifest)->Result<StoredPreview>{
  let c=&ticket.current;let Some(e)=m.entries.get(&format!("preview:{}",c.logical_id)) else{return Ok(StoredPreview::Absent)};
  let i=&e.identity;
  if i.source_version!=source_identity_with_worker_reference(ticket,worker_reference(index,ticket)?)?||i.policy_revision!=c.policy_revision||i.key_version!=Some(c.key_version){return Ok(StoredPreview::Absent)}
  Ok(if i.directory_id==c.directory_id&&e.placement.parent_id==c.parent_id{StoredPreview::Current}else{StoredPreview::OtherDirectory})
 }
 /// A moved file keeps its content, so its stored preview is encrypted again for
 /// the new directory instead of being rendered from the source.
 #[doc(hidden)] pub fn reuse_stored_preview(store:&impl PackStore,index:&impl AuthorizedPreviewIndex,ticket:&PreviewTicket,m:&Manifest,codec:&impl RecordCodec)->Result<RenderedPreview>{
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
 #[doc(hidden)] pub fn still_publishable(index:&impl AuthorizedPreviewIndex,item:&BatchItem<'_>)->bool{recheck_worker_publication(index,item.ticket,item.rendered.worker_reference).is_ok()}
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
