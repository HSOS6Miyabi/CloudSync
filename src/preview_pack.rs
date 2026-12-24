 //! Self-hosted thumbnail storage contract. The current authorized index is the
 //! source of truth; no thumbnail request supplies a provider URL, credentials,
 //! file data, or a logical identity. No production provider/renderer is wired.
 use anyhow::{ensure,Context,Result};
 use crate::{desktop_preview::{self,ProfileBinding,Version,Preview,Source},immutable_pack::{self,Domain,Format,Manifest,PackBuilder,PackClass,PackInfo,PackStore,Placement,RecordCodec,GroupMode}};
 use std::{collections::BTreeMap,fs::{self,File},io::{Read,Seek,SeekFrom,Write},path::Path};
 #[derive(Clone,Debug,PartialEq,Eq)]
 pub struct CurrentPreview{
  pub profile:ProfileBinding,pub relative_path:String,pub binding_id:String,pub directory_id:String,pub parent_id:String,pub logical_id:String,
  /// Stable source CONTENT version from trusted metadata, unchanged by a mere rename.
  pub content_version:String,pub source:Version,pub policy_revision:u64,pub key_version:u32,
  pub renderer_version:u32,pub max_edge:u32,pub self_hosted:bool,
 }
 pub trait AuthorizedPreviewIndex{
  /// Must enforce current profile/root/path authorization and supply stable
  /// source content identity. No default authority is granted.
  fn current(&self,_profile:&ProfileBinding,_relative_path:&str)->Option<CurrentPreview>{None}
 }
 pub struct PreviewTicket{current:CurrentPreview}
 impl PreviewTicket{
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
 fn recheck(index:&impl AuthorizedPreviewIndex,t:&PreviewTicket)->Result<()>{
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
 struct Guard<'a,S,I>{store:&'a S,index:&'a I,ticket:&'a PreviewTicket}
 impl<S:PackStore,I:AuthorizedPreviewIndex> PackStore for Guard<'_,S,I>{
  fn verified_range_and_conditional_commit(&self)->bool{recheck(self.index,self.ticket).is_ok()&&self.store.verified_range_and_conditional_commit()}
  fn permits(&self,b:&str,d:&str)->bool{recheck(self.index,self.ticket).is_ok()&&self.store.permits(b,d)}
  fn permits_binding(&self,b:&str)->bool{recheck(self.index,self.ticket).is_ok()&&self.store.permits_binding(b)}
  fn may_rebuild_index(&self,c:&PackClass)->bool{recheck(self.index,self.ticket).is_ok()&&self.store.may_rebuild_index(c)}
  fn create_immutable(&self,p:&PackInfo,source:&Path)->Result<()>{recheck(self.index,self.ticket)?;self.store.create_immutable(p,source)}
  fn read_range(&self,p:&PackInfo,o:u64,n:u64)->Result<Vec<u8>>{recheck(self.index,self.ticket)?;self.store.read_range(p,o,n)}
  fn publish_manifest(&self,expected:u64,sealed:&[u8])->Result<()>{recheck(self.index,self.ticket)?;self.store.publish_manifest(expected,sealed)}
  fn read_manifest(&self,g:u64)->Result<Vec<u8>>{recheck(self.index,self.ticket)?;self.store.read_manifest(g)}
 }
 /// A production implementation must open only an authorized *fully local*
/// source; it must not hydrate placeholders or use a provider URL. Default denies.
pub trait HydratedSource{
 fn open_complete_local(&self,_ticket:&PreviewTicket)->Result<Box<dyn Read>>{anyhow::bail!("fully local source unavailable")}
}
pub struct RenderedBytes{pub bytes:Vec<u8>,pub mime:String}
/// The app supplies a fixed restricted local renderer, never request-controlled
/// handler configuration. The input path is a verified private temporary copy.
pub trait TrustedRenderer{fn render_private(&self,input:&Path,max_edge:u32)->Result<RenderedBytes>;}
pub struct RenderedPreview{identity:String,preview:Preview}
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
  let file={
   use std::os::windows::fs::OpenOptionsExt;
   use windows_sys::Win32::Storage::FileSystem::{DELETE,FILE_FLAG_OPEN_REPARSE_POINT,FILE_GENERIC_READ,FILE_GENERIC_WRITE,FILE_SHARE_DELETE,FILE_SHARE_READ,FILE_SHARE_WRITE};
   builder.make_in(&self.path,|p|fs::OpenOptions::new().read(true).write(true).create_new(true)
     .access_mode(FILE_GENERIC_READ|FILE_GENERIC_WRITE|DELETE)
     .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(p))?
  };
  #[cfg(not(windows))]
  let file=builder.tempfile_in(&self.path)?;
  let input=PrivateRenderInput{stage:self,file};
  self.verify_input_permissions(&input.file)?;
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
struct PrivateRenderInput<'a>{stage:&'a PrivateRenderStage,file:tempfile::NamedTempFile}
impl Drop for PrivateRenderInput<'_>{
 fn drop(&mut self){
  if self.stage.verify_input_permissions(&self.file).is_err(){return}
  #[cfg(windows)]{let _=crate::managed_local_security::delete_locked(self.file.as_file());}
  #[cfg(unix)]{let _=fs::remove_file(self.file.path());}
 }
}
pub fn render_verified(index:&impl AuthorizedPreviewIndex,ticket:&PreviewTicket,source:&impl HydratedSource,renderer:&impl TrustedRenderer,max_source_bytes:u64,stage_dir:&Path)->Result<RenderedPreview>{
 let c=&ticket.current;recheck(index,ticket)?;
 ensure!(c.source.size<=max_source_bytes,"preview source exceeds configured local rendering limit");
 let m=fs::symlink_metadata(stage_dir)?;ensure!(m.is_dir()&&!m.file_type().is_symlink(),"invalid preview private staging directory");
 #[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"preview staging reparse point");}
 let ext=renderer_extension(&c.relative_path)?;
 let private=PrivateRenderStage::create(stage_dir)?;
 let suffix=format!(".{ext}");let mut input=private.create_input(&suffix)?;let copy=&mut input.file;
 private.verify_input_permissions(&copy)?;
 let (n,h)=read_source_digest(source.open_complete_local(ticket)?,copy.as_file_mut(),c.source.size)?;
 ensure!(n==c.source.size&&h.to_hex().as_str().eq_ignore_ascii_case(&c.source.hash),"private source does not match authenticated version");copy.as_file().sync_all()?;
 recheck(index,ticket)?;private.verify_input_permissions(&copy)?;
 let output=renderer.render_private(copy.path(),c.max_edge)?;
 private.verify_input_permissions(&copy)?;
 let m=fs::symlink_metadata(copy.path())?;ensure!(m.is_file()&&!m.file_type().is_symlink(),"renderer replaced private source with an unsafe path");
 #[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"renderer replaced private source with reparse point");}
 copy.as_file_mut().seek(SeekFrom::Start(0))?;
 let after=read_source_digest(copy.as_file_mut(),std::io::sink(),c.source.size)?;
 ensure!(after==(n,h),"renderer changed the verified private input");
 let(width,height)=image_size(&output.bytes,&output.mime,c.max_edge)?;
 recheck(index,ticket)?;
 Ok(RenderedPreview{identity:source_identity(ticket)?,preview:Preview{bytes:output.bytes,mime:output.mime,width,height,source:Source::Local,version:c.source.clone()}})
}
pub struct PublishedPreview{pub manifest:Manifest,pub still_current:bool}
 fn image_size(bytes:&[u8],mime:&str,edge:u32)->Result<(u32,u32)>{desktop_preview::validate_image(bytes,mime,edge).map_err(|_|anyhow::anyhow!("invalid or oversized encoded preview"))}
 pub fn publish_preview(store:&impl PackStore,index:&impl AuthorizedPreviewIndex,ticket:&PreviewTicket,rendered:&RenderedPreview,expected_generation:u64,codec:&impl RecordCodec,stage:&Path)->Result<PublishedPreview>{
  let c=&ticket.current;recheck(index,ticket)?;
  let preview=&rendered.preview;ensure!(rendered.identity==source_identity(ticket)?,"rendered preview belongs to another source identity");ensure!(preview.source==Source::Local&&preview.version==c.source,"preview not from authorized current local render");
  let dimensions=image_size(&preview.bytes,&preview.mime,c.max_edge)?;ensure!(dimensions==(preview.width,preview.height),"preview dimensions disagree with actual bytes");
  ensure!(store.verified_range_and_conditional_commit()&&store.permits(&c.binding_id,&c.directory_id)&&codec.authenticated(Domain::Preview,c.key_version),"preview backend/key/scope not available");
  let guarded=Guard{store,index,ticket};
  let old=if expected_generation==0{Manifest{generation:0,binding_id:c.binding_id.clone(),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()}}else{immutable_pack::load_manifest(&guarded,&c.binding_id,expected_generation,codec)?};
  let logical_key=format!("preview:{}",c.logical_id);
  ensure!(!old.tombstones.contains_key(&logical_key),"deleted preview identity cannot be revived");
  let revision=old.entries.get(&logical_key).map_or(Some(1),|e|e.identity.logical_revision.checked_add(1)).context("preview revision overflow")?;
  let id=source_identity(ticket)?;
  let record=immutable_pack::prepare_scoped(c.logical_id.clone(),id,revision,c.policy_revision,c.binding_id.clone(),c.directory_id.clone(),Placement{parent_id:c.parent_id.clone(),temperature:1},Domain::Preview,Format::Raw,true,Some(c.key_version),&preview.bytes,codec)?;
  let (stages,entries)=PackBuilder::new(stage.to_owned(),immutable_pack::DEFAULT_PREVIEW_SOFT)?.build(Domain::Preview,&[record],GroupMode::Directory,codec)?;
  recheck(index,ticket)?;
  let manifest=immutable_pack::append_generation(&guarded,&old,&stages,entries,codec)?;
  // Source may change immediately after the remote CAS. The committed old
  // source version remains valid history, but must not be presented as current.
  Ok(PublishedPreview{manifest,still_current:recheck(index,ticket).is_ok()&&store.permits(&c.binding_id,&c.directory_id)&&codec.authenticated(Domain::Preview,c.key_version)})
 }
 pub fn read_preview(store:&impl PackStore,index:&impl AuthorizedPreviewIndex,ticket:&PreviewTicket,generation:u64,codec:&impl RecordCodec)->Result<Preview>{
  let c=&ticket.current;recheck(index,ticket)?;
  ensure!(store.permits(&c.binding_id,&c.directory_id)&&codec.authenticated(Domain::Preview,c.key_version),"preview key or scope unavailable");
  let guarded=Guard{store,index,ticket};let verified=immutable_pack::verify_manifest(&guarded,&c.binding_id,generation,codec)?;
  read_preview_verified(store,index,ticket,&verified)
 }
 fn read_preview_verified<C:RecordCodec>(store:&impl PackStore,index:&impl AuthorizedPreviewIndex,ticket:&PreviewTicket,verified:&immutable_pack::VerifiedManifest<'_,C>)->Result<Preview>{
  let c=&ticket.current;recheck(index,ticket)?;let m=verified.manifest();
  ensure!(m.binding_id==c.binding_id&&store.permits(&c.binding_id,&c.directory_id)&&verified.authenticated(Domain::Preview,c.key_version),"preview key or scope unavailable");
  let e=m.entries.get(&format!("preview:{}",c.logical_id)).context("no current preview record")?;
  ensure!(e.identity.source_version==source_identity(ticket)?&&e.identity.binding_id==c.binding_id&&e.identity.directory_id==c.directory_id&&e.identity.policy_revision==c.policy_revision&&e.identity.domain==Domain::Preview&&e.identity.encrypted&&e.identity.key_version==Some(c.key_version),"preview record is stale or outside current authority");
  let guarded=Guard{store,index,ticket};let bytes=verified.read_record(&guarded,&c.logical_id,Domain::Preview)?;
  let mime=match image::guess_format(&bytes)?{image::ImageFormat::Png=>"image/png",image::ImageFormat::Jpeg=>"image/jpeg",_=>anyhow::bail!("unsupported stored preview format")};
  let(width,height)=image_size(&bytes,mime,c.max_edge)?;
  recheck(index,ticket)?;ensure!(store.permits(&c.binding_id,&c.directory_id)&&verified.authenticated(Domain::Preview,c.key_version),"preview authority changed");
  Ok(Preview{bytes,mime:mime.into(),width,height,source:Source::Cloud,version:c.source.clone()})
 }



 // Bounded caller-scheduled batches. No automatic scheduler or untrusted
 // handler selection; source/authorization is verified for every ticket.
 pub struct BatchItem<'a>{pub ticket:&'a PreviewTicket,pub rendered:&'a RenderedPreview}
 pub struct PublishedBatch{pub manifest:Manifest,pub current:BTreeMap<String,bool>}
 struct BatchGuard<'a,S,I>{store:&'a S,index:&'a I,items:&'a [BatchItem<'a>]}
 impl<S,I:AuthorizedPreviewIndex> BatchGuard<'_,S,I>{fn check(&self)->Result<()>{for it in self.items{recheck(self.index,it.ticket)?;}Ok(())}}
 impl<S:PackStore,I:AuthorizedPreviewIndex> PackStore for BatchGuard<'_,S,I>{
  fn verified_range_and_conditional_commit(&self)->bool{self.check().is_ok()&&self.store.verified_range_and_conditional_commit()}
  fn permits(&self,b:&str,d:&str)->bool{self.check().is_ok()&&self.store.permits(b,d)}
  fn permits_binding(&self,b:&str)->bool{self.check().is_ok()&&self.store.permits_binding(b)}
  fn may_rebuild_index(&self,c:&PackClass)->bool{self.check().is_ok()&&self.store.may_rebuild_index(c)}
  fn create_immutable(&self,p:&PackInfo,s:&Path)->Result<()>{self.check()?;self.store.create_immutable(p,s)}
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
   let c=&it.ticket.current;let p=&it.rendered.preview;recheck(index,it.ticket)?;
   ensure!(&c.binding_id==binding&&ids.insert(&c.logical_id),"duplicate or cross-repository batch item");
   total=total.checked_add(p.bytes.len()).context("preview batch bytes overflow")?;ensure!(total<=8*1024*1024,"preview batch byte limit");
   ensure!(it.rendered.identity==source_identity(it.ticket)?&&p.source==Source::Local&&p.version==c.source,"rendered preview source identity mismatch");
   ensure!(image_size(&p.bytes,&p.mime,c.max_edge)?==(p.width,p.height)&&store.permits(binding,&c.directory_id)&&codec.authenticated(Domain::Preview,c.key_version),"preview image or scope/key invalid");
  }
  let g=BatchGuard{store,index,items};
  let old=if expected==0{Manifest{generation:0,binding_id:binding.clone(),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()}}else{immutable_pack::load_manifest(&g,binding,expected,codec)?};
  let mut groups=BTreeMap::<(String,String,u64,u32),Vec<immutable_pack::Encoded>>::new();for it in items{let c=&it.ticket.current;let p=&it.rendered.preview;
   let logical_key=format!("preview:{}",c.logical_id);ensure!(!old.tombstones.contains_key(&logical_key),"deleted preview identity cannot be revived");
   let revision=old.entries.get(&logical_key).map_or(Some(1),|e|e.identity.logical_revision.checked_add(1)).context("preview revision overflow")?;
   groups.entry((c.directory_id.clone(),c.parent_id.clone(),c.policy_revision,c.key_version)).or_default().push(immutable_pack::prepare_scoped(c.logical_id.clone(),source_identity(it.ticket)?,revision,c.policy_revision,c.binding_id.clone(),c.directory_id.clone(),Placement{parent_id:c.parent_id.clone(),temperature:1},Domain::Preview,Format::Raw,true,Some(c.key_version),&p.bytes,codec)?);
  }
  let builder=PackBuilder::new(stage.to_owned(),immutable_pack::DEFAULT_PREVIEW_SOFT)?;let(mut packs,mut entries)=(Vec::new(),Vec::new());for group in groups.values(){let(p,e)=builder.build(Domain::Preview,group,GroupMode::Directory,codec)?;packs.extend(p);entries.extend(e);}
  g.check()?;let manifest=immutable_pack::append_generation(&g,&old,&packs,entries,codec)?;
  let current=items.iter().map(|it|{let c=&it.ticket.current;(c.logical_id.clone(),recheck(index,it.ticket).is_ok()&&store.permits(&c.binding_id,&c.directory_id)&&codec.authenticated(Domain::Preview,c.key_version))}).collect();Ok(PublishedBatch{manifest,current})
 }

 // Directory viewport read: fetch authenticated manifest once, merge only
 // contiguous requested record byte ranges (never gaps/unrequested records),
 // then feed existing per-record verification. No provider-specific cache or
 // local index is required. Current ticket authority is checked at every I/O.
 struct ReadMemo<'a,S,I>{
  store:&'a S,index:&'a I,tickets:&'a [&'a PreviewTicket],generation:u64,sealed:Vec<u8>,
  ranges:BTreeMap<(String,u64,u64),Vec<u8>>,
 }
 impl<S,I:AuthorizedPreviewIndex> ReadMemo<'_,S,I>{fn check(&self)->Result<()>{for t in self.tickets{recheck(self.index,t)?;}Ok(())}}
 impl<S:PackStore,I:AuthorizedPreviewIndex> PackStore for ReadMemo<'_,S,I>{
  fn permits(&self,b:&str,d:&str)->bool{self.check().is_ok()&&self.store.permits(b,d)}
  fn permits_binding(&self,b:&str)->bool{self.check().is_ok()&&self.store.permits_binding(b)}
  fn may_rebuild_index(&self,c:&PackClass)->bool{self.check().is_ok()&&self.store.may_rebuild_index(c)}
  fn create_immutable(&self,_:&PackInfo,_:&Path)->Result<()>{anyhow::bail!("read-only viewport")}
  fn read_range(&self,p:&PackInfo,o:u64,n:u64)->Result<Vec<u8>>{self.check()?;ensure!(self.store.permits_binding(&p.class.binding_id),"preview pack not authorized");self.ranges.get(&(p.id.clone(),o,n)).cloned().context("viewport range not prefetched")}
  fn publish_manifest(&self,_:u64,_:&[u8])->Result<()>{anyhow::bail!("read-only viewport")}
  fn read_manifest(&self,g:u64)->Result<Vec<u8>>{self.check()?;ensure!(g==self.generation,"wrong viewport generation");Ok(self.sealed.clone())}
 }
 pub fn read_preview_batch(store:&impl PackStore,index:&impl AuthorizedPreviewIndex,tickets:&[&PreviewTicket],generation:u64,codec:&impl RecordCodec)->Result<BTreeMap<String,Preview>>{
  use std::collections::BTreeSet;
  ensure!(!tickets.is_empty()&&tickets.len()<=128&&generation>0,"invalid viewport batch");
  let binding=&tickets[0].current.binding_id;let mut ids=BTreeSet::new();for t in tickets{let c=&t.current;recheck(index,t)?;ensure!(&c.binding_id==binding&&ids.insert(&c.logical_id)&&store.permits(binding,&c.directory_id)&&codec.authenticated(Domain::Preview,c.key_version),"viewport scope/key mismatch");}
  ensure!(store.permits_binding(binding)&&codec.authenticated_manifest(),"viewport manifest unavailable");
  let sealed=store.read_manifest(generation)?;ensure!(sealed.len()<=16*1024*1024+65536,"viewport manifest bound");
  let mut memo=ReadMemo{store,index,tickets,generation,sealed,ranges:BTreeMap::new()};let verified=immutable_pack::verify_manifest(&memo,binding,generation,codec)?;let m=verified.manifest();memo.sealed.clear();
  let mut by_pack=BTreeMap::<String,Vec<(u64,u64)>>::new();let mut bytes=0u64;
  for t in tickets{let c=&t.current;let e=m.entries.get(&format!("preview:{}",c.logical_id)).context("no current viewport preview")?;
   ensure!(e.identity.source_version==source_identity(t)?&&e.identity.binding_id==*binding&&e.identity.directory_id==c.directory_id&&e.identity.policy_revision==c.policy_revision&&e.identity.domain==Domain::Preview&&e.identity.encrypted&&e.identity.key_version==Some(c.key_version),"viewport preview version/scope mismatch");
   let p=m.packs.get(&e.pack_id).context("viewport pack missing")?;ensure!(p.domain==Domain::Preview&&p.len<=1024*1024&&e.stored_len>0&&e.offset.checked_add(e.stored_len).is_some_and(|x|x<=p.payload_len),"viewport range invalid");
   bytes=bytes.checked_add(e.stored_len).context("viewport bytes overflow")?;ensure!(bytes<=8*1024*1024,"viewport range bytes limit");by_pack.entry(e.pack_id.clone()).or_default().push((e.offset,e.stored_len));
  }
  for (id,mut ranges)in by_pack{ranges.sort_unstable();let p=m.packs.get(&id).context("viewport pack missing")?;let mut cursor=0;
   while cursor<ranges.len(){let first=cursor;let start=ranges[cursor].0;let mut end=start.checked_add(ranges[cursor].1).context("range overflow")?;cursor+=1;
    while cursor<ranges.len()&&ranges[cursor].0==end{end=end.checked_add(ranges[cursor].1).context("range overflow")?;ensure!(end-start<=1024*1024,"viewport run exceeds bound");cursor+=1;}
    if cursor<ranges.len(){ensure!(ranges[cursor].0>=end,"overlapping viewport ranges");}
    memo.check()?;let actual=store.read_range(p,start,end-start)?;ensure!(actual.len() as u64==end-start,"viewport short range");memo.check()?;
    for (off,len) in &ranges[first..cursor]{let lo=usize::try_from(*off-start)?;let hi=lo.checked_add(usize::try_from(*len)?).context("viewport index overflow")?;let b=actual.get(lo..hi).context("viewport slice missing")?.to_vec();ensure!(memo.ranges.insert((id.clone(),*off,*len),b).is_none(),"duplicate viewport range");}
   }
  }
  let mut result=BTreeMap::new();for t in tickets{let p=read_preview_verified(&memo,index,t,&verified)?;result.insert(t.current.logical_id.clone(),p);}
  memo.check()?;for t in tickets{let c=&t.current;ensure!(store.permits(&c.binding_id,&c.directory_id)&&codec.authenticated(Domain::Preview,c.key_version),"viewport authority changed");}Ok(result)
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
 #[test]fn preview_plaintext_stage_created_private_before_source_bytes(){
  let parent=tempfile::tempdir().unwrap();
  let private=PrivateRenderStage::create(parent.path()).unwrap();
  private.verify().unwrap();
  let input=private.create_input(".txt").unwrap();let file=&input.file;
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
  input.file.as_file_mut().write_all(b"synthetic staged source").unwrap();
  input.file.as_file().sync_all().unwrap();
  let original=input.file.path().to_owned();
  let moved=private.path.join("synthetic-old.txt");
  fs::rename(&original,&moved).unwrap();
  fs::OpenOptions::new().write(true).create_new(true).open(&original).unwrap().write_all(b"synthetic replacement sentinel").unwrap();
  assert!(private.verify_input_permissions(&input.file).is_err());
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
}
