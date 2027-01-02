//! Tests of preview packs that need a complete local repository. The format
//! itself is in cloudsync-formats.
pub use cloudsync_formats::preview_pack::*;
#[cfg(test)] #[allow(unused_imports)]
use anyhow::{ensure,Context,Result};
#[cfg(test)] #[allow(unused_imports)]
use cloudsync_formats::desktop_preview::{self,ProfileBinding,Version,Preview,Source};
#[cfg(test)] #[allow(unused_imports)]
use crate::immutable_pack::{self,Domain,Format,Manifest,PackBuilder,PackClass,PackInfo,PackStore,Placement,RecordCodec,GroupMode};
#[cfg(test)] #[allow(unused_imports)]
use std::{collections::BTreeMap,fs::{self,File},io::{Read,Write},path::Path};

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

#[cfg(all(test,windows))]
mod real_local_preview_batch_tests {
 use super::*;
 use cloudsync_base::{allow_roots::Binding,managed_local_security as security};
 use crate::local_managed_repository::{Authority,LocalManagedRepository};
 use cloudsync_formats::repository_key_codec::{self,KeySuite,PublicParameters};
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
   fn open_complete_stable_builtin(&self,_:&PreviewTicket)->Result<cloudsync_base::upload_source::StableUploadSource>{
    Ok(cloudsync_base::upload_source::StableUploadSource::open(&self.0)?)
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
#[cfg(all(test,windows))]
#[path="preview_http_viewport_fixture.rs"]
mod preview_http_viewport_fixture;
