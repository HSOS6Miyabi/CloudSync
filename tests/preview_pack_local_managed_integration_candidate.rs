// Detached test-only candidate; product preview provider/scheduler and trusted-floor are not wired.
use anyhow::{ensure,Context,Result};
use cloudsync::{allow_roots::Binding,desktop_preview::{ProfileBinding,Version,Source},immutable_pack::{Domain,PackInfo,PackClass,PackStore},preview_pack::{self,AuthorizedPreviewIndex,CurrentPreview,PreviewTicket,HydratedSource,TrustedRenderer,RenderedBytes,BatchItem},repository_key_codec::{KeySuite,PublicParameters,pack_binding}};
use std::{cell::{Cell,RefCell},collections::BTreeMap,io::{Read,Cursor},path::{Path,PathBuf}};
use cloudsync::local_managed_repository::{Authority,LocalManagedRepository};

fn hash(b:&[u8])->String{blake3::hash(b).to_hex().to_string()}
struct Index{items:RefCell<BTreeMap<String,CurrentPreview>>,enabled:Cell<bool>}
impl AuthorizedPreviewIndex for Index{
 fn current(&self,p:&ProfileBinding,path:&str)->Option<CurrentPreview>{
  if !self.enabled.get(){return None}
  self.items.borrow().get(path).filter(|v|v.profile==*p).cloned()
 }
}
struct Grant{root:PathBuf,binding:Binding,repo_id:String,whole:Cell<bool>}
impl Authority for Grant{
 fn root(&self,b:&Binding,id:&str,p:&Path)->bool{b==&self.binding&&id==self.repo_id&&p==self.root}
 // This is a newly created local synthetic fixture, not a production capability probe.
 fn local_atomic(&self,p:&Path)->bool{p==self.root}
 fn all_packs(&self,b:&Binding)->bool{self.whole.get()&&b==&self.binding}
}
struct Meter<'a,S>{store:&'a S,reads:RefCell<Vec<(String,u64,u64,u64)>>}
impl<S:PackStore> PackStore for Meter<'_,S>{
 fn verified_range_and_conditional_commit(&self)->bool{self.store.verified_range_and_conditional_commit()}
 fn permits(&self,b:&str,d:&str)->bool{self.store.permits(b,d)}
 fn permits_binding(&self,b:&str)->bool{self.store.permits_binding(b)}
 fn may_rebuild_index(&self,c:&PackClass)->bool{self.store.may_rebuild_index(c)}
 fn create_immutable(&self,p:&PackInfo,s:&Path)->Result<()>{self.store.create_immutable(p,s)}
 fn read_range(&self,p:&PackInfo,o:u64,n:u64)->Result<Vec<u8>>{let bytes=self.store.read_range(p,o,n)?;ensure!(bytes.len() as u64==n,"range length");self.reads.borrow_mut().push((p.id.clone(),o,n,p.len));Ok(bytes)}
 fn publish_manifest(&self,e:u64,s:&[u8])->Result<()>{self.store.publish_manifest(e,s)}
 fn read_manifest(&self,g:u64)->Result<Vec<u8>>{self.store.read_manifest(g)}
}
fn snapshot(root:&Path)->Result<BTreeMap<String,(u64,String)>>{
 let mut result=BTreeMap::new();
 for sub in ["packs","pack-generations"]{
  for e in std::fs::read_dir(root.join(sub))?{
   let e=e?;ensure!(e.file_type()?.is_file(),"unexpected fixture file");
   let raw=std::fs::read(e.path())?;
   result.insert(format!("{sub}/{}",e.file_name().to_string_lossy()),(raw.len() as u64,hash(&raw)));
  }
 }
 Ok(result)
}
struct Sources{bodies:BTreeMap<String,Vec<u8>>,reads:Cell<usize>}
impl HydratedSource for Sources{
 fn open_complete_local(&self,t:&PreviewTicket)->Result<Box<dyn Read>>{
  self.reads.set(self.reads.get()+1);Ok(Box::new(Cursor::new(self.bodies.get(&t.request().path).context("not completely local")?.clone())))
 }
}
struct Renderer{calls:Cell<usize>}
impl TrustedRenderer for Renderer{
 fn render_private(&self,p:&Path,edge:u32)->Result<RenderedBytes>{
  self.calls.set(self.calls.get()+1);
  let mut body=std::fs::read(p)?;
  ensure!(!body.is_empty()&&edge>=32,"fixture source");
  let color=body.remove(0);
  let im=image::RgbaImage::from_pixel(32,32,image::Rgba([color,22,44,255]));
  let mut out=Cursor::new(Vec::new());
  image::DynamicImage::ImageRgba8(im).write_to(&mut out,image::ImageFormat::Png)?;
  Ok(RenderedBytes{bytes:out.into_inner(),mime:"image/png".into()})
 }
}
fn current(profile:&ProfileBinding,b:&str,dir:&str,path:&str,body:&[u8])->CurrentPreview{
 CurrentPreview{profile:profile.clone(),relative_path:path.into(),binding_id:b.into(),directory_id:hash(dir.as_bytes()),parent_id:hash(b"authorized-parent"),logical_id:hash(path.as_bytes()),content_version:hash(body),source:Version{modified:"123456789".into(),size:body.len() as u64,hash:hash(body)},policy_revision:1,key_version:1,renderer_version:1,max_edge:64,self_hosted:true}
}
#[test]
fn local_managed_preview_batch_keys_range_cross_device_and_stale_rejection()->Result<()>{
 let binding=Binding::new("managed-local","synthetic-instance","synthetic-root").map_err(|_|anyhow::anyhow!("invalid fixture binding"))?;
 let b=pack_binding(&binding)?;
 let p=PublicParameters{scheme:1,salt:[19;32],key_version:1};
 let key=KeySuite::new("synthetic-only-shared-master",&p,&binding)?;
 let second_key=KeySuite::new("synthetic-only-shared-master",&p,&binding)?;
 let wrong=KeySuite::new("synthetic-only-wrong-master",&p,&binding)?;
 let profile=ProfileBinding{profile:"device-a".into(),root_identity:"synthetic-root-a".into()};
 let rows=[("a/one.pdf","a",b"1 synthetic".to_vec()),("a/two.pdf","a",b"2 synthetic".to_vec()),("b/three.pdf","b",b"3 synthetic".to_vec())];
 let bodies=rows.iter().map(|(path,_,body)|(path.to_string(),body.clone())).collect();
 let a=Index{items:RefCell::new(rows.iter().map(|(path,dir,body)|(path.to_string(),current(&profile,&b,dir,path,body))).collect()),enabled:Cell::new(true)};
 let sources=Sources{bodies,reads:Cell::new(0)};let renderer=Renderer{calls:Cell::new(0)};
 let repo_parent=tempfile::tempdir()?;
 let repo_root=repo_parent.path().canonicalize()?.join("synthetic-preview-repository");
 let repo_id=hash(b"synthetic repo identity");
 let grant=Grant{root:repo_root.clone(),binding:binding.clone(),repo_id:repo_id.clone(),whole:Cell::new(true)};
 let repo=LocalManagedRepository::initialize(&repo_root,binding.clone(),&repo_id,&grant)?;
 let store=Meter{store:&repo,reads:RefCell::new(Vec::new())};
 let stage=tempfile::tempdir()?;
 let tickets=rows.iter().map(|(path,_,_)|preview_pack::capture(&a,&profile,path)).collect::<Result<Vec<_>>>()?;
 let rendered=tickets.iter().map(|t|preview_pack::render_verified(&a,t,&sources,&renderer,4096,stage.path())).collect::<Result<Vec<_>>>()?;
 let items=tickets.iter().zip(&rendered).map(|(ticket,rendered)|BatchItem{ticket,rendered}).collect::<Vec<_>>();
 let published=preview_pack::publish_preview_batch(&store,&a,&items,0,&key,stage.path())?;
 assert_eq!(published.manifest.generation,1);
 assert_eq!(published.manifest.entries.len(),3);
 assert_eq!(published.manifest.packs.len(),2);
 assert!(published.manifest.packs.values().all(|x|x.domain==Domain::Preview&&x.class.encrypted&&x.class.key_version==Some(1)&&x.class.directory_id.is_some()));
 assert!(published.current.values().all(|v|*v));
 assert_eq!(sources.reads.get(),3);assert_eq!(renderer.calls.get(),3);
 let previous=snapshot(&repo_root)?;assert_eq!(repo.latest_pack()?,1);
 let bp=ProfileBinding{profile:"device-b".into(),root_identity:"same-repository-second-local-root".into()};
 let remote_index=Index{items:RefCell::new(rows.iter().map(|(path,dir,body)|(path.to_string(),current(&bp,&b,dir,path,body))).collect()),enabled:Cell::new(true)};
 let grant_b=Grant{root:repo_root.clone(),binding:binding.clone(),repo_id:repo_id.clone(),whole:Cell::new(true)};
 let repo_b=LocalManagedRepository::open(&repo_root,binding.clone(),&repo_id,&grant_b)?;
 let remote=Meter{store:&repo_b,reads:RefCell::new(Vec::new())};
 let denied=Grant{root:repo_root.clone(),binding:binding.clone(),repo_id:repo_id.clone(),whole:Cell::new(false)};
 let denied_repo=LocalManagedRepository::open(&repo_root,binding.clone(),&repo_id,&denied)?;
 assert!(!denied_repo.verified_range_and_conditional_commit());
 assert!(denied_repo.read_manifest(1).is_err());
 assert!(LocalManagedRepository::open(&repo_root,Binding::new("managed-local","wrong-instance-epoch","synthetic-root").map_err(|_|anyhow::anyhow!("invalid fixture binding"))?,&repo_id,&grant_b).is_err());
 assert!(LocalManagedRepository::open(&repo_root,binding.clone(),&hash(b"wrong repository"),&grant_b).is_err());
 for (i,(path,_,_)) in rows.iter().enumerate(){
   let t=preview_pack::capture(&remote_index,&bp,path)?;
   let entry=&published.manifest.entries[&format!("preview:{}",hash(path.as_bytes()))];
   let before_count=remote.reads.borrow().len();
   let got=preview_pack::read_preview(&remote,&remote_index,&t,1,&second_key)?;
   assert_eq!(got.bytes,rendered[i].preview().bytes);assert_eq!(got.source,Source::Cloud);
   let reads=remote.reads.borrow();
   assert_eq!(reads.len(),before_count+1);
   assert_eq!(reads.last().unwrap(),&(entry.pack_id.clone(),entry.offset,entry.stored_len,published.manifest.packs[&entry.pack_id].len));
   drop(reads);
   assert!(preview_pack::read_preview(&remote,&remote_index,&t,1,&wrong).is_err());
   assert_eq!(remote.reads.borrow().len(),before_count+1);
 }
 assert_eq!(sources.reads.get(),3);assert_eq!(renderer.calls.get(),3);
 assert!(!remote.reads.borrow().is_empty());
 assert!(remote.reads.borrow().iter().any(|(_,_,len,pack_len)|len<pack_len));
 let stale=preview_pack::capture(&remote_index,&bp,"a/one.pdf")?;
 remote_index.items.borrow_mut().get_mut("a/one.pdf").unwrap().content_version=hash(b"changed-source");
 assert!(preview_pack::read_preview(&remote,&remote_index,&stale,1,&second_key).is_err());
 let newly_captured=preview_pack::capture(&remote_index,&bp,"a/one.pdf")?;
 assert!(preview_pack::read_preview(&remote,&remote_index,&newly_captured,1,&second_key).is_err());
 remote_index.enabled.set(false);
 assert!(preview_pack::capture(&remote_index,&bp,"a/two.pdf").is_err());
 grant_b.whole.set(false);assert!(remote.read_manifest(1).is_err());assert_eq!(snapshot(&repo_root)?,previous);
 Ok(())
}

// Actual ordinary fixture files and local immutable repository, no external
// process, no CFAPI or real Shell renderer. File formats below are stand-ins:
// the restricted fixture renderer proves extension and byte binding only.
struct PhysicalSources{paths:BTreeMap<String,PathBuf>,reads:Cell<usize>}
impl HydratedSource for PhysicalSources{
 fn open_complete_local(&self,t:&PreviewTicket)->Result<Box<dyn Read>>{
  self.reads.set(self.reads.get()+1);
  let p=self.paths.get(&t.request().path).context("fixture local source absent")?;
  Ok(Box::new(std::fs::File::open(p)?))
 }
}
struct ExtensionRenderer{expected:BTreeMap<String,String>,calls:Cell<usize>}
impl TrustedRenderer for ExtensionRenderer{
 fn render_private(&self,p:&Path,edge:u32)->Result<RenderedBytes>{
  self.calls.set(self.calls.get()+1);
  let ext=p.extension().and_then(|s|s.to_str()).context("missing fixture extension")?;
  let raw=std::fs::read(p)?;
  ensure!(self.expected.get(ext)==Some(&hash(&raw))&&edge>=32,"private source extension/bytes differ");
  ensure!(p.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with("preview-input-")),"not private copy");
  let shade=match ext{"pdf"=>11,"mp4"=>199,_=>anyhow::bail!("unsupported fixture renderer")};
  let image=image::RgbaImage::from_pixel(32,32,image::Rgba([shade,22,44,255]));
  let mut out=Cursor::new(Vec::new());
  image::DynamicImage::ImageRgba8(image).write_to(&mut out,image::ImageFormat::Png)?;
  Ok(RenderedBytes{bytes:out.into_inner(),mime:"image/png".into()})
 }
}
#[test]
fn physical_document_video_preview_cross_device_and_extension_change_rejects_stale_record()->Result<()>{
 let binding=Binding::new("managed-local","synthetic-file-formats","synthetic-root").map_err(|_|anyhow::anyhow!("fixture binding"))?;
 let b=pack_binding(&binding)?;
 let parameters=PublicParameters{scheme:1,salt:[20;32],key_version:1};
 let akey=KeySuite::new("synthetic-only-preview-formats",&parameters,&binding)?;
 let bkey=KeySuite::new("synthetic-only-preview-formats",&parameters,&binding)?;
 let fixture=tempfile::tempdir()?;
 let producer=fixture.path().join("producer");let consumer=fixture.path().join("consumer");
 let retained=fixture.path().join("retained");let stage=fixture.path().join("stage");
 for p in [&producer,&consumer,&retained,&stage]{std::fs::create_dir(p)?;}
 let rows=[("a/document.pdf","document.pdf",b"synthetic document source bytes".as_slice()),
           ("a/video.mp4","video.mp4",b"synthetic video source bytes".as_slice())];
 let pa=ProfileBinding{profile:"device-a".into(),root_identity:"synthetic-producer-root".into()};
 let pb=ProfileBinding{profile:"device-b".into(),root_identity:"synthetic-consumer-root".into()};
 let mut contexts=BTreeMap::new();let mut paths=BTreeMap::new();let mut renderer_expected=BTreeMap::new();
 for (rel,name,body) in rows{
  let p=producer.join(name);std::fs::write(&p,body)?;
  let raw=std::fs::read(&p)?;assert_eq!(raw,body);
  let c=current(&pa,&b,"a",rel,&raw);
  renderer_expected.insert(p.extension().unwrap().to_str().unwrap().into(),c.source.hash.clone());
  contexts.insert(rel.to_owned(),c);paths.insert(rel.to_owned(),p);
 }
 let src=PhysicalSources{paths,reads:Cell::new(0)};
 let renderer=ExtensionRenderer{expected:renderer_expected,calls:Cell::new(0)};
 let ai=Index{items:RefCell::new(contexts.clone()),enabled:Cell::new(true)};
 let repo_root=fixture.path().canonicalize()?.join("preview-repository");let repo_id=hash(b"synthetic format repository");
 let grant=Grant{root:repo_root.clone(),binding:binding.clone(),repo_id:repo_id.clone(),whole:Cell::new(true)};
 let repo=LocalManagedRepository::initialize(&repo_root,binding.clone(),&repo_id,&grant)?;
 let tickets=rows.iter().map(|(r,_,_)|preview_pack::capture(&ai,&pa,r)).collect::<Result<Vec<_>>>()?;
 let rendered=tickets.iter().map(|t|preview_pack::render_verified(&ai,t,&src,&renderer,4096,&stage)).collect::<Result<Vec<_>>>()?;
 assert_ne!(rendered[0].preview().bytes,rendered[1].preview().bytes); // extension-specific fixture renderer
 let items=tickets.iter().zip(&rendered).map(|(ticket,rendered)|BatchItem{ticket,rendered}).collect::<Vec<_>>();
 let published=preview_pack::publish_preview_batch(&repo,&ai,&items,0,&akey,&stage)?;
 assert!(published.current.values().all(|x|*x));assert_eq!(published.manifest.generation,1);
 assert_eq!(src.reads.get(),2);assert_eq!(renderer.calls.get(),2);
 let before=snapshot(&repo_root)?;
 // Producer's original pathname is unavailable; preserve the real files at
 // another explicitly owned path. Consumer has never had any original.
 for (_,name,body) in rows{
  std::fs::rename(producer.join(name),retained.join(name))?;
  assert!(!producer.join(name).exists());assert_eq!(std::fs::read(retained.join(name))?,body);
 }
 assert_eq!(std::fs::read_dir(&consumer)?.count(),0);
 let remote_contexts=contexts.iter().map(|(p,c)|{let mut c=c.clone();c.profile=pb.clone();(p.clone(),c)}).collect();
 let bi=Index{items:RefCell::new(remote_contexts),enabled:Cell::new(true)};
 let grant_b=Grant{root:repo_root.clone(),binding:binding.clone(),repo_id:repo_id.clone(),whole:Cell::new(true)};
 let repo_b=LocalManagedRepository::open(&repo_root,binding,&repo_id,&grant_b)?;
 let meter=Meter{store:&repo_b,reads:RefCell::new(Vec::new())};
 for (i,(rel,_,_)) in rows.iter().enumerate(){
  let t=preview_pack::capture(&bi,&pb,rel)?;
  let p=preview_pack::read_preview(&meter,&bi,&t,1,&bkey)?;
  assert_eq!(p.source,Source::Cloud);assert_eq!(p.bytes,rendered[i].preview().bytes);
 }
 // Same-extension path-only rename must keep the stable preview identity.
 let old=preview_pack::capture(&bi,&pb,"a/document.pdf")?;
 let old_identity=preview_pack::source_identity(&old)?;
 let mut renamed=bi.items.borrow_mut().remove("a/document.pdf").unwrap();
 renamed.relative_path="a/renamed.pdf".into();renamed.source.modified="456".into();
 bi.items.borrow_mut().insert(renamed.relative_path.clone(),renamed.clone());
 let same=preview_pack::capture(&bi,&pb,&renamed.relative_path)?;
 assert_eq!(preview_pack::source_identity(&same)?,old_identity);
 assert_eq!(preview_pack::read_preview(&meter,&bi,&same,1,&bkey)?.bytes,rendered[0].preview().bytes);
 assert!(preview_pack::read_preview(&meter,&bi,&old,1,&bkey).is_err());
 // A real extension-changing rename preserves raw bytes but changes the
 // renderer discriminator. It must not consume the previous preview record.
 std::fs::rename(retained.join("document.pdf"),retained.join("document.mp4"))?;
 assert_eq!(hash(&std::fs::read(retained.join("document.mp4"))?),renamed.source.hash);
 bi.items.borrow_mut().remove(&renamed.relative_path).unwrap();
 renamed.relative_path="a/renamed.mp4".into();
 bi.items.borrow_mut().insert(renamed.relative_path.clone(),renamed.clone());
 let format_changed=preview_pack::capture(&bi,&pb,&renamed.relative_path)?;
 let count=meter.reads.borrow().len();
 assert_ne!(preview_pack::source_identity(&format_changed)?,old_identity,"extension selects a different renderer; old preview must be stale");
 assert!(preview_pack::read_preview(&meter,&bi,&format_changed,1,&bkey).is_err());
 assert_eq!(meter.reads.borrow().len(),count);
 assert_eq!(src.reads.get(),2);assert_eq!(renderer.calls.get(),2);
 assert_eq!(std::fs::read_dir(&consumer)?.count(),0);
 assert_eq!(snapshot(&repo_root)?,before);
 Ok(())
}
// Builds a real authenticated legacy preview manifest using the exact v1
// source-version tuple and existing public pack API. No child or cloud service.
struct LegacyUpgradeSource{file:PathBuf,reads:Cell<usize>}
impl HydratedSource for LegacyUpgradeSource{
 fn open_complete_local(&self,_:&PreviewTicket)->Result<Box<dyn Read>>{
  self.reads.set(self.reads.get()+1);Ok(Box::new(std::fs::File::open(&self.file)?))
 }
}
struct LegacyReadMeter<'a,S>{store:&'a S,range_attempts:Cell<usize>,manifest_attempts:Cell<usize>}
impl<S:PackStore> PackStore for LegacyReadMeter<'_,S>{
 fn verified_range_and_conditional_commit(&self)->bool{self.store.verified_range_and_conditional_commit()}
 fn permits(&self,b:&str,d:&str)->bool{self.store.permits(b,d)}
 fn permits_binding(&self,b:&str)->bool{self.store.permits_binding(b)}
 fn may_rebuild_index(&self,c:&PackClass)->bool{self.store.may_rebuild_index(c)}
 fn create_immutable(&self,_:&PackInfo,_:&Path)->Result<()>{anyhow::bail!("fixture reader is read-only")}
 fn publish_manifest(&self,_:u64,_:&[u8])->Result<()>{anyhow::bail!("fixture reader is read-only")}
 fn read_range(&self,p:&PackInfo,o:u64,n:u64)->Result<Vec<u8>>{
  self.range_attempts.set(self.range_attempts.get()+1);self.store.read_range(p,o,n)
 }
 fn read_manifest(&self,g:u64)->Result<Vec<u8>>{
  self.manifest_attempts.set(self.manifest_attempts.get()+1);self.store.read_manifest(g)
 }
}
#[test]
fn legacy_v1_authenticated_preview_is_cache_miss_then_v2_generation_preserves_old_wire()->Result<()>{
 use cloudsync::immutable_pack::{self,Manifest,Placement,Format,PackBuilder,GroupMode};
 let fixture=tempfile::tempdir()?;
 let stage=fixture.path().join("stage");let producer=fixture.path().join("producer");
 let consumer=fixture.path().join("consumer");let retained=fixture.path().join("retained");
 for p in [&stage,&producer,&consumer,&retained]{std::fs::create_dir(p)?;}
 let binding=Binding::new("managed-local","synthetic-preview-v1-upgrade","synthetic-root").map_err(|_|anyhow::anyhow!("fixture binding"))?;
 let b=pack_binding(&binding)?;
 let parameters=PublicParameters{scheme:1,salt:[37;32],key_version:1};
 let akey=KeySuite::new("synthetic-only-legacy-preview-master",&parameters,&binding)?;
 let bkey=KeySuite::new("synthetic-only-legacy-preview-master",&parameters,&binding)?;
 let pa=ProfileBinding{profile:"legacy-device-a".into(),root_identity:"owned-producer".into()};
 let pb=ProfileBinding{profile:"new-device-b".into(),root_identity:"owned-no-original-consumer".into()};
 let rel="a/document.pdf";let body=b"current synthetic original content";
 let c=current(&pa,&b,"a",rel,body);
 let mut reader_c=c.clone();reader_c.profile=pb.clone();
 let bi=Index{items:RefCell::new(BTreeMap::from([(rel.to_owned(),reader_c)])),enabled:Cell::new(true)};
 let new_ticket=preview_pack::capture(&bi,&pb,rel)?;
 let legacy_id=hash(&serde_json::to_vec(&("CloudSync/preview-content/v1",&c.binding_id,&c.logical_id,&c.content_version,c.source.hash.to_ascii_lowercase(),c.source.size,c.policy_revision,c.renderer_version,c.max_edge))?);
 let repo_root=fixture.path().canonicalize()?.join("owned-preview-repo");let repo_id=hash(b"legacy upgrade synthetic repo");
 let grant=Grant{root:repo_root.clone(),binding:binding.clone(),repo_id:repo_id.clone(),whole:Cell::new(true)};
 let repo=LocalManagedRepository::initialize(&repo_root,binding.clone(),&repo_id,&grant)?;
 let mut legacy_png=Cursor::new(Vec::new());
 image::DynamicImage::ImageRgba8(image::RgbaImage::from_pixel(32,32,image::Rgba([7,22,44,255]))).write_to(&mut legacy_png,image::ImageFormat::Png)?;
 let legacy_png=legacy_png.into_inner();
 let record=immutable_pack::prepare_scoped(c.logical_id.clone(),legacy_id.clone(),1,c.policy_revision,
  b.clone(),c.directory_id.clone(),Placement{parent_id:c.parent_id.clone(),temperature:1},Domain::Preview,
  Format::Raw,true,Some(c.key_version),&legacy_png,&akey)?;
 let empty=Manifest{generation:0,binding_id:b.clone(),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
 let (stages,entries)=PackBuilder::new(stage.clone(),immutable_pack::DEFAULT_PREVIEW_SOFT)?.build(Domain::Preview,&[record],GroupMode::Directory,&akey)?;
 let old=immutable_pack::append_generation(&repo,&empty,&stages,entries,&akey)?;
 assert_eq!(repo.latest_pack()?,1);
 let old_entry=&old.entries[&format!("preview:{}",c.logical_id)];
 assert_eq!(old_entry.identity.source_version,legacy_id);assert!(old_entry.identity.encrypted);
 assert_eq!(old_entry.identity.logical_revision,1);
 let old_snapshot=snapshot(&repo_root)?;
 let grant_b=Grant{root:repo_root.clone(),binding:binding.clone(),repo_id:repo_id.clone(),whole:Cell::new(true)};
 let reader_repo=LocalManagedRepository::open(&repo_root,binding.clone(),&repo_id,&grant_b)?;
 // Existing authenticated v1 wire is readable, not deleted or reinterpreted
 // as source data. Only current-device preview identity rejects it.
 assert_eq!(immutable_pack::load_manifest(&reader_repo,&b,1,&bkey)?,old);
 assert_eq!(immutable_pack::read_committed_record(&reader_repo,&b,1,&c.logical_id,Domain::Preview,&bkey)?,legacy_png);
 let meter=LegacyReadMeter{store:&reader_repo,range_attempts:Cell::new(0),manifest_attempts:Cell::new(0)};
 let original=producer.join("document.pdf");
 let source=LegacyUpgradeSource{file:original.clone(),reads:Cell::new(0)};
 let renderer=Renderer{calls:Cell::new(0)};
 assert!(!original.exists());assert_eq!(std::fs::read_dir(&consumer)?.count(),0);
 assert_ne!(preview_pack::source_identity(&new_ticket)?,legacy_id);
 let stale=preview_pack::read_preview(&meter,&bi,&new_ticket,1,&bkey).err().expect("legacy cache miss");
 assert!(stale.to_string().contains("preview record is stale"),"wrong legacy rejection stage: {stale:#}");
 assert_eq!(meter.manifest_attempts.get(),1);
 assert_eq!(meter.range_attempts.get(),0,"legacy cached preview must miss before even attempting a pack range");
 assert_eq!(source.reads.get(),0);assert_eq!(renderer.calls.get(),0);
 assert_eq!(snapshot(&repo_root)?,old_snapshot);
 // Explicit authorized regeneration on producer with a real synthetic local
 // file and existing private-render contract; no renderer or source on B.
 std::fs::write(&original,body)?;
 let ai=Index{items:RefCell::new(BTreeMap::from([(rel.to_owned(),c.clone())])),enabled:Cell::new(true)};
 let ticket=preview_pack::capture(&ai,&pa,rel)?;
 let fresh=preview_pack::render_verified(&ai,&ticket,&source,&renderer,4096,&stage)?;
 assert_ne!(fresh.preview().bytes,legacy_png);
 assert_eq!(source.reads.get(),1);assert_eq!(renderer.calls.get(),1);
 let published=preview_pack::publish_preview(&repo,&ai,&ticket,&fresh,1,&akey,&stage)?;
 assert!(published.still_current);assert_eq!(published.manifest.generation,2);
 assert_eq!(published.manifest.entries[&format!("preview:{}",c.logical_id)].identity.logical_revision,2);
 assert_eq!(repo.latest_pack()?,2);
 std::fs::rename(&original,retained.join("document.pdf"))?;
 assert!(!original.exists());assert_eq!(std::fs::read(retained.join("document.pdf"))?,body);
 let newer=preview_pack::read_preview(&meter,&bi,&new_ticket,2,&bkey)?;
 assert_eq!(newer.source,Source::Cloud);assert_eq!(newer.bytes,fresh.preview().bytes);
 assert_eq!(meter.range_attempts.get(),1);assert_eq!(meter.manifest_attempts.get(),2);
 assert_eq!(source.reads.get(),1);assert_eq!(renderer.calls.get(),1);
 assert_eq!(std::fs::read_dir(&consumer)?.count(),0);
 assert_eq!(immutable_pack::load_manifest(&reader_repo,&b,1,&bkey)?,old);
 assert_eq!(immutable_pack::read_committed_record(&reader_repo,&b,1,&c.logical_id,Domain::Preview,&bkey)?,legacy_png);
 let current_snapshot=snapshot(&repo_root)?;
 for (name,proof) in old_snapshot{assert_eq!(current_snapshot.get(&name),Some(&proof),"legacy manifest/pack changed");}
 Ok(())
}