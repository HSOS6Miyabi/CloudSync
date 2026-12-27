// Included only by the Windows test module. Explicit owned reference inputs
// from the separate two-process transport fixture, not a Worker grant or
// renderer result. HTTP serves decoded reference PNG, not record ranges.
#[test]
#[ignore = "explicitly pinned owned PDF/MP4 and reference PNGs required; no Worker acceptance"]
fn managed_native_pdf_mp4_multi_item_thumbnail_http_exact_grant()->Result<()> {
 use crate::{preview_pack,immutable_pack::{self,Domain,Manifest,PackBuilder,GroupMode}};
 use sha2::{Digest,Sha256};
 use std::sync::{Arc,Mutex,atomic::{AtomicUsize,Ordering}};
 ensure!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref()==Ok("off"),"synthetic scope required");
 fn pinned(var:&str,len:usize,sha:&str)->Result<Vec<u8>>{
  let path=PathBuf::from(std::env::var_os(var).context("explicit owned reference path required")?);
  let md=fs::symlink_metadata(&path)?;
  use std::os::windows::fs::MetadataExt;
  ensure!(md.is_file()&&!md.file_type().is_symlink()&&md.file_attributes()&0x400==0&&md.len()==len as u64,"reference shape mismatch");
  let mut bytes=Vec::new();security::open_regular_read(&path)?.take(len as u64+1).read_to_end(&mut bytes)?;
  ensure!(bytes.len()==len&&format!("{:x}",Sha256::digest(&bytes))==sha,"reference pin mismatch");
  Ok(bytes)
 }
 let media=[
  ("Documents/Media/reference.pdf","Documents/Media","Documents",
   pinned("CLOUDSYNC_REFERENCE_PDF",548,"2e1e39e3a17f5faeec16d04a3852ec9ee3cdd6f7f97f5d4e396b122a5f5a6350")?,
   pinned("CLOUDSYNC_REFERENCE_PDF_PNG",788,"6066c3e7142fa84ef570e702cba9fbebd7c56de48a7bb3d416286635761cc687")?,(254,205)),
  ("Videos/Media/reference.mp4","Videos/Media","Videos",
   pinned("CLOUDSYNC_REFERENCE_MP4",33020,"90cc8d5726acab5a634ac357f6a7e2aca25aeb3b188084c96c9225d5da5f6021")?,
   pinned("CLOUDSYNC_REFERENCE_MP4_PNG",17040,"4f3f7d68b036c7b2aff345fd1df02af6adaccb21880e0816ed6996e0e9198683")?,(256,144))
 ];
 let h=|s:&str|blake3::hash(s.as_bytes()).to_hex().to_string();
 let t=tempfile::tempdir()?;let root=t.path().canonicalize()?;security::local_ntfs(&root)?;
 let repo_path=root.join("repo");let stage=root.join("stage");security::create_private(&stage)?;
 let repo_id=h("synthetic managed multi-item reference fixture only");
 let binding=Binding::new("managed-local",&repo_id,&repo_id).map_err(|_|anyhow::anyhow!("fixture binding"))?;
 let authority=FixtureAuthority{binding:binding.clone(),repo_id:repo_id.clone(),path:repo_path.clone(),enabled:Cell::new(true)};
 let repo=LocalManagedRepository::initialize(&repo_path,binding.clone(),&repo_id,&authority)?;
 let params=PublicParameters{scheme:1,salt:[61;32],key_version:1};
 let secret="synthetic managed multi-item reference fixture only";
 let key=CatalogKey::new(secret,&params,&binding,&repo_id)?;
 let codec=KeySuite::new(secret,&params,&binding)?;
 let scope=ManagedPreviewScope{profile:ProfileBinding{profile:"multi-item-fixture-a".into(),root_identity:"multi-item-root-a".into()},owner_session:h("session a"),owner_epoch:h("epoch"),owner_generation:1,active_policy_generation:1,active_policy_revision:1,key_version:1};
 let mut catalog=Catalog{version:2,binding:binding.clone(),repo_id:repo_id.clone(),generation:1,files:BTreeMap::new(),tombstones:BTreeMap::new(),dirs:BTreeMap::new(),deleted_dirs:BTreeMap::new()};
 let mut witnesses=BTreeMap::new();let mut grants=BTreeMap::new();
 for (path,dir,parent,original,_,_) in &media{
  let logical=h(&format!("logical:{path}"));let proposal=h(&format!("proposal:{path}"));
  let directory=h(&format!("directory:{dir}"));let parent_id=h(&format!("parent:{parent}"));
  let digest=blake3::hash(original).to_hex().to_string();
  catalog.files.insert(logical.clone(),Live{path:(*path).into(),anchor:Anchor{logical_id:logical.clone(),proposal_id:proposal.clone(),storage_id:store_id(&logical,&proposal),origin_path:(*path).into(),logical_size:original.len() as u64,logical_digest:digest.clone(),manifest_digest:h(&format!("fixture source manifest:{path}"))}});
  catalog.dirs.insert(directory.clone(),Directory{path:(*dir).into()});catalog.dirs.insert(parent_id.clone(),Directory{path:(*parent).into()});
  let current=CurrentPreview{profile:scope.profile.clone(),relative_path:(*path).into(),binding_id:repo.pack_binding()?,logical_id:logical,directory_id:directory,parent_id,content_version:proposal,
   source:Version{modified:"1".into(),size:original.len() as u64,hash:digest},policy_revision:1,key_version:1,renderer_version:1,max_edge:256,self_hosted:true};
  let w=ManagedPreviewWitness{scope:scope.clone(),repo_id:repo_id.clone(),catalog_generation:1,current};
  let grant=ManagedNativePreviewWorkerGrant{witness:w.clone(),active_policy_digest:h("policy"),shared_publication_scope:h("scope"),shared_publication_generation:1,shared_policy_digest:h("shared policy"),package_digest:h("synthetic package marker only")};
  witnesses.insert((*path).to_owned(),w);grants.insert((*path).to_owned(),grant);
 }
 repo.commit_catalog(0,&catalog,&key,||Ok(()))?;
 struct MultiWitness{
  w:Arc<Mutex<BTreeMap<String,ManagedPreviewWitness>>>,
  g:Arc<Mutex<BTreeMap<String,ManagedNativePreviewWorkerGrant>>>,
 }
 impl AuthenticatedManagedPreviewWitness for MultiWitness{
  fn current_witness(&self,scope:&ManagedPreviewScope,path:&str)->Option<ManagedPreviewWitness>{
   let w=self.w.lock().ok()?.get(path)?.clone();(&w.scope==scope).then_some(w)
  }
  fn current_native_worker_grant(&self,w:&ManagedPreviewWitness)->Option<ManagedNativePreviewWorkerGrant>{
   if self.w.lock().ok()?.get(&w.current.relative_path)!=Some(w){return None}
   // Deliberately allow the fixture to return a mismapped grant so that
   // the real managed index, not just this mock, must enforce exact binding.
   self.g.lock().ok()?.get(&w.current.relative_path).cloned()
  }
 }
 let a=MultiWitness{w:Arc::new(Mutex::new(witnesses.clone())),g:Arc::new(Mutex::new(grants.clone()))};
 let index=ManagedPreviewIndex::new(&repo,&key,scope.clone(),&a)?;
 let mut encoded=Vec::new();let mut expected=BTreeMap::new();
 for (path,_,_,_,png,dims) in media{
  let ticket=preview_pack::capture(&index,&scope.profile,path)?;
  ensure!(index.current_native_worker_local_reference(&scope.profile,path).is_none(),"unexpected local Worker grant");
  encoded.push(preview_pack::seed_native_reference_preview_for_cold_test(&index,&ticket,&png,&codec)?);
  expected.insert(path.to_owned(),(png,dims));
 }
 let builder=PackBuilder::new(stage.clone(),immutable_pack::DEFAULT_PREVIEW_SOFT)?;
 ensure!(fs::read_dir(&stage)?.next().is_none(),"fixture staging not empty");
 let mixed=builder.build(Domain::Preview,&encoded,GroupMode::Directory,&codec).err().context("different directory classes were accepted together")?;
 ensure!(mixed.to_string()=="pack authorization/policy/key/domain/placement boundary mismatch"&&fs::read_dir(&stage)?.next().is_none(),"wrong mixed-class refusal or unexpected stage");
 // The two different authenticated directory/parent classes must be built
 // independently, then publish both immutable stages in the same manifest CAS.
 let mut packs=Vec::new();let mut entries=Vec::new();
 for record in &encoded{
  let (p,e)=builder.build(Domain::Preview,std::slice::from_ref(record),GroupMode::Directory,&codec)?;
  ensure!(p.len()==1&&e.len()==1,"unexpected per-directory pack shape");
  packs.extend(p);entries.extend(e);
 }
 let zero=Manifest{generation:0,binding_id:repo.pack_binding()?,entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
 let manifest=immutable_pack::append_generation(&repo,&zero,&packs,entries,&codec)?;
 ensure!(manifest.generation==1&&manifest.entries.len()==2&&manifest.packs.len()==2&&manifest.entries.values().all(|e|e.identity.encrypted),"reference manifest incomplete");
 ensure!(manifest.entries.values().map(|e|&e.pack_id).collect::<std::collections::BTreeSet<_>>().len()==2,"directory classes share a pack");
 for w in witnesses.values(){
  let e=manifest.entries.get(&format!("preview:{}",w.current.logical_id)).context("exact item reference")?;
  ensure!(e.identity.directory_id==w.current.directory_id&&e.placement.parent_id==w.current.parent_id,"reference class placement mismatch");
 }
 ensure!(fs::read_dir(repo_path.join("logical"))?.next().is_none(),"fixture original present");
 drop(index);drop(a);drop(repo);drop(key);drop(codec);drop(encoded);
 let mut b_scope=scope;b_scope.profile=ProfileBinding{profile:"multi-item-fixture-b".into(),root_identity:"multi-item-root-b".into()};b_scope.owner_session=h("session b");
 for (path,w) in &mut witnesses{
  w.scope=b_scope.clone();w.current.profile=b_scope.profile.clone();grants.get_mut(path).context("fixture grant")?.witness=w.clone();
 }
 let reader_key=CatalogKey::new(secret,&params,&binding,&repo_id)?;let reader_codec=KeySuite::new(secret,&params,&binding)?;
 let witness_state=Arc::new(Mutex::new(witnesses.clone()));let grant_state=Arc::new(Mutex::new(grants.clone()));
 let files=root.join("receiver-files");security::create_private(&files)?;
 let state=root.join("receiver-index");security::create_private(&state)?;
 let token="synthetic-managed-multi-item-http-fixture-only";
 let server=crate::server::Server::open(&files,&state,token.into())?;
 let scan=witnesses.iter().map(|(path,w)|(path.clone(),crate::model::Entry{kind:"file".into(),hash:w.current.source.hash.clone(),size:w.current.source.size,modified:1,..Default::default()})).collect();
 server.db.lock().unwrap().observe_scan(scan)?;
 for path in witnesses.keys(){ensure!(!server.w.path(path)?.exists(),"fixture original present");}
 let owner=ManagedThumbnailHttpOwner::new(&server.w,repo_path.clone(),binding,repo_id,b_scope,
  authority,MultiWitness{w:witness_state.clone(),g:grant_state.clone()},reader_key,reader_codec)?;
 struct Counted{inner:ManagedThumbnailHttpOwner<FixtureAuthority,MultiWitness>,calls:AtomicUsize,original:AtomicUsize,ranges:AtomicUsize}
 impl ManagedThumbnailHttpSource for Counted{
  fn profile(&self)->ProfileBinding{self.inner.profile()}
  fn check_workspace(&self,w:&crate::model::Workspace)->Result<()>{self.inner.check_workspace(w)}
  fn read(&self,w:&crate::model::Workspace,req:&crate::desktop_preview::Request)->Result<ManagedThumbnailHttpRead>{
   self.calls.fetch_add(1,Ordering::SeqCst);fixture_reset_preview_access_counts();let result=self.inner.read(w,req);let (o,r)=fixture_preview_access_counts();
   self.original.fetch_add(o,Ordering::SeqCst);self.ranges.fetch_add(r,Ordering::SeqCst);result
  }
  fn finish(&self,w:&crate::model::Workspace,p:ManagedThumbnailHttpRead)->Result<crate::desktop_preview::Preview>{
   fixture_reset_preview_access_counts();let result=self.inner.finish(w,p);let (o,r)=fixture_preview_access_counts();
   self.original.fetch_add(o,Ordering::SeqCst);self.ranges.fetch_add(r,Ordering::SeqCst);result
  }
 }
 let source=Arc::new(Counted{inner:owner,calls:AtomicUsize::new(0),original:AtomicUsize::new(0),ranges:AtomicUsize::new(0)});
 let server=server.with_test_managed_preview_owner(source.clone())?;
 let runtime=tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
 runtime.block_on(async{
  let listener=tokio::net::TcpListener::bind(("127.0.0.1",0)).await?;
  let url=format!("http://{}/v1/thumbnail",listener.local_addr()?);
  let (stop,done)=tokio::sync::oneshot::channel::<()>();let router=server.router();
  let task=tokio::spawn(async move{axum::serve(listener,router).with_graceful_shutdown(async{let _=done.await;}).await});
  let outcome:Result<()>=async{
   let http=reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).timeout(std::time::Duration::from_secs(120)).build()?;
   let pdf="Documents/Media/reference.pdf";let mp4="Videos/Media/reference.mp4";
   let query=|path:&str|->Result<Vec<(&'static str,String)>>{let w=witnesses.get(path).context("fixture item")?;Ok(vec![("path",path.into()),("modified","1".into()),("size",w.current.source.size.to_string()),("hash",w.current.source.hash.clone()),("max_edge","256".into())])};
   async fn exact(http:&reqwest::Client,url:&str,token:&str,q:&[(&str,String)],expected:&(Vec<u8>,(u32,u32)))->Result<()>{
    let response=http.get(url).query(q).bearer_auth(token).send().await?.error_for_status()?;
    ensure!(response.headers().get("x-cloudsync-thumbnail-source").and_then(|v|v.to_str().ok())==Some("managed"),"fixture unexpected source");
    let bytes=response.bytes().await?;ensure!(bytes.as_ref()==expected.0.as_slice(),"reference bytes differ");
    let img=image::load_from_memory(&bytes)?;ensure!((img.width(),img.height())==expected.1,"reference dimensions differ");Ok(())
   }
   async fn denied(http:&reqwest::Client,url:&str,token:&str,q:&[(&str,String)])->Result<()>{
    let r=http.get(url).query(q).bearer_auth(token).send().await?;
    ensure!(!r.status().is_success()&&r.headers().get("x-cloudsync-thumbnail-source").is_none(),"denied item returned or fell back");Ok(())
   }
   let q_pdf=query(pdf)?;let q_mp4=query(mp4)?;
   let before=source.calls.load(Ordering::SeqCst);
   let wrong=http.get(&url).query(&q_pdf).bearer_auth("wrong-synthetic-token").send().await?;
   ensure!(wrong.status().as_u16()==401,"unauthenticated request accepted");
   let mut wrong=q_pdf.clone();wrong[2].1=q_mp4[2].1.clone();wrong[3].1=q_mp4[3].1.clone();
   denied(&http,&url,token,&wrong).await?;
   ensure!(source.calls.load(Ordering::SeqCst)==before,"bad native metadata invoked source");
   exact(&http,&url,token,&q_pdf,&expected[pdf]).await?;exact(&http,&url,token,&q_mp4,&expected[mp4]).await?;
   for mode in 0..3{
    {let mut gs=grant_state.lock().unwrap();match mode{
      0=>{gs.remove(pdf);}
      1=>{gs.insert(pdf.into(),grants[mp4].clone());}
      _=>{let mut stale=grants[pdf].clone();stale.shared_publication_generation+=1;gs.insert(pdf.into(),stale);}
    }}
    let before=source.ranges.load(Ordering::SeqCst);denied(&http,&url,token,&q_pdf).await?;
    ensure!(source.ranges.load(Ordering::SeqCst)==before,"denied PDF touched record range");
    exact(&http,&url,token,&q_mp4,&expected[mp4]).await?;
   }
   grant_state.lock().unwrap().insert(pdf.into(),grants[pdf].clone());
   exact(&http,&url,token,&q_pdf,&expected[pdf]).await?;
   // Revocation of the synthetic owner's entire witness scope, not a real logout.
   witness_state.lock().unwrap().clear();grant_state.lock().unwrap().clear();
   let before=source.ranges.load(Ordering::SeqCst);
   denied(&http,&url,token,&q_pdf).await?;denied(&http,&url,token,&q_mp4).await?;
   ensure!(source.ranges.load(Ordering::SeqCst)==before&&before>0&&source.original.load(Ordering::SeqCst)==0,"revoked or original access");
   for path in witnesses.keys(){ensure!(!server.w.path(path)?.exists(),"fixture original present");}
   ensure!(fs::read_dir(repo_path.join("logical"))?.next().is_none(),"repository original present");
   println!("MANAGED_REFERENCE_MULTI_ITEM_HTTP_PASS pdf_mp4=2 mixed_class_denied=1 distinct_packs=2 exact_positive=6 wrong_token=1 wrong_metadata=1 wrong_grant=3 owner_scope_denied=2 denied_ranges=0 original_access=0 worker=0");
   Ok(())
  }.await;
  let _=stop.send(());task.await??;outcome
 })
}

#[test]
fn managed_native_office_docx_xlsx_pptx_and_png_pdf_mp4_thumbnail_http_exact_grant()->Result<()>{
 use crate::{preview_pack,immutable_pack::{self,Domain,Format,Manifest,PackBuilder,GroupMode,Placement}};
 use std::io::Cursor;
 use std::sync::{Arc,Mutex,atomic::{AtomicUsize,Ordering}};
 ensure!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref()==Ok("off"),"synthetic scope required");
 let mk_png=|w:u32,h_px:u32,r:u8,g:u8,b:u8|->Result<Vec<u8>>{
  let mut img=image::RgbImage::new(w,h_px);
  for (_,_,px) in img.enumerate_pixels_mut(){*px=image::Rgb([r,g,b]);}
  let mut out=Vec::new();
  image::DynamicImage::ImageRgb8(img).write_to(&mut Cursor::new(&mut out),image::ImageFormat::Png)?;
  Ok(out)
 };
 let items:Vec<(&str,&str,&str,Vec<u8>,Vec<u8>,(u32,u32),bool)>=vec![
  ("Documents/Media/photo.png","Documents/Media","Documents",mk_png(96,64,20,120,200)?,mk_png(64,42,20,120,200)?,(64,42),false),
  ("Documents/Media/spec.pdf","Documents/Media","Documents",b"%PDF-1.4\nsynthetic managed pdf\n%%EOF\n".to_vec(),mk_png(64,64,200,50,50)?,(64,64),true),
  ("Documents/Media/report.docx","Documents/Media","Documents",b"PK\x03\x04synthetic managed docx".to_vec(),mk_png(64,64,40,90,210)?,(64,64),true),
  ("Documents/Media/budget.xlsx","Documents/Media","Documents",b"PK\x03\x04synthetic managed xlsx".to_vec(),mk_png(64,64,40,170,80)?,(64,64),true),
  ("Documents/Media/deck.pptx","Documents/Media","Documents",b"PK\x03\x04synthetic managed pptx".to_vec(),mk_png(64,48,210,120,30)?,(64,48),true),
  ("Videos/Media/clip.mp4","Videos/Media","Videos",b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isommp41".to_vec(),mk_png(64,36,90,60,200)?,(64,36),true),
 ];
 let h=|s:&str|blake3::hash(s.as_bytes()).to_hex().to_string();
 let t=tempfile::tempdir()?;let root=t.path().canonicalize()?;security::local_ntfs(&root)?;
 let repo_path=root.join("repo");let stage=root.join("stage");security::create_private(&stage)?;
 let repo_id=h("synthetic managed 4-category preview fixture");
 let binding=Binding::new("managed-local",&repo_id,&repo_id).map_err(|_|anyhow::anyhow!("fixture binding"))?;
 let authority=FixtureAuthority{binding:binding.clone(),repo_id:repo_id.clone(),path:repo_path.clone(),enabled:Cell::new(true)};
 let repo=LocalManagedRepository::initialize(&repo_path,binding.clone(),&repo_id,&authority)?;
 let params=PublicParameters{scheme:1,salt:[73;32],key_version:1};
 let secret="synthetic managed 4-category preview fixture secret";
 let key=CatalogKey::new(secret,&params,&binding,&repo_id)?;
 let codec=KeySuite::new(secret,&params,&binding)?;
 let scope=ManagedPreviewScope{profile:ProfileBinding{profile:"four-type-device-a".into(),root_identity:"four-type-root-a".into()},owner_session:h("session a4"),owner_epoch:h("epoch4"),owner_generation:1,active_policy_generation:1,active_policy_revision:1,key_version:1};
 let mut catalog=Catalog{version:2,binding:binding.clone(),repo_id:repo_id.clone(),generation:1,files:BTreeMap::new(),tombstones:BTreeMap::new(),dirs:BTreeMap::new(),deleted_dirs:BTreeMap::new()};
 let mut witnesses=BTreeMap::new();let mut grants=BTreeMap::new();
 for (path,dir,parent,original,_,_,needs_native) in &items{
  let logical=h(&format!("logical:{path}"));let proposal=h(&format!("proposal:{path}"));
  let directory=h(&format!("directory:{dir}"));let parent_id=h(&format!("parent:{parent}"));
  let digest=blake3::hash(original).to_hex().to_string();
  catalog.files.insert(logical.clone(),Live{path:(*path).into(),anchor:Anchor{logical_id:logical.clone(),proposal_id:proposal.clone(),storage_id:store_id(&logical,&proposal),origin_path:(*path).into(),logical_size:original.len() as u64,logical_digest:digest.clone(),manifest_digest:h(&format!("manifest:{path}"))}});
  catalog.dirs.insert(directory.clone(),Directory{path:(*dir).into()});catalog.dirs.insert(parent_id.clone(),Directory{path:(*parent).into()});
  let current=CurrentPreview{profile:scope.profile.clone(),relative_path:(*path).into(),binding_id:repo.pack_binding()?,logical_id:logical,directory_id:directory,parent_id,content_version:proposal,
   source:Version{modified:"1".into(),size:original.len() as u64,hash:digest},policy_revision:1,key_version:1,renderer_version:1,max_edge:256,self_hosted:true};
  let w=ManagedPreviewWitness{scope:scope.clone(),repo_id:repo_id.clone(),catalog_generation:1,current};
  witnesses.insert((*path).to_owned(),w.clone());
  if *needs_native{
   let grant=ManagedNativePreviewWorkerGrant{witness:w,active_policy_digest:h("policy4"),shared_publication_scope:h("scope4"),shared_publication_generation:1,shared_policy_digest:h("shared-policy4"),package_digest:h("package4")};
   grants.insert((*path).to_owned(),grant);
  }
 }
 repo.commit_catalog(0,&catalog,&key,||Ok(()))?;
 struct FourTypeWitness{w:Arc<Mutex<BTreeMap<String,ManagedPreviewWitness>>>,g:Arc<Mutex<BTreeMap<String,ManagedNativePreviewWorkerGrant>>>}
 impl AuthenticatedManagedPreviewWitness for FourTypeWitness{
  fn current_witness(&self,scope:&ManagedPreviewScope,path:&str)->Option<ManagedPreviewWitness>{
   let w=self.w.lock().ok()?.get(path)?.clone();(&w.scope==scope).then_some(w)
  }
  fn current_native_worker_grant(&self,w:&ManagedPreviewWitness)->Option<ManagedNativePreviewWorkerGrant>{
   if self.w.lock().ok()?.get(&w.current.relative_path)!=Some(w){return None}
   self.g.lock().ok()?.get(&w.current.relative_path).cloned()
  }
 }
 let a=FourTypeWitness{w:Arc::new(Mutex::new(witnesses.clone())),g:Arc::new(Mutex::new(grants.clone()))};
 let index=ManagedPreviewIndex::new(&repo,&key,scope.clone(),&a)?;
 let mut docs_records=Vec::new();let mut video_records=Vec::new();let mut expected=BTreeMap::new();
 for (path,dir,_,_,png,dims,needs_native) in &items{
  let ticket=preview_pack::capture(&index,&scope.profile,path)?;
  let rec=if *needs_native{
   preview_pack::seed_native_reference_preview_for_cold_test(&index,&ticket,png,&codec)?
  }else{
   let w=&witnesses[*path];
   immutable_pack::prepare_scoped(w.current.logical_id.clone(),preview_pack::source_identity(&ticket)?,1,1,repo.pack_binding()?,w.current.directory_id.clone(),Placement{parent_id:w.current.parent_id.clone(),temperature:1},Domain::Preview,Format::Raw,true,Some(1),png,&codec)?
  };
  if *dir=="Documents/Media"{docs_records.push(rec);}else{video_records.push(rec);}
  expected.insert((*path).to_owned(),(png.clone(),*dims));
 }
 let builder=PackBuilder::new(stage.clone(),immutable_pack::DEFAULT_PREVIEW_SOFT)?;
 let (mut packs,mut entries)=builder.build(Domain::Preview,&docs_records,GroupMode::Directory,&codec)?;
 ensure!(packs.len()==1,"5 Documents/Media previews (PNG+PDF+DOCX+XLSX+PPTX) must share 1 directory pack");
 let (vp,ve)=builder.build(Domain::Preview,&video_records,GroupMode::Directory,&codec)?;
 ensure!(vp.len()==1,"Videos/Media MP4 preview must form 1 directory pack");
 packs.extend(vp);entries.extend(ve);
 let zero=Manifest{generation:0,binding_id:repo.pack_binding()?,entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
 let manifest=immutable_pack::append_generation(&repo,&zero,&packs,entries,&codec)?;
 ensure!(manifest.generation==1&&manifest.entries.len()==6&&manifest.packs.len()==2,"6 items across 2 directory packs expected");
 drop(index);drop(a);drop(repo);drop(key);drop(codec);

 // Cold Device B receiver via real Axum /v1/thumbnail server with ZERO original files.
 let mut b_scope=scope;b_scope.profile=ProfileBinding{profile:"four-type-device-b".into(),root_identity:"four-type-root-b".into()};b_scope.owner_session=h("session b4");
 for (path,w) in &mut witnesses{
  w.scope=b_scope.clone();w.current.profile=b_scope.profile.clone();
  if let Some(g)=grants.get_mut(path){g.witness=w.clone();}
 }
 let reader_key=CatalogKey::new(secret,&params,&binding,&repo_id)?;let reader_codec=KeySuite::new(secret,&params,&binding)?;
 let witness_state=Arc::new(Mutex::new(witnesses.clone()));let grant_state=Arc::new(Mutex::new(grants.clone()));
 let files=root.join("receiver-files-4");security::create_private(&files)?;
 let state=root.join("receiver-index-4");security::create_private(&state)?;
 let token="synthetic-managed-four-type-http-fixture-token";
 let server=crate::server::Server::open(&files,&state,token.into())?;
 let scan=witnesses.iter().map(|(path,w)|(path.clone(),crate::model::Entry{kind:"file".into(),hash:w.current.source.hash.clone(),size:w.current.source.size,modified:1,..Default::default()})).collect();
 server.db.lock().unwrap().observe_scan(scan)?;
 for path in witnesses.keys(){ensure!(!server.w.path(path)?.exists(),"receiver original unexpectedly hydrated");}
 let owner=ManagedThumbnailHttpOwner::new(&server.w,repo_path.clone(),binding,repo_id,b_scope,authority,FourTypeWitness{w:witness_state.clone(),g:grant_state.clone()},reader_key,reader_codec)?;
 struct Counted4{inner:ManagedThumbnailHttpOwner<FixtureAuthority,FourTypeWitness>,original:AtomicUsize,ranges:AtomicUsize}
 impl ManagedThumbnailHttpSource for Counted4{
  fn profile(&self)->ProfileBinding{self.inner.profile()}
  fn check_workspace(&self,w:&crate::model::Workspace)->Result<()>{self.inner.check_workspace(w)}
  fn read(&self,w:&crate::model::Workspace,req:&crate::desktop_preview::Request)->Result<ManagedThumbnailHttpRead>{
   fixture_reset_preview_access_counts();let r=self.inner.read(w,req);let(o,rg)=fixture_preview_access_counts();
   self.original.fetch_add(o,Ordering::SeqCst);self.ranges.fetch_add(rg,Ordering::SeqCst);r
  }
  fn finish(&self,w:&crate::model::Workspace,p:ManagedThumbnailHttpRead)->Result<crate::desktop_preview::Preview>{
   fixture_reset_preview_access_counts();let r=self.inner.finish(w,p);let(o,rg)=fixture_preview_access_counts();
   self.original.fetch_add(o,Ordering::SeqCst);self.ranges.fetch_add(rg,Ordering::SeqCst);r
  }
 }
 let source=Arc::new(Counted4{inner:owner,original:AtomicUsize::new(0),ranges:AtomicUsize::new(0)});
 let server=server.with_test_managed_preview_owner(source.clone())?;
 let runtime=tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
 runtime.block_on(async{
  let listener=tokio::net::TcpListener::bind(("127.0.0.1",0)).await?;
  let url=format!("http://{}/v1/thumbnail",listener.local_addr()?);
  let (stop,done)=tokio::sync::oneshot::channel::<()>();let router=server.router();
  let task=tokio::spawn(async move{axum::serve(listener,router).with_graceful_shutdown(async{let _=done.await;}).await});
  let outcome:Result<()>=async{
   let http=reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).build()?;
   let query=|path:&str|->Result<Vec<(&'static str,String)>>{let w=witnesses.get(path).context("item")?;Ok(vec![("path",path.into()),("modified","1".into()),("size",w.current.source.size.to_string()),("hash",w.current.source.hash.clone()),("max_edge","256".into())])};
   for (path,(exp_bytes,exp_dims)) in &expected{
    let resp=http.get(&url).query(&query(path)?).bearer_auth(token).send().await?.error_for_status()?;
    ensure!(resp.headers().get("x-cloudsync-thumbnail-source").and_then(|v|v.to_str().ok())==Some("managed"),"expected managed thumbnail source header for {path}");
    let body=resp.bytes().await?;ensure!(body.as_ref()==exp_bytes.as_slice(),"thumbnail bytes mismatch for {path}");
    let img=image::load_from_memory(&body)?;ensure!((img.width(),img.height())==*exp_dims,"thumbnail dims mismatch for {path}");
   }
   // Revoking grant on DOCX denies DOCX before any pack range read, while Ordinary PNG & valid-grant MP4 still succeed.
   grant_state.lock().unwrap().remove("Documents/Media/report.docx");
   let before_ranges=source.ranges.load(Ordering::SeqCst);
   let denied=http.get(&url).query(&query("Documents/Media/report.docx")?).bearer_auth(token).send().await?;
   ensure!(!denied.status().is_success()&&denied.headers().get("x-cloudsync-thumbnail-source").is_none(),"revoked DOCX unexpectedly succeeded");
   ensure!(source.ranges.load(Ordering::SeqCst)==before_ranges,"revoked DOCX must not read pack range");
   let png_ok=http.get(&url).query(&query("Documents/Media/photo.png")?).bearer_auth(token).send().await?;
   ensure!(png_ok.status().is_success(),"ordinary PNG unaffected by DOCX native grant removal");
   let mp4_ok=http.get(&url).query(&query("Videos/Media/clip.mp4")?).bearer_auth(token).send().await?;
   ensure!(mp4_ok.status().is_success(),"valid MP4 unaffected by DOCX native grant removal");
   ensure!(source.original.load(Ordering::SeqCst)==0,"must never access original file bytes");
   println!("MANAGED_FOUR_CATEGORY_OFFICE_HTTP_PASS items=6 categories=4(png,pdf,office_docx_xlsx_pptx,mp4) packs=2 ranges={} original_access=0 docx_grant_revocation_denied_zero_range=1",source.ranges.load(Ordering::SeqCst));
   Ok(())
  }.await;
  let _=stop.send(());task.await??;outcome
 })
}
