
use cloudsync::{allow_roots::Binding,desktop_preview::{ProfileBinding,Preview,Version},immutable_pack::{PackStore,PackInfo,PackClass},repository_key_codec::{KeySuite,PublicParameters,pack_binding},local_managed_repository::{Authority,LocalManagedRepository},preview_pack::*};
use anyhow::{ensure,Result};
use std::{fs::{self,File},io::{Cursor,Read,Write},path::{Path,PathBuf},process::Command,sync::Mutex,cell::Cell};
const MASTER:&str="synthetic preview master only";
fn hash(b:&[u8])->String{blake3::hash(b).to_hex().to_string()}
fn bind()->Binding{Binding::new("local","preview-test","synthetic-root").unwrap()}
fn rid()->String{hash(b"synthetic preview repository")}
fn keys()->KeySuite{KeySuite::new(MASTER,&PublicParameters{scheme:1,salt:[42;32],key_version:1},&bind()).unwrap()}
fn root(label:&str)->PathBuf{let mut b=[0;8];getrandom::fill(&mut b).unwrap();let p=std::env::temp_dir().join(format!("dot-cs-formal-preview-{}-{:x}-{label}",std::process::id(),u64::from_le_bytes(b)));fs::create_dir(&p).unwrap();fs::create_dir(p.join("stage")).unwrap();p}
struct Grant{path:PathBuf,enabled:Cell<bool>}
impl Authority for Grant{fn root(&self,b:&Binding,r:&str,p:&Path)->bool{self.enabled.get()&&b==&bind()&&r==rid()&&p==self.path}fn local_atomic(&self,p:&Path)->bool{p==self.path}fn all_packs(&self,b:&Binding)->bool{self.enabled.get()&&b==&bind()}}
fn grant(r:&Path)->Grant{Grant{path:r.canonicalize().unwrap().join("managed"),enabled:Cell::new(true)}}
fn context(id:&str,hash:String,size:u64,p:&str,path:&str)->CurrentPreview{CurrentPreview{profile:ProfileBinding{profile:p.into(),root_identity:format!("local-root-{p}")},relative_path:path.into(),binding_id:pack_binding(&bind()).unwrap(),directory_id:hashid("stable folder"),parent_id:hashid("stable parent"),logical_id:hashid(id),content_version:hash.clone(),source:Version{modified:"123".into(),size,hash},policy_revision:1,key_version:1,renderer_version:1,max_edge:256,self_hosted:true}}
fn hashid(s:&str)->String{hash(s.as_bytes())}
struct Index(Mutex<CurrentPreview>);
impl Index{fn new(c:CurrentPreview)->Self{Self(Mutex::new(c))}fn change(&self,c:CurrentPreview){*self.0.lock().unwrap()=c}fn get(&self)->CurrentPreview{self.0.lock().unwrap().clone()}}
impl AuthorizedPreviewIndex for Index{fn current(&self,p:&ProfileBinding,path:&str)->Option<CurrentPreview>{let c=self.get();if &c.profile==p&&c.relative_path==path{Some(c)}else{None}}}
struct SourceFile(PathBuf);
impl HydratedSource for SourceFile{fn open_complete_local(&self,_:&PreviewTicket)->Result<Box<dyn Read>>{Ok(Box::new(File::open(&self.0)?))}}
struct NoLocal;impl HydratedSource for NoLocal{}
fn pixels(seed:u8)->Vec<u8>{let im=image::RgbaImage::from_fn(300,180,|x,y|image::Rgba([((x*7+y*11) as u8).wrapping_add(seed),((x+y*13)as u8)^seed,(x^y)as u8,if x%5==0{0}else{200}]));let mut output=Cursor::new(vec![]);image::DynamicImage::ImageRgba8(im).write_to(&mut output,image::ImageFormat::Png).unwrap();output.into_inner()}
struct Renderer{expected:String,mutate:bool,wrong_mime:bool}
impl TrustedRenderer for Renderer{
 fn render_private(&self,path:&Path,edge:u32)->Result<RenderedBytes>{
  ensure!(path.extension().and_then(|s|s.to_str())==Some("png"),"unsupported synthetic renderer format");
  let path_name=path.file_name().and_then(|s|s.to_str()).unwrap_or("");ensure!(path_name.starts_with("preview-input-"),"renderer requires verified private copy");let raw=fs::read(path)?;ensure!(hash(&raw)==self.expected,"wrong verified source");
  let image=image::load_from_memory_with_format(&raw,image::ImageFormat::Png)?.thumbnail(edge,edge);let mut out=Cursor::new(vec![]);image.write_to(&mut out,image::ImageFormat::Png)?;
  if self.mutate{fs::OpenOptions::new().append(true).open(path)?.write_all(b"synthetic source change")?;}
  Ok(RenderedBytes{bytes:out.into_inner(),mime:if self.wrong_mime{"image/jpeg".into()}else{"image/png".into()}})
 }
}
fn fixture(r:&Path,label:&str,seed:u8)->(CurrentPreview,SourceFile,Renderer){let bytes=pixels(seed);let path=r.join(format!("{label}.png"));fs::write(&path,&bytes).unwrap();let hash=hash(&bytes);let c=context("file",hash.clone(),bytes.len() as u64,"device-a","folder/file.png");(c,SourceFile(path),Renderer{expected:hash,mutate:false,wrong_mime:false})}
#[test]fn preview_pack_worker(){
 let Some(p)=std::env::var_os("CS_FORMAL_PREVIEW_ROOT")else{return};let r=PathBuf::from(p).canonicalize().unwrap();assert_eq!(r.parent(),Some(std::env::temp_dir().canonicalize().unwrap().as_path()));assert!(r.file_name().and_then(|x|x.to_str()).is_some_and(|x|x.starts_with("dot-cs-formal-preview-")));
 let grant=grant(&r);let s=LocalManagedRepository::open(&grant.path,bind(),&rid(),&grant).unwrap();
 let meta:(String,u64,String,u32,u32)=serde_json::from_slice(&fs::read(r.join("reader.json")).unwrap()).unwrap();
 let mut c=context("file",meta.0,meta.1,"device-b","renamed/file.png");c.source.modified="987".into();let i=Index::new(c.clone());let t=capture(&i,&c.profile,&c.relative_path).unwrap();
 let p=read_preview(&s,&i,&t,1,&keys()).unwrap();assert_eq!(hash(&p.bytes),meta.2);assert_eq!((p.width,p.height),(meta.3,meta.4));println!("FORMAL_PREVIEW_NO_SOURCE_PASS");
}
#[test]fn preview_pack_real_render_and_cross_device_revision(){
 let r=root("render");let grant=grant(&r);let store=LocalManagedRepository::initialize(&grant.path,bind(),&rid(),&grant).unwrap();let key=keys();let(c,src,renderer)=fixture(&r,"first",23);let i=Index::new(c.clone());let t=capture(&i,&c.profile,&c.relative_path).unwrap();let stage=r.join("stage");
 assert!(render_verified(&i,&t,&NoLocal,&renderer,4*1024*1024,&stage).is_err());assert!(render_verified(&i,&t,&src,&renderer,1,&stage).is_err());
 let bad=Renderer{expected:renderer.expected.clone(),mutate:true,wrong_mime:false};assert!(render_verified(&i,&t,&src,&bad,4*1024*1024,&stage).is_err());
 let bad=Renderer{expected:renderer.expected.clone(),mutate:false,wrong_mime:true};assert!(render_verified(&i,&t,&src,&bad,4*1024*1024,&stage).is_err());
 let mut unsupported=c.clone();unsupported.relative_path="folder/file.unknown".into();i.change(unsupported.clone());let u=capture(&i,&unsupported.profile,&unsupported.relative_path).unwrap();assert!(render_verified(&i,&u,&src,&renderer,4*1024*1024,&stage).is_err());i.change(c.clone());
 let artifact=render_verified(&i,&t,&src,&renderer,4*1024*1024,&stage).unwrap();let p=artifact.preview();assert!(p.width<=256&&p.height<=256);assert_eq!(store.latest_pack().unwrap(),0);
 let m=publish_preview(&store,&i,&t,&artifact,0,&key,&stage).unwrap();assert!(m.still_current);
 let entry=m.manifest.entries.get(&format!("preview:{}",c.logical_id)).unwrap();assert!(entry.identity.encrypted);let raw=store.read_range(m.manifest.packs.get(&entry.pack_id).unwrap(),entry.offset,entry.stored_len).unwrap();assert!(!raw.windows(8).any(|x|x==&p.bytes[..8]));
 fs::write(r.join("reader.json"),serde_json::to_vec(&(c.source.hash.clone(),c.source.size,hash(&p.bytes),p.width,p.height)).unwrap()).unwrap();
 let child=Command::new(std::env::current_exe().unwrap()).args(["--exact","preview_pack_worker","--nocapture"]).env("CS_FORMAL_PREVIEW_ROOT",&r).output().unwrap();assert!(child.status.success(),"{}",String::from_utf8_lossy(&child.stderr));assert!(String::from_utf8_lossy(&child.stdout).contains("FORMAL_PREVIEW_NO_SOURCE_PASS"));
 let old=source_identity(&t).unwrap();let mut renamed=c.clone();renamed.relative_path="renamed/file.png".into();renamed.source.modified="789".into();i.change(renamed.clone());let nt=capture(&i,&renamed.profile,&renamed.relative_path).unwrap();assert_eq!(source_identity(&nt).unwrap(),old);assert_eq!(read_preview(&store,&i,&nt,1,&key).unwrap().bytes,p.bytes);
 let(mut changed,src2,renderer2)=fixture(&r,"changed",47);changed.relative_path=renamed.relative_path.clone();i.change(changed.clone());let changed_t=capture(&i,&changed.profile,&changed.relative_path).unwrap();assert!(read_preview(&store,&i,&changed_t,1,&key).is_err());
 let artifact2=render_verified(&i,&changed_t,&src2,&renderer2,4*1024*1024,&stage).unwrap();assert!(publish_preview(&store,&i,&changed_t,&artifact2,1,&key,&stage).unwrap().still_current);
 assert_eq!(read_preview(&store,&i,&changed_t,2,&key).unwrap().bytes,artifact2.preview().bytes);
 let wrong=KeySuite::new("different synthetic master",&PublicParameters{scheme:1,salt:[42;32],key_version:1},&bind()).unwrap();assert!(read_preview(&store,&i,&changed_t,2,&wrong).is_err());
 grant.enabled.set(false);assert!(read_preview(&store,&i,&changed_t,2,&key).is_err());println!("FORMAL_PREVIEW_REAL root={}",r.display());
}
struct ChangeAtCommit<'a,S>{inner:&'a S,index:&'a Index}
impl<S:PackStore> PackStore for ChangeAtCommit<'_,S>{
 fn verified_range_and_conditional_commit(&self)->bool{self.inner.verified_range_and_conditional_commit()}fn permits(&self,b:&str,d:&str)->bool{self.inner.permits(b,d)}fn permits_binding(&self,b:&str)->bool{self.inner.permits_binding(b)}fn may_rebuild_index(&self,c:&PackClass)->bool{self.inner.may_rebuild_index(c)}
 fn create_immutable(&self,p:&PackInfo,s:&Path)->Result<()>{self.inner.create_immutable(p,s)}fn read_range(&self,p:&PackInfo,o:u64,n:u64)->Result<Vec<u8>>{self.inner.read_range(p,o,n)}
 fn read_manifest(&self,g:u64)->Result<Vec<u8>>{self.inner.read_manifest(g)}
 fn publish_manifest(&self,g:u64,bytes:&[u8])->Result<()>{let mut c=self.index.get();c.content_version=hashid("changed inside commit");c.source.hash=c.content_version.clone();self.index.change(c);self.inner.publish_manifest(g,bytes)}
}
#[test]fn preview_pack_source_changes_at_final_commit(){
 let r=root("commit-race");let grant=grant(&r);let store=LocalManagedRepository::initialize(&grant.path,bind(),&rid(),&grant).unwrap();let(c,src,renderer)=fixture(&r,"source",99);let i=Index::new(c.clone());let t=capture(&i,&c.profile,&c.relative_path).unwrap();let stage=r.join("stage");let key=keys();
 let artifact=render_verified(&i,&t,&src,&renderer,4*1024*1024,&stage).unwrap();let wrapped=ChangeAtCommit{inner:&store,index:&i};let result=publish_preview(&wrapped,&i,&t,&artifact,0,&key,&stage).unwrap();assert!(!result.still_current);
 let current=i.get();let now=capture(&i,&current.profile,&current.relative_path).unwrap();assert!(read_preview(&store,&i,&now,1,&key).is_err());println!("FORMAL_PREVIEW_RACE root={}",r.display());
}

struct MultiIndex(std::sync::Mutex<std::collections::BTreeMap<String,CurrentPreview>>);
impl MultiIndex{fn new(values:Vec<CurrentPreview>)->Self{Self(std::sync::Mutex::new(values.into_iter().map(|c|(c.relative_path.clone(),c)).collect()))}fn change_one(&self,path:&str){let mut all=self.0.lock().unwrap();let c=all.get_mut(path).unwrap();c.source.hash=hashid("changed source for selected item");c.content_version=c.source.hash.clone();}}
impl AuthorizedPreviewIndex for MultiIndex{fn current(&self,p:&ProfileBinding,path:&str)->Option<CurrentPreview>{self.0.lock().unwrap().get(path).filter(|c|&c.profile==p).cloned()}}
struct MultiChange<'a,S>{inner:&'a S,index:&'a MultiIndex,path:&'a str}
impl<S:PackStore> PackStore for MultiChange<'_,S>{
 fn verified_range_and_conditional_commit(&self)->bool{self.inner.verified_range_and_conditional_commit()}fn permits(&self,b:&str,d:&str)->bool{self.inner.permits(b,d)}fn permits_binding(&self,b:&str)->bool{self.inner.permits_binding(b)}fn may_rebuild_index(&self,c:&PackClass)->bool{self.inner.may_rebuild_index(c)}
 fn create_immutable(&self,p:&PackInfo,s:&Path)->Result<()>{self.inner.create_immutable(p,s)}fn read_range(&self,p:&PackInfo,o:u64,n:u64)->Result<Vec<u8>>{self.inner.read_range(p,o,n)}
 fn read_manifest(&self,g:u64)->Result<Vec<u8>>{self.inner.read_manifest(g)}
 fn publish_manifest(&self,g:u64,b:&[u8])->Result<()>{self.index.change_one(self.path);self.inner.publish_manifest(g,b)}
}
#[test]fn preview_batch_directory_grouping_and_per_source_commit_current(){
 let r=root("batch");let grant=grant(&r);let store=LocalManagedRepository::initialize(&grant.path,bind(),&rid(),&grant).unwrap();let key=keys();let stage=r.join("stage");
 let mut fixtures=Vec::new();for j in 0..10{let label=format!("item-{j}");let bytes=pixels((j*17)as u8);let path=r.join(format!("{label}.png"));fs::write(&path,&bytes).unwrap();let source=hash(&bytes);
  let dir=if j<6{"folder-a"}else{"folder-b"};let mut c=context(&label,source.clone(),bytes.len() as u64,"device-a",&format!("{dir}/{label}.png"));c.directory_id=hashid(dir);
  fixtures.push((c,SourceFile(path),Renderer{expected:source,mutate:false,wrong_mime:false}));}
 let idx=MultiIndex::new(fixtures.iter().map(|x|x.0.clone()).collect());let tickets:Vec<_>=fixtures.iter().map(|x|capture(&idx,&x.0.profile,&x.0.relative_path).unwrap()).collect();
 let rendered:Vec<_>=tickets.iter().zip(&fixtures).map(|(t,x)|render_verified(&idx,t,&x.1,&x.2,4*1024*1024,&stage).unwrap()).collect();
 let dup=[BatchItem{ticket:&tickets[0],rendered:&rendered[0]},BatchItem{ticket:&tickets[0],rendered:&rendered[0]}];assert!(publish_preview_batch(&store,&idx,&dup,0,&key,&stage).is_err());assert_eq!(store.latest_pack().unwrap(),0);
 let items:Vec<_>=tickets.iter().zip(&rendered).map(|(t,p)|BatchItem{ticket:t,rendered:p}).collect();let wrapper=MultiChange{inner:&store,index:&idx,path:&fixtures[0].0.relative_path};
 let result=publish_preview_batch(&wrapper,&idx,&items,0,&key,&stage).unwrap();assert_eq!(result.manifest.entries.len(),10);assert_eq!(result.current.values().filter(|v|**v).count(),9);assert_eq!(store.latest_pack().unwrap(),1);
 let mut by_dir=std::collections::BTreeMap::<String,std::collections::BTreeSet<String>>::new();for e in result.manifest.entries.values(){by_dir.entry(e.identity.directory_id.clone()).or_default().insert(e.pack_id.clone());let p=result.manifest.packs.get(&e.pack_id).unwrap();assert_eq!(p.class.directory_id.as_deref(),Some(e.identity.directory_id.as_str()));assert!(p.len<=cloudsync_mib());}
 assert_eq!(by_dir.len(),2);let unique=result.manifest.packs.len();assert!(unique<10);
 for j in 1..10{assert_eq!(read_preview(&store,&idx,&tickets[j],1,&key).unwrap().bytes,rendered[j].preview().bytes);}
 let c=idx.current(&fixtures[0].0.profile,&fixtures[0].0.relative_path).unwrap();let current=capture(&idx,&c.profile,&c.relative_path).unwrap();assert!(read_preview(&store,&idx,&current,1,&key).is_err());
 println!("PREVIEW_BATCH_REAL count=10 packs={unique} directory_groups={} root={}",by_dir.len(),r.display());
}
fn cloudsync_mib()->u64{1024*1024}

struct Counter<'a,S>{inner:&'a S,manifests:Cell<u64>,calls:Cell<u64>,bytes:Cell<u64>}
impl<S:PackStore> PackStore for Counter<'_,S>{
 fn permits(&self,b:&str,d:&str)->bool{self.inner.permits(b,d)}fn permits_binding(&self,b:&str)->bool{self.inner.permits_binding(b)}fn may_rebuild_index(&self,c:&PackClass)->bool{self.inner.may_rebuild_index(c)}
 fn create_immutable(&self,_:&PackInfo,_:&Path)->Result<()>{anyhow::bail!("read only")}fn publish_manifest(&self,_:u64,_:&[u8])->Result<()>{anyhow::bail!("read only")}
 fn read_range(&self,p:&PackInfo,o:u64,n:u64)->Result<Vec<u8>>{self.calls.set(self.calls.get()+1);self.bytes.set(self.bytes.get()+n);self.inner.read_range(p,o,n)}
 fn read_manifest(&self,g:u64)->Result<Vec<u8>>{self.manifests.set(self.manifests.get()+1);self.inner.read_manifest(g)}
}
impl<S> Counter<'_,S>{fn counts(&self)->(u64,u64,u64){(self.manifests.get(),self.calls.get(),self.bytes.get())}fn reset(&self){self.manifests.set(0);self.calls.set(0);self.bytes.set(0);}}
#[test]fn preview_viewport_range_coalescing_exact_requests(){
 let r=root("viewport");let grant=grant(&r);let store=LocalManagedRepository::initialize(&grant.path,bind(),&rid(),&grant).unwrap();let key=keys();let stage=r.join("stage");
 let mut fixtures=Vec::new();for j in 0..10{let label=format!("viewport-{j}");let bytes=pixels((j*19)as u8);let path=r.join(format!("{label}.png"));fs::write(&path,&bytes).unwrap();let source=hash(&bytes);
  let dir=if j<6{"dir-a"}else{"dir-b"};let mut c=context(&label,source.clone(),bytes.len() as u64,"device-a",&format!("{dir}/{label}.png"));c.directory_id=hashid(dir);
  fixtures.push((c,SourceFile(path),Renderer{expected:source,mutate:false,wrong_mime:false}));}
 let idx=MultiIndex::new(fixtures.iter().map(|x|x.0.clone()).collect());let tickets:Vec<_>=fixtures.iter().map(|x|capture(&idx,&x.0.profile,&x.0.relative_path).unwrap()).collect();
 let rendered:Vec<_>=tickets.iter().zip(&fixtures).map(|(t,x)|render_verified(&idx,t,&x.1,&x.2,4*1024*1024,&stage).unwrap()).collect();
 let items:Vec<_>=tickets.iter().zip(&rendered).map(|(t,p)|BatchItem{ticket:t,rendered:p}).collect();let m=publish_preview_batch(&store,&idx,&items,0,&key,&stage).unwrap().manifest;
 let counter=Counter{inner:&store,manifests:Cell::new(0),calls:Cell::new(0),bytes:Cell::new(0)};for t in &tickets{read_preview(&counter,&idx,t,1,&key).unwrap();}let baseline=counter.counts();assert_eq!(baseline.0,10);assert_eq!(baseline.1,10);counter.reset();
 let all:Vec<_>=tickets.iter().collect();let read=read_preview_batch(&counter,&idx,&all,1,&key).unwrap();let grouped=counter.counts();assert_eq!(grouped.0,1);assert_eq!(grouped.1,2);assert_eq!(grouped.2,baseline.2);
 for(j,x)in fixtures.iter().enumerate(){assert_eq!(read.get(&x.0.logical_id).unwrap().bytes,rendered[j].preview().bytes);}
 counter.reset();let chosen=[0,2,4,6,8];let subset:Vec<_>=chosen.iter().map(|j|&tickets[*j]).collect();let read=read_preview_batch(&counter,&idx,&subset,1,&key).unwrap();assert_eq!(read.len(),5);let partial=counter.counts();
 let wanted: u64=chosen.iter().map(|j|m.entries.get(&format!("preview:{}",fixtures[*j].0.logical_id)).unwrap().stored_len).sum();
 assert_eq!(partial,(1,5,wanted));counter.reset();idx.change_one(&fixtures[0].0.relative_path);assert!(read_preview_batch(&counter,&idx,&all,1,&key).is_err());assert_eq!(counter.counts(),(0,0,0));
 println!("PREVIEW_VIEWPORT_REAL baseline={baseline:?} grouped={grouped:?} partial={partial:?} root={}",r.display());
}

struct RevokeAt<'a,S>{inner:&'a S,grant:&'a Grant,commit:bool}
impl<S:PackStore> PackStore for RevokeAt<'_,S>{
 fn verified_range_and_conditional_commit(&self)->bool{self.inner.verified_range_and_conditional_commit()}fn permits(&self,b:&str,d:&str)->bool{self.inner.permits(b,d)}fn permits_binding(&self,b:&str)->bool{self.inner.permits_binding(b)}fn may_rebuild_index(&self,c:&PackClass)->bool{self.inner.may_rebuild_index(c)}
 fn create_immutable(&self,p:&PackInfo,s:&Path)->Result<()>{self.inner.create_immutable(p,s)}fn read_range(&self,p:&PackInfo,o:u64,n:u64)->Result<Vec<u8>>{let out=self.inner.read_range(p,o,n)?;if !self.commit{self.grant.enabled.set(false);}Ok(out)}
 fn read_manifest(&self,g:u64)->Result<Vec<u8>>{self.inner.read_manifest(g)}
 fn publish_manifest(&self,g:u64,b:&[u8])->Result<()>{self.inner.publish_manifest(g,b)?;if self.commit{self.grant.enabled.set(false);}Ok(())}
}
#[test]fn preview_final_backend_authority_rechecked(){
 let r=root("revoke");let grant=grant(&r);let store=LocalManagedRepository::initialize(&grant.path,bind(),&rid(),&grant).unwrap();let(c,src,renderer)=fixture(&r,"source",111);let i=Index::new(c.clone());let t=capture(&i,&c.profile,&c.relative_path).unwrap();let stage=r.join("stage");let key=keys();
 let a=render_verified(&i,&t,&src,&renderer,4*1024*1024,&stage).unwrap();let wrapper=RevokeAt{inner:&store,grant:&grant,commit:true};let p=publish_preview(&wrapper,&i,&t,&a,0,&key,&stage).unwrap();assert!(!p.still_current);
 grant.enabled.set(true);assert_eq!(read_preview(&store,&i,&t,1,&key).unwrap().bytes,a.preview().bytes);let wrapper=RevokeAt{inner:&store,grant:&grant,commit:false};
 assert!(read_preview(&wrapper,&i,&t,1,&key).is_err());grant.enabled.set(true);assert!(read_preview_batch(&wrapper,&i,&[&t],1,&key).is_err());println!("PREVIEW_FINAL_AUTH_REAL root={}",r.display());
}

use cloudsync::immutable_pack;
struct CountingCodec{inner:KeySuite,opens:Cell<u64>}
impl immutable_pack::RecordCodec for CountingCodec{
 fn seal(&self,i:&immutable_pack::Identity,b:&[u8])->Result<Vec<u8>>{immutable_pack::RecordCodec::seal(&self.inner,i,b)}
 fn open(&self,i:&immutable_pack::Identity,b:&[u8])->Result<Vec<u8>>{immutable_pack::RecordCodec::open(&self.inner,i,b)}
 fn authenticated(&self,d:immutable_pack::Domain,v:u32)->bool{immutable_pack::RecordCodec::authenticated(&self.inner,d,v)}
 fn seal_footer(&self,c:&PackClass,b:&[u8])->Result<Vec<u8>>{immutable_pack::RecordCodec::seal_footer(&self.inner,c,b)}
 fn open_footer(&self,c:&PackClass,b:&[u8])->Result<Vec<u8>>{immutable_pack::RecordCodec::open_footer(&self.inner,c,b)}
 fn authenticated_index(&self,c:&PackClass)->bool{immutable_pack::RecordCodec::authenticated_index(&self.inner,c)}
 fn authenticated_manifest(&self)->bool{immutable_pack::RecordCodec::authenticated_manifest(&self.inner)}
 fn seal_manifest(&self,m:&immutable_pack::Manifest)->Result<Vec<u8>>{immutable_pack::RecordCodec::seal_manifest(&self.inner,m)}
 fn open_manifest(&self,b:&[u8],g:u64)->Result<immutable_pack::Manifest>{self.opens.set(self.opens.get()+1);immutable_pack::RecordCodec::open_manifest(&self.inner,b,g)}
}
#[test]fn preview_typed_manifest_single_verified_decode(){
 let r=root("typed-view");let grant=grant(&r);let store=LocalManagedRepository::initialize(&grant.path,bind(),&rid(),&grant).unwrap();let codec=CountingCodec{inner:keys(),opens:Cell::new(0)};let stage=r.join("stage");
 let mut fixtures=Vec::new();for j in 0..10{let label=format!("typed-{j}");let bytes=pixels((j*23)as u8);let path=r.join(format!("{label}.png"));fs::write(&path,&bytes).unwrap();let source=hash(&bytes);let dir=if j<6{"folder-a"}else{"folder-b"};
  let mut c=context(&label,source.clone(),bytes.len() as u64,"device-a",&format!("{dir}/{label}.png"));c.directory_id=hashid(dir);fixtures.push((c,SourceFile(path),Renderer{expected:source,mutate:false,wrong_mime:false}));}
 let idx=MultiIndex::new(fixtures.iter().map(|x|x.0.clone()).collect());let tickets:Vec<_>=fixtures.iter().map(|x|capture(&idx,&x.0.profile,&x.0.relative_path).unwrap()).collect();
 let rendered:Vec<_>=tickets.iter().zip(&fixtures).map(|(t,x)|render_verified(&idx,t,&x.1,&x.2,4*1024*1024,&stage).unwrap()).collect();let items:Vec<_>=tickets.iter().zip(&rendered).map(|(t,p)|BatchItem{ticket:t,rendered:p}).collect();
 publish_preview_batch(&store,&idx,&items,0,&codec,&stage).unwrap();codec.opens.set(0);
 let counter=Counter{inner:&store,manifests:Cell::new(0),calls:Cell::new(0),bytes:Cell::new(0)};
 let begun=std::time::Instant::now();for t in &tickets{read_preview(&counter,&idx,t,1,&codec).unwrap();}let single_ms=begun.elapsed().as_millis();let single=counter.counts();assert_eq!(codec.opens.get(),10);assert_eq!(single.0,10);
 codec.opens.set(0);counter.reset();let all:Vec<_>=tickets.iter().collect();let begun=std::time::Instant::now();let result=read_preview_batch(&counter,&idx,&all,1,&codec).unwrap();let batch_ms=begun.elapsed().as_millis();let batch=counter.counts();
 assert_eq!(codec.opens.get(),1);assert_eq!(batch,(1,2,single.2));for(j,x)in fixtures.iter().enumerate(){assert_eq!(result.get(&x.0.logical_id).unwrap().bytes,rendered[j].preview().bytes);}
 // A previously verified snapshot must not become a permit after root revocation.
 grant.enabled.set(false);counter.reset();assert!(read_preview_batch(&counter,&idx,&all,1,&codec).is_err());assert_eq!(counter.counts(),(0,0,0));
 println!("TYPED_PREVIEW_REAL single={single:?} opens=10 elapsed={single_ms}ms batch={batch:?} opens=1 elapsed={batch_ms}ms root={}",r.display());
}
