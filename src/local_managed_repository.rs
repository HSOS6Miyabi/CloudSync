//! Independent explicit local managed repository candidate. No discovery or legacy
//! adoption, no production registration, no garbage collection. Requires exclusive
//! control of the directory by the configured account; not a sandbox against
//! another process running under that account.
use anyhow::{ensure,Context,Result};
use std::{fs::{self,File},io::{Read,Seek,SeekFrom,Write},path::{Path,PathBuf}};
use serde::{Serialize,Deserialize};
use crate::{allow_roots::Binding,immutable_pack::{PackStore,PackInfo,PackClass},logical_object::ObjectRef,streaming_object::StreamingObjectStore,model::valid_path};
const MANIFEST_MAX:usize=16*1024*1024+65536;
const PACK_MAX:u64=32*1024*1024;
const RANGE_MAX:u64=9*1024*1024;
const CHILDREN:[&str;5]=["logical","packs","pack-generations","catalog-generations","proposals"];
pub trait Authority{
 fn root(&self,_binding:&Binding,_repo_id:&str,_path:&Path)->bool{false}
 // Must be separately established for the exact local filesystem root; a
 // network or unverified provider must not infer this from ordinary file I/O.
 fn local_atomic(&self,_path:&Path)->bool{false}
 fn create_repository_root(&self,path:&Path)->Result<()>{fs::create_dir(path)?;Ok(())}
 fn object(&self,_binding:&Binding,_logical_id:&str,_logical_path:&str)->bool{false}
 // Pack manifests may describe the entire root: root-wide grant is mandatory.
 fn all_packs(&self,_binding:&Binding)->bool{false}

 // Root-wide directory catalog authority; history is separate from current path.
 fn catalog(&self,_binding:&Binding)->bool{false}
 fn history(&self,_binding:&Binding,_logical_id:&str,_logical_path:&str)->bool{false}
 fn directory(&self,_binding:&Binding,_directory_id:&str,_logical_path:&str)->bool{false}
}
#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
struct Marker{format:u32,binding:Binding,repo_id:String}
fn opaque(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn ordinary(p:&Path,dir:bool)->Result<fs::Metadata>{let m=fs::symlink_metadata(p)?;ensure!((if dir{m.is_dir()}else{m.is_file()})&&!m.file_type().is_symlink(),"unexpected file type");#[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"reparse point");}Ok(m)}
#[cfg(windows)]
fn id(p:&Path)->Result<String>{
 use std::os::windows::{fs::OpenOptionsExt,io::AsRawHandle};use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle,BY_HANDLE_FILE_INFORMATION,FILE_FLAG_BACKUP_SEMANTICS,FILE_FLAG_OPEN_REPARSE_POINT};
 let f=fs::OpenOptions::new().read(true).custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).open(p)?;
 let mut info:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
 if unsafe{GetFileInformationByHandle(f.as_raw_handle() as _,&mut info)}==0{return Err(std::io::Error::last_os_error().into())}
 ensure!(info.dwFileAttributes&0x400==0,"reparse point");
 Ok(format!("{:x}:{:x}:{:x}",info.dwVolumeSerialNumber,info.nFileIndexHigh,info.nFileIndexLow))
}
#[cfg(unix)]fn id(p:&Path)->Result<String>{use std::os::unix::fs::MetadataExt;let m=fs::symlink_metadata(p)?;ensure!(!m.file_type().is_symlink(),"symlink");Ok(format!("{}:{}",m.dev(),m.ino()))}
#[cfg(not(any(unix,windows)))]fn id(_:&Path)->Result<String>{anyhow::bail!("file identity unavailable")}
fn read_bytes(p:&Path,cap:usize)->Result<Vec<u8>>{let m=ordinary(p,false)?;ensure!(m.len()<=cap as u64,"metadata limit");let mut b=Vec::new();File::open(p)?.take(cap as u64+1).read_to_end(&mut b)?;ensure!(b.len()<=cap,"metadata limit");Ok(b)}
fn sync_parent(p:&Path)->Result<()>{#[cfg(unix)]{File::open(p)?.sync_all()?}#[cfg(not(unix))]let _=p;Ok(())}
fn digest_copy(source:&Path,cap:u64,to:&mut dyn Write)->Result<(String,u64)>{
 let meta=ordinary(source,false)?;ensure!(meta.len()<=cap,"object size");let before=id(source)?;let mut f=File::open(source)?;
 let(mut h,mut n,mut buf)=(blake3::Hasher::new(),0u64,[0;65536]);loop{let k=f.read(&mut buf)?;if k==0{break}n=n.checked_add(k as u64).context("size overflow")?;ensure!(n<=cap,"object size");to.write_all(&buf[..k])?;h.update(&buf[..k]);}
 ensure!(id(source)?==before&&n==meta.len(),"source changed");Ok((h.finalize().to_hex().to_string(),n))
}
fn create_verified(dst:&Path,source:&Path,hash:&str,size:u64,cap:u64,guard:impl Fn()->Result<()>)->Result<()>{
 ensure!(opaque(hash)&&size<=cap,"invalid immutable reference");guard()?;let parent=dst.parent().context("parent")?;
 let mut stage=tempfile::Builder::new().prefix(".staging-").tempfile_in(parent)?;
 ensure!(digest_copy(source,size,&mut stage)?==(hash.to_owned(),size),"source integrity");stage.as_file().sync_all()?;
 ensure!(digest_copy(stage.path(),size,&mut std::io::sink())?==(hash.to_owned(),size),"stage integrity");guard()?;
 match fs::hard_link(stage.path(),dst){Ok(())=>{},Err(e)if e.kind()==std::io::ErrorKind::AlreadyExists=>{},Err(e)=>return Err(e.into())}
 guard()?;ensure!(digest_copy(dst,size,&mut std::io::sink())?==(hash.to_owned(),size),"immutable collision");sync_parent(parent)
}
fn gen(dir:&Path,n:u64)->PathBuf{dir.join(format!("generation-{n:020}"))}
fn latest(dir:&Path)->Result<u64>{let(mut max,mut count)=(0,0u64);for e in fs::read_dir(dir)?{let e=e?;let name=e.file_name();let s=name.to_str().context("invalid generation entry")?;
 if s.starts_with(".staging-"){ordinary(&e.path(),false)?;continue}
 let n=s.strip_prefix("generation-").context("unexpected generation entry")?;ensure!(n.len()==20&&n.bytes().all(|b|b.is_ascii_digit()),"invalid generation name");
 let n=n.parse::<u64>()?;ensure!(n>0,"zero generation");ordinary(&e.path(),false)?;max=max.max(n);count+=1;}ensure!(max==count,"generation gap");Ok(max)}
fn publish(dir:&Path,expected:u64,sealed:&[u8],cap:usize,guard:impl Fn()->Result<()>)->Result<()>{
 ensure!(!sealed.is_empty()&&sealed.len()<=cap,"metadata size");guard()?;ensure!(latest(dir)?==expected,"generation conflict");
 let mut stage=tempfile::Builder::new().prefix(".staging-").tempfile_in(dir)?;stage.write_all(sealed)?;stage.as_file().sync_all()?;guard()?;
 fs::hard_link(stage.path(),gen(dir,expected.checked_add(1).context("generation overflow")?))?;sync_parent(dir)
}
pub struct LocalManagedRepository<'a,A:Authority>{root:PathBuf,identity:String,marker:Marker,dirs:[String;5],authority:&'a A}
impl<'a,A:Authority> LocalManagedRepository<'a,A>{
 pub fn initialize(path:&Path,binding:Binding,repo_id:&str,authority:&'a A)->Result<Self>{
  ensure!(opaque(repo_id),"invalid repository ID");let parent=path.parent().context("parent")?;ordinary(parent,true)?;let leaf=path.file_name().context("repository name")?;
  let path=parent.canonicalize()?.join(leaf);ensure!(authority.root(&binding,repo_id,&path)&&authority.local_atomic(&path),"repository not authorized or filesystem capability unverified");
  authority.create_repository_root(&path)?; for child in CHILDREN{fs::create_dir(path.join(child))?;}
  let marker=Marker{format:1,binding:binding.clone(),repo_id:repo_id.to_owned()};let bytes=serde_json::to_vec(&marker)?;
  let mut f=fs::OpenOptions::new().write(true).create_new(true).open(path.join("repository.json"))?;f.write_all(&bytes)?;f.sync_all()?;drop(f);
  sync_parent(&path)?;Self::open(&path,binding,repo_id,authority)
 }
 pub fn open(path:&Path,binding:Binding,repo_id:&str,authority:&'a A)->Result<Self>{
  ensure!(opaque(repo_id),"invalid repository ID");ordinary(path,true)?;let root=path.canonicalize()?;
  ensure!(authority.root(&binding,repo_id,&root)&&authority.local_atomic(&root),"repository not authorized or filesystem capability unverified");let marker:Marker=serde_json::from_slice(&read_bytes(&root.join("repository.json"),8192)?)?;
  ensure!(marker==(Marker{format:1,binding,repo_id:repo_id.to_owned()}),"repository identity mismatch");
  let identity=id(&root)?;let mut dirs=[String::new(),String::new(),String::new(),String::new(),String::new()];for (i,c) in CHILDREN.iter().enumerate(){let p=root.join(c);ordinary(&p,true)?;dirs[i]=id(&p)?;}
  let repo=Self{root,identity,marker,dirs,authority};repo.check()?;Ok(repo)
 }
 fn check(&self)->Result<()>{
  ensure!(self.authority.root(&self.marker.binding,&self.marker.repo_id,&self.root)&&self.authority.local_atomic(&self.root),"repository authorization or capability revoked");
  ordinary(&self.root,true)?;ensure!(self.root.canonicalize()?==self.root&&id(&self.root)?==self.identity,"repository path or identity changed");
  let marker:Marker=serde_json::from_slice(&read_bytes(&self.root.join("repository.json"),8192)?)?;ensure!(marker==self.marker,"repository marker changed");
  for (i,c) in CHILDREN.iter().enumerate(){let p=self.root.join(c);ordinary(&p,true)?;ensure!(id(&p)?==self.dirs[i],"repository child changed");}Ok(())
 }
 pub fn logical<'r>(&'r self,logical_id:&str,path:&str,create:bool,max_object:u64)->Result<LocalLogical<'r,'a,A>>{
  self.logical_access(logical_id,logical_id,path,path,create,max_object,false)
 }
 fn logical_access<'r>(&'r self,logical_id:&str,storage_id:&str,path:&str,auth_path:&str,create:bool,max_object:u64,historical:bool)->Result<LocalLogical<'r,'a,A>>{
  self.check()?;ensure!(opaque(logical_id)&&opaque(storage_id)&&valid_path(path)&&valid_path(auth_path)&&max_object>0&&(if historical{!create&&self.authority.history(&self.marker.binding,logical_id,auth_path)}else{self.authority.object(&self.marker.binding,logical_id,auth_path)}),"logical object not authorized");
  let root=self.root.join("logical").join(storage_id);
  if create{match fs::create_dir(&root){Ok(())=>{fs::create_dir(root.join("objects"))?;fs::create_dir(root.join("generations"))?;sync_parent(&root)?},Err(e)if e.kind()==std::io::ErrorKind::AlreadyExists=>{},Err(e)=>return Err(e.into())}}
  ordinary(&root,true)?;let di=[root.clone(),root.join("objects"),root.join("generations")];let mut ids=[String::new(),String::new(),String::new()];for (i,p) in di.iter().enumerate(){ordinary(p,true)?;ids[i]=id(p)?;}
  let s=LocalLogical{repo:self,logical_id:logical_id.to_owned(),path:path.to_owned(),auth_path:auth_path.to_owned(),historical,max_object,di,ids};s.check()?;Ok(s)
 }
 pub fn latest_pack(&self)->Result<u64>{self.pack_guard()?;latest(&self.root.join("pack-generations"))}
 fn pack_guard(&self)->Result<()>{self.check()?;ensure!(self.authority.all_packs(&self.marker.binding),"root-wide packs unauthorized");Ok(())}
 fn pack_binding(&self)->Result<String>{crate::repository_key_codec::pack_binding(&self.marker.binding)}
}
pub struct LocalLogical<'r,'a,A:Authority>{repo:&'r LocalManagedRepository<'a,A>,logical_id:String,path:String,auth_path:String,historical:bool,max_object:u64,di:[PathBuf;3],ids:[String;3]}
impl<A:Authority> LocalLogical<'_,'_,A>{
 fn check(&self)->Result<()>{self.repo.check()?;ensure!((if self.historical{self.repo.authority.history(&self.repo.marker.binding,&self.logical_id,&self.auth_path)}else{self.repo.authority.object(&self.repo.marker.binding,&self.logical_id,&self.auth_path)}),"logical authorization revoked");for (i,p) in self.di.iter().enumerate(){ordinary(p,true)?;ensure!(id(p)?==self.ids[i],"logical directory changed");}Ok(())}
 fn ref_path(&self,r:&ObjectRef)->Result<PathBuf>{self.check()?;ensure!(opaque(&r.id)&&r.size<=self.max_object,"invalid object reference");Ok(self.di[1].join(&r.id))}
 pub fn latest_generation(&self)->Result<u64>{self.check()?;latest(&self.di[2])}
}
impl<A:Authority> StreamingObjectStore for LocalLogical<'_,'_,A>{
 fn permits(&self,b:&Binding,p:&str)->bool{b==&self.repo.marker.binding&&p==self.path&&self.check().is_ok()}
 fn conditional_publication(&self)->bool{!self.historical&&self.check().is_ok()}
 fn create_immutable_file(&self,r:&ObjectRef,source:&Path)->Result<()>{ensure!(!self.historical,"historical access is read only");let dst=self.ref_path(r)?;create_verified(&dst,source,&r.id,r.size,self.max_object,||self.check())}
 fn read_immutable(&self,r:&ObjectRef,out:&mut dyn Write)->Result<u64>{let p=self.ref_path(r)?;let(data,n)=digest_copy(&p,r.size,out)?;ensure!(data==r.id&&n==r.size,"immutable integrity");self.check()?;Ok(n)}
 fn read_generation(&self,n:u64,limit:usize)->Result<Vec<u8>>{self.check()?;ensure!(n>0,"invalid generation");read_bytes(&gen(&self.di[2],n),limit.min(MANIFEST_MAX))}
 fn publish_generation(&self,expected:u64,sealed:&[u8])->Result<()>{ensure!(!self.historical,"historical access is read only");publish(&self.di[2],expected,sealed,MANIFEST_MAX,||self.check())}
}
impl<A:Authority> PackStore for LocalManagedRepository<'_,A>{
 fn verified_range_and_conditional_commit(&self)->bool{self.pack_guard().is_ok()}
 fn permits_binding(&self,b:&str)->bool{self.pack_guard().is_ok()&&self.pack_binding().is_ok_and(|v|v==b)}
 fn permits(&self,b:&str,d:&str)->bool{self.permits_binding(b)&&opaque(d)}
 fn may_rebuild_index(&self,c:&PackClass)->bool{c.directory_id.as_ref().is_some_and(|d|self.permits(&c.binding_id,d))}
 fn create_immutable(&self,p:&PackInfo,source:&Path)->Result<()>{ensure!(self.may_rebuild_index(&p.class)&&p.domain==p.class.domain&&opaque(&p.id)&&p.payload_len<=p.len,"pack unauthorized");create_verified(&self.root.join("packs").join(&p.id),source,&p.id,p.len,PACK_MAX,||self.pack_guard())}
 fn read_range(&self,p:&PackInfo,off:u64,len:u64)->Result<Vec<u8>>{
  ensure!(self.may_rebuild_index(&p.class)&&p.domain==p.class.domain&&opaque(&p.id)&&p.len<=PACK_MAX&&len<=RANGE_MAX&&off.checked_add(len).is_some_and(|n|n<=p.len),"invalid pack range");
  let path=self.root.join("packs").join(&p.id);ordinary(&path,false)?;let before=id(&path)?;let mut f=File::open(&path)?;
  ensure!(f.metadata()?.len()==p.len,"pack size changed");f.seek(SeekFrom::Start(off))?;let mut b=vec![0;len as usize];f.read_exact(&mut b)?;ensure!(id(&path)?==before,"pack replaced");self.pack_guard()?;Ok(b)
 }
 fn publish_manifest(&self,expected:u64,sealed:&[u8])->Result<()>{publish(&self.root.join("pack-generations"),expected,sealed,MANIFEST_MAX,||self.pack_guard())}
 fn read_manifest(&self,n:u64)->Result<Vec<u8>>{self.pack_guard()?;ensure!(n>0,"invalid generation");read_bytes(&gen(&self.root.join("pack-generations"),n),MANIFEST_MAX)}
}

 // The catalog uses the same shared master material with a distinct standard
 // scrypt/secretbox purpose, and every envelope is bound to repository+generation.
 use crate::{logical_object::{ManifestCodec,Manifest as LogicalManifest},streaming_object::{PreparedStream,VerifiedObject,Limits,publish_stream,read_committed_stream},repository_key_codec::PublicParameters};
 use wps365_sdk::transform::RcloneCrypt;
 use std::collections::{BTreeMap,BTreeSet};
 const CATALOG_MAX:usize=4*1024*1024;
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
 pub struct Anchor{logical_id:String,proposal_id:String,storage_id:String,origin_path:String,logical_size:u64,logical_digest:String,manifest_digest:String}
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
 pub struct Live{path:String,anchor:Anchor}
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
 pub struct Deleted{last:Live,generation:u64}
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
 pub struct Catalog{version:u32,binding:Binding,repo_id:String,generation:u64,files:BTreeMap<String,Live>,tombstones:BTreeMap<String,Deleted>,#[serde(default,skip_serializing_if="BTreeMap::is_empty")]dirs:BTreeMap<String,Directory>,#[serde(default,skip_serializing_if="BTreeMap::is_empty")]deleted_dirs:BTreeMap<String,DeletedDirectory>}
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
 pub struct Directory{path:String}
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
 pub struct DeletedDirectory{last:Directory,generation:u64}
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
 struct Receipt{version:u32,binding:Binding,repo_id:String,proposal_id:String,expected:u64,candidate:Live}
 #[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
 struct Envelope{version:u32,binding:Binding,repo_id:String,purpose:String,context:String,body:Vec<u8>}
 pub struct CatalogKey{binding:Binding,repo_id:String,key:RcloneCrypt}
 impl CatalogKey{
  pub fn new(master:&str,p:&PublicParameters,binding:&Binding,repo_id:&str)->Result<Self>{
   ensure!(!master.is_empty()&&master.len()<=1024&&p.scheme==1&&p.key_version>0&&p.salt!=[0;32]&&opaque(repo_id),"invalid catalog key parameters");
   let b=crate::repository_key_codec::pack_binding(binding)?;let salt=blake3::Hash::from_bytes(p.salt).to_hex();
   let domain=format!("CloudSync/internal-kdf/v1/salt/{salt}/repository/{b}/local-repository/{repo_id}/key/{}/purpose/manifest/catalog",p.key_version);
   Ok(Self{binding:binding.clone(),repo_id:repo_id.to_owned(),key:RcloneCrypt::new(master,Some(&domain))?})
  }
  fn seal<T:Serialize>(&self,purpose:&str,context:&str,value:&T)->Result<Vec<u8>>{
   let body=serde_json::to_vec(value)?;ensure!(body.len()<=CATALOG_MAX/5,"catalog body exceeds bound");
   let e=Envelope{version:1,binding:self.binding.clone(),repo_id:self.repo_id.clone(),purpose:purpose.to_owned(),context:context.to_owned(),body};
   let encoded=serde_json::to_vec(&e)?;ensure!(encoded.len()<=CATALOG_MAX,"catalog envelope exceeds bound");let mut wire=vec![];self.key.encrypt(&encoded[..],&mut wire)?;ensure!(wire.len()<=CATALOG_MAX+65536,"catalog sealed exceeds bound");Ok(wire)
  }
  fn open<T:serde::de::DeserializeOwned>(&self,purpose:&str,context:&str,wire:&[u8])->Result<T>{
   ensure!(wire.len()<=CATALOG_MAX+65536,"catalog sealed exceeds bound");
   struct Limited(Vec<u8>);impl Write for Limited{fn write(&mut self,b:&[u8])->std::io::Result<usize>{if self.0.len().checked_add(b.len()).is_none_or(|n|n>CATALOG_MAX){return Err(std::io::Error::other("catalog size"))}self.0.extend_from_slice(b);Ok(b.len())}fn flush(&mut self)->std::io::Result<()>{Ok(())}}
   let mut out=Limited(vec![]);self.key.decrypt(wire,&mut out)?;let e:Envelope=serde_json::from_slice(&out.0)?;
   ensure!(e.version==1&&e.binding==self.binding&&e.repo_id==self.repo_id&&e.purpose==purpose&&e.context==context,"wrong catalog domain/context");
   Ok(serde_json::from_slice(&e.body)?)
  }
 }
 fn store_id(logical:&str,proposal:&str)->String{blake3::hash(format!("CS/local-catalog-v1/{logical}/{proposal}").as_bytes()).to_hex().to_string()}
 fn digest_manifest(m:&LogicalManifest)->Result<String>{Ok(blake3::hash(&serde_json::to_vec(m)?).to_hex().to_string())}
 fn live_valid(id:&str,e:&Live)->bool{opaque(id)&&e.anchor.logical_id==id&&opaque(&e.anchor.proposal_id)&&e.anchor.storage_id==store_id(id,&e.anchor.proposal_id)&&valid_path(&e.path)&&valid_path(&e.anchor.origin_path)&&opaque(&e.anchor.logical_digest)&&opaque(&e.anchor.manifest_digest)}
 impl Catalog{
  pub fn generation(&self)->u64{self.generation}
  pub fn path(&self,id:&str)->Option<&str>{self.files.get(id).map(|e|e.path.as_str())}
  pub fn deleted(&self,id:&str)->bool{self.tombstones.contains_key(id)}
  pub fn directory_path(&self,id:&str)->Option<&str>{self.dirs.get(id).map(|d|d.path.as_str())}
  pub fn directory_deleted(&self,id:&str)->bool{self.deleted_dirs.contains_key(id)}
  pub fn format(&self)->u32{self.version}
  fn validate(&self,marker:&Marker)->Result<()>{
   ensure!((self.version==2||self.version==1&&self.dirs.is_empty()&&self.deleted_dirs.is_empty())&&self.binding==marker.binding&&self.repo_id==marker.repo_id&&self.files.len()+self.tombstones.len()+self.dirs.len()+self.deleted_dirs.len()<=8192,"catalog identity/size");
   let mut names=BTreeSet::new();for(id,e)in &self.files{ensure!(live_valid(id,e)&&!self.tombstones.contains_key(id)&&names.insert(e.path.to_lowercase()),"invalid or colliding catalog entry");}
   let mut directories=BTreeSet::new();for(id,d)in &self.dirs{ensure!(opaque(id)&&valid_path(&d.path)&&!self.files.contains_key(id)&&!self.tombstones.contains_key(id)&&!self.deleted_dirs.contains_key(id)&&directories.insert(d.path.to_lowercase())&&!names.contains(&d.path.to_lowercase()),"invalid or colliding explicit directory");}
   for p in names.iter().chain(directories.iter()){for(i,_)in p.match_indices('/'){ensure!(!names.contains(&p[..i]),"file/directory catalog collision");}}
   for(id,t)in &self.tombstones{ensure!(live_valid(id,&t.last)&&t.generation>0&&t.generation<=self.generation&&!self.deleted_dirs.contains_key(id),"invalid catalog tombstone");}
   for(id,t)in &self.deleted_dirs{ensure!(opaque(id)&&valid_path(&t.last.path)&&t.generation>0&&t.generation<=self.generation&&!self.files.contains_key(id)&&!self.dirs.contains_key(id),"invalid directory tombstone");}Ok(())
  }
 }
 fn relative_suffix<'a>(p:&'a str,prefix:&str)->Option<&'a str>{
  // Windows case-insensitive catalogue uses Unicode lowercase identity. Require
  // exact path component spelling here; callers resolve a displayed path first.
  if p==prefix{Some("")}else{p.strip_prefix(prefix).filter(|s|s.starts_with('/'))}
 }
 #[derive(Debug,Clone,PartialEq,Eq)]
 pub enum PutOutcome{Committed{catalog_generation:u64,proposal_id:String},ConflictRetained{proposal_id:String,current_generation:u64}}
 impl<A:Authority> LocalManagedRepository<'_,A>{
  fn catalog_guard(&self,key:&CatalogKey)->Result<()> {self.check()?;ensure!(self.authority.catalog(&self.marker.binding)&&key.binding==self.marker.binding&&key.repo_id==self.marker.repo_id,"catalog scope not authorized");Ok(())}
  fn catalog_dir(&self)->PathBuf{self.root.join("catalog-generations")}
  pub fn catalog_latest(&self,key:&CatalogKey)->Result<u64>{self.catalog_guard(key)?;latest(&self.catalog_dir())}
  pub fn read_catalog(&self,n:u64,key:&CatalogKey)->Result<Catalog>{
   self.catalog_guard(key)?;let c=if n==0{Catalog{version:1,binding:self.marker.binding.clone(),repo_id:self.marker.repo_id.clone(),generation:0,files:BTreeMap::new(),tombstones:BTreeMap::new(),dirs:BTreeMap::new(),deleted_dirs:BTreeMap::new()}}else{key.open("catalog",&n.to_string(),&read_bytes(&gen(&self.catalog_dir(),n),CATALOG_MAX+65536)?)?};
   ensure!(c.generation==n,"catalog generation mismatch");c.validate(&self.marker)?;self.catalog_guard(key)?;Ok(c)
  }
  fn commit_catalog(&self,expected:u64,new:&Catalog,key:&CatalogKey,path_guard:impl Fn()->Result<()>)->Result<()>{
   self.catalog_guard(key)?;path_guard()?;ensure!(new.generation==expected.checked_add(1).context("catalog overflow")?,"catalog generation");
   new.validate(&self.marker)?;let seal=key.seal("catalog",&new.generation.to_string(),new)?;
   match publish(&self.catalog_dir(),expected,&seal,CATALOG_MAX+65536,||{self.catalog_guard(key)?;path_guard()}){Ok(())=>Ok(()),Err(e)=>match self.read_catalog(new.generation,key){Ok(c)if c==*new=>Ok(()),_=>Err(e)}}
  }
  fn path_granted(&self,id:&str,path:&str)->bool{self.authority.object(&self.marker.binding,id,path)}
  fn receipt(&self,p:&str,key:&CatalogKey)->Result<Receipt>{
   self.catalog_guard(key)?;ensure!(opaque(p),"invalid proposal ID");let wire=read_bytes(&self.root.join("proposals").join(p),CATALOG_MAX+65536)?;
   let r:Receipt=key.open("proposal",p,&wire)?;ensure!(r.version==1&&r.binding==self.marker.binding&&r.repo_id==self.marker.repo_id&&r.proposal_id==p&&r.candidate.anchor.proposal_id==p&&live_valid(&r.candidate.anchor.logical_id,&r.candidate),"invalid proposal receipt");Ok(r)
  }
  fn publish_receipt(&self,r:&Receipt,key:&CatalogKey)->Result<()>{
   self.catalog_guard(key)?;let dir=self.root.join("proposals");let mut stage=tempfile::Builder::new().prefix(".staging-").tempfile_in(&dir)?;
   let wire=key.seal("proposal",&r.proposal_id,r)?;stage.write_all(&wire)?;stage.as_file().sync_all()?;self.catalog_guard(key)?;
   match fs::hard_link(stage.path(),dir.join(&r.proposal_id)){Ok(())=>sync_parent(&dir),Err(e)if e.kind()==std::io::ErrorKind::AlreadyExists=>{ensure!(self.receipt(&r.proposal_id,key)?==*r,"proposal ID conflict");Ok(())},Err(e)=>Err(e.into())}
  }
  /// Each candidate has a distinct immutable storage namespace. A catalog race
  /// never overwrites either candidate. Receipt is durable before visibility CAS.
  pub fn put_catalog(&self,expected:u64,id:&str,path:&str,proposal:&str,prepared:&PreparedStream,content_key:Option<&RcloneCrypt>,mk:&impl ManifestCodec,key:&CatalogKey,limits:Limits,stage:&Path)->Result<PutOutcome>{
   self.catalog_guard(key)?;ensure!(opaque(id)&&opaque(proposal)&&valid_path(path)&&self.path_granted(id,path),"put scope");
   let mut next=self.read_catalog(expected,key)?;ensure!(!next.tombstones.contains_key(id)&&!next.dirs.contains_key(id)&&!next.deleted_dirs.contains_key(id),"deleted or directory identity cannot be reused");
   if let Some(old)=next.files.get(id){ensure!(old.path==path,"put path differs from catalog");}
   let r=prepared.record();ensure!(r.binding==self.marker.binding&&r.logical_path==path,"prepared object identity mismatch");
   let storage=store_id(id,proposal);let object=self.logical_access(id,&storage,path,path,true,limits.max_stored,false)?;
   let m=publish_stream(&object,prepared,0,content_key,mk,limits,stage)?;
   let live=Live{path:path.to_owned(),anchor:Anchor{logical_id:id.to_owned(),proposal_id:proposal.to_owned(),storage_id:storage,origin_path:path.to_owned(),logical_size:r.logical_size,logical_digest:r.logical_digest.clone(),manifest_digest:digest_manifest(&m)?}};
   let receipt=Receipt{version:1,binding:self.marker.binding.clone(),repo_id:self.marker.repo_id.clone(),proposal_id:proposal.to_owned(),expected,candidate:live.clone()};
   self.publish_receipt(&receipt,key)?;next.files.insert(id.to_owned(),live);next.generation=expected.checked_add(1).context("catalog overflow")?;
   // Invalid path collisions keep the candidate receipt without exposing it.
   if next.validate(&self.marker).is_err(){return Ok(PutOutcome::ConflictRetained{proposal_id:proposal.to_owned(),current_generation:self.catalog_latest(key)?})}
   ensure!(self.path_granted(id,path),"put scope revoked");
   match self.commit_catalog(expected,&next,key,||{ensure!(self.path_granted(id,path),"put scope revoked");Ok(())}){Ok(())=>Ok(PutOutcome::Committed{catalog_generation:next.generation,proposal_id:proposal.to_owned()}),Err(e)=>{let g=self.catalog_latest(key)?;if g>expected{Ok(PutOutcome::ConflictRetained{proposal_id:proposal.to_owned(),current_generation:g})}else{Err(e)}}}
  }
  /// Returns the committed snapshot; an exact replay may return an older
  /// generation. Use catalog_latest for current view, never revive tombstones.
  pub fn create_directory(&self,expected:u64,id:&str,path:&str,key:&CatalogKey)->Result<Catalog>{
   ensure!(opaque(id)&&valid_path(path)&&self.authority.directory(&self.marker.binding,id,path),"create directory scope");let mut next=self.read_catalog(expected,key)?;
   ensure!(!next.files.contains_key(id)&&!next.tombstones.contains_key(id)&&!next.dirs.contains_key(id)&&!next.deleted_dirs.contains_key(id),"directory ID already used");next.version=2;next.dirs.insert(id.to_owned(),Directory{path:path.to_owned()});next.generation=expected.checked_add(1).context("catalog overflow")?;self.commit_catalog(expected,&next,key,||{ensure!(self.authority.directory(&self.marker.binding,id,path),"create directory scope revoked");Ok(())})?;Ok(next)
  }
  pub fn rename_catalog(&self,expected:u64,from:&str,to:&str,key:&CatalogKey)->Result<Catalog>{
   ensure!(valid_path(from)&&valid_path(to)&&from!=to&&!to.to_lowercase().starts_with(&format!("{}/",from.to_lowercase())),"invalid rename");let mut next=self.read_catalog(expected,key)?;
   let mut changed=Vec::new();for (id,e) in &next.files{if let Some(s)=relative_suffix(&e.path,from){let target=format!("{to}{s}");ensure!(valid_path(&target)&&self.path_granted(id,&e.path)&&self.path_granted(id,&target),"rename scope");changed.push((id.clone(),e.path.clone(),target));}}
   let mut moved_dirs=Vec::new();for(id,d)in &next.dirs{if let Some(s)=relative_suffix(&d.path,from){let target=format!("{to}{s}");ensure!(valid_path(&target)&&self.authority.directory(&self.marker.binding,id,&d.path)&&self.authority.directory(&self.marker.binding,id,&target),"rename directory scope");moved_dirs.push((id.clone(),d.path.clone(),target));}}
   ensure!(!changed.is_empty()||!moved_dirs.is_empty(),"rename has no live entries");for (id,_,p) in &changed{next.files.get_mut(id).unwrap().path=p.clone();}for(id,_,p)in &moved_dirs{next.dirs.get_mut(id).unwrap().path=p.clone();}
   next.generation=expected.checked_add(1).context("catalog overflow")?;self.commit_catalog(expected,&next,key,||{for(id,old,new)in &changed{ensure!(self.path_granted(id,old)&&self.path_granted(id,new),"rename scope revoked");}for(id,old,new)in &moved_dirs{ensure!(self.authority.directory(&self.marker.binding,id,old)&&self.authority.directory(&self.marker.binding,id,new),"rename directory scope revoked");}Ok(())})?;Ok(next)
  }
  pub fn delete_catalog(&self,expected:u64,path:&str,key:&CatalogKey)->Result<Catalog>{
   ensure!(valid_path(path),"invalid delete");let mut next=self.read_catalog(expected,key)?;let mut removed=Vec::new();
   for(id,e)in &next.files{if relative_suffix(&e.path,path).is_some(){ensure!(self.path_granted(id,&e.path),"delete scope");removed.push((id.clone(),e.path.clone()));}}
   let mut removed_dirs=Vec::new();for(id,d)in &next.dirs{if relative_suffix(&d.path,path).is_some(){ensure!(self.authority.directory(&self.marker.binding,id,&d.path),"delete directory scope");removed_dirs.push((id.clone(),d.path.clone()));}}
   ensure!(!removed.is_empty()||!removed_dirs.is_empty(),"delete has no live entries");next.generation=expected.checked_add(1).context("catalog overflow")?;
   for(id,_)in &removed{let last=next.files.remove(id).unwrap();next.tombstones.insert(id.clone(),Deleted{last,generation:next.generation});}for(id,_)in &removed_dirs{let last=next.dirs.remove(id).unwrap();next.deleted_dirs.insert(id.clone(),DeletedDirectory{last,generation:next.generation});}
   self.commit_catalog(expected,&next,key,||{for(id,path)in &removed{ensure!(self.path_granted(id,path),"delete scope revoked");}for(id,path)in &removed_dirs{ensure!(self.authority.directory(&self.marker.binding,id,path),"delete directory scope revoked");}Ok(())})?;Ok(next)
  }
  fn read_live(&self,live:&Live,historical:bool,content_key:Option<&RcloneCrypt>,mk:&impl ManifestCodec,key:&CatalogKey,limits:Limits,stage:&Path)->Result<VerifiedObject>{
   self.catalog_guard(key)?;let a=&live.anchor;ensure!(live_valid(&a.logical_id,live),"invalid live anchor");
   let object=self.logical_access(&a.logical_id,&a.storage_id,&a.origin_path,&live.path,false,limits.max_stored,historical)?;
   let m=mk.open(&object.read_generation(1,MANIFEST_MAX)?,1)?;ensure!(m.generation==1&&m.record.logical_path==a.origin_path&&m.record.binding==self.marker.binding&&m.record.logical_size==a.logical_size&&m.record.logical_digest==a.logical_digest&&digest_manifest(&m)?==a.manifest_digest,"catalog anchor integrity");
   let v=read_committed_stream(&object,&self.marker.binding,&a.origin_path,1,content_key,mk,limits,stage)?;
   ensure!(v.len()==a.logical_size&&blake3::Hash::from_bytes(v.digest()).to_hex().as_str()==a.logical_digest,"catalog logical integrity");object.check()?;self.catalog_guard(key)?;Ok(v)
  }
  pub fn read_current(&self,id:&str,path:&str,content_key:Option<&RcloneCrypt>,mk:&impl ManifestCodec,key:&CatalogKey,limits:Limits,stage:&Path)->Result<VerifiedObject>{
   let g=self.catalog_latest(key)?;let c=self.read_catalog(g,key)?;let live=c.files.get(id).context("no current file")?;ensure!(live.path==path,"current path mismatch");
   let v=self.read_live(live,false,content_key,mk,key,limits,stage)?;ensure!(self.catalog_latest(key)?==g&&self.path_granted(id,path),"catalog changed during current read");Ok(v)
  }
  pub fn read_history(&self,g:u64,id:&str,content_key:Option<&RcloneCrypt>,mk:&impl ManifestCodec,key:&CatalogKey,limits:Limits,stage:&Path)->Result<VerifiedObject>{
   let c=self.read_catalog(g,key)?;let live=c.files.get(id).context("no historical file")?;self.read_live(live,true,content_key,mk,key,limits,stage)
  }
  pub fn read_proposal(&self,p:&str,content_key:Option<&RcloneCrypt>,mk:&impl ManifestCodec,key:&CatalogKey,limits:Limits,stage:&Path)->Result<VerifiedObject>{
   let r=self.receipt(p,key)?;self.read_live(&r.candidate,true,content_key,mk,key,limits,stage)
  }
 }

 #[derive(Clone,Debug,Serialize)]
 pub struct CatalogFileInfo{pub id:String,pub path:String,pub size:u64,pub digest:String}
 #[derive(Clone,Debug,Serialize)]
 pub struct CatalogDirectoryInfo{pub id:String,pub path:String}
 impl Catalog{
  pub fn files(&self)->Vec<CatalogFileInfo>{self.files.iter().map(|(id,f)|CatalogFileInfo{id:id.clone(),path:f.path.clone(),size:f.anchor.logical_size,digest:f.anchor.logical_digest.clone()}).collect()}
  pub fn directories(&self)->Vec<CatalogDirectoryInfo>{self.dirs.iter().map(|(id,d)|CatalogDirectoryInfo{id:id.clone(),path:d.path.clone()}).collect()}
  pub fn file_by_path(&self,path:&str)->Option<CatalogFileInfo>{self.files().into_iter().find(|f|f.path.to_lowercase()==path.to_lowercase())}
  pub fn dir_by_path(&self,path:&str)->Option<CatalogDirectoryInfo>{self.directories().into_iter().find(|d|d.path.to_lowercase()==path.to_lowercase())}
 }
 impl<A:Authority> LocalManagedRepository<'_,A>{
  /// An explicit new profile creates an authenticated empty genesis. An already
  /// initialized repository must open and authenticate its current generation.
  pub fn initialize_catalog(&self,key:&CatalogKey)->Result<Catalog>{
   ensure!(self.catalog_latest(key)?==0,"catalog already initialized");let mut c=self.read_catalog(0,key)?;c.generation=1;
   self.commit_catalog(0,&c,key,||Ok(()))?;Ok(c)
  }
 }

 impl<A:Authority> LocalManagedRepository<'_,A>{
  /// Recover an uploaded candidate from an authenticated immutable generation
  /// without re-encrypting (random Crypt nonce changes stored object IDs).
  /// The caller must have persisted the exact expected logical identity and
  /// proposal before the upload. A missing generation is not a committed value.
  pub fn recover_catalog_candidate(&self,expected:u64,id:&str,path:&str,proposal:&str,content:&wps365_sdk::transform::ExpectedLogical,recipe:&crate::processor_policy::ManagedWriteRecipe,content_key:Option<&RcloneCrypt>,mk:&impl ManifestCodec,key:&CatalogKey,limits:Limits,stage:&Path)->Result<Option<PutOutcome>>{
   self.catalog_guard(key)?;ensure!(opaque(id)&&opaque(proposal)&&valid_path(path)&&self.path_granted(id,path)&&mk.authenticated()&&content.len<=limits.max_logical,"candidate recovery scope");
   let mut next=self.read_catalog(expected,key)?;ensure!(!next.tombstones.contains_key(id)&&!next.dirs.contains_key(id)&&!next.deleted_dirs.contains_key(id),"deleted or directory identity cannot be recovered");
   if let Some(old)=next.files.get(id){ensure!(old.path==path,"candidate path differs from prior catalog");}
   let storage=store_id(id,proposal);let root=self.root.join("logical").join(&storage);
   match fs::symlink_metadata(&root){Err(e)if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(e.into()),Ok(_)=>{}}
   let object=self.logical_access(id,&storage,path,path,false,limits.max_stored,false)?;let g=object.latest_generation()?;
   if g==0{return Ok(None)}ensure!(g==1,"unexpected recovery candidate generation");
   let m=mk.open(&object.read_generation(1,MANIFEST_MAX)?,1)?;let r=&m.record;let digest=blake3::Hash::from_bytes(content.blake3).to_hex().to_string();
   ensure!(m.generation==1&&r.binding==self.marker.binding&&r.logical_path==path&&r.logical_size==content.len&&r.logical_digest==digest,"candidate recovery identity mismatch");
   ensure!(recipe.matches_record(r),"candidate frozen write recipe mismatch; retain immutable candidate and outbox");
   let verified=read_committed_stream(&object,&self.marker.binding,path,1,content_key,mk,limits,stage)?;
   ensure!(verified.len()==content.len&&verified.digest()==content.blake3,"candidate recovery integrity");drop(verified);
   let live=Live{path:path.to_owned(),anchor:Anchor{logical_id:id.to_owned(),proposal_id:proposal.to_owned(),storage_id:storage,origin_path:path.to_owned(),logical_size:r.logical_size,logical_digest:r.logical_digest.clone(),manifest_digest:digest_manifest(&m)?}};
   let receipt=Receipt{version:1,binding:self.marker.binding.clone(),repo_id:self.marker.repo_id.clone(),proposal_id:proposal.to_owned(),expected,candidate:live.clone()};self.publish_receipt(&receipt,key)?;
   next.files.insert(id.to_owned(),live);next.generation=expected.checked_add(1).context("catalog overflow")?;
   if next.validate(&self.marker).is_err(){return Ok(Some(PutOutcome::ConflictRetained{proposal_id:proposal.to_owned(),current_generation:self.catalog_latest(key)?}))}
   match self.commit_catalog(expected,&next,key,||{ensure!(self.path_granted(id,path),"candidate recovery scope revoked");Ok(())}){
    Ok(())=>Ok(Some(PutOutcome::Committed{catalog_generation:next.generation,proposal_id:proposal.to_owned()})),
    Err(e)=>{let g=self.catalog_latest(key)?;if g>expected{Ok(Some(PutOutcome::ConflictRetained{proposal_id:proposal.to_owned(),current_generation:g}))}else{Err(e)}}
   }
  }
  #[cfg(test)]
  pub fn fixture_candidate_only(&self,id:&str,path:&str,proposal:&str,prepared:&PreparedStream,content_key:Option<&RcloneCrypt>,mk:&impl ManifestCodec,limits:Limits,stage:&Path)->Result<()>{
   // Test-only synthetic interruption between authenticated content generation
   // and durable proposal receipt; repository namespace is never current.
   let storage=store_id(id,proposal);let object=self.logical_access(id,&storage,path,path,true,limits.max_stored,false)?;
   publish_stream(&object,prepared,0,content_key,mk,limits,stage)?;Ok(())
  }
 }

#[cfg(test)]
mod processor_activation_witness_tests {
 use super::*;
 use crate::processor_policy::{Effective,Policy,Rule,Kind,Patch,Compression,LocalProcessorPolicyStore,ManagedWriteRecipe};

 // This wire shape is deliberately test-only. It is not a Catalog field, an
 // authority grant, or an independently committed production activation.
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
 #[serde(deny_unknown_fields)]
 struct ActivationWitness {
  schema:u32,binding:Binding,repo_id:String,control_generation:u64,
  catalog_generation:u64,policy_revision:u64,policy_digest:String,
 }
 fn validate(w:&ActivationWitness,b:&Binding,repo:&str,control:u64,catalog:u64,policy:&Policy)->Result<()>{
  ensure!(w.schema==1&&w.binding==*b&&w.repo_id==repo&&opaque(repo)&&w.control_generation==control&&control>0&&w.catalog_generation==catalog&&catalog>0,"fixture activation scope/epoch");
  ensure!(policy.binding()==b&&w.policy_revision>0&&policy.revision()==w.policy_revision&&opaque(&w.policy_digest)&&ManagedWriteRecipe::policy_digest(policy)?==w.policy_digest,"fixture activation revision/digest");
  Ok(())
 }

 #[test]
 fn authenticated_processor_activation_fixture_rejects_stale_scope_and_policy()->Result<()>{
  let repo="a".repeat(64);
  let b=Binding::new("managed-local",&repo,&repo).map_err(|_|anyhow::anyhow!("fixture binding"))?;
  let pp=PublicParameters{scheme:1,salt:[67;32],key_version:1};
  let key=CatalogKey::new("synthetic activation fixture only",&pp,&b,&repo)?;
  let storage=tempfile::tempdir()?;
  let policy_dir=storage.path().join("policy");
  let journal=storage.path().join("control");
  fs::create_dir(&policy_dir)?;fs::create_dir(&journal)?;
  let journal_id=id(&journal)?;
  let guard=||{ordinary(&journal,true)?;ensure!(id(&journal)?==journal_id,"fixture control directory identity");Ok(())};
  let ps=LocalProcessorPolicyStore::open(policy_dir,b.clone(),Effective::default())?;
  let desired=Policy::new(b.clone(),Effective::default(),vec![Rule{kind:Kind::Directory,path:"docs".into(),patch:Patch{content_crypt:Some(true),compress:Some(Compression::Gzip),..Patch::default()}}])?;
  let p1=ps.apply(0,Some(desired),true)?.unwrap();
  // Catalog generation 5 is an explicit independent fixture input. No
  // production catalog commit or cross-directory atomicity is asserted.
  let w=ActivationWitness{schema:1,binding:b.clone(),repo_id:repo.clone(),control_generation:1,catalog_generation:5,policy_revision:p1.revision(),policy_digest:ManagedWriteRecipe::policy_digest(&p1)?};
  assert_eq!(latest(&journal)?,0); // local policy save alone did not activate it.
  let wire=key.seal("processor-activation","1",&w)?;
  publish(&journal,0,&wire,CATALOG_MAX+65536,&guard)?;
  assert_eq!(latest(&journal)?,1);
  let durable=read_bytes(&gen(&journal,1),CATALOG_MAX+65536)?;
  assert_eq!(durable,wire);
  let observed:ActivationWitness=key.open("processor-activation","1",&durable)?;
  assert_eq!(observed,w);
  validate(&observed,&b,&repo,1,5,&p1)?;
  assert!(validate(&observed,&b,&repo,1,6,&p1).is_err());
  assert!(validate(&observed,&b,&repo,2,5,&p1).is_err());
  assert!(validate(&observed,&b,&"b".repeat(64),1,5,&p1).is_err());
  assert!(key.open::<ActivationWitness>("catalog","1",&durable).is_err());
  assert!(key.open::<ActivationWitness>("processor-activation","2",&durable).is_err());
  let other_repo="b".repeat(64);
  let other=Binding::new("managed-local",&other_repo,&other_repo).map_err(|_|anyhow::anyhow!("fixture binding"))?;
  let other_key=CatalogKey::new("synthetic activation fixture only",&pp,&other,&other_repo)?;
  assert!(other_key.open::<ActivationWitness>("processor-activation","1",&durable).is_err());
  assert!(validate(&observed,&other,&repo,1,5,&p1).is_err());
  let mut bad=observed.clone();bad.policy_digest="0".repeat(64);
  assert!(validate(&bad,&b,&repo,1,5,&p1).is_err());
  let p2=ps.apply(p1.revision(),Some(Policy::new(b.clone(),Effective::default(),vec![])?),true)?.unwrap();
  assert!(validate(&observed,&b,&repo,1,5,&p2).is_err());
  assert!(publish(&journal,0,&wire,CATALOG_MAX+65536,&guard).is_err());
  assert_eq!(latest(&journal)?,1);
  assert_eq!(read_bytes(&gen(&journal,1),CATALOG_MAX+65536)?,durable);
  // The existing Catalog schema must not silently ignore new activation state.
  let legacy=Catalog{version:1,binding:b.clone(),repo_id:repo.clone(),generation:5,files:BTreeMap::new(),tombstones:BTreeMap::new(),dirs:BTreeMap::new(),deleted_dirs:BTreeMap::new()};
  let mut v=serde_json::to_value(&legacy)?;
  v.as_object_mut().unwrap().insert("processor_activation".into(),serde_json::to_value(&w)?);
  assert!(serde_json::from_value::<Catalog>(v).is_err());
  Ok(())
 }
}

#[cfg(test)]
mod processor_activation_wire_budget_tests {
 use super::*;
 use crate::processor_policy::{Effective,Policy,Rule,Kind,Patch,Compression,LocalProcessorPolicyStore,ManagedWriteRecipe};

 // A reference-shaped fixture, not a registered production format or grant.
 // A real activation would also require an independently authenticated,
 // durably stored policy object and an atomic authorized catalog commit.
 #[derive(Debug,Serialize,Deserialize,PartialEq,Eq)]
 #[serde(deny_unknown_fields)]
 struct PolicyPointerFixture {
  schema:u32,binding:Binding,repo_id:String,revision:u64,digest:String,canonical_bytes:u64,
 }

 #[test]
 fn locally_valid_large_processor_policy_exceeds_catalog_inline_budget()->Result<()>{
  let repo="c".repeat(64);
  let b=Binding::new("managed-local",&repo,&repo).map_err(|_|anyhow::anyhow!("fixture binding"))?;
  let params=PublicParameters{scheme:1,salt:[72;32],key_version:1};
  let key=CatalogKey::new("synthetic policy budget fixture only",&params,&b,&repo)?;
  // Pick a valid canonical policy strictly between the actual catalog
  // envelope body limit and the existing independent policy save limit.
  let mut selected=None;
  for count in (2000..=4096).step_by(128){
   let rules=(0..count).map(|i|Rule{kind:Kind::File,path:format!("docs/{i:04}-{}.txt","a".repeat(120)),patch:Patch{compress:Some(Compression::Gzip),..Patch::default()}}).collect();
   let candidate=Policy::new(b.clone(),Effective::default(),rules)?;
   let n=serde_json::to_vec(&candidate)?.len();
   if n>CATALOG_MAX/5+1024&&n<1024*1024-1024{selected=Some(candidate);break}
  }
  let desired=selected.context("fixture policy did not fit the strict independent budget")?;
  let dir=tempfile::tempdir()?;
  let ps=LocalProcessorPolicyStore::open(dir.path().to_path_buf(),b.clone(),Effective::default())?;
  let saved=ps.apply(0,Some(desired),true)?.context("fixture policy missing")?;
  let loaded=ps.load()?;assert_eq!(loaded,saved);
  let canonical=serde_json::to_vec(&loaded)?;
  assert!(canonical.len()>CATALOG_MAX/5&&canonical.len()<=1024*1024);
  // The real existing catalog codec must reject the inline body before
  // encryption, not silently trim its rules or weaken the envelope bound.
  let err=key.seal("processor-activation-inline-fixture","1",&loaded).unwrap_err();
  assert!(format!("{err:#}").contains("catalog body exceeds bound"));
  let pointer=PolicyPointerFixture{schema:1,binding:b.clone(),repo_id:repo.clone(),revision:loaded.revision(),digest:ManagedWriteRecipe::policy_digest(&loaded)?,canonical_bytes:canonical.len() as u64};
  assert_eq!(pointer.digest,blake3::hash(&canonical).to_hex().to_string());
  let wire=key.seal("processor-activation-pointer-fixture","1",&pointer)?;
  let reopened:PolicyPointerFixture=key.open("processor-activation-pointer-fixture","1",&wire)?;
  assert_eq!(reopened,pointer);assert_eq!(reopened.binding,b);assert_eq!(reopened.repo_id,repo);
  let mut invalid=serde_json::to_value(&pointer)?;invalid.as_object_mut().unwrap().remove("digest");
  assert!(serde_json::from_value::<PolicyPointerFixture>(invalid).is_err());
  let mut invalid=serde_json::to_value(&pointer)?;invalid.as_object_mut().unwrap().insert("extra".into(),serde_json::Value::Null);
  assert!(serde_json::from_value::<PolicyPointerFixture>(invalid).is_err());
  assert_eq!(ps.load()?,saved);
  Ok(())
 }
}

#[cfg(test)]
mod packed_anchor_v2_contract_tests {
 use super::*;
 use crate::immutable_pack::{self,Domain,Format,Entry,Identity,Placement,Manifest,PackInfo,PackClass};
 // Detached normative test contract only. Never included in Catalog, Live,
 // Receipt, read/recovery dispatch, or physical GC; not proof of activation.
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
 enum Layout{PackedDataV2}
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
 #[serde(deny_unknown_fields)]
 struct PackedAnchorV2{
  layout:Layout,binding_id:String,repo_id:String,logical_id:String,proposal_id:String,origin_path:String,
  directory_id:String,parent_id:String,content_version:String,logical_revision:u64,
  introduced_catalog_generation:u64,pack_manifest_generation:u64,pack_id:String,offset:u64,stored_len:u64,
  stored_digest:String,logical_size:u64,logical_digest:String,policy_revision:u64,
  format:Format,encrypted:bool,#[serde(deserialize_with="explicit_key_version")]key_version:Option<u32>,temperature:u8,
 }
 fn explicit_key_version<'de,D:serde::Deserializer<'de>>(d:D)->std::result::Result<Option<u32>,D::Error>{Option::<u32>::deserialize(d)}
 impl PackedAnchorV2{
  fn validate(&self)->Result<()>{
   ensure!([&self.binding_id,&self.repo_id,&self.logical_id,&self.proposal_id,&self.directory_id,&self.parent_id,
    &self.content_version,&self.pack_id,&self.stored_digest,&self.logical_digest].into_iter().all(|s|opaque(s)),"invalid identity");
   ensure!(valid_path(&self.origin_path)&&self.logical_revision>0&&self.introduced_catalog_generation>0&&self.pack_manifest_generation>0&&self.policy_revision>0,"invalid version");
   ensure!(self.stored_len>0&&self.logical_size<=immutable_pack::MAX_RECORD as u64&&self.offset.checked_add(self.stored_len).is_some(),"invalid record extent");
   ensure!(if self.encrypted{self.key_version.is_some_and(|v|v>0)}else{self.key_version.is_none()},"invalid content key mode");Ok(())
  }
  // Only for normative tests against the *existing* actual Manifest shape.
  // The supplied origin and catalog generation are only fixture expectations.
  // Neither current rename semantics nor historical reachability is verified here.
  // Production must independently authenticate the catalog anchor, selected
  // generation, pack manifest and record, then recheck live path/history scope.
  fn matches_selected_descriptor(&self,binding_id:&str,repo_id:&str,logical_id:&str,proposal_id:&str,expected_origin:&str,catalog_generation:u64,manifest:&Manifest)->Result<()>{
   self.validate()?;
   ensure!(self.binding_id==binding_id&&self.repo_id==repo_id&&self.logical_id==logical_id&&self.proposal_id==proposal_id&&self.origin_path==expected_origin&&valid_path(expected_origin)&&catalog_generation>=self.introduced_catalog_generation,"selected anchor scope mismatch");
   ensure!(manifest.binding_id==self.binding_id&&manifest.generation==self.pack_manifest_generation,"exact pack generation required");
   let k=format!("data:{}",self.logical_id);
   ensure!(!manifest.tombstones.contains_key(&k),"selected pack entry tombstoned");
   let e=manifest.entries.get(&k).context("selected pack entry absent")?;
   let i=&e.identity;
   ensure!(i.domain==Domain::Data&&i.binding_id==self.binding_id&&i.logical_id==self.logical_id&&i.directory_id==self.directory_id&&i.source_version==self.content_version&&i.logical_revision==self.logical_revision&&i.policy_revision==self.policy_revision&&i.format==self.format&&i.encrypted==self.encrypted&&i.key_version==self.key_version&&i.plain_len==self.logical_size&&i.plain_digest==self.logical_digest,"record identity mismatch");
   ensure!(e.placement.parent_id==self.parent_id&&e.placement.temperature==self.temperature&&e.pack_id==self.pack_id&&e.offset==self.offset&&e.stored_len==self.stored_len&&e.stored_digest==self.stored_digest,"record location mismatch");
   let p=manifest.packs.get(&self.pack_id).context("selected pack absent")?;
   ensure!(p.id==self.pack_id&&p.domain==Domain::Data&&p.class.domain==Domain::Data&&p.class.binding_id==self.binding_id&&p.class.parent_id==self.parent_id&&p.class.directory_id.as_ref()==Some(&self.directory_id)&&p.class.policy_revision==self.policy_revision&&p.class.encrypted==self.encrypted&&p.class.key_version==self.key_version&&p.class.temperature==self.temperature&&p.payload_len<=p.len&&p.len<=32*1024*1024&&self.offset.checked_add(self.stored_len).is_some_and(|end|end<=p.payload_len),"pack class or extent mismatch");
   Ok(())
  }
 }
 fn v2()->PackedAnchorV2{
  PackedAnchorV2{layout:Layout::PackedDataV2,binding_id:"a".repeat(64),repo_id:"b".repeat(64),logical_id:"c".repeat(64),proposal_id:"d".repeat(64),origin_path:"docs/synthetic.bin".into(),directory_id:"e".repeat(64),parent_id:"f".repeat(64),content_version:"1".repeat(64),logical_revision:2,introduced_catalog_generation:3,pack_manifest_generation:4,pack_id:"2".repeat(64),offset:0,stored_len:31,stored_digest:"3".repeat(64),logical_size:7,logical_digest:"4".repeat(64),policy_revision:1,format:Format::Raw,encrypted:true,key_version:Some(1),temperature:1}
 }
 // A plain fixture descriptor is never an authenticated catalog or authorization witness.
 fn manifest(a:&PackedAnchorV2)->Manifest{
  let entry=Entry{identity:Identity{logical_id:a.logical_id.clone(),source_version:a.content_version.clone(),logical_revision:a.logical_revision,binding_id:a.binding_id.clone(),directory_id:a.directory_id.clone(),policy_revision:a.policy_revision,domain:Domain::Data,format:a.format,encrypted:a.encrypted,key_version:a.key_version,plain_len:a.logical_size,plain_digest:a.logical_digest.clone()},placement:Placement{parent_id:a.parent_id.clone(),temperature:a.temperature},pack_id:a.pack_id.clone(),offset:a.offset,stored_len:a.stored_len,stored_digest:a.stored_digest.clone()};
  let info=PackInfo{domain:Domain::Data,class:PackClass{domain:Domain::Data,binding_id:a.binding_id.clone(),parent_id:a.parent_id.clone(),directory_id:Some(a.directory_id.clone()),policy_revision:a.policy_revision,key_version:a.key_version,encrypted:a.encrypted,temperature:a.temperature},id:a.pack_id.clone(),len:1024,payload_len:a.stored_len};
  Manifest{generation:a.pack_manifest_generation,binding_id:a.binding_id.clone(),entries:BTreeMap::from([(format!("data:{}",a.logical_id),entry)]),packs:BTreeMap::from([(a.pack_id.clone(),info)]),tombstones:BTreeMap::new()}
 }
 #[test]fn packed_anchor_wire_is_separate_and_legacy_anchor_bytes_unchanged()->Result<()>{
  let a=v2();
  let old=Anchor{logical_id:a.logical_id.clone(),proposal_id:a.proposal_id.clone(),storage_id:"5".repeat(64),origin_path:a.origin_path.clone(),logical_size:a.logical_size,logical_digest:a.logical_digest.clone(),manifest_digest:"6".repeat(64)};
  let old_raw=format!(r#"{{"logical_id":"{}","proposal_id":"{}","storage_id":"{}","origin_path":"docs/synthetic.bin","logical_size":7,"logical_digest":"{}","manifest_digest":"{}"}}"#,old.logical_id,old.proposal_id,old.storage_id,old.logical_digest,old.manifest_digest);
  assert_eq!(serde_json::to_vec(&old)?,old_raw.as_bytes());assert_eq!(serde_json::from_str::<Anchor>(&old_raw)?,old);
  assert!(serde_json::from_str::<PackedAnchorV2>(&old_raw).is_err());
  let raw=serde_json::to_vec(&a)?;assert_eq!(serde_json::from_slice::<PackedAnchorV2>(&raw)?,a);
  assert!(serde_json::from_slice::<Anchor>(&raw).is_err());
  for field in ["layout","binding_id","repo_id","logical_id","proposal_id","origin_path","directory_id","parent_id","content_version","logical_revision","introduced_catalog_generation","pack_manifest_generation","pack_id","offset","stored_len","stored_digest","logical_size","logical_digest","policy_revision","format","encrypted","key_version","temperature"]{
   let mut x=serde_json::to_value(&a)?;x.as_object_mut().unwrap().remove(field);assert!(serde_json::from_value::<PackedAnchorV2>(x).is_err(),"{field}");
  }
  for (name,value) in [("layout",serde_json::json!("LegacyV1")),("storage_id",serde_json::json!("legacy")),("manifest_digest",serde_json::json!("legacy")),("extra",serde_json::json!(true))]{
   let mut x=serde_json::to_value(&a)?;x.as_object_mut().unwrap().insert(name.into(),value);assert!(serde_json::from_value::<PackedAnchorV2>(x).is_err(),"{name}");
  }
  // Explicit null is permitted only for clear records; the field is required.
  let mut clear=a.clone();clear.encrypted=false;clear.key_version=None;
  let wire=serde_json::to_vec(&clear)?;let parsed=serde_json::from_slice::<PackedAnchorV2>(&wire)?;parsed.validate()?;
  let mut x=serde_json::to_value(&clear)?;x.as_object_mut().unwrap().remove("key_version");assert!(serde_json::from_value::<PackedAnchorV2>(x).is_err());
  Ok(())
 }
 #[test]fn packed_anchor_selected_manifest_descriptor_rejections()->Result<()>{
  let a=v2();let m=manifest(&a);
  let matches=|v:&PackedAnchorV2,g:u64,x:&Manifest|v.matches_selected_descriptor(&a.binding_id,&a.repo_id,&a.logical_id,&a.proposal_id,&a.origin_path,g,x);
  matches(&a,3,&m)?;matches(&a,8,&m)?;assert!(matches(&a,2,&m).is_err());
  for g in [3,5]{let mut changed=m.clone();changed.generation=g;assert!(matches(&a,8,&changed).is_err());}
  let key=format!("data:{}",a.logical_id);
  let mut bad=m.clone();bad.entries.get_mut(&key).unwrap().identity.source_version="7".repeat(64);assert!(matches(&a,8,&bad).is_err());
  let mut bad=m.clone();bad.entries.get_mut(&key).unwrap().offset=1;assert!(matches(&a,8,&bad).is_err());
  let mut bad=m.clone();bad.entries.get_mut(&key).unwrap().identity.plain_digest="7".repeat(64);assert!(matches(&a,8,&bad).is_err());
  let mut bad=m.clone();bad.packs.get_mut(&a.pack_id).unwrap().class.directory_id=None;assert!(matches(&a,8,&bad).is_err());
  let mut bad=m.clone();bad.packs.get_mut(&a.pack_id).unwrap().payload_len=30;assert!(matches(&a,8,&bad).is_err());
  let mut bad=m.clone();bad.entries.remove(&key);assert!(matches(&a,8,&bad).is_err());
  let mut changed=a.clone();changed.proposal_id="7".repeat(64);assert!(matches(&changed,8,&m).is_err());
  let mut changed=a.clone();changed.key_version=None;assert!(matches(&changed,8,&m).is_err());
  let mut changed=a.clone();changed.key_version=Some(0);assert!(matches(&changed,8,&m).is_err());
  let mut changed=a.clone();changed.encrypted=false;assert!(matches(&changed,8,&m).is_err());
  let mut changed=a.clone();changed.origin_path="docs/other-valid.bin".into();assert!(changed.validate().is_ok());assert!(matches(&changed,8,&m).is_err());
  assert!(a.matches_selected_descriptor(&"7".repeat(64),&a.repo_id,&a.logical_id,&a.proposal_id,&a.origin_path,8,&m).is_err());
  assert!(a.matches_selected_descriptor(&a.binding_id,&a.repo_id,&"7".repeat(64),&a.proposal_id,&a.origin_path,8,&m).is_err());
  let mut bad=m.clone();bad.tombstones.insert(key.clone(),immutable_pack::Tombstone{logical_revision:a.logical_revision,source_version:a.content_version.clone()});assert!(matches(&a,8,&bad).is_err());
  Ok(())
 }
}


#[cfg(test)]
mod processor_activation_control_reference_contract_tests {
 use super::*;
 use crate::processor_policy::{Effective,Policy,ManagedWriteRecipe};

 // Pure fixture only: the expected values stand for independently obtained
 // authoritative evidence. This type does not authenticate, grant authority,
 // persist or publish anything, nor establish continuity beyond the one
 // exact activation anchor. No production wire schema is registered.
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
 #[serde(deny_unknown_fields)]
 struct ExactOwnerScopeFixture{
   binding:Binding,repo_id:String,owner_scope_id:String,control_generation:u64,
   activation_catalog_generation:u64,activation_catalog_digest:String,
 }
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
 #[serde(deny_unknown_fields)]
 struct ControlReferenceFixture {
   schema:u32,scope:ExactOwnerScopeFixture,desired_policy_revision:u64,
   policy_digest:String,canonical_policy_bytes:u64,
 }
 fn check_reference(r:&ControlReferenceFixture,expected:&ExactOwnerScopeFixture,
                    expected_desired_revision:u64,expected_digest:&str,
                    expected_size:u64,body:&[u8])->Result<Policy>{
   const POLICY_BODY_MAX:usize=1024*1024; // existing independent desired-policy save/read bound
   ensure!(r.schema==1&&r.scope==*expected&&opaque(&expected.repo_id)&&opaque(&expected.owner_scope_id)
      &&expected.control_generation>0&&expected.activation_catalog_generation>0
      &&opaque(&expected.activation_catalog_digest),"fixture exact activation scope");
   ensure!(expected_desired_revision>0&&expected_desired_revision<u64::MAX&&r.desired_policy_revision==expected_desired_revision
      &&opaque(expected_digest)&&r.policy_digest==expected_digest
      &&expected_size>0&&expected_size<=POLICY_BODY_MAX as u64
      &&r.canonical_policy_bytes==expected_size&&body.len() as u64==expected_size,
      "fixture reference revision/digest/length");
   ensure!(blake3::hash(body).to_hex().as_str()==expected_digest,"fixture body digest");
   let policy:Policy=serde_json::from_slice(body)?;
   ensure!(policy.binding()==&expected.binding&&policy.revision()==expected_desired_revision,
      "fixture policy identity");
   ensure!(serde_json::to_vec(&policy)?==body&&ManagedWriteRecipe::policy_digest(&policy)?==expected_digest,
      "fixture canonical checked policy");
   Ok(policy)
 }
 #[test]
 fn pure_control_reference_requires_exact_expected_scope_and_canonical_policy()->Result<()>{
   let repo="a".repeat(64);
   let binding=Binding::new("managed-local",&repo,&repo)
       .map_err(|_|anyhow::anyhow!("synthetic binding"))?;
   let expected=ExactOwnerScopeFixture{binding:binding.clone(),repo_id:repo,
       owner_scope_id:"b".repeat(64),control_generation:2,
       activation_catalog_generation:7,activation_catalog_digest:"c".repeat(64)};
   // A serialized in-memory desired revision, not a saved or active policy.
   let mut json=serde_json::to_value(Policy::new(binding,Effective::default(),vec![])?)?;
   json["revision"]=serde_json::json!(1);
   let policy:Policy=serde_json::from_value(json)?;
   let body=serde_json::to_vec(&policy)?;
   let digest=ManagedWriteRecipe::policy_digest(&policy)?;
   let bytes=body.len() as u64;
   let r=ControlReferenceFixture{schema:1,scope:expected.clone(),desired_policy_revision:1,
       policy_digest:digest.clone(),canonical_policy_bytes:bytes};
   assert_eq!(check_reference(&r,&expected,1,&digest,bytes,&body)?,policy);
   // The current pure recipe API stores desired revision + 1 in the Record.
   // It does not establish owner authorization: true below is fixture scope only.
   let recipe=ManagedWriteRecipe::freeze(&policy,&expected.binding,"docs/fixture.bin",true,true,1,1,&digest)?;
   assert_eq!(r.desired_policy_revision.checked_add(1),Some(recipe.policy_revision));
   assert_eq!(recipe.policy_revision,2);
   let mut wrong=r.clone();wrong.desired_policy_revision=recipe.policy_revision;
   assert!(check_reference(&wrong,&expected,1,&digest,bytes,&body).is_err());
   let mut overflow=r.clone();overflow.desired_policy_revision=u64::MAX;
   assert!(check_reference(&overflow,&expected,u64::MAX,&digest,bytes,&body).is_err());

   // Zero is only the separately trusted legacy genesis in the current route.
   let genesis=Policy::new(expected.binding.clone(),Effective::default(),vec![])?;
   let genesis_body=serde_json::to_vec(&genesis)?;
   let genesis_digest=ManagedWriteRecipe::policy_digest(&genesis)?;
   let legacy=ManagedWriteRecipe::freeze(&genesis,&expected.binding,"docs/fixture.bin",true,true,1,0,&genesis_digest)?;
   assert_eq!(genesis.revision(),0);assert_eq!(legacy.policy_revision,1);
   let zero=ControlReferenceFixture{schema:1,scope:expected.clone(),desired_policy_revision:0,
       policy_digest:genesis_digest.clone(),canonical_policy_bytes:genesis_body.len() as u64};
   assert!(check_reference(&zero,&expected,0,&genesis_digest,genesis_body.len() as u64,&genesis_body).is_err());
   let mut bad=r.clone();bad.schema=2;assert!(check_reference(&bad,&expected,1,&digest,bytes,&body).is_err());
   let mut bad=r.clone();bad.scope.owner_scope_id="d".repeat(64);assert!(check_reference(&bad,&expected,1,&digest,bytes,&body).is_err());
   let mut bad=r.clone();bad.scope.control_generation+=1;assert!(check_reference(&bad,&expected,1,&digest,bytes,&body).is_err());
   let mut bad=r.clone();bad.scope.activation_catalog_generation+=1;assert!(check_reference(&bad,&expected,1,&digest,bytes,&body).is_err());
   let mut bad=r.clone();bad.scope.activation_catalog_digest="e".repeat(64);assert!(check_reference(&bad,&expected,1,&digest,bytes,&body).is_err());
   let mut bad=r.clone();bad.desired_policy_revision+=1;assert!(check_reference(&bad,&expected,1,&digest,bytes,&body).is_err());
   let mut bad=r.clone();bad.policy_digest="f".repeat(64);assert!(check_reference(&bad,&expected,1,&digest,bytes,&body).is_err());
   let mut bad=r.clone();bad.canonical_policy_bytes+=1;assert!(check_reference(&bad,&expected,1,&digest,bytes,&body).is_err());
   assert!(check_reference(&r,&expected,1,&digest,bytes,&body[..body.len()-1]).is_err());
   let mut changed=body.clone();changed[0]=b' ';assert!(check_reference(&r,&expected,1,&digest,bytes,&changed).is_err());
   let mut bad=r.clone();bad.canonical_policy_bytes=1024*1024+1;assert!(check_reference(&bad,&expected,1,&digest,bad.canonical_policy_bytes,&body).is_err());
   let mut unknown=serde_json::to_value(&r)?;unknown.as_object_mut().unwrap().insert("unsupported".into(),serde_json::Value::Null);
   assert!(serde_json::from_value::<ControlReferenceFixture>(unknown).is_err());
   let mut missing=serde_json::to_value(&r)?;missing.as_object_mut().unwrap().remove("policy_digest");
   assert!(serde_json::from_value::<ControlReferenceFixture>(missing).is_err());
   Ok(())
 }
}

#[cfg(test)]
mod preview_explicit_path_witness_contract_tests {
 use super::*;

 // Pure catalog-shape fixture: none of these values are authenticated
 // authority, a live catalog read, a preview ticket, or a source open.
 // In this narrow scenario an explicit containing directory and explicit
 // parent of that directory are required; no root identity is invented.
 fn check_explicit_path(c:&Catalog,marker:&Marker,expected_generation:u64,
    file_id:&str,exact_path:&str,directory_id:&str,parent_id:&str)->Result<Anchor>{
   c.validate(marker)?;
   ensure!(expected_generation>0&&c.generation==expected_generation&&c.version==2,
     "fixture current explicit catalog generation required");
   ensure!(opaque(file_id)&&opaque(directory_id)&&opaque(parent_id)&&directory_id!=parent_id,
     "fixture stable identities required");
   let f=c.files.get(file_id).context("fixture no current live file")?;
   ensure!(f.path==exact_path&&valid_path(exact_path),"fixture exact current spelling required");
   let (dir,_)=exact_path.rsplit_once('/').context("fixture no explicit containing directory")?;
   let (parent,_)=dir.rsplit_once('/').context("fixture no explicit parent of containing directory")?;
   ensure!(c.directory_path(directory_id)==Some(dir)&&c.directory_path(parent_id)==Some(parent)
       &&!c.directory_deleted(directory_id)&&!c.directory_deleted(parent_id),
       "fixture explicit directory identities do not match current exact paths");
   Ok(f.anchor.clone())
 }

 #[test]
 fn explicit_directory_and_exact_spelling_fixture_refuses_unknown_parent_and_replaced_id()->Result<()>{
   let repo_id="a".repeat(64);
   let binding=Binding::new("managed-local",&repo_id,&repo_id).map_err(|_|anyhow::anyhow!("fixture binding"))?;
   let marker=Marker{format:1,binding:binding.clone(),repo_id:repo_id.clone()};
   let file_id="b".repeat(64);let proposal_id="c".repeat(64);
   let directory_id="d".repeat(64);let parent_id="e".repeat(64);
   let path="Projects/Docs/Photo.PNG";
   let anchor=Anchor{logical_id:file_id.clone(),proposal_id:proposal_id.clone(),
     storage_id:store_id(&file_id,&proposal_id),origin_path:path.into(),
     logical_size:3,logical_digest:blake3::hash(b"abc").to_hex().to_string(),
     manifest_digest:"f".repeat(64)};
   let mut c=Catalog{version:2,binding,repo_id,generation:7,files:BTreeMap::new(),
     tombstones:BTreeMap::new(),dirs:BTreeMap::new(),deleted_dirs:BTreeMap::new()};
   c.files.insert(file_id.clone(),Live{path:path.into(),anchor:anchor.clone()});
   c.dirs.insert(directory_id.clone(),Directory{path:"Projects/Docs".into()});
   c.dirs.insert(parent_id.clone(),Directory{path:"Projects".into()});
   assert_eq!(check_explicit_path(&c,&marker,7,&file_id,path,&directory_id,&parent_id)?,anchor);
   // Existing convenience lookup folds case; it is not exact current spelling.
   assert_eq!(c.file_by_path("projects/docs/photo.png").unwrap().path,path);
   assert!(check_explicit_path(&c,&marker,7,&file_id,"projects/docs/photo.png",&directory_id,&parent_id).is_err());
   assert!(check_explicit_path(&c,&marker,6,&file_id,path,&directory_id,&parent_id).is_err());
   let mut implicit=c.clone();implicit.dirs.remove(&directory_id);implicit.validate(&marker)?;
   assert!(check_explicit_path(&implicit,&marker,7,&file_id,path,&directory_id,&parent_id).is_err());
   let mut v1=c.clone();v1.version=1;v1.dirs.clear();v1.validate(&marker)?;
   assert!(check_explicit_path(&v1,&marker,7,&file_id,path,&directory_id,&parent_id).is_err());
   let mut root=c.clone();root.files.get_mut(&file_id).unwrap().path="Photo.PNG".into();root.validate(&marker)?;
   assert!(check_explicit_path(&root,&marker,7,&file_id,"Photo.PNG",&directory_id,&parent_id).is_err());
   let mut replaced=c.clone();let old=replaced.dirs.remove(&directory_id).unwrap();
   replaced.deleted_dirs.insert(directory_id.clone(),DeletedDirectory{last:old.clone(),generation:7});
   let new_id="1".repeat(64);replaced.dirs.insert(new_id.clone(),old);replaced.validate(&marker)?;
   assert!(check_explicit_path(&replaced,&marker,7,&file_id,path,&directory_id,&parent_id).is_err());
   assert_eq!(check_explicit_path(&replaced,&marker,7,&file_id,path,&new_id,&parent_id)?,anchor);
   let mut renamed=c.clone();renamed.generation=8;
   let new_path="Projects/Docs/Renamed.PNG";renamed.files.get_mut(&file_id).unwrap().path=new_path.into();
   assert!(check_explicit_path(&renamed,&marker,8,&file_id,path,&directory_id,&parent_id).is_err());
   assert_eq!(check_explicit_path(&renamed,&marker,8,&file_id,new_path,&directory_id,&parent_id)?,anchor);
   assert_eq!(renamed.files[&file_id].anchor.origin_path,path);
   let mut dead=c.clone();let old=dead.files.remove(&file_id).unwrap();dead.tombstones.insert(file_id.clone(),Deleted{last:old,generation:7});
   dead.validate(&marker)?;
   assert!(check_explicit_path(&dead,&marker,7,&file_id,path,&directory_id,&parent_id).is_err());
   Ok(())
 }
}
