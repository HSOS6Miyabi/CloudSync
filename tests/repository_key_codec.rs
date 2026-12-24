use cloudsync::{immutable_pack,allow_roots,logical_object,repository_key_codec};
use immutable_pack::*;
use anyhow::{ensure,Context,Result};
use std::{collections::BTreeMap,fs::{self,File},io::{Read,Seek,SeekFrom,Write},path::{Path,PathBuf},process::Command};
use wps365_sdk::transform::RcloneCrypt;
const LIMIT:usize=16*1024*1024+65536;
fn hash(b:&[u8])->String{blake3::hash(b).to_hex().to_string()}
fn repository_binding()->allow_roots::Binding{allow_roots::Binding::new("test","synthetic-instance","synthetic-root").unwrap()} fn binding()->String{repository_key_codec::pack_binding(&repository_binding()).unwrap()}
fn directory()->String{hash(b"stable directory")}
fn file_id()->String{hash(b"stable logical file")}
fn parent()->String{hash(b"stable directory parent")}
fn key(id:&str,domain:Domain)->String{format!("{}:{id}",if domain==Domain::Data{"data"}else{"preview"})}
fn opaque(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit())}
fn ordinary(p:&Path,dir:bool)->Result<()>{
 let m=fs::symlink_metadata(p)?;ensure!(if dir{m.is_dir()}else{m.is_file()},"unexpected local entry type");ensure!(!m.file_type().is_symlink(),"symlink rejected");
 #[cfg(windows)] {use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"reparse point rejected");}
 Ok(())
}
fn digest_file(p:&Path,max:u64)->Result<(String,u64)>{
 ordinary(p,false)?;let mut f=File::open(p)?;let mut h=blake3::Hasher::new();let mut total=0u64;let mut buf=[0u8;65536];loop{let n=f.read(&mut buf)?;if n==0{break}total=total.checked_add(n as u64).context("overflow")?;ensure!(total<=max,"file exceeds limit");h.update(&buf[..n]);}
 Ok((h.finalize().to_hex().to_string(),total))
}
/// Isolated ordinary Local filesystem adapter. Its capability is asserted only
/// for this explicitly created local synthetic test root; no real Store::publish.
struct LocalRepository{root:PathBuf}
impl LocalRepository{
 fn initialize(root:&Path)->Result<()>{fs::create_dir(root)?;fs::create_dir(root.join("packs"))?;fs::create_dir(root.join("generations"))?;fs::create_dir(root.join("conflicts"))?;Ok(())}
 fn open(root:PathBuf)->Result<Self>{ordinary(&root,true)?;let root=root.canonicalize()?;ordinary(&root.join("packs"),true)?;ordinary(&root.join("generations"),true)?;ordinary(&root.join("conflicts"),true)?;Ok(Self{root})}
 fn check_root(&self)->Result<()>{ordinary(&self.root,true)?;ordinary(&self.root.join("packs"),true)?;ordinary(&self.root.join("generations"),true)?;ordinary(&self.root.join("conflicts"),true)?;ensure!(self.root.canonicalize()?==self.root,"root path changed");Ok(())}
 fn pack_path(&self,id:&str)->Result<PathBuf>{self.check_root()?;ensure!(opaque(id),"invalid pack id");Ok(self.root.join("packs").join(id))}
 fn generation_path(&self,g:u64)->PathBuf{self.root.join("generations").join(format!("generation-{g:020}"))}
 fn latest(&self)->Result<u64>{
  self.check_root()?;let mut max=0;let mut count=0u64;
  for item in fs::read_dir(self.root.join("generations"))?{let item=item?;let name=item.file_name();let s=name.to_str().context("invalid generation entry")?;
   if let Some(n)=s.strip_prefix("generation-"){ensure!(n.len()==20&&n.bytes().all(|b|b.is_ascii_digit()),"bad generation name");ordinary(&item.path(),false)?;let v=n.parse::<u64>()?;ensure!(v>0,"zero generation file");max=max.max(v);count+=1;}
  }
  ensure!(max==count,"generation gap");Ok(max)
 }
 fn immutable_bytes(&self,target:&Path,data:&[u8],max:usize)->Result<()>{
  self.check_root()?;ensure!(data.len()<=max,"immutable bytes limit");let parent=target.parent().context("target parent")?;ordinary(parent,true)?;
  let mut stage=tempfile::NamedTempFile::new_in(parent)?;stage.write_all(data)?;stage.as_file().sync_all()?;
  // Same-volume no-clobber publish; no ordinary overwrite or precheck-only write.
  fs::hard_link(stage.path(),target)?;ordinary(target,false)?;
  #[cfg(unix)] File::open(parent)?.sync_all()?;
  Ok(())
 }
 fn inventory(&self)->Result<BTreeMap<String,(String,u64)>>{
  self.check_root()?;let mut map=BTreeMap::new();for e in fs::read_dir(self.root.join("packs"))?{let e=e?;let name=e.file_name().into_string().map_err(|_|anyhow::anyhow!("bad pack name"))?;if opaque(&name){map.insert(name,digest_file(&e.path(),32*1024*1024)?);}}Ok(map)
 }
}
impl PackStore for LocalRepository{
 fn verified_range_and_conditional_commit(&self)->bool{true}
 fn permits_binding(&self,b:&str)->bool{b==binding()}
 fn permits(&self,b:&str,d:&str)->bool{self.permits_binding(b)&&d==directory()}
 fn may_rebuild_index(&self,class:&PackClass)->bool{self.permits_binding(&class.binding_id)&&class.directory_id.as_ref().is_some_and(|d|self.permits(&class.binding_id,d))}
 fn create_immutable(&self,p:&PackInfo,source:&Path)->Result<()>{
  ensure!(self.may_rebuild_index(&p.class),"pack class unauthorized");let dst=self.pack_path(&p.id)?;
  let (source_hash,size)=digest_file(source,32*1024*1024)?;ensure!(source_hash==p.id&&size==p.len,"source pack changed");
  let mut stage=tempfile::NamedTempFile::new_in(dst.parent().unwrap())?;let copied=std::io::copy(&mut File::open(source)?,&mut stage)?;ensure!(copied==p.len,"pack changed during copy");stage.as_file().sync_all()?;
  let (staged_hash,staged_len)=digest_file(stage.path(),32*1024*1024)?;ensure!(staged_hash==p.id&&staged_len==p.len,"staged pack integrity");
  match fs::hard_link(stage.path(),&dst){Ok(())=>{},Err(e)if e.kind()==std::io::ErrorKind::AlreadyExists=>{},Err(e)=>return Err(e.into())}
  ensure!(digest_file(&dst,32*1024*1024)?==(p.id.clone(),p.len),"immutable collision");Ok(())
 }
 fn read_range(&self,p:&PackInfo,off:u64,len:u64)->Result<Vec<u8>>{
  ensure!(self.may_rebuild_index(&p.class),"range unauthorized");ensure!(len<=9*1024*1024&&off.checked_add(len).is_some_and(|x|x<=p.len),"range limit");
  let file=self.pack_path(&p.id)?;ordinary(&file,false)?;let mut f=File::open(file)?;ensure!(f.metadata()?.len()==p.len,"immutable pack length changed");
  f.seek(SeekFrom::Start(off))?;let mut bytes=vec![0;len as usize];f.read_exact(&mut bytes)?;Ok(bytes)
 }
 fn publish_manifest(&self,expected:u64,sealed:&[u8])->Result<()>{
  ensure!(self.latest()?==expected,"conditional generation conflict");
  // A racing process may advance after the check: the final no-clobber link is decisive.
  self.immutable_bytes(&self.generation_path(expected.checked_add(1).context("generation overflow")?),sealed,LIMIT)
 }
 fn read_manifest(&self,generation:u64)->Result<Vec<u8>>{
  self.check_root()?;let p=self.generation_path(generation);ordinary(&p,false)?;let f=File::open(p)?;ensure!(f.metadata()?.len()<=LIMIT as u64,"manifest too large");
  let mut out=Vec::new();f.take(LIMIT as u64+1).read_to_end(&mut out)?;ensure!(out.len()<=LIMIT,"manifest limit");Ok(out)
 }
}

use repository_key_codec::{PublicParameters,KeySuite};
const SYNTHETIC:&str="synthetic master key only - no production secret";
fn data_bytes()->Vec<u8>{let mut b=vec![];for i in 0..30000{b.extend(format!("synthetic file text line {}\n",i%9).as_bytes());}b}
fn preview_bytes()->Vec<u8>{b"only synthetic preview bytes, not a real thumbnail payload".repeat(300)}
fn new_root(suffix:&str)->PathBuf{let mut random=[0u8;8];getrandom::fill(&mut random).unwrap();let p=std::env::temp_dir().join(format!("dot-cs-keys-{}-{:016x}-{suffix}",std::process::id(),u64::from_le_bytes(random)));fs::create_dir(&p).unwrap();p}
fn test_params()->PublicParameters{PublicParameters{scheme:1,salt:[17;32],key_version:1}}
fn publication(root:&Path,suite:&KeySuite)->Result<(Manifest,Vec<Entry>)>{
 let remote=root.join("remote");LocalRepository::initialize(&remote)?;let store=LocalRepository::open(remote)?;
 let stage=root.join("stage");fs::create_dir(&stage)?;
 let version=hash(b"known source version");let pl=Placement{parent_id:parent(),temperature:1};
 let data=prepare_scoped(file_id(),version.clone(),1,1,binding(),directory(),pl.clone(),Domain::Data,Format::Zstd,true,Some(1),&data_bytes(),suite)?;
 let pv=prepare_scoped(file_id(),version,1,1,binding(),directory(),pl,Domain::Preview,Format::Raw,true,Some(1),&preview_bytes(),suite)?;
 let (mut stages,mut entries)=PackBuilder::new(stage.clone(),DEFAULT_DATA_TARGET)?.build(Domain::Data,&[data],GroupMode::Directory,suite)?;
 let (ps,pe)=PackBuilder::new(stage,DEFAULT_PREVIEW_SOFT)?.build(Domain::Preview,&[pv],GroupMode::Directory,suite)?;
 stages.extend(ps);entries.extend(pe);
 let empty=Manifest{generation:0,binding_id:binding(),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
 let m=append_generation(&store,&empty,&stages,entries.clone(),suite)?;Ok((m,entries))
}
fn verify(root:&Path,suite:&KeySuite)->Result<Manifest>{
 let store=LocalRepository::open(root.join("remote"))?;let m=load_manifest(&store,&binding(),1,suite)?;
 ensure!(read_committed_record(&store,&binding(),1,&file_id(),Domain::Data,suite)?==data_bytes(),"data mismatch");
 ensure!(read_committed_record(&store,&binding(),1,&file_id(),Domain::Preview,suite)?==preview_bytes(),"preview mismatch");
 for pack in m.packs.values(){let e=rebuild_index(&store,pack,suite)?;ensure!(!e.is_empty(),"authenticated footer missing");}
 Ok(m)
}
#[test]fn key_child(){
 let Some(root)=std::env::var_os("CS_SYNTHETIC_KEY_ROOT")else{return};let root=PathBuf::from(root);let root=root.canonicalize().unwrap();let temp=std::env::temp_dir().canonicalize().unwrap();assert_eq!(root.parent(),Some(temp.as_path()));assert!(root.file_name().and_then(|x|x.to_str()).is_some_and(|x|x.starts_with("dot-cs-keys-")));ordinary(&root.join("public.json"),false).unwrap();
 let param:PublicParameters=serde_json::from_slice(&fs::read(root.join("public.json")).unwrap()).unwrap();let keys=KeySuite::new(SYNTHETIC,&param,&repository_binding()).unwrap();
 verify(&root,&keys).unwrap();println!("independent second-process key recovery PASS");
}
#[test]fn actual_pack_key_two_process_preview_and_data(){
 let root=new_root("two-device");let p=PublicParameters::generate(1).unwrap();fs::write(root.join("public.json"),serde_json::to_vec(&p).unwrap()).unwrap();
 let s=KeySuite::new(SYNTHETIC,&p,&repository_binding()).unwrap();let (m,_)=publication(&root,&s).unwrap();let store=LocalRepository::open(root.join("remote")).unwrap();let preview=m.entries.get(&key(&file_id(),Domain::Preview)).unwrap();let raw=store.read_range(m.packs.get(&preview.pack_id).unwrap(),preview.offset,preview.stored_len).unwrap();
 assert!(!raw.windows(32).any(|x|x==&preview_bytes()[..32]));drop(s);
 let child=Command::new(std::env::current_exe().unwrap()).args(["--exact","key_child","--nocapture"]).env("CS_SYNTHETIC_KEY_ROOT",&root).output().unwrap();assert!(child.status.success(),"{}",String::from_utf8_lossy(&child.stderr));assert!(String::from_utf8_lossy(&child.stdout).contains("independent second-process key recovery PASS"));
 println!("actual repo key codec cross-process evidence={}",root.display());
}
#[test]fn identity_footer_manifest_context_rejects(){
 let root=new_root("contexts");let p=test_params();let s=KeySuite::new(SYNTHETIC,&p,&repository_binding()).unwrap();let(m,entries)=publication(&root,&s).unwrap();let store=LocalRepository::open(root.join("remote")).unwrap();
 let i=entries.iter().find(|x|x.identity.domain==Domain::Preview).unwrap().identity.clone();let raw=RecordCodec::seal(&s,&i,b"synthetic bytes").unwrap();
 assert_eq!(RecordCodec::open(&s,&i,&raw).unwrap(),b"synthetic bytes");
 let mut variants=vec![];let mut x=i.clone();x.directory_id=hash(b"another dir");variants.push(x);let mut x=i.clone();x.source_version=hash(b"another version");variants.push(x);let mut x=i.clone();x.key_version=Some(2);variants.push(x);let mut x=i.clone();x.format=Format::Gzip;variants.push(x);let mut x=i.clone();x.domain=Domain::Data;variants.push(x);let mut x=i.clone();x.binding_id=hash(b"other repo");variants.push(x);
 for v in variants{assert!(RecordCodec::open(&s,&v,&raw).is_err());}
 let mut wrong=raw.clone();let last=wrong.len()-1;wrong[last]^=1;assert!(RecordCodec::open(&s,&i,&wrong).is_err());assert!(RecordCodec::open(&s,&i,&raw[..raw.len()-1]).is_err());
 let pack=m.packs.get(&entries.iter().find(|x|x.identity.domain==Domain::Preview).unwrap().pack_id).unwrap();let f=s.seal_footer(&pack.class,b"synthetic footer").unwrap();let mut class=pack.class.clone();class.parent_id=hash(b"wrong parent");assert!(s.open_footer(&class,&f).is_err());let mut class=pack.class.clone();class.domain=Domain::Data;assert!(s.open_footer(&class,&f).is_err());
 let sealed=store.read_manifest(1).unwrap();assert!(s.open_manifest(&sealed,2).is_err());
 let mut p2=p.clone();p2.salt=[18;32];assert!(KeySuite::new(SYNTHETIC,&p2,&repository_binding()).unwrap().open_manifest(&sealed,1).is_err());
 let mut p2=p.clone();p2.key_version=2;assert!(KeySuite::new(SYNTHETIC,&p2,&repository_binding()).unwrap().open_manifest(&sealed,1).is_err());
 assert!(KeySuite::new("different synthetic key",&p,&repository_binding()).unwrap().open_manifest(&sealed,1).is_err());
 let other=allow_roots::Binding::new("test","synthetic-instance","another-root").unwrap();assert!(KeySuite::new(SYNTHETIC,&p,&other).unwrap().open_manifest(&sealed,1).is_err());
 assert!(prepare_scoped(file_id(),hash(b"v"),1,1,binding(),directory(),Placement{parent_id:parent(),temperature:1},Domain::Preview,Format::Raw,false,None,b"synthetic preview",&s).is_err());
 let mut plain=i.clone();plain.domain=Domain::Data;plain.encrypted=false;plain.key_version=None;assert_eq!(RecordCodec::seal(&s,&plain,b"plain data").unwrap(),b"plain data");
 println!("actual repository context denial evidence={}",root.display());
}
#[test]fn logical_manifest_domain_and_missing_key(){
 use logical_object::{ManifestCodec,prepare_small,PlainNaming,StreamMode};
 let p=test_params();assert!(KeySuite::new("",&p,&repository_binding()).is_err());let mut invalid=p.clone();invalid.salt=[0;32];assert!(KeySuite::new(SYNTHETIC,&invalid,&repository_binding()).is_err());invalid=p.clone();invalid.key_version=0;assert!(KeySuite::new(SYNTHETIC,&invalid,&repository_binding()).is_err());
 let s=KeySuite::new(SYNTHETIC,&p,&repository_binding()).unwrap();
 let prepared=prepare_small(repository_binding(),"synthetic.txt",b"synthetic file content",StreamMode::Raw,PlainNaming::RcloneNoSuffix,false,None,None,1).unwrap();
 let m=logical_object::Manifest{generation:1,record:prepared.record().clone()};let bytes=ManifestCodec::seal(&s,&m).unwrap();let same=KeySuite::new(SYNTHETIC,&p,&repository_binding()).unwrap();assert_eq!(ManifestCodec::open(&same,&bytes,1).unwrap(),m);
 assert!(ManifestCodec::open(&same,&bytes,2).is_err());assert!(RecordCodec::open_manifest(&same,&bytes,1).is_err());
 let mut m2=m.clone();m2.record.binding=allow_roots::Binding::new("test","synthetic-instance","another-root").unwrap();assert!(ManifestCodec::seal(&s,&m2).is_err());
}
#[test]fn direct_rclone_content_key_is_not_internal_preview_key(){
 let p=PublicParameters::generate(1).unwrap();let other=PublicParameters::generate(1).unwrap();assert_ne!(p.salt,other.salt);
 let s=KeySuite::new(SYNTHETIC,&p,&repository_binding()).unwrap();
 let i=Identity{logical_id:file_id(),source_version:hash(b"version"),logical_revision:1,binding_id:binding(),directory_id:directory(),policy_revision:1,domain:Domain::Preview,format:Format::Raw,encrypted:true,key_version:Some(1),plain_len:9,plain_digest:hash(b"synthetic")};
 let encrypted=RecordCodec::seal(&s,&i,b"synthetic").unwrap();
 let direct=RcloneCrypt::new(SYNTHETIC,Some("synthetic direct crypt configured salt")).unwrap();
 let mut plain=vec![];assert!(direct.decrypt(&encrypted[..],&mut plain).is_err());assert!(plain.is_empty());
 let a=RecordCodec::seal(&s,&i,b"synthetic").unwrap();assert_ne!(a,encrypted);
 assert_eq!(RecordCodec::open(&s,&i,&a).unwrap(),b"synthetic");
}
