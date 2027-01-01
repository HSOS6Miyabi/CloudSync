//! Small-object (up to 8 MiB) logical object format and conditional publication contract.
//! Not a streaming large-file implementation. No production backend or key provider is wired.
//! Compatible wire names are recorded separately from opaque immutable object IDs;
//! a mixed manifest-backed namespace is not itself a native rclone remote.
use anyhow::{ensure,Context,Result};
#[cfg(test)] use anyhow::bail;
use serde::{Serialize,Deserialize};
use std::io::Write;
#[cfg(test)] use std::{fs,path::PathBuf};
use crate::{allow_roots::Binding,model::valid_path};
use wps365_sdk::transform::{self,RcloneCrypt,TransformV2,TransformConfigV2,CompressModeV2,RcloneObjectMetadata};
pub const MAX_PLAIN:usize=8*1024*1024;
const MAX_STORED:usize=MAX_PLAIN+1024*1024;
const MAX_MANIFEST:usize=48*1024;
const MAX_METADATA:usize=256*1024;
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]pub enum PlainNaming{LegacyOriginal,RcloneBinSuffix,RcloneNoSuffix}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]pub enum StreamMode{Raw,Gzip,Zstd}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]pub enum Layout{LegacySingle{mode:StreamMode},CompatibleSingle,CompatiblePair{actual_mode:u8}}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectRef{pub wire_name:String,pub id:String,pub size:u64}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record{
 pub version:u32,pub binding:Binding,pub logical_path:String,pub logical_name:String,pub policy_revision:u64,pub logical_size:u64,pub logical_digest:String,pub layout:Layout,pub naming:PlainNaming,pub content_crypt:bool,pub key_version:Option<u32>,pub data:ObjectRef,pub sidecar:Option<ObjectRef>
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest{pub generation:u64,pub record:Record}
pub struct Prepared{record:Record,objects:Vec<(ObjectRef,Vec<u8>)>}
impl Prepared{pub fn record(&self)->&Record{&self.record}}
fn hash(b:&[u8])->String{blake3::hash(b).to_hex().to_string()}
fn check_leaf(n:&str)->Result<()>{ensure!(valid_path(n)&&!n.contains('/'),"invalid logical wire name");Ok(())}
fn wire(inner:&str,naming:PlainNaming)->String{match naming{PlainNaming::RcloneBinSuffix=>format!("{inner}.bin"),_=>inner.into()}}
fn seal(bytes:&[u8],key:Option<&RcloneCrypt>,encrypted:bool)->Result<Vec<u8>>{
 if !encrypted{return Ok(bytes.to_vec())}
 let key=key.context("missing shared content key")?;let mut out=Vec::new();key.encrypt(bytes,&mut out)?;Ok(out)
}
fn unseal(bytes:&[u8],key:Option<&RcloneCrypt>,encrypted:bool)->Result<Vec<u8>>{
 if !encrypted{return Ok(bytes.to_vec())}
 let key=key.context("missing shared content key")?;let mut out=Vec::new();key.decrypt(bytes,&mut out)?;Ok(out)
}
fn object(name:String,bytes:Vec<u8>)->Result<(ObjectRef,Vec<u8>)>{
 check_leaf(&name)?;ensure!(bytes.len()<=MAX_STORED,"stored object exceeds small-object bound");
 Ok((ObjectRef{wire_name:name,id:hash(&bytes),size:bytes.len() as u64},bytes))
}
pub fn prepare_small(binding:Binding,logical_path:&str,plain:&[u8],requested:StreamMode,naming:PlainNaming,encrypted:bool,key:Option<&RcloneCrypt>,key_version:Option<u32>,revision:u64)->Result<Prepared>{
 ensure!(valid_path(logical_path),"invalid logical path");let name=logical_path.rsplit('/').next().context("logical file name")?;check_leaf(name)?;ensure!(plain.len()<=MAX_PLAIN,"use bounded streaming layout for larger files");
 ensure!(naming!=PlainNaming::LegacyOriginal,"legacy original-name layout is read only");
 ensure!(if encrypted{key_version.is_some_and(|v|v!=0)}else{key_version.is_none()},"invalid content key version");
 ensure!(encrypted||naming==PlainNaming::RcloneNoSuffix,"unencrypted name must not receive a crypt suffix");
 let (layout,mut objects) = match requested{
 StreamMode::Raw=>(Layout::CompatibleSingle,vec![object(wire(name,naming),seal(plain,key,encrypted)?)?]),
 mode=>{
   let parts=match mode{StreamMode::Gzip=>transform::compress_rclone_parts(name,plain,6)?,StreamMode::Zstd=>transform::compress_rclone_zstd_parts(name,plain,3)?,_=>unreachable!()};
   let actual=parts.metadata_struct.mode;
   let objects=vec![object(wire(&parts.data_name,naming),seal(&parts.data,key,encrypted)?)?,object(wire(&parts.metadata_name,naming),seal(&parts.metadata,key,encrypted)?)?];
   (Layout::CompatiblePair{actual_mode:actual},objects)
 }
 };
 let data=objects[0].0.clone();let sidecar=objects.get(1).map(|v|v.0.clone());
 let record=Record{version:1,binding,logical_path:logical_path.into(),logical_name:name.into(),policy_revision:revision,logical_size:plain.len() as u64,logical_digest:hash(plain),layout,naming,content_crypt:encrypted,key_version,data,sidecar};
 Ok(Prepared{record,objects:std::mem::take(&mut objects)})
}
fn validate_ref(o:&ObjectRef,b:&[u8])->Result<()>{check_leaf(&o.wire_name)?;ensure!(b.len()<=MAX_STORED&&o.size==b.len() as u64&&o.id==hash(b),"immutable object integrity failure");Ok(())}
struct Bounded{bytes:Vec<u8>,max:usize}
impl Write for Bounded{fn write(&mut self,b:&[u8])->std::io::Result<usize>{if self.bytes.len().checked_add(b.len()).is_none_or(|n|n>self.max){return Err(std::io::Error::other("decoded output exceeds record size"))}self.bytes.extend_from_slice(b);Ok(b.len())}fn flush(&mut self)->std::io::Result<()>{Ok(())}}
/// Missing key version is only a legacy descriptor exception. An explicitly
/// supplied zero is always invalid and must not be mistaken for that exception.
#[doc(hidden)] pub fn recorded_content_key_version_valid(record:&Record)->bool{
 match (record.content_crypt,record.key_version){
  (false,None)=>true,
  (true,Some(v))=>v>0,
  (true,None)=>matches!(record.layout,Layout::LegacySingle{..}),
  _=>false,
 }
}
pub fn decode_small_record(record:&Record,fetch:impl Fn(&ObjectRef)->Result<Vec<u8>>,key:Option<&RcloneCrypt>)->Result<Vec<u8>>{
 ensure!(record.version==1&&record.logical_size<=MAX_PLAIN as u64,"unsupported or oversized recorded format");
 ensure!(valid_path(&record.logical_path)&&record.logical_path.rsplit('/').next()==Some(record.logical_name.as_str()),"logical path mismatch");check_leaf(&record.logical_name)?;
 ensure!(record.data.size<=MAX_STORED as u64&&record.sidecar.as_ref().is_none_or(|r|r.size<=MAX_METADATA as u64+1024),"object descriptor exceeds bound");
 ensure!(record.content_crypt||record.naming!=PlainNaming::RcloneBinSuffix,"inconsistent naming");
 ensure!(recorded_content_key_version_valid(record),"invalid recorded content key version");
 // Reject impossible descriptor/key combinations before any object I/O.
 // These are the existing read-layout rules, not a new format or key resolver.
 ensure!(!record.content_crypt||key.is_some(),"missing shared content key");
 let pair_name=match record.layout{
  Layout::LegacySingle{..}=>{
   ensure!(record.naming==PlainNaming::LegacyOriginal&&record.sidecar.is_none()&&record.data.wire_name==record.logical_name,"legacy descriptor mismatch");None
  },
  Layout::CompatibleSingle=>{
   ensure!(record.naming!=PlainNaming::LegacyOriginal&&record.sidecar.is_none()&&record.data.wire_name==wire(&record.logical_name,record.naming),"single descriptor mismatch");None
  },
  Layout::CompatiblePair{actual_mode}=>{
   ensure!(record.naming!=PlainNaming::LegacyOriginal,"legacy sidecar not inferred");
   let reference=record.sidecar.as_ref().context("missing explicit sidecar")?;
   ensure!(reference.wire_name==wire(&format!("{}.json",record.logical_name),record.naming),"sidecar name mismatch");
   let actual_name=transform::rclone_compress_data_name(&record.logical_name,record.logical_size,actual_mode)?;
   ensure!(record.data.wire_name==wire(&actual_name,record.naming),"data name mismatch");
   Some(actual_name)
  }
 };
 let data=fetch(&record.data)?;validate_ref(&record.data,&data)?;
 let plain_data=unseal(&data,key,record.content_crypt)?;
 let result=match record.layout{
 Layout::LegacySingle{mode}=>{
  let compress=match mode{StreamMode::Raw=>CompressModeV2::Off,StreamMode::Gzip=>CompressModeV2::Gzip,StreamMode::Zstd=>CompressModeV2::Zstd};
  let mut bounded=Bounded{bytes:Vec::new(),max:record.logical_size as usize};if mode==StreamMode::Zstd{let mut decoder=zstd::stream::read::Decoder::new(&plain_data[..])?;decoder.window_log_max(23)?;std::io::copy(&mut decoder,&mut bounded)?;}else{let t=TransformV2::new(TransformConfigV2{encrypt:false,compress,crypt_password:String::new(),crypt_password2:None,gzip_level:6})?;t.decode_reader(&plain_data[..],&mut bounded)?;}bounded.bytes
 },
 Layout::CompatibleSingle=>{
  plain_data
 },
 Layout::CompatiblePair{actual_mode}=>{
  let reference=record.sidecar.as_ref().context("missing explicit sidecar")?;
  let actual_name=pair_name.as_deref().context("missing preflight pair name")?;
  let meta=fetch(reference)?;validate_ref(reference,&meta)?;
  let plain_meta=unseal(&meta,key,record.content_crypt)?;
  ensure!(plain_meta.len()<=MAX_METADATA,"sidecar exceeds bound");
  let parsed:RcloneObjectMetadata=serde_json::from_slice(&plain_meta)?;
  ensure!(parsed.mode==actual_mode&&u64::try_from(parsed.size).ok()==Some(record.logical_size),"recorded metadata mismatch");
  transform::decompress_rclone_parts_bounded(actual_name,&plain_data,&plain_meta,record.logical_size as usize,MAX_METADATA)?
 }
 };
 ensure!(result.len() as u64==record.logical_size&&hash(&result)==record.logical_digest,"logical file integrity failure");
 Ok(result)
}
/// Provided by the authenticated, domain-separated manifest key provider.
/// Never use the Crypt content key directly, and never store a clear manifest.
/// The real key provider remains unwired; no production implementation is exposed.
pub trait ManifestCodec{
 fn authenticated(&self)->bool{false}
 fn seal(&self,m:&Manifest)->Result<Vec<u8>>;
 fn open(&self,raw:&[u8],expected_generation:u64)->Result<Manifest>;
}
pub trait LogicalObjectStore{
 /// Must be checked by the configured adapter against the authorized root and current access.
 fn permits(&self,_binding:&Binding,_logical_path:&str)->bool{false}
 /// Must represent verified immutable object creation AND conditional generation publication.
 fn conditional_publication(&self)->bool{false}
 /// Create-if-absent only; existing content may be accepted only after byte verification.
 fn create_immutable(&self,r:&ObjectRef,b:&[u8])->Result<()>;
 /// Enforce the ObjectRef size and small-object maximum *before* allocating.
 fn read_immutable(&self,r:&ObjectRef)->Result<Vec<u8>>;
 /// A real adapter must provide atomic expected-generation compare-and-publish;
 /// never replace an existing generation or fake capability with a normal PUT.
 fn publish_generation(&self,expected:u64,sealed:&[u8])->Result<()>;
 /// Read the exact immutable generation, enforcing MAX_MANIFEST+1024 before allocation.
 fn read_generation(&self,generation:u64)->Result<Vec<u8>>;
}
pub fn publish_small(store:&impl LogicalObjectStore,prepared:&Prepared,expected:u64,ck:Option<&RcloneCrypt>,mk:&impl ManifestCodec)->Result<Manifest>{
 ensure!(store.conditional_publication(),"backend lacks verified conditional publication");
 ensure!(mk.authenticated(),"missing authenticated manifest codec");
 ensure!(store.permits(&prepared.record.binding,&prepared.record.logical_path),"logical scope not authorized");
 if expected>0{
  let sealed=store.read_generation(expected)?;
  ensure!(sealed.len()<=MAX_MANIFEST+1024,"prior manifest exceeds bound");
  let previous=mk.open(&sealed,expected)?;
  ensure!(previous.generation==expected&&previous.record.binding==prepared.record.binding&&previous.record.logical_path==prepared.record.logical_path,"prior generation or logical scope mismatch");
 }
 // Verify from complete in-memory stage before any actual immutable object write.
 decode_small_record(&prepared.record,|r|prepared.objects.iter().find(|(o,_)|o==r).map(|(_,b)|b.clone()).context("missing staged object"),ck)?;
 for (r,b) in &prepared.objects{store.create_immutable(r,b)?;}
 // Verify actual readback from immutable backend. No commit until both validate.
 decode_small_record(&prepared.record,|r|store.read_immutable(r),ck)?;
 let m=Manifest{generation:expected.checked_add(1).context("generation overflow")?,record:prepared.record.clone()};let sealed=mk.seal(&m)?;ensure!(sealed.len()<=MAX_MANIFEST+1024,"manifest payload too large");store.publish_generation(expected,&sealed)?;Ok(m)
}
/// A reader checks the authenticated generation and current authorization before requesting objects.
pub fn read_committed_small(store:&impl LogicalObjectStore,binding:&Binding,logical_path:&str,generation:u64,ck:Option<&RcloneCrypt>,mk:&impl ManifestCodec)->Result<Vec<u8>>{
 ensure!(mk.authenticated(),"missing authenticated manifest codec");
 ensure!(store.permits(binding,logical_path),"logical scope not authorized");
 let sealed=store.read_generation(generation)?;ensure!(sealed.len()<=MAX_MANIFEST+1024,"manifest exceeds bound");let m=mk.open(&sealed,generation)?;
 ensure!(m.generation==generation&&m.record.binding==*binding&&m.record.logical_path==logical_path,"logical scope not authorized");
 decode_small_record(&m.record,|r|store.read_immutable(r),ck)
}
#[cfg(test)] mod tests{
use super::*;
// Synthetic key only: one bounded authenticated Crypt block, independently
// salted for the manifest. The real key-provider/KDF remains intentionally unwired.
struct ManifestKey(RcloneCrypt);
impl ManifestKey{
 fn derive(password:&str,salt:&str)->Result<Self>{ensure!(!password.is_empty(),"missing shared master");Ok(Self(RcloneCrypt::new(password,Some(salt))?))}
}
impl ManifestCodec for ManifestKey{
 fn authenticated(&self)->bool{true}
 fn seal(&self,m:&Manifest)->Result<Vec<u8>>{let data=serde_json::to_vec(m)?;ensure!(data.len()<=MAX_MANIFEST,"manifest too large");let mut out=Vec::new();self.0.encrypt(&data[..],&mut out)?;Ok(out)}
 fn open(&self,raw:&[u8],generation:u64)->Result<Manifest>{ensure!(raw.len()<=MAX_MANIFEST+1024,"manifest too large");let mut out=Bounded{bytes:vec![],max:MAX_MANIFEST};self.0.decrypt(raw,&mut out)?;let m:Manifest=serde_json::from_slice(&out.bytes)?;ensure!(m.generation==generation,"manifest generation mismatch");Ok(m)}
}
fn binding()->Binding{Binding::new("test","synthetic-instance","synthetic-root").unwrap()}
struct LocalStore{root:PathBuf}
impl LocalStore{
 fn open(root:PathBuf)->Result<Self>{fs::create_dir_all(root.join("objects"))?;fs::create_dir_all(root.join("commits"))?;Ok(Self{root})}
 fn path(&self,r:&ObjectRef)->Result<PathBuf>{ensure!(r.id.len()==64&&r.id.bytes().all(|v|v.is_ascii_hexdigit()),"invalid immutable ID");Ok(self.root.join("objects").join(&r.id))}
 fn atomic_create(&self,target:PathBuf,bytes:&[u8])->Result<()>{let mut stage=tempfile::NamedTempFile::new_in(target.parent().context("staging parent")?)?;stage.write_all(bytes)?;stage.as_file().sync_all()?;stage.persist_noclobber(target).map_err(|e|e.error)?;Ok(())}
}
impl LogicalObjectStore for LocalStore{
 fn permits(&self,b:&Binding,p:&str)->bool{b==&binding()&&valid_path(p)}
 fn conditional_publication(&self)->bool{true}
 fn create_immutable(&self,r:&ObjectRef,b:&[u8])->Result<()>{validate_ref(r,b)?;let p=self.path(r)?;match self.atomic_create(p.clone(),b){Ok(())=>Ok(()),Err(e)if e.downcast_ref::<std::io::Error>().is_some_and(|x|x.kind()==std::io::ErrorKind::AlreadyExists)=>{ensure!(fs::read(p)?==b,"immutable ID collision");Ok(())},Err(e)=>Err(e)}}
 fn read_immutable(&self,r:&ObjectRef)->Result<Vec<u8>>{let p=self.path(r)?;ensure!(fs::metadata(&p)?.len()<=MAX_STORED as u64,"object too large");let b=fs::read(p)?;validate_ref(r,&b)?;Ok(b)}
 fn publish_generation(&self,expected:u64,sealed:&[u8])->Result<()>{if expected>0{ensure!(self.root.join("commits").join(expected.to_string()).is_file(),"missing parent generation")}ensure!(sealed.len()<=MAX_MANIFEST+1024,"sealed manifest too large");self.atomic_create(self.root.join("commits").join(expected.checked_add(1).context("generation overflow")?.to_string()),sealed)}
 fn read_generation(&self,generation:u64)->Result<Vec<u8>>{let p=self.root.join("commits").join(generation.to_string());ensure!(fs::metadata(&p)?.len()<=MAX_MANIFEST as u64+1024,"manifest too large");Ok(fs::read(p)?)}
}
fn fixture(label:&str)->PathBuf{let d=std::env::temp_dir().join(format!("dot-logical-adapter-{}-{label}",std::process::id()));assert!(!d.exists());fs::create_dir(&d).unwrap();d}
fn keys()->(RcloneCrypt,ManifestKey){(RcloneCrypt::new("synthetic-pw",Some("synthetic-salt")).unwrap(),ManifestKey::derive("synthetic-pw","CloudSync manifest separate synthetic salt v1").unwrap())}
#[test]fn legacy_explicit_zero_key_version_rejected_before_fetch(){
 let bytes=b"opaque synthetic stored bytes".to_vec();
 let r=Record{version:1,binding:binding(),logical_path:"zero.txt".into(),logical_name:"zero.txt".into(),policy_revision:0,logical_size:3,logical_digest:hash(b"abc"),layout:Layout::LegacySingle{mode:StreamMode::Raw},naming:PlainNaming::LegacyOriginal,content_crypt:true,key_version:Some(0),data:object("zero.txt".into(),bytes).unwrap().0,sidecar:None};
 let calls=std::cell::Cell::new(0);
 let e=decode_small_record(&r,|_|{calls.set(calls.get()+1);Ok(Vec::new())},None).unwrap_err();
 assert!(e.to_string().contains("invalid recorded content key version"));assert_eq!(calls.get(),0);
 let mut compatible=r.clone();compatible.key_version=None;
 assert!(recorded_content_key_version_valid(&compatible)); // historical missing field still allowed
 compatible.key_version=Some(1);assert!(recorded_content_key_version_valid(&compatible));
 compatible.layout=Layout::CompatibleSingle;compatible.key_version=None;
 assert!(!recorded_content_key_version_valid(&compatible));
}

#[test]fn small_read_preflights_existing_layout_and_key_before_fetch(){
 let plain=b"ordinary synthetic content ".repeat(4096);let (ck,_)=keys();
 let clear=prepare_small(binding(),"file.multi.txt",&plain,StreamMode::Raw,PlainNaming::RcloneNoSuffix,false,None,None,1).unwrap();
 let encrypted=prepare_small(binding(),"file.multi.txt",&plain,StreamMode::Raw,PlainNaming::RcloneNoSuffix,true,Some(&ck),Some(1),1).unwrap();
 let pair=prepare_small(binding(),"file.multi.txt",&plain,StreamMode::Gzip,PlainNaming::RcloneNoSuffix,true,Some(&ck),Some(1),1).unwrap();
 assert_eq!(pair.record.layout,Layout::CompatiblePair{actual_mode:2});
 // Real synthetic prepared bytes and no-suffix naming are unchanged.
 for (p,k) in [(&clear,None),(&clear,Some(&ck)),(&encrypted,Some(&ck)),(&pair,Some(&ck))]{
  let calls=std::cell::Cell::new(0);
  let value=decode_small_record(&p.record,|r|{calls.set(calls.get()+1);p.objects.iter().find(|(o,_)|o==r).map(|(_,b)|b.clone()).context("missing synthetic object")},k).unwrap();
  assert_eq!(value,plain);assert_eq!(calls.get(),p.objects.len());
 }
 let mut legacy=clear.record.clone();legacy.naming=PlainNaming::LegacyOriginal;legacy.layout=Layout::LegacySingle{mode:StreamMode::Raw};
 assert_eq!(decode_small_record(&legacy,|_|Ok(clear.objects[0].1.clone()),None).unwrap(),plain);
 let mut cases:Vec<(Record,Option<&RcloneCrypt>,&str)>=vec![(encrypted.record.clone(),None,"missing shared content key"),(pair.record.clone(),None,"missing shared content key")];
 let mut bad=legacy.clone();bad.naming=PlainNaming::RcloneNoSuffix;cases.push((bad,None,"legacy descriptor mismatch"));
 let mut bad=legacy.clone();bad.content_crypt=true;cases.push((bad,None,"missing shared content key")); // old absent key version remains format-valid
 let mut bad=clear.record.clone();bad.data.wire_name.push_str(".wrong");cases.push((bad,None,"single descriptor mismatch"));
 let mut bad=clear.record.clone();bad.sidecar=pair.record.sidecar.clone();cases.push((bad,None,"single descriptor mismatch"));
 let mut bad=pair.record.clone();bad.naming=PlainNaming::LegacyOriginal;cases.push((bad,Some(&ck),"legacy sidecar not inferred"));
 let mut bad=pair.record.clone();bad.sidecar=None;cases.push((bad,Some(&ck),"missing explicit sidecar"));
 let mut bad=pair.record.clone();bad.sidecar.as_mut().unwrap().wire_name.push_str(".wrong");cases.push((bad,Some(&ck),"sidecar name mismatch"));
 let mut bad=pair.record.clone();bad.layout=Layout::CompatiblePair{actual_mode:255};cases.push((bad,Some(&ck),"unsupported rclone compress mode"));
 let mut bad=pair.record.clone();bad.data.wire_name.push_str(".wrong");cases.push((bad,Some(&ck),"data name mismatch"));
 for (record,key,expected) in cases{
  let calls=std::cell::Cell::new(0);
  let err=decode_small_record(&record,|_|{calls.set(calls.get()+1);bail!("unexpected fetch")},key).unwrap_err();
  assert!(err.to_string().contains(expected),"{err:?}");assert_eq!(calls.get(),0);
 }
 // Valid descriptor must still fetch, and genuine read failure must propagate.
 let calls=std::cell::Cell::new(0);
 let err=decode_small_record(&clear.record,|_|{calls.set(calls.get()+1);bail!("synthetic data unavailable")},None).unwrap_err();
 assert!(err.to_string().contains("synthetic data unavailable"));assert_eq!(calls.get(),1);
 let calls=std::cell::Cell::new(0);
 let err=decode_small_record(&pair.record,|r|{calls.set(calls.get()+1);if r==&pair.record.data{Ok(pair.objects[0].1.clone())}else{bail!("synthetic sidecar unavailable")}},Some(&ck)).unwrap_err();
 assert!(err.to_string().contains("synthetic sidecar unavailable"));assert_eq!(calls.get(),2);
}

#[test]fn small_publication_refuses_wrong_prior_generation_before_any_immutable_write(){
 use std::cell::Cell;
 struct FaultStore{reads:Cell<u32>,writes:Cell<u32>,publishes:Cell<u32>,sealed_len:usize}
 impl LogicalObjectStore for FaultStore{
  fn permits(&self,_:&Binding,_:&str)->bool{true}
  fn conditional_publication(&self)->bool{true}
  fn create_immutable(&self,_:&ObjectRef,_:&[u8])->Result<()>{self.writes.set(self.writes.get()+1);anyhow::bail!("unexpected immutable write")}
  fn read_immutable(&self,_:&ObjectRef)->Result<Vec<u8>>{anyhow::bail!("unexpected object read")}
  fn publish_generation(&self,_:u64,_:&[u8])->Result<()>{self.publishes.set(self.publishes.get()+1);anyhow::bail!("unexpected publication")}
  fn read_generation(&self,_:u64)->Result<Vec<u8>>{self.reads.set(self.reads.get()+1);Ok(vec![0;self.sealed_len])}
 }
 struct FaultCodec{previous:Manifest,opens:Cell<u32>}
 impl ManifestCodec for FaultCodec{
  fn authenticated(&self)->bool{true} // test-only defective adapter model
  fn seal(&self,_:&Manifest)->Result<Vec<u8>>{anyhow::bail!("unexpected manifest seal")}
  fn open(&self,_:&[u8],_:u64)->Result<Manifest>{self.opens.set(self.opens.get()+1);Ok(self.previous.clone())}
 }
 let prepared=prepare_small(binding(),"document.txt",b"synthetic",StreamMode::Raw,PlainNaming::RcloneNoSuffix,false,None,None,1).unwrap();
 let store=FaultStore{reads:Cell::new(0),writes:Cell::new(0),publishes:Cell::new(0),sealed_len:1};
 let codec=FaultCodec{previous:Manifest{generation:1,record:prepared.record().clone()},opens:Cell::new(0)};
 let e=publish_small(&store,&prepared,2,None,&codec).unwrap_err();
 assert!(e.to_string().contains("prior generation or logical scope mismatch"));
 assert_eq!((store.reads.get(),codec.opens.get(),store.writes.get(),store.publishes.get()),(1,1,0,0));
 let oversized=FaultStore{reads:Cell::new(0),writes:Cell::new(0),publishes:Cell::new(0),sealed_len:MAX_MANIFEST+1025};
 let codec=FaultCodec{previous:Manifest{generation:2,record:prepared.record().clone()},opens:Cell::new(0)};
 let e=publish_small(&oversized,&prepared,2,None,&codec).unwrap_err();
 assert!(e.to_string().contains("prior manifest exceeds bound"));
 assert_eq!((oversized.reads.get(),codec.opens.get(),oversized.writes.get(),oversized.publishes.get()),(1,0,0,0));
}
#[test]fn official_fixed_legacy_vector_original_name_read_and_no_fallback(){
 let text="52434C4F4E450000634198481419B59B3F7FF9CF206EFF01023107679C2A3DC21E1277285BD8E3574CEC90A3B1CC5659DA4A0754C830DE014905A0357BFF54379FA5";
 let bytes=(0..text.len()).step_by(2).map(|i|u8::from_str_radix(&text[i..i+2],16).unwrap()).collect::<Vec<_>>();
 let plain=b"hello crypt world!";let r=Record{version:1,binding:binding(),logical_path:"hello.txt".into(),logical_name:"hello.txt".into(),policy_revision:0,logical_size:plain.len() as u64,logical_digest:hash(plain),layout:Layout::LegacySingle{mode:StreamMode::Raw},naming:PlainNaming::LegacyOriginal,content_crypt:true,key_version:None,data:object("hello.txt".into(),bytes.clone()).unwrap().0,sidecar:None};
 let ck=RcloneCrypt::new("test-password",Some("test-salt")).unwrap();assert_eq!(decode_small_record(&r,|_|Ok(bytes.clone()),Some(&ck)).unwrap(),plain);
 let wrong=RcloneCrypt::new("wrong",Some("test-salt")).unwrap();assert!(decode_small_record(&r,|_|Ok(bytes.clone()),Some(&wrong)).is_err());
 assert!(prepare_small(binding(),"hello.txt",plain,StreamMode::Raw,PlainNaming::LegacyOriginal,true,Some(&ck),Some(1),1).is_err());
 let mut bad=r.clone();bad.version=999;assert!(decode_small_record(&bad,|_|Ok(bytes.clone()),Some(&ck)).is_err());
 assert!(prepare_small(binding(),"new.txt",plain,StreamMode::Raw,PlainNaming::RcloneBinSuffix,true,Some(&ck),None,1).is_err());
}
#[test]fn sidecar_pair_both_encrypted_and_raw_fallback(){
 let (ck,mk)=keys();let dir=fixture("pair");let store=LocalStore::open(dir.clone()).unwrap();
 let plain=vec![b'x';2*1024*1024+31];
 for (mode,naming,encrypted) in [(StreamMode::Raw,PlainNaming::RcloneBinSuffix,true),(StreamMode::Gzip,PlainNaming::RcloneBinSuffix,true),(StreamMode::Zstd,PlainNaming::RcloneBinSuffix,true),(StreamMode::Zstd,PlainNaming::RcloneNoSuffix,false)]{
  let p=prepare_small(binding(),"document.txt",&plain,mode,naming,encrypted,Some(&ck),if encrypted{Some(1)}else{None},1).unwrap();
  assert!(p.record.data.wire_name.starts_with("document.txt"));
  if encrypted{for (_,b) in &p.objects{assert!(b.starts_with(b"RCLONE\0\0"));}}
  assert_eq!(decode_small_record(&p.record,|r|p.objects.iter().find(|(o,_)|o==r).map(|(_,b)|b.clone()).context("missing staged"),Some(&ck)).unwrap(),plain);
  if let Layout::CompatiblePair{actual_mode}=p.record.layout{
    // Cross-check prepared pair using SDK's independent public compat helper and direct Crypt unwrap.
    let n=transform::rclone_compress_data_name("document.txt",plain.len() as u64,actual_mode).unwrap();
    let data=unseal(&p.objects[0].1,Some(&ck),encrypted).unwrap();
    let meta=unseal(&p.objects[1].1,Some(&ck),encrypted).unwrap();
    assert_eq!(transform::decompress_rclone_parts(&n,&data,&meta).unwrap(),plain);
  }
 }
 let noise=(0..4096).flat_map(|i|blake3::hash(&(i as u64).to_le_bytes()).as_bytes().to_vec()).collect::<Vec<_>>();
 let p=prepare_small(binding(),"noise.bin",&noise,StreamMode::Zstd,PlainNaming::RcloneBinSuffix,true,Some(&ck),Some(1),1).unwrap();
 assert_eq!(p.record.layout,Layout::CompatiblePair{actual_mode:0});assert_eq!(p.record.data.wire_name,"noise.bin.bin.bin");
 assert_eq!(p.record.sidecar.as_ref().unwrap().wire_name,"noise.bin.json.bin");
 let m=publish_small(&store,&p,0,Some(&ck),&mk).unwrap();assert_eq!(m.generation,1);
 let reopened=LocalStore::open(dir.clone()).unwrap();let sealed=reopened.read_generation(1).unwrap();assert!(!sealed.windows(b"noise.bin".len()).any(|w|w==b"noise.bin"));
 let m2=mk.open(&sealed,1).unwrap();assert_eq!(decode_small_record(&m2.record,|r|reopened.read_immutable(r),Some(&ck)).unwrap(),noise);
 assert_eq!(read_committed_small(&reopened,&binding(),"noise.bin",1,Some(&ck),&mk).unwrap(),noise);
 assert!(read_committed_small(&reopened,&binding(),"wrong.bin",1,Some(&ck),&mk).is_err());
 assert!(mk.open(&sealed,2).is_err());let other=ManifestKey::derive("wrong","CloudSync manifest separate synthetic salt v1").unwrap();assert!(other.open(&sealed,1).is_err());
 // Unpublished staged objects and a losing conditional commit never modify generation 1.
 let old=sealed.clone();let next=prepare_small(binding(),"new.txt",b"candidate",StreamMode::Raw,PlainNaming::RcloneBinSuffix,true,Some(&ck),Some(1),2).unwrap();
 assert!(publish_small(&store,&next,0,Some(&ck),&mk).is_err());assert_eq!(store.read_generation(1).unwrap(),old);
 let missing=p.record.sidecar.clone().unwrap();assert!(decode_small_record(&p.record,|r|if r==&missing{bail!("missing sidecar")}else{store.read_immutable(r)},Some(&ck)).is_err());
 println!("encrypted sidecar, raw fallback, cross-reader evidence={}",dir.display());
}
struct Unsupported;
impl LogicalObjectStore for Unsupported{
 fn conditional_publication(&self)->bool{false}
 fn create_immutable(&self,_:&ObjectRef,_:&[u8])->Result<()>{panic!("must not write")}
 fn read_immutable(&self,_:&ObjectRef)->Result<Vec<u8>>{panic!("must not read")}
 fn publish_generation(&self,_:u64,_:&[u8])->Result<()>{panic!("must not commit")}
 fn read_generation(&self,_:u64)->Result<Vec<u8>>{panic!("must not read")}
}
#[test]fn unsupported_fails_before_writes(){let(ck,mk)=keys();let p=prepare_small(binding(),"x.txt",b"sample",StreamMode::Gzip,PlainNaming::RcloneBinSuffix,true,Some(&ck),Some(1),1).unwrap();assert!(publish_small(&Unsupported,&p,0,Some(&ck),&mk).is_err());assert!(read_committed_small(&Unsupported,&binding(),"x.txt",1,Some(&ck),&mk).is_err());}

#[test]fn race_worker(){
 let Ok(root)=std::env::var("CS_LOGICAL_TEST_ROOT")else{return};
 let mode=std::env::var("CS_LOGICAL_TEST_MODE").unwrap();let store=LocalStore::open(PathBuf::from(root)).unwrap();let(ck,mk)=keys();
 if mode=="reader"{let result=read_committed_small(&store,&binding(),"shared.txt",1,Some(&ck),&mk).unwrap();assert!(result==vec![b'A';65536]||result==vec![b'B';65536]);println!("INDEPENDENT_READ_OK");return}
 let bytes=vec![if mode=="A"{b'A'}else{b'B'};65536];let p=prepare_small(binding(),"shared.txt",&bytes,StreamMode::Zstd,PlainNaming::RcloneBinSuffix,true,Some(&ck),Some(1),1).unwrap();match publish_small(&store,&p,0,Some(&ck),&mk){Ok(_)=>println!("COMMIT_WIN"),Err(e)if e.downcast_ref::<std::io::Error>().is_some_and(|x|x.kind()==std::io::ErrorKind::AlreadyExists)=>println!("COMMIT_CONFLICT"),Err(e)=>panic!("{e}")}
}
#[test]fn actual_two_publishers_one_reader(){
 use std::process::{Command,Stdio};
 let root=fixture("race");let _store=LocalStore::open(root.clone()).unwrap();let exe=std::env::current_exe().unwrap();
 let run=|m:&str|Command::new(&exe).args(["--exact","logical_object::tests::race_worker","--nocapture"]).env("CS_LOGICAL_TEST_ROOT",&root).env("CS_LOGICAL_TEST_MODE",m).stdout(Stdio::piped()).spawn().unwrap();
 let (a,b)=(run("A"),run("B"));let logs=[a.wait_with_output().unwrap(),b.wait_with_output().unwrap()];assert!(logs.iter().all(|x|x.status.success()));
 assert_eq!(logs.iter().filter(|x|String::from_utf8_lossy(&x.stdout).contains("COMMIT_WIN")).count(),1);
 assert_eq!(logs.iter().filter(|x|String::from_utf8_lossy(&x.stdout).contains("COMMIT_CONFLICT")).count(),1);
 let c=run("reader").wait_with_output().unwrap();assert!(c.status.success()&&String::from_utf8_lossy(&c.stdout).contains("INDEPENDENT_READ_OK"));
 println!("encrypted pair CAS and independent reader evidence={}",root.display());
}

}
