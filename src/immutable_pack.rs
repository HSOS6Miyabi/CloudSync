//! Immutable small-file/preview pack format, conditional publication and GC planning.
//! No production backend, key provider, or automatic deletion is wired.
//! Payload records are independently encoded/authenticated, footer and manifest use separate domains.
//! A caller must prove range and conditional-publication semantics, and provide current authorization.
use anyhow::{ensure,Context,Result};
use serde::{Serialize,Deserialize};
use std::{collections::{BTreeMap,BTreeSet},fs::{self,File},io::{Read,Seek,SeekFrom,Write},path::{Path,PathBuf}};
use wps365_sdk::transform::{self,TransformV2,TransformConfigV2,CompressModeV2,CsCompHeader,CS_COMP_HEADER_SIZE};
#[cfg(test)] use wps365_sdk::transform::RcloneCrypt;
#[path="preview_authority_fence.rs"] mod preview_authority_fence;
pub(crate) use preview_authority_fence::ObservedPreviewAuthority;
const MIB:usize=1024*1024;
pub const MAX_RECORD:usize=8*MIB;
pub const DEFAULT_DATA_TARGET:usize=16*MIB;
pub const DEFAULT_PREVIEW_SOFT:usize=768*1024;
pub const DEFAULT_PREVIEW_HARD:usize=MIB;
const MAX_MANIFEST:usize=16*MIB;
const MAX_MANIFEST_STORED:usize=MAX_MANIFEST+65536;
const MAX_FOOTER:usize=MIB+4096;
const TRAILER_MAGIC:&[u8;8]=b"CSPK1IDX";
#[derive(Clone,Copy,Debug,Eq,PartialEq,PartialOrd,Ord,Serialize,Deserialize)]pub enum Domain{Data,Preview}
#[derive(Clone,Copy,Debug,Eq,PartialEq,Serialize,Deserialize)]pub enum Format{Raw,Gzip,Zstd}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity{pub logical_id:String,pub source_version:String,pub logical_revision:u64,pub binding_id:String,pub directory_id:String,pub policy_revision:u64,pub domain:Domain,pub format:Format,pub encrypted:bool,pub key_version:Option<u32>,pub plain_len:u64,pub plain_digest:String}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry{pub identity:Identity,pub placement:Placement,pub pack_id:String,pub offset:u64,pub stored_len:u64,pub stored_digest:String}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackInfo{pub domain:Domain,pub class:PackClass,pub id:String,pub len:u64,pub payload_len:u64}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Placement{pub parent_id:String,pub temperature:u8}
#[derive(Clone,Debug,Eq,PartialEq,Ord,PartialOrd,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackClass{pub domain:Domain,pub binding_id:String,pub parent_id:String,pub directory_id:Option<String>,pub policy_revision:u64,pub key_version:Option<u32>,pub encrypted:bool,pub temperature:u8}
#[derive(Clone,Copy,Debug)]pub enum GroupMode{Directory,SmallSiblings{max_dir_bytes:usize}}
impl PackClass{
 fn from_record(e:&Encoded,mode:GroupMode)->Self{Self{domain:e.identity.domain,binding_id:e.identity.binding_id.clone(),parent_id:e.placement.parent_id.clone(),directory_id:if matches!(mode,GroupMode::Directory){Some(e.identity.directory_id.clone())}else{None},policy_revision:e.identity.policy_revision,key_version:e.identity.key_version,encrypted:e.identity.encrypted,temperature:e.placement.temperature}}
 fn matches(&self,i:&Identity,p:&Placement)->bool{self.domain==i.domain&&self.binding_id==i.binding_id&&self.parent_id==p.parent_id&&self.directory_id.as_ref().is_none_or(|d|d==&i.directory_id)&&self.policy_revision==i.policy_revision&&self.key_version==i.key_version&&self.encrypted==i.encrypted&&self.temperature==p.temperature}
}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Footer{version:u32,domain:Domain,class:PackClass,payload_len:u64,entries:Vec<Entry>}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tombstone{pub logical_revision:u64,pub source_version:String}
#[derive(Clone,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest{pub generation:u64,pub binding_id:String,pub entries:BTreeMap<String,Entry>,pub packs:BTreeMap<String,PackInfo>,pub tombstones:BTreeMap<String,Tombstone>}
pub struct Encoded{identity:Identity,placement:Placement,bytes:Vec<u8>}
impl Encoded {
 pub(crate) fn directory_id(&self)->&str{&self.identity.directory_id}
 /// The exact stored bytes of a committed entry, for a move into a new pack.
 pub(crate) fn from_stored(e:&Entry,bytes:Vec<u8>)->Result<Self>{ensure!(bytes.len() as u64==e.stored_len&&hash(&bytes)==e.stored_digest,"corrupt live stored record");Ok(Self{identity:e.identity.clone(),placement:e.placement.clone(),bytes})}
}
impl Encoded {pub fn with_placement(mut self,placement:Placement)->Result<Self>{ensure!(opaque(&placement.parent_id),"invalid stable parent hint");self.placement=placement;Ok(self)}}
fn hash(b:&[u8])->String{blake3::hash(b).to_hex().to_string()}
fn opaque(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit())}
fn stream_mode(f:Format)->CompressModeV2{match f{Format::Raw=>CompressModeV2::Off,Format::Gzip=>CompressModeV2::Gzip,Format::Zstd=>CompressModeV2::Zstd}}
// A pack record names its codec in the authenticated identity, so its payload
// is the bare frame. CSCOMP framing belongs to single remote objects only.
fn compress_record(f:Format,level:u32,plain:&[u8])->Result<Option<Vec<u8>>>{
 let mut out=Vec::new();
 match f{
  Format::Raw=>return Ok(None),
  Format::Gzip=>{transform::gzip_compress(plain,&mut out,level)?;}
  Format::Zstd=>{transform::zstd_compress(plain,&mut out,level)?;}
 }
 Ok(Some(out))
}
fn decompress_record(identity:&Identity,compressed:&[u8])->Result<Vec<u8>>{
 let mut out=Limited{bytes:vec![],limit:identity.plain_len as usize};
 if identity.format==Format::Zstd{
  // Some v14 builds framed Zstd records with the single-object header.
  let frame=match CsCompHeader::parse(compressed){
   Some(h)=>{ensure!(h.codec==CompressModeV2::Zstd&&h.original_len==identity.plain_len,"pack record header mismatch");&compressed[CS_COMP_HEADER_SIZE..]}
   None=>compressed,
  };
  let mut decoder=zstd::stream::read::Decoder::new(frame)?;decoder.window_log_max(23)?;std::io::copy(&mut decoder,&mut out)?;
 }else{
  TransformV2::new(TransformConfigV2{encrypt:false,compress:stream_mode(identity.format),crypt_password:String::new(),crypt_password2:None,gzip_level:6})?.decode_reader(compressed,&mut out)?;
 }
 Ok(out.bytes)
}
pub trait RecordCodec{
 // Must reject wrong/missing keys and authenticate the complete identity context.
 fn seal(&self,identity:&Identity,bytes:&[u8])->Result<Vec<u8>>;
 fn open(&self,identity:&Identity,bytes:&[u8])->Result<Vec<u8>>;
 fn authenticated(&self,_domain:Domain,_key_version:u32)->bool{false}
 fn seal_footer(&self,class:&PackClass,bytes:&[u8])->Result<Vec<u8>>;
 fn open_footer(&self,class:&PackClass,bytes:&[u8])->Result<Vec<u8>>;
 fn authenticated_index(&self,_class:&PackClass)->bool{false}
 fn authenticated_manifest(&self)->bool{false}
 fn seal_manifest(&self,m:&Manifest)->Result<Vec<u8>>;
 fn open_manifest(&self,bytes:&[u8],generation:u64)->Result<Manifest>;
 /// Explicit V2 authenticated reference codec; legacy and Preview adapters
 /// remain unavailable. Ordinary codec contracts and hot paths unchanged.
 fn seal_reference_manifest(&self,_:&reference_lifecycle::ReferenceManifest)->Result<Vec<u8>>{anyhow::bail!("authenticated reference manifest codec unavailable")}
 fn open_reference_manifest(&self,_:&[u8],_:u64)->Result<reference_lifecycle::ReferenceManifest>{anyhow::bail!("authenticated reference manifest codec unavailable")}
}
#[cfg(test)]
struct TestCodec{data:Option<RcloneCrypt>,preview:Option<RcloneCrypt>,data_footer:RcloneCrypt,preview_footer:RcloneCrypt,manifest:RcloneCrypt}
#[cfg(test)]
impl TestCodec{
 fn new(with_data:bool)->Result<Self>{Ok(Self{data:if with_data{Some(RcloneCrypt::new("synthetic master",Some("test data salt only"))?)}else{None},preview:Some(RcloneCrypt::new("synthetic master",Some("test preview independent salt"))?),data_footer:RcloneCrypt::new("synthetic master",Some("test data index distinct salt"))?,preview_footer:RcloneCrypt::new("synthetic master",Some("test preview index distinct salt"))?,manifest:RcloneCrypt::new("synthetic master",Some("test manifest distinct salt"))?})}
 fn key(&self,d:Domain)->Option<&RcloneCrypt>{match d{Domain::Data=>self.data.as_ref(),Domain::Preview=>self.preview.as_ref()}}
}
#[cfg(test)]
impl RecordCodec for TestCodec{
 fn authenticated(&self,d:Domain,v:u32)->bool{v==1&&self.key(d).is_some()}
 fn authenticated_index(&self,_:&PackClass)->bool{true}
 fn seal_footer(&self,c:&PackClass,b:&[u8])->Result<Vec<u8>>{let k=match c.domain{Domain::Data=>&self.data_footer,Domain::Preview=>&self.preview_footer};let mut out=Vec::new();k.encrypt(b,&mut out)?;Ok(out)}
 fn open_footer(&self,c:&PackClass,b:&[u8])->Result<Vec<u8>>{let k=match c.domain{Domain::Data=>&self.data_footer,Domain::Preview=>&self.preview_footer};let mut out=Limited{bytes:vec![],limit:MAX_FOOTER};k.decrypt(b,&mut out)?;Ok(out.bytes)}
 fn authenticated_manifest(&self)->bool{true}
 fn seal_manifest(&self,m:&Manifest)->Result<Vec<u8>>{let data=serde_json::to_vec(m)?;ensure!(data.len()<=MAX_MANIFEST,"manifest too large");let mut out=Vec::new();self.manifest.encrypt(&data[..],&mut out)?;Ok(out)}
 fn open_manifest(&self,b:&[u8],g:u64)->Result<Manifest>{ensure!(b.len()<=MAX_MANIFEST_STORED,"manifest too large");let mut clear=Limited{bytes:vec![],limit:MAX_MANIFEST};self.manifest.decrypt(b,&mut clear)?;let m:Manifest=serde_json::from_slice(&clear.bytes)?;ensure!(m.generation==g,"generation mismatch");Ok(m)}
 fn seal(&self,identity:&Identity,bytes:&[u8])->Result<Vec<u8>>{
  if !identity.encrypted{return Ok(bytes.to_vec())}
  let context=serde_json::to_vec(identity)?;let mut input=(context.len() as u32).to_le_bytes().to_vec();input.extend(context);input.extend(bytes);
  let mut out=Vec::new();self.key(identity.domain).context("missing domain key")?.encrypt(&input[..],&mut out)?;Ok(out)
 }
 fn open(&self,identity:&Identity,bytes:&[u8])->Result<Vec<u8>>{
  if !identity.encrypted{return Ok(bytes.to_vec())}
  let mut raw=Vec::new();self.key(identity.domain).context("missing domain key")?.decrypt(bytes,&mut raw)?;
  ensure!(raw.len()>=4,"truncated authenticated context");let n=u32::from_le_bytes(raw[..4].try_into()?) as usize;let end=n.checked_add(4).context("context overflow")?;
  ensure!(end<=raw.len()&&raw[4..end]==serde_json::to_vec(identity)?,"wrong authenticated record identity");
  Ok(raw[end..].to_vec())
 }
}
#[cfg(test)]
fn prepare(id:String,source_version:String,logical_revision:u64,revision:u64,domain:Domain,desired:Format,encrypted:bool,key_version:Option<u32>,plain:&[u8],codec:&impl RecordCodec)->Result<Encoded>{
 prepare_scoped(id,source_version,logical_revision,revision,hash(b"binding"),hash(b"directory"),Placement{parent_id:hash(b"parent"),temperature:1},domain,desired,encrypted,key_version,plain,codec)
}
pub fn prepare_scoped(id:String,source_version:String,logical_revision:u64,revision:u64,binding_id:String,directory_id:String,placement:Placement,domain:Domain,desired:Format,encrypted:bool,key_version:Option<u32>,plain:&[u8],codec:&impl RecordCodec)->Result<Encoded>{
 prepare_scoped_at_level(id,Some(source_version),logical_revision,revision,binding_id,directory_id,placement,domain,desired,encrypted,key_version,plain,codec,6)
}
// None selects content-addressed source versions. A caller-supplied version
// remains independent of the integrity digest computed from the actual bytes.
pub(crate) fn prepare_scoped_at_level(id:String,source_version:Option<String>,logical_revision:u64,revision:u64,binding_id:String,directory_id:String,placement:Placement,domain:Domain,desired:Format,encrypted:bool,key_version:Option<u32>,plain:&[u8],codec:&impl RecordCodec,level:u32)->Result<Encoded>{
 ensure!(opaque(&id)&&source_version.as_deref().is_none_or(opaque)&&opaque(&binding_id)&&opaque(&directory_id)&&opaque(&placement.parent_id)&&logical_revision>0&&plain.len()<=MAX_RECORD,"invalid record identity/size");
 ensure!(domain!=Domain::Preview||encrypted,"preview must be encrypted");
 ensure!(if encrypted{key_version.is_some_and(|v|v!=0&&codec.authenticated(domain,v))}else{key_version.is_none()},"missing domain key/version");
 // Previews arrive encoded by the renderer; no unnecessary recompression.
 let requested=if domain==Domain::Preview{Format::Raw}else{desired};
 ensure!(wps365_sdk::transform::valid_compression_level(stream_mode(desired),level),"invalid compression level for pack format");
 let compressed=compress_record(requested,level,plain)?;
 let(format,actual)=match compressed.as_deref(){
  Some(data) if (data.len() as u128)*10<(plain.len() as u128)*9=>(requested,data),
  _=>(Format::Raw,plain),
 };
 let plain_digest=hash(plain);
 let source_version=source_version.unwrap_or_else(||plain_digest.clone());
 let identity=Identity{logical_id:id,source_version,logical_revision,binding_id,directory_id,policy_revision:revision,domain,format,encrypted,key_version,plain_len:plain.len() as u64,plain_digest};
 let mut bytes=vec![1];bytes.extend(codec.seal(&identity,actual)?);ensure!(bytes.len()<=MAX_RECORD+MIB,"sealed record too large");Ok(Encoded{identity,placement,bytes})
}
#[cfg(test)]
mod raw_copy_equivalence_tests{
 use super::*;
 use std::cell::RefCell;
 // Exact pre-change selection/validation oracle. Only the test name differs.
fn prepare_scoped_before_raw_copy_reduction(id:String,source_version:String,logical_revision:u64,revision:u64,binding_id:String,directory_id:String,placement:Placement,domain:Domain,desired:Format,encrypted:bool,key_version:Option<u32>,plain:&[u8],codec:&impl RecordCodec)->Result<Encoded>{
 ensure!(opaque(&id)&&opaque(&source_version)&&opaque(&binding_id)&&opaque(&directory_id)&&opaque(&placement.parent_id)&&logical_revision>0&&plain.len()<=MAX_RECORD,"invalid record identity/size");
 ensure!(domain!=Domain::Preview||encrypted,"preview must be encrypted");
 ensure!(if encrypted{key_version.is_some_and(|v|v!=0&&codec.authenticated(domain,v))}else{key_version.is_none()},"missing domain key/version");
 // Previews arrive encoded by the renderer; no unnecessary recompression.
 let requested=if domain==Domain::Preview{Format::Raw}else{desired};
 let compressed=compress_record(requested,6,plain)?.unwrap_or_else(||plain.to_vec());
 let format=if requested!=Format::Raw&&(compressed.len() as u128)*10<(plain.len() as u128)*9{requested}else{Format::Raw};
 let actual=if format==Format::Raw{plain}else{&compressed};
 let identity=Identity{logical_id:id,source_version,logical_revision,binding_id,directory_id,policy_revision:revision,domain,format,encrypted,key_version,plain_len:plain.len() as u64,plain_digest:hash(plain)};
 let mut bytes=vec![1];bytes.extend(codec.seal(&identity,actual)?);ensure!(bytes.len()<=MAX_RECORD+MIB,"sealed record too large");Ok(Encoded{identity,placement,bytes})
}
 #[derive(Default)]
 struct SealWitness{calls:RefCell<Vec<(Identity,Vec<u8>)>>}
 // Deterministic test-only observation at the real seal input boundary. The
 // returned digest is not ciphertext and cannot be opened or published.
 impl RecordCodec for SealWitness{
  fn authenticated(&self,_:Domain,key:u32)->bool{key==1}
  fn seal(&self,i:&Identity,b:&[u8])->Result<Vec<u8>>{
   self.calls.borrow_mut().push((i.clone(),b.to_vec()));
   let mut digest=blake3::Hasher::new();digest.update(&serde_json::to_vec(i)?);digest.update(b);Ok(digest.finalize().as_bytes().to_vec())
  }
  fn open(&self,_:&Identity,_:&[u8])->Result<Vec<u8>>{anyhow::bail!("witness cannot open")}
  fn seal_footer(&self,_:&PackClass,_:&[u8])->Result<Vec<u8>>{anyhow::bail!("witness cannot publish")}
  fn open_footer(&self,_:&PackClass,_:&[u8])->Result<Vec<u8>>{anyhow::bail!("witness cannot open")}
  fn seal_manifest(&self,_:&Manifest)->Result<Vec<u8>>{anyhow::bail!("witness cannot publish")}
  fn open_manifest(&self,_:&[u8],_:u64)->Result<Manifest>{anyhow::bail!("witness cannot open")}
 }
 #[test]
 fn raw_pack_prepare_preserves_record_identity_and_seal_input()->Result<()>{
  let long=vec![0x41;65536];let short=b"x".as_slice();
  let cases=[
   (Domain::Preview,Format::Raw,true,Some(1),long.as_slice(),Format::Raw),
   (Domain::Preview,Format::Gzip,true,Some(1),long.as_slice(),Format::Raw),
   (Domain::Preview,Format::Zstd,true,Some(1),long.as_slice(),Format::Raw),
   (Domain::Preview,Format::Raw,true,Some(1),&[][..],Format::Raw),
   (Domain::Data,Format::Raw,false,None,long.as_slice(),Format::Raw),
   (Domain::Data,Format::Raw,true,Some(1),long.as_slice(),Format::Raw),
   (Domain::Data,Format::Gzip,true,Some(1),long.as_slice(),Format::Gzip),
   (Domain::Data,Format::Zstd,true,Some(1),long.as_slice(),Format::Zstd),
   (Domain::Data,Format::Gzip,false,None,short,Format::Raw),
   (Domain::Data,Format::Zstd,false,None,short,Format::Raw),
  ];
  let placement=Placement{parent_id:hash(b"parent"),temperature:1};
  let old=SealWitness::default();let current=SealWitness::default();
  for (domain,desired,encrypted,key_version,plain,expected_format) in cases{
   let content=prepare_scoped_at_level(hash(b"item"),None,1,2,hash(b"binding"),hash(b"directory"),placement.clone(),domain,desired,encrypted,key_version,plain,&SealWitness::default(),6)?;
   assert_eq!(content.identity.source_version,hash(plain));
   assert_eq!(content.identity.plain_digest,content.identity.source_version);
   let expected=prepare_scoped_before_raw_copy_reduction(hash(b"item"),hash(b"source"),1,2,hash(b"binding"),hash(b"directory"),placement.clone(),domain,desired,encrypted,key_version,plain,&old)?;
   let actual=prepare_scoped(hash(b"item"),hash(b"source"),1,2,hash(b"binding"),hash(b"directory"),placement.clone(),domain,desired,encrypted,key_version,plain,&current)?;
   assert_eq!(actual.identity,expected.identity);assert_eq!(actual.identity.format,expected_format);
   assert_eq!(actual.placement,expected.placement);assert_eq!(actual.bytes,expected.bytes);
   let e=old.calls.borrow_mut().pop().expect("reference seal call");let a=current.calls.borrow_mut().pop().expect("current seal call");
   assert_eq!(a,e);assert!(old.calls.borrow().is_empty()&&current.calls.borrow().is_empty());
   if expected_format==Format::Raw{assert_eq!(a.1,plain);}
  }
  for (domain,encrypted,key) in [(Domain::Preview,false,None),(Domain::Preview,true,None),(Domain::Preview,true,Some(2)),(Domain::Data,false,Some(1)),(Domain::Data,true,Some(0))]{
   let old_result=prepare_scoped_before_raw_copy_reduction(hash(b"item"),hash(b"source"),1,2,hash(b"binding"),hash(b"directory"),placement.clone(),domain,Format::Raw,encrypted,key,short,&old);
   let new_result=prepare_scoped(hash(b"item"),hash(b"source"),1,2,hash(b"binding"),hash(b"directory"),placement.clone(),domain,Format::Raw,encrypted,key,short,&current);
   assert_eq!(new_result.err().expect("current rejects").to_string(),old_result.err().expect("reference rejects").to_string());
   assert!(old.calls.borrow().is_empty()&&current.calls.borrow().is_empty());
  }
  Ok(())
 }
}

// A generated pack is an operation-owned temporary object, not a second
// persistent repository. Retain the original handle and let the owner drop
// the one stage on both success and ordinary error. The immutable repository
// name is independently promoted/verified by PackStore.
pub struct Stage{info:PackInfo,file:Option<tempfile::NamedTempFile>}
impl Stage{
 pub fn info(&self)->&PackInfo{&self.info}
 pub fn path(&self)->&Path{self.file.as_ref().expect("owned pack stage").path()}
 pub(crate) fn file(&self)->&File{self.file.as_ref().expect("owned pack stage").as_file()}
}
 #[cfg(windows)]
 impl Drop for Stage{fn drop(&mut self){if let Some(file)=self.file.take(){crate::managed_local_security::close_owned_generated_temp(file);}}}
fn new_pack_stage(dir:&Path)->Result<tempfile::NamedTempFile>{
 #[cfg(windows)]{
  // Explicit current-user ownership, inherited DACL, normal sharing. This is
  // our generated stage, never an upload source owned by another program.
  let path=std::path::absolute(dir)?.join(format!("pack-{}.tmp",uuid::Uuid::new_v4().simple()));
  let file=crate::managed_local_security::create_owned_staging_file(&path)?;
  let temp=tempfile::TempPath::try_from_path(path)?;
  Ok(tempfile::NamedTempFile::from_parts(file,temp))
 }
 #[cfg(not(windows))]{Ok(tempfile::NamedTempFile::new_in(dir)?)}
}
struct PackAssembly{info:PackInfo,entries:Vec<Entry>,start:usize,end:usize,sealed:Vec<u8>,trailer:Vec<u8>}
pub(crate) struct MemoryPack{info:PackInfo,parts:Vec<bytes::Bytes>}
impl MemoryPack{
 pub(crate) fn info(&self)->&PackInfo{&self.info}
 pub(crate) fn parts(&self)->&[bytes::Bytes]{&self.parts}
}
pub struct PackBuilder{target:usize,hard:usize,dir:PathBuf,directory_data_small_test:bool}
impl PackBuilder{
 /// Actual supported writer targets; configuration callers should use this
 /// same domain-specific predicate before constructing a builder.
 pub fn supports_target(group:Domain,target:usize)->bool{match group{Domain::Data=>[8*MIB,16*MIB,32*MIB].contains(&target),Domain::Preview=>[256*1024,512*1024,768*1024,MIB].contains(&target)}}
 pub fn new(dir:PathBuf,target:usize)->Result<Self>{ensure!(Self::supports_target(Domain::Data,target)||Self::supports_target(Domain::Preview,target),"unvalidated pack target");let m=fs::symlink_metadata(&dir)?;ensure!(m.is_dir()&&!m.file_type().is_symlink(),"missing trusted staging dir");#[cfg(windows)] {use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"staging reparse point");}let hard=if target<=MIB{MIB}else{target};Ok(Self{target,hard,dir,directory_data_small_test:false})}
 #[cfg(test)] fn directory_data_768k_test_only(dir:PathBuf)->Result<Self>{let mut b=Self::new(dir,768*1024)?;b.hard=b.target;b.directory_data_small_test=true;Ok(b)}
 // Same existing directory rollover estimate, with no stage creation. Only
 // the explicitly opted Data scheduler uses complete ranges; old build is
 // unchanged. Actual per-range build still validates footer and hard cap.
 pub(crate) fn data_directory_ranges(&self,records:&[Encoded])->Result<Vec<std::ops::Range<usize>>>{
  ensure!(Self::supports_target(Domain::Data,self.target)&&!self.directory_data_small_test,"Data scheduler target");if records.is_empty(){return Ok(Vec::new())}
  let class=PackClass::from_record(&records[0],GroupMode::Directory);let mut ranges=Vec::new();let(mut start,mut pos,mut header_estimate)=(0usize,0usize,256usize);
  for (i,r) in records.iter().enumerate(){ensure!(r.identity.domain==Domain::Data&&class.matches(&r.identity,&r.placement)&&!r.bytes.is_empty()&&r.bytes.len()<=self.hard,"Data scheduler record scope/extent");
   let sample=Entry{identity:r.identity.clone(),placement:r.placement.clone(),pack_id:String::new(),offset:pos as u64,stored_len:r.bytes.len() as u64,stored_digest:hash(&r.bytes)};
   let added=serde_json::to_vec(&sample)?.len()+2;
   if i>start&&(header_estimate+added>MIB||pos.checked_add(r.bytes.len()).and_then(|n|n.checked_add(header_estimate+added+4096+12)).context("Data scheduler projection overflow")?>self.target){ranges.push(start..i);start=i;pos=0;header_estimate=256;}
   pos=pos.checked_add(r.bytes.len()).context("Data scheduler payload overflow")?;header_estimate=header_estimate.checked_add(added).context("Data scheduler footer overflow")?;
  }ranges.push(start..records.len());Ok(ranges)
 }
 fn plan_assemblies(&self,group:Domain,records:&[Encoded],mode:GroupMode,codec:&impl RecordCodec)->Result<Vec<PackAssembly>>{
  if records.is_empty(){return Ok(vec![])}
  if self.directory_data_small_test{ensure!(group==Domain::Data&&matches!(mode,GroupMode::Directory),"explicit small data mode is directory-only");}else{ensure!(Self::supports_target(group,self.target),"domain-specific pack target");}
  let class=PackClass::from_record(&records[0],mode);ensure!(codec.authenticated_index(&class),"missing authenticated pack index codec");let mut seen_dirs=BTreeSet::new();let mut previous=None;let mut per_dir=BTreeMap::<String,usize>::new();
  for r in records{ensure!(class.matches(&r.identity,&r.placement),"pack authorization/policy/key/domain/placement boundary mismatch");if previous.as_ref()!=Some(&r.identity.directory_id){ensure!(seen_dirs.insert(r.identity.directory_id.clone()),"noncontiguous directory group");previous=Some(r.identity.directory_id.clone());}let bytes=per_dir.entry(r.identity.directory_id.clone()).or_default();*bytes=bytes.checked_add(r.bytes.len()).context("directory size overflow")?;}
  if let GroupMode::SmallSiblings{max_dir_bytes}=mode{ensure!(max_dir_bytes>0&&max_dir_bytes<=self.target/4&&per_dir.values().all(|n|*n<=max_dir_bytes),"siblings are not tiny");}
  let mut assemblies=vec![];let mut hasher=blake3::Hasher::new();let(mut start,mut pos)=(0usize,0usize);
  let mut pending=vec![];let mut header_estimate=256usize;
  let finish=|mut hasher:blake3::Hasher,start:usize,end:usize,pos:usize,pending:&mut Vec<Entry>,assemblies:&mut Vec<PackAssembly>|->Result<()>{
   if pending.is_empty(){return Ok(())}
   let header=serde_json::to_vec(&Footer{version:1,domain:group,class:class.clone(),payload_len:pos as u64,entries:pending.clone()})?;
   ensure!(header.len()<=MIB,"pack footer exceeds independent bound");
   let sealed=codec.seal_footer(&class,&header)?;ensure!(sealed.len()<=MAX_FOOTER,"sealed footer too large");
   let mut trailer=(sealed.len() as u32).to_le_bytes().to_vec();trailer.extend_from_slice(TRAILER_MAGIC);
   let total=pos.checked_add(sealed.len()).and_then(|n|n.checked_add(trailer.len())).context("pack size overflow")?;
   ensure!(total<=self.hard,"footer pushes pack beyond hard limit");
   hasher.update(&sealed);hasher.update(&trailer);
   let id=hasher.finalize().to_hex().to_string();
   let info=PackInfo{domain:group,class:class.clone(),id:id.clone(),len:total as u64,payload_len:pos as u64};
   let mut entries=std::mem::take(pending);for e in &mut entries{e.pack_id=id.clone();}
   assemblies.push(PackAssembly{info,entries,start,end,sealed,trailer});Ok(())
  };
  for (i,r) in records.iter().enumerate(){
   ensure!(r.identity.domain==group,"pack domains must not mix");
   ensure!(!r.bytes.is_empty()&&r.bytes.len()<=self.hard,"record exceeds hard limit");
   let mut sample=Entry{identity:r.identity.clone(),placement:r.placement.clone(),pack_id:String::new(),offset:pos as u64,stored_len:r.bytes.len() as u64,stored_digest:hash(&r.bytes)};
   let added=serde_json::to_vec(&sample)?.len()+2;
   if !pending.is_empty()&&(header_estimate+added>MIB||pos.checked_add(r.bytes.len()).and_then(|n|n.checked_add(header_estimate+added+4096+12)).context("pack overflow")?>self.target){
    finish(hasher,start,i,pos,&mut pending,&mut assemblies)?;
    hasher=blake3::Hasher::new();start=i;pos=0;header_estimate=256;
   }
   sample.offset=pos as u64;hasher.update(&r.bytes);pos+=r.bytes.len();
   pending.push(sample);header_estimate+=added;
  }
  finish(hasher,start,records.len(),pos,&mut pending,&mut assemblies)?;Ok(assemblies)
 }
 pub fn build(&self,group:Domain,records:&[Encoded],mode:GroupMode,codec:&impl RecordCodec)->Result<(Vec<Stage>,Vec<Entry>)>{
  let plans=self.plan_assemblies(group,records,mode,codec)?;
  let(mut stages,mut entries)=(vec![],vec![]);
  for plan in plans{
   let mut stage=new_pack_stage(&self.dir)?;
   for r in &records[plan.start..plan.end]{stage.write_all(&r.bytes)?;}
   stage.write_all(&plan.sealed)?;stage.write_all(&plan.trailer)?;stage.as_file().sync_all()?;
   #[cfg(windows)] stage.disable_cleanup(true);
   stages.push(Stage{info:plan.info,file:Some(stage)});entries.extend(plan.entries);
  }
  Ok((stages,entries))
 }
 /// Data Pack final wire is bounded by the same 8/16/32MiB protocol
 /// target. Move each already-encoded record into a reference-counted
 /// segment with no disk spool or second contiguous pack allocation.
 pub(crate) fn build_owned_data_parts(target:usize,mut records:Vec<Encoded>,mode:GroupMode,codec:&impl RecordCodec)->Result<(Vec<MemoryPack>,Vec<Entry>)>{
  ensure!(Self::supports_target(Domain::Data,target),"invalid memory Data Pack target");
  let builder=Self{target,hard:target,dir:PathBuf::new(),directory_data_small_test:false};
  let plans=builder.plan_assemblies(Domain::Data,&records,mode,codec)?;
  let(mut packs,mut entries)=(vec![],vec![]);
  for plan in plans{
   let mut parts=Vec::with_capacity(plan.end-plan.start+2);
   for r in &mut records[plan.start..plan.end]{parts.push(bytes::Bytes::from(std::mem::take(&mut r.bytes)));}
   parts.push(bytes::Bytes::from(plan.sealed));parts.push(bytes::Bytes::from(plan.trailer));
   packs.push(MemoryPack{info:plan.info,parts});entries.extend(plan.entries);
  }
  Ok((packs,entries))
 }
}
pub trait PackStore{
 fn verified_range_and_conditional_commit(&self)->bool{false}
 fn permits(&self,_binding_id:&str,_directory_id:&str)->bool{false}
 /// Internal selected-record authorization. Default retains the existing
 /// directory permission contract for existing stores. A per-item remote
 /// view must additionally bind the authenticated entry and physical range.
 #[doc(hidden)]
 fn permits_selected_record_v1(&self,entry:&Entry,_pack:&PackInfo)->bool{
  self.permits(&entry.identity.binding_id,&entry.identity.directory_id)
 }
 /// Root-wide index access must be granted by the configured backend, not UI paths.
 fn permits_binding(&self,_binding_id:&str)->bool{false}
 /// Needed to reconstruct all records in a pack, not just an individual selected path.
 fn may_rebuild_index(&self,_class:&PackClass)->bool{false}
 fn create_immutable(&self,p:&PackInfo,source:&Path)->Result<()>;
 /// Additive capability: private builder-produced stage ownership permits a
 /// local adapter to publish the existing bytes without another whole copy.
 /// Remote/other adapters retain their established upload contract by default.
 fn create_immutable_stage(&self,stage:&Stage)->Result<()>{self.create_immutable(stage.info(),stage.path())}
 fn read_range(&self,p:&PackInfo,offset:u64,len:u64)->Result<Vec<u8>>;
 /// Accepts sealed bytes only. A production adapter must use verified atomic CAS.
 fn publish_manifest(&self,expected:u64,sealed:&[u8])->Result<()>;
 fn read_manifest(&self,generation:u64)->Result<Vec<u8>>;
}
fn record_key(id:&str,domain:Domain)->String{format!("{}:{id}",match domain{Domain::Data=>"data",Domain::Preview=>"preview"})}
/// Common identity/range selector over an already authenticated manifest.
/// Caller still owns exact backend authority, current head and physical receipt.
pub fn select_manifest_member<'a>(m:&'a Manifest,id:&str,domain:Domain)->Result<(&'a Entry,&'a PackInfo)>{
 ensure!(opaque(id),"invalid logical member ID");
 let key=record_key(id,domain);
 ensure!(!m.tombstones.contains_key(&key),"logical member is tombstoned");
 let e=m.entries.get(&key).context("no live record")?;
 let p=m.packs.get(&e.pack_id).context("no immutable pack")?;
 ensure!(m.binding_id==e.identity.binding_id&&e.identity.logical_id==id&&e.identity.domain==domain
   &&opaque(&e.pack_id)&&p.id==e.pack_id&&p.domain==domain&&p.class.matches(&e.identity,&e.placement)
   &&e.stored_len>0&&e.stored_len<=MAX_RECORD as u64+MIB as u64
   &&e.offset.checked_add(e.stored_len).is_some_and(|end|end<=p.payload_len&&p.payload_len<p.len),
   "logical member/pack range identity mismatch");
 Ok((e,p))
}
/// Common directory-membership projection only; path-to-opaque-ID mapping and
/// directory access authority are required independently by the adapter.
pub fn manifest_directory_members<'a>(m:&'a Manifest,binding:&str,directory:&str,domain:Domain)
 ->Result<Vec<(&'a Entry,&'a PackInfo)>>{
 ensure!(m.binding_id==binding&&opaque(directory),"manifest directory scope mismatch");
 validate_manifest(m)?;
 m.entries.values().filter(|e|e.identity.directory_id==directory&&e.identity.domain==domain)
  .map(|e|select_manifest_member(m,&e.identity.logical_id,domain)).collect()
}
/// Decode and authenticate a single Data pack record from its verified raw range slice
/// without reading other records or the pack footer.
pub fn decode_verified_data_record_range(entry:&Entry,pack:&PackInfo,stored_range:&[u8],codec:&impl RecordCodec)->Result<Vec<u8>>{
 ensure!(stored_range.len()<=MAX_RECORD+MIB,"stored range exceeds record limit");
 decode_data_record_with_range_digest(entry,pack,stored_range,&hash(stored_range),codec)
}
/// Only for the actual range and its matching verified HTTP receipt. Never
/// substitute a digest from the manifest for an observation of the bytes.
pub(crate) fn decode_data_record_with_range_digest(entry:&Entry,pack:&PackInfo,stored_range:&[u8],observed_digest:&str,codec:&impl RecordCodec)->Result<Vec<u8>>{
 decode_member_with_range_digest(entry,pack,Domain::Data,stored_range,observed_digest,codec)
}
fn decode_member_with_range_digest(entry:&Entry,pack:&PackInfo,domain:Domain,stored_range:&[u8],observed_digest:&str,codec:&impl RecordCodec)->Result<Vec<u8>>{
 ensure!(opaque(&entry.pack_id)&&pack.id==entry.pack_id&&pack.domain==domain&&entry.identity.domain==domain&&pack.class.matches(&entry.identity,&entry.placement),"record/pack identity mismatch");
 ensure!(entry.stored_len>0&&entry.stored_len<=MAX_RECORD as u64+MIB as u64&&entry.offset.checked_add(entry.stored_len).is_some_and(|end|end<=pack.payload_len&&pack.payload_len<pack.len),"invalid range");
 ensure!(entry.identity.plain_len<=MAX_RECORD as u64&&(domain!=Domain::Preview||entry.identity.encrypted),"invalid recorded logical size/key mode");
 ensure!(!entry.identity.encrypted||entry.identity.key_version.is_some_and(|v|v!=0&&codec.authenticated(domain,v)),"missing record key");
 ensure!(stored_range.len() as u64==entry.stored_len&&observed_digest==entry.stored_digest,"stored range integrity failed");
 ensure!(stored_range.first()==Some(&1),"unsupported pack record envelope");
 let compressed=codec.open(&entry.identity,&stored_range[1..])?;
 if entry.identity.format==Format::Raw{
  if compressed.len()>entry.identity.plain_len as usize{return Err(std::io::Error::other("output limit")).context("copy untransformed content")}
  ensure!(compressed.len() as u64==entry.identity.plain_len&&hash(&compressed)==entry.identity.plain_digest,"logical integrity failed");return Ok(compressed);
 }
 let plain=decompress_record(&entry.identity,&compressed)?;ensure!(plain.len() as u64==entry.identity.plain_len&&hash(&plain)==entry.identity.plain_digest,"logical integrity failed");Ok(plain)
}
fn read_entry(store:&impl PackStore,m:&Manifest,id:&str,domain:Domain,codec:&impl RecordCodec)->Result<Vec<u8>>{
 let(e,p)=select_manifest_member(m,id,domain)?;ensure!(store.permits_selected_record_v1(e,p),"unauthorized record");
 ensure!(e.identity.plain_len<=MAX_RECORD as u64&&(domain!=Domain::Preview||e.identity.encrypted),"invalid recorded logical size/key mode");
 ensure!(!e.identity.encrypted||e.identity.key_version.is_some_and(|v|v!=0&&codec.authenticated(domain,v)),"missing record key");
 let bytes=store.read_range(p,e.offset,e.stored_len)?;decode_member_with_range_digest(e,p,domain,&bytes,&hash(&bytes),codec)
}
struct Limited{bytes:Vec<u8>,limit:usize}
impl Write for Limited{fn write(&mut self,b:&[u8])->std::io::Result<usize>{if self.bytes.len().checked_add(b.len()).is_none_or(|n|n>self.limit){return Err(std::io::Error::other("output limit"))}self.bytes.extend_from_slice(b);Ok(b.len())}fn flush(&mut self)->std::io::Result<()>{Ok(())}}
pub fn rebuild_index(store:&impl PackStore,p:&PackInfo,codec:&impl RecordCodec)->Result<Vec<Entry>>{
 ensure!(p.len>=12&&opaque(&p.id),"invalid pack descriptor");ensure!(store.permits_binding(&p.class.binding_id)&&store.may_rebuild_index(&p.class),"pack-wide index access not authorized");
 let trailer=store.read_range(p,p.len-12,12)?;ensure!(trailer.len()==12&&&trailer[4..]==TRAILER_MAGIC,"missing pack index trailer");
 let len=u32::from_le_bytes(trailer[..4].try_into()?) as u64;ensure!(len>0&&len<=MAX_FOOTER as u64,"invalid footer length");
 let start=p.len.checked_sub(12+len).context("truncated footer")?;ensure!(start==p.payload_len,"payload/footer boundary mismatch");
 let sealed=store.read_range(p,start,len)?;ensure!(sealed.len() as u64==len,"short footer");
 ensure!(codec.authenticated_index(&p.class),"missing authenticated pack index codec");let clear=codec.open_footer(&p.class,&sealed)?;let mut f:Footer=serde_json::from_slice(&clear)?;
 ensure!(f.version==1&&f.domain==p.domain&&f.class==p.class&&f.payload_len==start,"authenticated footer identity mismatch");
 let mut end=0;let mut seen=BTreeSet::new();let mut previous=None;for e in &mut f.entries{if previous.as_ref()!=Some(&e.identity.directory_id){ensure!(seen.insert(e.identity.directory_id.clone()),"noncontiguous authenticated directory group");previous=Some(e.identity.directory_id.clone());}ensure!(e.identity.domain==p.domain&&p.class.matches(&e.identity,&e.placement)&&e.offset==end&&e.stored_len>0&&e.stored_len<=MAX_RECORD as u64+MIB as u64&&e.pack_id.is_empty()&&opaque(&e.identity.logical_id)&&opaque(&e.identity.source_version)&&opaque(&e.stored_digest)&&e.identity.logical_revision>0&&e.identity.plain_len<=MAX_RECORD as u64&&(p.domain!=Domain::Preview||e.identity.encrypted),"invalid footer entry");end=end.checked_add(e.stored_len).context("offset overflow")?;ensure!(end<=start,"footer record beyond payload");e.pack_id=p.id.clone();}
 ensure!(end==start,"footer does not describe complete payload");Ok(f.entries)
}
/// Shared exact immutable storage descriptor; no I/O or authority.
fn validate_pack_descriptor(binding:&str,id:&str,p:&PackInfo)->Result<()>{
 ensure!(id==p.id&&opaque(id)&&p.class.binding_id==binding&&p.class.domain==p.domain&&opaque(&p.class.parent_id)&&p.class.directory_id.as_ref().is_none_or(|d|opaque(d))&&p.payload_len>0&&p.payload_len<p.len&&p.len<=32*MIB as u64&&(p.domain!=Domain::Preview||p.class.encrypted)&&if p.class.encrypted{p.class.key_version.is_some_and(|v|v!=0)}else{p.class.key_version.is_none()},"invalid pack descriptor binding");Ok(())
}
/// Shared logical record binding and physical range. Historical/trash
/// references preserve the original authenticated entry even after its
/// visible directory path/owner changes; they do not forge a new record.
fn validate_record_descriptor(binding:&str,key:&str,e:&Entry,p:&PackInfo)->Result<()>{
 ensure!(key==record_key(&e.identity.logical_id,e.identity.domain)&&e.identity.binding_id==binding&&opaque(&e.identity.logical_id)&&opaque(&e.identity.source_version)&&opaque(&e.identity.directory_id)&&opaque(&e.placement.parent_id)&&e.identity.logical_revision>0,"invalid logical record binding");
 ensure!(p.id==e.pack_id&&p.class.matches(&e.identity,&e.placement)&&e.stored_len>0&&e.stored_len<=MAX_RECORD as u64+MIB as u64&&e.offset.checked_add(e.stored_len).is_some_and(|end|end<=p.payload_len),"invalid logical record range");
 Ok(())
}
#[path="pack_reference_lifecycle.rs"]
pub mod reference_lifecycle;
#[path="pack_reference_readonly.rs"]
pub mod reference_readonly;

/// Structural validation before using an authenticated manifest. This never grants access.
pub(crate) fn validate_manifest(m:&Manifest)->Result<()>{
 ensure!(opaque(&m.binding_id),"invalid manifest binding");
 for (id,p) in &m.packs{validate_pack_descriptor(&m.binding_id,id,p)?;}
 let mut ranges:BTreeMap<String,Vec<(u64,u64)>>=BTreeMap::new();
 for (key,e) in &m.entries{
  ensure!(!m.tombstones.contains_key(key),"invalid logical record binding");
  let p=m.packs.get(&e.pack_id).context("missing record pack")?;
  validate_record_descriptor(&m.binding_id,key,e,p)?;
  ranges.entry(e.pack_id.clone()).or_default().push((e.offset,e.stored_len));
 }
 for (key,t) in &m.tombstones{let Some((domain,id))=key.split_once(':')else{anyhow::bail!("invalid tombstone")};ensure!(matches!(domain,"data"|"preview")&&opaque(id)&&opaque(&t.source_version)&&t.logical_revision>0,"invalid tombstone identity");}
 for r in ranges.values_mut(){r.sort_unstable();let mut end=0;for(offset,len)in r{ensure!(*offset>=end,"overlapping manifest records");end=offset.checked_add(*len).context("offset overflow")?;}}
 Ok(())
}
/// Shared backend-independent transition of an authenticated immutable-pack
/// metadata generation. No source admission, native/remote IO, journal, GC,
/// authorization or commit occurs here. A caller MUST prove the exact prior
/// authenticated seal and scope and publish with its backend-specific CAS.
/// `Put` changes logical revision, `Relocate` only physical membership,
/// `Delete` keeps a tombstone. Existing serialized Manifest stays unchanged.
pub enum PackManifestEdit<'a>{
 Put(&'a Entry),
 Relocate(&'a Entry),
 Delete{logical_id:&'a str,domain:Domain,expected_revision:u64},
}
pub fn plan_manifest_transition<'a>(old:&Manifest,new_packs:impl IntoIterator<Item=&'a PackInfo>,edits:impl IntoIterator<Item=PackManifestEdit<'a>>)->Result<Manifest>{
 validate_manifest(old)?;
 if old.generation==0{ensure!(old.entries.is_empty()&&old.packs.is_empty()&&old.tombstones.is_empty(),"nonempty generation zero");}
 let mut next=old.clone();next.generation=old.generation.checked_add(1).context("generation overflow")?;
 let mut new_ids=BTreeSet::new();let mut used=BTreeSet::new();let mut touched=BTreeSet::new();
 for p in new_packs{ensure!(p.class.binding_id==old.binding_id&&!next.packs.contains_key(&p.id)&&new_ids.insert(p.id.as_str()),"pack ID or binding mismatch");next.packs.insert(p.id.clone(),p.clone());}
 for edit in edits{
  match edit{
   PackManifestEdit::Put(e)=>{
    let k=record_key(&e.identity.logical_id,e.identity.domain);ensure!(touched.insert(k.clone()),"duplicate logical record");
    ensure!(!old.tombstones.contains_key(&k),"tombstoned logical identity cannot be reused by offline update");
    let expected=match old.entries.get(&k){Some(prev)=>prev.identity.logical_revision.checked_add(1).context("logical revision overflow")?,None=>1};
    ensure!(e.identity.logical_revision==expected,"stale logical revision");ensure!(new_ids.contains(e.pack_id.as_str()),"new record must reference a new immutable pack");used.insert(e.pack_id.as_str());
    next.entries.insert(k,e.clone());
   }
   PackManifestEdit::Relocate(e)=>{
    let k=record_key(&e.identity.logical_id,e.identity.domain);ensure!(touched.insert(k.clone()),"duplicate logical record");let prior=old.entries.get(&k).context("cannot relocate absent record")?;
    ensure!(new_ids.contains(e.pack_id.as_str()),"relocation must reference a new immutable pack");used.insert(e.pack_id.as_str());
    ensure!(prior.identity==e.identity&&prior.stored_len==e.stored_len&&prior.stored_digest==e.stored_digest,"relocation must retain exact logical revision and bytes");next.entries.insert(k,e.clone());
   }
   PackManifestEdit::Delete{logical_id,domain,expected_revision}=>{
    let k=record_key(logical_id,domain);ensure!(touched.insert(k.clone()),"duplicate logical record");let prior=old.entries.get(&k).context("no live record")?;ensure!(prior.identity.logical_revision==expected_revision,"stale delete");
    next.entries.remove(&k);next.tombstones.insert(k,Tombstone{logical_revision:expected_revision.checked_add(1).context("logical revision overflow")?,source_version:prior.identity.source_version.clone()});
   }
  }
 }
 ensure!(new_ids==used,"unreferenced new immutable pack");validate_manifest(&next)?;Ok(next)
}
/// The caller supplies an authenticated manifest codec. The backend only sees sealed bytes.
fn verify_prior(store:&impl PackStore,old:&Manifest,codec:&impl RecordCodec)->Result<()>{
 ensure!(store.verified_range_and_conditional_commit(),"backend capability not proven");
 ensure!(codec.authenticated_manifest()&&opaque(&old.binding_id)&&store.permits_binding(&old.binding_id),"missing authenticated manifest capability/binding");validate_manifest(old)?;
 if old.generation==0{ensure!(old.entries.is_empty()&&old.packs.is_empty()&&old.tombstones.is_empty(),"nonempty generation zero");}
 else{let sealed=store.read_manifest(old.generation)?;ensure!(sealed.len()<=MAX_MANIFEST_STORED,"manifest exceeds bound");ensure!(&codec.open_manifest(&sealed,old.generation)?==old,"prior manifest not authenticated");}
 Ok(())
}
fn commit(store:&impl PackStore,expected:u64,next:&Manifest,codec:&impl RecordCodec)->Result<()>{
 ensure!(codec.authenticated_manifest()&&store.permits_binding(&next.binding_id),"missing authenticated manifest codec or root access");validate_manifest(next)?;let sealed=codec.seal_manifest(next)?;ensure!(sealed.len()<=MAX_MANIFEST_STORED,"sealed manifest exceeds bound");store.publish_manifest(expected,&sealed)
}
fn load_manifest_with_sealed(store:&impl PackStore,binding_id:&str,generation:u64,codec:&impl RecordCodec)->Result<(Manifest,Vec<u8>)>{
 ensure!(opaque(binding_id)&&codec.authenticated_manifest()&&store.permits_binding(binding_id),"missing authenticated manifest codec or binding");let sealed=store.read_manifest(generation)?;ensure!(sealed.len()<=MAX_MANIFEST_STORED,"manifest exceeds bound");let m=codec.open_manifest(&sealed,generation)?;ensure!(m.binding_id==binding_id&&m.generation==generation,"manifest identity mismatch");validate_manifest(&m)?;Ok((m,sealed))
}
pub fn load_manifest(store:&impl PackStore,binding_id:&str,generation:u64,codec:&impl RecordCodec)->Result<Manifest>{
 Ok(load_manifest_with_sealed(store,binding_id,generation,codec)?.0)
}
/// One preview record through a manifest the caller loaded and authenticated.
pub(crate) fn read_loaded_preview(store:&impl PackStore,m:&Manifest,id:&str,codec:&impl RecordCodec)->Result<Vec<u8>>{
 read_entry(store,m,id,Domain::Preview,codec)
}
/// Read only via authenticated committed manifest and current directory authorization.
pub fn read_committed_record(store:&impl PackStore,binding_id:&str,generation:u64,id:&str,domain:Domain,codec:&impl RecordCodec)->Result<Vec<u8>>{
 let m=load_manifest(store,binding_id,generation,codec)?;read_entry(store,&m,id,domain,codec)
}
/// Exact catalog-selected Data record access. A separate authenticated catalog
/// owner supplies the descriptor and rechecks its current selected observation.
/// No creation, manifest publication, current-head alias or Preview fallback.
pub(crate) fn read_bound_data_record(store:&impl PackStore,binding_id:&str,generation:u64,
 sealed_digest:&str,entry:&Entry,pack:&PackInfo,codec:&impl RecordCodec,fence:impl Fn()->Result<()>)->Result<Vec<u8>>{
 fence()?;
 let (m,sealed)=load_manifest_with_sealed(store,binding_id,generation,codec)?;
 ensure!(opaque(sealed_digest)&&hash(&sealed)==sealed_digest&&entry.identity.domain==Domain::Data&&pack.domain==Domain::Data
    && entry.identity.binding_id==binding_id&&entry.pack_id==pack.id,"packed catalog manifest identity mismatch");
 let key=record_key(&entry.identity.logical_id,Domain::Data);
 ensure!(!m.tombstones.contains_key(&key)&&m.entries.get(&key)==Some(entry)&&m.packs.get(&pack.id)==Some(pack),"packed catalog descriptor differs from authenticated manifest");
 fence()?;
 let bytes=read_entry(store,&m,&entry.identity.logical_id,Domain::Data,codec)?;
 let final_sealed=store.read_manifest(generation)?;
 ensure!(final_sealed.len()<=MAX_MANIFEST_STORED&&final_sealed==sealed,"packed catalog sealed manifest changed");
 fence()?;Ok(bytes)
}
/// Retrieve immutable authenticated-record bytes for a relocation without re-encoding.
pub fn copy_committed_live_record(store:&impl PackStore,binding_id:&str,generation:u64,id:&str,domain:Domain,codec:&impl RecordCodec)->Result<Encoded>{
 let m=load_manifest(store,binding_id,generation,codec)?;copy_live_record(store,&m,id,domain)
}
pub fn append_generation(store:&impl PackStore,old:&Manifest,new_packs:&[Stage],new_entries:Vec<Entry>,codec:&impl RecordCodec)->Result<Manifest>{
 verify_prior(store,old,codec)?;
 let mut touched=BTreeSet::new();for e in &new_entries{ensure!(old.binding_id==e.identity.binding_id&&store.permits(&e.identity.binding_id,&e.identity.directory_id),"unauthorized record");touched.insert((e.identity.logical_id.clone(),e.identity.domain));}
 let next=plan_manifest_transition(old,new_packs.iter().map(|stage|stage.info()),new_entries.iter().map(PackManifestEdit::Put))?;
 for p in new_packs{store.create_immutable_stage(p)?;let recovered=rebuild_index(store,&p.info,codec)?;for e in recovered{ensure!(next.entries.get(&record_key(&e.identity.logical_id,e.identity.domain))==Some(&e),"published manifest disagrees with authenticated pack footer");}}
 for (id,domain) in touched{read_entry(store,&next,&id,domain,codec)?;}
 commit(store,old.generation,&next,codec)?;Ok(next)
}
// Private mixed replacement+relocation in one authenticated manifest CAS.
// One changed existing Data record advances logical revision; one unchanged
// sibling retains exact stored bytes/revision. No public ordinary route.
pub(crate) fn replace_with_relocated_sibling(store:&impl PackStore,old:&Manifest,stage:&Stage,changed:&Entry,sibling:&Entry,codec:&impl RecordCodec)->Result<Manifest>{
 verify_prior(store,old,codec)?;let ci=&changed.identity;let si=&sibling.identity;let ck=record_key(&ci.logical_id,Domain::Data);let sk=record_key(&si.logical_id,Domain::Data);
 ensure!(ck!=sk&&ci.domain==Domain::Data&&si.domain==Domain::Data&&changed.pack_id==stage.info.id&&sibling.pack_id==stage.info.id&&stage.info.domain==Domain::Data&&!old.packs.contains_key(&stage.info.id),"replacement pair/pack invalid");
 let a=old.entries.get(&ck).context("replacement changed record absent")?;let b=old.entries.get(&sk).context("replacement sibling absent")?;
 let ap=old.packs.get(&a.pack_id).context("replacement prior pack absent")?;let bp=old.packs.get(&b.pack_id).context("replacement sibling pack absent")?;
 ensure!(a.identity.domain==Domain::Data&&b.identity.domain==Domain::Data&&ap.class==bp.class&&ap.class==stage.info.class&&stage.info.class.binding_id==old.binding_id&&ci.binding_id==old.binding_id&&si.binding_id==old.binding_id&&ci.directory_id==si.directory_id&&ci.directory_id==a.identity.directory_id&&ci.policy_revision==a.identity.policy_revision&&ci.encrypted==a.identity.encrypted&&ci.key_version==a.identity.key_version&&changed.placement==a.placement&&ci.logical_revision==a.identity.logical_revision.checked_add(1).context("replacement revision overflow")?&&ci.plain_digest!=a.identity.plain_digest&&ci.source_version==ci.plain_digest,"replacement changed identity/class differs");
 ensure!(sibling.identity==b.identity&&sibling.placement==b.placement&&sibling.stored_len==b.stored_len&&sibling.stored_digest==b.stored_digest,"replacement sibling must retain exact logical revision and wire bytes");
 ensure!(store.permits_selected_record_v1(a,ap)&&store.permits_selected_record_v1(b,bp)&&store.permits(&ci.binding_id,&ci.directory_id)&&store.permits(&si.binding_id,&si.directory_id),"replacement record scope denied");
 let next=plan_manifest_transition(old,[stage.info()],[PackManifestEdit::Put(changed),PackManifestEdit::Relocate(sibling)])?;
 store.create_immutable_stage(stage)?;let recovered=rebuild_index(store,&stage.info,codec)?;
 ensure!(recovered.len()==2&&recovered.iter().any(|e|e==changed)&&recovered.iter().any(|e|e==sibling),"replacement exact footer census differs");
 read_entry(store,&next,&ci.logical_id,Domain::Data,codec)?;read_entry(store,&next,&si.logical_id,Domain::Data,codec)?;
 commit(store,old.generation,&next,codec)?;Ok(next)
}
// A plan only. Caller must include all pinned generations/live reader pins and
// must never delete from this function. Unknown pins/capability mean no GC.
// Read/copy the authenticated-manifest stored bytes unchanged. No decrypt/re-encode.
pub(crate) fn copy_live_record(store:&impl PackStore,m:&Manifest,id:&str,domain:Domain)->Result<Encoded>{
 let(e,p)=select_manifest_member(m,id,domain)?;ensure!(store.permits_selected_record_v1(e,p),"unauthorized record");
 let bytes=store.read_range(p,e.offset,e.stored_len)?;ensure!(bytes.len() as u64==e.stored_len&&hash(&bytes)==e.stored_digest,"corrupt live stored record");
 Ok(Encoded{identity:e.identity.clone(),placement:e.placement.clone(),bytes})
}
pub fn relocate_generation(store:&impl PackStore,old:&Manifest,packs:&[Stage],entries:Vec<Entry>,codec:&impl RecordCodec)->Result<Manifest>{
 rearrange(store,old,None,packs,entries,codec)
}
/// One generation that drops preview entries, moves others unchanged into new
/// packs and lists only preview packs still in use. A dropped entry leaves no
/// tombstone: a restored file keeps its logical ID and gets a preview again.
pub(crate) fn tidy_previews(store:&impl PackStore,old:&Manifest,dropped:&BTreeSet<String>,packs:&[Stage],entries:Vec<Entry>,codec:&impl RecordCodec)->Result<Manifest>{
 rearrange(store,old,Some(dropped),packs,entries,codec)
}
fn rearrange(store:&impl PackStore,old:&Manifest,dropped_previews:Option<&BTreeSet<String>>,packs:&[Stage],entries:Vec<Entry>,codec:&impl RecordCodec)->Result<Manifest>{
 verify_prior(store,old,codec)?;
 let mut moved=BTreeSet::new();for e in &entries{ensure!(old.binding_id==e.identity.binding_id&&store.permits(&e.identity.binding_id,&e.identity.directory_id),"unauthorized record");moved.insert(record_key(&e.identity.logical_id,e.identity.domain));}
 let mut next=plan_manifest_transition(old,packs.iter().map(|stage|stage.info()),entries.iter().map(PackManifestEdit::Relocate))?;
 for p in packs{store.create_immutable_stage(p)?;let recovered=rebuild_index(store,&p.info,codec)?;
  for e in recovered{let k=record_key(&e.identity.logical_id,e.identity.domain);ensure!(moved.contains(&k)&&next.entries.get(&k)==Some(&e),"footer mismatch");let b=store.read_range(&p.info,e.offset,e.stored_len)?;ensure!(b.len() as u64==e.stored_len&&hash(&b)==e.stored_digest,"relocated bytes mismatch");}
 }
 if let Some(dropped)=dropped_previews{
  for k in dropped{ensure!(!moved.contains(k)&&next.entries.remove(k).is_some_and(|e|e.identity.domain==Domain::Preview),"only an unmoved preview entry can be dropped");}
  let used:BTreeSet<&str>=next.entries.values().map(|e|e.pack_id.as_str()).collect();
  next.packs.retain(|id,p|p.domain!=Domain::Preview||used.contains(id.as_str()));
 }
 commit(store,old.generation,&next,codec)?;Ok(next)
}
pub fn delete_entry(store:&impl PackStore,old:&Manifest,id:&str,domain:Domain,expected_revision:u64,codec:&impl RecordCodec)->Result<Manifest>{
 verify_prior(store,old,codec)?;
 let key=record_key(id,domain);let prior=old.entries.get(&key).context("no live record")?;ensure!(old.binding_id==prior.identity.binding_id&&store.permits(&prior.identity.binding_id,&prior.identity.directory_id),"unauthorized record");
 ensure!(prior.identity.logical_revision==expected_revision,"stale delete");
 let next=plan_manifest_transition(old,std::iter::empty::<&PackInfo>(),[PackManifestEdit::Delete{logical_id:id,domain,expected_revision}])?;
 commit(store,old.generation,&next,codec)?;Ok(next)
}
/// Publish a smaller CURRENT descriptor map only. Never deletes an immutable
/// pack, history, tombstone, reader pin, or generation. Historical manifests
/// still reference their own descriptors. GC inventories MUST come from an
/// independent authenticated complete physical inventory, never this trimmed map.
/// This explicit operation is not enabled by default, to preserve existing
/// adapter assumptions until their inventory/lease authority is proven.
pub fn trim_current_descriptors(store:&impl PackStore,old:&Manifest,codec:&impl RecordCodec)->Result<Manifest>{
 verify_prior(store,old,codec)?;
 let live:BTreeSet<&str>=old.entries.values().map(|e|e.pack_id.as_str()).collect();
 let mut next=old.clone();next.packs.retain(|id,_|live.contains(id.as_str()));
 if next.packs==old.packs{return Ok(old.clone())}
 next.generation=old.generation.checked_add(1).context("generation overflow")?;
 // Tombstones remain: dropping old deletes without a device-acknowledged
 // watermark could resurrect an offline writer's previously removed identity.
 commit(store,old.generation,&next,codec)?;Ok(next)
}
#[cfg(test)]
fn plan_compaction(all:&BTreeMap<String,PackInfo>,pinned:&[Manifest],pins_complete:bool,threshold_percent:u8)->Result<BTreeSet<String>>{
 ensure!((1..=100).contains(&threshold_percent),"invalid compaction threshold");
 if !pins_complete{return Ok(BTreeSet::new())}
 let mut ranges:BTreeMap<String,BTreeSet<(u64,u64)>>=BTreeMap::new();
 for e in pinned.iter().flat_map(|m|m.entries.values()){ranges.entry(e.pack_id.clone()).or_default().insert((e.offset,e.stored_len));}
 let mut result=BTreeSet::new();
 for (id,info) in all{
  let mut end=0u64;let mut live=0u64;
  if let Some(set)=ranges.get(id){for (offset,len) in set{
   ensure!(*offset>=end&&offset.checked_add(*len).is_some_and(|x|x<=info.payload_len),"overlapping/invalid live range");
   end=offset+len;live=live.checked_add(*len).context("live bytes overflow")?;
  }}
  if live>0&&live<info.payload_len&&((info.payload_len-live)as u128)*100>=(info.payload_len as u128)*(threshold_percent as u128){result.insert(id.clone());}
 }
 Ok(result)
}
#[derive(Debug,PartialEq,Eq)]pub struct Repack{pub pack_id:String,pub dead:u64,pub live:u64,pub write_budget:u64,pub network_budget:u64}
#[derive(Debug,PartialEq,Eq)]pub struct PrunePlan{pub whole_dead:BTreeSet<String>,pub repack:Vec<Repack>,pub remaining_dead:u64,pub remaining_payload:u64}
fn opaque_lower64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn bounded_gc_token(s:&str)->bool{!s.is_empty()&&s.len()<=512&&!s.chars().any(char::is_control)}
fn gc_witness_digest<T:Serialize>(value:&T)->Result<[u8;32]>{Ok(*blake3::hash(&serde_json::to_vec(value)?).as_bytes())}

/// Condition 1: Authenticated exact head / version / CAS witness.
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct AuthenticatedHeadWitness{
 binding_id:String,
 head_generation:u64,
 catalog_generation:u64,
 manifest_seal_digest:String,
 head_version_token:String,
 verified_cas_exact:bool,
}
impl AuthenticatedHeadWitness{
 pub(crate) fn new(binding_id:String,head_generation:u64,catalog_generation:u64,
  manifest_seal_digest:String,head_version_token:String,verified_cas_exact:bool)->Result<Self>{
  let w=Self{binding_id,head_generation,catalog_generation,manifest_seal_digest,head_version_token,verified_cas_exact};
  w.validate()?;Ok(w)
 }
 pub(crate) fn validate(&self)->Result<()>{
  ensure!(opaque_lower64(&self.binding_id),"pack GC head witness invalid binding_id");
  ensure!(self.head_generation>0&&self.catalog_generation>0,"pack GC head witness generation must be positive");
  ensure!(opaque_lower64(&self.manifest_seal_digest),"pack GC head witness invalid manifest_seal_digest");
  ensure!(bounded_gc_token(&self.head_version_token),"pack GC head witness invalid head_version_token");
  ensure!(self.verified_cas_exact,"pack GC head witness CAS/head authenticity not verified");
  Ok(())
 }
 pub(crate) fn binding_id(&self)->&str{&self.binding_id}
 pub(crate) fn head_generation(&self)->u64{self.head_generation}
 pub(crate) fn catalog_generation(&self)->u64{self.catalog_generation}
 pub(crate) fn manifest_seal_digest(&self)->&str{&self.manifest_seal_digest}
 pub(crate) fn head_version_token(&self)->&str{&self.head_version_token}
}

/// Condition 2: Complete reference closure across live, history, trash,
/// retained generations, and unknown refs. Any unknown head, pending intent,
/// unrecognized/legacy schema, or external scope fails closed.
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct CompleteClosureWitness{
 binding_id:String,
 head_generation:u64,
 catalog_generation:u64,
 reference_schema_version:u32,
 pins_complete:bool,
 unknown_head_present:bool,
 pending_intents_present:bool,
 external_scope_present:bool,
 live_pack_ids:BTreeSet<String>,
 history_pack_ids:BTreeSet<String>,
 trash_pack_ids:BTreeSet<String>,
 retained_pack_ids:BTreeSet<String>,
 unknown_pack_ids:BTreeSet<String>,
 dead_pack_ids:BTreeSet<String>,
 closure_digest:[u8;32],
}
impl CompleteClosureWitness{
 #[allow(clippy::too_many_arguments)]
 pub(crate) fn new(binding_id:String,head_generation:u64,catalog_generation:u64,
  reference_schema_version:u32,pins_complete:bool,unknown_head_present:bool,
  pending_intents_present:bool,external_scope_present:bool,
  live_pack_ids:BTreeSet<String>,history_pack_ids:BTreeSet<String>,
  trash_pack_ids:BTreeSet<String>,retained_pack_ids:BTreeSet<String>,
  unknown_pack_ids:BTreeSet<String>,dead_pack_ids:BTreeSet<String>)->Result<Self>{
  let closure_digest=Self::compute_digest(&binding_id,head_generation,catalog_generation,reference_schema_version,
   &live_pack_ids,&history_pack_ids,&trash_pack_ids,&retained_pack_ids,&unknown_pack_ids,&dead_pack_ids)?;
  let w=Self{binding_id,head_generation,catalog_generation,reference_schema_version,pins_complete,
   unknown_head_present,pending_intents_present,external_scope_present,
   live_pack_ids,history_pack_ids,trash_pack_ids,retained_pack_ids,unknown_pack_ids,dead_pack_ids,closure_digest};
  w.validate()?;Ok(w)
 }
 #[allow(clippy::too_many_arguments)]
 fn compute_digest(binding_id:&str,head_generation:u64,catalog_generation:u64,reference_schema_version:u32,
  live:&BTreeSet<String>,history:&BTreeSet<String>,trash:&BTreeSet<String>,
  retained:&BTreeSet<String>,unknown:&BTreeSet<String>,dead:&BTreeSet<String>)->Result<[u8;32]>{
  gc_witness_digest(&("pack-gc-complete-closure-v1",binding_id,head_generation,catalog_generation,
   reference_schema_version,live,history,trash,retained,unknown,dead))
 }
 pub(crate) fn validate(&self)->Result<()>{
  ensure!(opaque_lower64(&self.binding_id),"pack GC closure invalid binding_id");
  ensure!(self.head_generation>0&&self.catalog_generation>0,"pack GC closure generation must be positive");
  ensure!(self.reference_schema_version==2,"pack GC HOLD: legacy or unrecognized reference schema version {}",self.reference_schema_version);
  ensure!(self.pins_complete,"pack GC HOLD: retained generation pins incomplete");
  ensure!(!self.unknown_head_present,"pack GC HOLD: unknown remote head present");
  ensure!(!self.pending_intents_present,"pack GC HOLD: pending or unknown GC/upload intents present");
  ensure!(!self.external_scope_present,"pack GC HOLD: external unowned scope present");
  for set in [&self.live_pack_ids,&self.history_pack_ids,&self.trash_pack_ids,&self.retained_pack_ids,&self.unknown_pack_ids,&self.dead_pack_ids]{
   ensure!(set.iter().all(|id|opaque_lower64(id)),"pack GC closure contains invalid pack ID");
  }
  ensure!(!self.dead_pack_ids.is_empty(),"pack GC closure has no dead packs to delete");
  for dead in &self.dead_pack_ids{
   ensure!(!self.live_pack_ids.contains(dead)&&!self.history_pack_ids.contains(dead)
    &&!self.trash_pack_ids.contains(dead)&&!self.retained_pack_ids.contains(dead)
    &&!self.unknown_pack_ids.contains(dead),
    "pack GC HOLD: dead candidate {dead} is still pinned by live/history/trash/retained/unknown refs");
  }
  let expected=Self::compute_digest(&self.binding_id,self.head_generation,self.catalog_generation,self.reference_schema_version,
   &self.live_pack_ids,&self.history_pack_ids,&self.trash_pack_ids,&self.retained_pack_ids,&self.unknown_pack_ids,&self.dead_pack_ids)?;
  ensure!(self.closure_digest==expected&&self.closure_digest!=[0;32],"pack GC closure digest mismatch");
  Ok(())
 }
 pub(crate) fn dead_pack_ids(&self)->&BTreeSet<String>{&self.dead_pack_ids}
 pub(crate) fn closure_digest(&self)->[u8;32]{self.closure_digest}
}

/// Condition 3: Explicit user-confirmed permanent-delete scope witness binding
/// exact workspace scope, owner, authenticated head, and dead pack IDs.
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct UserPermanentDeleteScopeWitness{
 workspace_scope:[u8;32],
 owner_id:[u8;32],
 binding_id:String,
 head_generation:u64,
 manifest_seal_digest:String,
 confirmed_dead_pack_ids:BTreeSet<String>,
 explicit_user_confirmation:bool,
 confirmation_digest:[u8;32],
}
impl UserPermanentDeleteScopeWitness{
 pub(crate) fn confirm(workspace_scope:[u8;32],owner_id:[u8;32],binding_id:String,
  head_generation:u64,manifest_seal_digest:String,confirmed_dead_pack_ids:BTreeSet<String>,
  explicit_user_confirmation:bool)->Result<Self>{
  let confirmation_digest=Self::compute_digest(workspace_scope,owner_id,&binding_id,
   head_generation,&manifest_seal_digest,&confirmed_dead_pack_ids)?;
  let w=Self{workspace_scope,owner_id,binding_id,head_generation,manifest_seal_digest,
   confirmed_dead_pack_ids,explicit_user_confirmation,confirmation_digest};
  w.validate()?;Ok(w)
 }
 fn compute_digest(workspace_scope:[u8;32],owner_id:[u8;32],binding_id:&str,
  head_generation:u64,manifest_seal_digest:&str,confirmed:&BTreeSet<String>)->Result<[u8;32]>{
  gc_witness_digest(&("pack-gc-user-permanent-delete-scope-v1",workspace_scope,owner_id,
   binding_id,head_generation,manifest_seal_digest,confirmed))
 }
 pub(crate) fn validate(&self)->Result<()>{
  ensure!(self.workspace_scope!=[0;32]&&self.owner_id!=[0;32],"pack GC user witness missing workspace/owner scope");
  ensure!(opaque_lower64(&self.binding_id)&&self.head_generation>0&&opaque_lower64(&self.manifest_seal_digest),"pack GC user witness invalid head binding");
  ensure!(self.explicit_user_confirmation,"pack GC HOLD: explicit user confirmation for permanent delete is required");
  ensure!(!self.confirmed_dead_pack_ids.is_empty()&&self.confirmed_dead_pack_ids.iter().all(|id|opaque_lower64(id)),"pack GC user witness dead pack set invalid");
  let expected=Self::compute_digest(self.workspace_scope,self.owner_id,&self.binding_id,
   self.head_generation,&self.manifest_seal_digest,&self.confirmed_dead_pack_ids)?;
  ensure!(self.confirmation_digest==expected&&self.confirmation_digest!=[0;32],"pack GC user confirmation digest mismatch");
  Ok(())
 }
 pub(crate) fn workspace_scope(&self)->[u8;32]{self.workspace_scope}
 pub(crate) fn owner_id(&self)->[u8;32]{self.owner_id}
 pub(crate) fn confirmed_dead_pack_ids(&self)->&BTreeSet<String>{&self.confirmed_dead_pack_ids}
 pub(crate) fn confirmation_digest(&self)->[u8;32]{self.confirmation_digest}
}

/// Condition 4: Persisted durable intent witness written BEFORE any physical
/// permanent delete is dispatched.
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct DurableIntentWitness{
 intent_id:String,
 workspace_scope:[u8;32],
 owner_id:[u8;32],
 binding_id:String,
 head_generation:u64,
 manifest_seal_digest:String,
 intended_dead_pack_ids:BTreeSet<String>,
 persisted_state_digest:[u8;32],
 persisted_before_delete:bool,
}
impl DurableIntentWitness{
 #[allow(clippy::too_many_arguments)]
 pub(crate) fn from_persisted_intent(intent_id:String,workspace_scope:[u8;32],owner_id:[u8;32],
  binding_id:String,head_generation:u64,manifest_seal_digest:String,
  intended_dead_pack_ids:BTreeSet<String>,persisted_state_digest:[u8;32],
  persisted_before_delete:bool)->Result<Self>{
  let w=Self{intent_id,workspace_scope,owner_id,binding_id,head_generation,manifest_seal_digest,
   intended_dead_pack_ids,persisted_state_digest,persisted_before_delete};
  w.validate()?;Ok(w)
 }
 pub(crate) fn validate(&self)->Result<()>{
  ensure!(self.intent_id.len()==32||self.intent_id.len()==64,"pack GC intent_id length invalid");
  ensure!(self.intent_id.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)),"pack GC intent_id not lowercase hex");
  ensure!(self.workspace_scope!=[0;32]&&self.owner_id!=[0;32],"pack GC durable intent missing workspace/owner scope");
  ensure!(opaque_lower64(&self.binding_id)&&self.head_generation>0&&opaque_lower64(&self.manifest_seal_digest),"pack GC durable intent invalid head binding");
  ensure!(!self.intended_dead_pack_ids.is_empty()&&self.intended_dead_pack_ids.iter().all(|id|opaque_lower64(id)),"pack GC durable intent dead set invalid");
  ensure!(self.persisted_before_delete&&self.persisted_state_digest!=[0;32],"pack GC HOLD: durable intent must be persisted before any delete");
  Ok(())
 }
 pub(crate) fn intent_id(&self)->&str{&self.intent_id}
 pub(crate) fn persisted_state_digest(&self)->[u8;32]{self.persisted_state_digest}
}

/// Condition 5: Exact owned permanent-delete backend qualification.
/// Explicitly rejects S3 delete markers, unversioned S3 plain delete,
/// plain path remove, and account-level or soft delete.
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub(crate) enum PermanentDeletePrimitive{
 LocalNativeExactHandle,
 S3VersionedExactPermanentDelete,
 S3DeleteMarker,
 UnversionedS3PlainDelete,
 PlainPathRemove,
 AccountLevelOrSoftDelete,
}
impl PermanentDeletePrimitive{
 pub(crate) fn is_qualified_permanent(self)->bool{
  matches!(self,Self::LocalNativeExactHandle|Self::S3VersionedExactPermanentDelete)
 }
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct PermanentDeleteBackendWitness{
 primitive:PermanentDeletePrimitive,
 backend_scope_id:String,
 positive_absence_readback_supported:bool,
 owner_binding_verified:bool,
 rejects_soft_delete_and_delete_markers:bool,
 qualification_digest:[u8;32],
}
impl PermanentDeleteBackendWitness{
 pub(crate) fn new(primitive:PermanentDeletePrimitive,backend_scope_id:String,
  positive_absence_readback_supported:bool,owner_binding_verified:bool,
  rejects_soft_delete_and_delete_markers:bool,qualification_digest:[u8;32])->Result<Self>{
  let w=Self{primitive,backend_scope_id,positive_absence_readback_supported,
   owner_binding_verified,rejects_soft_delete_and_delete_markers,qualification_digest};
  w.validate()?;Ok(w)
 }
 pub(crate) fn validate(&self)->Result<()>{
  ensure!(self.primitive.is_qualified_permanent(),
   "pack GC HOLD: backend delete primitive {:?} is not a qualified exact permanent delete",self.primitive);
  ensure!(bounded_gc_token(&self.backend_scope_id),"pack GC backend witness invalid backend_scope_id");
  ensure!(self.positive_absence_readback_supported,"pack GC HOLD: backend lacks positive absence readback");
  ensure!(self.owner_binding_verified,"pack GC HOLD: backend owner/workspace binding not verified");
  ensure!(self.rejects_soft_delete_and_delete_markers,"pack GC HOLD: backend does not reject soft-delete/delete-markers");
  ensure!(self.qualification_digest!=[0;32],"pack GC backend qualification digest missing");
  Ok(())
 }
 pub(crate) fn primitive(&self)->PermanentDeletePrimitive{self.primitive}
 pub(crate) fn backend_scope_id(&self)->&str{&self.backend_scope_id}
 pub(crate) fn qualification_digest(&self)->[u8;32]{self.qualification_digest}
}

/// Sealed capability authorizing physical whole-pack permanent deletion ONLY
/// when all five typed witnesses are verified and mutually bound:
/// 1. Authenticated exact head / version / CAS witness
/// 2. Complete closure across live + history + trash + retained + unknown refs
/// 3. Explicit user-confirmed permanent-delete scope binding exact dead pack IDs
/// 4. Persisted durable intent written before any physical delete
/// 5. Exact owned permanent-delete backend qualification
/// Private fields prevent external construction or bypass.
#[derive(Debug,PartialEq,Eq)]
pub(crate) struct QualifiedPackGc{
 head:AuthenticatedHeadWitness,
 closure:CompleteClosureWitness,
 user_scope:UserPermanentDeleteScopeWitness,
 durable_intent:DurableIntentWitness,
 backend:PermanentDeleteBackendWitness,
 authority_digest:[u8;32],
 sealed:bool,
}
impl QualifiedPackGc{
 pub(crate) fn issue(
  head:AuthenticatedHeadWitness,
  closure:CompleteClosureWitness,
  user_scope:UserPermanentDeleteScopeWitness,
  durable_intent:DurableIntentWitness,
  backend:PermanentDeleteBackendWitness,
 )->Result<Self>{
  head.validate()?;
  closure.validate()?;
  user_scope.validate()?;
  durable_intent.validate()?;
  backend.validate()?;
  let authority_digest=Self::compute_authority_digest(&head,&closure,&user_scope,&durable_intent,&backend)?;
  let auth=Self{head,closure,user_scope,durable_intent,backend,authority_digest,sealed:true};
  auth.verify()?;
  Ok(auth)
 }
 fn compute_authority_digest(
  head:&AuthenticatedHeadWitness,
  closure:&CompleteClosureWitness,
  user_scope:&UserPermanentDeleteScopeWitness,
  durable_intent:&DurableIntentWitness,
  backend:&PermanentDeleteBackendWitness,
 )->Result<[u8;32]>{
  #[derive(Serialize)]
  struct AuthorityDigestPayload<'a>{
   domain:&'static str,
   binding_id:&'a str,
   head_generation:u64,
   catalog_generation:u64,
   manifest_seal_digest:&'a str,
   head_version_token:&'a str,
   closure_digest:[u8;32],
   confirmation_digest:[u8;32],
   intent_id:&'a str,
   persisted_state_digest:[u8;32],
   primitive:PermanentDeletePrimitive,
   backend_scope_id:&'a str,
   qualification_digest:[u8;32],
  }
  gc_witness_digest(&AuthorityDigestPayload{
   domain:"qualified-pack-gc-authority-v1",
   binding_id:&head.binding_id,
   head_generation:head.head_generation,
   catalog_generation:head.catalog_generation,
   manifest_seal_digest:&head.manifest_seal_digest,
   head_version_token:&head.head_version_token,
   closure_digest:closure.closure_digest,
   confirmation_digest:user_scope.confirmation_digest,
   intent_id:&durable_intent.intent_id,
   persisted_state_digest:durable_intent.persisted_state_digest,
   primitive:backend.primitive,
   backend_scope_id:&backend.backend_scope_id,
   qualification_digest:backend.qualification_digest,
  })
 }
 pub(crate) fn verify(&self)->Result<()>{
  ensure!(self.sealed,"pack GC HOLD: unsealed authority");
  self.head.validate()?;
  self.closure.validate()?;
  self.user_scope.validate()?;
  self.durable_intent.validate()?;
  self.backend.validate()?;
  ensure!(self.head.binding_id==self.closure.binding_id
   &&self.head.binding_id==self.user_scope.binding_id
   &&self.head.binding_id==self.durable_intent.binding_id,
   "pack GC HOLD: binding_id mismatch across authority witnesses");
  ensure!(self.head.head_generation==self.closure.head_generation
   &&self.head.head_generation==self.user_scope.head_generation
   &&self.head.head_generation==self.durable_intent.head_generation
   &&self.head.catalog_generation==self.closure.catalog_generation,
   "pack GC HOLD: generation mismatch across authority witnesses");
  ensure!(self.head.manifest_seal_digest==self.user_scope.manifest_seal_digest
   &&self.head.manifest_seal_digest==self.durable_intent.manifest_seal_digest,
   "pack GC HOLD: manifest seal digest mismatch across authority witnesses");
  ensure!(self.user_scope.workspace_scope==self.durable_intent.workspace_scope
   &&self.user_scope.owner_id==self.durable_intent.owner_id,
   "pack GC HOLD: workspace/owner scope mismatch across authority witnesses");
  ensure!(self.closure.dead_pack_ids==self.user_scope.confirmed_dead_pack_ids
   &&self.closure.dead_pack_ids==self.durable_intent.intended_dead_pack_ids,
   "pack GC HOLD: dead pack ID set mismatch across closure, user confirmation, and durable intent");
  let expected=Self::compute_authority_digest(&self.head,&self.closure,&self.user_scope,&self.durable_intent,&self.backend)?;
  ensure!(self.authority_digest==expected&&self.authority_digest!=[0;32],"pack GC HOLD: sealed authority digest mismatch");
  Ok(())
 }
 pub(crate) fn permits_pack_delete(&self,pack_id:&str,binding_id:&str,workspace_scope:[u8;32],
  owner_id:[u8;32],intent_id:&str,primitive:PermanentDeletePrimitive,backend_scope_id:&str)->Result<()>{
  self.verify()?;
  ensure!(opaque_lower64(pack_id),"pack GC HOLD: invalid target pack_id");
  ensure!(self.head.binding_id==binding_id,"pack GC HOLD: target binding_id differs from authority");
  ensure!(self.user_scope.workspace_scope==workspace_scope&&self.user_scope.owner_id==owner_id,
   "pack GC HOLD: target workspace/owner differs from authority");
  ensure!(self.durable_intent.intent_id==intent_id,"pack GC HOLD: target intent_id differs from authority");
  ensure!(self.backend.primitive==primitive&&self.backend.backend_scope_id==backend_scope_id,
   "pack GC HOLD: target backend primitive/scope differs from authority");
  ensure!(self.closure.dead_pack_ids.contains(pack_id)
   &&!self.closure.live_pack_ids.contains(pack_id)
   &&!self.closure.history_pack_ids.contains(pack_id)
   &&!self.closure.trash_pack_ids.contains(pack_id)
   &&!self.closure.retained_pack_ids.contains(pack_id)
   &&!self.closure.unknown_pack_ids.contains(pack_id),
   "pack GC HOLD: pack {pack_id} is not an authorized dead target");
  Ok(())
 }
 pub(crate) fn binding_id(&self)->&str{&self.head.binding_id}
 pub(crate) fn workspace_scope(&self)->[u8;32]{self.user_scope.workspace_scope}
 pub(crate) fn owner_id(&self)->[u8;32]{self.user_scope.owner_id}
 pub(crate) fn head_generation(&self)->u64{self.head.head_generation}
 pub(crate) fn catalog_generation(&self)->u64{self.head.catalog_generation}
 pub(crate) fn manifest_seal_digest(&self)->&str{&self.head.manifest_seal_digest}
 pub(crate) fn intent_id(&self)->&str{&self.durable_intent.intent_id}
 pub(crate) fn dead_pack_ids(&self)->&BTreeSet<String>{&self.closure.dead_pack_ids}
 pub(crate) fn backend_scope_id(&self)->&str{&self.backend.backend_scope_id}
 pub(crate) fn authority_digest(&self)->[u8;32]{self.authority_digest}
}
/// This legacy mutation wire has path-derived member IDs and no authenticated
/// history/trash reference closure. It may continue ordinary Pack/unlist,
/// but cannot silently consume a request for CS-owned version management.
/// Explicit Native strategy keeps Packed unlist-only: there is no separate
/// provider object for the member. Unresolved default with an actual
/// management request must HOLD rather than infer native capability.
#[inline]
pub(crate) fn require_legacy_pack_mutation(policy:&crate::processor_policy::Policy)->Result<()>{
 use cloudsync_base::remote_recycle::RecycleStrategy;
 let requested=policy.history_enabled()||policy.recycle_enabled()==Some(true);
 ensure!(!requested||policy.recycle_strategy()==RecycleStrategy::NativeProvider,
  "Pack reference lifecycle HOLD: explicit stable logical identity enrollment and authenticated combined manifest publication required");
 Ok(())
}
pub(crate) const PACK_GC_HOLD:&str="physical Pack GC HOLD: authenticated combined reference publication, exact head and permanent deletion capability are not qualified";
#[inline]
pub(crate) fn require_pack_gc_authority(authority:Option<&QualifiedPackGc>)->Result<()>{
 match authority{Some(auth)=>auth.verify(),None=>anyhow::bail!(PACK_GC_HOLD)}
}
pub fn global_prune_plan(all:&BTreeMap<String,PackInfo>,pinned:&[Manifest],pins_complete:bool,unused_percent:u8,max_rewrite:u64,max_network:u64)->Result<PrunePlan>{
 ensure!(unused_percent<=100,"invalid unused byte budget");
 let mut plan=PrunePlan{whole_dead:BTreeSet::new(),repack:vec![],remaining_dead:0,remaining_payload:0};
 // A completion flag without any committed generation cannot prove that
 // a nonempty physical inventory is dead (e.g. omitted current manifest or
 // initial staging before first publication). Keep every pack in this case.
 if !pins_complete||pinned.is_empty()||pinned.iter().all(|m|m.generation==0){return Ok(plan)}
 let mut root:Option<&str>=None;for (id,p) in all{ensure!(id==&p.id&&opaque(id)&&opaque(&p.class.binding_id)&&p.class.domain==p.domain&&p.payload_len>0&&p.payload_len<p.len&&p.len<=32*MIB as u64,"invalid inventory descriptor");if let Some(b)=root{ensure!(b==p.class.binding_id,"pruning multiple authorization roots is forbidden")}else{root=Some(&p.class.binding_id)}}
 // Validate each live referenced descriptor once per pinned manifest, rather
 // than scanning all live entries for every (also obsolete) descriptor.
 let mut generations:BTreeMap<u64,&Manifest>=BTreeMap::new();
 let mut pinned_binding:Option<&str>=None;
 for m in pinned{
  validate_manifest(m)?;ensure!(root.is_none_or(|b|b==m.binding_id)&&pinned_binding.is_none_or(|b|b==m.binding_id),"pinned manifest binding mismatch");
  pinned_binding=Some(&m.binding_id);
  ensure!(m.generation>0||(m.entries.is_empty()&&m.packs.is_empty()&&m.tombstones.is_empty()),"nonempty generation zero");
  if let Some(prior)=generations.insert(m.generation,m){ensure!(prior==m,"conflicting pinned manifest generation");}
  let live_packs:BTreeSet<&str>=m.entries.values().map(|e|e.pack_id.as_str()).collect();
  for id in live_packs{
   let p=m.packs.get(id).context("unknown pinned pack")?;
   ensure!(all.get(id)==Some(p),"pinned pack descriptor differs from inventory");
  }
 }
 // A physical immutable span must describe the exact same recorded bytes,
 // logical identity and placement in every observed generation. Deduplicating
 // offsets alone would hide contradictory pin evidence. Tombstones observed
 // in older pins must remain exact in every later pin; append/delete/trim
 // never permit a deleted logical ID to revive or lose its tombstone.
 // This consistency check does not authenticate pins or establish a current
 // head, complete inventory, reader lease, or deletion authority.
 let mut immutable_spans:BTreeMap<(&str,u64,u64),&Entry>=BTreeMap::new();
 let mut observed_tombstones:BTreeMap<&str,&Tombstone>=BTreeMap::new();
 for m in generations.values(){
  for (key,prior) in &observed_tombstones{ensure!(m.tombstones.get(*key)==Some(*prior),"pinned tombstone changed or disappeared");}
  for (key,tombstone) in &m.tombstones{observed_tombstones.entry(key.as_str()).or_insert(tombstone);}
  for e in m.entries.values(){
   if let Some(prior)=immutable_spans.insert((e.pack_id.as_str(),e.offset,e.stored_len),e){ensure!(prior==e,"conflicting pinned immutable record span");}
  }
 }
 // Current-only relocation cannot reclaim packs retained by older immutable
 // generations. A complete pin set includes the current generation; even its
 // largest generation is a planning reference, NOT authority to remove bytes.
 let newest=*generations.keys().next_back().context("missing committed generation")?;
 let retained:BTreeSet<&str>=pinned.iter().filter(|m|m.generation<newest).flat_map(|m|m.entries.values().map(|e|e.pack_id.as_str())).collect();
 let mut ranges:BTreeMap<String,BTreeSet<(u64,u64)>>=BTreeMap::new();
 for e in pinned.iter().flat_map(|m|m.entries.values()){ensure!(all.contains_key(&e.pack_id),"unknown referenced pack");ranges.entry(e.pack_id.clone()).or_default().insert((e.offset,e.stored_len));}
 let mut candidates=vec![];
 for (id,p) in all{
  ensure!(p.payload_len<=p.len,"invalid payload boundary");let mut end=0u64;let mut live=0u64;
  if let Some(set)=ranges.get(id){for (offset,len) in set{ensure!(*offset>=end&&offset.checked_add(*len).is_some_and(|x|x<=p.payload_len),"overlapping or invalid pinned range");end=offset+len;live=live.checked_add(*len).context("live bytes overflow")?;}}
  let dead=p.payload_len-live;
  if live==0{plan.whole_dead.insert(id.clone());continue}
  plan.remaining_payload=plan.remaining_payload.checked_add(p.payload_len).context("payload overflow")?;plan.remaining_dead=plan.remaining_dead.checked_add(dead).context("dead overflow")?;
  if dead>0&&!retained.contains(id.as_str()){let write_budget=live.checked_add(p.len-p.payload_len).context("write budget overflow")?;let network_budget=live.checked_add(write_budget).context("network budget overflow")?;candidates.push(Repack{pack_id:id.clone(),dead,live,write_budget,network_budget})}
 }
 candidates.sort_by(|a,b|((b.dead as u128)*(a.network_budget as u128)).cmp(&((a.dead as u128)*(b.network_budget as u128))).then_with(||a.pack_id.cmp(&b.pack_id)));
 let mut spend_write=0u64;let mut spend_network=0u64;
 for candidate in candidates{
  if (plan.remaining_dead as u128)*100<=(plan.remaining_payload as u128)*(unused_percent as u128){break}
  if spend_write.checked_add(candidate.write_budget).is_none_or(|x|x>max_rewrite)||spend_network.checked_add(candidate.network_budget).is_none_or(|x|x>max_network){continue}
  spend_write+=candidate.write_budget;spend_network+=candidate.network_budget;plan.remaining_dead-=candidate.dead;plan.remaining_payload-=candidate.dead;plan.repack.push(candidate);
 }
 Ok(plan)
}
#[cfg(test)]
fn unreferenced_packs(all:&BTreeSet<String>,pinned:&[Manifest],pins_complete:bool)->BTreeSet<String>{
 if !pins_complete{return BTreeSet::new()}
 let live:BTreeSet<_>=pinned.iter().flat_map(|m|m.entries.values().map(|e|e.pack_id.clone())).collect();
 all.difference(&live).cloned().collect()
}
#[cfg(test)]
fn fixture(label:&str)->PathBuf{let d=std::env::temp_dir().join(format!("dot-pack-rust-{}-{label}",std::process::id()));assert!(!d.exists());fs::create_dir(&d).unwrap();d}
#[cfg(test)]
struct Local{root:PathBuf}
#[cfg(test)]
impl Local{fn open(root:PathBuf)->Result<Self>{fs::create_dir_all(root.join("packs"))?;fs::create_dir_all(root.join("manifest"))?;Ok(Self{root})}
 fn manifest(&self,g:u64,codec:&impl RecordCodec)->Result<Manifest>{load_manifest(self,&hash(b"binding"),g,codec)}
}
#[cfg(test)]
impl PackStore for Local{
 fn verified_range_and_conditional_commit(&self)->bool{true}
 fn permits(&self,binding_id:&str,directory_id:&str)->bool{self.permits_binding(binding_id)&&opaque(directory_id)}
 fn permits_binding(&self,binding_id:&str)->bool{binding_id==hash(b"binding")}
 fn may_rebuild_index(&self,class:&PackClass)->bool{self.permits_binding(&class.binding_id)}
 fn create_immutable(&self,p:&PackInfo,source:&Path)->Result<()>{ensure!(opaque(&p.id),"bad pack id");let mut input=File::open(source)?;let mut stage=tempfile::NamedTempFile::new_in(self.root.join("packs"))?;let mut h=blake3::Hasher::new();let mut n=0u64;let mut buf=[0u8;65536];loop{let got=input.read(&mut buf)?;if got==0{break}n+=got as u64;ensure!(n<=p.len&&n<=32*MIB as u64,"pack exceeds declared limit");h.update(&buf[..got]);stage.write_all(&buf[..got])?;}ensure!(n==p.len,"wrong pack len");stage.as_file().sync_all()?;ensure!(h.finalize().to_hex().as_str()==p.id,"pack hash mismatch");stage.persist_noclobber(self.root.join("packs").join(&p.id)).map_err(|e|e.error)?;Ok(())}
 fn read_range(&self,p:&PackInfo,offset:u64,len:u64)->Result<Vec<u8>>{ensure!(opaque(&p.id)&&len<=MAX_RECORD as u64+MIB as u64&&offset.checked_add(len).is_some_and(|end|end<=p.len),"range");let mut f=File::open(self.root.join("packs").join(&p.id))?;ensure!(f.metadata()?.len()==p.len,"pack size");f.seek(SeekFrom::Start(offset))?;let mut bytes=vec![0;len as usize];f.read_exact(&mut bytes)?;Ok(bytes)}
 fn publish_manifest(&self,expected:u64,sealed:&[u8])->Result<()>{if expected>0{ensure!(self.root.join("manifest").join(expected.to_string()).is_file(),"missing parent generation")}ensure!(sealed.len()<=MAX_MANIFEST_STORED,"manifest bounds");let mut stage=tempfile::NamedTempFile::new_in(self.root.join("manifest"))?;stage.write_all(sealed)?;stage.as_file().sync_all()?;stage.persist_noclobber(self.root.join("manifest").join(expected.checked_add(1).context("generation overflow")?.to_string())).map_err(|e|e.error)?;Ok(())}
 fn read_manifest(&self,generation:u64)->Result<Vec<u8>>{let p=self.root.join("manifest").join(generation.to_string());ensure!(fs::metadata(&p)?.len()<=MAX_MANIFEST_STORED as u64,"manifest bounds");Ok(fs::read(p)?)}
}
#[cfg(test)]
struct FaultStore<'a>{base:&'a Local,fail_commit:bool,corrupt_footer:bool}
#[cfg(test)]
impl PackStore for FaultStore<'_>{
 fn verified_range_and_conditional_commit(&self)->bool{true}
 fn permits(&self,binding_id:&str,directory_id:&str)->bool{self.base.permits(binding_id,directory_id)}
 fn permits_binding(&self,binding_id:&str)->bool{self.base.permits_binding(binding_id)}
 fn may_rebuild_index(&self,class:&PackClass)->bool{self.base.may_rebuild_index(class)}
 fn create_immutable(&self,p:&PackInfo,source:&Path)->Result<()>{self.base.create_immutable(p,source)}
 fn read_range(&self,p:&PackInfo,offset:u64,len:u64)->Result<Vec<u8>>{let mut b=self.base.read_range(p,offset,len)?;if self.corrupt_footer&&offset>=p.payload_len&&len>12{b[0]^=1}Ok(b)}
 fn publish_manifest(&self,expected:u64,sealed:&[u8])->Result<()>{ensure!(!self.fail_commit,"synthetic interrupted publish");self.base.publish_manifest(expected,sealed)}
 fn read_manifest(&self,generation:u64)->Result<Vec<u8>>{self.base.read_manifest(generation)}
}
#[test]fn authenticated_footer_corruption_and_interrupted_publish(){
 let d=fixture("fault");let stage=d.join("stage");fs::create_dir(&stage).unwrap();let store=Local::open(d.join("remote")).unwrap();let codec=TestCodec::new(true).unwrap();let b=PackBuilder::new(stage,8*MIB).unwrap();
 let id=hash(b"one");let (p,e)=b.build(Domain::Data,&[prepare(id.clone(),hash(b"v1"),1,1,Domain::Data,Format::Raw,true,Some(1),b"old",&codec).unwrap()],GroupMode::Directory,&codec).unwrap();
 let empty=Manifest{generation:0,binding_id:hash(b"binding"),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};let old=append_generation(&store,&empty,&p,e,&codec).unwrap();
 let bad=FaultStore{base:&store,fail_commit:false,corrupt_footer:true};assert!(rebuild_index(&bad,&p[0].info,&codec).is_err());
 let (p2,e2)=b.build(Domain::Data,&[prepare(id.clone(),hash(b"v2"),2,1,Domain::Data,Format::Raw,true,Some(1),b"new",&codec).unwrap()],GroupMode::Directory,&codec).unwrap();
 let interrupted=FaultStore{base:&store,fail_commit:true,corrupt_footer:false};assert!(append_generation(&interrupted,&old,&p2,e2,&codec).is_err());
 assert_eq!(store.manifest(1,&codec).unwrap(),old);assert!(store.manifest(2,&codec).is_err());assert_eq!(read_entry(&store,&old,&id,Domain::Data,&codec).unwrap(),b"old");assert!(store.root.join("packs").join(&p2[0].info.id).exists()); // orphan remains for future conservative planner
}
#[test]fn data_plain_optional_preview_encrypted_and_wrong_context(){
 let c=TestCodec::new(false).unwrap();let id=hash(b"id");let version=hash(b"version");
 let data=prepare(id.clone(),version.clone(),1,1,Domain::Data,Format::Zstd,false,None,b"hello",&c).unwrap();assert!(!data.identity.encrypted);
 assert!(prepare(id.clone(),version.clone(),1,1,Domain::Preview,Format::Raw,false,None,b"preview",&c).is_err());
 let p=prepare(id,version,1,1,Domain::Preview,Format::Raw,true,Some(1),b"preview",&c).unwrap();assert!(p.bytes[1..].starts_with(b"RCLONE\0\0"));let mut wrong=p.identity.clone();wrong.source_version=hash(b"wrong");assert!(c.open(&wrong,&p.bytes[1..]).is_err());
}
#[test]fn records_store_bare_frames_and_read_single_object_headers(){
 use transform::{CompressModeV2 as Mode,TransformConfigV2 as Config,TransformV2 as Transform};
 let d=fixture("record-framing");let staging=d.join("stage");fs::create_dir(&staging).unwrap();let store=Local::open(d.join("remote")).unwrap();
 let c=TestCodec::new(true).unwrap();let plain=b"pack record framing ".repeat(4096);
 let builder=PackBuilder::new(staging,8*MIB).unwrap();let mut records=vec![];
 for (n,format,mode,magic) in [(0u8,Format::Gzip,Mode::Gzip,&[0x1f,0x8b][..]),(1,Format::Zstd,Mode::Zstd,&[0x28,0xb5,0x2f,0xfd][..])]{
  let bare=prepare(hash(&[n]),hash(b"v1"),1,1,Domain::Data,format,false,None,&plain,&c).unwrap();
  assert_eq!(bare.identity.format,format);assert!(bare.bytes[1..].starts_with(magic));
  let mut framed=prepare(hash(&[n+2]),hash(b"v1"),1,1,Domain::Data,format,false,None,&plain,&c).unwrap();
  let object=Transform::new(Config{compress:mode,gzip_level:6,..Default::default()}).unwrap().encode_bytes(&plain).unwrap();
  assert!(CsCompHeader::parse(&object).is_some());framed.bytes.truncate(1);framed.bytes.extend(object);
  records.push(bare);records.push(framed);
 }
 let (packs,entries)=builder.build(Domain::Data,&records,GroupMode::Directory,&c).unwrap();
 let empty=Manifest{generation:0,binding_id:hash(b"binding"),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
 let m=append_generation(&store,&empty,&packs,entries.clone(),&c).unwrap();
 for entry in &entries{
  assert_eq!(read_entry(&store,&m,&entry.identity.logical_id,Domain::Data,&c).unwrap(),plain);
  let pack=&m.packs[&entry.pack_id];let range=store.read_range(pack,entry.offset,entry.stored_len).unwrap();
  assert_eq!(decode_data_record_with_range_digest(entry,pack,&range,&hash(&range),&c).unwrap(),plain);
 }
}
#[test]fn physical_pack_range_update_and_conservative_gc(){
 let d=fixture("range");let staging=d.join("stage");fs::create_dir(&staging).unwrap();let remote=d.join("remote");let store=Local::open(remote.clone()).unwrap();let codec=TestCodec::new(true).unwrap();let b=PackBuilder::new(staging.clone(),8*MIB).unwrap();let preview_builder=PackBuilder::new(staging,768*1024).unwrap();
 let mut data=vec![];let mut preview=vec![];for i in 0..96u64{let id=hash(&i.to_le_bytes());let version=hash(b"version1");let bytes=vec![(i%251)as u8;65536];data.push(prepare(id.clone(),version.clone(),1,1,Domain::Data,Format::Zstd,true,Some(1),&bytes,&codec).unwrap());preview.push(prepare(id,version,1,1,Domain::Preview,Format::Raw,true,Some(1),&bytes[..256],&codec).unwrap());}
 let (mut packs,mut entries)=b.build(Domain::Data,&data,GroupMode::Directory,&codec).unwrap();let (p,e)=preview_builder.build(Domain::Preview,&preview,GroupMode::Directory,&codec).unwrap();packs.extend(p);entries.extend(e);assert_eq!(packs.len(),2);let empty=Manifest{generation:0,binding_id:hash(b"binding"),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
 let m=append_generation(&store,&empty,&packs,entries,&codec).unwrap();
 for p in &packs{let recovered=rebuild_index(&store,&p.info,&codec).unwrap();assert_eq!(recovered.len(),96);for e in recovered{assert_eq!(m.entries.get(&record_key(&e.identity.logical_id,e.identity.domain)),Some(&e));}}let independent=Local::open(remote.clone()).unwrap();let independent_m=independent.manifest(1,&codec).unwrap();
 for i in 0..96u64{let id=hash(&i.to_le_bytes());assert_eq!(read_entry(&independent,&independent_m,&id,Domain::Data,&codec).unwrap(),vec![(i%251)as u8;65536]);assert_eq!(read_entry(&independent,&independent_m,&id,Domain::Preview,&codec).unwrap(),vec![(i%251)as u8;256]);}
 let chosen=hash(&0u64.to_le_bytes());let replacement=prepare(chosen.clone(),hash(b"version2"),2,2,Domain::Data,Format::Gzip,true,Some(1),b"new",&codec).unwrap();let (p,e)=b.build(Domain::Data,&[replacement],GroupMode::Directory,&codec).unwrap();
 let m2=append_generation(&store,&m,&p,e,&codec).unwrap();assert_eq!(m2.generation,2);assert_eq!(read_committed_record(&store,&m2.binding_id,2,&chosen,Domain::Data,&codec).unwrap(),b"new");assert!(read_committed_record(&store,&hash(b"other binding"),2,&chosen,Domain::Data,&codec).is_err());assert_eq!(read_entry(&store,&m2,&chosen,Domain::Data,&codec).unwrap(),b"new");assert_eq!(read_entry(&store,&m,&chosen,Domain::Data,&codec).unwrap(),vec![0;65536]);
 let all=m2.packs.keys().cloned().collect();assert!(unreferenced_packs(&all,&[m.clone(),m2.clone()],true).is_empty());assert!(unreferenced_packs(&all,&[],false).is_empty());
 let m3=delete_entry(&store,&m2,&chosen,Domain::Data,2,&codec).unwrap();assert_eq!(m3.generation,3);assert!(read_entry(&store,&m3,&chosen,Domain::Data,&codec).is_err());assert_eq!(read_entry(&store,&m2,&chosen,Domain::Data,&codec).unwrap(),b"new");assert!(m3.tombstones.contains_key(&record_key(&chosen,Domain::Data)));assert!(delete_entry(&store,&m3,&chosen,Domain::Data,2,&codec).is_err());
 let offline=prepare(chosen.clone(),hash(b"offline"),3,3,Domain::Data,Format::Raw,true,Some(1),b"offline data",&codec).unwrap();let (p,e)=b.build(Domain::Data,&[offline],GroupMode::Directory,&codec).unwrap();assert!(append_generation(&store,&m3,&p,e.clone(),&codec).is_err());assert!(append_generation(&store,&m2,&p,e,&codec).is_err());assert_eq!(store.manifest(3,&codec).unwrap(),m3);
 let only_current=unreferenced_packs(&all,&[m3.clone()],true);assert_eq!(only_current.len(),1);assert!(unreferenced_packs(&all,&[m2.clone(),m3.clone()],true).is_empty());assert!(plan_compaction(&m3.packs,&[m3.clone()],false,50).unwrap().is_empty());
 let keep=hash(&1u64.to_le_bytes());let copied=copy_committed_live_record(&store,&m3.binding_id,3,&keep,Domain::Data,&codec).unwrap();let old_digest=hash(&copied.bytes);let (rp,re)=b.build(Domain::Data,&[copied],GroupMode::Directory,&codec).unwrap();assert_eq!(re[0].stored_digest,old_digest);let m4=relocate_generation(&store,&m3,&rp,re,&codec).unwrap();assert_eq!(m4.generation,4);assert_eq!(m3.entries[&record_key(&keep,Domain::Data)].identity,m4.entries[&record_key(&keep,Domain::Data)].identity);assert_eq!(read_entry(&store,&m4,&keep,Domain::Data,&codec).unwrap(),vec![1;65536]);assert_eq!(read_entry(&store,&m3,&keep,Domain::Data,&codec).unwrap(),vec![1;65536]);
 assert!(global_prune_plan(&m4.packs,&[m4.clone()],false,5,1<<20,1<<20).unwrap().whole_dead.is_empty());
 // New candidate: current descriptor trim is a metadata-only generation.
 // Historical readers and all physical immutable packs remain available.
 let m5=trim_current_descriptors(&store,&m4,&codec).unwrap();
 assert_eq!(m5.generation,m4.generation+1);assert_eq!(m5.entries,m4.entries);
 assert_eq!(m5.tombstones,m4.tombstones);assert!(m5.packs.len()<m4.packs.len());
 assert_eq!(read_committed_record(&store,&m2.binding_id,m2.generation,&chosen,Domain::Data,&codec).unwrap(),b"new");
 assert_eq!(read_committed_record(&store,&m5.binding_id,m5.generation,&keep,Domain::Data,&codec).unwrap(),vec![1;65536]);
 assert_eq!(trim_current_descriptors(&store,&m5,&codec).unwrap(),m5);
 // True physical GC still forbidden unless all pins are complete and an
 // independent inventory is supplied; current descriptor set is insufficient.
 assert!(global_prune_plan(&m4.packs,&[m2.clone(),m5.clone()],true,5,1<<20,1<<20).is_ok());
 println!("physical separate packs/range/revision evidence={}",d.display());
}



#[test]fn prune_plan_requires_committed_pin_and_rejects_conflicting_generation() {
 let pid=hash(b"synthetic pack");let binding=hash(b"binding");
 let info=PackInfo{domain:Domain::Data,class:PackClass{domain:Domain::Data,binding_id:binding.clone(),parent_id:hash(b"parent"),directory_id:Some(hash(b"directory")),policy_revision:1,key_version:None,encrypted:false,temperature:1},id:pid.clone(),len:1050,payload_len:1000};
 let all=BTreeMap::from([(pid.clone(),info)]);
 let empty=Manifest{generation:0,binding_id:binding,entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
 let no=|p:PrunePlan|p.whole_dead.is_empty()&&p.repack.is_empty();
 assert!(no(global_prune_plan(&all,&[],true,5,10000,10000).unwrap()));
 assert!(no(global_prune_plan(&all,&[empty.clone()],true,5,10000,10000).unwrap()));
 assert!(no(global_prune_plan(&all,&[],false,5,10000,10000).unwrap()));
 let committed=Manifest{generation:1,..empty.clone()};
 // A genuine committed empty manifest can identify an unreferenced pack for
 // a plan only, given the existing caller contract of complete authenticated
 // physical inventory and all reader/history pins.
 let normal=global_prune_plan(&all,&[committed.clone()],true,5,10000,10000).unwrap();
 assert_eq!(normal.whole_dead,BTreeSet::from([pid.clone()]));
 // Duplicate equal pin manifests are harmless; divergent same-generation
 // evidence is not authoritative even when both are individually well formed.
 let repeated=global_prune_plan(&all,&[committed.clone(),committed.clone()],true,5,10000,10000).unwrap();
 assert_eq!(repeated,normal);
 let contradictory=Manifest{packs:all.clone(),..committed.clone()};
 assert!(global_prune_plan(&all,&[committed,contradictory],true,5,10000,10000).is_err());
 assert!(all.contains_key(&pid)); // no physical mutation in any branch
}

#[test]fn global_unused_budget_cost_sorted_and_network_limited(){
 let mut all=BTreeMap::new();let mut entries=BTreeMap::new();
 for (i,live) in [(1u64,100u64),(2,800),(3,1000),(4,0)]{
  let pid=hash(&i.to_le_bytes());all.insert(pid.clone(),PackInfo{domain:Domain::Data,class:PackClass{domain:Domain::Data,binding_id:hash(b"binding"),parent_id:hash(b"parent"),directory_id:Some(hash(b"dir")),policy_revision:1,key_version:None,encrypted:false,temperature:1},id:pid.clone(),len:1050,payload_len:1000});
  if live>0{let id=hash(&[i as u8]);let identity=Identity{logical_id:id.clone(),source_version:hash(b"version"),logical_revision:1,binding_id:hash(b"binding"),directory_id:hash(b"dir"),policy_revision:1,domain:Domain::Data,format:Format::Raw,encrypted:false,key_version:None,plain_len:live,plain_digest:hash(b"synthetic")};entries.insert(record_key(&id,Domain::Data),Entry{identity,placement:Placement{parent_id:hash(b"parent"),temperature:1},pack_id:pid,offset:0,stored_len:live,stored_digest:hash(b"synthetic")});}
 }
 let pinned=Manifest{generation:1,binding_id:hash(b"binding"),entries,packs:all.clone(),tombstones:BTreeMap::new()};
 let p=global_prune_plan(&all,&[pinned.clone()],true,5,150,250).unwrap();assert_eq!(p.whole_dead.len(),1);assert_eq!(p.repack.len(),1);assert_eq!(p.repack[0].dead,900);assert_eq!(p.remaining_dead,200);assert_eq!(p.remaining_payload,2100);
 let no=global_prune_plan(&all,&[pinned.clone()],true,5,149,249).unwrap();assert!(no.repack.is_empty());
 let unknown=global_prune_plan(&all,&[pinned],false,5,u64::MAX,u64::MAX).unwrap();assert!(unknown.whole_dead.is_empty()&&unknown.repack.is_empty());
}

#[test]fn preview_gc_plan_denies_conflicting_immutable_spans_and_tombstone_history(){
 let binding=hash(b"preview-gc-fixture-binding");let directory=hash(b"preview-gc-fixture-dir");let parent=hash(b"preview-gc-fixture-parent");let pid=hash(b"owned-encrypted-preview-pack");let orphan=hash(b"owned-unreferenced-pack");
 let class=PackClass{domain:Domain::Preview,binding_id:binding.clone(),parent_id:parent.clone(),directory_id:Some(directory.clone()),policy_revision:1,key_version:Some(1),encrypted:true,temperature:1};
 let pack=PackInfo{domain:Domain::Preview,class:class.clone(),id:pid.clone(),len:1050,payload_len:1000};let unused=PackInfo{id:orphan.clone(),..pack.clone()};let all=BTreeMap::from([(pid.clone(),pack),(orphan.clone(),unused)]);
 let pdf=hash(b"synthetic-pdf-logical-id");let mp4=hash(b"synthetic-mp4-logical-id");let mut entries=BTreeMap::new();
 for (id,offset) in [(&pdf,0),(&mp4,100)]{
  let identity=Identity{logical_id:id.clone(),source_version:hash(id.as_bytes()),logical_revision:1,binding_id:binding.clone(),directory_id:directory.clone(),policy_revision:1,domain:Domain::Preview,format:Format::Raw,encrypted:true,key_version:Some(1),plain_len:40,plain_digest:hash(b"reference-png")};
  entries.insert(record_key(id,Domain::Preview),Entry{identity,placement:Placement{parent_id:parent.clone(),temperature:1},pack_id:pid.clone(),offset,stored_len:100,stored_digest:hash(id.as_bytes())});
 }
 let first=Manifest{generation:1,binding_id:binding.clone(),entries,packs:all.clone(),tombstones:BTreeMap::new()};let second=Manifest{generation:2,..first.clone()};let pdf_key=record_key(&pdf,Domain::Preview);
 let normal=global_prune_plan(&all,&[second.clone(),first.clone(),second.clone()],true,0,u64::MAX,u64::MAX).unwrap();assert_eq!(normal.whole_dead,BTreeSet::from([orphan]));assert!(normal.repack.is_empty());
 let mut wrong=second.clone();let mut altered=wrong.entries.remove(&pdf_key).unwrap();let another=hash(b"different-logical-id");altered.identity.logical_id=another.clone();wrong.entries.insert(record_key(&another,Domain::Preview),altered);validate_manifest(&wrong).unwrap();
 assert_eq!(global_prune_plan(&all,&[first.clone(),wrong],true,0,u64::MAX,u64::MAX).unwrap_err().to_string(),"conflicting pinned immutable record span");
 for mode in 0..3{let mut wrong=second.clone();let e=wrong.entries.get_mut(&pdf_key).unwrap();match mode{0=>e.stored_digest=hash(b"different-stored-bytes"),1=>e.identity.source_version=hash(b"different-content-version"),_=>e.identity.logical_revision+=1}validate_manifest(&wrong).unwrap();
  assert_eq!(global_prune_plan(&all,&[wrong,first.clone()],true,0,u64::MAX,u64::MAX).unwrap_err().to_string(),"conflicting pinned immutable record span");}
 let mut deleted=second.clone();let removed=deleted.entries.remove(&pdf_key).unwrap();deleted.tombstones.insert(pdf_key.clone(),Tombstone{logical_revision:2,source_version:removed.identity.source_version.clone()});let retained=Manifest{generation:3,..deleted.clone()};
 assert!(global_prune_plan(&all,&[retained.clone(),first.clone(),deleted.clone()],true,0,u64::MAX,u64::MAX).is_ok());
 for mode in 0..4{let mut stale=retained.clone();match mode{0=>{stale.tombstones.remove(&pdf_key);},1=>{stale.tombstones.remove(&pdf_key);stale.entries.insert(pdf_key.clone(),removed.clone());},2=>stale.tombstones.get_mut(&pdf_key).unwrap().logical_revision+=1,_=>stale.tombstones.get_mut(&pdf_key).unwrap().source_version=hash(b"changed-tombstone-version")}
  validate_manifest(&stale).unwrap();assert_eq!(global_prune_plan(&all,&[stale.clone(),deleted.clone()],true,0,u64::MAX,u64::MAX).unwrap_err().to_string(),"pinned tombstone changed or disappeared");
  let incomplete=global_prune_plan(&all,&[stale,deleted.clone()],false,0,u64::MAX,u64::MAX).unwrap();assert!(incomplete.whole_dead.is_empty()&&incomplete.repack.is_empty());
 }
 // Even an empty physical inventory cannot make mixed-root pin evidence valid.
 let empty=Manifest{generation:1,binding_id:binding,entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};let foreign=Manifest{generation:2,binding_id:hash(b"different-root"),..empty.clone()};
 assert_eq!(global_prune_plan(&BTreeMap::new(),&[empty,foreign],true,0,u64::MAX,u64::MAX).unwrap_err().to_string(),"pinned manifest binding mismatch");
 println!("PREVIEW_GC_PIN_CONSISTENCY_PASS span_conflicts=4 tombstone_conflicts=4 mixed_root=1 incomplete_pins_no_plan=4");
}

#[test]fn global_prune_keeps_retained_generation_bytes_out_of_repack_credit(){
 let mut all=BTreeMap::new();let mut entries=BTreeMap::new();
 // 1: historical only, 2: historical AND current, 3: current only, 4: unreferenced.
 for (i,live) in [(1u64,100u64),(2,200),(3,300),(4,0)]{
  let pid=hash(&i.to_le_bytes());all.insert(pid.clone(),PackInfo{domain:Domain::Data,class:PackClass{domain:Domain::Data,binding_id:hash(b"binding"),parent_id:hash(b"parent"),directory_id:Some(hash(b"dir")),policy_revision:1,key_version:None,encrypted:false,temperature:1},id:pid.clone(),len:1050,payload_len:1000});
  if live>0{let id=hash(&[i as u8]);let identity=Identity{logical_id:id.clone(),source_version:hash(b"version"),logical_revision:1,binding_id:hash(b"binding"),directory_id:hash(b"dir"),policy_revision:1,domain:Domain::Data,format:Format::Raw,encrypted:false,key_version:None,plain_len:live,plain_digest:hash(b"synthetic")};entries.insert(record_key(&id,Domain::Data),Entry{identity,placement:Placement{parent_id:hash(b"parent"),temperature:1},pack_id:pid,offset:0,stored_len:live,stored_digest:hash(b"synthetic")});}
 }
 let history=Manifest{generation:1,binding_id:hash(b"binding"),entries:entries.iter().filter(|(_,e)|e.pack_id!=hash(&3u64.to_le_bytes())).map(|(k,e)|(k.clone(),e.clone())).collect(),packs:all.clone(),tombstones:BTreeMap::new()};
 let current=Manifest{generation:2,binding_id:hash(b"binding"),entries:entries.iter().filter(|(_,e)|e.pack_id!=hash(&1u64.to_le_bytes())).map(|(k,e)|(k.clone(),e.clone())).collect(),packs:all.clone(),tombstones:BTreeMap::new()};
 let plan=global_prune_plan(&all,&[history.clone(),current.clone()],true,0,u64::MAX,u64::MAX).unwrap();
 assert_eq!(plan.whole_dead,BTreeSet::from([hash(&4u64.to_le_bytes())]));
 assert_eq!(plan.repack.len(),1);assert_eq!(plan.repack[0].pack_id,hash(&3u64.to_le_bytes()));assert_eq!(plan.repack[0].dead,700);
 // Old immutable live ranges remain pinned. Relocation of current cannot
 // release the two historical descriptors or credit their dead bytes.
 assert_eq!((plan.remaining_dead,plan.remaining_payload),(1700,2300));
 assert_eq!(global_prune_plan(&all,&[current.clone(),history],true,0,u64::MAX,u64::MAX).unwrap(),plan);
 let released=global_prune_plan(&all,&[current],true,0,u64::MAX,u64::MAX).unwrap();
 assert_eq!(released.whole_dead,BTreeSet::from([hash(&1u64.to_le_bytes()),hash(&4u64.to_le_bytes())]));
 assert_eq!(released.repack.len(),2);assert_eq!((released.remaining_dead,released.remaining_payload),(0,500));
 assert_eq!(all.len(),4); // planning only; no physical mutations
}

#[test]fn raw_read_reuses_decoded_bytes_and_rejects_logical_mismatch_before_commit(){
 let d=fixture("raw-read-integrity");let stage=d.join("stage");fs::create_dir(&stage).unwrap();let store=Local::open(d.join("remote")).unwrap();
 let codec=TestCodec::new(true).unwrap();let builder=PackBuilder::new(stage,DEFAULT_DATA_TARGET).unwrap();let id=hash(b"raw logical id");
 let first=b"first authenticated raw record";let second=b"second authenticated raw record";
 let empty=Manifest{generation:0,binding_id:hash(b"binding"),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
 let (p,e)=builder.build(Domain::Data,&[prepare(id.clone(),hash(b"first version"),1,1,Domain::Data,Format::Raw,true,Some(1),first,&codec).unwrap()],GroupMode::Directory,&codec).unwrap();
 let m1=append_generation(&store,&empty,&p,e,&codec).unwrap();
 let (p,e)=builder.build(Domain::Data,&[prepare(id.clone(),hash(b"second version"),2,1,Domain::Data,Format::Raw,true,Some(1),second,&codec).unwrap()],GroupMode::Directory,&codec).unwrap();
 let m2=append_generation(&store,&m1,&p,e,&codec).unwrap();
 let old_manifest=store.read_manifest(1).unwrap();let current_manifest=store.read_manifest(2).unwrap();
 let old_packs:Vec<_>=m2.packs.keys().map(|id|{let path=store.root.join("packs").join(id);let bytes=fs::read(&path).unwrap();(path,bytes)}).collect();
 assert_eq!(read_committed_record(&store,&hash(b"binding"),1,&id,Domain::Data,&codec).unwrap(),first);
 assert_eq!(read_committed_record(&store,&hash(b"binding"),2,&id,Domain::Data,&codec).unwrap(),second);
 for bad in ["too-long","too-short","wrong-digest"]{
  let body=b"authenticated synthetic wrong logical record";
  let mut record=prepare(id.clone(),hash(bad.as_bytes()),3,1,Domain::Data,Format::Raw,true,Some(1),body,&codec).unwrap();
  match bad{
   "too-long"=>record.identity.plain_len-=1,
   "too-short"=>record.identity.plain_len+=1,
   "wrong-digest"=>record.identity.plain_digest=hash(b"different expected logical bytes"),
   _=>unreachable!(),
  }
  // Deliberately produce a syntactically authenticated fixture record with
  // inconsistent logical identity. The normal validation must still reject it.
  record.bytes=vec![1];record.bytes.extend(codec.seal(&record.identity,body).unwrap());
  let (p,e)=builder.build(Domain::Data,&[record],GroupMode::Directory,&codec).unwrap();
  let err=append_generation(&store,&m2,&p,e,&codec).unwrap_err();
  if bad=="too-long"{assert_eq!(err.to_string(),"copy untransformed content");assert_eq!(err.downcast_ref::<std::io::Error>().unwrap().kind(),std::io::ErrorKind::Other);assert_eq!(err.downcast_ref::<std::io::Error>().unwrap().to_string(),"output limit");}
  else{assert_eq!(err.to_string(),"logical integrity failed");}
  assert!(store.manifest(3,&codec).is_err());
  assert_eq!(store.read_manifest(1).unwrap(),old_manifest);assert_eq!(store.read_manifest(2).unwrap(),current_manifest);
  for (path,bytes) in &old_packs{assert_eq!(&fs::read(path).unwrap(),bytes);}
 }
 assert_eq!(read_committed_record(&store,&hash(b"binding"),1,&id,Domain::Data,&codec).unwrap(),first);
 assert_eq!(read_committed_record(&store,&hash(b"binding"),2,&id,Domain::Data,&codec).unwrap(),second);
}
#[test]fn pack_target_validation_rejects_unusable_two_mib_before_staging(){
 let dir=fixture("target-domain");assert_eq!(fs::read_dir(&dir).unwrap().count(),0);
 for target in [256*1024,512*1024,768*1024,MIB]{assert!(PackBuilder::supports_target(Domain::Preview,target));assert!(!PackBuilder::supports_target(Domain::Data,target));assert!(PackBuilder::new(dir.clone(),target).is_ok());}
 for target in [8*MIB,16*MIB,32*MIB]{assert!(PackBuilder::supports_target(Domain::Data,target));assert!(!PackBuilder::supports_target(Domain::Preview,target));assert!(PackBuilder::new(dir.clone(),target).is_ok());}
 for target in [0,128*1024,2*MIB,4*MIB,33*MIB]{assert!(!PackBuilder::supports_target(Domain::Data,target)&&!PackBuilder::supports_target(Domain::Preview,target));assert!(PackBuilder::new(dir.clone(),target).is_err());}
 assert!(PackBuilder::supports_target(Domain::Data,DEFAULT_DATA_TARGET));assert!(PackBuilder::supports_target(Domain::Preview,DEFAULT_PREVIEW_SOFT));
 assert_eq!(fs::read_dir(&dir).unwrap().count(),0);
}
#[test]fn preview_soft_target_hard_bound_and_immediate_flush(){
 let codec=TestCodec::new(true).unwrap();let root=fixture("soft");let b=PackBuilder::new(root,DEFAULT_PREVIEW_SOFT).unwrap();let id=hash(b"preview-soft");
 let bytes=vec![42u8;800*1024];let r=prepare(id.clone(),hash(b"v1"),1,1,Domain::Preview,Format::Raw,true,Some(1),&bytes,&codec).unwrap();
 let(p,_)=b.build(Domain::Preview,&[r],GroupMode::Directory,&codec).unwrap();assert_eq!(p.len(),1);assert!(p[0].info().len>DEFAULT_PREVIEW_SOFT as u64&&p[0].info().len<=DEFAULT_PREVIEW_HARD as u64);
 let bytes=vec![42u8;MIB+1];let r=prepare(id.clone(),hash(b"v2"),2,1,Domain::Preview,Format::Raw,true,Some(1),&bytes,&codec).unwrap();assert!(b.build(Domain::Preview,&[r],GroupMode::Directory,&codec).is_err());
 let tiny=prepare(id,hash(b"v3"),3,1,Domain::Preview,Format::Raw,true,Some(1),b"short",&codec).unwrap();let(p,_)=b.build(Domain::Preview,&[tiny],GroupMode::Directory,&codec).unwrap();assert!(p[0].info.len<768*1024);
}
#[test]fn pack_builder_reuses_entry_digest_across_chunk_boundary(){
 let codec=TestCodec::new(true).unwrap();let b=PackBuilder::new(fixture("entry-reuse"),DEFAULT_PREVIEW_SOFT).unwrap();
 let records:Vec<_>=(0..3u8).map(|i|prepare(hash(&[i]),hash(b"version"),1,1,Domain::Preview,Format::Raw,true,Some(1),&vec![i;300*1024],&codec).unwrap()).collect();
 let (packs,entries)=b.build(Domain::Preview,&records,GroupMode::Directory,&codec).unwrap();assert_eq!(packs.len(),2);assert_eq!(entries.len(),3);
 assert_eq!(entries[0].pack_id,packs[0].info.id);assert_eq!(entries[1].pack_id,packs[0].info.id);assert_eq!(entries[2].pack_id,packs[1].info.id);
 assert_eq!(entries[0].offset,0);assert_eq!(entries[1].offset,records[0].bytes.len() as u64);assert_eq!(entries[2].offset,0);
 for (e,r) in entries.iter().zip(&records){assert_eq!(e.identity,r.identity);assert_eq!(e.placement,r.placement);assert_eq!(e.stored_len,r.bytes.len() as u64);assert_eq!(e.stored_digest,hash(&r.bytes));}
 assert_eq!(packs[0].info.payload_len,(records[0].bytes.len()+records[1].bytes.len()) as u64);assert_eq!(packs[1].info.payload_len,records[2].bytes.len() as u64);
 // The split's in-memory entries must match the actual independently written payload, not only the originating descriptors.
 for p in &packs{let bytes=fs::read(p.path()).unwrap();assert_eq!(bytes.len() as u64,p.info.len);assert_eq!(hash(&bytes),p.info.id);let mut end=0u64;
  for (e,r) in entries.iter().zip(&records).filter(|(e,_)|e.pack_id==p.info.id){assert_eq!(e.offset,end);let stop=e.offset.checked_add(e.stored_len).unwrap();assert!(stop<=p.info.payload_len);let stored=&bytes[e.offset as usize..stop as usize];assert_eq!(stored,r.bytes.as_slice());assert_eq!(hash(stored),e.stored_digest);end=stop;}
  assert_eq!(end,p.info.payload_len);
 }
}
#[test]fn directory_grouping_boundaries_and_parent_move_without_reencoding(){
 let dir=fixture("group");let codec=TestCodec::new(true).unwrap();let builder=PackBuilder::new(dir,768*1024).unwrap();
 let mk=|id:&str,dir:&str,parent:&str,binding:&str|prepare_scoped(hash(id.as_bytes()),hash(b"v1"),1,1,hash(binding.as_bytes()),hash(dir.as_bytes()),Placement{parent_id:hash(parent.as_bytes()),temperature:1},Domain::Preview,Format::Raw,true,Some(1),b"synthetic thumbnail",&codec).unwrap();
 assert!(builder.build(Domain::Preview,&[mk("1","a","p","b"),mk("2","c","p","b")],GroupMode::Directory,&codec).is_err());
 assert!(builder.build(Domain::Preview,&[mk("1","a","p","b"),mk("2","c","p","other")],GroupMode::SmallSiblings{max_dir_bytes:4096},&codec).is_err());
 assert!(builder.build(Domain::Preview,&[mk("1","a","p","b"),mk("2","c","p","b"),mk("3","a","p","b")],GroupMode::SmallSiblings{max_dir_bytes:4096},&codec).is_err());
 let (s,e)=builder.build(Domain::Preview,&[mk("1","a","p","b"),mk("2","c","p","b")],GroupMode::SmallSiblings{max_dir_bytes:4096},&codec).unwrap();assert_eq!(s.len(),1);assert_eq!(e.len(),2);assert_eq!(s[0].info.class.directory_id,None);
 let moved=mk("move","a","p","b");let before=hash(&moved.bytes);let moved=moved.with_placement(Placement{parent_id:hash(b"other-parent"),temperature:1}).unwrap();let(again,entries)=builder.build(Domain::Preview,&[moved],GroupMode::Directory,&codec).unwrap();assert_eq!(again.len(),1);assert_eq!(entries[0].stored_digest,before);
 let too_large=PackBuilder::new(fixture("wrong-target"),DEFAULT_DATA_TARGET).unwrap();assert!(too_large.build(Domain::Preview,&[mk("x","a","p","b")],GroupMode::Directory,&codec).is_err());
}

#[test]fn pack_race_worker(){
 let Ok(root)=std::env::var("CS_PACK_SYNTHETIC_ROOT")else{return};
 let mode=std::env::var("CS_PACK_SYNTHETIC_MODE").unwrap();let remote=PathBuf::from(root);let store=Local::open(remote.clone()).unwrap();let codec=TestCodec::new(true).unwrap();
 if mode=="reader"{let m=store.manifest(1,&codec).unwrap();let id=hash(b"race-id");let b=read_entry(&store,&m,&id,Domain::Data,&codec).unwrap();assert!(b==b"alpha"||b==b"beta");println!("PACK_READ_OK");return}
 let stage=remote.join(format!("stage-{}",std::process::id()));fs::create_dir(&stage).unwrap();let builder=PackBuilder::new(stage,8*MIB).unwrap();
 let (p,e)=builder.build(Domain::Data,&[prepare(hash(b"race-id"),hash(mode.as_bytes()),1,1,Domain::Data,Format::Raw,true,Some(1),mode.as_bytes(),&codec).unwrap()],GroupMode::Directory,&codec).unwrap();
 let empty=Manifest{generation:0,binding_id:hash(b"binding"),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
 match append_generation(&store,&empty,&p,e,&codec){Ok(_)=>println!("PACK_WIN"),Err(e)if e.downcast_ref::<std::io::Error>().is_some_and(|x|x.kind()==std::io::ErrorKind::AlreadyExists)=>println!("PACK_CONFLICT"),Err(e)=>panic!("{e}")}
}
#[test]fn two_pack_writers_and_independent_reader(){
 use std::process::{Command,Stdio};let root=fixture("race");let _=Local::open(root.clone()).unwrap();let exe=std::env::current_exe().unwrap();
 let run=|m:&str|Command::new(&exe).args(["--exact","immutable_pack::pack_race_worker","--nocapture"]).env("CS_PACK_SYNTHETIC_ROOT",&root).env("CS_PACK_SYNTHETIC_MODE",m).stdout(Stdio::piped()).spawn().unwrap();
 let(a,b)=(run("alpha"),run("beta"));let logs=[a.wait_with_output().unwrap(),b.wait_with_output().unwrap()];assert!(logs.iter().all(|x|x.status.success()));
 assert_eq!(logs.iter().filter(|x|String::from_utf8_lossy(&x.stdout).contains("PACK_WIN")).count(),1);
 assert_eq!(logs.iter().filter(|x|String::from_utf8_lossy(&x.stdout).contains("PACK_CONFLICT")).count(),1);
 let r=run("reader").wait_with_output().unwrap();assert!(r.status.success()&&String::from_utf8_lossy(&r.stdout).contains("PACK_READ_OK"));
 println!("pack two writers/reader evidence={}",root.display());
}

 /// An authenticated, validated immutable generation, tied to the exact codec
 /// that verified it. Cannot be constructed from untrusted plain Manifest.
 /// Holding a snapshot is not authority: each record rechecks live permissions.
 pub(crate) struct VerifiedManifest<'a,C:RecordCodec>{value:Manifest,sealed_digest:[u8;32],codec:&'a C}
 pub(crate) fn verify_manifest<'a,C:RecordCodec>(store:&impl PackStore,binding_id:&str,generation:u64,codec:&'a C)->Result<VerifiedManifest<'a,C>>{
  let (value,sealed)=load_manifest_with_sealed(store,binding_id,generation,codec)?;
  Ok(VerifiedManifest{value,sealed_digest:*blake3::hash(&sealed).as_bytes(),codec})
 }
 impl<C:RecordCodec> VerifiedManifest<'_,C>{
  pub(crate) fn manifest(&self)->&Manifest{&self.value}
  // Digest of the same sealed bytes authenticated above; never a second read.
  pub(crate) fn sealed_digest(&self)->[u8;32]{self.sealed_digest}
  pub(crate) fn authenticated(&self,d:Domain,v:u32)->bool{self.codec.authenticated_manifest()&&self.codec.authenticated(d,v)}
  pub(crate) fn read_record(&self,store:&impl PackStore,id:&str,domain:Domain)->Result<Vec<u8>>{
   ensure!(self.codec.authenticated_manifest()&&store.permits_binding(&self.value.binding_id),"verified manifest scope changed");
   let data=read_entry(store,&self.value,id,domain,self.codec)?;
   let entry=self.value.entries.get(&record_key(id,domain)).context("record missing")?;
   let pack=self.value.packs.get(&entry.pack_id).context("record pack missing")?;
   ensure!(store.permits_binding(&self.value.binding_id)&&store.permits_selected_record_v1(entry,pack),"verified record scope changed");Ok(data)
  }
 }

 #[cfg(test)]#[test]fn typed_manifest_snapshot_does_not_grant_record_permission(){
  use std::cell::{Cell,RefCell};
  struct Revocable<'a>{inner:&'a Local,allowed:Cell<bool>,reads:Cell<usize>,alternate_manifest:RefCell<Option<Vec<u8>>>}
  impl PackStore for Revocable<'_>{
   fn permits(&self,b:&str,d:&str)->bool{self.allowed.get()&&self.inner.permits(b,d)}
   fn permits_binding(&self,b:&str)->bool{self.allowed.get()&&self.inner.permits_binding(b)}
   fn may_rebuild_index(&self,c:&PackClass)->bool{self.allowed.get()&&self.inner.may_rebuild_index(c)}
   fn create_immutable(&self,_:&PackInfo,_:&Path)->Result<()>{anyhow::bail!("readonly")}
   fn publish_manifest(&self,_:u64,_:&[u8])->Result<()>{anyhow::bail!("readonly")}
   fn read_manifest(&self,g:u64)->Result<Vec<u8>>{if let Some(bytes)=self.alternate_manifest.borrow().as_ref(){Ok(bytes.clone())}else{self.inner.read_manifest(g)}}
   fn read_range(&self,p:&PackInfo,o:u64,n:u64)->Result<Vec<u8>>{self.reads.set(self.reads.get()+1);self.inner.read_range(p,o,n)}
  }
  let d=fixture("typed-snapshot");let stage=d.join("stage");fs::create_dir(&stage).unwrap();let store=Local::open(d.join("remote")).unwrap();let c=TestCodec::new(true).unwrap();
  let id=hash(b"snapshot record");let p=prepare(id.clone(),hash(b"snapshot source"),1,1,Domain::Preview,Format::Raw,true,Some(1),b"synthetic bytes",&c).unwrap();
  let (packs,entries)=PackBuilder::new(stage,DEFAULT_PREVIEW_SOFT).unwrap().build(Domain::Preview,&[p],GroupMode::Directory,&c).unwrap();let m=Manifest{generation:0,binding_id:hash(b"binding"),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
  append_generation(&store,&m,&packs,entries,&c).unwrap();
  let s=Revocable{inner:&store,allowed:Cell::new(true),reads:Cell::new(0),alternate_manifest:RefCell::new(None)};let snapshot=verify_manifest(&s,&hash(b"binding"),1,&c).unwrap();assert_eq!(snapshot.read_record(&s,&id,Domain::Preview).unwrap(),b"synthetic bytes");
  let first=store.read_manifest(1).unwrap();
  assert_eq!(snapshot.sealed_digest(),*blake3::hash(&first).as_bytes());
  // Independently reseal the same authenticated generation into in-memory
  // synthetic bytes; no repository file is replaced by this fixture.
  // TestCodec uses rclone crypt's 8-byte magic + 24-byte nonce header.
  // Select a different nonce deterministically for these synthetic bytes.
  let mut nonce:[u8;24]=first[8..32].try_into().unwrap();nonce[0]^=1;
  let plain=serde_json::to_vec(snapshot.manifest()).unwrap();
  let mut alternate=Vec::new();c.manifest.encrypt_with_nonce(&plain[..],&mut alternate,nonce).unwrap();
  assert_ne!(alternate,first);
  s.alternate_manifest.replace(Some(alternate.clone()));
  let resealed=verify_manifest(&s,&hash(b"binding"),1,&c).unwrap();
  assert_eq!(resealed.manifest(),snapshot.manifest());
  assert_eq!(resealed.sealed_digest(),*blake3::hash(&alternate).as_bytes());
  assert_ne!(resealed.sealed_digest(),snapshot.sealed_digest());
  s.alternate_manifest.replace(None);
  s.allowed.set(false);s.reads.set(0);assert!(snapshot.read_record(&s,&id,Domain::Preview).is_err());assert_eq!(s.reads.get(),0);
 }

// Read-only remote preview transport seam. Its owner must supply an authenticated
// *current* immutable view. It is not a grant derived from caller paths or Store::stat.
// No backend implements this yet; unsupported providers must remain denied.
#[derive(Clone,Debug,Eq,PartialEq)]
pub(crate) struct RemotePreviewReadView {
    pub(crate) owner_incarnation:String,
    pub(crate) remote_epoch:String,
    pub(crate) binding_id:String,
    pub(crate) directory_id:String,
    pub(crate) logical_id:String,
    pub(crate) generation:u64,
    pub(crate) manifest_len:u64,
    pub(crate) manifest_digest:String,
    pub(crate) pack:PackInfo,
    pub(crate) offset:u64,
    pub(crate) range_len:u64,
    pub(crate) range_digest:String,
}
impl RemotePreviewReadView {
    pub(crate) fn valid(&self)->bool {
        opaque(&self.owner_incarnation)&&opaque(&self.remote_epoch)&&opaque(&self.binding_id)&&
        opaque(&self.directory_id)&&opaque(&self.logical_id)&&self.generation>0&&
        self.manifest_len>0&&self.manifest_len<=MAX_MANIFEST_STORED as u64&&opaque(&self.manifest_digest)&&
        self.pack.domain==Domain::Preview&&self.pack.class.domain==Domain::Preview&&
        self.pack.class.binding_id==self.binding_id&&self.pack.class.directory_id.as_ref()==Some(&self.directory_id)&&
        self.pack.class.encrypted&&self.pack.class.key_version.is_some_and(|v|v>0)&&
        self.pack.class.policy_revision>0&&opaque(&self.pack.class.parent_id)&&opaque(&self.pack.id)&&
        self.pack.payload_len<=self.pack.len&&self.pack.len<=32*MIB as u64&&
        self.range_len>0&&self.range_len<=(MAX_RECORD+MIB) as u64&&
        self.offset.checked_add(self.range_len).is_some_and(|end|end<=self.pack.payload_len)&&opaque(&self.range_digest)
    }
}
// Trusted internal provider interface: a provider must authenticate the owner,
// namespace, exact generation+manifest digest, and explicit per-item range grant.
// It must bound the *actual* response before materializing it (not just check a
// Content-Length). No arbitrary path, original-file download, or write API exists here.
pub(crate) trait RemotePreviewReadTransport {
    fn current(&self)->Result<Option<RemotePreviewReadView>>{Ok(None)}
    fn sealed_manifest(&self,_view:&RemotePreviewReadView)->Result<Vec<u8>>{anyhow::bail!("remote preview transport unsupported")}
    fn immutable_range(&self,_view:&RemotePreviewReadView)->Result<Vec<u8>>{anyhow::bail!("remote preview transport unsupported")}
}
pub(crate) struct RemotePreviewReadStore<'a,T:RemotePreviewReadTransport>{transport:&'a T,view:RemotePreviewReadView,authority:ObservedPreviewAuthority}
impl<'a,T:RemotePreviewReadTransport> RemotePreviewReadStore<'a,T>{
    pub(crate) fn open(transport:&'a T)->Result<Self>{
        let view=transport.current()?.context("no authenticated remote preview view")?;
        ensure!(view.valid(),"invalid remote preview view");
        let this=Self{transport,view,authority:ObservedPreviewAuthority::default()};this.check()?;Ok(this)
    }
    fn check(&self)->Result<()>{
        ensure!(self.authority.check(||self.transport.current().is_ok_and(|v|v.as_ref()==Some(&self.view))),"remote preview authority changed or retired");Ok(())
    }
}
impl<T:RemotePreviewReadTransport> PackStore for RemotePreviewReadStore<'_,T>{
    fn permits_binding(&self,b:&str)->bool{b==self.view.binding_id&&self.check().is_ok()}
    fn permits(&self,b:&str,d:&str)->bool{b==self.view.binding_id&&d==self.view.directory_id&&self.check().is_ok()}
    fn permits_selected_record_v1(&self,e:&Entry,p:&PackInfo)->bool{
        self.check().is_ok()&&e.identity.domain==Domain::Preview&&
        e.identity.logical_id==self.view.logical_id&&e.identity.binding_id==self.view.binding_id&&
        e.identity.directory_id==self.view.directory_id&&e.pack_id==self.view.pack.id&&
        p==&self.view.pack&&e.offset==self.view.offset&&e.stored_len==self.view.range_len&&
        e.stored_digest==self.view.range_digest
    }
    fn create_immutable(&self,_:&PackInfo,_:&Path)->Result<()>{anyhow::bail!("remote preview read only")}
    fn publish_manifest(&self,_:u64,_:&[u8])->Result<()>{anyhow::bail!("remote preview read only")}
    fn read_manifest(&self,generation:u64)->Result<Vec<u8>>{
        self.check()?;ensure!(generation==self.view.generation,"wrong remote preview generation");
        let bytes=self.transport.sealed_manifest(&self.view)?;
        ensure!(bytes.len() as u64==self.view.manifest_len&&hash(&bytes)==self.view.manifest_digest,"wrong sealed manifest identity");
        self.check()?;Ok(bytes)
    }
    fn read_range(&self,p:&PackInfo,offset:u64,len:u64)->Result<Vec<u8>>{
        self.check()?;ensure!(p==&self.view.pack&&offset==self.view.offset&&len==self.view.range_len,"wrong remote preview range");
        let bytes=self.transport.immutable_range(&self.view)?;
        ensure!(bytes.len() as u64==len&&hash(&bytes)==self.view.range_digest,"wrong remote preview range identity");
        self.check()?;Ok(bytes)
    }
}
#[cfg(test)]
#[test]
fn authenticated_remote_preview_read_view_is_exact_and_read_only(){
    use std::cell::Cell;
    struct Unsupported;
    impl RemotePreviewReadTransport for Unsupported{}
    assert!(RemotePreviewReadStore::open(&Unsupported).is_err());
    struct Fixture<'a>{base:&'a Local,view:RemotePreviewReadView,revoked:Cell<bool>,corrupt:Cell<bool>,reads:Cell<usize>}
    impl RemotePreviewReadTransport for Fixture<'_>{
        fn current(&self)->Result<Option<RemotePreviewReadView>>{Ok((!self.revoked.get()).then(||self.view.clone()))}
        fn sealed_manifest(&self,v:&RemotePreviewReadView)->Result<Vec<u8>>{self.base.read_manifest(v.generation)}
        fn immutable_range(&self,v:&RemotePreviewReadView)->Result<Vec<u8>>{
            self.reads.set(self.reads.get()+1);let mut b=self.base.read_range(&v.pack,v.offset,v.range_len)?;
            if self.corrupt.get(){b[0]^=1;}Ok(b)
        }
    }
    let d=tempfile::tempdir().unwrap();let stage=d.path().join("stage");fs::create_dir(&stage).unwrap();
    let base=Local::open(d.path().join("remote")).unwrap();let c=TestCodec::new(true).unwrap();
    let id=hash(b"remote-preview synthetic record");
    let p=prepare(id.clone(),hash(b"remote-preview synthetic source"),1,1,Domain::Preview,Format::Raw,true,Some(1),b"synthetic preview record",&c).unwrap();
    let (packs,entries)=PackBuilder::new(stage,DEFAULT_PREVIEW_SOFT).unwrap().build(Domain::Preview,&[p],GroupMode::Directory,&c).unwrap();
    let m=Manifest{generation:0,binding_id:hash(b"binding"),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
    let m=append_generation(&base,&m,&packs,entries,&c).unwrap();
    let e=&m.entries[&format!("preview:{id}")];let sealed=base.read_manifest(1).unwrap();
    let view=RemotePreviewReadView{owner_incarnation:hash(b"owner"),remote_epoch:hash(b"epoch"),binding_id:m.binding_id.clone(),
        directory_id:e.identity.directory_id.clone(),logical_id:id.clone(),generation:1,manifest_len:sealed.len() as u64,
        manifest_digest:hash(&sealed),pack:m.packs[&e.pack_id].clone(),offset:e.offset,range_len:e.stored_len,range_digest:e.stored_digest.clone()};
    // The default method remains object-safe and respects an existing
    // store's directory permission without requiring any implementation.
    let old_store:&dyn PackStore=&base;
    assert!(old_store.permits_selected_record_v1(e,&view.pack));
    let mut mismatched=view.clone();mismatched.logical_id=hash(b"different granted logical ID");
    let wrong=Fixture{base:&base,view:mismatched,revoked:Cell::new(false),corrupt:Cell::new(false),reads:Cell::new(0)};
    let wrong_store=RemotePreviewReadStore::open(&wrong).unwrap();
    assert!(read_committed_record(&wrong_store,&m.binding_id,1,&id,Domain::Preview,&c).is_err());
    assert!(copy_committed_live_record(&wrong_store,&m.binding_id,1,&id,Domain::Preview,&c).is_err());
    let snapshot=verify_manifest(&wrong_store,&m.binding_id,1,&c).unwrap();
    assert!(snapshot.read_record(&wrong_store,&id,Domain::Preview).is_err());
    assert_eq!(wrong.reads.get(),0);
    let transport=Fixture{base:&base,view,revoked:Cell::new(false),corrupt:Cell::new(false),reads:Cell::new(0)};
    let s=RemotePreviewReadStore::open(&transport).unwrap();
    assert!(!s.verified_range_and_conditional_commit());
    assert_eq!(read_committed_record(&s,&m.binding_id,1,&id,Domain::Preview,&c).unwrap(),b"synthetic preview record");
    assert_eq!(transport.reads.get(),1);
    assert!(s.read_manifest(2).is_err());
    assert!(s.read_range(&transport.view.pack,transport.view.offset,transport.view.range_len+1).is_err());
    assert!(s.publish_manifest(1,&sealed).is_err());
    assert!(s.create_immutable(&transport.view.pack,d.path()).is_err());
    assert_eq!(transport.reads.get(),1);
    transport.corrupt.set(true);
    assert!(read_committed_record(&s,&m.binding_id,1,&id,Domain::Preview,&c).is_err());
    transport.revoked.set(true);
    assert!(read_committed_record(&s,&m.binding_id,1,&id,Domain::Preview,&c).is_err());
    assert_eq!(transport.reads.get(),2);
    transport.revoked.set(false);transport.corrupt.set(false);
    assert!(read_committed_record(&s,&m.binding_id,1,&id,Domain::Preview,&c).is_err());
    assert_eq!(transport.reads.get(),2);
    // Explicit new admission is allowed only when the trusted provider again
    // returns its current view; the old observed-revoked lease is never reused.
    let fresh=RemotePreviewReadStore::open(&transport).unwrap();
    assert_eq!(read_committed_record(&fresh,&m.binding_id,1,&id,Domain::Preview,&c).unwrap(),b"synthetic preview record");
    assert_eq!(transport.reads.get(),3);

    // Generic post-transport fence, independently of S3/WebDAV/HTTP bridges.
    // Only sealed preview manifest and encrypted range exist here: no original
    // opener, renderer or hydration source is supplied.
    struct ChangingResponse<'a> {
        base:&'a Local, observed:std::cell::RefCell<Option<RemotePreviewReadView>>,
        mode:Cell<u8>, observations:Cell<usize>, manifests:Cell<usize>, ranges:Cell<usize>,
    }
    impl RemotePreviewReadTransport for ChangingResponse<'_> {
        fn current(&self)->Result<Option<RemotePreviewReadView>> {
            self.observations.set(self.observations.get()+1);Ok(self.observed.borrow().clone())
        }
        fn sealed_manifest(&self,v:&RemotePreviewReadView)->Result<Vec<u8>> {
            self.manifests.set(self.manifests.get()+1);
            let b=self.base.read_manifest(v.generation)?;
            match self.mode.get() {
                1=>{self.observed.replace(None);}
                2=>{let mut changed=v.clone();changed.remote_epoch=hash(b"new manifest authority epoch");self.observed.replace(Some(changed));}
                _=>{}
            }
            Ok(b) // Valid exact bytes, but authority changed before return.
        }
        fn immutable_range(&self,v:&RemotePreviewReadView)->Result<Vec<u8>> {
            self.ranges.set(self.ranges.get()+1);
            let b=self.base.read_range(&v.pack,v.offset,v.range_len)?;
            match self.mode.get() {
                3=>{self.observed.replace(None);}
                4=>{let mut changed=v.clone();changed.pack.class.key_version=Some(2);self.observed.replace(Some(changed));}
                _=>{}
            }
            Ok(b)
        }
    }
    let exact=transport.view.clone();
    for mode in [1u8,2,3,4] {
        let response=ChangingResponse{base:&base,observed:std::cell::RefCell::new(Some(exact.clone())),
            mode:Cell::new(mode),observations:Cell::new(0),manifests:Cell::new(0),ranges:Cell::new(0)};
        let retired=RemotePreviewReadStore::open(&response).unwrap();
        assert!(read_committed_record(&retired,&m.binding_id,1,&id,Domain::Preview,&c).is_err(),
            "late authority change returned the exact old record");
        let reads=(1,if mode<=2 {0}else{1});
        assert_eq!((response.manifests.get(),response.ranges.get()),reads);
        // Restoring the same reference cannot resurrect a retired lease.
        let observations=response.observations.get();
        response.observed.replace(Some(exact.clone()));response.mode.set(0);
        assert!(retired.read_manifest(exact.generation).is_err());
        assert!(retired.read_range(&exact.pack,exact.offset,exact.range_len).is_err());
        assert!(read_committed_record(&retired,&m.binding_id,1,&id,Domain::Preview,&c).is_err());
        assert_eq!((response.manifests.get(),response.ranges.get()),reads);
        assert_eq!(response.observations.get(),observations);
        // New explicit admission may read the current encrypted synthetic
        // record; this is not native renderer or provider acceptance.
        let admitted=RemotePreviewReadStore::open(&response).unwrap();
        assert_eq!(read_committed_record(&admitted,&m.binding_id,1,&id,Domain::Preview,&c).unwrap(),b"synthetic preview record");
        assert_eq!((response.manifests.get(),response.ranges.get()),(reads.0+1,reads.1+1));
    }
}
// Explicit opt-in, owned loopback standard S3 protocol acceptance only.
// The independent external fixture owner must provision a fresh empty bucket,
// generated synthetic credentials and isolated environment. No server startup,
// ambient profile, automatic fallback or production authority is provided here.
#[cfg(test)]
#[test]
#[ignore="requires separately approved owned standard loopback S3 fixture"]
fn standard_s3_conditional_preview_same_head_race_and_cold_read(){
    use crate::remote_store::{S3PreviewCas,S3PreviewCasOutcome,S3PreviewHead,S3PreviewNamespace,S3PreviewOwner};
    use opendal::{Operator,ErrorKind};
    use std::cell::Cell;
    use futures_util::StreamExt;
    let required=|n:&str|std::env::var(n).expect("owned S3 fixture input required");
    let endpoint=required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_ENDPOINT");
    let addr=endpoint.strip_prefix("http://").expect("plain loopback endpoint only").parse::<std::net::SocketAddrV4>().expect("literal IPv4 endpoint");
    assert_eq!(*addr.ip(),std::net::Ipv4Addr::LOCALHOST);assert_ne!(addr.port(),0);
    assert_eq!(endpoint,format!("http://{addr}"));
    let nonce=required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_NONCE");assert_eq!(nonce.len(),32);assert!(nonce.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()));
    let bucket=format!("dot-preview-{nonce}");let root=format!("/preview-fixture-{nonce}/");
    // Ordinary test-only synthetic credentials supplied by external owner; do
    // not print or store them. Explicitly disable any ambient AWS/HTTP discovery.
    for n in ["HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","http_proxy","https_proxy","all_proxy","AWS_PROFILE","AWS_DEFAULT_PROFILE","AWS_SHARED_CREDENTIALS_FILE","AWS_CONFIG_FILE","AWS_SESSION_TOKEN","AWS_SECURITY_TOKEN","AWS_WEB_IDENTITY_TOKEN_FILE","AWS_ROLE_ARN","AWS_CONTAINER_CREDENTIALS_RELATIVE_URI","AWS_CONTAINER_CREDENTIALS_FULL_URI","AWS_ACCESS_KEY_ID","AWS_SECRET_ACCESS_KEY"]{
        assert!(std::env::var_os(n).is_none(),"unexpected ambient fixture setting");
    }
    let access=required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_ACCESS");
    let secret=required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_SECRET");
    assert!(!access.is_empty()&&!secret.is_empty());
    let rt=tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let open=||{
        // Match existing OpenDAL OperationContext transport API, but explicitly
        // disable every proxy/redirect/retry path for the exact owned loopback.
        let client=reqwest013::Client::builder().no_proxy().redirect(reqwest013::redirect::Policy::none())
            .retry(reqwest013::retry::never()).connect_timeout(std::time::Duration::from_secs(5))
            .timeout(std::time::Duration::from_secs(15)).http1_only().build().expect("owned S3 transport");
        let op=Operator::from_iter::<opendal::services::S3>([
            ("endpoint",endpoint.clone()),("bucket",bucket.clone()),("root",root.clone()),
            ("region","us-east-1".into()),("access_key_id",access.clone()),("secret_access_key",secret.clone()),
            ("disable_config_load","true".into()),("disable_ec2_metadata","true".into()),("enable_virtual_host_style","false".into()),
        ].into_iter().map(|(key,value)|(key.to_owned(),value))).expect("owned standard S3 operator");
        let transport=opendal::HttpTransporter::new(opendal_http_transport_reqwest::ReqwestTransport::new(client));
        op.with_context(opendal::OperationContext::new().with_http_transport(transport))
    };
    let guard=rt.enter();let a=open();let b=open();drop(guard);
    // Only the owner fixture supplies this grant, and no production implementation
    // follows from it. Transition must equal the complete independently built fixture manifest.
    struct FixtureOwner{scope:S3PreviewNamespace,next:Manifest}
    impl S3PreviewOwner for FixtureOwner{
        fn current_namespace(&self,_:&Operator)->Result<Option<S3PreviewNamespace>>{Ok(Some(self.scope.clone()))}
        fn authorizes_manifest_transition(&self,_:&Operator,scope:&S3PreviewNamespace,next:&Manifest)->Result<bool>{Ok(scope==&self.scope&&next==&self.next)}
    }
    fn object_read(rt:&tokio::runtime::Runtime,op:&Operator,path:&str,etag:&str,offset:u64,len:u64)->Result<Vec<u8>>{
        ensure!(len>0&&len<=MAX_MANIFEST_STORED as u64,"fixture range bound");
        let end=offset.checked_add(len).context("fixture range overflow")?;
        rt.block_on(async{
            let reader=op.reader_with(path).if_match(etag).chunk(64*1024).await?;
            let stream=reader.into_stream(offset..end).await?;
            futures_util::pin_mut!(stream);
            let mut output=Vec::with_capacity(len as usize);
            while let Some(item)=stream.next().await{
                let buf=item?;ensure!(output.len().checked_add(buf.len()).is_some_and(|n|n<=len as usize),"fixture overlong read");
                for chunk in buf{output.extend_from_slice(&chunk);}
            }
            ensure!(output.len() as u64==len,"fixture short read");Ok(output)
        })
    }
    fn png(value:u8)->Vec<u8>{
        let img=image::DynamicImage::ImageRgba8(image::RgbaImage::from_pixel(16,16,image::Rgba([value,17,33,255])));
        let mut bytes=std::io::Cursor::new(Vec::new());img.write_to(&mut bytes,image::ImageFormat::Png).unwrap();bytes.into_inner()
    }
    let d=tempfile::tempdir().unwrap();let stage=d.path().join("stage");fs::create_dir(&stage).unwrap();
    let builder=PackBuilder::new(stage,DEFAULT_PREVIEW_SOFT).unwrap();let codec=TestCodec::new(true).unwrap();
    let id=hash(b"owned fixture preview");let base_bytes=png(11);let a_bytes=png(21);let b_bytes=png(31);
    let make=|revision:u64,bytes:&[u8]|builder.build(Domain::Preview,&[prepare(id.clone(),hash(bytes),revision,1,Domain::Preview,Format::Raw,true,Some(1),bytes,&codec).unwrap()],GroupMode::Directory,&codec).unwrap();
    let (p1,e1)=make(1,&base_bytes);let (pa,ea)=make(2,&a_bytes);let (pb,eb)=make(2,&b_bytes);
    let local_a=Local::open(d.path().join("a")).unwrap();let local_b=Local::open(d.path().join("b")).unwrap();
    let genesis=Manifest{generation:0,binding_id:hash(b"binding"),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
    let m1=append_generation(&local_a,&genesis,&p1,e1.clone(),&codec).unwrap();
    assert_eq!(append_generation(&local_b,&genesis,&p1,e1,&codec).unwrap(),m1);
    let ma=append_generation(&local_a,&m1,&pa,ea,&codec).unwrap();let mb=append_generation(&local_b,&m1,&pb,eb,&codec).unwrap();
    assert_ne!(ma,mb);
    let sealed1=local_a.read_manifest(1).unwrap();let sealed_a=local_a.read_manifest(2).unwrap();let sealed_b=local_b.read_manifest(2).unwrap();
    let head=format!("preview/{}/head",m1.binding_id);
    assert!(rt.block_on(a.stat(&head)).is_err_and(|e|e.kind()==ErrorKind::NotFound),"fixture head must be absent");
    let scope=S3PreviewNamespace{owner_incarnation:hash(nonce.as_bytes()),remote_epoch:hash(b"fixture epoch"),binding_id:m1.binding_id.clone(),operator_name:a.info().name(),operator_root:a.info().root(),head:None};
    let owner=FixtureOwner{scope:scope.clone(),next:m1.clone()};let cas=S3PreviewCas::open(&a,&rt,&owner).unwrap();
    // All immutable pack creations use actual native no-clobber + conditional digest readback.
    for p in &p1{let bytes=fs::read(p.path()).unwrap();cas.create_pack(&p.info.id,&bytes).unwrap();cas.create_pack(&p.info.id,&bytes).unwrap();}
    assert_eq!(cas.cas_head(0,&sealed1,&codec).unwrap(),S3PreviewCasOutcome::WrittenAwaitingAuthoritativeReadback);
    let before=rt.block_on(b.stat(&head)).unwrap();let etag=before.etag().unwrap().to_owned();
    assert_eq!(object_read(&rt,&b,&head,&etag,0,sealed1.len() as u64).unwrap(),sealed1);
    // Actual If-None-Match:* control on an existing exact key; never overwrite.
    assert!(rt.block_on(async{b.write_with(&head,sealed1.clone()).if_not_exists(true).await}).is_err_and(|e|e.kind()==ErrorKind::ConditionNotMatch));
    let mut scope1=scope.clone();scope1.head=Some(S3PreviewHead{generation:1,etag:etag.clone(),sealed_digest:hash(&sealed1),sealed_len:sealed1.len() as u64});
    let oa=FixtureOwner{scope:scope1.clone(),next:ma.clone()};let ob=FixtureOwner{scope:scope1,next:mb.clone()};
    let ca=S3PreviewCas::open(&a,&rt,&oa).unwrap();let cb=S3PreviewCas::open(&b,&rt,&ob).unwrap();
    for p in &pa{ca.create_pack(&p.info.id,&fs::read(p.path()).unwrap()).unwrap();}
    for p in &pb{cb.create_pack(&p.info.id,&fs::read(p.path()).unwrap()).unwrap();}
    // Test the actual provider's native atomic condition independently of the
    // production helper's pre-read check: concurrent independent requests use
    // one already observed ETag, two valid independently sealed next manifests.
    let (ra,rb)=rt.block_on(async{tokio::join!(
        async{a.write_with(&head,sealed_a.clone()).if_match(&etag).await},
        async{b.write_with(&head,sealed_b.clone()).if_match(&etag).await}
    )});
    let (winner,winner_sealed,winner_bytes,cold)=match (ra,rb){
        (Ok(_),Err(e)) if e.kind()==ErrorKind::ConditionNotMatch=>(&ma,&sealed_a,&a_bytes,&b),
        (Err(e),Ok(_)) if e.kind()==ErrorKind::ConditionNotMatch=>(&mb,&sealed_b,&b_bytes,&a),
        _=>panic!("standard S3 conditional atomicity not proved"),
    };
    let h=rt.block_on(cold.stat(&head)).unwrap();let winner_etag=h.etag().unwrap().to_owned();
    assert_ne!(winner_etag,etag);assert_eq!(h.content_length(),winner_sealed.len() as u64);
    assert_eq!(object_read(&rt,cold,&head,&winner_etag,0,h.content_length()).unwrap(),*winner_sealed);
    let e=&winner.entries[&format!("preview:{id}")];let pack=winner.packs[&e.pack_id].clone();
    let pack_path=format!("preview/{}/packs/{}",winner.binding_id,pack.id);
    let ps=rt.block_on(cold.stat(&pack_path)).unwrap();let pack_etag=ps.etag().unwrap().to_owned();assert_eq!(ps.content_length(),pack.len);
    // Fresh client cold path: only sealed head and one exact encrypted record
    // range. No original object/path exists in this fixture and the transport
    // exposes no original-file read method. This is not a real user grant.
    struct Cold<'a>{rt:&'a tokio::runtime::Runtime,op:&'a Operator,head:String,head_etag:String,pack_path:String,pack_etag:String,view:RemotePreviewReadView,manifests:Cell<usize>,ranges:Cell<usize>}
    impl RemotePreviewReadTransport for Cold<'_>{
        fn current(&self)->Result<Option<RemotePreviewReadView>>{
            let m=self.rt.block_on(self.op.stat(&self.head))?;
            Ok((m.etag()==Some(self.head_etag.as_str())&&m.content_length()==self.view.manifest_len).then(||self.view.clone()))
        }
        fn sealed_manifest(&self,v:&RemotePreviewReadView)->Result<Vec<u8>>{
            self.manifests.set(self.manifests.get()+1);object_read(self.rt,self.op,&self.head,&self.head_etag,0,v.manifest_len)
        }
        fn immutable_range(&self,v:&RemotePreviewReadView)->Result<Vec<u8>>{
            self.ranges.set(self.ranges.get()+1);object_read(self.rt,self.op,&self.pack_path,&self.pack_etag,v.offset,v.range_len)
        }
    }
    let view=RemotePreviewReadView{owner_incarnation:scope.owner_incarnation,remote_epoch:scope.remote_epoch,binding_id:winner.binding_id.clone(),directory_id:e.identity.directory_id.clone(),logical_id:id.clone(),generation:2,manifest_len:winner_sealed.len() as u64,manifest_digest:hash(winner_sealed),pack,offset:e.offset,range_len:e.stored_len,range_digest:e.stored_digest.clone()};
    let t=Cold{rt:&rt,op:cold,head,head_etag:winner_etag,pack_path,pack_etag,view,manifests:Cell::new(0),ranges:Cell::new(0)};
    let read=RemotePreviewReadStore::open(&t).unwrap();
    let actual=read_committed_record(&read,&winner.binding_id,2,&id,Domain::Preview,&codec).unwrap();
    assert_eq!(&actual,winner_bytes);assert_eq!(image::guess_format(&actual).unwrap(),image::ImageFormat::Png);
    assert_eq!(t.manifests.get(),1);assert_eq!(t.ranges.get(),1);
    // Keep the owned remote fixture artifacts for independent inspection; the
    // outer owner is responsible for normal service shutdown. No here-side GC.
}
#[cfg(test)]
#[test]
#[ignore = "private short temporary scope only; no normal data-pack producer"]
fn explicit_small_data_directory_target_preserves_legacy_history_and_isolation(){
 assert_eq!(std::env::var("CS_PACK_SMALL_DATA_FIXTURE_ARM").as_deref(),Ok("cs-own-small-data-v1"));
 let d=fixture("small-data-explicit");let stage=d.join("stage");fs::create_dir(&stage).unwrap();
 let remote=d.join("remote");let store=Local::open(remote.clone()).unwrap();let c=TestCodec::new(true).unwrap();
 let legacy=PackBuilder::new(stage.clone(),DEFAULT_DATA_TARGET).unwrap();
 let small=PackBuilder::directory_data_768k_test_only(stage.clone()).unwrap();
 assert!(!PackBuilder::supports_target(Domain::Data,768*1024));
 let mk=|i:u64,dir:&[u8],revision:u64,plain:&[u8]|{
  prepare_scoped(hash(&i.to_le_bytes()),hash(plain),revision,1,hash(b"binding"),hash(dir),Placement{parent_id:hash(b"same parent"),temperature:1},Domain::Data,Format::Raw,true,Some(1),plain,&c).unwrap()
 };
 let empty=Manifest{generation:0,binding_id:hash(b"binding"),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
 let old_payload=vec![7u8;1024*1024];let (p,e)=legacy.build(Domain::Data,&[mk(0,b"a",1,&old_payload)],GroupMode::Directory,&c).unwrap();
 assert!(p[0].info.len>768*1024);let old=append_generation(&store,&empty,&p,e,&c).unwrap();
 let (legacy_id,legacy_descriptor)=old.packs.iter().next().unwrap();
 assert!(small.build(Domain::Data,&[mk(1,b"a",1,b"a"),mk(2,b"b",1,b"b")],GroupMode::Directory,&c).is_err());
 assert!(small.build(Domain::Data,&[mk(1,b"a",1,b"a"),mk(2,b"b",1,b"b")],GroupMode::SmallSiblings{max_dir_bytes:4096},&c).is_err());
 assert!(small.build(Domain::Data,&[mk(1,b"a",1,&old_payload)],GroupMode::Directory,&c).is_err());
 let ordinary=PackBuilder::new(stage,768*1024).unwrap();
 assert!(ordinary.build(Domain::Data,&[mk(1,b"a",1,b"a")],GroupMode::Directory,&c).is_err());
 let bytes=|i:u64|vec![i as u8;64*1024];
 let a:Vec<_>=(1..25).map(|i|mk(i,b"a",1,&bytes(i))).collect();
 let b:Vec<_>=(25..49).map(|i|mk(i,b"b",1,&bytes(i))).collect();
 let (mut packs,mut entries)=small.build(Domain::Data,&a,GroupMode::Directory,&c).unwrap();
 let (other,other_entries)=small.build(Domain::Data,&b,GroupMode::Directory,&c).unwrap();
 assert!(packs.len()>1&&other.len()>1);assert!(packs.iter().all(|p|p.info.class.directory_id==Some(hash(b"a"))));assert!(other.iter().all(|p|p.info.class.directory_id==Some(hash(b"b"))));
 packs.extend(other);entries.extend(other_entries);assert!(packs.iter().all(|p|p.info.len<=768*1024));
 let next=append_generation(&store,&old,&packs,entries,&c).unwrap();
 assert_eq!(next.packs.get(legacy_id),Some(legacy_descriptor));assert_eq!(next.entries.get(&record_key(&hash(&0u64.to_le_bytes()),Domain::Data)),old.entries.get(&record_key(&hash(&0u64.to_le_bytes()),Domain::Data)));
 let reader=Local::open(remote).unwrap();assert_eq!(reader.manifest(1,&c).unwrap(),old);assert_eq!(reader.manifest(2,&c).unwrap(),next);
 assert_eq!(read_entry(&reader,&next,&hash(&0u64.to_le_bytes()),Domain::Data,&c).unwrap(),old_payload);
 for i in 1..49u64{assert_eq!(read_entry(&reader,&next,&hash(&i.to_le_bytes()),Domain::Data,&c).unwrap(),bytes(i));}
 let deleted=delete_entry(&store,&next,&hash(&1u64.to_le_bytes()),Domain::Data,1,&c).unwrap();
 assert!(read_entry(&reader,&deleted,&hash(&1u64.to_le_bytes()),Domain::Data,&c).is_err());
 assert_eq!(read_entry(&reader,&next,&hash(&1u64.to_le_bytes()),Domain::Data,&c).unwrap(),bytes(1));
 assert_eq!(read_entry(&reader,&deleted,&hash(&25u64.to_le_bytes()),Domain::Data,&c).unwrap(),bytes(25));
 assert!(global_prune_plan(&deleted.packs,&[old,next,deleted.clone()],true,5,u64::MAX,u64::MAX).unwrap().whole_dead.is_empty());
 println!("SMALL_DATA_DIRECTORY_TEST_ONLY records=48 pack_count={} target={} logical_bytes={}",packs.len(),768*1024,48*64*1024);
}

#[cfg(test)]
#[test]
#[ignore = "fresh owned local repository fault fixture; not a production packed catalog or upload-outbox"]
fn managed_data_pack_fault_and_legacy_catalog_fence_fixture() -> Result<()> {
 use crate::{allow_roots::Binding,local_managed_repository::{Authority,LocalManagedRepository,CatalogKey,PutOutcome},
  repository_key_codec::{self,KeySuite,PublicParameters},streaming_object::{prepare_stream,Limits},
  logical_object::{PlainNaming,StreamMode}};
 use wps365_sdk::transform::ExpectedLogical;
 use std::{cell::Cell,io::Cursor};
 const PATH:&str="docs/fixture.txt";
 const MASTER:&str="synthetic pack fault fixture only";
 struct Grant{root:PathBuf,binding:Binding,repository:String,logical:String}
 impl Authority for Grant {
  fn root(&self,b:&Binding,r:&str,p:&Path)->bool{b==&self.binding&&r==self.repository&&p==self.root}
  fn local_atomic(&self,p:&Path)->bool{p==self.root}
  fn all_packs(&self,b:&Binding)->bool{b==&self.binding}
  fn catalog(&self,b:&Binding)->bool{b==&self.binding}
  fn object(&self,b:&Binding,id:&str,p:&str)->bool{b==&self.binding&&id==self.logical&&p==PATH}
  fn history(&self,b:&Binding,id:&str,p:&str)->bool{b==&self.binding&&id==self.logical&&p==PATH}
 }
 #[derive(Clone,Copy,Debug)]enum Fault{BeforeManifest,AfterManifest,BeforeCatalog}
 struct Inject<'a,S>{base:&'a S,fault:Fault,creates:Cell<usize>,ranges:Cell<usize>,commits:Cell<usize>}
 impl<S:PackStore> PackStore for Inject<'_,S>{
  fn verified_range_and_conditional_commit(&self)->bool{self.base.verified_range_and_conditional_commit()}
  fn permits(&self,b:&str,d:&str)->bool{self.base.permits(b,d)}
  fn permits_selected_record_v1(&self,e:&Entry,p:&PackInfo)->bool{self.base.permits_selected_record_v1(e,p)}
  fn permits_binding(&self,b:&str)->bool{self.base.permits_binding(b)}
  fn may_rebuild_index(&self,c:&PackClass)->bool{self.base.may_rebuild_index(c)}
  fn create_immutable(&self,p:&PackInfo,src:&Path)->Result<()>{self.base.create_immutable(p,src)?;self.creates.set(self.creates.get()+1);Ok(())}
  fn read_range(&self,p:&PackInfo,o:u64,n:u64)->Result<Vec<u8>>{let bytes=self.base.read_range(p,o,n)?;self.ranges.set(self.ranges.get()+1);Ok(bytes)}
  fn publish_manifest(&self,g:u64,sealed:&[u8])->Result<()>{
   self.commits.set(self.commits.get()+1);
   ensure!(self.creates.get()==1&&self.ranges.get()>=3,"pack not read back before CAS");
   if matches!(self.fault,Fault::BeforeManifest){anyhow::bail!("fixture pre-manifest failure")}
   self.base.publish_manifest(g,sealed)?;
   if matches!(self.fault,Fault::AfterManifest){anyhow::bail!("fixture lost manifest ACK")}
   Ok(())
  }
  fn read_manifest(&self,g:u64)->Result<Vec<u8>>{self.base.read_manifest(g)}
 }
 // This is a deliberately separate TEST ONLY journal, not the product SQLite
 // upload_outbox and not a production Catalog v3. It cannot authorize a write.
 #[derive(Debug,Serialize,Deserialize,PartialEq,Eq)]
 struct PendingV3Fixture{fixture_version:u32,proposal:String,logical:String,source:String,catalog_expected:u64,
  manifest_expected:u64,pack:PackInfo,entry:Entry}
 for fault in [Fault::BeforeManifest,Fault::AfterManifest,Fault::BeforeCatalog]{
  let binding=Binding::new("local","pack-fault-fixture","owned-root").map_err(|_|anyhow::anyhow!("fixture binding invalid"))?;
  let temp=tempfile::Builder::new().prefix("dot-cs-owned-pack-fault-").tempdir()?.keep();
  let stage=temp.join("stage");fs::create_dir(&stage)?;
  let root=temp.canonicalize()?.join("repository");
  let logical=hash(b"stable logical id");
  let grant=Grant{root:root.clone(),binding:binding.clone(),repository:hash(b"fault repository"),logical:logical.clone()};
  let parameters=PublicParameters{scheme:1,salt:[31;32],key_version:1};
  let mk=KeySuite::new(MASTER,&parameters,&binding)?;
  let ck=CatalogKey::new(MASTER,&parameters,&binding,&grant.repository)?;
  let content=RcloneCrypt::new(MASTER,Some("synthetic only compatible content"))?;
  let limits=Limits{max_logical:1024*1024,max_stored:2*1024*1024,max_metadata:256*1024};
  let legacy=b"legacy catalog baseline";let candidate=b"new packed bytes";
  let repo=LocalManagedRepository::initialize(&root,binding.clone(),&grant.repository,&grant)?;
  let prepared=prepare_stream(binding.clone(),PATH,Cursor::new(&legacy[..]),ExpectedLogical{len:legacy.len() as u64,blake3:*blake3::hash(legacy).as_bytes()},StreamMode::Raw,PlainNaming::RcloneBinSuffix,true,Some(&content),Some(1),1,limits,&stage)?;
  assert!(matches!(repo.put_catalog(0,&logical,PATH,&hash(b"legacy proposal"),&prepared,Some(&content),&mk,&ck,limits,&stage)?,PutOutcome::Committed{catalog_generation:1,..}));
  let sealed_catalog_path=root.join("catalog-generations").join("generation-00000000000000000001");
  let sealed_catalog=fs::read(&sealed_catalog_path)?;
  let b=repository_key_codec::pack_binding(&binding)?;
  let make=|revision,bytes:&[u8]|prepare_scoped(logical.clone(),hash(bytes),revision,1,b.clone(),hash(b"directory"),Placement{parent_id:hash(b"parent"),temperature:1},Domain::Data,Format::Zstd,true,Some(1),bytes,&mk);
  let builder=PackBuilder::directory_data_768k_test_only(stage.clone())?;
  let empty=Manifest{generation:0,binding_id:b.clone(),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
  let (p0,e0)=builder.build(Domain::Data,&[make(1,legacy)?],GroupMode::Directory,&mk)?;
  let old=append_generation(&repo,&empty,&p0,e0,&mk)?;
  let (p1,e1)=builder.build(Domain::Data,&[make(2,candidate)?],GroupMode::Directory,&mk)?;
  assert_eq!(p1.len(),1);assert_eq!(e1.len(),1);
  let pending=PendingV3Fixture{fixture_version:3,proposal:hash(b"packed proposal"),logical:logical.clone(),source:hash(candidate),
   catalog_expected:1,manifest_expected:1,pack:p1[0].info().clone(),entry:e1[0].clone()};
  let journal=temp.join("test-only-packed-outbox.json");
  let journal_bytes=serde_json::to_vec(&pending)?;
  {let mut f=fs::OpenOptions::new().write(true).create_new(true).open(&journal)?;f.write_all(&journal_bytes)?;f.sync_all()?;}
  let injector=Inject{base:&repo,fault,creates:Cell::new(0),ranges:Cell::new(0),commits:Cell::new(0)};
  let result=append_generation(&injector,&old,&p1,e1,&mk);
  match fault {
   Fault::BeforeManifest=>assert!(result.unwrap_err().to_string().contains("fixture pre-manifest failure")),
   Fault::AfterManifest=>assert!(result.unwrap_err().to_string().contains("fixture lost manifest ACK")),
   Fault::BeforeCatalog=>{assert_eq!(result?.generation,2);}
  }
  assert_eq!(injector.creates.get(),1);assert_eq!(injector.commits.get(),1);assert!(injector.ranges.get()>=3);
  drop(injector);drop(repo);
  // Reopen actual repository; read-only reconciliation of exact pending pack.
  let again=LocalManagedRepository::open(&root,binding.clone(),&grant.repository,&grant)?;
  assert_eq!(fs::read(&journal)?,journal_bytes);
  let observed:PendingV3Fixture=serde_json::from_slice(&journal_bytes)?;
  assert_eq!(observed,pending);
  assert_eq!(again.catalog_latest(&ck)?,1);
  assert_eq!(fs::read(&sealed_catalog_path)?,sealed_catalog);
  assert_eq!(again.read_catalog(1,&ck)?.path(&logical),Some(PATH));
  let prior=again.read_history(1,&logical,Some(&content),&mk,&ck,limits,&stage)?;
  assert_eq!(fs::read(prior.path())?,legacy);
  let current=again.read_current(&logical,PATH,Some(&content),&mk,&ck,limits,&stage)?;
  assert_eq!(fs::read(current.path())?,legacy);
  let physical=root.join("packs").join(&pending.pack.id);
  assert_eq!(fs::metadata(&physical)?.len(),pending.pack.len);
  assert_eq!(hash(&fs::read(&physical)?),pending.pack.id);
  assert_eq!(rebuild_index(&again,&pending.pack,&mk)?,vec![pending.entry.clone()]);
  assert_eq!(read_committed_record(&again,&b,1,&logical,Domain::Data,&mk)?,legacy);
  let head=again.latest_pack()?;
  if matches!(fault,Fault::BeforeManifest){
   assert_eq!(head,1);assert!(load_manifest(&again,&b,2,&mk).is_err());
  }else{
   assert_eq!(head,2);let m=load_manifest(&again,&b,2,&mk)?;
   assert_eq!(m.entries.get(&record_key(&logical,Domain::Data)),Some(&pending.entry));
   assert_eq!(m.packs.get(&pending.pack.id),Some(&pending.pack));
   assert_eq!(read_committed_record(&again,&b,2,&logical,Domain::Data,&mk)?,candidate);
  }
  // No packed catalog publication, no replay, no deletion, no production
  // outbox finalization. Legacy catalog remains current until a typed v3 implementation.
  assert_eq!(again.catalog_latest(&ck)?,1);
  assert_eq!(again.latest_pack()?,head);
  assert_eq!(fs::read(&journal)?,journal_bytes);
  println!("PACK_FAULT_FIXTURE {fault:?} head={head} catalog=1 pending_retained=1 no_replay=1 own_root={}",temp.display());
 }
 Ok(())
}
#[path="remote_preview_http.rs"] pub(crate) mod remote_preview_http;
#[path="wps_preview_read_bridge.rs"] pub(crate) mod wps_preview_read_bridge;

#[path="full_preview_fallback.rs"] pub(crate) mod full_preview_fallback;

#[cfg(test)]
mod common_manifest_transition_tests {
 use super::*;
 fn pack(binding:&str,dir:&str,label:&[u8])->PackInfo{PackInfo{domain:Domain::Data,class:PackClass{domain:Domain::Data,binding_id:binding.into(),parent_id:hash(b"parent"),directory_id:Some(dir.into()),policy_revision:1,key_version:None,encrypted:false,temperature:1},id:hash(label),len:200,payload_len:100}}
 fn entry(p:&PackInfo,id:&str,rev:u64,offset:u64,bytes:&[u8])->Entry{Entry{identity:Identity{logical_id:id.into(),source_version:hash(bytes),logical_revision:rev,binding_id:p.class.binding_id.clone(),directory_id:p.class.directory_id.clone().unwrap(),policy_revision:1,domain:Domain::Data,format:Format::Raw,encrypted:false,key_version:None,plain_len:bytes.len() as u64,plain_digest:hash(bytes)},placement:Placement{parent_id:p.class.parent_id.clone(),temperature:1},pack_id:p.id.clone(),offset,stored_len:20,stored_digest:hash(bytes)}}
 #[test]fn common_pack_manifest_transition_directory_member_crud_and_negative_guards()->Result<()>{
  let binding=hash(b"common binding");let dir=hash(b"stable directory");let id=hash(b"id1");let sibling=hash(b"id2");let a=pack(&binding,&dir,b"p1");let b=pack(&binding,&dir,b"p2");let c=pack(&binding,&dir,b"p3");
  let zero=Manifest{generation:0,binding_id:binding.clone(),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};let x=entry(&a,&id,1,0,b"old");let y=entry(&a,&sibling,1,20,b"untouched");
  let first=plan_manifest_transition(&zero,[&a],[PackManifestEdit::Put(&x),PackManifestEdit::Put(&y)])?;assert_eq!(first.generation,1);assert!(zero.entries.is_empty());assert_eq!(manifest_directory_members(&first,&binding,&dir,Domain::Data)?.len(),2);assert!(manifest_directory_members(&first,&hash(b"wrong"),&dir,Domain::Data).is_err());assert_eq!(select_manifest_member(&first,&id,Domain::Data)?.0,&x);
  let updated=entry(&b,&id,2,0,b"new");let mut relocated=y.clone();relocated.pack_id=b.id.clone();relocated.offset=20;
  let second=plan_manifest_transition(&first,[&b],[PackManifestEdit::Put(&updated),PackManifestEdit::Relocate(&relocated)])?;assert_eq!(second.generation,2);assert_eq!(second.packs.len(),2);assert_eq!(select_manifest_member(&first,&id,Domain::Data)?.0,&x);assert_eq!(select_manifest_member(&second,&sibling,Domain::Data)?.0.identity,y.identity);
  let third=plan_manifest_transition(&second,std::iter::empty::<&PackInfo>(),[PackManifestEdit::Delete{logical_id:&id,domain:Domain::Data,expected_revision:2}])?;assert_eq!(third.generation,3);assert!(select_manifest_member(&third,&id,Domain::Data).is_err());assert_eq!(third.tombstones[&record_key(&id,Domain::Data)].logical_revision,3);assert_eq!(manifest_directory_members(&third,&binding,&dir,Domain::Data)?.len(),1);assert_eq!(third.packs.len(),2);
  let revived=entry(&c,&id,4,0,b"revive");assert!(plan_manifest_transition(&third,[&c],[PackManifestEdit::Put(&revived)]).is_err());
  assert!(plan_manifest_transition(&first,[&b],[PackManifestEdit::Put(&updated),PackManifestEdit::Put(&updated)]).is_err());assert!(plan_manifest_transition(&first,std::iter::empty::<&PackInfo>(),[PackManifestEdit::Put(&updated)]).is_err());assert!(plan_manifest_transition(&first,[&b,&c],[PackManifestEdit::Put(&updated)]).is_err());
  let mut changed_relocation=relocated.clone();changed_relocation.stored_digest=hash(b"foreign");assert!(plan_manifest_transition(&first,[&b],[PackManifestEdit::Relocate(&changed_relocation)]).is_err());
  assert!(plan_manifest_transition(&second,std::iter::empty::<&PackInfo>(),[PackManifestEdit::Delete{logical_id:&id,domain:Domain::Data,expected_revision:1}]).is_err());
  let mut bad=first.clone();bad.generation=u64::MAX;assert!(plan_manifest_transition(&bad,std::iter::empty::<&PackInfo>(),std::iter::empty::<PackManifestEdit>()).is_err());
  let mut wrong=updated.clone();wrong.identity.binding_id=hash(b"foreign");assert!(plan_manifest_transition(&first,[&b],[PackManifestEdit::Put(&wrong)]).is_err());
  assert_eq!(plan_manifest_transition(&third,std::iter::empty::<&PackInfo>(),std::iter::empty::<PackManifestEdit>())?.generation,4);println!("COMMON_PACK_TRANSITION_REAL metadata generations=4 history=retained negative=9");Ok(())
 }
}