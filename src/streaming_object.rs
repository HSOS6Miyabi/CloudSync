 //! Streaming logical-object adapter contract. No real backend or key provider is
 //! enabled. Compatible pair and legacy/small Record schema are shared unchanged.
 use anyhow::{ensure,Context,Result};
 use std::{fs::{self,File},io::{Read,Seek,Write},path::Path};
 use crate::{allow_roots::Binding,logical_object::{Layout,Manifest,ManifestCodec,ObjectRef,PlainNaming,Record,StreamMode},model::valid_path};
 use wps365_sdk::transform::{self,CompressMode,CompressModeV2,DecodeStageLimits,ExpectedLogical,RcloneCrypt,StagedRclonePair,Transform,TransformConfig,VerifiedDecoded};
 const MAX_METADATA:usize=256*1024;
 const MAX_MANIFEST:usize=48*1024+1024;
 const MAX_SEALED_META:u64=MAX_METADATA as u64+1024;
 #[derive(Clone,Copy,Debug)]
 pub struct Limits{pub max_logical:u64,pub max_stored:u64,pub max_metadata:usize}
 impl Limits{fn checked(self)->Result<Self>{ensure!(self.max_metadata>0&&self.max_metadata<=MAX_METADATA&&self.max_stored>0,"invalid streaming resource limit");Ok(self)}fn sdk(self)->DecodeStageLimits{DecodeStageLimits{max_plain:self.max_logical,max_stored:self.max_stored,max_metadata:self.max_metadata}}}
 pub trait StreamingObjectStore{
  fn permits(&self,_binding:&Binding,_logical_path:&str)->bool{false}
  /// True only for an adapter with proven immutable create-if-absent and atomic
  /// expected-generation publication, not a normal overwriting PUT.
  fn conditional_publication(&self)->bool{false}
  /// Create an immutable content-addressed object. Never overwrite its existing ID.
  fn create_immutable_file(&self,r:&ObjectRef,source:&Path)->Result<()>;
  /// Stream the actual object's entirety into output, enforce complete EOF and
  /// propagate writer failures. Return actual byte count; no partial-read success.
  fn read_immutable(&self,r:&ObjectRef,out:&mut dyn Write)->Result<u64>;
  /// Exact immutable manifest, enforcing limit before allocation.
  fn read_generation(&self,generation:u64,limit:usize)->Result<Vec<u8>>;
  fn publish_generation(&self,expected:u64,sealed:&[u8])->Result<()>;
 }
 fn leaf(n:&str)->Result<()>{ensure!(valid_path(n)&&!n.contains('/'),"invalid wire name");Ok(())}
 fn wire(name:&str,naming:PlainNaming)->String{if naming==PlainNaming::RcloneBinSuffix{format!("{name}.bin")}else{name.to_owned()}}
 fn private_tmp(dir:&Path)->Result<tempfile::NamedTempFile>{let m=fs::symlink_metadata(dir)?;ensure!(m.is_dir()&&!m.file_type().is_symlink(),"invalid private staging directory");#[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"staging reparse point");}Ok(tempfile::NamedTempFile::new_in(dir)?)}
 struct DigestWrite<W>{out:W,hash:blake3::Hasher,total:u64,cap:u64,failed:bool}
 impl<W> DigestWrite<W>{fn new(out:W,cap:u64)->Self{Self{out,hash:blake3::Hasher::new(),total:0,cap,failed:false}}fn checked(&self)->Result<(u64,blake3::Hash)>{ensure!(!self.failed,"stored or decoded stream exceeded bound");Ok((self.total,self.hash.finalize()))}}
 impl<W:Write> Write for DigestWrite<W>{
  fn write(&mut self,b:&[u8])->std::io::Result<usize>{if self.total.checked_add(b.len() as u64).is_none_or(|n|n>self.cap){self.failed=true;return Err(std::io::Error::other("stream exceeds verified bound"));}let n=self.out.write(b)?;self.hash.update(&b[..n]);self.total+=n as u64;Ok(n)}
  fn flush(&mut self)->std::io::Result<()>{self.out.flush()}
 }
 fn validate_ref(r:&ObjectRef,cap:u64)->Result<()>{leaf(&r.wire_name)?;ensure!(r.size<=cap&&r.id.len()==64&&r.id.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()),"invalid immutable object reference");Ok(())}
 fn digest_path(path:&Path,cap:u64)->Result<(u64,blake3::Hash)>{let m=fs::symlink_metadata(path)?;ensure!(m.is_file()&&!m.file_type().is_symlink(),"invalid private staged file");#[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"staged object reparse point");}let mut w=DigestWrite::new(std::io::sink(),cap);std::io::copy(&mut File::open(path)?,&mut w)?;w.checked()}
 fn verify_file_ref(r:&ObjectRef,path:&Path,cap:u64)->Result<()>{validate_ref(r,cap)?;let(size,hash)=digest_path(path,cap)?;ensure!(size==r.size&&hash.to_hex().as_str()==r.id,"immutable staged object hash/size mismatch");Ok(())}
 fn object_ref(name:String,path:&Path,cap:u64)->Result<ObjectRef>{leaf(&name)?;let(size,hash)=digest_path(path,cap)?;Ok(ObjectRef{wire_name:name,id:hash.to_hex().to_string(),size})}
 fn stage_crypt<R:Read>(mut source:R,key:Option<&RcloneCrypt>,encrypted:bool,cap:u64,dir:&Path)->Result<tempfile::NamedTempFile>{
  let mut stage=private_tmp(dir)?;let mut w=DigestWrite::new(stage.as_file_mut(),cap);
  if encrypted{key.context("missing content key")?.encrypt(source,&mut w)?;}else{std::io::copy(&mut source,&mut w)?;}
  w.checked()?;w.flush()?;drop(w);stage.as_file().sync_all()?;Ok(stage)
 }
 pub struct PreparedStream{record:Record,pair:Option<StagedRclonePair>,encrypted_data:Option<tempfile::NamedTempFile>,sidecar:Option<tempfile::NamedTempFile>}
 impl PreparedStream{
  pub fn record(&self)->&Record{&self.record}
  #[cfg(windows)]
  fn wire_source_v2(&self,role:crate::large_file_chunk_manifest_v2::WireRoleV2)->Result<(&ObjectRef,&Path)>{
   use crate::large_file_chunk_manifest_v2::WireRoleV2;
   match role{
    WireRoleV2::Data=>Ok((&self.record.data,self.data_path()?)),
    WireRoleV2::Sidecar=>Ok((self.record.sidecar.as_ref().context("missing prepared sidecar reference")?,self.sidecar.as_ref().context("missing prepared sidecar stage")?.path())),
   }
  }
  #[cfg(windows)]
  pub(crate) fn open_wire_source_v2<'a>(&self,role:crate::large_file_chunk_manifest_v2::WireRoleV2,source_root:&Path,store:&'a dyn StreamingObjectStore,ctx:&crate::large_file_chunk_manifest_v2::ManifestContextV2)->Result<PreparedWireSourceV2<'a>>{
   use crate::managed_local_security as security;
   ensure!(self.record.binding==ctx.binding&&self.record.logical_path==ctx.logical_path&&store.permits(&ctx.binding,&ctx.logical_path),"V2 original prepared scope denied");
   let (reference,path)=self.wire_source_v2(role)?;
   ensure!(path.parent()==Some(source_root),"V2 original prepared wire outside exact private source");
   let root=crate::large_file_chunk_local::RootLease::open(source_root)?;
   let file=security::open_regular_read(path)?;
   let id=security::locked_id(&file)?;
   let held=PreparedWireSourceV2{reference:reference.clone(),path:path.to_owned(),root,id,file,store,ctx:ctx.clone(),failed:std::cell::Cell::new(false)};
   held.check()?;Ok(held)
  }
  #[cfg(all(test,windows))]
  pub(crate) fn fixture_corrupt_first_wire_byte_v2(&self,role:crate::large_file_chunk_manifest_v2::WireRoleV2,source_root:&Path,store:&dyn StreamingObjectStore,ctx:&crate::large_file_chunk_manifest_v2::ManifestContextV2)->Result<()>{
   ensure!(self.record.binding==Binding::new("managed-local","synthetic-prepare","synthetic-root").map_err(|_|anyhow::anyhow!("synthetic binding"))?,"not the exact V2 synthetic source");
   let held=self.open_wire_source_v2(role,source_root,store,ctx)?;
   ensure!(held.reference.size>0,"synthetic source empty");
   let mut f=fs::OpenOptions::new().write(true).open(&held.path)?;
   ensure!(crate::managed_local_security::locked_id(&f)?==held.id,"synthetic source changed");
   f.write_all(&[0xff])?;f.sync_all()?;held.check()
  }
  fn data_path(&self)->Result<&Path>{if let Some(f)=&self.encrypted_data{Ok(f.path())}else{Ok(self.pair.as_ref().context("missing prepared data stage")?.data_path())}}
 }
 #[cfg(test)]
 pub(crate) fn fixture_prepared_wire_v2(p:&PreparedStream)->Result<Vec<(ObjectRef,Vec<u8>)>>{
  fn read(r:&ObjectRef,path:&Path)->Result<(ObjectRef,Vec<u8>)>{
   ensure!(r.size<=512*1024,"V2 small encoding fixture bound");
   let mut b=Vec::new();File::open(path)?.take(r.size+1).read_to_end(&mut b)?;
   ensure!(b.len() as u64==r.size&&blake3::hash(&b).to_hex().as_str()==r.id,"V2 encoding fixture mismatch");
   Ok((r.clone(),b))
  }
  let mut out=vec![read(&p.record.data,p.data_path()?)?];
  if let Some(r)=&p.record.sidecar{out.push(read(r,p.sidecar.as_ref().context("V2 fixture missing sidecar")?.path())?);}
  Ok(out)
 }
 #[cfg(windows)]
 pub(crate) struct PreparedWireSourceV2<'a>{reference:ObjectRef,path:std::path::PathBuf,root:crate::large_file_chunk_local::RootLease,id:String,file:File,store:&'a dyn StreamingObjectStore,ctx:crate::large_file_chunk_manifest_v2::ManifestContextV2,failed:std::cell::Cell<bool>}
 #[cfg(windows)]
 impl PreparedWireSourceV2<'_>{
  pub(crate) fn reference(&self)->&ObjectRef{&self.reference}
  pub(crate) fn check(&self)->Result<()>{
   use crate::managed_local_security as security;
   let checked=(||->Result<()>{ensure!(!self.failed.get()&&self.store.permits(&self.ctx.binding,&self.ctx.logical_path),"V2 original source unavailable or revoked");
    self.root.verify()?;security::managed_decoded_input_owner(&self.file,&self.path)?;
    ensure!(security::locked_id(&self.file)?==self.id&&self.file.metadata()?.len()==self.reference.size,"V2 original prepared wire identity changed");
    security::locked_path_matches(&self.file,&self.path)
   })();if checked.is_err(){self.failed.set(true);}checked
  }
  pub(crate) fn rewind(&mut self)->Result<()>{self.check()?;if let Err(e)=self.file.seek(std::io::SeekFrom::Start(0)){self.failed.set(true);return Err(e.into())}self.check()}
 }
 #[cfg(windows)]
 impl Read for PreparedWireSourceV2<'_>{
  fn read(&mut self,out:&mut[u8])->std::io::Result<usize>{
   self.check().map_err(|_|std::io::Error::other("V2 original source unavailable"))?;
   let mut private=[0u8;65536];let take=out.len().min(private.len());let n=match self.file.read(&mut private[..take]){Ok(n)=>n,Err(e)=>{self.failed.set(true);return Err(e)}};
   self.check().map_err(|_|std::io::Error::other("V2 original source changed"))?;
   out[..n].copy_from_slice(&private[..n]);Ok(n)
  }
 }
 pub fn prepare_stream<R:Read+Seek>(binding:Binding,logical_path:&str,source:R,expected:ExpectedLogical,requested:StreamMode,naming:PlainNaming,encrypted:bool,key:Option<&RcloneCrypt>,key_version:Option<u32>,policy_revision:u64,limits:Limits,dir:&Path)->Result<PreparedStream>{
  prepare_stream_at_level(binding,logical_path,source,expected,requested,naming,encrypted,key,key_version,policy_revision,limits,dir,0)
 }
 pub(crate) fn prepare_stream_at_level<R:Read+Seek>(binding:Binding,logical_path:&str,source:R,expected:ExpectedLogical,requested:StreamMode,naming:PlainNaming,encrypted:bool,key:Option<&RcloneCrypt>,key_version:Option<u32>,policy_revision:u64,limits:Limits,dir:&Path,compression_level:u8)->Result<PreparedStream>{
  let limits=limits.checked()?;ensure!(valid_path(logical_path)&&naming!=PlainNaming::LegacyOriginal,"invalid path or legacy write mode");
  let name=logical_path.rsplit('/').next().context("logical file name")?;leaf(name)?;
  ensure!(if encrypted{key.is_some()&&key_version.is_some_and(|v|v>0)}else{key_version.is_none()&&naming==PlainNaming::RcloneNoSuffix},"invalid key or naming mode");
  let compression=match requested{StreamMode::Raw=>CompressModeV2::Off,StreamMode::Gzip=>CompressModeV2::Gzip,StreamMode::Zstd=>CompressModeV2::Zstd};
  ensure!(compression_level==0||transform::valid_compression_level(compression,compression_level.into()),"invalid compression level for {compression:?}");
  let level=transform::WriteLevels::encoder(compression_level,compression);
  let pair=transform::encode_rclone_pair_to_private_stage_v2(name,source,expected,compression,level,limits.sdk(),dir)?;
  let data_name=if requested==StreamMode::Raw{wire(name,naming)}else{wire(&pair.data_name,naming)};
  let encrypted_data=if encrypted{let(size,hash)=digest_path(pair.data_path(),limits.max_stored)?;ensure!(size==pair.data_len&&hash.as_bytes()==&pair.data_blake3,"prepared source changed");Some(stage_crypt(File::open(pair.data_path())?,key,true,limits.max_stored,dir)?)}else{None};
  let data=object_ref(data_name,encrypted_data.as_ref().map_or_else(||pair.data_path(),|s|s.path()),limits.max_stored)?;
  let (layout,sidecar,sidecar_ref)=if requested==StreamMode::Raw{(Layout::CompatibleSingle,None,None)}else{
   ensure!(pair.metadata.len()<=limits.max_metadata,"sidecar exceeds metadata limit");
   let stage=stage_crypt(&pair.metadata[..],key,encrypted,MAX_SEALED_META,dir)?;
   let reference=object_ref(wire(&pair.metadata_name,naming),stage.path(),MAX_SEALED_META)?;
   (Layout::CompatiblePair{actual_mode:pair.metadata_struct.mode},Some(stage),Some(reference))
  };
  let record=Record{version:1,binding,logical_path:logical_path.to_owned(),logical_name:name.to_owned(),policy_revision,logical_size:expected.len,logical_digest:blake3::Hash::from_bytes(expected.blake3).to_hex().to_string(),layout,naming,content_crypt:encrypted,key_version,data,sidecar:sidecar_ref};
  let pair=if encrypted{None}else{Some(pair)};Ok(PreparedStream{record,pair,encrypted_data,sidecar})
 }
 fn fetch(store:&impl StreamingObjectStore,r:&ObjectRef,cap:u64,dir:&Path)->Result<tempfile::NamedTempFile>{
  validate_ref(r,cap)?;let mut stage=private_tmp(dir)?;let mut w=DigestWrite::new(stage.as_file_mut(),r.size);
  let count=store.read_immutable(r,&mut w)?;let(size,hash)=w.checked()?;ensure!(count==size&&size==r.size&&hash.to_hex().as_str()==r.id,"stored data stream integrity failure");
  w.flush()?;drop(w);stage.as_file().sync_all()?;Ok(stage)
 }
 fn unseal_stage(stage:tempfile::NamedTempFile,key:Option<&RcloneCrypt>,encrypted:bool,cap:u64,dir:&Path)->Result<tempfile::NamedTempFile>{
  if !encrypted{ensure!(stage.as_file().metadata()?.len()<=cap,"object exceeds logical resource bounds");return Ok(stage)}
  let mut result=private_tmp(dir)?;let mut w=DigestWrite::new(result.as_file_mut(),cap);
  key.context("missing content key")?.decrypt(File::open(stage.path())?,&mut w)?;w.checked()?;w.flush()?;drop(w);result.as_file().sync_all()?;Ok(result)
 }
 enum PrivateDecoded{File(tempfile::NamedTempFile),Pair(VerifiedDecoded)}
 pub struct VerifiedObject{stage:PrivateDecoded,expected:ExpectedLogical}
 impl VerifiedObject{
  pub fn path(&self)->&Path{match &self.stage{PrivateDecoded::File(f)=>f.path(),PrivateDecoded::Pair(p)=>p.path()}}
  pub fn len(&self)->u64{self.expected.len}pub fn is_empty(&self)->bool{self.expected.len==0}pub fn digest(&self)->[u8;32]{self.expected.blake3}
 }
 fn verify_plain(stage:tempfile::NamedTempFile,expected:ExpectedLogical)->Result<VerifiedObject>{let(n,h)=digest_path(stage.path(),expected.len)?;ensure!(n==expected.len&&h.as_bytes()==&expected.blake3,"logical size or authenticated strong digest mismatch");Ok(VerifiedObject{stage:PrivateDecoded::File(stage),expected})}
 fn record_expected(r:&Record,limits:Limits)->Result<ExpectedLogical>{
  ensure!(r.version==1&&r.logical_size<=limits.max_logical&&valid_path(&r.logical_path)&&r.logical_path.rsplit('/').next()==Some(r.logical_name.as_str()),"unsupported or invalid logical record");
  leaf(&r.logical_name)?;ensure!(r.content_crypt||r.naming!=PlainNaming::RcloneBinSuffix,"inconsistent naming");
  ensure!(crate::logical_object::recorded_content_key_version_valid(r),"invalid content key version");
  let hash=blake3::Hash::from_hex(&r.logical_digest).context("invalid logical digest")?;Ok(ExpectedLogical{len:r.logical_size,blake3:*hash.as_bytes()})
 }
 pub(crate) fn decode_record(store:&impl StreamingObjectStore,r:&Record,key:Option<&RcloneCrypt>,limits:Limits,dir:&Path)->Result<VerifiedObject>{
  let expected=record_expected(r,limits)?;
  ensure!(store.permits(&r.binding,&r.logical_path),"logical scope not authorized");ensure!(!r.content_crypt||key.is_some(),"missing content key");
  // Validate explicit layout before requesting data; no extension sniff/fallback.
  match r.layout{
   Layout::LegacySingle{..}=>ensure!(r.naming==PlainNaming::LegacyOriginal&&r.sidecar.is_none()&&r.data.wire_name==r.logical_name,"legacy descriptor mismatch"),
   Layout::CompatibleSingle=>ensure!(r.naming!=PlainNaming::LegacyOriginal&&r.sidecar.is_none()&&r.data.wire_name==wire(&r.logical_name,r.naming),"single descriptor mismatch"),
   Layout::CompatiblePair{actual_mode}=>{let s=r.sidecar.as_ref().context("missing explicit sidecar")?;ensure!(r.naming!=PlainNaming::LegacyOriginal&&s.wire_name==wire(&format!("{}.json",r.logical_name),r.naming)&&r.data.wire_name==wire(&transform::rclone_compress_data_name(&r.logical_name,r.logical_size,actual_mode)?,r.naming),"pair descriptor mismatch");validate_ref(s,MAX_SEALED_META)?;}
  }
  let stored=fetch(store,&r.data,limits.max_stored,dir)?;let data=unseal_stage(stored,key,r.content_crypt,limits.max_stored,dir)?;
  match r.layout{
   Layout::CompatibleSingle|Layout::LegacySingle{mode:StreamMode::Raw}=>verify_plain(data,expected),
   Layout::LegacySingle{mode}=>{
    let mut stage=private_tmp(dir)?;let mut out=DigestWrite::new(stage.as_file_mut(),expected.len);
    if mode==StreamMode::Zstd{let mut decoder=zstd::stream::read::Decoder::new(File::open(data.path())?)?;decoder.window_log_max(23)?;std::io::copy(&mut decoder,&mut out)?;}
    else{let t=Transform::new(TransformConfig{encrypt:false,compress:CompressMode::Gzip,crypt_password:String::new(),crypt_password2:None,gzip_level:6})?;t.decode_reader(File::open(data.path())?,&mut out)?;}
    let(n,h)=out.checked()?;ensure!(n==expected.len&&h.as_bytes()==&expected.blake3,"legacy logical size or digest mismatch");out.flush()?;drop(out);stage.as_file().sync_all()?;Ok(VerifiedObject{stage:PrivateDecoded::File(stage),expected})
   }
   Layout::CompatiblePair{actual_mode}=>{
    let reference=r.sidecar.as_ref().context("missing explicit sidecar")?;
    let stored=fetch(store,reference,MAX_SEALED_META,dir)?;let meta=unseal_stage(stored,key,r.content_crypt,limits.max_metadata as u64,dir)?;
    let mut bytes=Vec::new();File::open(meta.path())?.take(limits.max_metadata as u64+1).read_to_end(&mut bytes)?;ensure!(bytes.len()<=limits.max_metadata,"sidecar exceeds limit");
    let parsed:transform::RcloneObjectMetadata=serde_json::from_slice(&bytes)?;ensure!(parsed.mode==actual_mode&&u64::try_from(parsed.size).ok()==Some(r.logical_size),"sidecar disagrees with authenticated record");
    let name=transform::rclone_compress_data_name(&r.logical_name,r.logical_size,actual_mode)?;
    let result=transform::decode_rclone_pair_to_private_stage(&name,File::open(data.path())?,&bytes,expected,limits.sdk(),dir)?;
    Ok(VerifiedObject{stage:PrivateDecoded::Pair(result),expected})
   }
  }
 }
 fn load_manifest(store:&impl StreamingObjectStore,generation:u64,mk:&impl ManifestCodec)->Result<Manifest>{ensure!(generation>0&&mk.authenticated(),"missing authenticated manifest or generation");let sealed=store.read_generation(generation,MAX_MANIFEST)?;ensure!(sealed.len()<=MAX_MANIFEST,"manifest exceeds bound");let m=mk.open(&sealed,generation)?;ensure!(m.generation==generation,"generation mismatch");Ok(m)}
 pub fn publish_stream(store:&impl StreamingObjectStore,prepared:&PreparedStream,expected_generation:u64,key:Option<&RcloneCrypt>,mk:&impl ManifestCodec,limits:Limits,dir:&Path)->Result<Manifest>{
  let limits=limits.checked()?;let r=&prepared.record;
  ensure!(store.conditional_publication()&&mk.authenticated(),"backend lacks proven conditional publication or manifest authentication");
  ensure!(store.permits(&r.binding,&r.logical_path),"logical scope not authorized");ensure!(!r.content_crypt||key.is_some(),"missing content key");record_expected(r,limits)?;
  if expected_generation>0{let old=load_manifest(store,expected_generation,mk)?;ensure!(old.record.binding==r.binding&&old.record.logical_path==r.logical_path,"prior generation belongs to another file");}
  verify_file_ref(&r.data,prepared.data_path()?,limits.max_stored)?;
  if let Some(s)=&r.sidecar{let path=prepared.sidecar.as_ref().context("missing prepared sidecar")?.path();verify_file_ref(s,path,MAX_SEALED_META)?;}
  store.create_immutable_file(&r.data,prepared.data_path()?)?;
  if let Some(s)=&r.sidecar{store.create_immutable_file(s,prepared.sidecar.as_ref().context("missing prepared sidecar")?.path())?;}
  // Complete actual immutable readback and logical strong integrity before the
  // only namespace commit. The verified stage remains private, then is dropped.
  let verified=decode_record(store,r,key,limits,dir)?;drop(verified);
  let m=Manifest{generation:expected_generation.checked_add(1).context("generation overflow")?,record:r.clone()};let sealed=mk.seal(&m)?;ensure!(sealed.len()<=MAX_MANIFEST,"manifest exceeds bound");match store.publish_generation(expected_generation,&sealed){Ok(())=>Ok(m),Err(error)=>match load_manifest(store,m.generation,mk){Ok(committed)if committed==m=>Ok(m),_=>Err(error.context("conditional publication failed or conflicting committed generation"))}}
 }
 pub fn read_committed_stream(store:&impl StreamingObjectStore,binding:&Binding,logical_path:&str,generation:u64,key:Option<&RcloneCrypt>,mk:&impl ManifestCodec,limits:Limits,dir:&Path)->Result<VerifiedObject>{
  let limits=limits.checked()?;ensure!(valid_path(logical_path)&&store.permits(binding,logical_path),"logical scope not authorized");let m=load_manifest(store,generation,mk)?;
  ensure!(m.record.binding==*binding&&m.record.logical_path==logical_path,"manifest scope mismatch");decode_record(store,&m.record,key,limits,dir)
 }





#[cfg(test)]
mod recorded_key_version_tests {
 use super::*;
 #[test]
 fn streaming_legacy_explicit_zero_key_version_rejected_at_record_preflight(){
  let mut r=Record{version:1,binding:Binding::new("test","fixture-instance","fixture-root").unwrap(),logical_path:"zero.txt".into(),logical_name:"zero.txt".into(),policy_revision:0,logical_size:3,logical_digest:blake3::hash(b"abc").to_hex().to_string(),layout:Layout::LegacySingle{mode:StreamMode::Raw},naming:PlainNaming::LegacyOriginal,content_crypt:true,key_version:Some(0),data:ObjectRef{wire_name:"zero.txt".into(),id:blake3::hash(b"synthetic").to_hex().to_string(),size:9},sidecar:None};
  let limits=Limits{max_logical:1024,max_stored:2048,max_metadata:1024};
  let e=record_expected(&r,limits).err().expect("explicit zero must be rejected");
  assert!(e.to_string().contains("invalid content key version"));
  r.key_version=None;assert!(record_expected(&r,limits).is_ok());
  r.key_version=Some(1);assert!(record_expected(&r,limits).is_ok());
  r.layout=Layout::CompatibleSingle;r.key_version=None;assert!(record_expected(&r,limits).is_err());
 }
}
