 //! Streaming logical-object adapter contract. No real backend or key provider is
 //! enabled. Compatible pair and legacy/small Record schema are shared unchanged.
 use anyhow::{ensure,Context,Result};
 use std::{fs::{self,File},io::{Read,Seek,Write},path::Path};
 use cloudsync_base::{allow_roots::Binding,logical_object::{Layout,Manifest,ManifestCodec,ObjectRef,PlainNaming,Record,StreamMode},model::valid_path};
 use wps365_sdk::transform::{self,CompressMode,CompressModeV2,DecodeStageLimits,ExpectedLogical,RcloneCrypt,PreparedRclonePairReplay,RclonePairReplayDialect,Transform,TransformConfig};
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
 /// An operation-owned final wire stage may be promoted directly by a local
 /// repository. Existing external adapters keep their verified upload route.
 fn create_immutable_prepared(&self,r:&ObjectRef,source:&Path,_file:&File)->Result<()>{self.create_immutable_file(r,source)}
 fn create_immutable_stable(&self,r:&ObjectRef,source:&cloudsync_base::upload_source::StableUploadSource)->Result<()>{source.verify_unchanged()?;self.create_immutable_file(r,source.path())?;source.verify_unchanged()?;Ok(())}
 /// Consume exact planned reader directly into the one final immutable candidate.
 /// Unsupported adapters must HOLD, never materialize a compatibility spool.
 fn create_immutable_reader(&self,_r:&ObjectRef,_reader:&mut dyn Read)->Result<()>{anyhow::bail!("direct immutable reader publication unavailable")}
 /// Optional direct immutable readback for adapters that own an exact local
 /// reader. Returning false keeps the established staged verifier unchanged.
 fn verify_published_record_direct(&self,r:&Record,key:Option<&RcloneCrypt>,limits:Limits)->Result<bool>{self.decode_record_direct_to(r,key,limits,&mut std::io::sink())}
 fn decode_record_direct_to(&self,_r:&Record,_key:Option<&RcloneCrypt>,_limits:Limits,_out:&mut dyn Write)->Result<bool>{Ok(false)}
  /// Stream the actual object's entirety into output, enforce complete EOF and
  /// propagate writer failures. Return actual byte count; no partial-read success.
  fn read_immutable(&self,r:&ObjectRef,out:&mut dyn Write)->Result<u64>;
  /// Optional internal immutable part capability: exactly the scoped local
  /// object, held against mutation/rename for a zero-spill verified replay.
  #[cfg(windows)]
  fn supports_held_immutable_read(&self)->bool{false}
  #[cfg(windows)]
  fn open_held_immutable_read(&self,_r:&ObjectRef)->Result<File>{anyhow::bail!("held immutable read unavailable")}
  /// Exact immutable manifest, enforcing limit before allocation.
  fn read_generation(&self,generation:u64,limit:usize)->Result<Vec<u8>>;
  fn publish_generation(&self,expected:u64,sealed:&[u8])->Result<()>;
 }
 fn leaf(n:&str)->Result<()>{ensure!(valid_path(n)&&!n.contains('/'),"invalid wire name");Ok(())}
 fn wire(name:&str,naming:PlainNaming)->String{if naming==PlainNaming::RcloneBinSuffix{format!("{name}.bin")}else{name.to_owned()}}
 fn private_tmp(dir:&Path)->Result<tempfile::NamedTempFile>{
  let m=fs::symlink_metadata(dir)?;ensure!(m.is_dir()&&!m.file_type().is_symlink(),"invalid private staging directory");
  #[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"staging reparse point");let path=std::path::absolute(dir)?.join(format!("wire-{}.tmp",uuid::Uuid::new_v4().simple()));let file=cloudsync_base::managed_local_security::create_owned_staging_file(&path)?;return Ok(tempfile::NamedTempFile::from_parts(file,tempfile::TempPath::try_from_path(path)?));}
  #[cfg(not(windows))]{Ok(tempfile::NamedTempFile::new_in(dir)?)}
 }
 struct DigestWrite<W>{out:W,hash:blake3::Hasher,total:u64,cap:u64,failed:bool}
 impl<W> DigestWrite<W>{fn new(out:W,cap:u64)->Self{Self{out,hash:blake3::Hasher::new(),total:0,cap,failed:false}}fn checked(&self)->Result<(u64,blake3::Hash)>{ensure!(!self.failed,"stored or decoded stream exceeded bound");Ok((self.total,self.hash.finalize()))}}
 impl<W:Write> Write for DigestWrite<W>{
  fn write(&mut self,b:&[u8])->std::io::Result<usize>{if self.total.checked_add(b.len() as u64).is_none_or(|n|n>self.cap){self.failed=true;return Err(std::io::Error::other("stream exceeds verified bound"));}let n=self.out.write(b)?;self.hash.update(&b[..n]);self.total+=n as u64;Ok(n)}
  fn flush(&mut self)->std::io::Result<()>{self.out.flush()}
 }
 fn validate_ref(r:&ObjectRef,cap:u64)->Result<()>{leaf(&r.wire_name)?;ensure!(r.size<=cap&&r.id.len()==64&&r.id.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()),"invalid immutable object reference");Ok(())}
 fn digest_path(path:&Path,cap:u64)->Result<(u64,blake3::Hash)>{let m=fs::symlink_metadata(path)?;ensure!(m.is_file()&&!m.file_type().is_symlink(),"invalid private staged file");#[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"staged object reparse point");}let mut w=DigestWrite::new(std::io::sink(),cap);std::io::copy(&mut File::open(path)?,&mut w)?;w.checked()}
 fn verify_file_ref(r:&ObjectRef,path:&Path,cap:u64)->Result<()>{validate_ref(r,cap)?;let(size,hash)=digest_path(path,cap)?;ensure!(size==r.size&&hash.to_hex().as_str()==r.id,"immutable staged object hash/size mismatch");Ok(())}
 fn stage_crypt<R:Read>(mut source:R,key:Option<&RcloneCrypt>,encrypted:bool,cap:u64,dir:&Path)->Result<(tempfile::NamedTempFile,u64,blake3::Hash)>{
  let mut stage=private_tmp(dir)?;let mut w=DigestWrite::new(stage.as_file_mut(),cap);
  if encrypted{key.context("missing content key")?.encrypt(source,&mut w)?;}else{std::io::copy(&mut source,&mut w)?;}
  let(size,hash)=w.checked()?;w.flush()?;drop(w);stage.as_file().sync_all()?;Ok((stage,size,hash))
 }
 /// Old explicit generic Read+Seek callers may already own one generated
 /// wire stage; range readers retain that exact owner instead of making
 /// a second complete set of files. Stable production uploads use replay.
 struct OwnedWireStage{file:Option<tempfile::NamedTempFile>}
 impl OwnedWireStage{
  fn new(mut file:tempfile::NamedTempFile)->std::sync::Arc<Self>{
   #[cfg(windows)] file.disable_cleanup(true);
   std::sync::Arc::new(Self{file:Some(file)})
  }
  fn file(&self)->&tempfile::NamedTempFile{self.file.as_ref().expect("owned wire stage")}
 }
 #[cfg(windows)] impl Drop for OwnedWireStage{fn drop(&mut self){if let Some(file)=self.file.take(){cloudsync_base::managed_local_security::close_owned_generated_temp(file);}}}
 #[derive(Clone)]
 enum WireBacking{
  Stage(std::sync::Arc<OwnedWireStage>),
  Stable(std::sync::Arc<cloudsync_base::upload_source::StableUploadSource>),
  Replay{plan:std::sync::Arc<PreparedRclonePairReplay>,source:std::sync::Arc<cloudsync_base::upload_source::StableUploadSource>},
  Metadata(std::sync::Arc<[u8]>),
 }
 impl WireBacking{
  fn verify_available(&self)->Result<()>{
   match self{Self::Stable(s)|Self::Replay{source:s,..}=>s.verify_unchanged()?,_=>{}}Ok(())
  }
  fn open_reader(&self)->Result<Box<dyn Read+Send>>{
   self.verify_available()?;
   match self{
    Self::Stage(s)=>{let f=File::open(s.file().path())?;#[cfg(windows)]{use cloudsync_base::managed_local_security as sec;ensure!(sec::full_file_identity_handle(&f)?==sec::full_file_identity_handle(s.file().as_file())?,"prepared stage reopened different generation");sec::locked_path_matches(&f,s.file().path())?;}Ok(Box::new(f))},
    Self::Stable(s)=>Ok(Box::new(s.open_reader()?)),
    Self::Replay{plan,..}=>plan.start(),
    Self::Metadata(b)=>Ok(Box::new(std::io::Cursor::new(b.clone()))),
   }
  }
 }
 pub struct PreparedStream{record:Record,data:WireBacking,sidecar:Option<WireBacking>,stable_source:Option<std::sync::Arc<cloudsync_base::upload_source::StableUploadSource>>}
 impl PreparedStream{
  pub fn record(&self)->&Record{&self.record}
  #[cfg(windows)]
  fn wire_backing(&self,role:crate::large_file_chunk_manifest_v2::WireRoleV2)->Result<(&ObjectRef,&WireBacking)>{
   use crate::large_file_chunk_manifest_v2::WireRoleV2;
   match role{WireRoleV2::Data=>Ok((&self.record.data,&self.data)),WireRoleV2::Sidecar=>Ok((self.record.sidecar.as_ref().context("missing sidecar ref")?,self.sidecar.as_ref().context("missing sidecar source")?))}
  }
  #[cfg(windows)]
  pub(crate) fn open_wire_source_v2<'a>(&self,role:crate::large_file_chunk_manifest_v2::WireRoleV2,source_root:&Path,store:&'a dyn StreamingObjectStore,ctx:&crate::large_file_chunk_manifest_v2::ManifestContextV2)->Result<PreparedWireSourceV2<'a>>{
   use cloudsync_base::managed_local_security as security;
   ensure!(self.record.binding==ctx.binding&&self.record.logical_path==ctx.logical_path&&store.permits(&ctx.binding,&ctx.logical_path),"V2 original prepared scope denied");
   let(reference,backing)=self.wire_backing(role)?;
   let(root,id)=if let WireBacking::Stage(s)=backing{
    let f=s.file();ensure!(f.path().parent()==Some(source_root),"V2 original stage outside exact private source");
    let root=crate::large_file_chunk_local::RootLease::open(source_root)?;
    security::managed_decoded_input_owner(f.as_file(),f.path())?;
    (Some(root),Some(security::full_file_identity_handle(f.as_file())?))
   }else{(None,None)};
   let mut held=PreparedWireSourceV2{reference:reference.clone(),backing:backing.clone(),root,id,reader:None,position:0,store,ctx:ctx.clone(),failed:std::cell::Cell::new(false)};
   held.rewind()?;Ok(held)
  }
  #[cfg(all(test,windows))]
  pub(crate) fn fixture_corrupt_first_wire_byte_v2(&self,role:crate::large_file_chunk_manifest_v2::WireRoleV2,source_root:&Path,store:&dyn StreamingObjectStore,ctx:&crate::large_file_chunk_manifest_v2::ManifestContextV2)->Result<()>{
   ensure!(self.record.binding==Binding::new("managed-local","synthetic-prepare","synthetic-root").map_err(|_|anyhow::anyhow!("synthetic binding"))?,"not the exact V2 synthetic source");
   let held=self.open_wire_source_v2(role,source_root,store,ctx)?;
   ensure!(held.reference.size>0,"synthetic source empty");
   let WireBacking::Stage(stage)=&held.backing else{anyhow::bail!("fixture requires owned explicit wire stage")};
   let mut f=fs::OpenOptions::new().write(true).open(stage.file().path())?;
   ensure!(cloudsync_base::managed_local_security::full_file_identity_handle(&f)?==*held.id.as_ref().context("fixture identity")?,"synthetic source changed");
   f.write_all(&[0xff])?;f.sync_all()?;held.check()
  }
  pub(crate) fn direct_raw_source(&self)->Option<&cloudsync_base::upload_source::StableUploadSource>{match &self.data{WireBacking::Stable(s)=>Some(s.as_ref()),_=>None}}
  #[doc(hidden)] pub fn verify_source(&self)->Result<()>{if let Some(s)=&self.stable_source{s.verify_unchanged()?;}Ok(())}
 }
 // Verify actual input bytes while encrypting directly into the one final
 // wire stage. No complete plaintext staging file is created for Raw+Crypt.
 struct PinnedRead<R>{source:R,hash:blake3::Hasher,total:u64,expected:ExpectedLogical}
 impl<R:Read> Read for PinnedRead<R>{
  fn read(&mut self,b:&mut[u8])->std::io::Result<usize>{if b.is_empty(){return Ok(0)}let limit=self.expected.len.saturating_sub(self.total).saturating_add(1);let cap=b.len().min(usize::try_from(limit).unwrap_or(usize::MAX));let n=self.source.read(&mut b[..cap])?;self.total=self.total.checked_add(n as u64).ok_or_else(||std::io::Error::other("source overflow"))?;if self.total>self.expected.len{return Err(std::io::Error::other("source exceeds expected size"))}self.hash.update(&b[..n]);Ok(n)}
 }
 /// Historical LegacySingle is still an explicit authenticated format, not
 /// extension sniffing. Decode the same old codec contract from one pinned
 /// reader, stream crypt authentication and cap logical output independently.
 #[doc(hidden)] pub fn verify_legacy_wire_reader_to<R:Read>(reader:R,r:&Record,key:Option<&RcloneCrypt>,limits:Limits,out:&mut dyn Write)->Result<()> {
  let expected=record_expected(r,limits.checked()?)?;
  let Layout::LegacySingle{mode}=r.layout else{anyhow::bail!("not a legacy single-object readback")};
  ensure!(r.naming==PlainNaming::LegacyOriginal&&r.sidecar.is_none()&&r.data.wire_name==r.logical_name,"legacy descriptor mismatch");
  validate_ref(&r.data,limits.max_stored)?;
  let wire_expected=ExpectedLogical{len:r.data.size,blake3:*blake3::Hash::from_hex(&r.data.id)?.as_bytes()};
  let mut wire=PinnedRead{source:reader,hash:blake3::Hasher::new(),total:0,expected:wire_expected};
  let mut logical=DigestWrite::new(out,expected.len);
  fn decode_legacy_plain(mode:StreamMode,input:&mut dyn Read,output:&mut dyn Write)->Result<()> {
   match mode{
    StreamMode::Raw=>{std::io::copy(&mut *input,output)?;},
    StreamMode::Zstd=>{let mut decoder=zstd::stream::read::Decoder::new(&mut *input)?;decoder.window_log_max(23)?;std::io::copy(&mut decoder,output)?;},
    StreamMode::Gzip=>{let transform=Transform::new(TransformConfig{encrypt:false,compress:CompressMode::Gzip,crypt_password:String::new(),crypt_password2:None,gzip_level:6})?;transform.decode_reader(&mut *input,output)?;},
   }
   // Old legacy staging authenticated the entire underlying object even if
   // a codec stopped at its valid end. Drain to authenticate remaining wire
   // blocks, not to add them to the logical output or create a new file.
   std::io::copy(input,&mut std::io::sink())?;Ok(())
  }
  if r.content_crypt{let mut plain=key.context("missing legacy content key")?.decrypt_stream(&mut wire)?;decode_legacy_plain(mode,&mut plain,&mut logical)?;ensure!(plain.read(&mut[0u8;1])?==0,"legacy decrypted EOF unavailable");}
  else{decode_legacy_plain(mode,&mut wire,&mut logical)?;}
  ensure!(wire.read(&mut[0u8;1])?==0&&wire.total==wire_expected.len&&wire.hash.finalize().as_bytes()==&wire_expected.blake3,"legacy immutable wire proof mismatch");
  let(n,h)=logical.checked()?;ensure!(n==expected.len&&h.as_bytes()==&expected.blake3,"legacy logical size or digest mismatch");logical.flush()?;Ok(())
 }
 #[doc(hidden)] pub fn verify_single_wire_reader_to<R:Read>(reader:R,r:&Record,key:Option<&RcloneCrypt>,limits:Limits,out:&mut dyn Write)->Result<()> {
  let expected=record_expected(r,limits.checked()?)?;ensure!(r.layout==Layout::CompatibleSingle&&r.sidecar.is_none()&&r.data.wire_name==wire(&r.logical_name,r.naming),"not a direct single-object readback");
  validate_ref(&r.data,limits.max_stored)?;
  let wire_expected=ExpectedLogical{len:r.data.size,blake3:*blake3::Hash::from_hex(&r.data.id)?.as_bytes()};
  let mut input=PinnedRead{source:reader,hash:blake3::Hasher::new(),total:0,expected:wire_expected};
  if r.content_crypt{
   let mut logical=DigestWrite::new(&mut *out,expected.len);
   let written=key.context("missing content crypt key")?.decrypt(&mut input,&mut logical)?;
   let(n,h)=logical.checked()?;ensure!(written==n&&n==expected.len&&h.as_bytes()==&expected.blake3,"direct logical readback mismatch");
  }else{
   ensure!(wire_expected.len==expected.len&&wire_expected.blake3==expected.blake3,"untransformed wire identity differs from logical identity");
   std::io::copy(&mut input,out)?;
  }
  ensure!(input.total==wire_expected.len&&input.hash.finalize().as_bytes()==&wire_expected.blake3,"direct immutable wire readback mismatch");Ok(())
 }
 #[doc(hidden)] pub fn verify_pair_wire_readers_to<R:Read,S:Read>(data:R,side:S,r:&Record,key:Option<&RcloneCrypt>,limits:Limits,out:&mut dyn Write)->Result<()>{
  let limits=limits.checked()?;let expected=record_expected(r,limits)?;
  let Layout::CompatiblePair{actual_mode}=r.layout else{anyhow::bail!("not a compatible pair")};
  let side_ref=r.sidecar.as_ref().context("missing compatible sidecar")?;
  let name=transform::rclone_compress_data_name(&r.logical_name,r.logical_size,actual_mode)?;
  ensure!(r.naming!=PlainNaming::LegacyOriginal&&r.data.wire_name==wire(&name,r.naming)&&side_ref.wire_name==wire(&format!("{}.json",r.logical_name),r.naming),"pair descriptor mismatch");
  validate_ref(&r.data,limits.max_stored)?;validate_ref(side_ref,MAX_SEALED_META)?;
  let side_expected=ExpectedLogical{len:side_ref.size,blake3:*blake3::Hash::from_hex(&side_ref.id)?.as_bytes()};
  let mut sealed_side=PinnedRead{source:side,hash:blake3::Hasher::new(),total:0,expected:side_expected};
  let mut side_bytes=DigestWrite::new(Vec::new(),limits.max_metadata as u64);
  if r.content_crypt{key.context("missing content key")?.decrypt(&mut sealed_side,&mut side_bytes)?;}
  else{std::io::copy(&mut sealed_side,&mut side_bytes)?;}
  side_bytes.checked()?;
  ensure!(sealed_side.total==side_expected.len&&sealed_side.hash.finalize().as_bytes()==&side_expected.blake3,"sidecar immutable readback differs");
  let meta:transform::RcloneObjectMetadata=serde_json::from_slice(&side_bytes.out)?;
  ensure!(meta.mode==actual_mode&&u64::try_from(meta.size).ok()==Some(r.logical_size),"sidecar disagrees with authenticated record");
  let wire_expected=ExpectedLogical{len:r.data.size,blake3:*blake3::Hash::from_hex(&r.data.id)?.as_bytes()};
  let mut wire_reader=PinnedRead{source:data,hash:blake3::Hasher::new(),total:0,expected:wire_expected};
  let decoded=if r.content_crypt{
    let inner_len=RcloneCrypt::plaintext_size(r.data.size)?;
    let dec=key.context("missing content key")?.decrypt_stream(&mut wire_reader)?;
    transform::decode_native_blake3_pair_streaming(&name,dec,inner_len,&side_bytes.out,expected,limits.sdk(),&mut *out)?
  }else{transform::decode_native_blake3_pair_streaming(&name,&mut wire_reader,r.data.size,&side_bytes.out,expected,limits.sdk(),&mut *out)?};
  ensure!(decoded==(expected.len,expected.blake3)&&wire_reader.total==wire_expected.len&&wire_reader.hash.finalize().as_bytes()==&wire_expected.blake3,"actual pair readback differs");
  Ok(())
 }
 #[doc(hidden)] pub fn prepare_stream_from_stable_source(binding:Binding,logical_path:&str,source:cloudsync_base::upload_source::StableUploadSource,expected:ExpectedLogical,requested:StreamMode,naming:PlainNaming,encrypted:bool,key:Option<&RcloneCrypt>,key_version:Option<u32>,policy_revision:u64,limits:Limits,dir:&Path,compression_level:u8)->Result<PreparedStream>{
  prepare_stream_from_shared_stable_source(binding,logical_path,std::sync::Arc::new(source),expected,requested,naming,encrypted,key,key_version,policy_revision,limits,dir,compression_level)
 }
 #[doc(hidden)] pub fn prepare_stream_from_shared_stable_source(binding:Binding,logical_path:&str,source:std::sync::Arc<cloudsync_base::upload_source::StableUploadSource>,expected:ExpectedLogical,requested:StreamMode,naming:PlainNaming,encrypted:bool,key:Option<&RcloneCrypt>,key_version:Option<u32>,policy_revision:u64,limits:Limits,_dir:&Path,compression_level:u8)->Result<PreparedStream>{
  let limits=limits.checked()?;source.verify_unchanged()?;ensure!(source.len()==expected.len&&expected.len<=limits.max_logical,"stable source size differs");
  ensure!(valid_path(logical_path)&&naming!=PlainNaming::LegacyOriginal,"invalid logical write path");
  let name=logical_path.rsplit('/').next().context("logical name")?;leaf(name)?;
  ensure!(if encrypted{key.is_some()&&key_version.is_some_and(|v|v>0)}else{key_version.is_none()&&naming==PlainNaming::RcloneNoSuffix},"invalid key or naming mode");
  let mode=match requested{StreamMode::Raw=>CompressModeV2::Off,StreamMode::Gzip=>CompressModeV2::Gzip,StreamMode::Zstd=>CompressModeV2::Zstd};
  ensure!(compression_level==0||transform::valid_compression_level(mode,compression_level.into()),"invalid compression level");
  let logical_digest=blake3::Hash::from_bytes(expected.blake3).to_hex().to_string();
  if requested==StreamMode::Raw&&!encrypted{
   ensure!(expected.len<=limits.max_stored,"stored size exceeds limit");
   let data=ObjectRef{wire_name:name.to_owned(),id:logical_digest.clone(),size:expected.len};
   let record=Record{version:1,binding,logical_path:logical_path.to_owned(),logical_name:name.to_owned(),policy_revision,logical_size:expected.len,logical_digest,layout:Layout::CompatibleSingle,naming,content_crypt:false,key_version:None,data,sidecar:None};
   return Ok(PreparedStream{record,data:WireBacking::Stable(source.clone()),sidecar:None,stable_source:Some(source)})
  }
  let open=source.clone();let fence=source.clone();
  let plan=transform::prepare_rclone_pair_replay_with_dialect(name,expected,mode,transform::WriteLevels::encoder(compression_level,mode),limits.sdk(),key.cloned().filter(|_|encrypted),RclonePairReplayDialect::ManagedCompatibility,
   move||Ok(open.open_reader()?),move||{fence.verify_unchanged()?;Ok(())})?;
  ensure!(plan.logical_len()==expected.len&&plan.logical_blake3().as_bytes()==&expected.blake3,"replay logical proof mismatch");
  let data=ObjectRef{wire_name:wire(if requested==StreamMode::Raw{name}else{plan.data_name()},naming),id:plan.data_blake3().to_hex().to_string(),size:plan.data_len()};
  validate_ref(&data,limits.max_stored)?;
  let(layout,sidecar,sidecar_ref)=if requested==StreamMode::Raw{(Layout::CompatibleSingle,None,None)}else{
   let bytes:std::sync::Arc<[u8]>=std::sync::Arc::from(plan.metadata());
   ensure!(bytes.len() as u64<=MAX_SEALED_META&&(!encrypted||bytes.len() as u64>=RcloneCrypt::encrypted_size(0)),"replay metadata bound");
   let r=ObjectRef{wire_name:wire(plan.metadata_name(),naming),id:plan.metadata_blake3().to_hex().to_string(),size:bytes.len() as u64};
   ensure!(blake3::hash(&bytes).to_hex().as_str()==r.id,"replay metadata proof mismatch");validate_ref(&r,MAX_SEALED_META)?;
   (Layout::CompatiblePair{actual_mode:plan.metadata_struct().mode},Some(WireBacking::Metadata(bytes)),Some(r))
  };
  source.verify_unchanged()?;
  let record=Record{version:1,binding,logical_path:logical_path.to_owned(),logical_name:name.to_owned(),policy_revision,logical_size:expected.len,logical_digest,layout,naming,content_crypt:encrypted,key_version,data,sidecar:sidecar_ref};
  Ok(PreparedStream{record,data:WireBacking::Replay{plan:std::sync::Arc::new(plan),source:source.clone()},sidecar,stable_source:Some(source)})
 }
 #[cfg(test)]
 pub(crate) fn fixture_prepared_wire_v2(p:&PreparedStream)->Result<Vec<(ObjectRef,Vec<u8>)>>{
  fn read(r:&ObjectRef,b:&WireBacking)->Result<(ObjectRef,Vec<u8>)>{
   ensure!(r.size<=512*1024,"V2 small encoding fixture bound");let mut bytes=Vec::new();
   b.open_reader()?.take(r.size+1).read_to_end(&mut bytes)?;
   ensure!(bytes.len() as u64==r.size&&blake3::hash(&bytes).to_hex().as_str()==r.id,"V2 encoding fixture mismatch");
   b.verify_available()?;Ok((r.clone(),bytes))
  }
  let mut out=vec![read(&p.record.data,&p.data)?];if let Some(r)=&p.record.sidecar{out.push(read(r,p.sidecar.as_ref().context("V2 fixture sidecar")?)?);}Ok(out)
 }
 #[cfg(windows)]
 pub(crate) struct PreparedWireSourceV2<'a>{reference:ObjectRef,backing:WireBacking,root:Option<crate::large_file_chunk_local::RootLease>,id:Option<String>,reader:Option<Box<dyn Read+Send>>,position:u64,store:&'a dyn StreamingObjectStore,ctx:crate::large_file_chunk_manifest_v2::ManifestContextV2,failed:std::cell::Cell<bool>}
 #[cfg(windows)] impl PreparedWireSourceV2<'_>{
  pub(crate) fn reference(&self)->&ObjectRef{&self.reference}
  pub(crate) fn position(&self)->u64{self.position}
  pub(crate) fn retire(&mut self){self.failed.set(true);drop(self.reader.take());}
  pub(crate) fn check(&self)->Result<()>{
   use cloudsync_base::managed_local_security as security;
   let checked=(||->Result<()>{ensure!(!self.failed.get()&&self.store.permits(&self.ctx.binding,&self.ctx.logical_path),"V2 original source unavailable or revoked");
    match &self.backing{
     WireBacking::Stable(s)|WireBacking::Replay{source:s,..}=>s.verify_identity_only()?,
     WireBacking::Stage(s)=>{let f=s.file();self.root.as_ref().context("prepared source root missing")?.verify()?;security::managed_decoded_input_owner(f.as_file(),f.path())?;
      ensure!(security::full_file_identity_handle(f.as_file())?==*self.id.as_ref().context("stage generation missing")?&&f.as_file().metadata()?.len()==self.reference.size,"V2 original prepared wire identity changed");
      security::locked_path_matches(f.as_file(),f.path())?;},
     WireBacking::Metadata(b)=>ensure!(b.len() as u64==self.reference.size,"metadata size changed"),
    }Ok(())
   })();if checked.is_err(){self.failed.set(true);}checked
  }
  pub(crate) fn verify_available(&self)->Result<()>{self.backing.verify_available()?;self.check()}
  pub(crate) fn rewind(&mut self)->Result<()>{self.verify_available()?;drop(self.reader.take());self.reader=Some(self.backing.open_reader()?);self.position=0;self.check()}
  pub(crate) fn move_to(&mut self,offset:u64)->Result<()>{
   ensure!(offset<=self.reference.size,"V2 member offset exceeds wire");
   if self.position>offset{self.rewind()?;}
   let mut buf=[0u8;65536];while self.position<offset{let n=usize::try_from((offset-self.position).min(buf.len() as u64))?;self.read_exact(&mut buf[..n])?;}self.check()
  }
 }
 // Release independent data reader before Arc owner cleanup tries exact owned-stage deletion.
 #[cfg(windows)] impl Drop for PreparedWireSourceV2<'_>{fn drop(&mut self){drop(self.reader.take());}}
 #[cfg(windows)] impl Read for PreparedWireSourceV2<'_>{
  fn read(&mut self,out:&mut[u8])->std::io::Result<usize>{
   if out.is_empty(){return Ok(0)}
   let result=(||->Result<usize>{self.check()?;let mut private=[0u8;65536];let take=out.len().min(private.len()).min(usize::try_from(self.reference.size.saturating_sub(self.position).saturating_add(1)).unwrap_or(usize::MAX));
    let n=self.reader.as_mut().context("prepared wire reader missing")?.read(&mut private[..take])?;
    self.position=self.position.checked_add(n as u64).context("V2 wire cursor overflow")?;
    ensure!(self.position<=self.reference.size&&(n!=0||self.position==self.reference.size),"V2 original wire extent changed");
    self.check()?;out[..n].copy_from_slice(&private[..n]);Ok(n)
   })();match result{Ok(n)=>Ok(n),Err(e)=>{self.retire();Err(std::io::Error::other(e))}}
  }
 }
 pub fn prepare_stream<R:Read+Seek>(binding:Binding,logical_path:&str,source:R,expected:ExpectedLogical,requested:StreamMode,naming:PlainNaming,encrypted:bool,key:Option<&RcloneCrypt>,key_version:Option<u32>,policy_revision:u64,limits:Limits,dir:&Path)->Result<PreparedStream>{
  prepare_stream_at_level(binding,logical_path,source,expected,requested,naming,encrypted,key,key_version,policy_revision,limits,dir,0)
 }
 pub(crate) fn prepare_stream_at_level<R:Read+Seek>(binding:Binding,logical_path:&str,mut source:R,expected:ExpectedLogical,requested:StreamMode,naming:PlainNaming,encrypted:bool,key:Option<&RcloneCrypt>,key_version:Option<u32>,policy_revision:u64,limits:Limits,dir:&Path,compression_level:u8)->Result<PreparedStream>{
  let limits=limits.checked()?;ensure!(valid_path(logical_path)&&naming!=PlainNaming::LegacyOriginal,"invalid path or legacy write mode");
  let name=logical_path.rsplit('/').next().context("logical file name")?;leaf(name)?;
  ensure!(if encrypted{key.is_some()&&key_version.is_some_and(|v|v>0)}else{key_version.is_none()&&naming==PlainNaming::RcloneNoSuffix},"invalid key or naming mode");
  let compression=match requested{StreamMode::Raw=>CompressModeV2::Off,StreamMode::Gzip=>CompressModeV2::Gzip,StreamMode::Zstd=>CompressModeV2::Zstd};
  ensure!(compression_level==0||transform::valid_compression_level(compression,compression_level.into()),"invalid compression level for {compression:?}");
  if requested==StreamMode::Raw&&encrypted{
   ensure!(expected.len<=limits.max_logical&&source.seek(std::io::SeekFrom::End(0))?==expected.len,"source size changed");source.seek(std::io::SeekFrom::Start(0))?;
   let mut input=PinnedRead{source,hash:blake3::Hasher::new(),total:0,expected};
   let mut stage=private_tmp(dir)?;let mut out=DigestWrite::new(stage.as_file_mut(),limits.max_stored);
   key.context("missing content key")?.encrypt(&mut input,&mut out)?;
   ensure!(input.total==expected.len&&input.hash.finalize().as_bytes()==&expected.blake3,"source size or strong digest changed");
   let(size,hash)=out.checked()?;out.flush()?;drop(out);stage.as_file().sync_all()?;
   let data=ObjectRef{wire_name:wire(name,naming),id:hash.to_hex().to_string(),size};
   let record=Record{version:1,binding,logical_path:logical_path.to_owned(),logical_name:name.to_owned(),policy_revision,logical_size:expected.len,logical_digest:blake3::Hash::from_bytes(expected.blake3).to_hex().to_string(),layout:Layout::CompatibleSingle,naming,content_crypt:true,key_version,data,sidecar:None};
   #[cfg(windows)] stage.disable_cleanup(true); return Ok(PreparedStream{record,data:WireBacking::Stage(OwnedWireStage::new(stage)),sidecar:None,stable_source:None})
  }
  let level=transform::WriteLevels::encoder(compression_level,compression);
  let pair=if encrypted{
   transform::encode_rclone_pair_crypt_to_private_stage_v2_with_factory(name,source,expected,compression,level,
    limits.sdk(),dir,key.context("missing content crypt key")?,private_tmp)?
  }else{transform::encode_rclone_pair_to_private_stage_v2_with_factory(name,source,expected,compression,level,limits.sdk(),dir,private_tmp)?};
  let data_name=if requested==StreamMode::Raw{wire(name,naming)}else{wire(&pair.data_name,naming)};
  let data=ObjectRef{wire_name:data_name,id:blake3::Hash::from_bytes(pair.data_blake3).to_hex().to_string(),size:pair.data_len};
  validate_ref(&data,limits.max_stored)?;
  let (layout,sidecar,sidecar_ref)=if requested==StreamMode::Raw{(Layout::CompatibleSingle,None,None)}else{
   ensure!(pair.metadata.len()<=limits.max_metadata,"sidecar exceeds metadata limit");
   let(stage,size,hash)=stage_crypt(&pair.metadata[..],key,encrypted,MAX_SEALED_META,dir)?;
   let meta_name=wire(&pair.metadata_name,naming);leaf(&meta_name)?;
   let reference=ObjectRef{wire_name:meta_name,id:hash.to_hex().to_string(),size};
   (Layout::CompatiblePair{actual_mode:pair.metadata_struct.mode},Some(stage),Some(reference))
  };
  let record=Record{version:1,binding,logical_path:logical_path.to_owned(),logical_name:name.to_owned(),policy_revision,logical_size:expected.len,logical_digest:blake3::Hash::from_bytes(expected.blake3).to_hex().to_string(),layout,naming,content_crypt:encrypted,key_version,data,sidecar:sidecar_ref};
  let mut pair=pair;let mut sidecar=sidecar;
  #[cfg(windows)]{pair.disarm_data_cleanup();if let Some(side)=sidecar.as_mut(){side.disable_cleanup(true);}}
  Ok(PreparedStream{record,data:WireBacking::Stage(OwnedWireStage::new(pair.into_owned_data_temp())),sidecar:sidecar.map(|s|WireBacking::Stage(OwnedWireStage::new(s))),stable_source:None})
 }
 fn fetch(store:&impl StreamingObjectStore,r:&ObjectRef,cap:u64,dir:&Path)->Result<tempfile::NamedTempFile>{
  validate_ref(r,cap)?;let mut stage=private_tmp(dir)?;let mut w=DigestWrite::new(stage.as_file_mut(),r.size);
  let count=store.read_immutable(r,&mut w)?;let(size,hash)=w.checked()?;ensure!(count==size&&size==r.size&&hash.to_hex().as_str()==r.id,"stored data stream integrity failure");
  w.flush()?;drop(w);stage.as_file().sync_all()?;Ok(stage)
 }
 pub struct VerifiedObject{stage:tempfile::NamedTempFile,expected:ExpectedLogical}
 impl VerifiedObject{
  pub fn path(&self)->&Path{self.stage.path()}
  pub fn len(&self)->u64{self.expected.len}pub fn is_empty(&self)->bool{self.expected.len==0}pub fn digest(&self)->[u8;32]{self.expected.blake3}
   #[doc(hidden)] pub fn into_temp_path(self)->tempfile::TempPath{self.stage.into_temp_path()}
 }
 fn verify_plain(stage:tempfile::NamedTempFile,expected:ExpectedLogical)->Result<VerifiedObject>{let(n,h)=digest_path(stage.path(),expected.len)?;ensure!(n==expected.len&&h.as_bytes()==&expected.blake3,"logical size or authenticated strong digest mismatch");Ok(VerifiedObject{stage,expected})}
 fn record_expected(r:&Record,limits:Limits)->Result<ExpectedLogical>{
  ensure!(r.version==1&&r.logical_size<=limits.max_logical&&valid_path(&r.logical_path)&&r.logical_path.rsplit('/').next()==Some(r.logical_name.as_str()),"unsupported or invalid logical record");
  leaf(&r.logical_name)?;ensure!(r.content_crypt||r.naming!=PlainNaming::RcloneBinSuffix,"inconsistent naming");
  ensure!(cloudsync_base::logical_object::recorded_content_key_version_valid(r),"invalid content key version");
  let hash=blake3::Hash::from_hex(&r.logical_digest).context("invalid logical digest")?;Ok(ExpectedLogical{len:r.logical_size,blake3:*hash.as_bytes()})
 }
 fn decode_record_preflight(store:&impl StreamingObjectStore,r:&Record,key:Option<&RcloneCrypt>,limits:Limits)->Result<ExpectedLogical>{
  let expected=record_expected(r,limits)?;
  ensure!(store.permits(&r.binding,&r.logical_path),"logical scope not authorized");ensure!(!r.content_crypt||key.is_some(),"missing content key");
  // Validate explicit layout before requesting data; no extension sniff/fallback.
  match r.layout{
   Layout::LegacySingle{..}=>ensure!(r.naming==PlainNaming::LegacyOriginal&&r.sidecar.is_none()&&r.data.wire_name==r.logical_name,"legacy descriptor mismatch"),
   Layout::CompatibleSingle=>ensure!(r.naming!=PlainNaming::LegacyOriginal&&r.sidecar.is_none()&&r.data.wire_name==wire(&r.logical_name,r.naming),"single descriptor mismatch"),
   Layout::CompatiblePair{actual_mode}=>{let s=r.sidecar.as_ref().context("missing explicit sidecar")?;ensure!(r.naming!=PlainNaming::LegacyOriginal&&s.wire_name==wire(&format!("{}.json",r.logical_name),r.naming)&&r.data.wire_name==wire(&transform::rclone_compress_data_name(&r.logical_name,r.logical_size,actual_mode)?,r.naming),"pair descriptor mismatch");validate_ref(s,MAX_SEALED_META)?;}
  }
   Ok(expected)
 }
 #[doc(hidden)] pub fn decode_record_to_owned_output(store:&impl StreamingObjectStore,r:&Record,key:Option<&RcloneCrypt>,limits:Limits,out:&mut dyn Write)->Result<ExpectedLogical>{
   let limits=limits.checked()?;
   let expected=decode_record_preflight(store,r,key,limits)?;
   ensure!(store.decode_record_direct_to(r,key,limits,out)?,"direct decode unavailable; no full-file intermediate fallback");
   Ok(expected)
 }
 pub(crate) fn decode_record(store:&impl StreamingObjectStore,r:&Record,key:Option<&RcloneCrypt>,limits:Limits,dir:&Path)->Result<VerifiedObject>{
   let limits=limits.checked()?;
   let expected=decode_record_preflight(store,r,key,limits)?;
   let mut direct=private_tmp(dir)?;
  if store.decode_record_direct_to(r,key,limits,direct.as_file_mut())?{
   direct.as_file().sync_all()?;
   return verify_plain(direct,expected);
  }
  drop(direct);
  // Generic fallback: fetch wire once, then stream-verify + unseal/decompress
  // directly into the single final VerifiedObject without intermediate
  // unseal_stage or sidecar temp files or discarded digests.
  let stored=fetch(store,&r.data,limits.max_stored,dir)?;
  match r.layout{
   Layout::CompatibleSingle if !r.content_crypt=>{
    ensure!(r.data.size==expected.len&&r.data.id==r.logical_digest,"untransformed wire identity differs from logical identity");
    Ok(VerifiedObject{stage:stored,expected})
   }
   Layout::CompatibleSingle=>{
    let mut out=private_tmp(dir)?;
    verify_single_wire_reader_to(File::open(stored.path())?,r,key,limits,out.as_file_mut())?;
    drop(stored);
    out.as_file().sync_all()?;
    Ok(VerifiedObject{stage:out,expected})
   }
   Layout::LegacySingle{mode:StreamMode::Raw} if !r.content_crypt=>{
    ensure!(r.data.size==expected.len&&r.data.id==r.logical_digest,"legacy untransformed wire identity differs from logical identity");
    Ok(VerifiedObject{stage:stored,expected})
   }
   Layout::LegacySingle{..}=>{
    let mut out=private_tmp(dir)?;
    verify_legacy_wire_reader_to(File::open(stored.path())?,r,key,limits,out.as_file_mut())?;
    drop(stored);
    out.as_file().sync_all()?;
    Ok(VerifiedObject{stage:out,expected})
   }
   Layout::CompatiblePair{..}=>{
    let reference=r.sidecar.as_ref().context("missing explicit sidecar")?;
    validate_ref(reference,MAX_SEALED_META)?;
    let mut side_wire=DigestWrite::new(Vec::new(),reference.size);
    let side_count=store.read_immutable(reference,&mut side_wire)?;
    let(side_len,side_hash)=side_wire.checked()?;
    ensure!(side_count==side_len&&side_len==reference.size&&side_hash.to_hex().as_str()==reference.id,"stored sidecar stream integrity failure");
    let mut out=private_tmp(dir)?;
    verify_pair_wire_readers_to(File::open(stored.path())?,std::io::Cursor::new(&side_wire.out),r,key,limits,out.as_file_mut())?;
    drop(stored);
    out.as_file().sync_all()?;
    Ok(VerifiedObject{stage:out,expected})
   }
  }
 }
 fn load_manifest(store:&impl StreamingObjectStore,generation:u64,mk:&impl ManifestCodec)->Result<Manifest>{ensure!(generation>0&&mk.authenticated(),"missing authenticated manifest or generation");let sealed=store.read_generation(generation,MAX_MANIFEST)?;ensure!(sealed.len()<=MAX_MANIFEST,"manifest exceeds bound");let m=mk.open(&sealed,generation)?;ensure!(m.generation==generation,"generation mismatch");Ok(m)}
 pub fn publish_stream(store:&impl StreamingObjectStore,prepared:&PreparedStream,expected_generation:u64,key:Option<&RcloneCrypt>,mk:&impl ManifestCodec,limits:Limits,dir:&Path)->Result<Manifest>{
  let limits=limits.checked()?;let r=&prepared.record;
  ensure!(store.conditional_publication()&&mk.authenticated(),"backend lacks proven conditional publication or manifest authentication");
  ensure!(store.permits(&r.binding,&r.logical_path),"logical scope not authorized");ensure!(!r.content_crypt||key.is_some(),"missing content key");record_expected(r,limits)?;
  if expected_generation>0{let old=load_manifest(store,expected_generation,mk)?;ensure!(old.record.binding==r.binding&&old.record.logical_path==r.logical_path,"prior generation belongs to another file");}
  prepared.verify_source()?;
  fn publish_backing(store:&impl StreamingObjectStore,r:&ObjectRef,b:&WireBacking,cap:u64)->Result<()>{
   validate_ref(r,cap)?;
   match b{
    WireBacking::Stable(source)=>store.create_immutable_stable(r,source)?,
    WireBacking::Stage(stage)=>{let f=stage.file();verify_file_ref(r,f.path(),cap)?;store.create_immutable_prepared(r,f.path(),f.as_file())?;},
    WireBacking::Replay{..}|WireBacking::Metadata(_)=>{let mut reader=b.open_reader()?;store.create_immutable_reader(r,&mut *reader)?;let mut end=[0u8;1];ensure!(reader.read(&mut end)?==0,"final immutable writer did not consume exact wire");b.verify_available()?;},
   }Ok(())
  }
  publish_backing(store,&r.data,&prepared.data,limits.max_stored)?;
  if let Some(s)=&r.sidecar{publish_backing(store,s,prepared.sidecar.as_ref().context("missing prepared sidecar")?,MAX_SEALED_META)?;}
  // Complete actual immutable readback and logical strong integrity before the
  // only namespace commit. The verified stage remains private, then is dropped.
  if !store.verify_published_record_direct(r,key,limits)?{ensure!(!matches!(&prepared.data,WireBacking::Replay{..}|WireBacking::Stable(_)),"active streaming publication lacks direct readback");let verified=decode_record(store,r,key,limits,dir)?;drop(verified);}
  prepared.verify_source()?;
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

#[cfg(test)]
mod legacy_direct_proof_tests {
 use super::*;use std::io::Cursor;
fn old_reader(mode:StreamMode,body:&[u8],key:Option<&RcloneCrypt>,cap:u64)->Result<(u64,blake3::Hash)>{let mut plain=Vec::new();let src=if let Some(k)=key{k.decrypt(Cursor::new(body),&mut plain)?;&plain[..]}else{body};let mut out=DigestWrite::new(std::io::sink(),cap);match mode{StreamMode::Raw=>{std::io::copy(&mut Cursor::new(src),&mut out)?;},StreamMode::Zstd=>{let mut dec=zstd::stream::read::Decoder::new(Cursor::new(src))?;dec.window_log_max(23)?;std::io::copy(&mut dec,&mut out)?;},StreamMode::Gzip=>{Transform::new(TransformConfig{encrypt:false,compress:CompressMode::Gzip,crypt_password:String::new(),crypt_password2:None,gzip_level:6})?.decode_reader(Cursor::new(src),&mut out)?;}}out.checked()}
#[test] fn legacy_single_streaming_actual_old_read_equivalence_and_negative_proofs()->Result<()> {
 let source:Vec<u8>=(0..(1024*1024+17)).map(|i|((i*19)^(i>>7)^(i>>15)) as u8).collect();let len=source.len() as u64;let hash=blake3::hash(&source);let key=RcloneCrypt::new("synthetic legacy fixture",Some("fixture salt"))?;let wrong=RcloneCrypt::new("synthetic wrong key",Some("fixture salt"))?;let limits=Limits{max_logical:len,max_stored:len+1024*1024,max_metadata:256*1024};let mut positive=0;let mut negative=0;
 for (mode,framed) in [(StreamMode::Raw,false),(StreamMode::Gzip,false),(StreamMode::Gzip,true),(StreamMode::Zstd,false)]{
  let mut encoded=Vec::new();match mode{StreamMode::Raw=>encoded.extend_from_slice(&source),StreamMode::Gzip if framed=>{Transform::new(TransformConfig{encrypt:false,compress:CompressMode::Gzip,crypt_password:String::new(),crypt_password2:None,gzip_level:6})?.encode_reader(Cursor::new(&source),&mut encoded)?;},StreamMode::Gzip=>{transform::gzip_compress(Cursor::new(&source),&mut encoded,6)?;},StreamMode::Zstd=>{let mut enc=zstd::stream::write::Encoder::new(&mut encoded,3)?;enc.write_all(&source)?;enc.finish()?;}};
  for crypt in [false,true]{let mut body=Vec::new();let k=crypt.then_some(&key);if let Some(k)=k{k.encrypt(Cursor::new(&encoded),&mut body)?;}else{body.extend_from_slice(&encoded)}
   let rec=Record{version:1,binding:Binding::new("test","fixture-instance","fixture-root").unwrap(),policy_revision:1,logical_path:"fixture.bin".into(),logical_name:"fixture.bin".into(),logical_size:len,logical_digest:hash.to_hex().to_string(),layout:Layout::LegacySingle{mode},naming:PlainNaming::LegacyOriginal,content_crypt:crypt,key_version:None,data:ObjectRef{wire_name:"fixture.bin".into(),id:blake3::hash(&body).to_hex().to_string(),size:body.len() as u64},sidecar:None};
   let old=old_reader(mode,&body,k,len)?;let mut out=DigestWrite::new(std::io::sink(),len);verify_legacy_wire_reader_to(Cursor::new(&body),&rec,k,limits,&mut out)?;ensure!(out.checked()?==old&&old==(len,hash),"legacy old/new mismatch");positive+=1;
   let mut bad=rec.clone();bad.data.id="0".repeat(64);ensure!(verify_legacy_wire_reader_to(Cursor::new(&body),&bad,k,limits,&mut std::io::sink()).is_err(),"wire hash accepted");negative+=1;
   let mut bad=rec.clone();bad.logical_digest="0".repeat(64);ensure!(verify_legacy_wire_reader_to(Cursor::new(&body),&bad,k,limits,&mut std::io::sink()).is_err(),"logical hash accepted");negative+=1;
   ensure!(verify_legacy_wire_reader_to(Cursor::new(&body[..body.len()-1]),&rec,k,limits,&mut std::io::sink()).is_err(),"short wire accepted");negative+=1;
   let extra=Cursor::new(&body).chain(Cursor::new([0x55]));ensure!(verify_legacy_wire_reader_to(extra,&rec,k,limits,&mut std::io::sink()).is_err(),"extra wire accepted");negative+=1;
   if crypt{ensure!(verify_legacy_wire_reader_to(Cursor::new(&body),&rec,Some(&wrong),limits,&mut std::io::sink()).is_err(),"wrong key accepted");negative+=1;}
   println!("LEGACY_EQ mode={:?} framed={} crypt={} logical={} wire={} b3={}",mode,framed,crypt,len,body.len(),hash);
  }
 }
 println!("LEGACY_ORACLE_PASS positive={} negative={} disk_temporary=0",positive,negative);Ok(())
}

struct FallbackFixtureStore {
 root: std::path::PathBuf,
 binding: Binding,
 direct_enabled: bool,
 reads: std::sync::atomic::AtomicUsize,
}
impl FallbackFixtureStore {
 fn object_path(&self, id: &str) -> std::path::PathBuf { self.root.join(id) }
}
impl StreamingObjectStore for FallbackFixtureStore {
 fn permits(&self, binding: &Binding, _logical_path: &str) -> bool { binding == &self.binding }
 fn conditional_publication(&self) -> bool { true }
 fn create_immutable_file(&self, r: &ObjectRef, source: &Path) -> Result<()> {
  fs::copy(source, self.object_path(&r.id))?;
  Ok(())
 }
 fn decode_record_direct_to(&self, r: &Record, key: Option<&RcloneCrypt>, limits: Limits, out: &mut dyn Write) -> Result<bool> {
  if !self.direct_enabled { return Ok(false); }
  self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
  let f = File::open(self.object_path(&r.data.id))?;
  match r.layout {
   Layout::CompatibleSingle => verify_single_wire_reader_to(f, r, key, limits, out)?,
   Layout::LegacySingle { .. } => verify_legacy_wire_reader_to(f, r, key, limits, out)?,
   Layout::CompatiblePair { .. } => {
    let s = File::open(self.object_path(&r.sidecar.as_ref().context("sidecar")?.id))?;
    verify_pair_wire_readers_to(f, s, r, key, limits, out)?;
   }
  }
  Ok(true)
 }
 fn read_immutable(&self, r: &ObjectRef, out: &mut dyn Write) -> Result<u64> {
  self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
  let mut f = File::open(self.object_path(&r.id))?;
  Ok(std::io::copy(&mut f, out)?)
 }
 fn read_generation(&self, _generation: u64, _limit: usize) -> Result<Vec<u8>> { Ok(Vec::new()) }
 fn publish_generation(&self, _expected: u64, _sealed: &[u8]) -> Result<()> { Ok(()) }
}

fn dir_file_count_and_bytes(dir: &Path) -> Result<(usize, u64)> {
 let mut count = 0usize;
 let mut bytes = 0u64;
 for entry in fs::read_dir(dir)? {
  let meta = entry?.metadata()?;
  if meta.is_file() { count += 1; bytes += meta.len(); }
 }
 Ok((count, bytes))
}

#[test]
fn decode_record_fallback_eliminates_intermediate_unseal_and_sidecar_spools() -> Result<()> {
 let tmp = tempfile::tempdir()?;
 let repo = tmp.path().join("repo");
 let prep_dir = tmp.path().join("prep");
 let stage_dir = tmp.path().join("stage");
 fs::create_dir_all(&repo)?;
 fs::create_dir_all(&prep_dir)?;
 fs::create_dir_all(&stage_dir)?;
 let binding = Binding::new("test", "out24-decode", "root").map_err(|_| anyhow::anyhow!("binding"))?;
 let key = RcloneCrypt::new("out24-synthetic-key", Some("out24-salt"))?;
 let plain = b"CloudSync OUT-24 streaming decode no intermediate unseal spool\n".repeat(4096);
 let plain_len = plain.len() as u64;
 let plain_hash = *blake3::hash(&plain).as_bytes();
 let expected = ExpectedLogical { len: plain_len, blake3: plain_hash };
 let limits = Limits { max_logical: plain_len + 1024, max_stored: plain_len + 1024 * 1024, max_metadata: 256 * 1024 };

 let store = FallbackFixtureStore { root: repo.clone(), binding: binding.clone(), direct_enabled: false, reads: std::sync::atomic::AtomicUsize::new(0) };

 for (mode, crypt) in [
  (StreamMode::Raw, false),
  (StreamMode::Raw, true),
  (StreamMode::Zstd, false),
  (StreamMode::Zstd, true),
  (StreamMode::Gzip, true),
 ] {
  let naming = if crypt { PlainNaming::RcloneBinSuffix } else { PlainNaming::RcloneNoSuffix };
  let prepared = prepare_stream(
   binding.clone(), "docs/sample.bin", Cursor::new(&plain), expected,
   mode, naming, crypt, crypt.then_some(&key), crypt.then_some(1), 1, limits, &prep_dir,
  )?;
  // Persist prepared immutable objects into the fixture store
  let mut data_bytes = Vec::new();
  prepared.data.open_reader()?.read_to_end(&mut data_bytes)?;
  fs::write(store.object_path(&prepared.record.data.id), &data_bytes)?;
  if let (Some(side_ref), Some(side_back)) = (&prepared.record.sidecar, &prepared.sidecar) {
   let mut side_bytes = Vec::new();
   side_back.open_reader()?.read_to_end(&mut side_bytes)?;
   fs::write(store.object_path(&side_ref.id), &side_bytes)?;
  }
  let verified = decode_record(&store, &prepared.record, crypt.then_some(&key), limits, &stage_dir)?;
  // Only the single final VerifiedObject temp file remains in stage_dir (0 intermediate/sidecar files!)
  let (live_files, live_bytes) = dir_file_count_and_bytes(&stage_dir)?;
  assert_eq!(live_files, 1, "mode={mode:?} crypt={crypt}: expected exactly 1 live output file in stage_dir");
  assert_eq!(live_bytes, plain_len);
  assert_eq!(fs::read(verified.path())?, plain);
  drop(verified);
  assert_eq!(dir_file_count_and_bytes(&stage_dir)?, (0, 0));
 }
 Ok(())
}

#[test]
#[ignore = "512 MiB OUT-24 production-scale census test; run explicitly with --ignored"]
fn streaming_object_decode_512m_census_zero_intermediate_copies_and_exact_digests() -> Result<()> {
 const SIZE_512M: u64 = 512 * 1024 * 1024;
 let tmp = tempfile::tempdir()?;
 let repo = tmp.path().join("repo");
 let stage_dir = tmp.path().join("stage");
 fs::create_dir_all(&repo)?;
 fs::create_dir_all(&stage_dir)?;

 // Deterministic 512 MiB payload written once directly to raw immutable object + encrypted immutable object.
 let raw_path = repo.join("raw-pending");
 let enc_path = repo.join("enc-pending");
 let key = RcloneCrypt::new("out24-512m-synthetic-key", Some("out24-512m-salt"))?;
 let mut raw_hasher = blake3::Hasher::new();
 {
  let mut raw_f = File::create(&raw_path)?;
  let mut chunk = vec![0u8; 4 * 1024 * 1024];
  let mut written = 0u64;
  while written < SIZE_512M {
   let block_idx = (written / (4 * 1024 * 1024)) as u32;
   for (i, w) in chunk.chunks_exact_mut(4).enumerate() {
    w.copy_from_slice(&(block_idx.wrapping_mul(0x9E37_79B9) ^ (i as u32)).to_le_bytes());
   }
   raw_f.write_all(&chunk)?;
   raw_hasher.update(&chunk);
   written += chunk.len() as u64;
  }
  raw_f.sync_all()?;
 }
 let logical_hash = raw_hasher.finalize();
 let logical_hex = logical_hash.to_hex().to_string();
 let raw_id_path = repo.join(&logical_hex);
 fs::rename(&raw_path, &raw_id_path)?;

 // Encrypt directly from raw_id_path -> enc_path in one pass
 let (enc_size, enc_hex) = {
  let mut enc_f = File::create(&enc_path)?;
  let mut w = DigestWrite::new(&mut enc_f, SIZE_512M + 1024 * 1024);
  key.encrypt(File::open(&raw_id_path)?, &mut w)?;
  let (sz, h) = w.checked()?;
  w.flush()?;
  enc_f.sync_all()?;
  (sz, h.to_hex().to_string())
 };
 fs::rename(&enc_path, repo.join(&enc_hex))?;

 let binding = Binding::new("test", "out24-512m", "root").map_err(|_| anyhow::anyhow!("binding"))?;
 let limits = Limits { max_logical: SIZE_512M, max_stored: SIZE_512M + 1024 * 1024, max_metadata: 256 * 1024 };

 // Case 1: Unencrypted CompatibleSingle fallback -> 1 file total in stage_dir (0 extra copy, 1 read_immutable)
 let raw_rec = Record {
  version: 1, binding: binding.clone(), logical_path: "big512.bin".into(), logical_name: "big512.bin".into(),
  policy_revision: 1, logical_size: SIZE_512M, logical_digest: logical_hex.clone(),
  layout: Layout::CompatibleSingle, naming: PlainNaming::RcloneNoSuffix, content_crypt: false, key_version: None,
  data: ObjectRef { wire_name: "big512.bin".into(), id: logical_hex.clone(), size: SIZE_512M }, sidecar: None,
 };
 let fallback_store = FallbackFixtureStore { root: repo.clone(), binding: binding.clone(), direct_enabled: false, reads: std::sync::atomic::AtomicUsize::new(0) };
 let v_raw = decode_record(&fallback_store, &raw_rec, None, limits, &stage_dir)?;
 assert_eq!(dir_file_count_and_bytes(&stage_dir)?, (1, SIZE_512M));
 assert_eq!(fallback_store.reads.load(std::sync::atomic::Ordering::SeqCst), 1);
 assert_eq!(v_raw.len(), SIZE_512M);
 assert_eq!(v_raw.digest(), *logical_hash.as_bytes());
 println!("OUT24_512M_RAW_FALLBACK live_files=1 live_bytes={} reads=1 blake3={}", SIZE_512M, logical_hex);
 drop(v_raw);
 assert_eq!(dir_file_count_and_bytes(&stage_dir)?, (0, 0));

 // Case 2: Encrypted CompatibleSingle fallback -> 0 intermediate unseal_stage files, 1 final live file = 512 MiB
 let enc_rec = Record {
  version: 1, binding: binding.clone(), logical_path: "big512.bin".into(), logical_name: "big512.bin".into(),
  policy_revision: 1, logical_size: SIZE_512M, logical_digest: logical_hex.clone(),
  layout: Layout::CompatibleSingle, naming: PlainNaming::RcloneBinSuffix, content_crypt: true, key_version: Some(1),
  data: ObjectRef { wire_name: "big512.bin.bin".into(), id: enc_hex.clone(), size: enc_size }, sidecar: None,
 };
 let v_enc = decode_record(&fallback_store, &enc_rec, Some(&key), limits, &stage_dir)?;
 assert_eq!(dir_file_count_and_bytes(&stage_dir)?, (1, SIZE_512M));
 assert_eq!(fallback_store.reads.load(std::sync::atomic::Ordering::SeqCst), 2);
 assert_eq!(v_enc.len(), SIZE_512M);
 assert_eq!(v_enc.digest(), *logical_hash.as_bytes());
 println!("OUT24_512M_CRYPT_FALLBACK live_files=1 live_bytes={} wire_bytes={} reads=1 blake3={}", SIZE_512M, enc_size, logical_hex);
 drop(v_enc);
 assert_eq!(dir_file_count_and_bytes(&stage_dir)?, (0, 0));

 // Case 3: Encrypted CompatibleSingle direct path -> 0 fetched wire file, 1 final live file = 512 MiB
 let direct_store = FallbackFixtureStore { root: repo, binding, direct_enabled: true, reads: std::sync::atomic::AtomicUsize::new(0) };
 let v_dir = decode_record(&direct_store, &enc_rec, Some(&key), limits, &stage_dir)?;
 assert_eq!(dir_file_count_and_bytes(&stage_dir)?, (1, SIZE_512M));
 assert_eq!(direct_store.reads.load(std::sync::atomic::Ordering::SeqCst), 1);
 assert_eq!(v_dir.len(), SIZE_512M);
 assert_eq!(v_dir.digest(), *logical_hash.as_bytes());
 println!("OUT24_512M_CRYPT_DIRECT live_files=1 live_bytes={} wire_bytes={} reads=1 blake3={}", SIZE_512M, enc_size, logical_hex);
 drop(v_dir);
 assert_eq!(dir_file_count_and_bytes(&stage_dir)?, (0, 0));
 Ok(())
}
}
