 //! Independent candidate: shared user master input, distinct standard scrypt/secretbox
 //! keys for all CloudSync internal objects. No secret storage or real backend wiring.
 use anyhow::{ensure,Context,Result};
 use serde::{Serialize,Deserialize};
 use std::io::Write;
 use wps365_sdk::transform::RcloneCrypt;
 use crate::{allow_roots::Binding, immutable_pack::{self,Domain,Identity,PackClass,RecordCodec},logical_object};
 const MIB:usize=1024*1024;
 const MAX_CONTEXT:usize=16*1024;
 const MAX_RECORD:usize=9*MIB;
 const MAX_FOOTER:usize=MIB;
 const MAX_PACK_MANIFEST:usize=16*MIB;
 const MAX_LOGICAL_MANIFEST:usize=48*1024;
 #[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
 #[serde(deny_unknown_fields)]
 pub struct PublicParameters{pub scheme:u32,pub salt:[u8;32],pub key_version:u32}
 impl PublicParameters{
  pub fn generate(key_version:u32)->Result<Self>{ensure!(key_version>0,"invalid key version");let mut salt=[0u8;32];getrandom::fill(&mut salt).map_err(|e|anyhow::anyhow!("random repository salt unavailable: {e}"))?;ensure!(salt!=[0;32],"random salt invalid");Ok(Self{scheme:1,salt,key_version})}
 }
 pub fn pack_binding(b:&Binding)->Result<String>{Ok(blake3::hash(&serde_json::to_vec(b)?).to_hex().to_string())}
 fn derive(master:&str,p:&PublicParameters,bind:&str,domain:&str)->Result<RcloneCrypt>{
  // Existing rclone/scrypt implementation derives each key independently.
  // This is a CloudSync internal format, not a claim of rclone naming compatibility.
  let salt=blake3::Hash::from_bytes(p.salt).to_hex();
  let encoded=format!("CloudSync/internal-kdf/v{}/salt/{salt}/repository/{bind}/key/{}/purpose/{domain}",p.scheme,p.key_version);
  RcloneCrypt::new(master,Some(&encoded))
 }
 pub struct KeySuite{
  version:u32,binding:Binding,pack_binding:String,
  data:RcloneCrypt,preview:RcloneCrypt,data_index:RcloneCrypt,
  preview_index:RcloneCrypt,pack_manifest:RcloneCrypt,logical_manifest:RcloneCrypt,
 }
 impl KeySuite{
  pub fn new(master:&str,params:&PublicParameters,binding:&Binding)->Result<Self>{
   ensure!(!master.is_empty()&&master.len()<=1024,"shared master key required");
   ensure!(params.scheme==1&&params.key_version>0&&params.salt!=[0;32],"invalid repository key parameters");
   let bind=pack_binding(binding)?;
   let key=|d|derive(master,params,&bind,d);
   // Key availability does not enable encryption: policy chooses record mode; old encrypted data remains readable.
   let data=key("record/data")?;
   let preview=key("record/preview")?;let data_index=key("footer/data")?;let preview_index=key("footer/preview")?;
   let pack_manifest=key("manifest/pack")?;let logical_manifest=key("manifest/logical")?;
   Ok(Self{version:params.key_version,binding:binding.clone(),pack_binding:bind,data,preview,data_index,preview_index,pack_manifest,logical_manifest})
  }
  fn record_key(&self,d:Domain)->Option<&RcloneCrypt>{match d{Domain::Data=>Some(&self.data),Domain::Preview=>Some(&self.preview)}}
  fn index_key(&self,d:Domain)->&RcloneCrypt{match d{Domain::Data=>&self.data_index,Domain::Preview=>&self.preview_index}}
  fn valid_identity(&self,i:&Identity)->bool{i.binding_id==self.pack_binding&&if i.encrypted{i.key_version==Some(self.version)&&self.record_key(i.domain).is_some()}else{i.domain==Domain::Data&&i.key_version.is_none()}}
  fn valid_class(&self,c:&PackClass)->bool{c.binding_id==self.pack_binding&&if c.encrypted{c.key_version==Some(self.version)&&self.record_key(c.domain).is_some()}else{c.domain==Domain::Data&&c.key_version.is_none()}}
 }
 struct Bounded{out:Vec<u8>,max:usize}
 impl Write for Bounded{
  fn write(&mut self,b:&[u8])->std::io::Result<usize>{if self.out.len().checked_add(b.len()).is_none_or(|n|n>self.max){return Err(std::io::Error::other("decrypted object exceeds bound"))}self.out.extend_from_slice(b);Ok(b.len())}
  fn flush(&mut self)->std::io::Result<()>{Ok(())}
 }
 fn seal(key:&RcloneCrypt,context:&[u8],plain:&[u8],max:usize)->Result<Vec<u8>>{
  ensure!(context.len()<=MAX_CONTEXT&&plain.len()<=max,"context or clear object exceeds bound");
  let mut c=b"CSKEYV1\0".to_vec();c.extend((context.len() as u32).to_le_bytes());c.extend(context);c.extend(plain);
  let mut out=Vec::new();key.encrypt(&c[..],&mut out)?;Ok(out)
 }
 fn open(key:&RcloneCrypt,context:&[u8],wire:&[u8],max:usize)->Result<Vec<u8>>{
  ensure!(context.len()<=MAX_CONTEXT&&wire.len()<=max+MAX_CONTEXT+65536,"context or stored object exceeds bound");
  let mut clear=Bounded{out:vec![],max:max+MAX_CONTEXT+12};key.decrypt(wire,&mut clear)?;
  ensure!(clear.out.len()>=12&&&clear.out[..8]==b"CSKEYV1\0","wrong authenticated envelope");
  let n=u32::from_le_bytes(clear.out[8..12].try_into()?) as usize;
  let end=12usize.checked_add(n).context("context overflow")?;
  ensure!(n<=MAX_CONTEXT&&end<=clear.out.len()&&&clear.out[12..end]==context&&clear.out.len()-end<=max,"wrong authenticated object context");
  Ok(clear.out.split_off(end))
 }
 impl RecordCodec for KeySuite{
  fn authenticated(&self,d:Domain,v:u32)->bool{v==self.version&&self.record_key(d).is_some()}
  fn seal(&self,i:&Identity,b:&[u8])->Result<Vec<u8>>{ensure!(self.valid_identity(i),"wrong repository, key version or mode");ensure!(b.len()<=MAX_RECORD,"record exceeds bound");if !i.encrypted{return Ok(b.to_vec())}seal(self.record_key(i.domain).context("record key unavailable")?,&serde_json::to_vec(i)?,b,MAX_RECORD)}
  fn open(&self,i:&Identity,b:&[u8])->Result<Vec<u8>>{ensure!(self.valid_identity(i),"wrong repository, key version or mode");if !i.encrypted{ensure!(b.len()<=MAX_RECORD,"record exceeds bound");return Ok(b.to_vec())}open(self.record_key(i.domain).context("record key unavailable")?,&serde_json::to_vec(i)?,b,MAX_RECORD)}
  fn authenticated_index(&self,c:&PackClass)->bool{self.valid_class(c)}
  fn seal_footer(&self,c:&PackClass,b:&[u8])->Result<Vec<u8>>{ensure!(self.valid_class(c),"wrong footer class");seal(self.index_key(c.domain),&serde_json::to_vec(c)?,b,MAX_FOOTER)}
  fn open_footer(&self,c:&PackClass,b:&[u8])->Result<Vec<u8>>{ensure!(self.valid_class(c),"wrong footer class");open(self.index_key(c.domain),&serde_json::to_vec(c)?,b,MAX_FOOTER)}
  fn authenticated_manifest(&self)->bool{true}
  fn seal_manifest(&self,m:&immutable_pack::Manifest)->Result<Vec<u8>>{ensure!(m.binding_id==self.pack_binding&&m.generation>0,"wrong manifest binding");seal(&self.pack_manifest,&serde_json::to_vec(&(&self.pack_binding,m.generation))?,&serde_json::to_vec(m)?,MAX_PACK_MANIFEST)}
  fn open_manifest(&self,b:&[u8],g:u64)->Result<immutable_pack::Manifest>{ensure!(g>0,"invalid generation");let decoded=open(&self.pack_manifest,&serde_json::to_vec(&(&self.pack_binding,g))?,b,MAX_PACK_MANIFEST)?;let m:immutable_pack::Manifest=serde_json::from_slice(&decoded)?;ensure!(m.generation==g&&m.binding_id==self.pack_binding,"wrong manifest binding");Ok(m)}
 }
 impl logical_object::ManifestCodec for KeySuite{
  fn authenticated(&self)->bool{true}
  fn seal(&self,m:&logical_object::Manifest)->Result<Vec<u8>>{ensure!(m.generation>0&&m.record.binding==self.binding&&(!m.record.content_crypt||m.record.key_version==Some(self.version)),"wrong logical manifest binding/version");seal(&self.logical_manifest,&serde_json::to_vec(&(&self.binding,m.generation))?,&serde_json::to_vec(m)?,MAX_LOGICAL_MANIFEST)}
  fn open(&self,b:&[u8],g:u64)->Result<logical_object::Manifest>{ensure!(g>0,"invalid generation");let decoded=open(&self.logical_manifest,&serde_json::to_vec(&(&self.binding,g))?,b,MAX_LOGICAL_MANIFEST)?;let m:logical_object::Manifest=serde_json::from_slice(&decoded)?;ensure!(m.generation==g&&m.record.binding==self.binding&&(!m.record.content_crypt||m.record.key_version==Some(self.version)),"wrong logical manifest binding/version");Ok(m)}
 }
