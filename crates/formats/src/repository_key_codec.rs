 //! Independent candidate: shared user master input, distinct standard scrypt/secretbox
 //! keys for all CloudSync internal objects. No secret storage or real backend wiring.
 use anyhow::{ensure,Context,Result};
 use serde::{Serialize,Deserialize};
 use std::io::Write;
 use wps365_sdk::transform::RcloneCrypt;
 use cloudsync_base::{allow_roots::Binding,logical_object};
 use crate::immutable_pack::{self,Domain,Identity,PackClass,RecordCodec};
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
 fn reference_manifest_context(binding:&str,generation:u64)->Result<Vec<u8>>{
  ensure!(generation>0,"invalid reference generation");
  Ok(serde_json::to_vec(&("data-pack-reference-v2",binding,generation))?)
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
  fn seal_reference_manifest(&self,m:&immutable_pack::reference_lifecycle::ReferenceManifest)->Result<Vec<u8>>{
   m.validate()?;ensure!(m.manifest().binding_id==self.pack_binding&&m.catalog().references().iter().all(|r|self.valid_identity(&r.member.identity))&&m.manifest().packs.values().all(|p|self.valid_class(&p.class)),"wrong reference manifest scope");
   seal(&self.pack_manifest,&reference_manifest_context(&self.pack_binding,m.manifest().generation)?,&serde_json::to_vec(m)?,MAX_PACK_MANIFEST)
  }
  fn open_reference_manifest(&self,b:&[u8],g:u64)->Result<immutable_pack::reference_lifecycle::ReferenceManifest>{
   let raw=open(&self.pack_manifest,&reference_manifest_context(&self.pack_binding,g)?,b,MAX_PACK_MANIFEST)?;
   let m=immutable_pack::reference_lifecycle::ReferenceManifest::from_authenticated_bytes(&raw,&self.pack_binding,g)?;
   ensure!(m.catalog().references().iter().all(|r|self.valid_identity(&r.member.identity))&&m.manifest().packs.values().all(|p|self.valid_class(&p.class)),"wrong reference manifest key/domain");Ok(m)
  }
 }
 impl logical_object::ManifestCodec for KeySuite{
  fn authenticated(&self)->bool{true}
  fn seal(&self,m:&logical_object::Manifest)->Result<Vec<u8>>{ensure!(m.generation>0&&m.record.binding==self.binding&&(!m.record.content_crypt||m.record.key_version==Some(self.version)),"wrong logical manifest binding/version");seal(&self.logical_manifest,&serde_json::to_vec(&(&self.binding,m.generation))?,&serde_json::to_vec(m)?,MAX_LOGICAL_MANIFEST)}
  fn open(&self,b:&[u8],g:u64)->Result<logical_object::Manifest>{ensure!(g>0,"invalid generation");let decoded=open(&self.logical_manifest,&serde_json::to_vec(&(&self.binding,g))?,b,MAX_LOGICAL_MANIFEST)?;let m:logical_object::Manifest=serde_json::from_slice(&decoded)?;ensure!(m.generation==g&&m.record.binding==self.binding&&(!m.record.content_crypt||m.record.key_version==Some(self.version)),"wrong logical manifest binding/version");Ok(m)}
 }


 // Private marker2 Data-only operation key suite. The six-purpose public
 // KeySuite and every existing domain/wire format stay unchanged. The caller
 // derives this only after exact profile/catalog admission; the master is
 // never retained or cached, and RcloneCrypt keeps its existing zeroized
 // derivation buffer. Clear-data profiles do not derive a record key.
 pub struct DataPackKeySuite{
  version:u32,pack_binding:String,data:Option<RcloneCrypt>,index:RcloneCrypt,manifest:RcloneCrypt,
 }
 impl DataPackKeySuite{
  pub fn new(master:&str,params:&PublicParameters,binding:&Binding,encrypted:bool)->Result<Self>{
   ensure!(!master.is_empty()&&master.len()<=1024&&params.scheme==1&&params.key_version>0&&params.salt!=[0;32],"invalid Data pack key parameters");
   let bind=pack_binding(binding)?;let key=|d|derive(master,params,&bind,d);
   let data=if encrypted{Some(key("record/data")?)}else{None};let index=key("footer/data")?;let manifest=key("manifest/pack")?;
   Ok(Self{version:params.key_version,pack_binding:bind,data,index,manifest})
  }
  fn valid_identity(&self,i:&Identity)->bool{i.domain==Domain::Data&&i.binding_id==self.pack_binding&&if i.encrypted{i.key_version==Some(self.version)&&self.data.is_some()}else{i.key_version.is_none()}}
  fn valid_class(&self,c:&PackClass)->bool{c.domain==Domain::Data&&c.binding_id==self.pack_binding&&if c.encrypted{c.key_version==Some(self.version)&&self.data.is_some()}else{c.key_version.is_none()}}
  fn valid_manifest(&self,m:&immutable_pack::Manifest)->bool{m.generation>0&&m.binding_id==self.pack_binding&&m.entries.values().all(|e|self.valid_identity(&e.identity))&&m.packs.values().all(|p|p.domain==Domain::Data&&self.valid_class(&p.class))&&m.tombstones.keys().all(|k|k.starts_with("data:"))}
 }
 impl RecordCodec for DataPackKeySuite{
  fn authenticated(&self,d:Domain,v:u32)->bool{d==Domain::Data&&v==self.version&&self.data.is_some()}
  fn seal(&self,i:&Identity,b:&[u8])->Result<Vec<u8>>{ensure!(self.valid_identity(i)&&b.len()<=MAX_RECORD,"wrong Data record scope/extent");if !i.encrypted{return Ok(b.to_vec())}seal(self.data.as_ref().context("Data record key unavailable")?,&serde_json::to_vec(i)?,b,MAX_RECORD)}
  fn open(&self,i:&Identity,b:&[u8])->Result<Vec<u8>>{ensure!(self.valid_identity(i),"wrong Data record scope");if !i.encrypted{ensure!(b.len()<=MAX_RECORD,"Data record extent");return Ok(b.to_vec())}open(self.data.as_ref().context("Data record key unavailable")?,&serde_json::to_vec(i)?,b,MAX_RECORD)}
  fn authenticated_index(&self,c:&PackClass)->bool{self.valid_class(c)}
  fn seal_footer(&self,c:&PackClass,b:&[u8])->Result<Vec<u8>>{ensure!(self.valid_class(c),"wrong Data footer class");seal(&self.index,&serde_json::to_vec(c)?,b,MAX_FOOTER)}
  fn open_footer(&self,c:&PackClass,b:&[u8])->Result<Vec<u8>>{ensure!(self.valid_class(c),"wrong Data footer class");open(&self.index,&serde_json::to_vec(c)?,b,MAX_FOOTER)}
  fn authenticated_manifest(&self)->bool{true}
  fn seal_manifest(&self,m:&immutable_pack::Manifest)->Result<Vec<u8>>{ensure!(self.valid_manifest(m),"wrong Data manifest scope");seal(&self.manifest,&serde_json::to_vec(&(&self.pack_binding,m.generation))?,&serde_json::to_vec(m)?,MAX_PACK_MANIFEST)}
  fn open_manifest(&self,b:&[u8],g:u64)->Result<immutable_pack::Manifest>{ensure!(g>0,"invalid Data generation");let decoded=open(&self.manifest,&serde_json::to_vec(&(&self.pack_binding,g))?,b,MAX_PACK_MANIFEST)?;let m:immutable_pack::Manifest=serde_json::from_slice(&decoded)?;ensure!(m.generation==g&&self.valid_manifest(&m),"wrong Data manifest scope");Ok(m)}
  fn seal_reference_manifest(&self,m:&immutable_pack::reference_lifecycle::ReferenceManifest)->Result<Vec<u8>>{
   m.validate()?;ensure!(self.valid_manifest(m.manifest())&&m.catalog().references().iter().all(|r|self.valid_identity(&r.member.identity)),"wrong Data reference manifest scope");
   seal(&self.manifest,&reference_manifest_context(&self.pack_binding,m.manifest().generation)?,&serde_json::to_vec(m)?,MAX_PACK_MANIFEST)
  }
  fn open_reference_manifest(&self,b:&[u8],g:u64)->Result<immutable_pack::reference_lifecycle::ReferenceManifest>{
   let raw=open(&self.manifest,&reference_manifest_context(&self.pack_binding,g)?,b,MAX_PACK_MANIFEST)?;
   let m=immutable_pack::reference_lifecycle::ReferenceManifest::from_authenticated_bytes(&raw,&self.pack_binding,g)?;
   ensure!(self.valid_manifest(m.manifest())&&m.catalog().references().iter().all(|r|self.valid_identity(&r.member.identity)),"wrong Data reference manifest key/domain");Ok(m)
  }
 }
 #[cfg(test)]
 #[test]
 fn data_pack_operation_keys_keep_legacy_wire_and_refuse_preview_domain()->Result<()>{
  use crate::immutable_pack::{Format,Placement,Entry,PackInfo,Manifest};use std::collections::BTreeMap;
  let binding=Binding::new("local","data-only-key-fixture","owned").map_err(|_|anyhow::anyhow!("fixture binding"))?;let p=PublicParameters{scheme:1,salt:[43;32],key_version:1};let master="synthetic Data-only wire";let t=std::time::Instant::now();let old=KeySuite::new(master,&p,&binding)?;let old_ms=t.elapsed().as_millis();let t=std::time::Instant::now();let data=DataPackKeySuite::new(master,&p,&binding,true)?;let data_ms=t.elapsed().as_millis();let h=|s:&str|blake3::hash(s.as_bytes()).to_hex().to_string();let b=pack_binding(&binding)?;
  let i=Identity{logical_id:h("id"),source_version:h("version"),logical_revision:1,binding_id:b.clone(),directory_id:h("dir"),policy_revision:1,domain:Domain::Data,format:Format::Raw,encrypted:true,key_version:Some(1),plain_len:4,plain_digest:h("data")};
  assert_eq!(RecordCodec::open(&data,&i,&RecordCodec::seal(&old,&i,b"data")?)?,b"data");assert_eq!(RecordCodec::open(&old,&i,&RecordCodec::seal(&data,&i,b"data")?)?,b"data");
  let c=PackClass{domain:Domain::Data,binding_id:b.clone(),parent_id:h("parent"),directory_id:Some(h("dir")),policy_revision:1,key_version:Some(1),encrypted:true,temperature:1};
  assert_eq!(data.open_footer(&c,&old.seal_footer(&c,b"footer")?)?,b"footer");assert_eq!(old.open_footer(&c,&data.seal_footer(&c,b"footer")?)?,b"footer");
  let pack=PackInfo{domain:Domain::Data,class:c.clone(),id:h("pack"),len:32,payload_len:16};let entry=Entry{identity:i.clone(),placement:Placement{parent_id:h("parent"),temperature:1},pack_id:pack.id.clone(),offset:0,stored_len:4,stored_digest:h("wire")};
  let m=Manifest{generation:1,binding_id:b.clone(),entries:BTreeMap::from([(format!("data:{}",i.logical_id),entry)]),packs:BTreeMap::from([(pack.id.clone(),pack)]),tombstones:BTreeMap::new()};
  assert_eq!(data.open_manifest(&old.seal_manifest(&m)?,1)?,m);assert_eq!(old.open_manifest(&data.seal_manifest(&m)?,1)?,m);
  // V2 root+generation authentication is intentionally distinct. Contains
  // one live member and a separately retained historical record in the same
  // existing physical pack (disjoint stored ranges); no payload copy.
  use crate::immutable_pack::reference_lifecycle::{MemberReference,ReferenceClass,PackReferenceCatalog,ReferenceManifest};
  let live=m.entries.values().next().unwrap().clone();let mut history=live.clone();
  history.identity.logical_revision=1;history.identity.source_version=h("old-version");history.offset=4;
  let mut next=m.clone();next.generation=2;next.entries.values_mut().next().unwrap().identity.logical_revision=2;
  let catalog=PackReferenceCatalog::from_complete_observation(b.clone(),2,2,vec![
    MemberReference{relative:"file".into(),member:next.entries.values().next().unwrap().clone(),class:ReferenceClass::Live},
    MemberReference{relative:"file".into(),member:history,class:ReferenceClass::History}],std::collections::BTreeSet::from([i.logical_id.clone()]),&next.packs,true)?;
  let envelope=ReferenceManifest::new(next,catalog)?;
  let sealed=data.seal_reference_manifest(&envelope)?;
  assert_eq!(old.open_reference_manifest(&sealed,2)?,envelope);
  assert!(old.open_manifest(&sealed,2).is_err());
  assert!(old.open_reference_manifest(&sealed,1).is_err());
  assert!(old.open_reference_manifest(&data.seal_manifest(&m)?,1).is_err());
  let mut damaged=sealed.clone();let last=damaged.len()-1;damaged[last]^=1;
  assert!(data.open_reference_manifest(&damaged,2).is_err());
  let mut preview=i.clone();preview.domain=Domain::Preview;assert!(!data.authenticated(Domain::Preview,1));assert!(RecordCodec::seal(&data,&preview,b"data").is_err());assert!(RecordCodec::open(&data,&preview,&RecordCodec::seal(&old,&preview,b"data")?).is_err());
  let mut pc=c.clone();pc.domain=Domain::Preview;assert!(data.open_footer(&pc,&old.seal_footer(&pc,b"footer")?).is_err());
  let mut bad=m.clone();bad.tombstones.insert(format!("preview:{}",h("other")),immutable_pack::Tombstone{logical_revision:1,source_version:h("other version")});assert!(data.open_manifest(&old.seal_manifest(&bad)?,1).is_err());
  let t=std::time::Instant::now();let clear=DataPackKeySuite::new(master,&p,&binding,false)?;let clear_ms=t.elapsed().as_millis();println!("DATA_PACK_KDF_TIMING full6_ms={old_ms} encrypted3_ms={data_ms} clear2_ms={clear_ms}");assert!(clear.data.is_none()&&!clear.authenticated(Domain::Data,1));assert!(clear.open_manifest(&old.seal_manifest(&m)?,1).is_err());let mut raw=i;raw.encrypted=false;raw.key_version=None;assert_eq!(RecordCodec::seal(&clear,&raw,b"data")?,b"data");Ok(())
 }
