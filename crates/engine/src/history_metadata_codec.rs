//! Independent encrypted authenticated Direct history intent and restore contract.
//! This module is not connected to existing profiles or user secrets.
use anyhow::{ensure,Context,Result};
use serde::{Serialize,Deserialize};
use std::{fs,io::{self,Write},path::Path};
use wps365_sdk::transform::RcloneCrypt;
use cloudsync_base::{model,ordinary_file::{Identity,valid_digest}};
const MAX_METADATA:usize=32*1024;
const MAX_WIRE:usize=MAX_METADATA+65536;
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binding{pub owner:String,pub destination:String,pub scope:String,pub key_version:u32,pub salt:[u8;32]}
impl Binding{
 fn valid(&self)->bool{valid_digest(&self.owner)&&valid_digest(&self.destination)&&valid_digest(&self.scope)&&self.key_version>0&&self.salt!=[0;32]}
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WireIdentity{pub hash:String,pub size:u64}
impl WireIdentity{
 fn exact(&self)->Identity{Identity{size:self.size,digest:self.hash.clone()}}
 fn valid(&self)->bool{valid_digest(&self.hash)}
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Intent{pub binding:Binding,pub operation:String,pub target:String,pub archive:String,pub old:WireIdentity,pub new:WireIdentity}
fn valid_operation(id:&str)->bool{id.len()==32&&id.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
impl Intent{
 fn valid(&self)->bool{
   self.binding.valid()&&valid_operation(&self.operation)&&self.target.strip_prefix("files/").is_some_and(model::valid_path)&&
   self.archive==format!(".cloudsync-direct/history/{}.bin",self.operation)&&self.old.valid()&&self.new.valid()&&self.old!=self.new
 }
}
struct Bound{bytes:zeroize::Zeroizing<Vec<u8>>}
impl Write for Bound{
 fn write(&mut self,b:&[u8])->io::Result<usize>{if self.bytes.len().checked_add(b.len()).is_none_or(|n|n>MAX_METADATA){return Err(io::Error::other("history metadata exceeds bound"))}self.bytes.extend_from_slice(b);Ok(b.len())}
 fn flush(&mut self)->io::Result<()>{Ok(())}
}
pub(crate) struct Codec{binding:Binding,crypt:RcloneCrypt}
impl Codec{
 pub(crate) fn new(shared_key:&str,binding:Binding)->Result<Self>{
   ensure!(!shared_key.is_empty()&&shared_key.len()<=1024&&binding.valid(),"invalid history key binding");
   // Existing standard scrypt + secretbox from the SDK; separate purpose and
   // repository scope, never reuses file-content, pack, or preview keys.
   let salt=blake3::Hash::from_bytes(binding.salt).to_hex();
   let context=format!("CloudSync/direct-history/v1/{}/{}/{}/{}/{salt}/purpose/authenticated-encrypted-intent",binding.owner,binding.destination,binding.scope,binding.key_version);
   let crypt=RcloneCrypt::new(shared_key,Some(&context))?;
   Ok(Self{binding,crypt})
 }
 pub(crate) fn seal(&self,intent:&Intent)->Result<Vec<u8>>{
   ensure!(intent.binding==self.binding&&intent.valid(),"invalid history intent binding");
   let data=zeroize::Zeroizing::new(serde_json::to_vec(intent)?);ensure!(data.len()+8<=MAX_METADATA,"history metadata exceeds limit");
   let mut plain=zeroize::Zeroizing::new(b"CSHIST1\0".to_vec());plain.extend_from_slice(&data);
   let mut wire=Vec::new();self.crypt.encrypt(&plain[..],&mut wire)?;ensure!(wire.len()<=MAX_WIRE,"history wire exceeds limit");Ok(wire)
 }
 pub(crate) fn open(&self,wire:&[u8],operation:&str,authorized_target:&str)->Result<Intent>{
   ensure!(wire.len()<=MAX_WIRE&&valid_operation(operation)&&authorized_target.strip_prefix("files/").is_some_and(model::valid_path),"invalid requested history identity");
   let mut plain=Bound{bytes:zeroize::Zeroizing::new(Vec::new())};self.crypt.decrypt(wire,&mut plain)?;
   let clear=plain.bytes;
   ensure!(clear.len()>=8&&&clear[..8]==b"CSHIST1\0","wrong history envelope");
   let intent:Intent=serde_json::from_slice(&clear[8..])?;
   ensure!(intent.valid()&&intent.binding==self.binding&&intent.operation==operation&&intent.target==authorized_target,"history scope or operation denied");
   Ok(intent)
 }
}
pub(crate) trait Backend{
 fn read_metadata(&self,operation:&str)->Result<Option<Vec<u8>>>;
 fn read_staged_metadata(&self,_operation:&str)->Result<Option<Vec<u8>>>{Ok(None)}
 // Must actually create only if absent, never overwrite on a weak provider.
 fn create_metadata(&self,operation:&str,wire:&[u8])->Result<()>;
 fn copy_archive(&self,path:&str,expected:&Identity,out:&mut impl Write)->Result<Identity>;
}
pub(crate) fn record_intent(codec:&Codec,backend:&impl Backend,intent:&Intent)->Result<()>{
    if let Some(existing)=backend.read_metadata(&intent.operation)?{
       ensure!(codec.open(&existing,&intent.operation,&intent.target)?==*intent,"existing history intent differs");return Ok(())
    }
    let wire=if let Some(staged)=backend.read_staged_metadata(&intent.operation)?{
       ensure!(codec.open(&staged,&intent.operation,&intent.target)?==*intent,"staged history intent differs; preserve conflict");
       staged
    }else{codec.seal(intent)?};
    let sent=backend.create_metadata(&intent.operation,&wire);
    if let Some(actual)=backend.read_metadata(&intent.operation)?{
       ensure!(codec.open(&actual,&intent.operation,&intent.target)?==*intent,"stored history intent mismatch");return Ok(())
    }
    sent?;anyhow::bail!("history intent pending; no blind overwrite")
}
/// Destination is an independently authorized empty restore directory, not
/// the original sync root. No current source file is overwritten.
pub(crate) fn restore(codec:&Codec,backend:&impl Backend,operation:&str,authorized_target:&str,output_root:&Path,name:&str,max_bytes:u64)->Result<Identity>{
    ensure!(model::valid_path(name)&&!name.contains('/'),"invalid restoration filename");
    let root_meta=fs::symlink_metadata(output_root)?;
    ensure!(root_meta.is_dir()&&!root_meta.file_type().is_symlink(),"invalid restore output directory");
    #[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(root_meta.file_attributes()&0x400==0,"reparse restore root")}
    let root=output_root.canonicalize()?;let root_id=model::file_key(&root,&fs::metadata(&root)?);ensure!(!root_id.is_empty(),"restore root identity unavailable");let destination=root.join(name);ensure!(fs::symlink_metadata(&destination).is_err_and(|e|e.kind()==io::ErrorKind::NotFound),"restore destination already exists or uncertain");
    let wire=backend.read_metadata(operation)?.context("history intent unavailable")?;
    let intent=codec.open(&wire,operation,authorized_target)?;
    let expected=intent.old.exact();ensure!(expected.size<=max_bytes,"history exceeds restore budget");
    let mut temp=tempfile::NamedTempFile::new_in(&root)?;
    ensure!(backend.copy_archive(&intent.archive,&expected,&mut temp)?==expected,"history archive mismatch");
    temp.flush()?;temp.as_file().sync_all()?;
    ensure!(backend.read_metadata(operation)?.as_ref()==Some(&wire)&&root.canonicalize()?==root&&model::file_key(&root,&fs::metadata(&root)?)==root_id,"history metadata or output binding changed");
    temp.persist_noclobber(&destination).map_err(|e|e.error)?;
    model::sync_dir(&root)?;
    Ok(expected)
}
#[cfg(test)]mod tests{
 use super::*;
 use std::{path::PathBuf,io::Read};
 struct Files{root:PathBuf,fail_stage:std::cell::Cell<bool>}
 impl Files{
    fn read_bounded(&self,id:&str,suffix:&str)->Result<Option<Vec<u8>>>{
      ensure!(valid_operation(id),"bad op");let p=self.root.join(format!("{id}.{suffix}"));
      match fs::symlink_metadata(&p){Ok(m)=>{ensure!(m.is_file()&&!m.file_type().is_symlink()&&m.len()<=MAX_WIRE as u64,"bad meta length");let file=fs::File::open(p)?;let mut data=Vec::new();file.take(MAX_WIRE as u64+1).read_to_end(&mut data)?;ensure!(data.len()<=MAX_WIRE,"metadata grew beyond bound");Ok(Some(data))},Err(e)if e.kind()==io::ErrorKind::NotFound=>Ok(None),Err(e)=>Err(e.into())}
    }
 }
 impl Backend for Files{
    fn read_metadata(&self,id:&str)->Result<Option<Vec<u8>>>{self.read_bounded(id,"meta")}
    fn read_staged_metadata(&self,id:&str)->Result<Option<Vec<u8>>>{self.read_bounded(id,"pending")}
    fn create_metadata(&self,id:&str,wire:&[u8])->Result<()>{
      ensure!(valid_operation(id)&&wire.len()<=MAX_WIRE,"invalid metadata");let pending=self.root.join(format!("{id}.pending"));
      if let Some(existing)=self.read_staged_metadata(id)?{ensure!(existing==wire,"existing pending bytes differ");}
      else{let mut stage=tempfile::NamedTempFile::new_in(&self.root)?;stage.write_all(wire)?;stage.as_file().sync_all()?;stage.persist_noclobber(&pending).map_err(|e|e.error)?;}
      if self.fail_stage.get(){anyhow::bail!("fixture failure after durable intent stage")}
      crate::moves::rename_no_replace(&pending,&self.root.join(format!("{id}.meta")))?;
      model::sync_dir(&self.root)?;Ok(())
    }
    fn copy_archive(&self,path:&str,expected:&Identity,out:&mut impl Write)->Result<Identity>{
      let name=path.strip_prefix(".cloudsync-direct/history/").context("not history")?;
      let id=name.strip_suffix(".bin").context("wrong extension")?;ensure!(valid_operation(id),"bad id");
      cloudsync_base::ordinary_file::copy_checked(&mut fs::File::open(self.root.join(name))?,out,expected.size)
    }
 }
 #[test]fn independent_keys_intent_archive_physical_recovery_and_rejections(){
    let t=tempfile::tempdir().unwrap();let remote=t.path().join("remote");let restored=t.path().join("restore");fs::create_dir(&remote).unwrap();fs::create_dir(&restored).unwrap();
    let backend=Files{root:remote,fail_stage:std::cell::Cell::new(true)};let mut salt=[0u8;32];getrandom::fill(&mut salt).unwrap();
    let binding=Binding{owner:model::digest(b"synthetic owner"),destination:model::digest(b"synthetic storage"),scope:model::digest(b"synthetic scope"),key_version:1,salt};
    let master=format!("fixture-{}",uuid::Uuid::new_v4().simple());let left=Codec::new(&master,binding.clone()).unwrap();let right=Codec::new(&master,binding.clone()).unwrap();
    let old=vec![7;1024*1024+17];let new=vec![8;1024*1024+23];let operation=uuid::Uuid::new_v4().simple().to_string();
    let intent=Intent{binding:binding.clone(),operation:operation.clone(),target:"files/private-name.txt".into(),archive:format!(".cloudsync-direct/history/{operation}.bin"),old:WireIdentity{hash:model::digest(&old),size:old.len() as u64},new:WireIdentity{hash:model::digest(&new),size:new.len() as u64}};
    assert!(record_intent(&left,&backend,&intent).is_err());assert!(backend.read_metadata(&operation).unwrap().is_none());
    let pending=backend.read_staged_metadata(&operation).unwrap().unwrap();backend.fail_stage.set(false);
    record_intent(&right,&backend,&intent).unwrap();let wire=backend.read_metadata(&operation).unwrap().unwrap();assert_eq!(wire,pending);
    assert!(!wire.windows("private-name.txt".len()).any(|slice|slice==b"private-name.txt"));
    record_intent(&right,&backend,&intent).unwrap();assert_eq!(backend.read_metadata(&operation).unwrap().unwrap(),wire);
    assert!(restore(&right,&backend,&operation,&intent.target,&restored,"before.txt",2*1024*1024).is_err());assert!(!restored.join("before.txt").exists());
    fs::write(backend.root.join(format!("{operation}.bin")),&old).unwrap();
    assert!(right.open(&wire,&operation,"files/unselected.txt").is_err());
    let wrong=Codec::new("different synthetic master",binding.clone()).unwrap();assert!(wrong.open(&wire,&operation,&intent.target).is_err());
    let mut foreign_binding=binding.clone();foreign_binding.scope=model::digest(b"other synthetic scope");let foreign=Codec::new(&master,foreign_binding).unwrap();assert!(foreign.open(&wire,&operation,&intent.target).is_err());
    let mut tampered=wire.clone();let n=tampered.len();tampered[n-1]^=1;assert!(right.open(&tampered,&operation,&intent.target).is_err());
    restore(&right,&backend,&operation,&intent.target,&restored,"restored.txt",2*1024*1024).unwrap();assert_eq!(fs::read(restored.join("restored.txt")).unwrap(),old);
    assert!(restore(&right,&backend,&operation,&intent.target,&restored,"restored.txt",2*1024*1024).is_err());assert_eq!(fs::read(restored.join("restored.txt")).unwrap(),old);
    fs::write(backend.root.join(format!("{operation}.bin")),&new).unwrap();
    assert!(restore(&right,&backend,&operation,&intent.target,&restored,"corrupt.txt",2*1024*1024).is_err());assert!(!restored.join("corrupt.txt").exists());
 }
}


#[cfg(test)]mod mature_sftp_tests{
 use cloudsync_store::remote_store::OpenDirectStore;
 use super::*;
 use cloudsync_store::remote_store::{Config,Store};
 use std::{path::PathBuf,cell::Cell};
 struct RemoteFixture{store:Store,work:PathBuf,expected_owner:Vec<u8>,fail_stage:Cell<bool>}
 impl RemoteFixture{
   fn open()->Self{
      let cfg=PathBuf::from(std::env::var_os("CLOUDSYNC_HISTORY_FIXTURE_CONFIG").unwrap());
      let config=Config::read(&cfg).unwrap();assert_eq!(config.backend,"sftp");assert!(config.credentials.is_empty());
      let endpoint=reqwest::Url::parse(config.options.get("endpoint").unwrap()).unwrap();assert_eq!(endpoint.host_str(),Some("127.0.0.1"));
      let work=PathBuf::from(std::env::var_os("CLOUDSYNC_HISTORY_FIXTURE_WORK").unwrap());assert!(work.is_dir());
      let expected_owner=b"synthetic isolated history owner".to_vec();
      Self{store:config.open_direct().unwrap(),work,expected_owner,fail_stage:Cell::new(false)}
   }
   fn owner(&self)->Result<()>{
      let path=".cloudsync-direct/history/fixture-owner";let stat=self.store.stat(path)?.context("history fixture owner absent")?;
      ensure!(stat.file&&stat.size==self.expected_owner.len() as u64&&self.store.read(path,0,stat.size)?==self.expected_owner,"history owner mismatch");Ok(())
   }
   fn meta_path(id:&str,staged:bool)->Result<String>{
     ensure!(valid_operation(id),"bad operation ID");
     Ok(if staged{format!(".cloudsync-direct/history/.cloudsync-upload-{id}-meta")}else{format!(".cloudsync-direct/history/{id}.meta")})
   }
   fn read_wire(&self,id:&str,staged:bool)->Result<Option<Vec<u8>>>{
      self.owner()?;let p=Self::meta_path(id,staged)?;
      let Some(stat)=self.store.stat(&p)? else{return Ok(None)};
      ensure!(stat.file&&stat.size<=MAX_WIRE as u64,"history metadata bounds");
      let mut wire=Vec::new();self.store.copy_full_checked(&p,stat.size,&mut wire)?;
      ensure!(wire.len()<=MAX_WIRE,"history wire bounds");self.owner()?;Ok(Some(wire))
   }
 }
 impl Backend for RemoteFixture{
    fn read_metadata(&self,operation:&str)->Result<Option<Vec<u8>>>{self.read_wire(operation,false)}
    fn read_staged_metadata(&self,operation:&str)->Result<Option<Vec<u8>>>{self.read_wire(operation,true)}
    fn create_metadata(&self,id:&str,wire:&[u8])->Result<()>{
      self.owner()?;ensure!(wire.len()<=MAX_WIRE,"metadata wire too large");
      let stage=Self::meta_path(id,true)?;let target=Self::meta_path(id,false)?;
      let expected=Identity{size:wire.len() as u64,digest:model::digest(wire)};
      let mut tmp=tempfile::NamedTempFile::new_in(&self.work)?;tmp.write_all(wire)?;tmp.as_file().sync_all()?;
      self.store.sftp_owned_stage(&stage,&self.work,tmp.path(),&expected)?;
      if self.fail_stage.get(){anyhow::bail!("fixture response interrupted after verified remote metadata stage")}
      self.store.sftp_owned_create(&stage,&target,&expected)?;self.owner()
    }
    fn copy_archive(&self,path:&str,expected:&Identity,out:&mut impl Write)->Result<Identity>{
      self.owner()?;let id=path.strip_prefix(".cloudsync-direct/history/").and_then(|p|p.strip_suffix(".bin")).context("invalid history archive")?;
      ensure!(valid_operation(id),"invalid archive ID");
      ensure!(self.store.sftp_owned_observe(path,expected.size)?.as_ref()==Some(expected),"archive not exact");
      let actual=self.store.copy_full_checked(path,expected.size,out)?;
      ensure!(self.store.sftp_owned_observe(path,expected.size)?.as_ref()==Some(expected),"archive changed");self.owner()?;Ok(actual)
    }
 }
 // A genuine separate process, not two in-memory handles to the same device.
 #[test]fn mature_sftp_history_child(){
   if std::env::var_os("CLOUDSYNC_HISTORY_FIXTURE_CHILD").is_none(){return}
   let fixture=RemoteFixture::open();let intent:Intent=serde_json::from_str(&std::env::var("CLOUDSYNC_HISTORY_FIXTURE_INTENT").unwrap()).unwrap();
   let key=zeroize::Zeroizing::new(std::env::var("CLOUDSYNC_HISTORY_FIXTURE_KEY").unwrap());
   assert_eq!(intent.binding.owner,model::digest(&fixture.expected_owner));let codec=Codec::new(&key,intent.binding.clone()).unwrap();
   assert!(fixture.read_metadata(&intent.operation).unwrap().is_none());assert!(fixture.read_staged_metadata(&intent.operation).unwrap().is_some());
   record_intent(&codec,&fixture,&intent).unwrap();
   let output=PathBuf::from(std::env::var_os("CLOUDSYNC_HISTORY_FIXTURE_OUTPUT").unwrap());fs::create_dir(&output).unwrap();
   restore(&codec,&fixture,&intent.operation,&intent.target,&output,"restored.bin",2*1024*1024).unwrap();
   assert_eq!(fs::read(output.join("restored.bin")).unwrap(),vec![11;1024*1024+17]);println!("ACTUAL_SECOND_DEVICE_HISTORY_RESTORE_OK");
 }
 #[ignore = "needs an SFTP server: CLOUDSYNC_HISTORY_FIXTURE_CONFIG"]
 #[test]fn mature_sftp_cross_device_history_restore(){
   assert!(std::env::var_os("CLOUDSYNC_HISTORY_FIXTURE_CONFIG").is_some(),"CLOUDSYNC_HISTORY_FIXTURE_CONFIG");
   let fixture=RemoteFixture::open();
   assert!(fixture.store.list("") .unwrap().is_empty(),"history fixture must be dedicated empty storage");
   fixture.store.mkdir(".cloudsync-direct/history").unwrap();
   fixture.store.put_bytes(".cloudsync-direct/history/fixture-owner",&fixture.expected_owner).unwrap();fixture.owner().unwrap();
   let mut salt=[0u8;32];getrandom::fill(&mut salt).unwrap();
   let binding=Binding{owner:model::digest(&fixture.expected_owner),destination:model::digest(b"synthetic fixture storage"),scope:model::digest(b"synthetic fixture scope"),key_version:1,salt};
   let master=zeroize::Zeroizing::new(format!("fixture-shared-{}",uuid::Uuid::new_v4().simple()));let codec=Codec::new(&master,binding.clone()).unwrap();
   let old=vec![11;1024*1024+17];let new=vec![12;1024*1024+19];let id=uuid::Uuid::new_v4().simple().to_string();
   let intent=Intent{binding,operation:id.clone(),target:"files/private-synthetic-name.bin".into(),archive:format!(".cloudsync-direct/history/{id}.bin"),old:WireIdentity{hash:model::digest(&old),size:old.len() as u64},new:WireIdentity{hash:model::digest(&new),size:new.len() as u64}};
   let mut stage=tempfile::NamedTempFile::new_in(&fixture.work).unwrap();stage.write_all(&old).unwrap();stage.as_file().sync_all().unwrap();
   let archive_stage=format!(".cloudsync-direct/history/.cloudsync-upload-{id}-archive");
   fixture.store.sftp_owned_stage(&archive_stage,&fixture.work,stage.path(),&intent.old.exact()).unwrap();
   fixture.store.sftp_owned_create(&archive_stage,&intent.archive,&intent.old.exact()).unwrap();
   fixture.fail_stage.set(true);assert!(record_intent(&codec,&fixture,&intent).is_err());
   let pending=fixture.read_staged_metadata(&id).unwrap().unwrap();assert!(fixture.read_metadata(&id).unwrap().is_none());
   assert!(!pending.windows("private-synthetic-name.bin".len()).any(|slice|slice==b"private-synthetic-name.bin"));
   // Drop the first device's normal authenticated connections, then a fresh
   // process reconnects to the dedicated provider using its own local work.
   drop(fixture);
   let separate=tempfile::tempdir().unwrap();let peer_work=separate.path().join("work");fs::create_dir(&peer_work).unwrap();let output=separate.path().join("restored");
   let status=std::process::Command::new(std::env::current_exe().unwrap()).args(["history_metadata_codec::mature_sftp_tests::mature_sftp_history_child","--exact","--nocapture"])
      .env("CLOUDSYNC_HISTORY_FIXTURE_CHILD","1").env("CLOUDSYNC_HISTORY_FIXTURE_WORK",&peer_work)
      .env("CLOUDSYNC_HISTORY_FIXTURE_KEY",&*master).env("CLOUDSYNC_HISTORY_FIXTURE_INTENT",serde_json::to_string(&intent).unwrap()).env("CLOUDSYNC_HISTORY_FIXTURE_OUTPUT",&output)
      .status().unwrap();
   assert!(status.success());assert_eq!(fs::read(output.join("restored.bin")).unwrap(),old);
   let fixture=RemoteFixture::open();assert_eq!(fixture.read_metadata(&id).unwrap().unwrap(),pending);
   // Independent physical restore must not depend on a local SQLite journal.
   println!("MATURE_SFTP_HISTORY_TWO_PROCESSES_OK");
 }
}
