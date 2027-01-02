//! Detached local-only backup trust binding contract. No remote actions.
use anyhow::{ensure,Context,Result};
use std::{fs,io::{Read,Write},path::{Path,PathBuf}};
use cloudsync_base::model::Workspace;
use cloudsync_engine::processor_family_gate::VerifiedProcessorFamily;
use cloudsync_store::remote_store::Config;
const NAME:&str="restic-backup-trust.v1";
const MAX_BYTES:u64=512;
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn trust(s:&str)->bool{s.strip_prefix("cs-trust-v1:").is_some_and(hex)}
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct Binding{destination:String,repository:String,trust:String}
impl Binding{
 fn valid(&self)->bool{hex(&self.destination)&&hex(&self.repository)&&trust(&self.trust)}
 fn encode(&self)->Result<String>{ensure!(self.valid(),"invalid backup trust binding");Ok(format!("version=1\ndestination={}\nrepository={}\ntrust={}\n",self.destination,self.repository,self.trust))}
 fn parse(bytes:&[u8])->Result<Self>{
   let text=std::str::from_utf8(bytes)?;let mut lines=text.split('\n');
   ensure!(lines.next()==Some("version=1"),"unsupported backup trust binding");
   let destination=lines.next().and_then(|s|s.strip_prefix("destination=")).context("missing backup destination")?.to_owned();
   let repository=lines.next().and_then(|s|s.strip_prefix("repository=")).context("missing backup repository")?.to_owned();
   let trust=lines.next().and_then(|s|s.strip_prefix("trust=")).context("missing backup trust")?.to_owned();
   ensure!(lines.next()==Some("")&&lines.next().is_none(),"invalid backup trust binding");
   let b=Self{destination,repository,trust};ensure!(b.valid(),"invalid backup trust binding");Ok(b)
 }
 pub fn verify_destination(&self,id:&str)->Result<()>{ensure!(hex(id)&&self.destination==id,"backup destination/account changed");Ok(())}
 pub fn verify_repository(&self,id:&str)->Result<()>{ensure!(hex(id)&&self.repository==id,"backup repository identity changed");Ok(())}
}
/// Evidence returned by the caller's normal authenticated Session. The product
/// integration must construct this only from that Session and its exact Store.
#[derive(Clone,Debug)]
pub struct VerifiedRepository{destination:String,repository:String,trust:String}
impl VerifiedRepository{
 pub fn from_authenticated_session(destination:&str,repository:&str,marker:&str)->Result<Self>{
   ensure!(hex(destination)&&hex(repository)&&trust(marker),"invalid verified repository identity");
   Ok(Self{destination:destination.into(),repository:repository.into(),trust:marker.into()})
 }
}
#[derive(Debug)]
pub struct FreshPending{root:PathBuf,destination:String,trust:String}
#[derive(Debug)]
pub struct RotationPending{root:PathBuf,previous:Binding,next:String}
#[derive(Debug)]
pub enum Decision{Existing(Binding),Fresh(FreshPending)}
pub struct Ledger{root:PathBuf}
impl Ledger{
 pub fn open(root:&Path)->Result<Self>{
   ensure!(root.is_absolute(),"backup trust state must be absolute");
   let m=fs::symlink_metadata(root)?;ensure!(m.is_dir()&&!m.file_type().is_symlink(),"invalid backup trust state directory");
   #[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"backup trust state reparse rejected");}
   Ok(Self{root:fs::canonicalize(root)?})
 }
 pub fn current(&self)->Result<Option<Binding>>{self.read()}
 fn read(&self)->Result<Option<Binding>>{
   let p=self.root.join(NAME);
   let m=match fs::symlink_metadata(&p){Ok(m)=>m,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(e.into())};
   ensure!(m.is_file()&&!m.file_type().is_symlink(),"invalid backup trust binding file");
   let mut options=fs::OpenOptions::new();options.read(true);
   #[cfg(windows)]{use std::os::windows::fs::{MetadataExt,OpenOptionsExt};ensure!(m.file_attributes()&0x400==0,"backup trust marker reparse rejected");options.custom_flags(0x00200000);}
   #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;options.custom_flags(libc::O_NOFOLLOW);}
   let f=options.open(p)?;let m=f.metadata()?;
   #[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"backup trust marker reparse rejected");}
   ensure!(m.is_file()&&m.len()>0&&m.len()<=MAX_BYTES,"invalid backup trust binding length");
   let mut bytes=Vec::new();f.take(MAX_BYTES+1).read_to_end(&mut bytes)?;
   ensure!(bytes.len() as u64<=MAX_BYTES,"backup trust binding too large");
   Ok(Some(Binding::parse(&bytes)?))
 }
 /// Caller must provide a verified destination fingerprint and current immutable TLS marker.
 /// Only an explicitly fresh profile can create a missing marker; the caller must guard
 /// existing legacy workspaces separately and may never pass fresh=true for unknown history.
 pub fn check_existing(&self,destination:&str,marker:&str)->Result<Binding>{
   match self.prepare(destination,marker,false)?{Decision::Existing(binding)=>Ok(binding),Decision::Fresh(_)=>unreachable!("existing trust check cannot create a record")}
 }
 /// Only a verified new profile may start binding. Workspace caller holds its normal
 /// exclusive state lock; allow only the normal empty-state lock/internal marker.
 pub fn require_fresh_state(&self)->Result<()> {
   ensure!(self.current()?.is_none(),"backup trust is already bound");
   for entry in fs::read_dir(&self.root)? {
     let entry=entry?;let name=entry.file_name();let m=fs::symlink_metadata(entry.path())?;
     ensure!((name=="instance.lock"||name==".cloudsync-index-v1")&&m.is_file()&&!m.file_type().is_symlink(),"backup state is not fresh; legacy workspaces must remain unchanged");
     #[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"backup metadata reparse rejected");}
   }
   Ok(())
 }
 /// Registered setup uses the SAME opaque fresh-family authority as the
 /// other processor routes. A filename, successful SQLite open, prior
 /// registration or a caller's explicit-fresh boolean is never sufficient.
 /// Bind the actual authority before/after the exact namespace census.
 pub(super) fn registered_fresh_seal(&self,w:&Workspace,family:&VerifiedProcessorFamily,config:&Config)->Result<impl Eq>{
   w.require_exclusive_owner()?;
   family.restic()?;
   ensure!(self.root==w.state,"backup trust ledger belongs to another workspace");
   let before=family.verify_fresh_authority_only(w,config)?;
   ensure!(self.current()?.is_none(),"backup trust is already bound");
   // This existing common physical-layout check has a historical Direct
   // name. It validates the exact internal index marker, real instance lock,
   // absence of historical artifacts, and returns ordinary external
   // neighbors. Unlike ordinary Direct, backup binding accepts NONE.
   let neighbors=cloudsync_base::model::verify_direct_fresh_state_with_family(&w.root,&w.state)
       .context("backup state is not fresh; legacy workspaces must remain unchanged")?;
   ensure!(neighbors.is_empty(),"backup state is not fresh; legacy workspaces must remain unchanged");
   let after=family.verify_fresh_authority_only(w,config)?;
   ensure!(before==after,"fresh backup authority changed during state qualification");
   Ok(after)
 }
 pub(super) fn begin_verified_registered_profile(&self,w:&Workspace,family:&VerifiedProcessorFamily,config:&Config,destination:&str,marker:&str)->Result<Decision>{
   self.registered_fresh_seal(w,family,config)?;
   self.prepare(destination,marker,true)
 }
 /// Prepare an explicit CA rotation, tied to known previous authenticated repo
 /// and current destination/account. Legacy/malformed state never rotates here.
 pub fn begin_explicit_rotation(&self,destination:&str,expected_repo:&str,next:&str)->Result<RotationPending>{
   ensure!(hex(destination)&&hex(expected_repo)&&trust(next),"invalid backup revalidation context");
   let previous=self.read()?.context("legacy backup trust is unbound; create a new profile without migrating old state")?;
   previous.verify_destination(destination)?;previous.verify_repository(expected_repo)?;
   Ok(RotationPending{root:self.root.clone(),previous,next:next.into()})
 }
 /// Caller holds the existing Workspace exclusive lock throughout begin/readback/
 /// commit. No automatic mutation, no rebind to a different remote object.
 pub fn commit_rotation_under_workspace_lock(&self,pending:RotationPending,verified:&VerifiedRepository)->Result<Binding>{
   ensure!(pending.root==self.root&&pending.previous.destination==verified.destination&&pending.previous.repository==verified.repository&&pending.next==verified.trust,"authenticated revalidation identity differs");
   ensure!(self.read()?.as_ref()==Some(&pending.previous),"backup trust changed while revalidation was pending");
   let new=Binding{destination:pending.previous.destination,repository:pending.previous.repository,trust:pending.next};
   if self.read()?.as_ref()==Some(&new){return Ok(new)}
   let mut stage=tempfile::NamedTempFile::new_in(&self.root)?;stage.write_all(new.encode()?.as_bytes())?;stage.as_file().sync_all()?;
   stage.persist(self.root.join(NAME)).map_err(|e|e.error)?;
   ensure!(self.read()?.as_ref()==Some(&new),"backup revalidation readback mismatch");Ok(new)
 }
 /// Available only to a caller with independent proof of an explicitly new profile.
 /// Never call this on a legacy or unknown workspace to avoid bypassing revalidation.
 pub fn begin_verified_new_profile(&self,destination:&str,marker:&str)->Result<Decision>{
   self.require_fresh_state()?;self.prepare(destination,marker,true)
 }
 fn prepare(&self,destination:&str,marker:&str,explicit_fresh:bool)->Result<Decision>{
   ensure!(hex(destination)&&trust(marker),"invalid backup trust context");
   match self.read()?{
      Some(b)=>{ensure!(b.destination==destination&&b.trust==marker,"backup TLS trust or destination changed; explicit revalidation is required");Ok(Decision::Existing(b))}
      None=>{ensure!(explicit_fresh,"backup TLS trust is unbound; explicit setup is required");Ok(Decision::Fresh(FreshPending{root:self.root.clone(),destination:destination.into(),trust:marker.into()}))}
   }
 }
 /// This may only be called after normal authenticated read of the actual repository identity.
 /// First publication is atomic/no-clobber; existing conflicting records are never modified.
 pub fn commit_fresh(&self,pending:FreshPending,verified:&VerifiedRepository)->Result<Binding>{
   ensure!(pending.root==self.root&&pending.destination==verified.destination&&pending.trust==verified.trust,"authenticated repository scope/trust differs from pending backup binding");
   let new=Binding{destination:pending.destination,repository:verified.repository.clone(),trust:pending.trust};
   if let Some(existing)=self.read()?{ensure!(existing==new,"backup trust record already exists");return Ok(existing)}
   let mut stage=tempfile::NamedTempFile::new_in(&self.root)?;stage.write_all(new.encode()?.as_bytes())?;stage.as_file().sync_all()?;
   match stage.persist_noclobber(self.root.join(NAME)){
      Ok(_)=>{},Err(e)=>{let existing=self.read()?.context("backup trust first publication failed")?;ensure!(existing==new,"conflicting backup trust binding");drop(e);}
   }
   ensure!(self.read()?.as_ref()==Some(&new),"backup trust readback mismatch");Ok(new)
 }
}
#[cfg(test)]
mod tests{
 use super::*;
 fn hex_id(c:char)->String{std::iter::repeat_n(c,64).collect()}
 fn marker(c:char)->String{format!("cs-trust-v1:{}",hex_id(c))}
 #[test]fn first_bind_requires_explicit_fresh_and_authenticated_repository_reference(){
   let root=tempfile::tempdir().unwrap();let ledger=Ledger::open(root.path()).unwrap();
   let dest=hex_id('a');let tr=marker('b');let repo=hex_id('c');
   assert!(ledger.check_existing(&dest,&tr).is_err());
   let Decision::Fresh(pending)=ledger.begin_verified_new_profile(&dest,&tr).unwrap() else{panic!("expected fresh")};
   assert!(!root.path().join(NAME).exists());
   let wrong=VerifiedRepository::from_authenticated_session(&hex_id('e'),&repo,&tr).unwrap();
   assert!(ledger.commit_fresh(pending,&wrong).is_err());assert!(!root.path().join(NAME).exists());
   let Decision::Fresh(pending)=ledger.begin_verified_new_profile(&dest,&tr).unwrap() else{panic!()};
   let wrong_trust=VerifiedRepository::from_authenticated_session(&dest,&repo,&marker('f')).unwrap();
   assert!(ledger.commit_fresh(pending,&wrong_trust).is_err());assert!(!root.path().join(NAME).exists());
   let Decision::Fresh(pending)=ledger.begin_verified_new_profile(&dest,&tr).unwrap() else{panic!()};
   let verified=VerifiedRepository::from_authenticated_session(&dest,&repo,&tr).unwrap();
   let saved=ledger.commit_fresh(pending,&verified).unwrap();
   saved.verify_repository(&repo).unwrap();assert!(saved.verify_repository(&hex_id('d')).is_err());
   let Decision::Existing(found)=ledger.prepare(&dest,&tr,false).unwrap() else{panic!("expected existing")};assert_eq!(saved,found);
   let bytes=fs::read(root.path().join(NAME)).unwrap();
   assert!(ledger.prepare(&dest,&marker('e'),true).is_err());assert!(ledger.prepare(&hex_id('f'),&tr,true).is_err());
   assert_eq!(fs::read(root.path().join(NAME)).unwrap(),bytes);
 }
 #[test]fn real_two_thread_first_publication_has_one_winner_on_ntfs(){
   use std::sync::{Arc,Barrier};
   let root=tempfile::tempdir().unwrap();let ledger=Arc::new(Ledger::open(root.path()).unwrap());let dest=hex_id('a');let tr=marker('b');
   let Decision::Fresh(one)=ledger.begin_verified_new_profile(&dest,&tr).unwrap() else{panic!()};
   let Decision::Fresh(two)=ledger.begin_verified_new_profile(&dest,&tr).unwrap() else{panic!()};
   let verified_a=VerifiedRepository::from_authenticated_session(&dest,&hex_id('c'),&tr).unwrap();let verified_b=VerifiedRepository::from_authenticated_session(&dest,&hex_id('d'),&tr).unwrap();let barrier=Arc::new(Barrier::new(2));let first=ledger.clone();let gate=barrier.clone();
   let thread_a=std::thread::spawn(move||{gate.wait();first.commit_fresh(one,&verified_a)});
   let second=ledger.clone();let thread_b=std::thread::spawn(move||{barrier.wait();second.commit_fresh(two,&verified_b)});
   let a=thread_a.join().unwrap();let b=thread_b.join().unwrap();
   assert_ne!(a.is_ok(),b.is_ok());
   let winner=a.ok().or_else(||b.ok()).unwrap();
   let persisted=ledger.check_existing(&dest,&tr).unwrap();assert_eq!(winner,persisted);
   assert_eq!(fs::read(root.path().join(NAME)).unwrap(),winner.encode().unwrap().as_bytes());
 }
 #[test]fn simultaneous_first_records_never_overwrite_and_corrupt_records_stay(){
   let root=tempfile::tempdir().unwrap();let ledger=Ledger::open(root.path()).unwrap();let dest=hex_id('a');let tr=marker('b');
   let Decision::Fresh(one)=ledger.prepare(&dest,&tr,true).unwrap() else{panic!()};
   let Decision::Fresh(two)=ledger.prepare(&dest,&tr,true).unwrap() else{panic!()};
   let first=VerifiedRepository::from_authenticated_session(&dest,&hex_id('c'),&tr).unwrap();let conflicting=VerifiedRepository::from_authenticated_session(&dest,&hex_id('d'),&tr).unwrap();ledger.commit_fresh(one,&first).unwrap();let before=fs::read(root.path().join(NAME)).unwrap();
   assert!(ledger.commit_fresh(two,&conflicting).is_err());assert_eq!(fs::read(root.path().join(NAME)).unwrap(),before);
   let other=tempfile::tempdir().unwrap();fs::write(other.path().join(NAME),b"partial record").unwrap();
   let ledger=Ledger::open(other.path()).unwrap();assert!(ledger.prepare(&dest,&tr,true).is_err());assert_eq!(fs::read(other.path().join(NAME)).unwrap(),b"partial record");
 }
 #[test]fn explicit_reverification_only_same_authenticated_repo_and_destination(){
    let legacy_root=tempfile::tempdir().unwrap();let legacy=Ledger::open(legacy_root.path()).unwrap();let root=tempfile::tempdir().unwrap();let l=Ledger::open(root.path()).unwrap();let d=hex_id('a');let r=hex_id('c');let old=marker('b');let next=marker('e');
    assert!(l.begin_explicit_rotation(&d,&r,&next).is_err());assert!(l.require_fresh_state().is_ok());fs::write(legacy_root.path().join("legacy.sqlite"),b"keep").unwrap();assert!(legacy.require_fresh_state().is_err());assert!(legacy.begin_verified_new_profile(&d,&old).is_err());assert!(legacy.begin_explicit_rotation(&d,&r,&next).is_err());assert_eq!(fs::read(legacy_root.path().join("legacy.sqlite")).unwrap(),b"keep");
    let Decision::Fresh(p)=l.begin_verified_new_profile(&d,&old).unwrap() else{panic!()};let proof=VerifiedRepository::from_authenticated_session(&d,&r,&old).unwrap();l.commit_fresh(p,&proof).unwrap();let before=fs::read(root.path().join(NAME)).unwrap();
    assert!(l.require_fresh_state().is_err());assert!(l.begin_explicit_rotation(&hex_id('f'),&r,&next).is_err());assert!(l.begin_explicit_rotation(&d,&hex_id('f'),&next).is_err());
    let p=l.begin_explicit_rotation(&d,&r,&next).unwrap();let bad=VerifiedRepository::from_authenticated_session(&d,&hex_id('f'),&next).unwrap();assert!(l.commit_rotation_under_workspace_lock(p,&bad).is_err());assert_eq!(fs::read(root.path().join(NAME)).unwrap(),before);
    let first=l.begin_explicit_rotation(&d,&r,&next).unwrap();let stale=l.begin_explicit_rotation(&d,&r,&marker('f')).unwrap();let valid=VerifiedRepository::from_authenticated_session(&d,&r,&next).unwrap();l.commit_rotation_under_workspace_lock(first,&valid).unwrap();assert!(l.check_existing(&d,&old).is_err());assert!(l.check_existing(&d,&next).is_ok());
    let before=fs::read(root.path().join(NAME)).unwrap();let other=VerifiedRepository::from_authenticated_session(&d,&r,&marker('f')).unwrap();assert!(l.commit_rotation_under_workspace_lock(stale,&other).is_err());assert_eq!(fs::read(root.path().join(NAME)).unwrap(),before);
 }
}