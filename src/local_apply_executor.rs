//! Detached Windows LocalApply scope/observation candidate.
//! Exposes no product or remote call; mutation executor is separate and requires a durable journal.
#![cfg(windows)]
use anyhow::{ensure,Context,Result};use serde::{Serialize,Deserialize};use std::{fs,io::{Read,Write,Seek,SeekFrom},path::{Path,PathBuf}};
use crate::{managed_local_security as security,model::valid_path};
use crate::local_apply_contract::{hex,reserved,LocalBytes,LocalExact,LocalObservation,HistoryObservation,LocalFacts,LocalIntent,ApplyRecord,RunKind,Step,Desired,Expected,ApplyReceipt,LocalApplyJournal,decide};
const NS:&str=".cloudsync-localapply-history-v2";const MARKER:&str="scope-v2.json";const LIMIT:u64=65536;
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]#[serde(deny_unknown_fields)]struct Marker{schema:u32,binding:String,root_id:String,state_id:String,namespace_id:String,history_id:String,incoming_id:String}
pub(crate) struct LocalApplyScope{root:PathBuf,state:PathBuf,history:PathBuf,incoming:PathBuf,marker:Marker,revision:u64}
#[derive(Clone,Debug)]pub(crate) struct VerifiedStage{path:PathBuf,exact:LocalExact,binding:String}
impl VerifiedStage{pub fn content(&self)->&LocalBytes{&self.exact.content}}
#[derive(Clone,Debug)]struct ScopedPaths{parent:PathBuf,active:PathBuf,stage:PathBuf,held:PathBuf,archive:PathBuf}
fn disjoint(a:&Path,b:&Path)->bool{let a=a.to_string_lossy().to_lowercase();let b=b.to_string_lossy().to_lowercase();let(a,b)=(Path::new(&a),Path::new(&b));!a.starts_with(b)&&!b.starts_with(a)}
fn missing(p:&Path)->bool{fs::symlink_metadata(p).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound)}
fn marker_read(p:&Path)->Result<Marker>{let mut f=security::private_archive_locked(p)?;ensure!(f.metadata()?.len()<=LIMIT,"scope marker size");let mut data=Vec::new();(&mut f).take(LIMIT+1).read_to_end(&mut data)?;ensure!(data.len() as u64<=LIMIT,"scope marker bound");Ok(serde_json::from_slice(&data)?)}
#[cfg(test)]
pub(crate) mod bootstrap_diag {
    use std::cell::Cell;
    #[derive(Clone,Copy,Debug)]
    pub(crate) enum Stage {Fixture, ScopeRoot, ScopeVerifyRoot, ScopeNamespace, ScopeHistory, ScopeIncoming,
        ScopeMarkerWrite, ScopeMarkerRead, ScopeVerifyNamespace, ScopeVerifyHistory,
        ScopeVerifyIncoming, ScopeVerifyMarker, JournalCensus, JournalLockOpen,
        JournalLockAcl, JournalDbOpen, JournalDbAcl, JournalMarkerRead, JournalSqlOpen,
        JournalSqlSchema, JournalMarkerWrite, JournalMarkerAcl, JournalVerifyScope,
        JournalVerifyLock, JournalVerifyMarker, JournalVerifyDb, Complete}
    thread_local!{static CURRENT:Cell<Option<Stage>>=const{Cell::new(None)};}
    pub(crate) struct OwnedTrace;
    impl OwnedTrace {
        pub(crate) fn begin()->Self {
            CURRENT.with(|s|{assert!(s.get().is_none());s.set(Some(Stage::Fixture));});
            stage(Stage::Fixture);Self
        }
    }
    impl Drop for OwnedTrace {fn drop(&mut self){CURRENT.with(|s|s.set(None));}}
    pub(crate) fn stage(v:Stage){
        CURRENT.with(|s|if s.get().is_some(){s.set(Some(v));eprintln!("LOCALAPPLY_BOOTSTRAP stage={v:?}");});
    }
    pub(crate) fn owner(matches:bool){
        CURRENT.with(|s|if let Some(v)=s.get(){eprintln!("LOCALAPPLY_BOOTSTRAP stage={v:?} owner_matches_user={}",u8::from(matches));});
    }
}
impl LocalApplyScope{
 pub fn open(root:&Path,state:&Path,binding:&str,revision:u64,initialize:bool)->Result<Self>{#[cfg(test)] crate::local_apply_executor::bootstrap_diag::stage(crate::local_apply_executor::bootstrap_diag::Stage::ScopeRoot);ensure!(hex(binding)&&revision>0,"invalid scope binding/revision");let root=security::existing_dir(root)?;let state=security::existing_dir(state)?;ensure!(disjoint(&root,&state),"ordinary state and root must not overlap");let root_id=security::identity(&root,true)?;let state_id=security::identity(&state,true)?;#[cfg(test)] crate::local_apply_executor::bootstrap_diag::stage(crate::local_apply_executor::bootstrap_diag::Stage::ScopeNamespace);let ns=state.join(NS);if missing(&ns){ensure!(initialize,"unknown history namespace");security::create_private(&ns)?;}security::private_dir(&ns)?;let namespace_id=security::identity(&ns,true)?;#[cfg(test)] crate::local_apply_executor::bootstrap_diag::stage(crate::local_apply_executor::bootstrap_diag::Stage::ScopeHistory);let history=ns.join(binding);let created=missing(&history);if created{ensure!(initialize,"uninitialized history binding");security::create_private(&history)?;}security::private_dir(&history)?;#[cfg(test)] crate::local_apply_executor::bootstrap_diag::stage(crate::local_apply_executor::bootstrap_diag::Stage::ScopeIncoming);let incoming=history.join("incoming");if missing(&incoming){ensure!(created,"existing history lacks incoming namespace");security::create_private(&incoming)?;}security::private_dir(&incoming)?;let marker=Marker{schema:2,binding:binding.into(),root_id,state_id,namespace_id,history_id:security::identity(&history,true)?,incoming_id:security::identity(&incoming,true)?};let path=history.join(MARKER);if created{#[cfg(test)] crate::local_apply_executor::bootstrap_diag::stage(crate::local_apply_executor::bootstrap_diag::Stage::ScopeMarkerWrite);let value=serde_json::to_vec(&marker)?;ensure!(value.len() as u64<=LIMIT,"scope marker bound");let mut file=security::create_localapply_scope_marker(&path)?;let created_id=security::locked_id(&file)?;file.write_all(&value)?;file.sync_all()?;security::private_file_locked(&file)?;ensure!(security::locked_id(&file)?==created_id,"scope marker identity changed");drop(file);}#[cfg(test)] crate::local_apply_executor::bootstrap_diag::stage(crate::local_apply_executor::bootstrap_diag::Stage::ScopeMarkerRead);ensure!(marker_read(&path)?==marker,"history belongs to another scope");let this=Self{root,state,history,incoming,marker,revision};this.verify()?;Ok(this)}
 pub fn verify(&self)->Result<()>{#[cfg(test)] crate::local_apply_executor::bootstrap_diag::stage(crate::local_apply_executor::bootstrap_diag::Stage::ScopeVerifyRoot);security::ordinary(&self.root,true)?;security::ordinary(&self.state,true)?;#[cfg(test)] crate::local_apply_executor::bootstrap_diag::stage(crate::local_apply_executor::bootstrap_diag::Stage::ScopeVerifyNamespace);security::private_dir(&self.state.join(NS))?;#[cfg(test)] crate::local_apply_executor::bootstrap_diag::stage(crate::local_apply_executor::bootstrap_diag::Stage::ScopeVerifyHistory);security::private_dir(&self.history)?;#[cfg(test)] crate::local_apply_executor::bootstrap_diag::stage(crate::local_apply_executor::bootstrap_diag::Stage::ScopeVerifyIncoming);security::private_dir(&self.incoming)?;ensure!(self.root.canonicalize()?==self.root&&self.state.canonicalize()?==self.state&&security::identity(&self.root,true)?==self.marker.root_id&&security::identity(&self.state,true)?==self.marker.state_id&&self.state.join(NS).canonicalize()?==self.state.join(NS)&&self.history.canonicalize()?==self.history&&security::identity(&self.state.join(NS),true)?==self.marker.namespace_id&&security::identity(&self.history,true)?==self.marker.history_id&&self.incoming.canonicalize()?==self.incoming&&security::identity(&self.incoming,true)?==self.marker.incoming_id,"local scope identity changed");#[cfg(test)] crate::local_apply_executor::bootstrap_diag::stage(crate::local_apply_executor::bootstrap_diag::Stage::ScopeVerifyMarker);ensure!(marker_read(&self.history.join(MARKER))?==self.marker,"scope marker changed");Ok(())}
 pub fn revision(&self)->u64{self.revision}
 pub fn root(&self)->&Path{&self.root}
 pub fn history(&self)->&Path{&self.history}
 // Private history ACL protects contents, not availability against a user
 // authorized to remove an outer parent. Any parent/marker/FileID change
 // fails closed; no profile ACL is modified or adopted silently.
 /// Caller may create a fresh private, single-link, authenticated incoming file
 /// only inside this marker-bound namespace. The accepted token is checked again
 /// before any future copy; arbitrary absolute paths are not accepted.
 pub fn incoming_path(&self,opaque:&str,authority:&impl Fn(&str,u64)->bool,relative:&str)->Result<PathBuf>{self.verify()?;ensure!(hex(opaque)&&valid_path(relative)&&!reserved(relative)&&authority(relative,self.revision),"incoming stage not authorized");Ok(self.incoming.join(format!("{opaque}.bin")))}
 pub fn accept_stage(&self,opaque:&str,relative:&str,expected:&LocalBytes,authority:&impl Fn(&str,u64)->bool)->Result<VerifiedStage>{let path=self.incoming_path(opaque,authority,relative)?;let exact=Self::observe_locked_path(&path,expected.size,true)?;ensure!(&exact.content==expected,"incoming verified bytes mismatch");self.verify()?;ensure!(authority(relative,self.revision),"incoming authority changed");Ok(VerifiedStage{path,exact,binding:self.marker.binding.clone()})}
 fn observe_locked_path(path:&Path,limit:u64,private:bool)->Result<LocalExact>{let mut f=if private{security::private_archive_locked(path)?}else{security::open_move_locked(path,false)?};let id=security::locked_id(&f)?;let acl=security::acl_fingerprint_handle(&f)?;let mut h=blake3::Hasher::new();let mut n=0u64;let mut buf=[0u8;65536];loop{let k=f.read(&mut buf)?;if k==0{break}n=n.checked_add(k as u64).context("local bytes overflow")?;ensure!(n<=limit,"local object bound");h.update(&buf[..k]);}ensure!(security::locked_id(&f)?==id&&security::acl_fingerprint_handle(&f)?==acl,"observed file changed");Ok(LocalExact{file_id:id,acl,content:LocalBytes{size:n,digest:h.finalize().to_hex().to_string()}})}
 pub fn recheck_stage(&self,v:&VerifiedStage,relative:&str,authority:&impl Fn(&str,u64)->bool)->Result<()>{self.verify()?;ensure!(v.binding==self.marker.binding&&v.path.parent()==Some(self.incoming.as_path())&&authority(relative,self.revision),"incoming stage binding changed");ensure!(Self::observe_locked_path(&v.path,v.exact.content.size,true)?==v.exact,"incoming stage changed");self.verify()?;ensure!(authority(relative,self.revision),"incoming authority changed");Ok(())}
 fn paths_for(&self,intent:&LocalIntent,authority:&impl Fn(&str,u64)->bool)->Result<ScopedPaths>{ensure!(intent.valid()&&intent.binding==self.marker.binding&&intent.revision==self.revision&&authority(&intent.relative,self.revision),"local intent not authorized");let(parent,leaf,id)=self.parent_and_leaf(&intent.relative)?;ensure!(id==intent.parent_id,"intent parent identity changed");Ok(ScopedPaths{active:parent.join(leaf),stage:parent.join(format!(".cloudsync-localapply-stage-{}.tmp",intent.id)),held:parent.join(format!(".cloudsync-localapply-quarantine-{}.tmp",intent.id)),archive:self.history.join(format!("{}.bin",intent.id)),parent})}
 /// Facts for exact journal-bound names only. Unknown/missing identity never gets
 /// silently hidden or interpreted as a completed operation. No side effects.
 pub fn facts(&self,intent:&LocalIntent,limit:u64,authority:&impl Fn(&str,u64)->bool)->Result<LocalFacts>{let p=self.paths_for(intent,authority)?;let regular=|path:&Path|if missing(path){LocalObservation::Missing}else{match Self::observe_locked_path(path,limit,false){Ok(v)=>LocalObservation::Exact(v),Err(_)=>LocalObservation::Blocked}};let active=regular(&p.active);let staged=regular(&p.stage);let held=regular(&p.held);let history=if missing(&p.archive){HistoryObservation::Missing}else{match Self::observe_locked_path(&p.archive,limit,true){Ok(v)=>HistoryObservation::VerifiedPrivate(v),Err(_)=>HistoryObservation::Blocked}};self.verify_observation_parent(&p.parent,&intent.parent_id,&intent.relative,authority)?;if (matches!(&active,LocalObservation::Missing)&&!missing(&p.active))||(matches!(&staged,LocalObservation::Missing)&&!missing(&p.stage))||(matches!(&held,LocalObservation::Missing)&&!missing(&p.held))||(matches!(&history,HistoryObservation::Missing)&&!missing(&p.archive)){anyhow::bail!("local observation raced creation")}Ok(LocalFacts{active,staged,held,history})}
 pub fn next_step(&self,record:&ApplyRecord,limit:u64,kind:RunKind,authority:&impl Fn(&str,u64)->bool)->Result<Step>{if record.intent.revision!=self.revision||!authority(&record.intent.relative,self.revision){return Ok(Step::Deferred)}let facts=self.facts(&record.intent,limit,authority)?;Ok(decide(record,&facts,self.revision,authority(&record.intent.relative,self.revision),kind))}
 fn parent_and_leaf(&self,relative:&str)->Result<(PathBuf,String,String)>{self.verify()?;ensure!(valid_path(relative)&&!reserved(relative),"invalid scoped file name");let parts:Vec<_>=relative.split('/').collect();let mut parent=self.root.clone();for p in &parts[..parts.len()-1]{parent.push(p);security::ordinary(&parent,true)?;let canonical=parent.canonicalize()?;ensure!(canonical==parent&&canonical.starts_with(&self.root),"ordinary ancestor changed");}let id=security::identity(&parent,true)?;let leaf=parts.last().context("missing scoped leaf")?.to_string();self.verify()?;Ok((parent,leaf,id))}
 /// Mutability observation: a busy, linked, reparse, owner/ACL-unverifiable,
 /// or otherwise unobserved file is Blocked, never Missing. No writes performed.
 fn verify_observation_parent(&self,parent:&Path,id:&str,relative:&str,authority:&impl Fn(&str,u64)->bool)->Result<()>{self.verify()?;security::ordinary(parent,true)?;ensure!(parent.canonicalize()?==parent&&parent.starts_with(&self.root)&&security::identity(parent,true)?==id&&authority(relative,self.revision),"observation parent or authority changed");Ok(())}
 pub fn observe(&self,relative:&str,limit:u64,authority:&impl Fn(&str,u64)->bool)->Result<LocalObservation>{if !authority(relative,self.revision){return Ok(LocalObservation::Blocked)}let(parent,leaf,parent_id)=match self.parent_and_leaf(relative){Ok(v)=>v,Err(_)=>return Ok(LocalObservation::Blocked)};let path=parent.join(leaf);if missing(&path){return Ok(if self.verify_observation_parent(&parent,&parent_id,relative,authority).is_ok()&&missing(&path){LocalObservation::Missing}else{LocalObservation::Blocked})}let observed=(||->Result<LocalExact>{let mut f=security::open_move_locked(&path,false)?;let id=security::locked_id(&f)?;let acl=security::acl_fingerprint_handle(&f)?;let mut h=blake3::Hasher::new();let mut n=0u64;let mut buf=[0u8;65536];loop{let k=f.read(&mut buf)?;if k==0{break}n=n.checked_add(k as u64).context("local bytes overflow")?;ensure!(n<=limit,"local object bound");h.update(&buf[..k]);}ensure!(security::locked_id(&f)?==id&&security::acl_fingerprint_handle(&f)?==acl,"local observation changed");self.verify_observation_parent(&parent,&parent_id,relative,authority)?;Ok(LocalExact{file_id:id,acl,content:LocalBytes{size:n,digest:h.finalize().to_hex().to_string()}})})();Ok(match observed{Ok(v)=>LocalObservation::Exact(v),Err(_)=>LocalObservation::Blocked})}
}
impl LocalApplyScope{
 fn exact_handle(f:&mut fs::File,limit:u64)->Result<LocalExact>{f.seek(SeekFrom::Start(0))?;let id=security::locked_id(f)?;let acl=security::acl_fingerprint_handle(f)?;let mut hash=blake3::Hasher::new();let mut n=0u64;let mut buf=[0u8;65536];loop{let k=f.read(&mut buf)?;if k==0{break}n=n.checked_add(k as u64).context("exact size overflow")?;ensure!(n<=limit,"exact file size bound");hash.update(&buf[..k]);}ensure!(security::locked_id(f)?==id&&security::acl_fingerprint_handle(f)?==acl,"locked identity changed");f.seek(SeekFrom::Start(0))?;Ok(LocalExact{file_id:id,acl,content:LocalBytes{size:n,digest:hash.finalize().to_hex().to_string()}})}
 fn lock_exact(path:&Path,expected:&LocalExact,private:bool)->Result<fs::File>{let mut f=if private{security::private_archive_locked(path)?}else{security::open_move_locked(path,false)?};ensure!(Self::exact_handle(&mut f,expected.content.size)?==*expected,"exact transaction object changed");Ok(f)}
 fn advance(journal:&mut impl LocalApplyJournal,old:&ApplyRecord,mut next:ApplyRecord)->Result<ApplyRecord>{ensure!(old.intent==next.intent&&old.epoch==next.epoch,"journal intent changed");next.epoch=next.epoch.checked_add(1).context("journal epoch overflow")?;ensure!(next.valid(),"invalid journal advance");journal.compare_advance(&old.intent.id,old.epoch,&next)?;let read=journal.load(&old.intent.id)?.context("journal receipt missing")?;ensure!(read==next,"journal advance readback mismatch");Ok(read)}
 fn copy_exact(source:&mut fs::File,out:&mut fs::File,want:&LocalBytes)->Result<LocalExact>{source.seek(SeekFrom::Start(0))?;ensure!(out.metadata()?.len()==0,"destination stage is not empty");let n=std::io::copy(&mut source.take(want.size.checked_add(1).context("copy size overflow")?),out)?;out.sync_all()?;ensure!(n==want.size,"stage copy length mismatch");let exact=Self::exact_handle(out,want.size)?;ensure!(exact.content==*want,"stage copy digest mismatch");Ok(exact)}
 fn check_apply(&self,intent:&LocalIntent,parent:&Path,authority:&impl Fn(&str,u64)->bool)->Result<()>{ensure!(intent.binding==self.marker.binding&&intent.revision==self.revision,"intent scope changed");self.verify_observation_parent(parent,&intent.parent_id,&intent.relative,authority)}
 /// Execute one selected decision branch, not necessarily one durable write.
 /// Stage and history copy branches may record identity before I/O and then
 /// record verified bytes in a second journal CAS. The caller may repeat after
 /// a fresh policy observation. No remote operation or Pair baseline is touched here.
 /// An unknown occupied name, incomplete copy, or missing receipt is preserved.
 pub fn execute_one(&self,intent:&LocalIntent,source:Option<&VerifiedStage>,journal:&mut impl LocalApplyJournal,kind:RunKind,authority:&impl Fn(&str,u64)->bool,limit:u64)->Result<ApplyReceipt>{
  if !intent.valid()||intent.binding!=self.marker.binding{return Ok(ApplyReceipt::Conflict)}
  if intent.revision!=self.revision||!authority(&intent.relative,self.revision){return Ok(ApplyReceipt::Deferred)}
  let p=self.paths_for(intent,authority)?;let record=match journal.load(&intent.id)?{Some(r)=>{ensure!(r.intent==*intent&&r.valid(),"journal intent mismatch");r},None if kind==RunKind::Normal=>{let r=journal.begin(intent)?;ensure!(r.intent==*intent&&r.valid()&&r.stage_file_id.is_none()&&r.archive_file_id.is_none()&&!r.committed,"invalid fresh intent receipt");r},None=>return Ok(ApplyReceipt::Conflict)};
  let expected=match &intent.expected{Expected::Missing=>None,Expected::File(x)=>Some(x)};let desired=match &intent.desired{Desired::File(x)=>Some(x),Desired::Remove=>None};
  if expected.is_some_and(|x|x.content.size>limit)||desired.is_some_and(|x|x.size>limit){return Ok(ApplyReceipt::Deferred)}
  let step=self.next_step(&record,limit,kind,authority)?;
  match step{
   Step::CreateStage=>{let incoming=source.context("verified incoming stage required")?;let wanted=desired.context("stage desired bytes missing")?;self.recheck_stage(incoming,&intent.relative,authority)?;ensure!(&incoming.exact.content==wanted,"source intent mismatch");let mut src=Self::lock_exact(&incoming.path,&incoming.exact,true)?;let original=if let Some(old)=expected{Some(Self::lock_exact(&p.active,old,false)?)}else{ensure!(missing(&p.active),"target occupied");None};self.check_apply(intent,&p.parent,authority)?;let mut file=if let Some(ref old)=original{if security::private_file_locked(old).is_ok()&&security::acl_is_protected(old)?{security::create_private_replacement_locked(old,&p.stage)?}else{security::open_move_locked(&p.stage,true)?}}else{security::open_move_locked(&p.stage,true)?};let acl=security::acl_fingerprint_handle(&file)?;if expected.is_some_and(|x|x.acl!=acl){security::delete_locked(&file)?;return Ok(ApplyReceipt::Conflict)}let mut next=record.clone();next.stage_file_id=Some(security::locked_id(&file)?);next.stage_acl=Some(acl);let reserved=Self::advance(journal,&record,next)?;self.check_apply(intent,&p.parent,authority)?;let exact=Self::copy_exact(&mut src,&mut file,wanted)?;let mut next=reserved.clone();next.stage=Some(exact);Self::advance(journal,&reserved,next)?;Ok(ApplyReceipt::Pending)}
   Step::CopyPrivateHistory=>{let old=expected.context("archive expected bytes missing")?;let mut original=Self::lock_exact(&p.active,old,false)?;self.check_apply(intent,&p.parent,authority)?;let mut file=security::open_move_locked(&p.archive,true)?;security::private_file_locked(&file)?;let mut next=record.clone();next.archive_file_id=Some(security::locked_id(&file)?);let reserved=Self::advance(journal,&record,next)?;self.check_apply(intent,&p.parent,authority)?;let exact=Self::copy_exact(&mut original,&mut file,&old.content)?;security::private_file_locked(&file)?;ensure!(exact.file_id!=old.file_id,"history not independent");let mut next=reserved.clone();next.archive=Some(exact);Self::advance(journal,&reserved,next)?;Ok(ApplyReceipt::Pending)}
   Step::RecordStage=>{let id=record.stage_file_id.as_deref().context("unknown occupied stage")?;let acl=record.stage_acl.as_deref().context("unknown stage ACL")?;let wanted=desired.context("stage bytes missing")?;let mut file=security::open_move_locked(&p.stage,false)?;let exact=Self::exact_handle(&mut file,wanted.size)?;ensure!(exact.file_id==id&&exact.acl==acl&&exact.content==*wanted,"stage fact changed");let _original=if let Some(old)=expected{Some(Self::lock_exact(&p.active,old,false)?)}else{ensure!(missing(&p.active),"target occupied");None};self.check_apply(intent,&p.parent,authority)?;let mut next=record.clone();next.stage=Some(exact);Self::advance(journal,&record,next)?;Ok(ApplyReceipt::Pending)}
   Step::RecordPrivateHistory=>{let id=record.archive_file_id.as_deref().context("unknown occupied history")?;let old=expected.context("history before missing")?;let _original=Self::lock_exact(&p.active,old,false)?;let mut f=security::private_archive_locked(&p.archive)?;let exact=Self::exact_handle(&mut f,old.content.size)?;ensure!(exact.file_id==id&&exact.file_id!=old.file_id&&exact.content==old.content,"history fact changed");self.check_apply(intent,&p.parent,authority)?;let mut next=record.clone();next.archive=Some(exact);Self::advance(journal,&record,next)?;Ok(ApplyReceipt::Pending)}
   Step::QuarantineOriginal=>{let old=expected.context("quarantine requires original")?;let archive=record.archive.as_ref().context("private history unverified")?;let _history=Self::lock_exact(&p.archive,archive,true)?;ensure!(archive.file_id!=old.file_id&&archive.content==old.content,"history not independent");let original=Self::lock_exact(&p.active,old,false)?;let _stage=if let Some(x)=&record.stage{Some(Self::lock_exact(&p.stage,x,false)?)}else{ensure!(intent.remove_approved&&desired.is_none(),"unverified stage");None};self.check_apply(intent,&p.parent,authority)?;security::rename_locked(&original,&p.held)?;Ok(ApplyReceipt::Pending)}
   Step::PublishStage=>{let exact=record.stage.as_ref().context("stage unverified")?;let stage=Self::lock_exact(&p.stage,exact,false)?;let _old=if let Some(old)=expected{Some(Self::lock_exact(&p.held,old,false)?)}else{None};let _history=if let Some(h)=&record.archive{Some(Self::lock_exact(&p.archive,h,true)?)}else{ensure!(expected.is_none(),"history unverified");None};self.check_apply(intent,&p.parent,authority)?;security::rename_locked(&stage,&p.active)?;Ok(ApplyReceipt::Pending)}
   Step::RestoreOriginal=>{let old=expected.context("original identity missing")?;let held=Self::lock_exact(&p.held,old,false)?;self.check_apply(intent,&p.parent,authority)?;security::rename_locked(&held,&p.active)?;Ok(ApplyReceipt::Deferred)}
   Step::CommitNew=>{let exact=record.stage.as_ref().context("published identity missing")?;let _active=Self::lock_exact(&p.active,exact,false)?;let _history=if let Some(h)=&record.archive{Some(Self::lock_exact(&p.archive,h,true)?)}else{ensure!(expected.is_none(),"history unverified");None};let _held=if !missing(&p.held){Some(Self::lock_exact(&p.held,expected.context("unexpected held original")?,false)?)}else{None};self.check_apply(intent,&p.parent,authority)?;journal.commit_actual(&intent.id,record.epoch,Some(exact))?;let committed=journal.load(&intent.id)?.context("commit readback missing")?;ensure!(committed.valid()&&committed.committed&&committed.intent==*intent&&committed.epoch>record.epoch&&committed.stage==record.stage&&committed.archive==record.archive&&committed.stage_file_id==record.stage_file_id&&committed.archive_file_id==record.archive_file_id,"commit readback mismatch");Ok(ApplyReceipt::Pending)}
   Step::CommitRemoval=>{ensure!(intent.remove_approved&&desired.is_none()&&kind==RunKind::Normal,"removal not authorized");let old=expected.context("remove original missing")?;let _held=Self::lock_exact(&p.held,old,false)?;let _history=Self::lock_exact(&p.archive,record.archive.as_ref().context("private history unverified")?,true)?;self.check_apply(intent,&p.parent,authority)?;ensure!(missing(&p.active),"target recreated");journal.commit_actual(&intent.id,record.epoch,None)?;let committed=journal.load(&intent.id)?.context("removal receipt missing")?;ensure!(committed.valid()&&committed.committed&&committed.intent==*intent&&committed.epoch>record.epoch&&committed.stage==record.stage&&committed.archive==record.archive&&committed.stage_file_id==record.stage_file_id&&committed.archive_file_id==record.archive_file_id,"removal readback mismatch");Ok(ApplyReceipt::Pending)}
   Step::RemoveVerifiedQuarantine=>{ensure!(record.committed,"local receipt not committed");let _history=Self::lock_exact(&p.archive,record.archive.as_ref().context("history missing")?,true)?;let _active=if let Some(x)=&record.stage{Some(Self::lock_exact(&p.active,x,false)?)}else{ensure!(intent.remove_approved&&missing(&p.active),"remove target changed");None};let held=Self::lock_exact(&p.held,expected.context("unexpected held object")?,false)?;self.check_apply(intent,&p.parent,authority)?;if record.stage.is_none(){ensure!(missing(&p.active),"remove target recreated")}security::delete_locked(&held)?;drop(held);journal.finish_cleanup(&intent.id,record.epoch)?;Ok(ApplyReceipt::Committed(record.stage.clone()))}
   Step::Complete=>{ensure!(record.committed,"local receipt not committed");let _active=if let Some(x)=&record.stage{Some(Self::lock_exact(&p.active,x,false)?)}else{ensure!(intent.remove_approved&&missing(&p.active),"remove target changed");None};let _history=if let Some(h)=&record.archive{Some(Self::lock_exact(&p.archive,h,true)?)}else{ensure!(expected.is_none(),"history missing");None};self.check_apply(intent,&p.parent,authority)?;ensure!(missing(&p.held)&&missing(&p.stage),"cleanup namespace changed");journal.finish_cleanup(&intent.id,record.epoch)?;Ok(ApplyReceipt::Committed(record.stage.clone()))}
   Step::RetainUnchangedForReplan|Step::Deferred=>Ok(ApplyReceipt::Deferred),Step::Conflict=>Ok(ApplyReceipt::Conflict),Step::MoveSameParentNoReplace|Step::CommitMove=>Ok(ApplyReceipt::Deferred),
  }
 }
}

/* Test-only physical NTFS and durable SQLite fixtures, each in a fresh TempDir. */
#[cfg(all(windows, test))]
mod actual_local_apply {
 use super::*;
 use rusqlite::{Connection,params,OptionalExtension};
 use crate::local_apply_contract::{LocalBytes,LocalIntent,LocalApplyJournal,ApplyRecord,Expected,Desired,ApplyReceipt,RunKind,LocalObservation};
 use std::cell::Cell;
 struct Journal(Connection);
 impl Journal {
  fn open(path:&Path)->Result<Self> {
   let c=Connection::open(path)?;
   c.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;
   CREATE TABLE IF NOT EXISTS ops(id TEXT PRIMARY KEY, epoch INTEGER NOT NULL, record TEXT NOT NULL, receipt TEXT, cleaned INTEGER NOT NULL DEFAULT 0);")?;
   Ok(Self(c))
  }
  fn row(&self,id:&str)->Result<(Option<String>,i64)>{
   Ok(self.0.query_row("SELECT receipt,cleaned FROM ops WHERE id=?",[id],|r|Ok((r.get(0)?,r.get(1)?)))?)
  }
 }
 impl LocalApplyJournal for Journal {
  fn load(&self,id:&str)->Result<Option<ApplyRecord>> {
   let row:Option<String>=self.0.query_row("SELECT record FROM ops WHERE id=?",[id],|r|r.get(0)).optional()?;
   row.map(|s|serde_json::from_str(&s).map_err(Into::into)).transpose()
  }
  fn begin(&mut self,i:&LocalIntent)->Result<ApplyRecord>{
   let r=ApplyRecord{intent:i.clone(),epoch:1,stage_file_id:None,stage_acl:None,archive_file_id:None,stage:None,archive:None,committed:false};
   ensure!(r.valid(),"invalid intent");
   self.0.execute("INSERT INTO ops(id,epoch,record) VALUES(?,?,?)",params![i.id,1i64,serde_json::to_string(&r)?])?;
   Ok(r)
  }
  fn compare_advance(&mut self,id:&str,epoch:u64,next:&ApplyRecord)->Result<()>{
   let old=self.load(id)?.context("missing prior row")?;
   ensure!(old.epoch==epoch&&old.intent==next.intent&&next.epoch>epoch&&next.valid(),"bad CAS");
   ensure!(self.0.execute("UPDATE ops SET epoch=?,record=? WHERE id=? AND epoch=? AND receipt IS NULL",params![i64::try_from(next.epoch)?,serde_json::to_string(next)?,id,i64::try_from(epoch)?])?==1,"CAS conflict");Ok(())
  }
  fn commit_actual(&mut self,id:&str,epoch:u64,actual:Option<&LocalExact>)->Result<()>{
   let mut r=self.load(id)?.context("missing commit row")?;
   ensure!(r.epoch==epoch&&!r.committed&&r.stage.as_ref()==actual,"bad receipt");
   r.committed=true;r.epoch=r.epoch.checked_add(1).context("overflow")?;
   ensure!(r.valid(),"invalid committed record");
   ensure!(self.0.execute("UPDATE ops SET epoch=?,record=?,receipt=? WHERE id=? AND epoch=? AND receipt IS NULL",params![i64::try_from(r.epoch)?,serde_json::to_string(&r)?,serde_json::to_string(&actual)?,id,i64::try_from(epoch)?])?==1,"commit CAS conflict");Ok(())
  }
  fn finish_cleanup(&mut self,id:&str,epoch:u64)->Result<()>{
   ensure!(self.0.execute("UPDATE ops SET cleaned=1 WHERE id=? AND epoch=? AND receipt IS NOT NULL",params![id,i64::try_from(epoch)?])?==1,"cleanup CAS conflict");Ok(())
  }
 }
 fn bytes(data:&[u8])->LocalBytes{LocalBytes{size:data.len() as u64,digest:blake3::hash(data).to_hex().to_string()}}
 const OLD:&[u8]=b"original synthesised bytes"; const NEW:&[u8]=b"new synthesised bytes";
 const LIM:u64=4096;
 fn allow(_: &str,revision:u64)->bool{revision==7}
 struct Fixture{_tmp:tempfile::TempDir,root:PathBuf,state:PathBuf,db:PathBuf,scope:LocalApplyScope}
 impl Fixture {
  fn create()->Result<Self>{
   let tmp=tempfile::Builder::new().prefix("cloudsync-localapply-test-").tempdir()?;let root=tmp.path().join("root");let state=tmp.path().join("state");fs::create_dir(&root)?;fs::create_dir(&state)?;
   let scope=LocalApplyScope::open(&root,&state,&"a".repeat(64),7,true)?;
   let db=state.join("test-journal.sqlite");Ok(Self{_tmp:tmp,root,state,db,scope})
  }
  fn reopen(&self)->Result<LocalApplyScope>{LocalApplyScope::open(&self.root,&self.state,&"a".repeat(64),7,false)}
  fn intent(&self,expected:Expected,desired:Desired,remove:bool)->Result<LocalIntent>{
   Ok(LocalIntent{id:"1".repeat(64),binding:"a".repeat(64),relative:"file.txt".into(),revision:7,parent_id:security::identity(self.scope.root(),true)?,expected,desired,remove_approved:remove})
  }
  fn old(&self)->Result<LocalExact>{security::fixture_write_owned_file(&self.root.join("file.txt"),OLD)?;match self.scope.observe("file.txt",LIM,&allow)?{LocalObservation::Exact(x)=>Ok(x),_=>anyhow::bail!("old unobservable")}}
  fn stage(&self)->Result<VerifiedStage>{
   let id="2".repeat(64);let p=self.scope.incoming_path(&id,&allow,"file.txt")?;
   let mut f=security::open_move_locked(&p,true)?;f.write_all(NEW)?;f.sync_all()?;drop(f);
   self.scope.accept_stage(&id,"file.txt",&bytes(NEW),&allow)
  }
  fn run(&self,intent:&LocalIntent,stage:Option<&VerifiedStage>,kind:RunKind)->Result<ApplyReceipt>{
   // Close/reopen DB and physical scope on EVERY step, including recovery.
   let scope=self.reopen()?;let mut j=Journal::open(&self.db)?;
   scope.execute_one(intent,stage,&mut j,kind,&allow,LIM)
  }
  fn until_done(&self,intent:&LocalIntent,stage:Option<&VerifiedStage>)->Result<ApplyReceipt>{
   for _ in 0..12{let r=self.run(intent,stage,RunKind::Normal)?;if !matches!(r,ApplyReceipt::Pending){return Ok(r)}}anyhow::bail!("too many steps")
  }
 }
 #[test]
 fn scope_marker_current_user_owner_and_existing_object_untouched()->Result<()>{
  let f=Fixture::create()?;
  let path=f.scope.history.join(MARKER);
  let (id,acl)= {let marker=security::private_archive_locked(&path)?;
   (security::locked_id(&marker)?,security::acl_fingerprint_handle(&marker)?)};
  let bytes=fs::read(&path)?;
  assert!(security::create_localapply_scope_marker(&path).is_err());
  let reopened=f.reopen()?;
  assert_eq!(reopened.marker,f.scope.marker);
  let marker=security::private_archive_locked(&path)?;
  assert_eq!(security::locked_id(&marker)?,id);
  assert_eq!(security::acl_fingerprint_handle(&marker)?,acl);
  drop(marker);
  assert_eq!(fs::read(&path)?,bytes);
  Ok(())
 }
 #[test]fn actual_create_reopen_no_history()->Result<()> {
  let f=Fixture::create()?; let i=f.intent(Expected::Missing,Desired::File(bytes(NEW)),false)?;let s=f.stage()?;
  let r=f.until_done(&i,Some(&s))?;assert!(matches!(r,ApplyReceipt::Committed(Some(_))));
  assert_eq!(fs::read(f.root.join("file.txt"))?,NEW);assert_eq!(Journal::open(&f.db)?.row(&i.id)?.1,1);
  Ok(())
 }
 #[test]fn actual_replace_preserves_acl_and_copy_history()->Result<()> {
  let f=Fixture::create()?;let old=f.old()?;let i=f.intent(Expected::File(old.clone()),Desired::File(bytes(NEW)),false)?;let s=f.stage()?;
  let r=f.until_done(&i,Some(&s))?;let ApplyReceipt::Committed(Some(new))=r else{anyhow::bail!("not committed")};
  assert_eq!(new.acl,old.acl);assert_ne!(new.file_id,old.file_id);
  let p=f.scope.paths_for(&i,&allow)?;assert_eq!(fs::read(&p.archive)?,OLD);
  let hist=Journal::open(&f.db)?.load(&i.id)?.context("receipt")?.archive.context("history")?;assert_ne!(hist.file_id,old.file_id);
  assert_eq!(fs::read(&p.active)?,NEW);assert!(!p.held.exists());Ok(())
 }
 #[test]fn actual_restart_at_quarantine_recovers_old()->Result<()> {
  let f=Fixture::create()?;let old=f.old()?;let i=f.intent(Expected::File(old.clone()),Desired::Remove,true)?;
  let p=f.scope.paths_for(&i,&allow)?;
  assert_eq!(f.run(&i,None,RunKind::Normal)?,ApplyReceipt::Pending);
  assert_eq!(f.run(&i,None,RunKind::Normal)?,ApplyReceipt::Pending);assert!(!p.active.exists());assert_eq!(fs::read(&p.held)?,OLD);
  assert_eq!(f.run(&i,None,RunKind::Recovery)?,ApplyReceipt::Deferred);
  assert_eq!(fs::read(&p.active)?,OLD);assert!(!p.held.exists());assert_eq!(fs::read(&p.archive)?,OLD);
  assert!(Journal::open(&f.db)?.row(&i.id)?.0.is_none());Ok(())
 }
 #[test]fn actual_remove_approved_null_receipt()->Result<()> {
  let f=Fixture::create()?;let old=f.old()?;let i=f.intent(Expected::File(old),Desired::Remove,true)?;
  assert_eq!(f.until_done(&i,None)?,ApplyReceipt::Committed(None));
  let p=f.scope.paths_for(&i,&allow)?;assert!(!p.active.exists());assert_eq!(fs::read(&p.archive)?,OLD);
  assert_eq!(Journal::open(&f.db)?.row(&i.id)?,(Some("null".into()),1));Ok(())
 }
 #[test]fn actual_unowned_exact_sibling_preserved()->Result<()> {
  let f=Fixture::create()?;let old=f.old()?;let i=f.intent(Expected::File(old),Desired::File(bytes(NEW)),false)?;
  let p=f.scope.paths_for(&i,&allow)?;fs::write(&p.stage,NEW)?;
  let s=f.stage()?;
  assert_eq!(f.run(&i,Some(&s),RunKind::Normal)?,ApplyReceipt::Conflict);
  assert_eq!(fs::read(&p.active)?,OLD);assert_eq!(fs::read(&p.stage)?,NEW);assert!(!p.archive.exists());Ok(())
 }
 #[test]fn actual_hardlink_active_observation_blocked()->Result<()> {
  let f=Fixture::create()?;f.old()?;fs::hard_link(f.root.join("file.txt"),f.root.join("alias.txt"))?;
  assert_eq!(f.scope.observe("file.txt",LIM,&allow)?,LocalObservation::Blocked);
  assert_eq!(fs::read(f.root.join("file.txt"))?,OLD);assert_eq!(fs::read(f.root.join("alias.txt"))?,OLD);Ok(())
 }
 #[test]fn actual_revoked_missing_never_assumed()->Result<()> {
  let f=Fixture::create()?;let n=Cell::new(0);let auth=|_:&str,_:u64| {let v=n.get();n.set(v+1);v==0};
  assert_eq!(f.scope.observe("missing.txt",LIM,&auth)?,LocalObservation::Blocked);assert!(n.get()>=2);Ok(())
 }
 #[test]fn actual_scope_binding_mismatch_rejected()->Result<()> {
  let f=Fixture::create()?;let other=f._tmp.path().join("other");fs::create_dir(&other)?;
  assert!(LocalApplyScope::open(&other,&f.state,&"a".repeat(64),7,false).is_err());
  assert_eq!(f.reopen()?.root(),f.scope.root());Ok(())
 }
}

#[cfg(test)]
#[path="local_apply_held_sibling_fixture.rs"]
mod held_sibling_fixture;
