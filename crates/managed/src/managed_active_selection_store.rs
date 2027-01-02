//! Prospective private active-record store, no production caller.
//! Borrow the actual existing IndexDb sync.lock; no new lock namespace.
use super::*;
use crate::managed_active_selection_contract::{ActiveSelectionRecord,ActivationConfirmation,ReviewedScope,ReviewReceipt,ACTIVE_PREFIX,ACTIVE_RECORD_LIMIT,ACTIVE_REVISION_LIMIT};
use std::{io::{Read,Write,Seek,SeekFrom},os::windows::ffi::OsStrExt};
const STAGE_PREFIX:&str=".cloudsync-managed-active-selection-stage-v1-";
const HISTORY_LIMIT:usize=64*1024*1024;
const STAGE_COUNT_LIMIT:usize=16;

#[derive(PartialEq,Eq)]
struct History{
 latest:Option<ActiveSelectionRecord>,
 bytes:usize,
 identities:Vec<(u64,String)>,
}
#[cfg(test)]
pub(super) struct FixtureRevisionExpectation{history:History,scope:String,lock_id:String}
pub(super) struct ActiveStore<'a>{
 session:&'a ManagedSession,
 index:&'a IndexDb,
 root:PathBuf,
 identity:String,
 scope:String,
 lock_id:String,
 _root_lease:fs::File,
}
// Prospective read-only revision witness borrowing the actual store and
// therefore its existing IndexDb sync.lock. No production consumer.
pub(super) struct ActiveRevisionLease<'store,'session>{
 store:&'store ActiveStore<'session>,
 history:History,
 gate:cloudsync_engine::managed_scope_gate::ManagedScopeGate,
}
// Prospective selected-pass witness owns the state-root lease, not a borrow
// of the mutable IndexDb. A short read-only reborrow verifies the *same*
// live index epoch before each future engine boundary. No shipping caller.
// This is not operation authority: actual item/version, parent and provider
// checks still belong to the existing operation immediately at mutation.
pub(super) struct SelectedPassWitness{
 epoch:[u8;16],
 history:History,
 scope:String,
 lock_id:String,
 state_id:String,
 gate:cloudsync_engine::managed_scope_gate::ManagedScopeGate,
 initial:active_selection_preflight::Observation,
 _state_lease:fs::File,
}
impl SelectedPassWitness{
 // None/no record or explicit All does not allocate an epoch or change the
 // existing sync semantics. Caller must already hold the genuine sync lock.
 pub(super) fn begin(session:&ManagedSession,index:&mut IndexDb)->Result<Option<Self>>{
   ensure!(index.scope_epoch.is_none(),"managed selected pass epoch already started");
   let (history,scope,lock_id,state_id,gate,initial,state_lease)={
     let store=ActiveStore::open(session,index)?;
     let history=store.history()?;
     let Some(record)=history.latest.as_ref() else{return Ok(None)};
     if matches!(record.selection(),cloudsync_base::allow_roots::Selection::All){return Ok(None)}
     let gate=cloudsync_engine::managed_scope_gate::ManagedScopeGate::checked(Some(record.selection().clone()))?;
     ensure!(gate.only_roots().is_some(),"managed selected pass requires explicit nonempty roots");
     let initial=active_selection_preflight::observe(session,index,&gate,&session.sync_catalog()?,false,None)?;
     active_selection_preflight::verify_current(session,index,&initial)?;
     ensure!(store.history()?==history,"managed selected history changed before pass");
     (history,store.scope,store.lock_id,store.identity,gate,initial,store._root_lease)
   };
   let mut epoch=[0u8;16];getrandom::fill(&mut epoch).map_err(|_|anyhow::anyhow!("managed selected pass epoch unavailable"))?;
   index.scope_epoch=Some(epoch);
   let result=Self{epoch,history,scope,lock_id,state_id,gate,initial,_state_lease:state_lease};
   // Failed final verification or dropped witness poisons this in-memory epoch.
   // The caller must stop this pass and reopen the actual lock, never reset it.
   result.verify_initial(session,index)?;Ok(Some(result))
 }
 pub(super) fn revision(&self)->u64{self.history.latest.as_ref().map_or(0,|r|r.revision())}
 pub(super) fn verify_current(&self,session:&ManagedSession,index:&IndexDb)->Result<()>{
   ensure!(index.scope_epoch==Some(self.epoch),"managed selected pass epoch changed; reopen");
   let store=ActiveStore::open(session,index)?;
   ensure!(store.scope==self.scope&&store.lock_id==self.lock_id&&store.identity==self.state_id,"managed selected pass binding changed");
   ensure!(store.history()?==self.history,"managed selected pass revision changed; reopen");
   Ok(())
 }
 // Separate initial full-inventory proof: use once before any reconciliation.
 // Later mutations change inventory/catalog normally; do not treat that as
 // scope omission or reuse this initial snapshot as an operation grant.
 pub(super) fn verify_initial(&self,session:&ManagedSession,index:&IndexDb)->Result<()>{
   self.verify_current(session,index)?;
   active_selection_preflight::verify_current(session,index,&self.initial)?;
   self.verify_current(session,index)
 }
 pub(super) fn file(&self,session:&ManagedSession,index:&IndexDb,path:&str,excluded:bool)->Result<bool>{
   self.verify_current(session,index)?;self.gate.file(path,excluded)
 }
 pub(super) fn directory(&self,session:&ManagedSession,index:&IndexDb,path:&str,excluded:bool)->Result<cloudsync_engine::managed_scope_gate::DirectoryAdmission>{
   self.verify_current(session,index)?;self.gate.directory(path,excluded)
 }
}
const CLASSIFY_BATCH_ITEMS:usize=4096;
const CLASSIFY_BATCH_PATH_BYTES:usize=1024*1024;
#[derive(Clone,Copy)]
pub(super) enum ScopeBatchItem<'a>{
 File{path:&'a str,existing_exclusion:bool},
 Directory{path:&'a str,existing_exclusion:bool},
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(super) enum ScopeBatchDecision{
 File(bool),
 Directory(cloudsync_engine::managed_scope_gate::DirectoryAdmission),
}
fn batch_item_path<'a>(item:&ScopeBatchItem<'a>)->&'a str{
 match item{ScopeBatchItem::File{path,..}|ScopeBatchItem::Directory{path,..}=>path}
}
fn check_batch_bound(items:&[ScopeBatchItem<'_>])->Result<()>{
 ensure!(items.len()<=CLASSIFY_BATCH_ITEMS,"managed scope classification batch item limit");
 let mut bytes=0usize;
 for item in items{
   let path=batch_item_path(item);
   ensure!(path.len()<=8192,"managed scope classification path limit");
   bytes=bytes.checked_add(path.len()).context("managed scope classification batch size overflow")?;
   ensure!(bytes<=CLASSIFY_BATCH_PATH_BYTES,"managed scope classification batch byte limit");
 }
 Ok(())
}
impl ActiveRevisionLease<'_,'_>{
 pub(super) fn revision(&self)->u64{self.history.latest.as_ref().map_or(0,|r|r.revision())}
 pub(super) fn selection(&self)->cloudsync_base::allow_roots::Selection{
   self.history.latest.as_ref().map_or(cloudsync_base::allow_roots::Selection::All,|r|r.selection().clone())
 }
 pub(super) fn verify_current(&self)->Result<()>{
   self.store.verify()?;
   ensure!(self.store.session.selection_preview_context()?.profile_scope==self.store.scope,"managed active revision profile changed");
   ensure!(self.store.history()?==self.history,"managed active revision changed; reopen");
   Ok(())
 }
 // Scratch-only, ordered observations. No item authorization, parent proof,
 // sync mutation, or reuse after this observation boundary is implied.
 pub(super) fn classify_batch(&self,items:&[ScopeBatchItem<'_>])->Result<Vec<ScopeBatchDecision>>{
   self.classify_batch_inner(items,||Ok(()))
 }
 fn classify_batch_inner(&self,items:&[ScopeBatchItem<'_>],before_final:impl FnOnce()->Result<()>)->Result<Vec<ScopeBatchDecision>>{
   check_batch_bound(items)?;
   self.verify_current()?;
   let mut scratch=Vec::with_capacity(items.len());
   for item in items{
      scratch.push(match *item{
       ScopeBatchItem::File{path,existing_exclusion}=>ScopeBatchDecision::File(self.gate.file(path,existing_exclusion)?),
       ScopeBatchItem::Directory{path,existing_exclusion}=>ScopeBatchDecision::Directory(self.gate.directory(path,existing_exclusion)?),
      });
   }
   before_final()?;
   self.verify_current()?;
   Ok(scratch)
 }
 #[cfg(test)]
 pub(super) fn fixture_classify_batch_reobserve(&self,items:&[ScopeBatchItem<'_>],before_final:impl FnOnce()->Result<()>)->Result<Vec<ScopeBatchDecision>>{
   self.classify_batch_inner(items,before_final)
 }
 // These prospective filters are not provider authority. A future actual
 // content/preview engine must retain this same lock, independently qualify
 // each item and check the current revision at its mutation boundaries.
 pub(super) fn file(&self,path:&str,existing_exclusion:bool)->Result<bool>{
   self.verify_current()?;self.gate.file(path,existing_exclusion)
 }
 pub(super) fn directory(&self,path:&str,existing_exclusion:bool)->Result<cloudsync_engine::managed_scope_gate::DirectoryAdmission>{
   self.verify_current()?;self.gate.directory(path,existing_exclusion)
 }
}

// Called only under the existing live IndexDb sync.lock. No-record workspaces
// retain legacy behavior: scan names only; do not open or initialize an active
// store unless a reserved record/stage is actually observed. Existing aliases
// and unreadable/unknown histories fail closed instead of becoming All.
pub(super) fn active_namespace(session:&ManagedSession)->Result<(bool,bool)>{
 let mut records=false;let mut stages=false;
 let (state,profile)=session.read_current_profile()?;ensure!(state==session.state&&profile==session.profile,"managed active state binding changed");
 security::private_dir(&session.state)?;ensure!(security::identity(&session.state,true)?==session.profile.state_id,"managed active state identity changed");
 for entry in fs::read_dir(&session.state)?{
   let name=entry?.file_name();
   let prefix=|p:&str|name.encode_wide().take(p.len()).map(|u|if (65..=90).contains(&u){u+32}else{u}).eq(p.bytes().map(u16::from));
   records|=prefix(ACTIVE_PREFIX);stages|=prefix(STAGE_PREFIX);
 }
 ensure!(security::identity(&session.state,true)?==session.profile.state_id,"managed active state identity changed");Ok((records,stages))
}
pub(super) fn guard_ordinary(session:&ManagedSession,index:&IndexDb)->Result<()>{
 index.check_history_dirs()?;security::locked_path_matches(&index._lock,&index.root.join("sync.lock"))?;
 let(records,stages)=active_namespace(session)?;
 if !records&&!stages{return Ok(())}
 let store=ActiveStore::open(session,index)?;
 let record=store.latest()?.context("managed active selection publication uncertain; inspect before ordinary sync")?;
 ensure!(!stages&&matches!(record.selection(),cloudsync_base::allow_roots::Selection::All),"managed active selection requires explicit selected sync; unrestricted sync and preview are held");
 Ok(())
}

impl<'a> ActiveStore<'a>{
 pub(super) fn open(session:&'a ManagedSession,index:&'a IndexDb)->Result<Self>{
   // Future caller must have acquired the existing index lock; do not
   // instantiate IndexDb or create/reinitialize any state here.
   let root=session.state.clone();let identity=session.profile.state_id.clone();
   ensure!(root.is_absolute()&&root.canonicalize()?==root,"managed active state path invalid");
   security::private_dir(&root)?;security::local_ntfs(&root)?;
   let lease=security::hold_managed_operation_directory(&root)?;
   let scope=session.selection_preview_context()?.profile_scope;
   let lock_id=security::locked_id(&index._lock)?;
   let store=Self{session,index,root,identity,scope,lock_id,_root_lease:lease};
   store.verify()?;Ok(store)
 }
 fn verify(&self)->Result<()>{
   let s=self.session;let i=self.index;
   ensure!(i.root==s.profile.workspace.join(INDEX_NAME),"managed active index binding changed");
   i.check_history_dirs()?;
   security::locked_path_matches(&i._lock,&i.root.join("sync.lock"))?;
   ensure!(security::locked_id(&i._lock)?==self.lock_id,"managed active sync lock identity changed");
   let marker:IndexMarker=read_json(&i.root.join("index-marker.json"))?;
   ensure!(marker==IndexMarker{schema:1,repo_id:s.profile.public.repo_id.clone(),workspace_id:s.profile.workspace_id.clone()},"managed active index marker changed");
   let (state,profile)=s.read_current_profile()?;
   ensure!(state==self.root&&profile==s.profile,"managed active profile changed");
   security::private_dir(&self.root)?;
   ensure!(security::identity(&self.root,true)?==self.identity,"managed active state identity changed");
   s.authority.work_ok()?;Ok(())
 }
 fn path(&self,revision:u64)->PathBuf{self.root.join(format!("{ACTIVE_PREFIX}{revision:020}"))}
 fn parent(&self,path:&Path)->Result<security::ReplacementAckParentLease>{
   security::ReplacementAckParentLease::open(&self.root,&self.identity,path,&self.identity)
 }
 fn stage_capacity(&self)->Result<()>{
   self.verify()?;let mut count=0usize;let mut bytes=0usize;
   for entry in fs::read_dir(&self.root)?{let entry=entry?;let name=entry.file_name();
     let folded=name.encode_wide().take(STAGE_PREFIX.len()).map(|u|if (65..=90).contains(&u){u+32}else{u});
     if !folded.eq(STAGE_PREFIX.bytes().map(u16::from)){continue}
     let name=name.to_str().context("managed active stage filename invalid")?;let leaf=name.strip_prefix(STAGE_PREFIX).context("managed active stage filename alias")?;
     ensure!(leaf.len()==32&&leaf.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')),"managed active stage filename invalid");
     let size=usize::try_from(security::ordinary(&entry.path(),false)?.len())?;
     count=count.checked_add(1).context("managed active stage count overflow")?;bytes=bytes.checked_add(size).context("managed active stage bytes overflow")?;
     ensure!(size<=ACTIVE_RECORD_LIMIT&&count<STAGE_COUNT_LIMIT&&bytes<=STAGE_COUNT_LIMIT*ACTIVE_RECORD_LIMIT,"managed active retained stage bound; inspect without automatic removal");
   }Ok(())
 }

 fn history(&self)->Result<History>{
   self.verify()?;let mut revisions=BTreeSet::new();
   for entry in fs::read_dir(&self.root)?{
      let name=entry?.file_name();
      let folded=name.encode_wide().take(ACTIVE_PREFIX.len()).map(|u|if (65..=90).contains(&u){u+32}else{u});
      if !folded.eq(ACTIVE_PREFIX.bytes().map(u16::from)){continue}
      let name=name.to_str().context("managed active record filename invalid")?;
      let n=name.strip_prefix(ACTIVE_PREFIX).context("managed active record filename case alias")?;
      ensure!(n.len()==20&&n.bytes().all(|b|b.is_ascii_digit()),"managed active record filename invalid");
      let n=n.parse::<u64>()?;
      ensure!(n>0&&n<=ACTIVE_REVISION_LIMIT&&revisions.insert(n),"managed active record filename duplicate/bound");
   }
   ensure!(revisions.iter().copied().eq(1..=revisions.len()as u64),"managed active history gap");
   let mut history=History{latest:None,bytes:0,identities:Vec::new()};
   for n in revisions{
      let path=self.path(n);let parent=self.parent(&path)?;
      let mut file=security::private_archive_locked(&path)?;parent.verify_leaf(&path,&file)?;
      let id=security::locked_id(&file)?;let size=usize::try_from(file.metadata()?.len())?;
      ensure!(size>0&&size<=ACTIVE_RECORD_LIMIT,"managed active history record bound");
      history.bytes=history.bytes.checked_add(size).context("managed active history overflow")?;
      ensure!(history.bytes<=HISTORY_LIMIT,"managed active history bound");
      let mut raw=Vec::with_capacity(size);(&mut file).take(ACTIVE_RECORD_LIMIT as u64+1).read_to_end(&mut raw)?;
      ensure!(raw.len()==size&&security::locked_id(&file)?==id,"managed active record changed during read");
      parent.verify_leaf(&path,&file)?;self.verify()?;
      let record=ActiveSelectionRecord::decode_bounded(&raw)?;
      ensure!(record.revision()==n&&record.profile_scope()==self.scope,"managed active history profile/revision mismatch");
      record.check_link(history.latest.as_ref())?;
      history.latest=Some(record);history.identities.push((n,id));
   }
   self.verify()?;Ok(history)
 }
 #[cfg(test)]
 pub(super) fn fixture_revision_expectation(&self)->Result<FixtureRevisionExpectation>{
   Ok(FixtureRevisionExpectation{history:self.history()?,scope:self.scope.clone(),lock_id:self.lock_id.clone()})
 }
 #[cfg(test)]
 pub(super) fn fixture_verify_revision_expectation(&self,expected:&FixtureRevisionExpectation)->Result<()>{
   ensure!(self.scope==expected.scope&&self.lock_id==expected.lock_id&&self.history()?==expected.history,"scoped preview active revision or lock changed");
   Ok(())
 }
 pub(super) fn latest(&self)->Result<Option<ActiveSelectionRecord>>{Ok(self.history()?.latest)}
 pub(super) fn read_revision_lease(&self)->Result<ActiveRevisionLease<'_,'a>>{
   let history=self.history()?;
   let selection=history.latest.as_ref().map(|r|r.selection().clone());
   let gate=cloudsync_engine::managed_scope_gate::ManagedScopeGate::checked(selection)?;
   let lease=ActiveRevisionLease{store:self,history,gate};lease.verify_current()?;Ok(lease)
 }
 pub(super) fn describe_review(&self,submitted:&[u8])->Result<(ReviewedScope,Option<ActiveSelectionRecord>)>{
   let before=self.history()?;
   let reviewed=ReviewedScope::observe(self.session,submitted,before.latest.as_ref())?;
   ensure!(self.history()?==before,"managed active history changed during review");
   Ok((reviewed,before.latest))
 }
 pub(super) fn review(&self,submitted:&[u8])->Result<ReviewReceipt>{
   Ok(self.describe_review(submitted)?.0.receipt().clone())
 }
 fn no_unresolved(&self)->Result<()>{
   self.verify()?;ensure!(self.index.uploads()?.is_empty()&&self.index.pendings()?.is_empty(),"managed active selection unresolved operations; review later");Ok(())
 }
 // Separate future state operation, not called by production. Publication
 // requires the actual trusted current re-review and expected revision; no
 // caller-provided record or filesystem path is accepted.
 pub(super) fn append(&mut self,submitted:&[u8],confirmation:&ActivationConfirmation)->Result<ActiveSelectionRecord>{
   self.no_unresolved()?;let before=self.history()?;
   let review=ReviewedScope::observe(self.session,submitted,before.latest.as_ref())?;
   let record=review.successor(confirmation,before.latest.as_ref())?;
   let gate=cloudsync_engine::managed_scope_gate::ManagedScopeGate::checked(Some(record.selection().clone()))?;
   let allow_all=matches!(record.selection(),cloudsync_base::allow_roots::Selection::All);
   let admission=if allow_all{active_selection_preflight::observe_restore(self.session,self.index,&self.session.sync_catalog()?,&confirmation.receipt.context)?}else{active_selection_preflight::observe(self.session,self.index,&gate,&self.session.sync_catalog()?,false,Some(&confirmation.receipt.context))?};
   let bytes=serde_json::to_vec(&record)?;
   ensure!(bytes.len()<=ACTIVE_RECORD_LIMIT&&before.bytes.checked_add(bytes.len()).is_some_and(|n|n<=HISTORY_LIMIT),"managed active history publication bound");
   self.stage_capacity()?;
   let dest=self.path(record.revision());let parent=self.parent(&dest)?;
   match fs::symlink_metadata(&dest){Err(e)if e.kind()==std::io::ErrorKind::NotFound=>{},Ok(_)=>anyhow::bail!("managed active revision already occupied"),Err(e)=>return Err(e.into())}
   let mut nonce=[0u8;16];getrandom::fill(&mut nonce).map_err(|_|anyhow::anyhow!("managed active stage unavailable"))?;
   let name=nonce.iter().map(|b|format!("{b:02x}")).collect::<String>();
   let stage=self.root.join(format!("{STAGE_PREFIX}{name}"));
   let mut file=security::open_move_locked(&stage,true)?;security::private_file_locked(&file)?;
   parent.verify_leaf(&stage,&file)?;
   let id=security::locked_id(&file)?;
   file.write_all(&bytes)?;file.sync_all()?;file.seek(SeekFrom::Start(0))?;
   let mut staged=Vec::new();(&mut file).take(ACTIVE_RECORD_LIMIT as u64+1).read_to_end(&mut staged)?;
   ensure!(staged==bytes&&security::locked_id(&file)?==id,"managed active stage bytes changed");
   // Full exact prior chain/physical identities and actual review repeated
   // immediately before existing same-handle Windows no-replace rename.
   ensure!(self.history()?==before,"managed active history changed before publication");
   let fresh=ReviewedScope::observe(self.session,submitted,before.latest.as_ref())?;
   ensure!(fresh.successor(confirmation,before.latest.as_ref())?==record,"managed active review changed before publication");
   self.verify()?;self.no_unresolved()?;
   let current_admission=if allow_all{active_selection_preflight::observe_restore(self.session,self.index,&self.session.sync_catalog()?,&confirmation.receipt.context)?}else{active_selection_preflight::observe(self.session,self.index,&gate,&self.session.sync_catalog()?,false,Some(&confirmation.receipt.context))?};
   ensure!(admission==current_admission,"managed active selection preflight changed before publication");
   parent.verify_leaf(&stage,&file)?;security::private_file_locked(&file)?;
   security::rename_locked(&file,&dest)?;
   parent.verify_leaf(&dest,&file)?;self.verify()?;security::private_file_locked(&file)?;
   ensure!(security::locked_id(&file)?==id,"managed active publication identity changed");
   file.sync_all()?;file.seek(SeekFrom::Start(0))?;
   let mut after=Vec::new();(&mut file).take(ACTIVE_RECORD_LIMIT as u64+1).read_to_end(&mut after)?;
   ensure!(after==bytes,"managed active publication bytes changed");
   parent.verify_leaf(&dest,&file)?;self.verify()?;drop(file);
   active_selection_preflight::verify_current(self.session,self.index,&admission).context("managed active publication admission uncertain; reopen")?;
   let final_review=ReviewedScope::observe(self.session,submitted,before.latest.as_ref()).context("managed active publication review uncertain; reopen")?;
   ensure!(final_review.successor(confirmation,before.latest.as_ref())?==record,"managed active publication review changed; reopen");
   let final_history=self.history()?;let mut expected_ids=before.identities;
   expected_ids.push((record.revision(),id));
   ensure!(final_history.latest.as_ref()==Some(&record)&&final_history.identities==expected_ids,"managed active publication history uncertain; reopen");
   // A post-publication observation failure never revokes/deletes a possibly
   // committed record. Caller must reopen exact active history before retry.
   Ok(record)
 }
}
