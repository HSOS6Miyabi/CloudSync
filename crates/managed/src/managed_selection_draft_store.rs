 //! Local immutable *draft* persistence only. No sync policy is read from this
 //! store, and saving a draft does not authorize any transfer or deletion.
 use std::{collections::BTreeSet,fs,io::{Read,Write,Seek,SeekFrom},path::{Path,PathBuf}};
 use std::os::windows::ffi::OsStrExt;
 use anyhow::{ensure,Context,Result};
 use serde::{Serialize,Deserialize};
 use cloudsync_base::{allow_roots::Selection,managed_local_security as security};
 use super::{ManagedSelectionContext,ManagedSelectionPreview,opaque};
 const PREFIX:&str=".cloudsync-managed-selection-draft-v1-";
 const STAGE_PREFIX:&str=".cloudsync-managed-selection-review-stage-";
 const RECORD_LIMIT:usize=1024*1024+65536;
 const HISTORY_BYTES_LIMIT:usize=64*1024*1024;
 const HISTORY_COUNT_LIMIT:u64=4096;

 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
 #[serde(deny_unknown_fields)]
 pub struct ManagedStoredSelectionDraft{
   pub schema:u32,
   pub revision:u64,
   pub reviewed:ManagedSelectionContext,
   pub selection:Selection,
   pub previous_digest:Option<String>,
   pub digest:String,
 }
 impl ManagedStoredSelectionDraft{
   fn digest_for(&self)->Result<String>{
      let bytes=serde_json::to_vec(&("CloudSync/local-managed-selection-draft-v1",self.schema,self.revision,&self.reviewed,&self.selection,&self.previous_digest))?;
      Ok(blake3::hash(&bytes).to_hex().to_string())
   }
   fn checked(&self,scope:&str,revision:u64,previous:&Option<String>)->Result<()>{
      ensure!(self.schema==1&&revision>0&&self.revision==revision&&self.reviewed.schema==1&&self.reviewed.generation>0&&self.reviewed.profile_scope==scope,"managed draft identity mismatch");
      ensure!(self.previous_digest==*previous&&self.digest==self.digest_for()?,"managed draft digest/chain mismatch");
      ensure!(self.selection.clone().checked().map_err(|e|anyhow::anyhow!("managed draft selection: {e:?}"))?==self.selection,"managed draft is not canonical");
      Ok(())
   }
 }
 #[derive(Debug,Serialize)]
 pub struct ManagedSelectionDraftStatus{
   pub revision:u64,
   pub draft:Option<ManagedStoredSelectionDraft>,
   pub current:ManagedSelectionContext,
   pub review_required:bool,
   pub selection_commit:bool,
   pub active_sync_policy:bool,
 }
 impl ManagedSelectionDraftStatus{
   pub(super) fn new(draft:Option<ManagedStoredSelectionDraft>,current:ManagedSelectionContext)->Result<Self>{
      ensure!(draft.as_ref().is_none_or(|d|d.reviewed.profile_scope==current.profile_scope),"managed draft belongs to a different local profile");
      let revision=draft.as_ref().map_or(0,|d|d.revision);
      let review_required=draft.as_ref().is_some_and(|d|d.reviewed!=current);
      Ok(Self{revision,draft,current,review_required,selection_commit:false,active_sync_policy:false})
   }
 }
 pub(super) struct DraftStore{
   root:PathBuf,
   identity:String,
   scope:String,
   _root_lease:fs::File,
 }
 impl DraftStore{
   pub(super) fn open(root:&Path,identity:&str,scope:&str)->Result<Self>{
      ensure!(opaque(scope)&&root.is_absolute()&&root.canonicalize()?==root,"managed draft root/scope invalid");
      security::private_dir(root)?;security::local_ntfs(root)?;
      let lease=security::hold_managed_operation_directory(root)?;
      let value=Self{root:root.to_owned(),identity:identity.to_owned(),scope:scope.to_owned(),_root_lease:lease};
      value.verify()?;
      Ok(value)
   }
   fn verify(&self)->Result<()>{
      security::private_dir(&self.root)?;
      ensure!(security::identity(&self.root,true)?==self.identity,"managed draft state identity changed");
      Ok(())
   }
   fn path(&self,revision:u64)->PathBuf{self.root.join(format!("{PREFIX}{revision:020}"))}
   fn parent_lease(&self,path:&Path)->Result<security::ReplacementAckParentLease>{
      security::ReplacementAckParentLease::open(&self.root,&self.identity,path,&self.identity)
   }
   fn history(&self)->Result<(Option<ManagedStoredSelectionDraft>,usize)>{
      self.verify()?;
      let mut generations=BTreeSet::new();
      for entry in fs::read_dir(&self.root)?{
         let entry=entry?;let leaf=entry.file_name();
         // NTFS names are normally case-insensitive. A case-only alias or
         // malformed UTF-16 suffix of a reserved record must not look absent.
         let prefix=leaf.encode_wide().take(PREFIX.len()).map(|u|
             if (65..=90).contains(&u){u+32}else{u});
         if !prefix.eq(PREFIX.bytes().map(u16::from)){continue;}
         let leaf=leaf.to_str().context("non-unicode managed draft revision filename")?;
         let s=leaf.strip_prefix(PREFIX).context("managed draft revision filename case alias")?;
         ensure!(s.len()==20&&s.bytes().all(|b|b.is_ascii_digit()),"invalid managed draft revision filename");
         let n=s.parse::<u64>()?;
         ensure!(n>0&&n<=HISTORY_COUNT_LIMIT&&generations.insert(n),"invalid/duplicate managed draft revision");
      }
      ensure!(generations.iter().copied().eq(1..=generations.len() as u64),"managed draft revision gap");
      let mut prior=None;let mut total=0usize;let mut latest=None;
      for n in generations{
         let path=self.path(n);let parent=self.parent_lease(&path)?;
         let mut f=security::private_archive_locked(&path)?;parent.verify_leaf(&path,&f)?;
         let size=usize::try_from(f.metadata()?.len())?;
         ensure!(size>0&&size<=RECORD_LIMIT,"managed draft record bound");
         total=total.checked_add(size).context("managed draft history size overflow")?;
         ensure!(total<=HISTORY_BYTES_LIMIT,"managed draft history bound");
         let mut raw=Vec::with_capacity(size);
         (&mut f).take(RECORD_LIMIT as u64+1).read_to_end(&mut raw)?;
         ensure!(raw.len()==size,"managed draft record length changed");
         parent.verify_leaf(&path,&f)?;self.verify()?;
         let record:ManagedStoredSelectionDraft=serde_json::from_slice(&raw)?;
         record.checked(&self.scope,n,&prior)?;
         prior=Some(record.digest.clone());latest=Some(record);
      }
      self.verify()?;
      Ok((latest,total))
   }
   pub(super) fn latest(&self)->Result<Option<ManagedStoredSelectionDraft>>{Ok(self.history()?.0)}
   /// Publishes only a local draft record at an expected local revision.
   /// A concurrent catalog advance leaves the record tied to its original
   /// review generation; it is never silently re-based or made active.
   pub(super) fn append(&self,expected:u64,current:&ManagedSelectionContext,preview:ManagedSelectionPreview,verify_current:impl FnOnce()->Result<()>)->Result<ManagedStoredSelectionDraft>{
      ensure!(current.schema==1&&current.profile_scope==self.scope&&current==&preview.context,"managed draft needs re-review");
      ensure!(!preview.selection_commit&&!preview.manual_exclusions_applied&&!preview.synced_or_deleted,"invalid managed draft preview observation");
      let(previous,history_bytes)=self.history()?;
      ensure!(previous.as_ref().map_or(0,|d|d.revision)==expected,"managed draft revision changed");
      let revision=expected.checked_add(1).context("managed draft revision overflow")?;
      ensure!(revision<=HISTORY_COUNT_LIMIT,"managed draft history revision bound");
      let previous_digest=previous.map(|d|d.digest);
      let mut record=ManagedStoredSelectionDraft{schema:1,revision,reviewed:current.clone(),selection:preview.selection,previous_digest:previous_digest.clone(),digest:String::new()};
      record.digest=record.digest_for()?;record.checked(&self.scope,revision,&previous_digest)?;
      let bytes=serde_json::to_vec(&record)?;ensure!(bytes.len()<=RECORD_LIMIT,"managed draft record exceeds bound");
      ensure!(history_bytes.checked_add(bytes.len()).is_some_and(|n|n<=HISTORY_BYTES_LIMIT),"managed draft history would exceed bound");
      let dest=self.path(revision);
      let parent=self.parent_lease(&dest)?;
      match fs::symlink_metadata(&dest){Err(e)if e.kind()==std::io::ErrorKind::NotFound=>{},Ok(_)=>anyhow::bail!("managed draft revision already occupied"),Err(e)=>return Err(e.into())}
      let mut nonce=[0u8;16];getrandom::fill(&mut nonce).map_err(|e|anyhow::anyhow!("managed draft random: {e}"))?;
      let token=nonce.iter().map(|b|format!("{b:02x}")).collect::<String>();
      let stage=self.root.join(format!("{STAGE_PREFIX}{token}"));
      // Exact owner-qualified CREATE_NEW and held same-parent no-replace
      // publication. On uncertainty a private stage is retained, not reused.
      let mut f=security::open_move_locked(&stage,true)?;
      security::private_file_locked(&f)?;parent.verify_leaf(&stage,&f)?;
      let id=security::locked_id(&f)?;
      f.write_all(&bytes)?;f.sync_all()?;
      f.seek(SeekFrom::Start(0))?;
      let mut readback=Vec::new();(&mut f).take(RECORD_LIMIT as u64+1).read_to_end(&mut readback)?;
      ensure!(readback==bytes&&security::locked_id(&f)?==id,"managed draft staged bytes changed");
      self.verify()?;parent.verify_leaf(&stage,&f)?;security::private_file_locked(&f)?;
      // Another competing append can win. Never overwrite its record.
      verify_current()?;self.verify()?;parent.verify_leaf(&stage,&f)?;
      security::rename_locked(&f,&dest)?;
      parent.verify_leaf(&dest,&f)?;self.verify()?;security::private_file_locked(&f)?;
      ensure!(security::locked_id(&f)?==id,"managed draft publication identity changed");
      f.sync_all()?;f.seek(SeekFrom::Start(0))?;
      let mut final_readback=Vec::new();(&mut f).take(RECORD_LIMIT as u64+1).read_to_end(&mut final_readback)?;
      ensure!(final_readback==bytes,"managed draft publication bytes changed");
      parent.verify_leaf(&dest,&f)?;self.verify()?;
      Ok(record)
   }
 }

 #[cfg(test)]
 mod tests{
   use super::*;
   use cloudsync_base::allow_roots::Selection;
   fn context(scope:&str,generation:u64)->ManagedSelectionContext{ManagedSelectionContext{schema:1,profile_scope:scope.into(),generation}}
   fn view(c:&ManagedSelectionContext,selection:Selection)->ManagedSelectionPreview{
      use super::super::SelectionCounts;
      ManagedSelectionPreview{context:c.clone(),selection,files:SelectionCounts::default(),explicit_directories:SelectionCounts::default(),selection_commit:false,manual_exclusions_applied:false,synced_or_deleted:false}
   }
   #[test]
   fn managed_draft_store_reopen_revision_and_catalog_drift_preserve_existing_policy()->Result<()>{
      let temp=security::existing_dir(&std::env::temp_dir())?;
      let t=tempfile::Builder::new().prefix("managed-selection-draft-").tempdir_in(&temp)?;
      let root=t.path().canonicalize()?.join("private");security::create_private(&root)?;
      let root=root.canonicalize()?;let id=security::identity(&root,true)?;
      let scope="1".repeat(64);
      let existing=root.join("ordinary-policy-sentinel");
      security::fixture_write_owned_file(&existing,b"keep existing unrelated policy")?;
      let existing_id=security::identity(&existing,false)?;
      let g=context(&scope,7);let later=context(&scope,8);
      let store=DraftStore::open(&root,&id,&scope)?;
      assert!(store.latest()?.is_none());
      let first=store.append(0,&g,view(&g,Selection::All),||Ok(()))?;
      assert_eq!(first.revision,1);
      let reopened=DraftStore::open(&root,&id,&scope)?;
      assert_eq!(reopened.latest()?,Some(first.clone()));
      // Case-only foreign spelling cannot masquerade as no draft. Change
      // spelling via an exact intermediate name only in this owned fixture.
      let record_path=reopened.path(1);
      let original_bytes=fs::read(&record_path)?;
      let original_id=security::identity(&record_path,false)?;
      let temporary=root.join("fixture-draft-rename-hop");
      let alias=root.join(record_path.file_name().unwrap().to_str().unwrap().to_ascii_uppercase());
      ensure!(!temporary.exists(),"fixture rename hop occupied");
      fs::rename(&record_path,&temporary)?;
      fs::rename(&temporary,&alias)?;
      assert!(reopened.latest().is_err());
      assert!(reopened.append(0,&g,view(&g,Selection::Only(vec![])),||Ok(())).is_err());
      assert_eq!(fs::read(&alias)?,original_bytes);
      assert_eq!(security::identity(&alias,false)?,original_id);
      fs::rename(&alias,&temporary)?;
      fs::rename(&temporary,&record_path)?;
      assert_eq!(reopened.latest()?,Some(first.clone()));
      assert!(reopened.append(0,&g,view(&g,Selection::Only(vec![])),||Ok(())).is_err());
      assert!(reopened.append(1,&later,view(&g,Selection::Only(vec![])),||Ok(())).is_err());
      let status=ManagedSelectionDraftStatus::new(reopened.latest()?,later.clone())?;
      assert!(status.review_required&&!status.active_sync_policy&&!status.selection_commit);
      let second=reopened.append(1,&later,view(&later,Selection::Only(vec![])),||Ok(()))?;
      assert_eq!(second.previous_digest,Some(first.digest.clone()));
      assert_eq!(reopened.latest()?,Some(second));
      let status=ManagedSelectionDraftStatus::new(reopened.latest()?,later)?;
      assert!(!status.review_required&&!status.active_sync_policy&&!status.selection_commit);
      assert_eq!(fs::read(&existing)?,b"keep existing unrelated policy");
      assert_eq!(security::identity(&existing,false)?,existing_id);
      // Two clients trying the same expected revision can never overwrite one
      // another. Either stale-read or no-replace failure is valid for loser.
      let one=DraftStore::open(&root,&id,&scope)?;let two=DraftStore::open(&root,&id,&scope)?;
      let barrier=std::sync::Barrier::new(2);
      let generation=context(&scope,9);
      let (a,b)=std::thread::scope(|threads|{
         let a=threads.spawn(||{
           barrier.wait();
           one.append(2,&generation,view(&generation,Selection::All),||Ok(()))
         });
         let b=threads.spawn(||{
           barrier.wait();
           two.append(2,&generation,view(&generation,Selection::Only(vec![])),||Ok(()))
         });
         (a.join().unwrap(),b.join().unwrap())
      });
      ensure!(a.is_ok()!=b.is_ok(),"competing draft revision must have one winner");
      let winner=if let Ok(w)=a{w}else{b?};
      assert_eq!(winner.revision,3);
      assert_eq!(reopened.latest()?,Some(winner.clone()));
      let changed=context(&scope,10);
      assert!(reopened.append(3,&generation,view(&generation,Selection::All),
        ||{ensure!(changed==generation,"fixture catalog changed before draft publication");Ok(())}).is_err());
      assert_eq!(reopened.latest()?,Some(winner));
      assert!(!reopened.path(4).exists());
      assert_eq!(fs::read(&existing)?,b"keep existing unrelated policy");
      assert_eq!(security::identity(&existing,false)?,existing_id);
      Ok(())
   }
 }
