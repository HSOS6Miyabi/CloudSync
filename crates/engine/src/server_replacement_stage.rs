//! Native Server adapter over the common single-stage replacement contract.
//! This module does not publish an Index receipt or expose stage names to the
//! protocol. The server route must supply the exact admitted mutation/basis
//! and durable upload descriptor, then settle the shared journal before index
//! projection. No user object is locked across HTTP requests.
use anyhow::{ensure,Context,Result};
use serde::{Serialize,Deserialize};
use std::{io::{Read,Write},path::PathBuf};
use cloudsync_base::{model::{self,Workspace,Entry,Chunk,Manifest},native_replacement::{NativeReplacementReservation,NativeBoundCandidate,NativeReplacementIntent,NativeReplacementReceipt,NativeReplacementProjectionHold},native_replacement_journal::{ReplacementJournal,Phase}};
use super::{Upload,server_upload_state::StageOwner};

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreDescriptor {
    restore_version_id:String, restore_operation:String, epoch:String, basis:u64, source_b3:String, bytes:u64,
}
impl RestoreDescriptor {
    fn qualified(q:&crate::index::RestoreQuery,version:&crate::storage::Version,target:&str)->Result<Self>{
        q.validate(&q.epoch)?;
        ensure!(model::valid_path(target)&&q.path.as_deref().is_none_or(|p|p==target)
            &&version.id==q.id&&version.entry.kind=="file"&&version.entry.valid(),
            "unqualified Server restore replacement descriptor");
        Ok(Self{
            restore_version_id:q.id.clone(),
            restore_operation:q.operation.clone(),
            epoch:q.epoch.clone(),
            basis:q.basis,
            source_b3:version.entry.hash.clone(),
            bytes:version.entry.size,
        })
    }
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct UploadDescriptor {
    upload_b3:String, epoch:String, basis:u64, manifest_b3:String, bytes:u64,
}
impl UploadDescriptor {
    fn qualified(u:&Upload,descriptor:&str)->Result<Self>{
        ensure!(model::valid_hash(&u.mutation.id)&&model::valid_path(&u.mutation.path)&&u.manifest.valid()
            &&u.manifest.entry().same(&u.mutation.entry)&&model::digest(&serde_json::to_vec(u)?)==descriptor,
            "unqualified Server replacement descriptor");
        Ok(Self{upload_b3:descriptor.into(),epoch:u.mutation.epoch.clone(),basis:u.mutation.basis,
            manifest_b3:u.manifest.hash.clone(),bytes:u.manifest.size})
    }
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(untagged)]
enum StageDescriptor {
    Restore(RestoreDescriptor),
    Upload(UploadDescriptor),
}
impl StageDescriptor {
    fn validate(&self)->Result<()>{
        match self{
            Self::Restore(d)=>{
                ensure!(model::valid_hash(&d.restore_operation)&&model::valid_hash(&d.source_b3)
                    &&d.restore_version_id.len()==32
                    &&d.restore_version_id.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()),
                    "invalid restore replacement quota descriptor");
                Ok(())
            }
            Self::Upload(d)=>{
                ensure!(model::valid_hash(&d.upload_b3)&&model::valid_hash(&d.manifest_b3),
                    "invalid replacement quota descriptor");
                Ok(())
            }
        }
    }
    fn bytes(&self)->u64{
        match self{Self::Restore(d)=>d.bytes,Self::Upload(d)=>d.bytes}
    }
}
fn owner(w:&Workspace)->Result<()>{
    w.require_exclusive_owner()?;w.verify()
}
fn scope(w:&Workspace)->Result<String>{
    owner(w)?;
    let physical=model::ordinary_directory_full_identity(&w.root)?;
    let state=model::ordinary_directory_full_identity(&w.state)?;
    let value=model::digest(&serde_json::to_vec(&("native-server-replacement-v1",physical,state))?);
    owner(w)?;Ok(value)
}
fn journal(w:&Workspace,create:bool)->Result<ReplacementJournal>{
    let scope=scope(w)?;
    let conn=crate::workspace_policy_state::open_owned_workspace_state(w,create)?
        .context("owned Server replacement journal unavailable")?;
    if !create{
        let version:Option<i64>=rusqlite::OptionalExtension::optional(conn.query_row(
            "SELECT version FROM schema_versions WHERE module='native_replacement'",[],|r|r.get(0)))?;
        ensure!(version.is_some(),"Server replacement authority absent; retain");
    }
    let j=if create{ReplacementJournal::open(conn,&scope)?}
        else{ReplacementJournal::open_existing_module(conn,&scope)?.context("Server replacement module absent; retain")?};
    owner(w)?;Ok(j)
}
/// Candidate provenance must be confirmed from the actual durable owner and
/// native held ID/ACL. A foreign transaction-looking name is not hidden.
#[doc(hidden)] pub fn observe_owned(w:&Workspace,path:&std::path::Path)->Result<bool>{
    use cloudsync_base::native_replacement::{self,NativeCandidateProvenance::*};
    if !native_replacement::is_target_parent_candidate_name(path){return Ok(false)}
    match std::fs::symlink_metadata(path){
        Err(error) if error.kind()==std::io::ErrorKind::NotFound=>return Ok(false),
        Err(error)=>return Err(error.into()),
        Ok(_)=>{}
    }
    match native_replacement::inspect_existing_target_parent_candidate(w,&scope(w)?,path)?{
        OwnedActive=>Ok(true),
        NotTransactionName=>Ok(false),
        UnqualifiedRetain=>anyhow::bail!("unqualified native Server replacement leaf; retain and rescan"),
    }
}
/// Charge the full planned extent of every active Server reservation,
/// including interrupted pre-bind allocation. Actual existing bytes must
/// also qualify against the same native owner, never just their filename.
pub(crate) fn charged_bytes(w:&Workspace)->Result<u64>{
    let scope=scope(w)?;
    let Some(conn)=crate::workspace_policy_state::open_owned_workspace_state(w,false)? else{return Ok(0)};
    let Some(journal)=ReplacementJournal::open_existing_module(conn,&scope)? else{return Ok(0)};
    let mut total=0u64;let mut after=String::new();
    loop{
        let page=journal.active_target_page(&after)?;
        if page.is_empty(){break}
        for (op,target) in page{
            let (reservation,_,phase)=journal.inspect_candidate::<NativeReplacementReservation<serde_json::Value>,NativeBoundCandidate>(&op,&target)?;
            let descriptor:StageDescriptor=serde_json::from_value(reservation.remote_basis().clone())?;
            descriptor.validate()?;
            if let Some(actual)=reservation.candidate_extent(&journal,w,phase,&||owner(w))?{
                ensure!(actual<=descriptor.bytes(),"replacement stage exceeds reserved extent; retain");
            }
            total=total.checked_add(descriptor.bytes()).context("replacement staging quota overflow")?;
            after=op;
        }
    }
    owner(w)?;Ok(total)
}
fn existing_journal(w:&Workspace)->Result<Option<ReplacementJournal>>{
    let scope=scope(w)?;
    let Some(conn)=crate::workspace_policy_state::open_owned_workspace_state(w,false)? else{return Ok(None)};
    ReplacementJournal::open_existing_module(conn,&scope)
}
#[doc(hidden)] pub fn operation_phase(w:&Workspace,op:&str,target:&str)->Result<Option<i64>>{
    let Some(journal)=existing_journal(w)? else{return Ok(None)};
    if !journal.operation_present(op,target)?{return Ok(None)}
    let (_,_,phase)=journal.inspect_candidate::<NativeReplacementReservation<serde_json::Value>,NativeBoundCandidate>(op,target)?;
    Ok(Some(phase))
}
/// A seal may have committed before the derived Index pending row. Resume
/// only exact Prepared; advanced native mutations without Index authority
/// never constitute fresh permission.
#[doc(hidden)] pub fn prepared_intent(w:&Workspace,u:&Upload,descriptor:&str,owner:&StageOwner)->Result<NativeReplacementIntent>{
    let expected=serde_json::to_value(UploadDescriptor::qualified(u,descriptor)?)?;
    let journal=journal(w,false)?;
    let (reservation,bound,phase)=journal.inspect_candidate::<NativeReplacementReservation<serde_json::Value>,NativeBoundCandidate>(&u.mutation.id,&u.mutation.path)?;
    ensure!(phase==0&&bound.as_ref().is_some_and(|v|v.matches_bound_identity(&owner.physical,&owner.acl)),
        "Server replacement prepared descriptor owner differs");
    reservation.require_remote(&expected)?;
    let record=journal.load::<NativeReplacementIntent,NativeReplacementReceipt>(&u.mutation.id,&u.mutation.path)?;
    ensure!(record.phase==Phase::Prepared&&record.receipt.is_none(),"Server replacement prepared evidence differs");
    Ok(record.intent)
}
/// Expired upload cleanup uses the same shared journal and native held
/// disposition. The caller holds upload-id lock and checked no Index
/// pending/receipt; an unknown phase or foreign same-name stage is retained.
#[doc(hidden)] pub fn discard_expired(w:&Workspace,u:&Upload,descriptor:&str,stage_owner:&StageOwner)->Result<()>{
    let expected=serde_json::to_value(UploadDescriptor::qualified(u,descriptor)?)?;
    let mut journal=journal(w,false)?;
    let (reservation,bound,phase)=journal.inspect_candidate::<NativeReplacementReservation<serde_json::Value>,NativeBoundCandidate>(&u.mutation.id,&u.mutation.path)?;
    reservation.require_remote(&expected)?;
    ensure!(phase==-1&&bound.as_ref().is_some_and(|v|v.matches_bound_identity(&stage_owner.physical,&stage_owner.acl)),
        "expired replacement candidate not durably unpublished and bound");
    reservation.discard_bound_unpublished(&mut journal,&stage_owner.physical,&stage_owner.acl,&||owner(w))
}
#[doc(hidden)] pub fn reconcile_projections(w:&Workspace,db:&crate::index::Index)->Result<()>{
    let Some(journal)=existing_journal(w)? else{return Ok(())};
    let mut after=String::new();
    loop{
        let page=journal.active_target_page(&after)?;
        if page.is_empty(){break}
        for (op,target) in page{
            let (_,_,phase)=journal.inspect_candidate::<NativeReplacementReservation<serde_json::Value>,NativeBoundCandidate>(&op,&target)?;
            if phase==7{db.settle_server_replacement_projection_by_id(w,&op,&target)?;}
            // Other advanced effects must already have been recovered from
            // the exact tagged Index pending; unknown missing authority HOLD.
            else{ensure!(phase<=0,"advanced Server replacement without settled Index recovery; retain");}
            after=op;
        }
    }
    Ok(())
}
#[doc(hidden)] pub struct BoundStage{
    journal:ReplacementJournal,
    reservation:NativeReplacementReservation<serde_json::Value>,
    bound:NativeBoundCandidate,
    file:cloudsync_transfer_io::file::Exclusive,
    path:PathBuf,
    descriptor:UploadDescriptor,
}
impl BoundStage{
    /// Caller already owns the upload-id lock and exact durable descriptor.
    /// Only an explicitly admitted fresh upload may allocate a new name.
    /// Resume always uses the durable exact candidate, never a pathname.
    pub fn open(w:&Workspace,u:&Upload,descriptor:&str,old:&Entry,fresh:bool)->Result<Self>{
        let expected=UploadDescriptor::qualified(u,descriptor)?;
        // Use the common canonical JSON basis representation recognized by
        // the exact owned-stage provenance scanner.
        let canonical=serde_json::to_value(&expected)?;
        let scope=scope(w)?;let mut journal=journal(w,fresh)?;
        let op=&u.mutation.id;let target=&u.mutation.path;
        let authority=||owner(w);
        let (reservation,file,bound,path)=if journal.operation_present(op,target)?{
            ensure!(!fresh,"fresh Server upload cannot reuse existing replacement intent");
            let (reservation,_,phase)=journal.inspect_candidate::<NativeReplacementReservation<serde_json::Value>,NativeBoundCandidate>(op,target)?;
            ensure!(phase==-1,"Server replacement not in resumable candidate phase");
            reservation.require_remote(&canonical)?;
            let (file,bound,path)=reservation.open_bound_candidate(&journal,&authority)?;
            (reservation,file,bound,path)
        }else{
            ensure!(fresh&&old.kind=="file"&&!old.same(&u.mutation.entry)&&old.revision==u.mutation.basis,
                "new Server replacement requires exact admitted previous generation");
            let reservation=NativeReplacementReservation::capture(&w.root,&w.work,&scope,op,target,&model::new_id(),
                old,canonical,&authority)?;
            reservation.reserve_name(&mut journal)?;
            let (file,bound,path)=reservation.create_candidate(&mut journal,&authority)?;
            (reservation,file,bound,path)
        };
        let result=Self{journal,reservation,bound,file,path,descriptor:expected};
        result.verify(w)?;Ok(result)
    }
    pub fn verify(&self,w:&Workspace)->Result<()>{
        self.reservation.verify_private_candidate(&self.bound,&self.path,&self.file,&||owner(w))
    }
    pub fn owner(&self)->Result<StageOwner>{StageOwner::from_handle(&self.file)}
    pub fn size(&self)->Result<u64>{Ok(self.file.metadata()?.len())}
    pub fn resize(&self,w:&Workspace,len:u64)->Result<()>{
        self.verify(w)?;ensure!(len==self.descriptor.bytes,"replacement stage extent differs");
        self.file.set_len(len)?;self.verify(w)
    }
    pub fn chunk(&self,c:&Chunk)->Result<Vec<u8>>{
        ensure!(c.len as usize<=model::MAX_CHUNK&&c.offset.checked_add(c.len as u64).is_some_and(|end|end<=self.descriptor.bytes),
            "replacement chunk outside bound extent");
        let mut data=vec![0;c.len as usize];
        self.file.reader_at(c.offset).read_exact(&mut data)?;
        ensure!(model::digest(&data)==c.hash,"chunk changed");Ok(data)
    }
    pub fn write_chunk(&self,w:&Workspace,c:&Chunk,data:&[u8])->Result<()>{
        self.verify(w)?;
        ensure!(c.len as usize<=model::MAX_CHUNK&&c.offset.checked_add(c.len as u64).is_some_and(|end|end<=self.descriptor.bytes)
            &&data.len()==c.len as usize&&model::digest(data)==c.hash,"invalid replacement chunk");
        self.file.writer_at(c.offset).write_all(data)?;self.verify(w)
    }
    pub fn write_verified_chunk(&self,w:&Workspace,c:&Chunk,data:&model::VerifiedChunk)->Result<()>{
        self.verify(w)?;
        ensure!(c.len as usize<=model::MAX_CHUNK&&c.offset.checked_add(c.len as u64).is_some_and(|end|end<=self.descriptor.bytes),
            "invalid replacement chunk");
        self.file.writer_at(c.offset).write_all(data.as_bytes_for(c)?)?;self.verify(w)
    }
    pub fn sync(&self,w:&Workspace)->Result<()>{
        self.verify(w)?;self.file.sync_all()?;self.verify(w)
    }
    pub(super) fn history_leaf(&self)->&str{self.reservation.history_leaf()}
    /// Caller verifies current Index predecessor immediately before this
    /// seal. Shared proof validates all chunks and whole B3 in one read,
    /// rechecks old physical identity/ACL, then freezes exact final ACL.
    pub fn seal(mut self,w:&Workspace,manifest:&Manifest)->Result<NativeReplacementIntent>{
        ensure!(manifest.hash==self.descriptor.manifest_b3&&manifest.size==self.descriptor.bytes,
            "replacement manifest descriptor changed");
        self.sync(w)?;
        let intent=self.reservation.seal_candidate_manifest(&mut self.journal,&self.bound,&self.file,manifest,&||owner(w))?;
        drop(self.file);Ok(intent)
    }
}
#[doc(hidden)] pub struct BoundRestoreStage{
    journal:ReplacementJournal,
    reservation:NativeReplacementReservation<serde_json::Value>,
    bound:NativeBoundCandidate,
    file:cloudsync_transfer_io::file::Exclusive,
    path:PathBuf,
    descriptor:RestoreDescriptor,
}
impl BoundRestoreStage{
    pub fn create(w:&Workspace,q:&crate::index::RestoreQuery,version:&crate::storage::Version,old:&Entry)->Result<Self>{
        ensure!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref()!=Ok("off"),
            "native restore replacement HOLD: CLOUDSYNC_USN_ACCESS=off");
        let target=q.path.as_deref().unwrap_or(version.path.as_str());
        let expected=RestoreDescriptor::qualified(q,version,target)?;
        ensure!(old.kind=="file"&&!old.same(&version.entry)&&old.revision==q.basis,
            "new Server restore replacement requires exact admitted previous generation");
        let canonical=serde_json::to_value(&expected)?;
        let scope=scope(w)?;let mut journal=journal(w,true)?;
        let op=&q.operation;
        let authority=||owner(w);
        ensure!(!journal.operation_present(op,target)?,"fresh Server restore cannot reuse existing replacement intent");
        let reservation=NativeReplacementReservation::capture(&w.root,&w.work,&scope,op,target,&model::new_id(),
            old,canonical,&authority)?;
        reservation.reserve_name(&mut journal)?;
        let (file,bound,path)=reservation.create_candidate(&mut journal,&authority)?;
        let result=Self{journal,reservation,bound,file,path,descriptor:expected};
        result.verify(w)?;
        Ok(result)
    }
    pub fn verify(&self,w:&Workspace)->Result<()>{
        self.reservation.verify_private_candidate(&self.bound,&self.path,&self.file,&||owner(w))
    }
    pub fn stage_path(&self)->&std::path::Path{&self.path}
    pub fn bound_physical(&self)->&str{self.bound.physical()}
    pub fn history_leaf(&self)->&str{self.reservation.history_leaf()}
    pub fn write_from_source(&self,w:&Workspace,source:&mut impl Read,expected:&Entry)->Result<()>{
        self.verify(w)?;
        ensure!(expected.kind=="file"&&expected.valid()
            &&expected.hash==self.descriptor.source_b3&&expected.size==self.descriptor.bytes,
            "restore replacement source descriptor changed");
        let actual=cloudsync_base::ordinary_file::copy_checked(source,&mut self.file.writer_at(0),expected.size)?;
        ensure!(actual.size==expected.size&&actual.digest==expected.hash,"restore source content changed");
        ensure!(self.file.metadata()?.len()==expected.size,"restore replacement stage extent differs");
        self.file.sync_all()?;
        self.verify(w)
    }
    pub fn abandon(mut self,w:&Workspace)->Result<()>{
        let physical=cloudsync_base::managed_local_security::full_file_identity_handle(&self.file)?;
        let private_acl=cloudsync_base::managed_local_security::acl_fingerprint_handle(&self.file)?;
        ensure!(self.bound.matches_bound_identity(&physical,&private_acl),"unpublished restore stage identity changed");
        drop(self.file);
        self.reservation.discard_bound_unpublished(&mut self.journal,&physical,&private_acl,&||owner(w))
    }
    pub fn seal(mut self,w:&Workspace,expected:&Entry)->Result<NativeReplacementIntent>{
        ensure!(expected.kind=="file"&&expected.valid()
            &&expected.hash==self.descriptor.source_b3&&expected.size==self.descriptor.bytes,
            "restore replacement seal descriptor changed");
        let physical=cloudsync_base::managed_local_security::full_file_identity_handle(&self.file)?;
        let private_acl=cloudsync_base::managed_local_security::acl_fingerprint_handle(&self.file)?;
        if let Err(err)=self.verify(w).and_then(|_|{self.file.sync_all()?;self.verify(w)}){
            drop(self.file);
            let _=self.reservation.discard_bound_unpublished(&mut self.journal,&physical,&private_acl,&||owner(w));
            return Err(err);
        }
        match self.reservation.seal_candidate(&mut self.journal,&self.bound,&self.file,&expected.hash,expected.size,&||owner(w)){
            Ok(intent)=>{drop(self.file);Ok(intent)}
            Err(err)=>{
                drop(self.file);
                let _=self.reservation.discard_bound_unpublished(&mut self.journal,&physical,&private_acl,&||owner(w));
                Err(err)
            }
        }
    }
}
/// Reopen actual durable prepared/advanced intent; no filesystem mutation
/// before caller also qualifies its typed Index pending predecessor.
#[doc(hidden)] pub fn settle(w:&Workspace,op:&str,target:&str,intent:&NativeReplacementIntent)->Result<NativeReplacementReceipt>{
    settle_with_hook(w,op,target,intent,&mut |_|Ok(()))
}
#[doc(hidden)] pub fn settle_with_hook(w:&Workspace,op:&str,target:&str,intent:&NativeReplacementIntent,
    after_phase:&mut dyn FnMut(Phase)->Result<()>)->Result<NativeReplacementReceipt>{
    let mut journal=journal(w,false)?;
    let record=journal.load::<NativeReplacementIntent,NativeReplacementReceipt>(op,target)?;
    ensure!(&record.intent==intent,"Server replacement durable intent differs");
    // A phase7 receipt is historical positive physical evidence, NOT a
    // current Entry. The Index transaction obtains one actual held readback.
    intent.recover(&mut journal,&||owner(w),after_phase)
}
#[doc(hidden)] pub fn bound_stage_physical(w:&Workspace,op:&str,target:&str)->Result<Option<String>>{
    let Some(journal)=existing_journal(w)? else{return Ok(None)};
    if !journal.operation_present(op,target)?{return Ok(None)}
    let (_,bound,_)=journal.inspect_candidate::<NativeReplacementReservation<serde_json::Value>,NativeBoundCandidate>(op,target)?;
    Ok(bound.map(|b|b.physical().to_owned()))
}
pub(crate) fn hold_index_projection(w:&Workspace,p:&crate::index::Pending,
    intent:&NativeReplacementIntent)->Result<(NativeReplacementReceipt,NativeReplacementProjectionHold)>{
    let m=p.mutation.as_ref().context("Server replacement mutation absent")?;
    intent.validate_projection(&m.id,&m.path,&p.apply.backup,&p.apply.old,&p.apply.new)?;
    let journal=journal(w,false)?;
    let record=journal.load::<NativeReplacementIntent,NativeReplacementReceipt>(&m.id,&m.path)?;
    ensure!(&record.intent==intent&&record.phase==Phase::Committed,"Server replacement not committed for Index projection");
    let receipt=record.receipt.context("Server native replacement receipt absent")?;
    let lease=intent.hold_projection_current(&receipt,w,&p.apply.old,&p.apply.new,&||owner(w))?;
    Ok((receipt,lease))
}
pub(crate) fn recover_pending(w:&Workspace,p:&crate::index::Pending,intent:&NativeReplacementIntent)->Result<()>{
    let m=p.mutation.as_ref().context("Server replacement mutation absent")?;
    intent.validate_projection(&m.id,&m.path,&p.apply.backup,&p.apply.old,&p.apply.new)?;
    settle(w,&m.id,&m.path,intent)?;
    Ok(())
}
/// Positive derivative evidence only. Retry is a metadata settlement, never
/// a second native publication. The native receipt must still exist.
pub(crate) fn project_index_receipt(w:&Workspace,op:&str,target:&str,intent:&NativeReplacementIntent,projection:&str)->Result<()>{
    let journal=journal(w,false)?;
    let record=journal.load::<NativeReplacementIntent,NativeReplacementReceipt>(op,target)?;
    ensure!(&record.intent==intent,"Server replacement projection intent differs");
    let receipt=record.receipt.context("Server native replacement receipt absent")?;
    drop(journal);
    projected(w,op,target,&receipt,projection)
}
/// Only called after the actual Index receipt/history projection committed.
pub(super) fn projected(w:&Workspace,op:&str,target:&str,receipt:&NativeReplacementReceipt,projection:&str)->Result<()>{
    let mut journal=journal(w,false)?;
    let record=journal.load::<NativeReplacementIntent,NativeReplacementReceipt>(op,target)?;
    ensure!(record.receipt.as_ref()==Some(receipt),"Server replacement receipt differs");
    if record.phase==Phase::Projected{
        ensure!(record.projection.as_deref()==Some(projection),"Server replacement projection differs");
        return Ok(());
    }
    journal.projected(op,receipt,projection)
}

#[cfg(test)]
#[test]
fn server_replacement_adapter_resumes_actual_same_stage_and_retires_old_inode()->Result<()>{
    let t=tempfile::tempdir()?;let root=t.path().join("root");let state=t.path().join("state");
    std::fs::create_dir(&root)?;
    let w=Workspace::open(&root,&state)?;
    let active=w.root.join("item");std::fs::write(&active,b"old native bytes")?;
    let mut old=w.inspect("item",None,true)?;old.revision=7;
    let old_id=cloudsync_base::managed_local_security::full_file_identity_handle(&std::fs::File::open(&active)?)?;
    let bytes=b"first second";
    let chunks=vec![Chunk{offset:0,len:5,hash:model::digest(&bytes[..5])},Chunk{offset:5,len:7,hash:model::digest(&bytes[5..])}];
    let manifest=Manifest{size:bytes.len() as u64,hash:model::digest(bytes),chunks};
    let upload=Upload{mutation:crate::index::Mutation{id:"a".repeat(64),path:"item".into(),epoch:"synthetic".into(),basis:7,entry:manifest.entry()},manifest};
    let descriptor=model::digest(&serde_json::to_vec(&upload)?);
    let stage=BoundStage::open(&w,&upload,&descriptor,&old,true)?;
    stage.resize(&w,bytes.len() as u64)?;
    stage.write_chunk(&w,&upload.manifest.chunks[0],&bytes[..5])?;
    let first=stage.owner()?;let history=stage.history_leaf().to_owned();let path=stage.path.clone();stage.sync(&w)?;drop(stage);
    assert!(observe_owned(&w,&path)?);
    assert_eq!(crate::storage::staging(&w)?,bytes.len() as u64);
    let quota=crate::storage::Policy{staging_bytes:bytes.len() as u64,..Default::default()};
    assert!(crate::storage::check_stage(&w,&quota,0,1).is_err());
    crate::storage::check_stage(&w,&quota,bytes.len() as u64,bytes.len() as u64)?;
    let foreign=w.root.join(format!(".cloudsync-localapply-stage-{}.tmp","f".repeat(64)));
    std::fs::write(&foreign,b"not owned")?;
    assert!(observe_owned(&w,&foreign).is_err());
    assert_eq!(std::fs::read(&foreign)?,b"not owned");
    std::fs::remove_file(&foreign)?;
    let stage=BoundStage::open(&w,&upload,&descriptor,&old,false)?;
    assert_eq!(stage.owner()?,first);
    assert_eq!(stage.chunk(&upload.manifest.chunks[0])?,&bytes[..5]);
    stage.write_chunk(&w,&upload.manifest.chunks[1],&bytes[5..])?;
    let intent=stage.seal(&w,&upload.manifest)?;
    let receipt=settle(&w,&upload.mutation.id,&upload.mutation.path,&intent)?;
    // Explicit fixture readback, not a production intermediate Entry.
    let entry=intent.verify_visible_entry(&receipt,&w,&||owner(&w))?;
    assert_eq!(entry.hash,upload.manifest.hash);
    assert_eq!(cloudsync_base::managed_local_security::full_file_identity_handle(&std::fs::File::open(&active)?)?,first.physical);
    assert_eq!(cloudsync_base::managed_local_security::full_file_identity_handle(&std::fs::File::open(w.work.join(history))?)?,old_id);
    assert_eq!(std::fs::read(active)?,bytes);
    projected(&w,&upload.mutation.id,&upload.mutation.path,&receipt,&"c".repeat(64))?;
    assert_eq!(crate::storage::staging(&w)?,0);
    Ok(())
}


#[cfg(test)]
#[test]
fn expired_server_replacement_discards_only_exact_unpublished_native_stage()->Result<()>{
    let t=tempfile::tempdir()?;let root=t.path().join("root");let state=t.path().join("state");
    std::fs::create_dir(&root)?;
    let w=Workspace::open(&root,&state)?;
    let active=w.root.join("a");std::fs::write(&active,b"prior")?;
    let mut old=w.inspect("a",None,true)?;old.revision=1;
    let old_id=cloudsync_base::managed_local_security::full_file_identity_handle(&std::fs::File::open(&active)?)?;
    let bytes=b"new bytes";let manifest=Manifest{size:bytes.len() as u64,hash:model::digest(bytes),chunks:vec![Chunk{offset:0,len:bytes.len() as u32,hash:model::digest(bytes)}]};
    let mut u=Upload{mutation:crate::index::Mutation{id:"a".repeat(64),path:"a".into(),epoch:"fixture".into(),basis:1,entry:manifest.entry()},manifest};
    let descriptor=model::digest(&serde_json::to_vec(&u)?);
    let stage=BoundStage::open(&w,&u,&descriptor,&old,true)?;
    stage.resize(&w,bytes.len() as u64)?;
    stage.write_chunk(&w,&u.manifest.chunks[0],bytes)?;
    let owner=stage.owner()?;let path=stage.path.clone();drop(stage);
    discard_expired(&w,&u,&descriptor,&owner)?;
    assert!(!path.exists());assert_eq!(operation_phase(&w,&u.mutation.id,&u.mutation.path)?,Some(-3));
    assert_eq!(crate::storage::staging(&w)?,0);
    assert_eq!(std::fs::read(&active)?,b"prior");
    assert_eq!(cloudsync_base::managed_local_security::full_file_identity_handle(&std::fs::File::open(&active)?)?,old_id);
    // Same lexical name replaced with foreign native data is not authorized.
    u.mutation.id="b".repeat(64);let descriptor=model::digest(&serde_json::to_vec(&u)?);
    let stage=BoundStage::open(&w,&u,&descriptor,&old,true)?;
    let owner=stage.owner()?;let path=stage.path.clone();drop(stage);
    let unrelated=w.root.join("retained-other-generation");
    std::fs::rename(&path,&unrelated)?;std::fs::write(&path,b"foreign")?;
    assert!(discard_expired(&w,&u,&descriptor,&owner).is_err());
    assert_eq!(std::fs::read(&path)?,b"foreign");assert!(unrelated.exists());
    assert_eq!(operation_phase(&w,&u.mutation.id,&u.mutation.path)?,Some(-1));
    Ok(())
}

#[cfg(test)]
#[test]
fn server_native_projection_reuses_receipt_without_intermediate_scan_and_holds_real_bytes()->Result<()>{
    use crate::index::{Index,Mutation,Pending};
    for (changed,reopen_index) in [(false,false),(true,false),(false,true),(true,true)]{
        let t=tempfile::tempdir()?;let root=t.path().join("root");let state=t.path().join("state");
        std::fs::create_dir(&root)?;
        let w=Workspace::open(&root,&state)?;
        let target=w.root.join("file.bin");
        std::fs::write(&target,b"old")?;
        let mut db=Index::open(&w.state.join("index.db"),&w.root)?;
        db.observe_filesystem(&w,true)?;
        let old=db.entry("file.bin")?;
        let bytes=b"new";
        let manifest=Manifest{size:3,hash:model::digest(bytes),chunks:vec![Chunk{offset:0,len:3,hash:model::digest(bytes)}]};
        let mutation=Mutation{id:model::digest(b"owned replacement projection fixture"),path:"file.bin".into(),epoch:db.epoch()?,basis:old.revision,entry:manifest.entry()};
        let upload=Upload{mutation:mutation.clone(),manifest};
        let descriptor=model::digest(&serde_json::to_vec(&upload)?);
        let stage=BoundStage::open(&w,&upload,&descriptor,&old,true)?;
        stage.resize(&w,3)?;stage.write_chunk(&w,&upload.manifest.chunks[0],bytes)?;
        let intent=stage.seal(&w,&upload.manifest)?;
        let p=Pending{apply:model::Apply{path:"file.bin".into(),old:old.clone(),new:mutation.entry.clone(),stage:format!("native-replacement-v3-{}",mutation.id),backup:intent.history_leaf_for_projection().into()},mutation:Some(mutation.clone())};
        crate::catalog::store(&db.db,std::slice::from_ref(&upload.manifest))?;
        db.prepare_server_replacement(&p,&intent)?;
        w.take_files_read();
        settle(&w,&mutation.id,"file.bin",&intent)?;
        assert_eq!(w.take_files_read(),0,"phase7 must not add an intermediate full workspace inspection");
        let archive=w.work.join(intent.history_leaf_for_projection());
        let native_id=|path:&std::path::Path|cloudsync_base::managed_local_security::full_file_identity_handle(&std::fs::File::open(path)?);
        let (visible_id,archive_id)=(native_id(&target)?,native_id(&archive)?);
        if changed{std::fs::write(&target,b"bad")?;}
        assert_eq!(operation_phase(&w,&mutation.id,"file.bin")?,Some(Phase::Committed as i64));
        let result=if reopen_index{
            // Actual persistent Index reopen at the phase7/8 cut point.
            // The native operation must not be dispatched a second time.
            drop(db);db=Index::open(&w.state.join("index.db"),&w.root)?;
            w.take_files_read();
            let recovered=db.recover(&w).and_then(|_|db.entry("file.bin"));
            assert_eq!(w.take_files_read(),0,"recovery must not add an intermediate scanner read");
            recovered
        }else{db.finish_server_replacement(&p,&w)};
        if changed{
            assert!(result.is_err(),"phase7 receipt cannot authorize changed actual visible bytes");
            assert!(db.receipt(&mutation)?.is_none());
            assert!(db.pending()?.is_some());
            assert_eq!(operation_phase(&w,&mutation.id,"file.bin")?,Some(Phase::Committed as i64));
            assert_eq!(std::fs::read(&target)?,b"bad");
        }else{
            let entry=result?;
            assert_eq!(entry.hash,upload.manifest.hash);
            let actual=w.inspect("file.bin",None,true)?;
            assert_eq!((&entry.file_key,entry.modified),(&actual.file_key,actual.modified));
            assert_eq!(db.receipt(&mutation)?,Some(entry.wire()));
            assert!(db.pending()?.is_none());
            assert_eq!(operation_phase(&w,&mutation.id,"file.bin")?,Some(Phase::Projected as i64));
        }
        assert_eq!(std::fs::read(&archive)?,b"old");
        assert_eq!((native_id(&target)?,native_id(&archive)?),(visible_id,archive_id));
    }
    Ok(())
}
