//! Windows Native pinned dirty-conflict local replacement only. No server
//! request is made by recovery; the tag is an additive dialect of the existing
//! singleton pending metadata and is intentionally unreadable as old Pending.
use super::*;
use serde::{Deserialize,Serialize};
use std::os::windows::fs::MetadataExt;
#[cfg(test)]
thread_local!{static TEST_AFTER_OWNED_REVERT:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};}
#[cfg(test)]
#[path="client_conflict_repin_owned_actual.rs"] mod owned_actual;
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Tagged { conflict_repin_v1: Record }
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    pending:Pending,root_id:String,stage_id:String,prior_cf_identity:Vec<u8>,
    conflict_path:String,conflict_observed:Entry,
}
impl Tagged {
    fn validate(&self)->Result<()> {
        let r=&self.conflict_repin_v1;let a=&r.pending.apply;
        ensure!(r.pending.mutation.is_none()&&valid_path(&a.path)&&valid_path(&r.conflict_path)
            &&a.path!=r.conflict_path&&a.old.kind=="file"&&a.new.kind=="file"&&a.old.valid()&&a.new.valid()
            &&!a.old.same(&a.new)&&r.conflict_observed.same(&a.old)&&r.conflict_observed.valid()
            &&!r.root_id.is_empty()&&!r.stage_id.is_empty()&&!a.old.file_key.is_empty()&&r.stage_id!=a.old.file_key
            &&!r.prior_cf_identity.is_empty()&&r.prior_cf_identity.len()<=4096
            &&a.stage==format!("download-{}",digest(format!("{}\0{}",a.path,a.new.hash).as_bytes()))
            &&crate::storage::independent_history_id(&a.backup).is_some(),"invalid conflict repin pending binding");
        Ok(())
    }
}
fn parse(raw:&str)->Result<Option<Tagged>>{
    let v:serde_json::Value=serde_json::from_str(raw)?;
    if v.get("conflict_repin_v1").is_none(){return Ok(None)}
    let t:Tagged=serde_json::from_str(raw)?;t.validate()?;
    ensure!(serde_json::to_string(&t)?==raw,"noncanonical conflict repin pending binding");Ok(Some(t))
}
pub(super) fn read(db:&Index)->Result<Option<Tagged>>{
    use rusqlite::OptionalExtension;
    let raw:Option<String>=db.db.query_row("SELECT value FROM meta WHERE key='pending'",[],|r|r.get(0)).optional()?;
    raw.as_deref().map(parse).transpose().map(Option::flatten)
}
fn resident_ordinary_id(path:&Path)->Result<String>{
    let m=fs::symlink_metadata(path)?;
    ensure!(m.is_file()&&m.file_attributes()&(0x400|0x1000|0x40000|0x400000)==0,"conflict stage is not ordinary resident");
    cloudsync_engine::cloud::file_id(path)
}
fn check_stage(path:&Path,id:&str,e:&Entry)->Result<()> {
    use std::os::windows::{fs::OpenOptionsExt,io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION,GetFileInformationByHandle};
    ensure!(resident_ordinary_id(path)?==id,"conflict stage identity differs");
    let mut held=OpenOptions::new().read(true).share_mode(1).custom_flags(0x00300000).open(path)?;
    let check=|f:&File|->Result<()> {
        let mut i:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
        ensure!(unsafe{GetFileInformationByHandle(f.as_raw_handle() as _,&mut i)}!=0&&(1..=2).contains(&i.nNumberOfLinks)
            &&i.dwFileAttributes&(0x400|0x1000|0x40000|0x400000)==0
            &&format!("{:x}:{:x}",i.dwVolumeSerialNumber,(u64::from(i.nFileIndexHigh)<<32)|u64::from(i.nFileIndexLow))==id
            &&((u64::from(i.nFileSizeHigh)<<32)|u64::from(i.nFileSizeLow))==e.size
            &&resident_ordinary_id(path)?==id,"held conflict stage identity/extent differs");Ok(())
    };
    check(&held)?;let mut h=blake3::Hasher::new();let n=std::io::copy(&mut held,&mut h)?;
    ensure!(n==e.size&&h.finalize().to_hex().as_str()==e.hash,"held conflict stage bytes differ");check(&held)
}
fn arm(db:&Index,t:&Tagged,interrupt:Option<&(dyn Fn()->bool+Sync)>)->Result<()> {
    t.validate()?;ensure!(db.pending_move()?.is_none(),"pending move overlaps conflict repin");check_watch_interrupt(interrupt)?;
    ensure!(db.db.execute("INSERT INTO meta(key,value) VALUES('pending',?1)",[serde_json::to_string(t)?])?==1,"conflict repin pending arm failed");Ok(())
}
fn settle_metadata(tx:&rusqlite::Transaction<'_>,raw:&str,path:&str)->Result<()> {
    tx.execute("INSERT OR REPLACE INTO meta VALUES('recovery_scan','1')",[])?;
    tx.execute("INSERT OR IGNORE INTO client_pending VALUES(?1)",[path])?;
    ensure!(tx.execute("DELETE FROM meta WHERE key='pending' AND value=?1",[raw])?==1,"conflict repin journal changed before settlement");Ok(())
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Step{RevertOld,ApplyOld,ApplyMissing,PinNew}
fn classify(a:&Apply,current:&Entry,stage_id:&str,placeholder:bool,backup_exact:bool)->Result<Step>{
    if current.same(&a.new)&&current.file_key==stage_id{return Ok(Step::PinNew)}
    if current.same(&a.old)&&current.file_key==a.old.file_key{return Ok(if placeholder{Step::RevertOld}else{Step::ApplyOld})}
    if !current.exists()&&backup_exact{return Ok(Step::ApplyMissing)}
    anyhow::bail!("conflict repin pending target identity/content changed; retained")
}
impl Client {
    pub(super) fn apply_pinned_conflict(&mut self,path:&str,old:&Entry,new:&Entry,conflict_path:&str,committed:&Entry,interrupt:Option<&(dyn Fn()->bool+Sync)>)->Result<bool>{
        let Some(provider)=self.cloud.as_ref() else{return Ok(false)};
        let Some(identity)=provider.pinned_conflict_identity(&self.w.root,path,old)? else{return Ok(false)};
        // Stage before reverting the old placeholder: interruption or download
        // failure leaves its original pin untouched and ordinary stage reusable.
        let stage=self.download(path,new,old,None,interrupt)?;
        let stage_id=resident_ordinary_id(&self.w.work.join(&stage))?;
        let root_id=cloudsync_engine::cloud::file_id(&self.w.root)?;
        ensure!(self.cloud.as_ref().context("provider disappeared")?.pinned_conflict_identity(&self.w.root,path,old)?.as_deref()==Some(identity.as_slice()),"pinned conflict changed during staging");
        let t=Tagged{conflict_repin_v1:Record{pending:Pending{apply:Apply{path:path.into(),old:old.clone(),new:new.clone(),stage,backup:format!("retired-{}",new_id())},mutation:None},root_id,stage_id,prior_cf_identity:identity,conflict_path:conflict_path.into(),conflict_observed:committed.clone()}};
        arm(&self.db,&t,interrupt)?;
        // A durable local transaction has begun; do not admit any more network
        // work, or cancel the local revert/history/apply/pin sequence midway.
        self.recover_conflict_repin()?;Ok(true)
    }
    pub(super) fn recover_conflict_repin(&mut self)->Result<bool>{
        let Some(t)=read(&self.db)? else{return Ok(false)};
        let r=&t.conflict_repin_v1;let a=&r.pending.apply;
        ensure!(self.db.pending_move()?.is_none(),"pending move overlaps conflict repin");
        let provider=self.cloud.as_ref().context("pending pinned conflict requires Native CF provider")?;
        self.w.verify()?;ensure!(cloudsync_engine::cloud::file_id(&self.w.root)?==r.root_id,"conflict repin root changed");
        let target=self.w.path(&a.path)?;let stage=self.w.work.join(&a.stage);let backup=self.w.work.join(&a.backup);
        let exists=target.try_exists()?;let placeholder=exists&&cloudsync_engine::cloud::is_placeholder(&target);
        if placeholder{ensure!(cloudsync_engine::cloud::local_thumbnail_available(&target)?,"conflict pending target nonresident");}else if exists{let _=resident_ordinary_id(&target)?;}
        let current=self.w.inspect(&a.path,None,true)?;
        let backup_exact=if !current.exists()&&backup.try_exists()?{check_stage(&backup,&a.old.file_key,&a.old)?;true}else{false};
        let action=classify(a,&current,&r.stage_id,placeholder,backup_exact)?;
        if action!=Step::PinNew{check_stage(&stage,&r.stage_id,&a.new)?;}
        if action==Step::RevertOld{
            provider.revert_pinned_conflict_exact(&self.w.root,&a.path,&a.old,&r.root_id,&r.prior_cf_identity)?;
            #[cfg(test)]
            if TEST_AFTER_OWNED_REVERT.with(|v|v.replace(false)){return Err(WatchInterrupted.into())}
        }
        // The existing history/apply protocol accepts only the exact old
        // source or retained backup and verifies the already-visible history.
        self.w.apply_fresh_client_download(a)?;
        ensure!(cloudsync_engine::cloud::file_id(&target)?==r.stage_id,"conflict replacement is not the admitted staged object");
        ensure!(cloudsync_engine::cloud::local_thumbnail_available(&target)?,"conflict replacement not fully resident");verify_file(&target,&a.new)?;
        if stage.try_exists()?{
            // The normal apply hard-links stage to target. Unlink the exact
            // retained staging name before converting to a placeholder.
            check_stage(&stage,&r.stage_id,&a.new)?;
            // The stage is now intentionally linked twice. Do not use the
            // ordinary single-link lock helper, which correctly rejects it.
            use std::os::windows::{fs::OpenOptionsExt,io::AsRawHandle};
            use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION,GetFileInformationByHandle};
            let f=OpenOptions::new().access_mode(0x00010080).share_mode(0).custom_flags(0x00300000).open(&stage)?;
            let mut m:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
            ensure!(unsafe{GetFileInformationByHandle(f.as_raw_handle() as _,&mut m)}!=0&&m.nNumberOfLinks==2
                &&m.dwFileAttributes&(0x400|0x1000|0x40000|0x400000)==0
                &&format!("{:x}:{:x}",m.dwVolumeSerialNumber,(u64::from(m.nFileIndexHigh)<<32)|u64::from(m.nFileIndexLow))==r.stage_id,"conflict stage changed before unlink");
            cloudsync_base::managed_local_security::locked_path_matches(&f,&stage)?;
            cloudsync_base::managed_local_security::delete_locked(&f)?;drop(f);
        }
        ensure!(!stage.try_exists()?&&cloudsync_engine::cloud::file_id(&target)?==r.stage_id,"conflict stage unlink uncertain");
        let held=provider.mark_and_pin_conflict_exact(&self.w.root,&a.path,&a.new,&r.root_id,&r.stage_id)?;
        let raw=serde_json::to_string(&t)?;
        let tx=self.db.db.unchecked_transaction()?;
        crate::storage::record(&tx,&r.pending,&self.w)?;
        self.w.verify()?;
        settle_metadata(&tx,&raw,&a.path)?;tx.commit()?;drop(held);
        Ok(true)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn native_pinned_conflict_pending_cold_state_and_stop_before_arm()->Result<()>{
        let tmp=tempfile::tempdir()?;let root=tmp.path().join("root");let state=tmp.path().join("state");fs::create_dir(&root)?;
        let w=Workspace::open(&root,&state)?;let db=Index::open(&w.state.join("index.sqlite"),&w.root)?;
        let mut old=manifest(&b"owned old"[..])?.entry();old.file_key="old-fid".into();let new=manifest(&b"owned new"[..])?.entry();
        let t=Tagged{conflict_repin_v1:Record{pending:Pending{apply:Apply{path:"a".into(),old:old.clone(),new:new.clone(),stage:format!("download-{}",digest(format!("a\0{}",new.hash).as_bytes())),backup:format!("retired-{}","a".repeat(32))},mutation:None},root_id:"root-fid".into(),stage_id:"stage-fid".into(),prior_cf_identity:vec![1],conflict_path:"a.conflict".into(),conflict_observed:old.clone()}};
        assert!(arm(&db,&t,Some(&||true)).as_ref().is_err_and(is_watch_interrupted));assert!(read(&db)?.is_none());
        arm(&db,&t,None)?;let serialized=serde_json::to_string(&t)?;assert!(serde_json::from_str::<Pending>(&serialized).is_err());assert!(db.pending().is_err());
        drop(db);let db=Index::open(&w.state.join("index.sqlite"),&w.root)?;let retained=read(&db)?.context("cold tag missing")?;
        let a=&retained.conflict_repin_v1.pending.apply;
        assert_eq!(classify(a,&old,"stage-fid",true,false)?,Step::RevertOld);
        assert_eq!(classify(a,&old,"stage-fid",false,false)?,Step::ApplyOld);
        assert_eq!(classify(a,&Entry::default(),"stage-fid",false,true)?,Step::ApplyMissing);
        let mut applied=new;applied.file_key="stage-fid".into();assert_eq!(classify(a,&applied,"stage-fid",false,false)?,Step::PinNew);
        applied.file_key="unrelated-fid".into();assert!(classify(a,&applied,"stage-fid",false,false).is_err());
        assert!(classify(a,&Entry::default(),"stage-fid",false,false).is_err());
        assert_eq!(serde_json::to_string(&retained)?,serialized);
        // Reject a stale CAS atomically. Metadata requeue survives cold open
        // only after the exact tagged operation is settled by the caller.
        let prior_scan=cloudsync_engine::clientdb::recovery_scan_pending(&db)?;
        {let tx=db.db.unchecked_transaction()?;assert!(settle_metadata(&tx,"stale",&a.path).is_err());}
        assert!(read(&db)?.is_some());assert_eq!(cloudsync_engine::clientdb::recovery_scan_pending(&db)?,prior_scan);
        {let tx=db.db.unchecked_transaction()?;settle_metadata(&tx,&serialized,&a.path)?;tx.commit()?;}
        drop(db);let db=Index::open(&w.state.join("index.sqlite"),&w.root)?;
        assert!(read(&db)?.is_none()&&cloudsync_engine::clientdb::recovery_scan_pending(&db)?);
        assert_eq!(db.db.query_row("SELECT COUNT(*) FROM client_pending WHERE path='a'",[],|r|r.get::<_,i64>(0))?,1);Ok(())
    }
}
