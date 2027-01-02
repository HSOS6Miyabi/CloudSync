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
    // Optional only to parse/retain pre-move-only legacy tags. New tags
    // always carry the original receiving handle's full physical identity.
    #[serde(default,skip_serializing_if="Option::is_none")]
    native:Option<NativeRepin>,
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeRepin{
    proof:crate::client_replacement::ReceivingProof,original_full:String,
    #[serde(default,skip_serializing_if="Option::is_none")]
    intent:Option<cloudsync_base::native_replacement::NativeReplacementIntent>,
    armed:bool,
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
        if let Some(n)=&r.native{
            n.proof.validate()?;n.proof.require_original_volume(&n.original_full)?;
            ensure!(n.original_full.split_once(':').is_some_and(|(v,i)|v.len()==16&&i.len()==32&&v.bytes().chain(i.bytes()).all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))),
                "native pinned original full identity absent");
            ensure!(!n.armed||n.intent.is_some(),"armed conflict repin missing exact native intent");
            if let Some(intent)=&n.intent{
                crate::client_replacement::validate_pending(&r.pending,intent)?;
                n.proof.validate_intent(intent)?;intent.require_client_original_identity(&n.original_full)?;
            }
        }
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
fn check_stage(path:&Path,id:&str,e:&Entry,proof:Option<&crate::client_replacement::ReceivingProof>)->Result<()> {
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
            &&resident_ordinary_id(path)?==id,"held conflict stage identity/extent differs");
        if let Some(proof)=proof{proof.verify_held(path,f)?;}
        Ok(())
    };
    check(&held)?;let mut h=blake3::Hasher::new();let n=std::io::copy(&mut held,&mut h)?;
    ensure!(n==e.size&&h.finalize().to_hex().as_str()==e.hash,"held conflict stage bytes differ");check(&held)
}
fn arm(db:&Index,t:&Tagged,interrupt:Option<&(dyn Fn()->bool+Sync)>)->Result<()> {
    t.validate()?;ensure!(db.pending_move()?.is_none(),"pending move overlaps conflict repin");check_watch_interrupt(interrupt)?;
    let mode:String=db.db.query_row("PRAGMA journal_mode",[],|r|r.get(0))?;
    let synchronous:i64=db.db.query_row("PRAGMA synchronous",[],|r|r.get(0))?;
    ensure!(db.db.path().is_some_and(|path|!path.is_empty())&&db.db.is_autocommit()&&synchronous>=2
        &&matches!(mode.as_str(),"delete"|"truncate"|"persist"|"wal"),"conflict repin requires durable FULL Index journal");
    ensure!(db.db.execute("INSERT INTO meta(key,value) VALUES('pending',?1)",[serde_json::to_string(t)?])?==1,"conflict repin pending arm failed");Ok(())
}
fn advance_tag(db:&Index,t:&Tagged,prior:&str)->Result<String>{
    t.validate()?;let raw=serde_json::to_string(t)?;
    ensure!(db.db.execute("UPDATE meta SET value=?1 WHERE key='pending' AND value=?2",rusqlite::params![&raw,prior])?==1,
        "conflict repin native intent CAS refused");Ok(raw)
}
fn settle_metadata(tx:&rusqlite::Transaction<'_>,raw:&str,path:&str)->Result<()> {
    tx.execute("INSERT OR REPLACE INTO meta VALUES('recovery_scan','1')",[])?;
    tx.execute("INSERT OR IGNORE INTO client_pending VALUES(?1)",[path])?;
    ensure!(tx.execute("DELETE FROM meta WHERE key='pending' AND value=?1",[raw])?==1,"conflict repin journal changed before settlement");Ok(())
}
// Legacy classification remains only a historical fixture assertion; the
// production route no longer replays old independent-copy/rollback states.
#[cfg(test)]
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Step{RevertOld,ApplyOld,ApplyMissing,PinNew}
#[cfg(test)]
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
        cloudsync_base::model::native_client_replacement::require_path_clear(&self.w,path)?;
        let original_full=provider.pinned_conflict_native_id(&self.w.root,path,old,&identity,None)?;
        // Stage before reverting the old placeholder: interruption or download
        // failure leaves its original pin untouched and ordinary stage reusable.
        let(stage,proof)=self.download_pinned_with_proof(path,new,old,interrupt)?;
        proof.require_original_volume(&original_full)?;
        let stage_id=resident_ordinary_id(&self.w.work.join(&stage))?;
        // Bind the physical output before the durable placeholder tag.
        let f=std::fs::File::open(self.w.work.join(&stage))?;proof.verify_held(&self.w.work.join(&stage),&f)?;drop(f);
        let root_id=cloudsync_engine::cloud::file_id(&self.w.root)?;
        ensure!(self.cloud.as_ref().context("provider disappeared")?.pinned_conflict_native_id(&self.w.root,path,old,&identity,Some(proof.acl()))?==original_full,
            "pinned conflict full native generation changed during staging");
        let t=Tagged{conflict_repin_v1:Record{pending:Pending{apply:Apply{path:path.into(),old:old.clone(),new:new.clone(),stage,backup:format!("retired-{}",new_id())},mutation:None},root_id,stage_id,prior_cf_identity:identity,conflict_path:conflict_path.into(),conflict_observed:committed.clone(),native:Some(NativeRepin{proof,original_full,intent:None,armed:false})}};
        arm(&self.db,&t,interrupt)?;
        // A durable local transaction has begun; do not admit any more network
        // work, or cancel the local revert/history/apply/pin sequence midway.
        self.recover_conflict_repin()?;Ok(true)
    }
    pub(super) fn recover_conflict_repin(&mut self)->Result<bool>{
        let Some(mut t)=read(&self.db)? else{return Ok(false)};
        let mut raw=serde_json::to_string(&t)?;
        ensure!(self.db.pending_move()?.is_none(),"pending move overlaps conflict repin");
        let provider=self.cloud.as_ref().context("pending pinned conflict requires Native CF provider")?;
        self.w.verify()?;ensure!(cloudsync_engine::cloud::file_id(&self.w.root)?==t.conflict_repin_v1.root_id,"conflict repin root changed");
        // An old independent-copy tag has no qualified native receiving
        // proof. Retain its evidence; do not redownload, copy or infer a
        // missing old generation from same-name bytes.
        let n=t.conflict_repin_v1.native.as_ref().context("legacy pinned conflict tag lacks native proof; retain")?;
        if n.intent.is_none(){
            let r=&t.conflict_repin_v1;let a=&r.pending.apply;
            cloudsync_base::model::native_client_replacement::require_path_clear(&self.w,&a.path)?;
            let target=self.w.path(&a.path)?;let stage=self.w.work.join(&a.stage);
            ensure!(target.try_exists()?&&!self.w.work.join(&a.backup).try_exists()?,"pinned conflict original/rollback position unknown");
            let placeholder=cloudsync_engine::cloud::is_placeholder(&target);
            if placeholder{ensure!(cloudsync_engine::cloud::local_thumbnail_available(&target)?,"conflict pending target nonresident");}
            else{
                let held=File::open(&target)?;
                ensure!(resident_ordinary_id(&target)?==a.old.file_key
                    &&cloudsync_base::managed_local_security::full_file_identity_handle(&held)?==n.original_full
                    &&cloudsync_base::managed_local_security::acl_fingerprint_handle(&held)?==n.proof.acl(),
                    "ordinary reverted original full identity/ACL changed");
            }
            let current=self.w.inspect(&a.path,None,true)?;
            ensure!(current.same(&a.old)&&current.file_key==a.old.file_key,"pinned conflict original changed before native intent");
            // The retained receiving ID, ACL and full bytes are qualified
            // before the only allowed CF revert. No placeholder is reverted
            // for a foreign or incomplete downloaded candidate.
            check_stage(&stage,&r.stage_id,&a.new,Some(&n.proof))?;
            if placeholder{
                provider.revert_pinned_conflict_exact(&self.w.root,&a.path,&a.old,&r.root_id,&r.prior_cf_identity,&n.original_full,n.proof.acl())?;
                #[cfg(test)]
                if TEST_AFTER_OWNED_REVERT.with(|v|v.replace(false)){return Err(WatchInterrupted.into())}
            }
            let intent=crate::client_replacement::prepare_intent(&self.w,&r.pending,&n.proof)?;
            intent.require_client_original_identity(&n.original_full)?;
            t.conflict_repin_v1.native.as_mut().context("native pinned proof disappeared")?.intent=Some(intent);
            raw=advance_tag(&self.db,&t,&raw)?;
        }
        if !t.conflict_repin_v1.native.as_ref().context("native pinned proof absent")?.armed{
            let r=&t.conflict_repin_v1;let intent=r.native.as_ref().and_then(|n|n.intent.as_ref()).context("native pinned Ready intent absent")?;
            crate::client_replacement::reserve_ready(&self.w,&r.pending,intent)?;
            t.conflict_repin_v1.native.as_mut().context("native pinned Ready proof absent")?.armed=true;
            raw=advance_tag(&self.db,&t,&raw)?;
        }
        let r=&t.conflict_repin_v1;let a=&r.pending.apply;
        let intent=r.native.as_ref().and_then(|n|n.armed.then_some(n)).and_then(|n|n.intent.as_ref()).context("native pinned Armed intent absent")?;
        // Shared actor handles every cold quarantine/archive position. A
        // positive receipt never replays native movement even if CF marking
        // is incomplete; unknown/foreign paths are retained.
        crate::client_replacement::recover_armed(&self.w,&r.pending,intent)?;
        let target=self.w.path(&a.path)?;let stage=self.w.work.join(&a.stage);
        ensure!(!stage.try_exists()?&&cloudsync_engine::cloud::file_id(&target)?==r.stage_id,"conflict replacement receiving identity differs");
        ensure!(cloudsync_engine::cloud::local_thumbnail_available(&target)?,"conflict replacement not fully resident");
        // Existing exact mark/pin operation retains the actual full-body
        // readback handle. Shared projection archives the original inode,
        // verifies the CF handle's full native ID/ACL and does not hash it a
        // second time. Both visible/archive holds survive the Index commit.
        let held=provider.mark_and_pin_conflict_exact(&self.w.root,&a.path,&a.new,&r.root_id,&r.stage_id)?;
        let archive=crate::client_replacement::hold_pinned_history(&self.w,&r.pending,intent,&held)?;
        let tx=self.db.db.unchecked_transaction()?;
        let history_id=crate::client_replacement::history_id(&r.pending)?;
        crate::storage::record_pending_version(&tx,&history_id,&a.path,&a.old)?;
        self.w.verify()?;
        settle_metadata(&tx,&raw,&a.path)?;tx.commit()?;
        drop(archive);drop(held);
        crate::client_replacement::project_index(&self.w,&self.db,&r.pending,intent)?;
        Ok(true)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn native_pinned_repin_proof_tag_rejects_stale_or_unbound_armed()->Result<()>{
        use std::io::Write;
        let tmp=tempfile::tempdir()?;let root=tmp.path().join("root");let state=tmp.path().join("state");fs::create_dir(&root)?;
        let w=Workspace::open(&root,&state)?;let db=Index::open(&w.state.join("index.db"),&w.root)?;
        fs::write(w.root.join("item"),b"owned old")?;let old=w.inspect("item",None,true)?;
        let new=manifest(&b"owned incoming"[..])?.entry();let stage=format!("download-{}",digest(format!("item\0{}",new.hash).as_bytes()));
        let mut output=cloudsync_base::managed_local_security::open_native_download_stage(&w,&w.work.join(&stage))?;
        output.write_all(b"owned incoming")?;output.sync_all()?;
        let proof=crate::client_replacement::ReceivingProof::capture(&w,&stage,&output)?;
        assert!(cloudsync_base::native_replacement::resident_cf_native_id(&output,new.size).is_err());drop(output);
        let r=Record{pending:Pending{apply:Apply{path:"item".into(),old:old.clone(),new,stage:stage.clone(),backup:format!("retired-{}",new_id())},mutation:None},
            root_id:cloudsync_engine::cloud::file_id(&w.root)?,stage_id:resident_ordinary_id(&w.work.join(&stage))?,prior_cf_identity:vec![1],
            conflict_path:"item.conflict".into(),conflict_observed:old,native:Some(NativeRepin{proof,original_full:cloudsync_base::managed_local_security::full_file_identity_handle(&File::open(w.root.join("item"))?)?,intent:None,armed:false})};
        let mut t=Tagged{conflict_repin_v1:r};arm(&db,&t,None)?;
        let raw=serde_json::to_string(&t)?;let retained=read(&db)?.context("native proof tag lost")?;
        assert!(retained.conflict_repin_v1.native.is_some()&&serde_json::to_string(&retained)?==raw);
        assert!(advance_tag(&db,&t,"foreign stale tag").is_err());
        t.conflict_repin_v1.native.as_mut().unwrap().armed=true;
        assert!(advance_tag(&db,&t,&raw).is_err());
        assert_eq!(serde_json::to_string(&read(&db)?.context("prior tag missing")?)?,raw);
        Ok(())
    }
    #[test]
    fn native_pinned_conflict_pending_cold_state_and_stop_before_arm()->Result<()>{
        let tmp=tempfile::tempdir()?;let root=tmp.path().join("root");let state=tmp.path().join("state");fs::create_dir(&root)?;
        let w=Workspace::open(&root,&state)?;let db=Index::open(&w.state.join("index.sqlite"),&w.root)?;
        let mut old=manifest(&b"owned old"[..])?.entry();old.file_key="old-fid".into();let new=manifest(&b"owned new"[..])?.entry();
        let t=Tagged{conflict_repin_v1:Record{pending:Pending{apply:Apply{path:"a".into(),old:old.clone(),new:new.clone(),stage:format!("download-{}",digest(format!("a\0{}",new.hash).as_bytes())),backup:format!("retired-{}","a".repeat(32))},mutation:None},root_id:"root-fid".into(),stage_id:"stage-fid".into(),prior_cf_identity:vec![1],conflict_path:"a.conflict".into(),conflict_observed:old.clone(),native:None}};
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
