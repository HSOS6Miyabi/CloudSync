//! Test-only ordinary inherited-ACL staging qualification. Not a publish,
//! replacement, durable journal, scan exclusion, or production capability.
use super::*;
use std::os::windows::{fs::{MetadataExt,OpenOptionsExt},io::AsRawHandle};
use windows_sys::Win32::Storage::FileSystem::{
    FileIdInfo,FILE_ID_INFO,GetFileInformationByHandleEx,FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES,READ_CONTROL,FILE_SHARE_READ,FILE_SHARE_WRITE,
    FILE_FLAG_BACKUP_SEMANTICS,FILE_FLAG_OPEN_REPARSE_POINT,
};
type FullId=(u64,[u8;16]);
const UNSAFE:u32=0x400|0x1000|0x40000|0x400000;
fn full(f:&fs::File,dir:bool)->Result<FullId>{
    let m=f.metadata()?;
    ensure!(m.is_dir()==dir && (dir||m.is_file()) && m.file_attributes()&UNSAFE==0,
        "unqualified held object");
    if !dir {security::locked_id(f)?;}
    let mut i:FILE_ID_INFO=unsafe{std::mem::zeroed()};
    ensure!(unsafe{GetFileInformationByHandleEx(f.as_raw_handle() as _,FileIdInfo,
        (&mut i as *mut FILE_ID_INFO).cast(),std::mem::size_of::<FILE_ID_INFO>() as u32)}!=0
        &&i.VolumeSerialNumber!=0&&i.FileId.Identifier!=[0;16],"full ID unavailable");
    Ok((i.VolumeSerialNumber,i.FileId.Identifier))
}
fn only_inherited_dacl(f:&fs::File)->Result<()>{
    use std::{ffi::c_void,ptr::null_mut};
    use windows_sys::Win32::{Foundation::LocalFree,Security::{ACL,ACE_HEADER,DACL_SECURITY_INFORMATION,
        GetAce,GetSecurityDescriptorControl,SE_DACL_PROTECTED},
        Security::Authorization::{GetSecurityInfo,SE_FILE_OBJECT}};
    struct Desc(*mut c_void);
    impl Drop for Desc {fn drop(&mut self){if !self.0.is_null(){unsafe{LocalFree(self.0)};}}}
    let (mut acl,mut sd):(*mut ACL,*mut c_void)=(null_mut(),null_mut());
    let status=unsafe{GetSecurityInfo(f.as_raw_handle() as _,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,
        null_mut(),null_mut(),&mut acl,null_mut(),&mut sd)};
    let _desc=Desc(sd);
    ensure!(status==0&&!acl.is_null()&&!sd.is_null(),"inherited DACL unavailable");
    let (mut control,mut revision)=(0u16,0u32);
    ensure!(unsafe{GetSecurityDescriptorControl(sd,&mut control,&mut revision)}!=0
        && control&SE_DACL_PROTECTED==0,"DACL not inherited");
    let n=unsafe{(*acl).AceCount};
    ensure!(n>0,"empty DACL");
    for i in 0..u32::from(n){
        let mut ace:*mut c_void=null_mut();
        ensure!(unsafe{GetAce(acl,i,&mut ace)}!=0&&!ace.is_null(),"ACE unavailable");
        let header=unsafe{&*ace.cast::<ACE_HEADER>()};
        ensure!(header.AceFlags&0x10!=0,"explicit ACE not qualified; HOLD");
    }
    Ok(())
}
fn directory(path:&Path)->Result<fs::File>{
    security::ordinary(path,true)?;
    Ok(fs::OpenOptions::new().read(true).access_mode(FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES|READ_CONTROL)
        .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).open(path)?)
}
struct Parents(Vec<(PathBuf,fs::File,FullId)>);
impl Parents{
    fn acquire(parent:&Path)->Result<Self>{
        ensure!(parent.canonicalize()?==parent,"parent not canonical");
        security::local_ntfs(parent)?;
        let mut names:Vec<_>=parent.ancestors().filter(|p|p.has_root()).collect();
        names.reverse();
        let mut result=Self(Vec::new());
        for p in names{
            let f=directory(p)?;
            let id=full(&f,true)?;
            result.0.push((p.to_path_buf(),f,id));
        }
        result.verify()?;
        Ok(result)
    }
    fn verify(&self)->Result<()>{
        for (p,f,id) in &self.0{
            ensure!(p.canonicalize()?==*p && full(f,true)?==*id && full(&directory(p)?,true)?==*id,
                "held ancestor changed");
        }
        let volume=self.last()?.2.0;
        ensure!(self.0.iter().all(|x|x.2.0==volume),"ancestor volume differs");
        Ok(())
    }
    fn last(&self)->Result<&(PathBuf,fs::File,FullId)>{self.0.last().context("parent unavailable")}
}
struct HeldStage{_parents:Parents,old:fs::File,stage:fs::File,old_id:FullId,stage_id:FullId,acl:String,parent_acl:String}
impl HeldStage{
    fn verify(&self)->Result<()>{
        self._parents.verify()?;
        ensure!(full(&self.old,false)?==self.old_id&&full(&self.stage,false)?==self.stage_id
            &&self.old_id!=self.stage_id&&self.old_id.0==self._parents.last()?.2.0
            &&self.stage_id.0==self.old_id.0,"held sibling identity changed");
        only_inherited_dacl(&self.old)?;only_inherited_dacl(&self.stage)?;
        ensure!(!security::acl_is_protected(&self.old)?&&!security::acl_is_protected(&self.stage)?
            &&security::acl_fingerprint_handle(&self.old)?==self.acl
            &&security::acl_fingerprint_handle(&self.stage)?==self.acl
            &&security::acl_fingerprint_handle(&self._parents.last()?.1)?==self.parent_acl,
            "inherited owner/group/DACL changed; HOLD");
        Ok(())
    }
}
fn prepare(scope:&LocalApplyScope,intent:&LocalIntent,authority:&impl Fn(&str,u64)->bool,limit:u64)->Result<HeldStage>{
    let p=scope.paths_for(intent,authority)?;
    let Expected::File(expected)=&intent.expected else{anyhow::bail!("existing ordinary target required")};
    ensure!(expected.content.size<=limit,"prior bound");
    let parents=Parents::acquire(&p.parent)?;
    scope.check_apply(intent,&p.parent,authority)?;
    ensure!(reserved(p.stage.file_name().and_then(|x|x.to_str()).context("stage leaf")?),"stage outside reserved names");
    let parent_acl=security::acl_fingerprint_handle(&parents.last()?.1)?;
    let old=LocalApplyScope::lock_exact(&p.active,expected,false)?;
    let old_id=full(&old,false)?;only_inherited_dacl(&old)?;
    ensure!(!security::acl_is_protected(&old)?&&old_id.0==parents.last()?.2.0,
        "non-inherited or different-volume target; HOLD");
    // CREATE_NEW: never open or overwrite an occupied sibling. On any later
    // failure leave this empty/newly created object for inspection, no unlink.
    let stage=security::open_move_locked(&p.stage,true)?;
    let stage_id=full(&stage,false)?;
    let held=HeldStage{_parents:parents,old,stage,old_id,stage_id,acl:expected.acl.clone(),parent_acl};
    held.verify()?;
    ensure!(held.stage.metadata()?.len()==0,"stage is not empty");
    scope.check_apply(intent,&p.parent,authority)?;
    Ok(held)
}
#[test]
fn inherited_held_same_parent_reserved_sibling_only()->Result<()>{
    let tmp=tempfile::TempDir::new()?;
    let root=tmp.path().join("root");
    let state=tmp.path().join("state");
    security::fixture_inherited_workspace(&root)?;
    fs::create_dir(&state)?;
    let scope=LocalApplyScope::open(&root,&state,&"a".repeat(64),7,true)?;
    let root=scope.root().to_path_buf();
    let active=root.join("file.txt");
    security::fixture_write_owned_file(&active,b"old")?;
    let allow=|_:&str,r:u64|r==7;
    let LocalObservation::Exact(old)=scope.observe("file.txt",4096,&allow)? else{anyhow::bail!("fixture prior unqualified")};
    let want=LocalBytes{size:3,digest:blake3::hash(b"new").to_hex().to_string()};
    let intent=LocalIntent{id:"1".repeat(64),binding:"a".repeat(64),relative:"file.txt".into(),revision:7,
        parent_id:security::identity(&root,true)?,expected:Expected::File(old.clone()),desired:Desired::File(want.clone()),remove_approved:false};
    let paths=scope.paths_for(&intent,&allow)?;
    let mut stale=intent.clone();
    if let Expected::File(ref mut prior)=stale.expected {prior.acl="0".repeat(64);}
    assert!(prepare(&scope,&stale,&allow,4096).is_err());
    assert!(!paths.stage.exists());
    let mut held=prepare(&scope,&intent,&allow,4096)?;
    let stage_id=held.stage_id;
    assert!(fs::rename(&root,tmp.path().join("must-not-rename")).is_err());
    held.stage.write_all(b"new")?;
    held.stage.sync_all()?;
    let exact=LocalApplyScope::exact_handle(&mut held.stage,4096)?;
    assert_eq!(exact.content,want);
    assert_eq!(LocalApplyScope::exact_handle(&mut held.old,4096)?,old);
    held.verify()?;
    assert_eq!(held.stage_id,stage_id);
    drop(held);
    assert_eq!(fs::read(&active)?,b"old");
    assert_eq!(fs::read(&paths.stage)?,b"new");
    assert!(prepare(&scope,&intent,&allow,4096).is_err());
    assert_eq!(fs::read(&paths.stage)?,b"new");
    assert!(prepare(&scope,&intent,&|_,_|false,4096).is_err());
    assert_eq!(fs::read(&active)?,b"old");
    Ok(())
}

// This SQL shape probe deliberately does NOT acknowledge an actual publish:
// the active file remains untouched. It proves exact bytes and atomicity of
// candidate rows inside a disposable database, not filesystem/DB atomicity.
fn acknowledge_sql_shape(db:&mut rusqlite::Connection,path:&str,binding:&str,revision:i64,
    before:&str,pending:&[u8],after:&str,rollback_probe:bool)->Result<()>{
    use rusqlite::{params,TransactionBehavior};
    let tx=db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    ensure!(tx.execute("UPDATE wps_base SET data=?1 WHERE path=?2 AND CAST(data AS BLOB)=?3        AND EXISTS(SELECT 1 FROM fixture_pending WHERE path=?2 AND binding=?4 AND rev=?5 AND record=?6)",
        params![after,path,before.as_bytes(),binding,revision,pending])?==1,"raw baseline/pending CAS rejected");
    if rollback_probe {anyhow::bail!("synthetic interruption after baseline statement")}
    ensure!(tx.execute("DELETE FROM fixture_pending WHERE path=?1 AND binding=?2 AND rev=?3 AND record=?4",
        params![path,binding,revision,pending])?==1,"exact pending acknowledgement rejected");
    let actual:String=tx.query_row("SELECT data FROM wps_base WHERE path=?1",[path],|r|r.get(0))?;
    ensure!(actual.as_bytes()==after.as_bytes(),"raw acknowledgement readback mismatch");
    let count:i64=tx.query_row("SELECT count(*) FROM fixture_pending WHERE path=?1",[path],|r|r.get(0))?;
    ensure!(count==0,"pending acknowledgement retained");
    tx.commit()?;
    Ok(())
}

#[test]
fn held_sibling_pending_raw_ack_sql_rollback_not_publish()->Result<()>{
    use rusqlite::{params,Connection};
    let tmp=tempfile::TempDir::new()?;
    let root=tmp.path().join("root");
    let state=tmp.path().join("state");
    security::fixture_inherited_workspace(&root)?;
    fs::create_dir(&state)?;
    let scope=LocalApplyScope::open(&root,&state,&"a".repeat(64),7,true)?;
    let root=scope.root().to_path_buf();
    let active=root.join("file.txt");
    security::fixture_write_owned_file(&active,b"old")?;
    let allow=|_:&str,r:u64|r==7;
    let LocalObservation::Exact(old)=scope.observe("file.txt",4096,&allow)? else{anyhow::bail!("fixture prior unqualified")};
    let want=LocalBytes{size:3,digest:blake3::hash(b"new").to_hex().to_string()};
    let intent=LocalIntent{id:"3".repeat(64),binding:"a".repeat(64),relative:"file.txt".into(),revision:7,
        parent_id:security::identity(&root,true)?,expected:Expected::File(old.clone()),desired:Desired::File(want.clone()),remove_approved:false};
    let paths=scope.paths_for(&intent,&allow)?;
    let stage_name=paths.stage.file_name().and_then(|x|x.to_str()).context("stage name")?;
    let held_name=paths.held.file_name().and_then(|x|x.to_str()).context("quarantine name")?;
    assert!(reserved(stage_name)&&reserved(held_name));
    assert!(reserved(&stage_name.to_ascii_uppercase()));
    let ordinary_near_name=format!(".cloudsync-localapply-stage-{}.tmp","3".repeat(63));
    assert!(!reserved(&ordinary_near_name));
    fs::write(root.join(&ordinary_near_name),b"ordinary sibling")?;
    let dbpath=state.join("test-only-raw-ack.sqlite");
    let before=serde_json::to_string_pretty(&old)?;
    {
        let db=Connection::open(&dbpath)?;
        db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;
            CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;
            CREATE TABLE fixture_pending(path TEXT PRIMARY KEY,binding TEXT NOT NULL,rev INTEGER NOT NULL,record BLOB NOT NULL) WITHOUT ROWID;")?;
        db.execute("INSERT INTO wps_base VALUES(?1,?2)",params![intent.relative,before])?;
    }
    let mut stage=prepare(&scope,&intent,&allow,4096)?;
    // A mainline caller would require a durable reservation before writing any
    // user payload; a later unknown reserved sibling blocks publication.
    // This is a private test fixture recording the actual held stage metadata
    // separately from the (never invoked) publication step.
    let pending=serde_json::to_vec(&serde_json::json!({
        "scope":&intent.binding,"revision":intent.revision,"path":&intent.relative,
        "stage":stage_name,"old":stage.old_id,"new":stage.stage_id,"acl":&stage.acl
    }))?;
    {
        let db=Connection::open(&dbpath)?;
        db.execute_batch("PRAGMA synchronous=FULL;")?;
        db.execute("INSERT INTO fixture_pending VALUES(?1,?2,?3,?4)",
            params![intent.relative,intent.binding,7i64,&pending])?;
    }
    // A late unknown reserved sibling is not the staged object. The actual
    // file is retained; only the separate SQL shape probe runs below.
    fs::write(root.join(held_name),b"unknown reserved sibling")?;
    assert!(reserved(held_name));
    stage.stage.write_all(b"new")?;
    stage.stage.sync_all()?;
    let exact=LocalApplyScope::exact_handle(&mut stage.stage,4096)?;
    stage.verify()?;
    assert_eq!(exact.content,want);
    let after=serde_json::to_string(&exact)?;
    let same_semantics_different_raw=serde_json::to_string(&old)?;
    assert_ne!(same_semantics_different_raw,before);
    let altered_pending=[pending.as_slice(),b" "].concat();
    let check_unchanged=|db:&Connection|->Result<()>{
        let row:(String,Vec<u8>)=db.query_row("SELECT b.data,p.record FROM wps_base b JOIN fixture_pending p USING(path)",
            [],|r|Ok((r.get(0)?,r.get(1)?)))?;
        assert_eq!(row,(before.clone(),pending.clone()));Ok(())
    };
    {
        let mut db=Connection::open(&dbpath)?;
        db.execute_batch("PRAGMA synchronous=FULL;")?;
        assert!(acknowledge_sql_shape(&mut db,&intent.relative,&intent.binding,7,&same_semantics_different_raw,&pending,&after,false).is_err());
        assert!(acknowledge_sql_shape(&mut db,&intent.relative,&intent.binding,7,&before,&altered_pending,&after,false).is_err());
        assert!(acknowledge_sql_shape(&mut db,&intent.relative,&intent.binding,8,&before,&pending,&after,false).is_err());
        check_unchanged(&db)?;
        assert!(acknowledge_sql_shape(&mut db,&intent.relative,&intent.binding,7,&before,&pending,&after,true).is_err());
    }
    {
        let mut db=Connection::open(&dbpath)?;
        db.execute_batch("PRAGMA synchronous=FULL;")?;
        check_unchanged(&db)?;
        // Synthetic SQL acknowledgement of an isolated witness, not a real
        // active-path publication. Never use this as filesystem authority.
        acknowledge_sql_shape(&mut db,&intent.relative,&intent.binding,7,&before,&pending,&after,false)?;
        assert!(acknowledge_sql_shape(&mut db,&intent.relative,&intent.binding,7,&before,&pending,&after,false).is_err());
    }
    let db=Connection::open(&dbpath)?;
    let saved:String=db.query_row("SELECT data FROM wps_base WHERE path=?1",[&intent.relative],|r|r.get(0))?;
    let count:i64=db.query_row("SELECT count(*) FROM fixture_pending",[],|r|r.get(0))?;
    assert_eq!(saved,after);assert_eq!(count,0);
    stage.verify()?;
    assert_eq!(LocalApplyScope::exact_handle(&mut stage.old,4096)?,old);
    drop(stage);
    assert_eq!(fs::read(active)?,b"old");
    assert_eq!(fs::read(paths.stage)?,b"new");
    assert_eq!(fs::read(root.join(held_name))?,b"unknown reserved sibling");
    assert_eq!(fs::read(root.join(ordinary_near_name))?,b"ordinary sibling");
    Ok(())
}

// Test-only bounded census for an ordinary synthetic parent. A reserved name
// is not proof of ownership: only a persisted exact full native identity,
// ACL and verified bytes qualify the one journal-bound stage for exclusion.
// No product scanner, recovery mutation, or remote transfer uses this model.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Census{Clear,OwnedStageOnly,UnknownReservedHold}
fn fixture_census(parent:&Path,expected_name:&str,recorded:Option<(&FullId,&LocalExact)>)->Result<Census>{
    let parents=Parents::acquire(parent)?;
    let mut result=Census::Clear;
    let mut count=0usize;
    for item in fs::read_dir(parent)?{
        let item=item?;
        count+=1;
        ensure!(count<=128,"synthetic census bound");
        let name=item.file_name().into_string().map_err(|_|anyhow::anyhow!("non-UTF8 census leaf"))?;
        if !reserved(&name){continue}
        if name!=expected_name || recorded.is_none(){return Ok(Census::UnknownReservedHold)}
        let (expected_id,expected)=recorded.context("missing exact stage receipt")?;
        let verified=(||->Result<bool>{
            let mut file=security::open_move_locked(&item.path(),false)?;
            let exact=LocalApplyScope::exact_handle(&mut file,expected.content.size)?;
            Ok(full(&file,false)?==*expected_id&&exact==*expected)
        })();
        if !matches!(verified,Ok(true)){return Ok(Census::UnknownReservedHold)}
        result=Census::OwnedStageOnly;
    }
    parents.verify()?;
    if matches!(result,Census::Clear)&&recorded.is_some(){return Ok(Census::UnknownReservedHold)}
    Ok(result)
}
#[test]
fn crash_reserved_census_matches_only_recorded_identity_preserves_hidden()->Result<()>{
    let tmp=tempfile::TempDir::new()?;
    let root=tmp.path().join("root");let state=tmp.path().join("state");
    security::fixture_inherited_workspace(&root)?;fs::create_dir(&state)?;
    let scope=LocalApplyScope::open(&root,&state,&"a".repeat(64),7,true)?;
    let root=scope.root().to_path_buf();
    let active=root.join("file.txt");let hidden=root.join(".ordinary-user-hidden");
    security::fixture_write_owned_file(&active,b"old")?;fs::write(&hidden,b"keep hidden")?;
    let allow=|_:&str,r:u64|r==7;
    let LocalObservation::Exact(old)=scope.observe("file.txt",4096,&allow)? else{anyhow::bail!("old unavailable")};
    let want=LocalBytes{size:3,digest:blake3::hash(b"new").to_hex().to_string()};
    let intent=LocalIntent{id:"4".repeat(64),binding:"a".repeat(64),relative:"file.txt".into(),revision:7,
        parent_id:security::identity(&root,true)?,expected:Expected::File(old.clone()),desired:Desired::File(want.clone()),remove_approved:false};
    let paths=scope.paths_for(&intent,&allow)?;
    let name=paths.stage.file_name().and_then(|x|x.to_str()).context("stage leaf")?;
    let record=ApplyRecord{intent:intent.clone(),epoch:1,stage_file_id:None,stage_acl:None,archive_file_id:None,stage:None,archive:None,committed:false};
    assert!(record.valid());
    assert!(!reserved(".ordinary-user-hidden"));
    assert_eq!(fixture_census(&root,name,None)?,Census::Clear);
    // Crash window: stage CREATE_NEW and exact intended data, but the
    // durable journal has not recorded its identity. Never adopt by bytes.
    let mut orphan=prepare(&scope,&intent,&allow,4096)?;
    orphan.stage.write_all(b"new")?;orphan.stage.sync_all()?;
    let exact=LocalApplyScope::exact_handle(&mut orphan.stage,4096)?;
    let native=orphan.stage_id;
    orphan.verify()?;
    assert_eq!(exact.content,want);
    drop(orphan);
    assert_eq!(fixture_census(&root,name,None)?,Census::UnknownReservedHold);
    let observations=scope.facts(&intent,4096,&allow)?;
    assert_eq!(decide(&record,&observations,7,true,RunKind::Normal),Step::Conflict);
    assert_eq!(decide(&record,&observations,7,true,RunKind::Recovery),Step::Conflict);
    // The following record is a separate synthetic fixture witness, not
    // recovery adoption of an unknown file. Only exact previously recorded
    // identity may classify this leaf, and classification permits no publish.
    let mut reserved_record=record.clone();
    reserved_record.stage_file_id=Some(exact.file_id.clone());
    reserved_record.stage_acl=Some(exact.acl.clone());
    assert!(reserved_record.valid());
    assert_eq!(fixture_census(&root,name,Some((&native,&exact)))?,Census::OwnedStageOnly);
    assert_eq!(decide(&reserved_record,&observations,7,true,RunKind::Recovery),Step::RecordStage);
    let wrong=(native.0,[0u8;16]);
    assert_eq!(fixture_census(&root,name,Some((&wrong,&exact)))?,Census::UnknownReservedHold);
    // An unrelated late reserved name blocks the census even when the first
    // stage has an exact witness. Existing ordinary hidden file is untouched.
    fs::write(&paths.held,b"unknown late collision")?;
    assert_eq!(fixture_census(&root,name,Some((&native,&exact)))?,Census::UnknownReservedHold);
    let later=scope.facts(&intent,4096,&allow)?;
    assert_eq!(decide(&reserved_record,&later,7,true,RunKind::Recovery),Step::Conflict);
    assert_eq!(fs::read(&active)?,b"old");
    assert_eq!(fs::read(&paths.stage)?,b"new");
    assert_eq!(fs::read(&paths.held)?,b"unknown late collision");
    assert_eq!(fs::read(&hidden)?,b"keep hidden");
    Ok(())
}

// Actual owned NTFS no-replace quarantine + durable test-only record. This
// deliberately never publishes the staged bytes and never invokes production
// recovery after a late arrival. The model must return Conflict; all four
// actual objects and the original pending row remain for manual resolution.
#[test]
fn durable_quarantine_crash_late_active_collision_retains_all()->Result<()>{
    use rusqlite::{params,Connection,TransactionBehavior};
    let tmp=tempfile::TempDir::new()?;
    let root=tmp.path().join("root");let state=tmp.path().join("state");
    security::fixture_inherited_workspace(&root)?;fs::create_dir(&state)?;
    let scope=LocalApplyScope::open(&root,&state,&"a".repeat(64),7,true)?;
    let root=scope.root().to_path_buf();let active=root.join("file.txt");
    security::fixture_write_owned_file(&active,b"old")?;
    let allow=|_:&str,r:u64|r==7;
    let LocalObservation::Exact(old)=scope.observe("file.txt",4096,&allow)? else{anyhow::bail!("old unavailable")};
    let want=LocalBytes{size:3,digest:blake3::hash(b"new").to_hex().to_string()};
    let intent=LocalIntent{id:"5".repeat(64),binding:"a".repeat(64),relative:"file.txt".into(),revision:7,
        parent_id:security::identity(&root,true)?,expected:Expected::File(old.clone()),desired:Desired::File(want.clone()),remove_approved:false};
    let paths=scope.paths_for(&intent,&allow)?;
    let dbpath=state.join("test-only-quarantine-journal.sqlite");
    let (raw,full_raw,old_full,stage_full,archive_full,stage_exact,archive_exact)={
        let mut stage=prepare(&scope,&intent,&allow,4096)?;
        let mut db=Connection::open(&dbpath)?;
        db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;
            CREATE TABLE fixture_journal(id TEXT PRIMARY KEY,epoch INTEGER NOT NULL,record TEXT NOT NULL,full_ids BLOB NOT NULL) WITHOUT ROWID;")?;
        let before=ApplyRecord{intent:intent.clone(),epoch:1,stage_file_id:Some(security::locked_id(&stage.stage)?),
            stage_acl:Some(stage.acl.clone()),archive_file_id:None,stage:None,archive:None,committed:false};
        ensure!(before.valid(),"invalid reserved stage record");
        let ids=serde_json::to_vec(&(stage.old_id,stage.stage_id))?;
        // Reservation is durable before writing staged content.
        db.execute("INSERT INTO fixture_journal VALUES(?1,1,?2,?3)",
            params![&intent.id,serde_json::to_string(&before)?,ids])?;
        stage.stage.write_all(b"new")?;stage.stage.sync_all()?;
        let stage_exact=LocalApplyScope::exact_handle(&mut stage.stage,4096)?;
        stage.verify()?;ensure!(stage_exact.content==want,"new bytes differ");
        let mut archive=security::open_move_locked(&paths.archive,true)?;
        security::private_file_locked(&archive)?;
        let archive_full=full(&archive,false)?;
        // Reserve independently owned private history before copying it.
        let mut reserved=before.clone();reserved.epoch=2;reserved.stage=Some(stage_exact.clone());
        reserved.archive_file_id=Some(security::locked_id(&archive)?);
        ensure!(reserved.valid(),"invalid archive reservation");
        let full_raw=serde_json::to_vec(&(stage.old_id,stage.stage_id,archive_full))?;
        let before_raw=serde_json::to_string(&before)?;
        let reserved_raw=serde_json::to_string(&reserved)?;
        ensure!(db.execute("UPDATE fixture_journal SET epoch=2,record=?1,full_ids=?2 WHERE id=?3 AND epoch=1 AND CAST(record AS BLOB)=?4",
            params![&reserved_raw,&full_raw,&intent.id,before_raw.as_bytes()])?==1,"reserve CAS");
        let archive_exact=LocalApplyScope::copy_exact(&mut stage.old,&mut archive,&old.content)?;
        security::private_file_locked(&archive)?;
        ensure!(archive_full!=stage.old_id&&archive_full!=stage.stage_id,"archive identity not independent");
        let mut recorded=reserved;recorded.epoch=3;recorded.archive=Some(archive_exact.clone());
        ensure!(recorded.valid(),"invalid verified record");
        let raw=serde_json::to_string(&recorded)?;
        {
            let tx=db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            ensure!(tx.execute("UPDATE fixture_journal SET epoch=3,record=?1 WHERE id=?2 AND epoch=2 AND CAST(record AS BLOB)=?3 AND full_ids=?4",
                params![&raw,&intent.id,reserved_raw.as_bytes(),&full_raw])?==1,"verify CAS");
            tx.commit()?;
        }
        let read:(i64,String,Vec<u8>)=db.query_row("SELECT epoch,record,full_ids FROM fixture_journal WHERE id=?1",[&intent.id],
            |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
        assert_eq!(read,(3,raw.clone(),full_raw.clone()));
        stage.verify()?;scope.check_apply(&intent,&paths.parent,&allow)?;
        ensure!(missing(&paths.held),"unexpected quarantine leaf");
        assert_eq!(LocalApplyScope::exact_handle(&mut stage.old,4096)?,old);
        assert_eq!(LocalApplyScope::exact_handle(&mut stage.stage,4096)?,stage_exact);
        assert_eq!(LocalApplyScope::exact_handle(&mut archive,4096)?,archive_exact);
        // One exact held original moves to the reserved sibling, no replace.
        security::rename_locked(&stage.old,&paths.held)?;
        assert_eq!(full(&stage.old,false)?,stage.old_id);
        assert_eq!(LocalApplyScope::exact_handle(&mut stage.old,4096)?,old);
        stage.verify()?;
        // Drop all locks/connection as at process death. Do not update the
        // durable record to assert completion and do not publish the stage.
        (raw,full_raw,stage.old_id,stage.stage_id,archive_full,stage_exact,archive_exact)
    };
    drop(scope);
    assert!(!active.exists());
    assert_eq!(fs::read(&paths.held)?,b"old");
    let reopen=LocalApplyScope::open(&root,&state,&"a".repeat(64),7,false)?;
    let db=Connection::open(&dbpath)?;
    let row:(i64,String,Vec<u8>)=db.query_row("SELECT epoch,record,full_ids FROM fixture_journal WHERE id=?1",[&intent.id],
        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
    assert_eq!(row,(3,raw.clone(),full_raw.clone()));
    let recorded:ApplyRecord=serde_json::from_str(&row.1)?;
    ensure!(recorded.valid()&&!recorded.committed&&recorded.intent==intent,"reopened record differs");
    let facts=reopen.facts(&intent,4096,&allow)?;
    assert_eq!(decide(&recorded,&facts,7,true,RunKind::Recovery),Step::RestoreOriginal);
    // Before recovery acts, a late ordinary file wins the active pathname.
    let mut late=security::open_move_locked(&active,true)?;
    late.write_all(b"late user bytes")?;late.sync_all()?;
    let late_id=full(&late,false)?;drop(late);
    let late_facts=reopen.facts(&intent,4096,&allow)?;
    assert_eq!(decide(&recorded,&late_facts,7,true,RunKind::Recovery),Step::Conflict);
    assert_eq!(decide(&recorded,&late_facts,7,true,RunKind::Normal),Step::Conflict);
    assert_eq!(decide(&recorded,&late_facts,8,true,RunKind::Recovery),Step::Deferred);
    // The fixture never acts on a Conflict. Exact actual bytes/ACL and full
    // physical identities of the four distinct objects remain unchanged.
    let mut original=security::open_move_locked(&paths.held,false)?;
    let mut staged=security::open_move_locked(&paths.stage,false)?;
    let mut archived=security::private_archive_locked(&paths.archive)?;
    let mut arrived=security::open_move_locked(&active,false)?;
    assert_eq!(full(&original,false)?,old_full);assert_eq!(LocalApplyScope::exact_handle(&mut original,4096)?,old);
    assert_eq!(full(&staged,false)?,stage_full);assert_eq!(LocalApplyScope::exact_handle(&mut staged,4096)?,stage_exact);
    assert_eq!(full(&archived,false)?,archive_full);assert_eq!(LocalApplyScope::exact_handle(&mut archived,4096)?,archive_exact);
    assert_eq!(full(&arrived,false)?,late_id);
    assert_eq!(LocalApplyScope::exact_handle(&mut arrived,4096)?.content,
        LocalBytes{size:15,digest:blake3::hash(b"late user bytes").to_hex().to_string()});
    assert!(![old_full,stage_full,archive_full].contains(&late_id));
    let after:(i64,String,Vec<u8>)=db.query_row("SELECT epoch,record,full_ids FROM fixture_journal WHERE id=?1",[&intent.id],
        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
    assert_eq!(after,(3,raw,full_raw));
    Ok(())
}

// Reopen an actual synthetic post-publication state. The prior SQL-only
// acknowledgement routine is reused, but can be reached only after all
// physical proofs are held. This is not production recovery or cleanup.
fn fixture_ack_published(scope:&LocalApplyScope,db:&mut rusqlite::Connection,record:&ApplyRecord,
    expected_pending:&[u8],before:&str,after:&str,ids:(FullId,FullId,FullId),revision:u64)->Result<()>{
    let intent=&record.intent;
    let allow=|_:&str,r:u64|r==7;
    ensure!(revision==scope.revision()&&revision==intent.revision,"revision changed");
    let raw:(String,i64,Vec<u8>)=db.query_row("SELECT binding,rev,record FROM fixture_pending WHERE path=?1",
        [&intent.relative],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
    ensure!(raw==(intent.binding.clone(),i64::try_from(revision)?,expected_pending.to_vec()),"unknown pending record");
    let (stored,stored_ids):(ApplyRecord,(FullId,FullId,FullId))=serde_json::from_slice(expected_pending)?;
    ensure!(stored==*record&&stored_ids==ids&&record.valid()&&!record.committed,"invalid pending publication receipt");
    let facts=scope.facts(intent,4096,&allow)?;
    ensure!(decide(record,&facts,revision,true,RunKind::Recovery)==Step::CommitNew,"post-publish observation ambiguous");
    let paths=scope.paths_for(intent,&allow)?;
    let parents=Parents::acquire(&paths.parent)?;
    let Some(stage)=record.stage.as_ref() else{anyhow::bail!("stage missing")};
    let Some(history)=record.archive.as_ref() else{anyhow::bail!("history missing")};
    let Expected::File(old)=&intent.expected else{anyhow::bail!("original missing")};
    ensure!(serde_json::from_str::<LocalExact>(before)?==*old&&serde_json::from_str::<LocalExact>(after)?==*stage,"raw baseline proof differs");
    let active=LocalApplyScope::lock_exact(&paths.active,stage,false)?;
    let held=LocalApplyScope::lock_exact(&paths.held,old,false)?;
    let archive=LocalApplyScope::lock_exact(&paths.archive,history,true)?;
    ensure!((full(&held,false)?,full(&active,false)?,full(&archive,false)?)==ids,"post-publish native IDs differ");
    ensure!(ids.0!=ids.1&&ids.0!=ids.2&&ids.1!=ids.2&&history.content==old.content,
        "independent original history not qualified");
    parents.verify()?;scope.check_apply(intent,&paths.parent,&allow)?;
    ensure!(missing(&paths.stage),"late stage name occupied");
    // No filesystem publication or cleanup follows SQL acknowledgement.
    acknowledge_sql_shape(db,&intent.relative,&intent.binding,i64::try_from(revision)?,before,expected_pending,after,false)
}

#[test]
fn durable_published_before_ack_crash_exact_recovery_or_hold()->Result<()>{
    use rusqlite::{params,Connection};
    for scenario in ["exact","late-same-bytes","late-history-same-bytes","wrong-revision","unknown-pending"]{
        let tmp=tempfile::TempDir::new()?;
        let root=tmp.path().join("root");let state=tmp.path().join("state");
        security::fixture_inherited_workspace(&root)?;fs::create_dir(&state)?;
        let scope=LocalApplyScope::open(&root,&state,&"a".repeat(64),7,true)?;
        let root=scope.root().to_path_buf();let active=root.join("file.txt");
        security::fixture_write_owned_file(&active,b"old")?;
        let allow=|_:&str,r:u64|r==7;
        let LocalObservation::Exact(old)=scope.observe("file.txt",4096,&allow)? else{anyhow::bail!("prior unavailable")};
        let want=LocalBytes{size:3,digest:blake3::hash(b"new").to_hex().to_string()};
        let intent=LocalIntent{id:"6".repeat(64),binding:"a".repeat(64),relative:"file.txt".into(),revision:7,
            parent_id:security::identity(&root,true)?,expected:Expected::File(old.clone()),desired:Desired::File(want.clone()),remove_approved:false};
        let paths=scope.paths_for(&intent,&allow)?;
        let dbpath=state.join("test-only-publish-ack.sqlite");
        let before=serde_json::to_string_pretty(&old)?;
        let (record,pending,ids,after)={
            let mut sibling=prepare(&scope,&intent,&allow,4096)?;
            let db=Connection::open(&dbpath)?;
            db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;
                CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;
                CREATE TABLE fixture_pending(path TEXT PRIMARY KEY,binding TEXT NOT NULL,rev INTEGER NOT NULL,record BLOB NOT NULL) WITHOUT ROWID;")?;
            db.execute("INSERT INTO wps_base VALUES(?1,?2)",params![&intent.relative,&before])?;
            let mut record=ApplyRecord{intent:intent.clone(),epoch:1,stage_file_id:Some(security::locked_id(&sibling.stage)?),
                stage_acl:Some(sibling.acl.clone()),archive_file_id:None,stage:None,archive:None,committed:false};
            ensure!(record.valid(),"invalid stage reservation");
            let reserved=serde_json::to_vec(&(&record,sibling.old_id,sibling.stage_id))?;
            db.execute("INSERT INTO fixture_pending VALUES(?1,?2,7,?3)",params![&intent.relative,&intent.binding,&reserved])?;
            sibling.stage.write_all(b"new")?;sibling.stage.sync_all()?;
            let stage=LocalApplyScope::exact_handle(&mut sibling.stage,4096)?;
            sibling.verify()?;
            let mut archive=security::open_move_locked(&paths.archive,true)?;
            security::private_file_locked(&archive)?;
            let ids=(sibling.old_id,sibling.stage_id,full(&archive,false)?);
            record.epoch=2;record.stage=Some(stage.clone());record.archive_file_id=Some(security::locked_id(&archive)?);
            ensure!(record.valid(),"invalid archive reservation");
            let archive_reserved=serde_json::to_vec(&(&record,ids))?;
            ensure!(db.execute("UPDATE fixture_pending SET record=?1 WHERE path=?2 AND binding=?3 AND rev=7 AND record=?4",
                params![&archive_reserved,&intent.relative,&intent.binding,&reserved])?==1,"archive reserve CAS");
            let history=LocalApplyScope::copy_exact(&mut sibling.old,&mut archive,&old.content)?;
            security::private_file_locked(&archive)?;
            record.epoch=3;record.archive=Some(history.clone());
            ensure!(record.valid()&&!record.committed,"invalid publication intent");
            let pending=serde_json::to_vec(&(&record,ids))?;
            ensure!(db.execute("UPDATE fixture_pending SET record=?1 WHERE path=?2 AND binding=?3 AND rev=7 AND record=?4",
                params![&pending,&intent.relative,&intent.binding,&archive_reserved])?==1,"verified pending CAS");
            let checked:Vec<u8>=db.query_row("SELECT record FROM fixture_pending WHERE path=?1",[&intent.relative],|r|r.get(0))?;
            assert_eq!(checked,pending);
            scope.check_apply(&intent,&paths.parent,&allow)?;
            sibling.verify()?;ensure!(missing(&paths.held),"unexpected quarantine");
            assert_eq!(LocalApplyScope::exact_handle(&mut sibling.old,4096)?,old);
            assert_eq!(LocalApplyScope::exact_handle(&mut sibling.stage,4096)?,stage);
            assert_eq!(LocalApplyScope::exact_handle(&mut archive,4096)?,history);
            // Two real held no-replace native moves, preserving old data.
            security::rename_locked(&sibling.old,&paths.held)?;
            ensure!(missing(&paths.active),"late active; no publish");
            sibling.verify()?;scope.check_apply(&intent,&paths.parent,&allow)?;
            security::rename_locked(&sibling.stage,&paths.active)?;
            sibling.verify()?;
            assert_eq!(full(&sibling.stage,false)?,ids.1);
            assert_eq!(LocalApplyScope::exact_handle(&mut sibling.stage,4096)?,stage);
            // Simulated crash after native publication, before SQLite ack.
            (record,pending,ids,serde_json::to_string(&stage)?)
        };
        drop(scope);
        let reopen=LocalApplyScope::open(&root,&state,&"a".repeat(64),7,false)?;
        let mut db=Connection::open(&dbpath)?;
        db.execute_batch("PRAGMA synchronous=FULL;")?;
        assert_eq!(db.query_row("SELECT data FROM wps_base WHERE path=?1",[&intent.relative],|r|r.get::<_,String>(0))?,before);
        assert_eq!(db.query_row("SELECT record FROM fixture_pending WHERE path=?1",[&intent.relative],|r|r.get::<_,Vec<u8>>(0))?,pending);
        let retained=root.join(".fixture-retained-published");
        let mut changed_pending=pending.clone();
        let mut actual_active_id=ids.1;
        let mut actual_archive_id=ids.2;
        let retained_archive=paths.archive.with_extension("fixture-retained");
        if scenario=="late-same-bytes"{
            // No deletion or overwrite: the original published object remains
            // at an owned alternate path; newcomer has identical bytes but a
            // different physical ID and must never be acknowledged.
            let original=security::open_move_locked(&active,false)?;
            assert_eq!(full(&original,false)?,ids.1);
            security::rename_locked(&original,&retained)?;drop(original);
            let mut new=security::open_move_locked(&active,true)?;
            new.write_all(b"new")?;new.sync_all()?;
            actual_active_id=full(&new,false)?;assert_ne!(actual_active_id,ids.1);
        }else if scenario=="late-history-same-bytes"{
            // Retain the exact original archive under a distinct test-only
            // name; replacement same bytes cannot satisfy the original proof.
            let original=security::open_move_locked(&paths.archive,false)?;
            security::private_file_locked(&original)?;
            assert_eq!(full(&original,false)?,ids.2);
            security::rename_locked(&original,&retained_archive)?;drop(original);
            let mut newcomer=security::open_move_locked(&paths.archive,true)?;
            security::private_file_locked(&newcomer)?;
            newcomer.write_all(b"old")?;newcomer.sync_all()?;
            actual_archive_id=full(&newcomer,false)?;assert_ne!(actual_archive_id,ids.2);
        }else if scenario=="unknown-pending"{
            changed_pending.push(b' ');
            db.execute("UPDATE fixture_pending SET record=?1 WHERE path=?2",params![&changed_pending,&intent.relative])?;
        }
        let rev=if scenario=="wrong-revision"{8}else{7};
        let result=fixture_ack_published(&reopen,&mut db,&record,&pending,&before,&after,ids,rev);
        assert_eq!(result.is_ok(),scenario=="exact","{scenario}");
        let current:String=db.query_row("SELECT data FROM wps_base WHERE path=?1",[&intent.relative],|r|r.get(0))?;
        let pending_count:i64=db.query_row("SELECT count(*) FROM fixture_pending",[],|r|r.get(0))?;
        if scenario=="exact"{assert_eq!(current,after);assert_eq!(pending_count,0);}
        else{
            assert_eq!(current,before);assert_eq!(pending_count,1);
            assert_eq!(db.query_row("SELECT record FROM fixture_pending WHERE path=?1",[&intent.relative],|r|r.get::<_,Vec<u8>>(0))?,changed_pending);
        }
        // No recovery branch removes data. Verify all native identities and
        // independent original bytes remain; exact ack consumed SQL only.
        let mut active_file=security::open_move_locked(&active,false)?;
        let mut held=security::open_move_locked(&paths.held,false)?;
        let mut archive=security::private_archive_locked(&paths.archive)?;
        assert_eq!(full(&active_file,false)?,actual_active_id);
        assert_eq!(LocalApplyScope::exact_handle(&mut active_file,4096)?.content,want);
        assert_eq!(full(&held,false)?,ids.0);assert_eq!(LocalApplyScope::exact_handle(&mut held,4096)?,old);
        assert_eq!(full(&archive,false)?,actual_archive_id);
        let archive_now=LocalApplyScope::exact_handle(&mut archive,4096)?;
        assert_eq!(archive_now.content,old.content);
        if scenario=="late-history-same-bytes"{
            let mut original=security::private_archive_locked(&retained_archive)?;
            assert_eq!(full(&original,false)?,ids.2);
            assert_eq!(LocalApplyScope::exact_handle(&mut original,4096)?,record.archive.clone().context("archive")?);
        }else{assert_eq!(archive_now,record.archive.clone().context("archive")?);}
        assert!(missing(&paths.stage));
        if scenario=="late-same-bytes"{
            let mut original=security::open_move_locked(&retained,false)?;
            assert_eq!(full(&original,false)?,ids.1);
            assert_eq!(LocalApplyScope::exact_handle(&mut original,4096)?,record.stage.clone().context("stage")?);
        }
    }
    Ok(())
}

// Test-only cleanup *eligibility* model. A successful SQL acknowledgement is
// not deletion authority by itself. The caller would still need exact held
// disposition plus durable cleanup receipt; this code has no delete effect.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct FixtureCleanupAck{
    record:ApplyRecord,
    parent:FullId,
    original:FullId,
    published:FullId,
    archive:FullId,
    baseline_raw:String,
}
#[derive(Clone,Copy)]
struct FixtureCleanupObservation<'a>{
    raw_ack:Option<&'a [u8]>,
    pending_absent:bool,
    candidate:&'a str,
    revision:u64,
    authority:bool,
    parent:Option<FullId>,
    original:Option<FullId>,
    published:Option<FullId>,
    archive:Option<FullId>,
    all_ordinary_single_link:bool,
    baseline_raw:&'a str,
    facts:&'a LocalFacts,
}
fn fixture_cleanup_eligible(expected:&FixtureCleanupAck,o:&FixtureCleanupObservation<'_>)->bool{
    let r=&expected.record;
    if !r.valid()||!r.committed||!o.authority||o.revision!=r.intent.revision||!o.pending_absent||
        !o.all_ordinary_single_link||o.parent!=Some(expected.parent)||o.original!=Some(expected.original)||
        o.published!=Some(expected.published)||o.archive!=Some(expected.archive)||
        o.baseline_raw.as_bytes()!=expected.baseline_raw.as_bytes(){return false}
    let Some(raw)=o.raw_ack else{return false};
    let Ok(frozen)=serde_json::to_vec(expected) else{return false};
    if raw!=frozen.as_slice(){return false}
    let Ok(decoded)=serde_json::from_slice::<FixtureCleanupAck>(raw) else{return false};
    if decoded!=*expected{return false}
    let ids=[expected.original,expected.published,expected.archive];
    if ids.iter().any(|id|id.0!=expected.parent.0||id.1==[0;16])||
        ids[0]==ids[1]||ids[0]==ids[2]||ids[1]==ids[2]{return false}
    let Some(stage)=r.stage.as_ref() else{return false};
    let Ok(base)=serde_json::from_str::<LocalExact>(&expected.baseline_raw) else{return false};
    if base!=*stage{return false}
    let leaf=format!(".cloudsync-localapply-quarantine-{}.tmp",r.intent.id);
    let exact_name=match r.intent.relative.rsplit_once('/'){
        Some((parent,_))=>format!("{parent}/{leaf}"),None=>leaf
    };
    if o.candidate!=exact_name||!reserved(o.candidate){return false}
    decide(r,o.facts,o.revision,o.authority,RunKind::Recovery)==Step::RemoveVerifiedQuarantine
}
#[test]
fn acknowledged_quarantine_cleanup_eligibility_rejects_unknown_and_hidden()->Result<()>{
    let local=|id:u64,digest:char|LocalExact{
        file_id:format!("00000001:{id:016x}"),acl:"a".repeat(64),
        content:LocalBytes{size:3,digest:digest.to_string().repeat(64)}};
    let old=local(1,'b');let new=local(2,'c');let history=local(3,'b');
    let intent=LocalIntent{id:"7".repeat(64),binding:"a".repeat(64),relative:"Team/file.txt".into(),revision:7,
        parent_id:"00000001:0000000000000009".into(),expected:Expected::File(old.clone()),desired:Desired::File(new.content.clone()),remove_approved:false};
    let record=ApplyRecord{intent,epoch:4,stage_file_id:Some(new.file_id.clone()),stage_acl:Some(new.acl.clone()),
        archive_file_id:Some(history.file_id.clone()),stage:Some(new.clone()),archive:Some(history.clone()),committed:true};
    ensure!(record.valid(),"invalid test acknowledged record");
    let ack=FixtureCleanupAck{record,parent:(1,[9;16]),original:(1,[1;16]),published:(1,[2;16]),archive:(1,[3;16]),
        baseline_raw:serde_json::to_string(&new)?};
    let raw=serde_json::to_vec(&ack)?;
    let name=format!("Team/.cloudsync-localapply-quarantine-{}.tmp",ack.record.intent.id);
    let facts=LocalFacts{active:LocalObservation::Exact(new.clone()),staged:LocalObservation::Missing,
        held:LocalObservation::Exact(old.clone()),history:HistoryObservation::VerifiedPrivate(history.clone())};
    let observation=FixtureCleanupObservation{raw_ack:Some(&raw),pending_absent:true,candidate:&name,revision:7,authority:true,
        parent:Some(ack.parent),original:Some(ack.original),published:Some(ack.published),archive:Some(ack.archive),
        all_ordinary_single_link:true,baseline_raw:&ack.baseline_raw,facts:&facts};
    assert!(fixture_cleanup_eligible(&ack,&observation));
    // Same name + bytes but another native identity, ACL or legacy key is
    // never cleanup-eligible. Unknown/blocked and missing objects also HOLD.
    let wrong_native=FixtureCleanupObservation{original:Some((1,[8;16])),..observation};
    assert!(!fixture_cleanup_eligible(&ack,&wrong_native));
    let mut changed_acl=old.clone();changed_acl.acl="d".repeat(64);
    let wrong_acl=LocalFacts{held:LocalObservation::Exact(changed_acl),..facts.clone()};
    assert!(!fixture_cleanup_eligible(&ack,&FixtureCleanupObservation{facts:&wrong_acl,..observation}));
    let wrong_key=LocalFacts{held:LocalObservation::Exact(local(8,'b')),..facts.clone()};
    assert!(!fixture_cleanup_eligible(&ack,&FixtureCleanupObservation{facts:&wrong_key,..observation}));
    let wrong_digest=LocalFacts{held:LocalObservation::Exact(local(1,'d')),..facts.clone()};
    assert!(!fixture_cleanup_eligible(&ack,&FixtureCleanupObservation{facts:&wrong_digest,..observation}));
    for held in [LocalObservation::Blocked,LocalObservation::Missing]{
        let unknown=LocalFacts{held,..facts.clone()};
        assert!(!fixture_cleanup_eligible(&ack,&FixtureCleanupObservation{facts:&unknown,..observation}));
    }
    let late_stage=LocalFacts{staged:LocalObservation::Exact(local(8,'c')),..facts.clone()};
    assert!(!fixture_cleanup_eligible(&ack,&FixtureCleanupObservation{facts:&late_stage,..observation}));
    assert!(!fixture_cleanup_eligible(&ack,&FixtureCleanupObservation{raw_ack:None,..observation}));
    let mut extra=raw.clone();extra.push(b' ');
    assert!(!fixture_cleanup_eligible(&ack,&FixtureCleanupObservation{raw_ack:Some(&extra),..observation}));
    assert!(!fixture_cleanup_eligible(&ack,&FixtureCleanupObservation{pending_absent:false,..observation}));
    assert!(!fixture_cleanup_eligible(&ack,&FixtureCleanupObservation{revision:8,..observation}));
    assert!(!fixture_cleanup_eligible(&ack,&FixtureCleanupObservation{authority:false,..observation}));
    assert!(!fixture_cleanup_eligible(&ack,&FixtureCleanupObservation{all_ordinary_single_link:false,..observation}));
    assert!(!fixture_cleanup_eligible(&ack,&FixtureCleanupObservation{parent:Some((1,[8;16])),..observation}));
    assert!(!fixture_cleanup_eligible(&ack,&FixtureCleanupObservation{published:Some((1,[8;16])),..observation}));
    assert!(!fixture_cleanup_eligible(&ack,&FixtureCleanupObservation{archive:Some((1,[8;16])),..observation}));
    let raw_alternate=serde_json::to_string_pretty(&new)?;
    assert!(!fixture_cleanup_eligible(&ack,&FixtureCleanupObservation{baseline_raw:&raw_alternate,..observation}));
    let hidden="Team/.ordinary-user-hidden";
    assert!(!reserved(hidden));
    assert!(!fixture_cleanup_eligible(&ack,&FixtureCleanupObservation{candidate:hidden,..observation}));
    let different=format!("Team/.cloudsync-localapply-quarantine-{}.tmp","8".repeat(64));
    assert!(reserved(&different));
    assert!(!fixture_cleanup_eligible(&ack,&FixtureCleanupObservation{candidate:&different,..observation}));
    // Eligibility only, with no filesystem operation whatsoever.
    Ok(())
}
