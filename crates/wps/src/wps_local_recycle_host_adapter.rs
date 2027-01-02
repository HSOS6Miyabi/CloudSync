// Detached private Windows host adapter. Never mint this capability from a
// config value, path name, generic Workspace lock, or user-facing UI state.
// Only the ignored synthetic round trip can build one. No production owner.
#![cfg(windows)]
use anyhow::{ensure,Context,Result};
use rusqlite::{Connection,OptionalExtension,TransactionBehavior,params};
use std::{fs,io::{Seek,SeekFrom},path::{Path,PathBuf},os::windows::{ffi::OsStrExt,io::AsRawHandle}};
use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle,GetFileInformationByHandleEx,
    BY_HANDLE_FILE_INFORMATION,FILE_ID_INFO,FileIdInfo};
extern "C"{
    fn cs_wps_shell_recycle_leaf_candidate_diagnostic_v3(path:*const u16,original:*mut std::ffi::c_void,volume:u64,
        file_id:*const u8,bytes:u64,pidl:*mut u8,pidl_capacity:u32,pidl_size:*mut u32,
        diagnostic:*mut u32,diagnostic_count:u32)->u32;
}
const DDL:&str="CREATE TABLE wps_local_recycle_intent_v1(path TEXT PRIMARY KEY,scope TEXT NOT NULL,group_id INTEGER NOT NULL,parent_id INTEGER NOT NULL,remote_id INTEGER NOT NULL,remote_ver INTEGER NOT NULL,remote_name TEXT NOT NULL,base_data TEXT NOT NULL,local_key TEXT NOT NULL,full_key TEXT NOT NULL,hash TEXT NOT NULL,size INTEGER NOT NULL,nonce TEXT NOT NULL,phase TEXT NOT NULL,receipt_digest TEXT) WITHOUT ROWID";
#[derive(Clone,Debug,PartialEq,Eq)]
struct Intent{
    path:String,scope:String,group:i64,parent:i64,remote_id:i64,remote_ver:i64,remote_name:String,
    base_data:String,local_key:String,full_key:String,hash:String,size:u64,nonce:String,
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub(crate) enum Disposition{NoRequest,Observed,Unknown,Incident}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub(crate) struct RecycleDispositionReceipt{
    disposition:Disposition, numeric_schema_verified:bool,stage:u32,hr_delete:u32,
}
fn exact_positive_diagnostic(d:&[u32;73],len:u32)->bool{
    d[0]==3&&d[1]==27&&d[2]==1&&d[13]==0&&d[14]==0&&d[15]==0&&d[16]==1&&d[17]!=u32::MAX&&d[17]&0x80!=0&&
    d[18]==1&&d[19]==0&&d[20]==0&&d[23]==1&&d[24]==1&&d[25]==0&&matches!(d[26],0|0x00270008)&&
    d[27]==1&&d[28]==0&&d[29]==1&&d[30]==0&&d[33]==0&&d[36]==2&&d[37]==0&&d[38]==1&&
    d[39]==len&&len>2&&d[40]==0&&d[41]==1&&d[42]==len&&d[43]==0&&d[44]==1&&d[45]<=1&&
    d[46]==0&&d[47]==0&&d[48]==1&&d[49]==1&&d[50]==0&&d[51]==1&&d[52]==0&&d[53]==1&&
    d[54]==0&&d[56]!=u32::MAX&&d[56]&(0x10|0x40|0x400|0x1000|0x40000|0x400000)==0&&d[57]==1&&d[58]==1&&
    d[59]>0&&d[59]<32768&&d[60]==0&&d[61]==d[59]&&d[62]==0&&d[63]==1&&
    d[64]==0&&d[65]==1&&d[66]==0&&d[67]==1&&matches!((d[68],d[69]),(0,1)|(1,0))&&
    d[70]==0&&d[71]==0x40400000&&d[72]==1
}
impl Disposition{
    fn phase(self)->&'static str{match self{Self::NoRequest=>"no-request",Self::Observed=>"observed-current-only",
        Self::Unknown=>"armed-unknown",Self::Incident=>"fully-deleted-incident"}}
}
// Only an independently verified owner can eventually construct this. The
// held parent must be real directory/no-reparse/no-share-delete; source is
// actual ordinary singleton, denies writers but permits Shell's delete-share.
// Normal WpsSync must never instantiate it.
#[cfg(test)]
pub(crate) mod owned_round_trip;

pub(crate) struct QualifiedLocalRecycle{
    #[cfg(test)]
    current_item:Option<(Intent,Vec<u8>,String)>,
    owned_scope:String, logical_path:String, exact_path:PathBuf,
    source:fs::File, _parent:fs::File,
    legacy_key:String,full_volume:u64,full_file_id:[u8;16],hash:String,size:u64,
}
fn held_keys(file:&fs::File)->Result<(String,u64,[u8;16])>{
    let mut legacy:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
    let mut full:FILE_ID_INFO=unsafe{std::mem::zeroed()};
    ensure!(unsafe{GetFileInformationByHandle(file.as_raw_handle() as _,&mut legacy)}!=0&&
        unsafe{GetFileInformationByHandleEx(file.as_raw_handle() as _,FileIdInfo,(&mut full as *mut FILE_ID_INFO).cast(),std::mem::size_of::<FILE_ID_INFO>() as u32)}!=0,
        "WPS recycle held physical identity unavailable");
    ensure!(legacy.nNumberOfLinks==1&&legacy.dwFileAttributes&(0x10|0x400|0x1000|0x40000|0x400000)==0,
        "WPS recycle source not an ordinary single-link file");
    let key=format!("{:x}:{:x}",legacy.dwVolumeSerialNumber,((legacy.nFileIndexHigh as u64)<<32)|legacy.nFileIndexLow as u64);
    Ok((key,full.VolumeSerialNumber,full.FileId.Identifier))
}
fn recalc(file:&mut fs::File,size:u64,hash:&str)->Result<()>{
    ensure!(file.metadata()?.len()==size,"WPS recycle source length changed");
    file.seek(SeekFrom::Start(0))?;
    let got=cloudsync_base::ordinary_file::copy_checked(file,&mut std::io::sink(),size)?;
    ensure!(got.size==size&&got.digest==hash,"WPS recycle source content changed");
    file.seek(SeekFrom::Start(0))?;Ok(())
}
// A future fixture owner must retain the original source handle and pinned
// parent across the whole external round trip. Reopen the original name
// without following a final reparse point and deny writes/deletes until the
// audit transaction completes. A new file with identical bytes cannot pass.
impl QualifiedLocalRecycle {
    pub(crate) fn with_restored_original(
        &self,
        audit: impl FnOnce(&str, &str, &str, String, &str, u64) -> Result<()>,
    ) -> Result<()> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
        };
        let dest = &self.exact_path;
        ensure!(dest.is_absolute(), "WPS restore requires an absolute original path");
        cloudsync_base::managed_local_security::private_dir(dest.parent().context("WPS restore parent unavailable")?)?;
        cloudsync_base::managed_local_security::local_ntfs(dest)?;
        cloudsync_base::managed_local_security::ordinary(dest, false)?;
        let mut restored = fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(dest)?;
        let (key, volume, id) = held_keys(&restored)?;
        ensure!(key == self.legacy_key && volume == self.full_volume && id == self.full_file_id
            && volume > 0 && id != [0;16] && held_keys(&self.source)? == (key.clone(), volume, id),
            "WPS restored path does not reference the held original");
        recalc(&mut restored, self.size, &self.hash)?;
        let full = format!("{volume:016x}:{}", id.iter().map(|b|format!("{b:02x}")).collect::<String>());
        audit(&self.logical_path, &self.owned_scope, &key, full, &self.hash, self.size)
    }
}
fn verify_recycle_transaction(tx:&Connection,i:&Intent,allow_create:bool)->Result<()>{
    // Check both commits under the writer lock. FULL alone still permits
    // an in-memory database or a rollback journal that cannot survive a crash.
    let synchronous:i64=tx.query_row("PRAGMA main.synchronous",[],|r|r.get(0))?;
    let journal:String=tx.query_row("PRAGMA main.journal_mode",[],|r|r.get(0))?;
    ensure!(tx.path().is_some_and(|p|!p.is_empty())&&matches!(synchronous,2|3)&&
        matches!(journal.as_str(),"delete"|"truncate"|"persist"|"wal"),
        "WPS recycle requires file-backed FULL durability and persistent journaling");
    let interference:bool=tx.query_row("SELECT EXISTS(
        SELECT 1 FROM temp.sqlite_master WHERE type IN ('table','view','trigger')
            AND tbl_name COLLATE NOCASE IN ('wps_meta','wps_base','wps_local_recycle_intent_v1')
        UNION ALL SELECT 1 FROM main.sqlite_master WHERE type='trigger'
            AND tbl_name COLLATE NOCASE IN ('wps_meta','wps_base','wps_local_recycle_intent_v1'))",[],|r|r.get(0))?;
    ensure!(!interference,"WPS recycle refuses temporary shadows or triggers");
    let binding:Option<String>=tx.query_row("SELECT value FROM main.wps_meta WHERE key='binding'",[],|r|r.get(0)).optional()?;
    let data:Option<String>=tx.query_row("SELECT data FROM main.wps_base WHERE path=?1",[&i.path],|r|r.get(0)).optional()?;
    ensure!(binding.as_deref()==Some(i.scope.as_str())&&data.as_deref()==Some(i.base_data.as_str()),
        "WPS recycle scope or prior exact baseline changed");
    let existing:Option<(String,String)>=tx.query_row("SELECT type,sql FROM main.sqlite_master WHERE name='wps_local_recycle_intent_v1' COLLATE NOCASE",[],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    match existing{
        None if allow_create=>tx.execute_batch(DDL)?,
        Some((kind,sql)) if kind=="table"&&sql==DDL=>{},
        _=>anyhow::bail!("WPS recycle intent schema missing or differs; no repair"),
    }
    Ok(())
}
fn arm(db:&mut Connection,i:&Intent)->Result<()>{
    ensure!(cloudsync_base::model::valid_path(&i.path)&&cloudsync_base::ordinary_file::valid_digest(&i.scope)&&
        cloudsync_base::ordinary_file::valid_digest(&i.hash)&&i.group>0&&i.parent>=0&&i.remote_id>0&&i.remote_ver>0&&
        !i.remote_name.is_empty()&&!i.local_key.is_empty()&&!i.full_key.is_empty()&&
        i.size<=i64::MAX as u64&&i.nonce.len()==32&&i.base_data.len()<=1024*1024,"WPS recycle intent invalid");
    let tx=db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    verify_recycle_transaction(&tx,i,true)?;
    let count:i64=tx.query_row("SELECT COUNT(*) FROM main.wps_local_recycle_intent_v1",[],|r|r.get(0))?;
    ensure!(count<100000,"WPS recycle journal capacity reached; history retained");
    // The original NTFS object can return under another path or be assigned
    // a new provider ID. Neither change authorizes a second recycle.
    let related:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM main.wps_local_recycle_intent_v1
        WHERE scope<>?1 OR path=?2 OR (group_id=?3 AND parent_id=?4 AND remote_name=?5)
           OR (group_id=?3 AND remote_id=?6) OR local_key=?7 OR full_key=?8 OR nonce=?9)",
        params![i.scope,i.path,i.group,i.parent,i.remote_name,i.remote_id,i.local_key,i.full_key,i.nonce],|r|r.get(0))?;
    ensure!(!related,"WPS recycle target already has durable intent; no automatic replay");
    let affected=tx.execute("INSERT INTO main.wps_local_recycle_intent_v1 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,'armed-unknown',NULL)",
        params![i.path,i.scope,i.group,i.parent,i.remote_id,i.remote_ver,i.remote_name,i.base_data,i.local_key,i.full_key,i.hash,i.size,i.nonce])?;
    ensure!(affected==1,"WPS recycle failed to arm exactly one intent");
    tx.commit()?;Ok(())
}
fn record(db:&mut Connection,i:&Intent,status:Disposition,receipt:Option<&str>)->Result<()>{
    ensure!((status==Disposition::Observed)==receipt.is_some(),"WPS recycle observed receipt mismatch");
    if let Some(v)=receipt{ensure!(cloudsync_base::ordinary_file::valid_digest(v),"WPS recycle receipt digest invalid");}
    let tx=db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    verify_recycle_transaction(&tx,i,false)?;
    let affected=tx.execute("UPDATE main.wps_local_recycle_intent_v1 SET phase=?1,receipt_digest=?2 WHERE
        path=?3 AND scope=?4 AND nonce=?5 AND phase='armed-unknown' AND base_data=?6 AND local_key=?7 AND full_key=?8
        AND hash=?9 AND size=?10 AND group_id=?11 AND parent_id=?12 AND remote_id=?13 AND remote_ver=?14 AND remote_name=?15",
        params![status.phase(),receipt,i.path,i.scope,i.nonce,i.base_data,i.local_key,i.full_key,i.hash,i.size,
            i.group,i.parent,i.remote_id,i.remote_ver,i.remote_name])?;
    ensure!(affected==1,"WPS recycle result intent changed; retain uncertainty");
    // Never drop old baseline here. Even an observed current PIDL is not a
    // durable restore identity; separate qualified retirement is mandatory.
    tx.commit()?;Ok(())
}
pub(crate) fn execute_qualified(
    db:&mut Connection, owner:&mut QualifiedLocalRecycle, path:&str,dest:&Path,
    group:i64,parent:i64,remote_id:i64,remote_ver:i64,remote_name:&str,
    raw_prior_baseline:&str,expected_legacy:&str,expected_hash:&str,expected_size:u64,
)->Result<RecycleDispositionReceipt>{
    ensure!(owner.logical_path==path&&owner.exact_path==dest&&owner.legacy_key==expected_legacy&&
        owner.hash==expected_hash&&owner.size==expected_size,"WPS recycle owner scope or source differs");
    cloudsync_base::managed_local_security::private_dir(dest.parent().context("WPS recycle parent unavailable")?)?;
    cloudsync_base::managed_local_security::local_ntfs(dest)?;
    cloudsync_base::managed_local_security::ordinary(dest,false)?;
    let (legacy,volume,id)=held_keys(&owner.source)?;
    ensure!(legacy==owner.legacy_key&&volume==owner.full_volume&&id==owner.full_file_id&&volume>0&&id!=[0;16],
        "WPS recycle actual held identity differs");
    recalc(&mut owner.source,expected_size,expected_hash)?;
    let full_key=format!("{volume:016x}:{}",id.iter().map(|b|format!("{b:02x}")).collect::<String>());
    let i=Intent{path:path.into(),scope:owner.owned_scope.clone(),group,parent,remote_id,remote_ver,
        remote_name:remote_name.into(),base_data:raw_prior_baseline.into(),local_key:legacy,full_key,
        hash:expected_hash.into(),size:expected_size,nonce:uuid::Uuid::new_v4().simple().to_string()};
    arm(db,&i)?; // actual committed one-attempt durable intent before FFI.
    let wide:Vec<u16>=dest.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut pidl=vec![0u8;65536];let mut n=0;
    let mut diagnostic=[u32::MAX;73];
    let code=unsafe{cs_wps_shell_recycle_leaf_candidate_diagnostic_v3(wide.as_ptr(),owner.source.as_raw_handle(),volume,id.as_ptr(),
        expected_size,pidl.as_mut_ptr(),pidl.len() as u32,&mut n,diagnostic.as_mut_ptr(),diagnostic.len() as u32)};
    let numeric_schema_verified=diagnostic[0]==3&&diagnostic[2]==code;
    let mut receipt=None;
    let status=match code{
        0 if numeric_schema_verified&&(1..=11).contains(&diagnostic[1])=>Disposition::NoRequest,
        3=>Disposition::Incident,
        1 if numeric_schema_verified&&exact_positive_diagnostic(&diagnostic,n)&&(n as usize)<=pidl.len()&&
            held_keys(&owner.source).is_ok_and(|(l,v,f)|l==i.local_key&&v==volume&&f==id)&&
            recalc(&mut owner.source,expected_size,expected_hash).is_ok()&&
            fs::symlink_metadata(dest).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound)=>{
            receipt=Some(blake3::hash(&pidl[..n as usize]).to_hex().to_string());Disposition::Observed
        },
        _=>Disposition::Unknown,
    };
    // A lost result transaction leaves prior durable ArmedUnknown, no replay.
    record(db,&i,status,receipt.as_deref())?;
    // Keep an observed locator only in the test owner's memory until the
    // single immediate restore. Never reconstruct one from journal data.
    #[cfg(test)]
    if let Some(digest)=receipt{
        pidl.truncate(n as usize);
        owner.current_item=Some((i,pidl,digest));
    }
    // Only fixed numeric summary reaches the host. PIDL stays local and is
    // represented in the journal only by its digest; not durable authority.
    Ok(RecycleDispositionReceipt{disposition:status,numeric_schema_verified,
        stage:if numeric_schema_verified{diagnostic[1]}else{u32::MAX},
        hr_delete:if numeric_schema_verified{diagnostic[26]}else{u32::MAX}})
}
#[cfg(test)]
mod tests{
    use super::*;
    fn fixture()->(tempfile::TempDir,Connection,Intent){
        let dir=tempfile::tempdir().unwrap();
        let db=Connection::open(dir.path().join("intent.sqlite")).unwrap();
        db.execute_batch("PRAGMA synchronous=FULL; CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL); CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL);").unwrap();
        let i=Intent{path:"root/file".into(),scope:"a".repeat(64),group:1,parent:2,remote_id:3,remote_ver:4,
            remote_name:"file".into(),base_data:"old raw".into(),local_key:"1:2".into(),full_key:"full".into(),
            hash:"b".repeat(64),size:5,nonce:"c".repeat(32)};
        db.execute("INSERT INTO wps_meta VALUES('binding',?1)",[&i.scope]).unwrap();
        db.execute("INSERT INTO wps_base VALUES(?1,?2)",params![i.path,i.base_data]).unwrap();
        (dir,db,i)
    }
    #[test]
    fn unsafe_transactions_neither_arm_nor_finalize(){
        for setup in [
            "PRAGMA main.journal_mode=MEMORY",
            "PRAGMA main.journal_mode=OFF",
            "PRAGMA main.synchronous=NORMAL",
            "CREATE TEMP TABLE WPS_META AS SELECT * FROM main.wps_meta",
            "CREATE TEMP VIEW WPS_BASE AS SELECT * FROM main.wps_base",
            "CREATE TEMP TABLE WPS_LOCAL_RECYCLE_INTENT_V1 AS SELECT * FROM main.wps_local_recycle_intent_v1",
            "CREATE TRIGGER t AFTER INSERT ON wps_local_recycle_intent_v1 BEGIN DELETE FROM wps_local_recycle_intent_v1; END",
            "CREATE TEMP TRIGGER t BEFORE UPDATE ON main.wps_local_recycle_intent_v1 BEGIN SELECT RAISE(IGNORE); END",
            "CREATE TRIGGER t AFTER UPDATE ON wps_meta BEGIN SELECT 1; END",
            "CREATE TEMP TRIGGER t AFTER UPDATE ON main.wps_base BEGIN SELECT 1; END",
        ]{
            for armed in [false,true]{
                let (_dir,mut db,i)=fixture();
                if armed{arm(&mut db,&i).unwrap();}else{db.execute_batch(DDL).unwrap();}
                db.execute_batch(setup).unwrap();
                if armed{
                    assert!(record(&mut db,&i,Disposition::NoRequest,None).is_err(),"{setup}");
                }else{
                    assert!(arm(&mut db,&i).is_err(),"{setup}");
                }
                let phase:Option<String>=db.query_row("SELECT phase FROM main.wps_local_recycle_intent_v1",[],|r|r.get(0)).optional().unwrap();
                assert_eq!(phase.as_deref(),armed.then_some("armed-unknown"),"{setup}");
            }
        }
    }
    #[test]
    fn persistent_journals_allow_unrelated_temp_objects(){
        for mode in ["DELETE","TRUNCATE","PERSIST","WAL"]{
            let (_dir,mut db,i)=fixture();
            let actual:String=db.query_row(&format!("PRAGMA main.journal_mode={mode}"),[],|r|r.get(0)).unwrap();
            assert!(actual.eq_ignore_ascii_case(mode));
            db.execute_batch("CREATE TEMP TABLE unrelated(x);
                CREATE TEMP TRIGGER t AFTER INSERT ON unrelated BEGIN SELECT 1; END").unwrap();
            arm(&mut db,&i).unwrap();
            record(&mut db,&i,Disposition::NoRequest,None).unwrap();
        }
    }
    #[test]
    fn status_diagnostic_rejects_every_unqualified_positive_subset(){
        let mut d=[u32::MAX;73];
        for i in [13,14,15,19,20,25,26,28,30,33,37,40,43,46,47,45,50,52,54,60,62,64,66,69,70]{d[i]=0;}
        for i in [2,16,18,23,24,27,29,38,41,44,48,49,51,53,57,58,63,65,67,68,72]{d[i]=1;}
        d[0]=3;d[1]=27;d[17]=0x280;d[36]=2;d[39]=24;d[42]=24;d[56]=32;d[59]=78;d[61]=78;d[71]=0x40400000;
        assert!(exact_positive_diagnostic(&d,24));
        d[26]=0x00270008;assert!(exact_positive_diagnostic(&d,24));
        d[26]=0x0027000a;assert!(!exact_positive_diagnostic(&d,24));
        d[26]=0;d[48]=0;assert!(!exact_positive_diagnostic(&d,24));
        d[48]=1;d[72]=0;assert!(!exact_positive_diagnostic(&d,24));
        d[72]=1;d[33]=12;assert!(!exact_positive_diagnostic(&d,24));
    }
    #[test]
    fn durable_intent_dispositions_preserve_baseline_and_block_replay(){
        for status in [Disposition::NoRequest,Disposition::Observed,Disposition::Unknown,Disposition::Incident]{
            let (_dir,mut db,i)=fixture();arm(&mut db,&i).unwrap();
            assert!(arm(&mut db,&i).is_err());
            let digest="d".repeat(64);
            record(&mut db,&i,status,(status==Disposition::Observed).then_some(digest.as_str())).unwrap();
            assert!(arm(&mut db,&i).is_err());
            assert_eq!(db.query_row("SELECT phase FROM wps_local_recycle_intent_v1",[],|r|r.get::<_,String>(0)).unwrap(),status.phase());
            assert_eq!(db.query_row("SELECT data FROM wps_base",[],|r|r.get::<_,String>(0)).unwrap(),i.base_data);
        }
    }
    #[test]
    fn observed_recycle_digest_survives_disk_reopen_but_is_not_restore_locator(){
        // Own synthetic file-backed SQLite only. No Windows Shell/provider call
        // and no durable real PIDL; the digest is deliberately synthetic.
        let t=tempfile::tempdir().unwrap();let path=t.path().join("recycle-observed.sqlite");
        let i=Intent{path:"root/file".into(),scope:"a".repeat(64),group:1,parent:2,remote_id:3,remote_ver:4,
            remote_name:"file".into(),base_data:"synthetic prior raw".into(),local_key:"1:2".into(),
            full_key:"0000000000000001:02020202020202020202020202020202".into(),
            hash:"b".repeat(64),size:5,nonce:"c".repeat(32)};
        let digest="d".repeat(64);
        {
            let mut db=Connection::open(&path).unwrap();
            db.execute_batch("PRAGMA synchronous=FULL; CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL); CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL);").unwrap();
            db.execute("INSERT INTO wps_meta VALUES('binding',?1)",[&i.scope]).unwrap();
            db.execute("INSERT INTO wps_base VALUES(?1,?2)",params![i.path,i.base_data]).unwrap();
            arm(&mut db,&i).unwrap();
            record(&mut db,&i,Disposition::Observed,Some(digest.as_str())).unwrap();
        }
        {
            let mut db=Connection::open(&path).unwrap();
            db.execute_batch("PRAGMA synchronous=FULL;").unwrap();
            // The real durable schema stores identity and digest, never a
            // replayable locator. Same bytes/name is not original restore.
            let fields:Vec<String>={let mut q=db.prepare("PRAGMA table_info(wps_local_recycle_intent_v1)").unwrap();
                let mapped=q.query_map([],|r|r.get::<_,String>(1)).unwrap(); mapped.collect::<rusqlite::Result<Vec<_>>>().unwrap()};
            assert_eq!(fields.iter().map(String::as_str).collect::<Vec<_>>(),vec!["path","scope","group_id","parent_id","remote_id","remote_ver","remote_name",
                "base_data","local_key","full_key","hash","size","nonce","phase","receipt_digest"]);
            let current:(String,i64,i64,i64,i64,String,String,String,String)=db.query_row(
                "SELECT scope,group_id,parent_id,remote_id,remote_ver,local_key,full_key,phase,receipt_digest FROM wps_local_recycle_intent_v1",
                [],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?))).unwrap();
            assert_eq!(current,(i.scope.clone(),i.group,i.parent,i.remote_id,i.remote_ver,i.local_key.clone(),i.full_key.clone(),
                "observed-current-only".to_string(),digest.clone()));
            assert_eq!(db.query_row("SELECT data FROM wps_base WHERE path=?1",[&i.path],|r|r.get::<_,String>(0)).unwrap(),i.base_data);
            assert!(arm(&mut db,&i).is_err());
            assert!(record(&mut db,&i,Disposition::Observed,Some(digest.as_str())).is_err());
            let mut alias=i.clone();alias.path="root/restored-alias".into();alias.nonce="e".repeat(32);
            db.execute("INSERT INTO wps_base VALUES(?1,?2)",params![alias.path,alias.base_data]).unwrap();
            assert!(arm(&mut db,&alias).is_err());
            assert_eq!(db.query_row("SELECT COUNT(*) FROM wps_local_recycle_intent_v1",[],|r|r.get::<_,i64>(0)).unwrap(),1);
        }
    }
    #[test]
    fn renamed_or_rebound_original_cannot_arm_under_a_new_provider_id(){
        let (_dir,mut db,i)=fixture();
        arm(&mut db,&i).unwrap();
        let mut other=i.clone();
        other.path="root/sibling".into();
        other.remote_name="sibling".into();
        other.remote_id+=1;
        other.nonce="e".repeat(32);
        db.execute("INSERT INTO wps_base VALUES(?1,?2)",params![other.path,other.base_data]).unwrap();
        other.local_key="1:9".into();
        assert!(arm(&mut db,&other).is_err()); // full key still belongs to original
        other.full_key="0000000000000001:09090909090909090909090909090909".into();
        other.local_key=i.local_key.clone();
        assert!(arm(&mut db,&other).is_err());
        other.local_key="1:9".into();
        other.nonce=i.nonce.clone();
        assert!(arm(&mut db,&other).is_err());
        other.nonce="e".repeat(32);
        arm(&mut db,&other).unwrap(); // independent sibling
    }
    #[test]
    fn lost_result_scope_and_same_remote_object_do_not_rearm(){
        let (_dir,mut db,i)=fixture();arm(&mut db,&i).unwrap();
        let mut alias=i.clone();alias.path="root/renamed".into();alias.nonce="e".repeat(32);
        db.execute("INSERT INTO wps_base VALUES(?1,?2)",params![alias.path,alias.base_data]).unwrap();
        assert!(arm(&mut db,&alias).is_err());
        db.execute("UPDATE wps_base SET data='changed' WHERE path=?1",[&i.path]).unwrap();
        assert!(record(&mut db,&i,Disposition::NoRequest,None).is_err());
        let phase:String=db.query_row("SELECT phase FROM wps_local_recycle_intent_v1",[],|r|r.get(0)).unwrap();
        assert_eq!(phase,"armed-unknown");
        // Synthetic SQLite only. No Shell call.
    }
}
