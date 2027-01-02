//! Optional ordinary original-object tracking. A live witness is captured
//! only from an existing actual baseline and held original local file. The
//! existing remote delete transaction advances it to a terminal tombstone.
//! Absence is not proof of provider recycle membership or a Shell event.
use super::*;
const DDL:&str="CREATE TABLE wps_remote_original_receipt_v1(path TEXT PRIMARY KEY,scope TEXT NOT NULL,transform TEXT NOT NULL,baseline TEXT NOT NULL,full_key TEXT NOT NULL,nonce TEXT NOT NULL UNIQUE,phase TEXT NOT NULL,receipt_digest TEXT) WITHOUT ROWID";
const MAX_ROWS:usize=4096;
const MAX_RECORD_BYTES:usize=1024*1024;
const MAX_RECORD_BUDGET:usize=32*1024*1024;
const TRACK_READ_BUDGET:u64=8*1024*1024*1024;
#[derive(Clone,Debug,PartialEq,Eq)]
pub(super) struct Receipt{pub(super) path:String,pub(super) scope:String,pub(super) baseline_raw:String,pub(super) baseline:Baseline,
    pub(super) full_key:String,pub(super) nonce:String,pub(super) phase:String,pub(super) digest:Option<String>}
fn schema(db:&Connection)->Result<bool>{
    let actual:Option<(String,String)>=db.query_row("SELECT type,sql FROM main.sqlite_master WHERE name='wps_remote_original_receipt_v1' COLLATE NOCASE",[],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    let shadow:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_temp_master WHERE lower(name)='wps_remote_original_receipt_v1' OR lower(tbl_name)='wps_remote_original_receipt_v1')",[],|r|r.get(0))?;
    ensure!(!shadow,"WPS original receipt temporary schema interference");
    let Some((kind,sql))=actual else{return Ok(false)};
    let bad:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM main.sqlite_master WHERE type='trigger' AND lower(tbl_name) IN ('wps_remote_original_receipt_v1','wps_meta','wps_base'))
        OR EXISTS(SELECT 1 FROM sqlite_temp_master WHERE lower(name) IN ('wps_meta','wps_base') OR lower(tbl_name) IN ('wps_meta','wps_base'))",[],|r|r.get(0))?;
    ensure!(!bad&&kind=="table"&&sql==DDL,"WPS original receipt journal schema differs");Ok(true)
}
fn meta(db:&Connection,key:&str)->Result<String>{
    db.query_row("SELECT value FROM main.wps_meta WHERE key=?1",[key],|r|r.get(0)).context("WPS original receipt binding unavailable")
}
fn terminal_digest(r:&Receipt)->String{
    let mut h=blake3::Hasher::new();h.update(b"CloudSync/WPS/remote-original-terminal-delete/v1\0");
    for s in [&r.path,&r.scope,&r.baseline_raw,&r.full_key,&r.nonce]{h.update(&(s.len() as u64).to_le_bytes());h.update(s.as_bytes());}
    h.finalize().to_hex().to_string()
}
fn valid(r:&Receipt,scope:&str)->bool{
    let b=&r.baseline;
    model::valid_path(&r.path)&&r.path.contains('/')&&r.path.len()<=8192&&r.scope==scope&&cloudsync_base::ordinary_file::valid_digest(scope)&&
    r.baseline_raw.len()<=MAX_RECORD_BYTES&&b.kind=="file"&&b.group_id>0&&b.remote_id>0&&b.parent_id>=0&&b.fver>0&&
    !b.remote_name.is_empty()&&b.remote_name.len()<=8192&&valid_recycle_legacy_key(&b.local_file_key)&&valid_recycle_full_key(&r.full_key)&&
    cloudsync_base::ordinary_file::valid_digest(&b.hash)&&b.size==b.remote_size&&b.size<=i64::MAX as u64&&b.fsha.len()==40&&b.fsha.bytes().all(|c|c.is_ascii_hexdigit())&&
    r.nonce.len()==32&&r.nonce.bytes().all(|c|c.is_ascii_digit()||matches!(c,b'a'..=b'f'))&&
    match r.phase.as_str(){"live"|"armed"=>r.digest.is_none(),"deleted"|"verified"=>r.digest.as_deref()==Some(terminal_digest(r).as_str()),_=>false}
}
fn read_all(db:&Connection)->Result<Vec<Receipt>>{
    if !schema(db)?{return Ok(vec![])};
    let scope=meta(db,"binding")?;ensure!(meta(db,"transform_fingerprint")?=="off","WPS original receipt requires ordinary stored content binding");
    let mut q=db.prepare("SELECT CASE WHEN length(CAST(path AS BLOB))<=8192 THEN path END,CASE WHEN length(CAST(scope AS BLOB))=64 THEN scope END,CASE WHEN length(CAST(transform AS BLOB))=3 THEN transform END,
        CASE WHEN length(CAST(baseline AS BLOB))<=1048576 THEN baseline END,CASE WHEN length(CAST(full_key AS BLOB))=49 THEN full_key END,CASE WHEN length(CAST(nonce AS BLOB))=32 THEN nonce END,CASE WHEN length(CAST(phase AS BLOB))<=8 THEN phase END,CASE WHEN receipt_digest IS NULL THEN NULL WHEN length(CAST(receipt_digest AS BLOB))=64 THEN receipt_digest ELSE '' END
        FROM main.wps_remote_original_receipt_v1 LIMIT 4097")?;
    let mut rows=q.query([])?;let mut out=Vec::new();let mut budget=0usize;
    let mut paths=BTreeSet::new();let mut ids=BTreeSet::new();let mut names=BTreeSet::new();let mut full=BTreeSet::new();
    while let Some(row)=rows.next()?{
        ensure!(out.len()<MAX_ROWS,"WPS original receipt count exceeds bound");
        let transform:String=row.get(2)?;let raw:String=row.get(3)?;
        let r=Receipt{path:row.get(0)?,scope:row.get(1)?,baseline:serde_json::from_str(&raw)?,baseline_raw:raw,
            full_key:row.get(4)?,nonce:row.get(5)?,phase:row.get(6)?,digest:row.get(7)?};
        ensure!(transform=="off"&&valid(&r,&scope),"WPS original receipt identity/phase differs");
        if r.phase!="live"{let b=&r.baseline;ensure!(paths.insert(r.path.to_lowercase())&&ids.insert((b.group_id,b.remote_id))&&
            names.insert((b.group_id,b.parent_id,b.remote_name.to_lowercase()))&&full.insert(r.full_key.clone()),"WPS original receipt terminal/armed alias ambiguity");}
        budget=budget.checked_add(r.path.len()+r.baseline_raw.len()+r.full_key.len()+r.nonce.len()+256).context("WPS original receipt budget overflow")?;
        ensure!(budget<=MAX_RECORD_BUDGET,"WPS original receipt budget exceeded");out.push(r);
    }
    Ok(out)
}
pub(super) fn automatic_restore_option(value:Option<&str>,tracking:bool)->Result<bool>{
    let enabled=match value{None|Some("false")=>false,Some("true")=>true,_=>bail!("WPS restore_returned_original must be true or false")};
    ensure!(!enabled||tracking,"WPS restore_returned_original requires track_original_recovery=true");
    Ok(enabled)
}
/// Snapshot is only a candidate filter, never proof of held physical identity.
#[cfg(any(windows,test))]
pub(super) fn detected_return(db:&Connection,local:&BTreeMap<String,Entry>,remote:&BTreeMap<String,RemoteNode>)->Result<Option<Receipt>>{
    let mut found=None;
    for r in read_all(db)?.into_iter().filter(|r|r.phase=="deleted"){
        let b=&r.baseline;
        let Some(e)=local.get(&r.path) else{continue};
        if e.kind!="file"||e.file_key!=b.local_file_key||e.size!=b.size||e.hash!=b.hash{continue}
        ensure!(found.is_none(),"WPS multiple returned originals require separate explicit review");
        found=Some(r);
    }
    let Some(r)=found else{return Ok(None)};
    let b=&r.baseline;let folded=r.path.to_lowercase();let name=b.remote_name.to_lowercase();
    // Only one candidate may be evaluated; a single linear census guards
    // observed namespace/legacy-key ambiguity, never a per-receipt full scan.
    if local.iter().any(|(p,e)|p!=&r.path&&(p.to_lowercase()==folded||e.file_key==b.local_file_key))
        ||remote.iter().any(|(p,n)|p.to_lowercase()==folded||(n.group_id==b.group_id&&(n.id==b.remote_id||(n.parent_id==b.parent_id&&n.remote_name.to_lowercase()==name)))){return Ok(None)}
    Ok(Some(r))
}
pub(super) fn has_receipts(db:&Connection)->Result<bool>{Ok(!read_all(db)?.is_empty())}
pub(super) fn is_armed(db:&Connection,path:&str)->Result<bool>{Ok(read_all(db)?.iter().any(|r|r.path==path&&r.phase=="armed"))}
pub(super) fn has_terminal(db:&Connection)->Result<bool>{Ok(read_all(db)?.iter().any(|r|matches!(r.phase.as_str(),"deleted"|"verified")))}
pub(super) fn get_terminal(db:&Connection,path:&str)->Result<Option<Receipt>>{Ok(read_all(db)?.into_iter().find(|r|r.path==path&&matches!(r.phase.as_str(),"deleted"|"verified")))}
pub(super) fn has_deleted(db:&Connection)->Result<bool>{Ok(read_all(db)?.iter().any(|r|r.phase=="deleted"))}
pub(super) fn get_deleted(db:&Connection,path:&str)->Result<Option<Receipt>>{
    Ok(read_all(db)?.into_iter().find(|r|r.path==path&&r.phase=="deleted"))
}
fn durable(db:&Connection)->Result<()>{
    let sync:i64=db.query_row("PRAGMA main.synchronous",[],|r|r.get(0))?;
    let journal:String=db.query_row("PRAGMA main.journal_mode",[],|r|r.get(0))?;
    ensure!(db.path().is_some_and(|p|!p.is_empty())&&sync>=2&&matches!(journal.as_str(),"delete"|"persist"|"truncate"|"wal"),
        "WPS original receipt requires durable file-backed index");Ok(())
}
fn baseline_raw(db:&Connection,path:&str,b:&Baseline)->Result<String>{
    let raw:String=db.query_row("SELECT CASE WHEN length(CAST(data AS BLOB))<=1048576 THEN data END FROM main.wps_base WHERE path=?1",[path],|r|r.get(0))?;
    ensure!(serde_json::from_str::<Baseline>(&raw)?==*b,"WPS original receipt baseline drift");Ok(raw)
}
/// Caller holds exact ordinary local identity/content and the exclusive
/// Workspace. The transaction is local only and does not change a baseline.
pub(super) fn save_live(db:&mut Connection,path:&str,b:&Baseline,full_key:&str)->Result<()>{
    let tx=db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;durable(&tx)?;
    let prior=read_all(&tx)?;
    let scope=meta(&tx,"binding")?;ensure!(meta(&tx,"transform_fingerprint")?=="off","WPS original receipt transform differs");
    let raw=baseline_raw(&tx,path,b)?;
    let old=prior.iter().find(|r|r.path==path);
    ensure!(old.is_none_or(|r|r.phase=="live"),"WPS original recovery tombstone is unresolved; preserve it");
    if old.is_some_and(|r|r.baseline_raw==raw&&r.full_key==full_key){return Ok(())}
    ensure!(old.is_some()||prior.len()<MAX_ROWS,"WPS original receipt capacity exhausted; no silent eviction");
    let nonce=uuid::Uuid::new_v4().simple().to_string();
    let r=Receipt{path:path.into(),scope,baseline_raw:raw,baseline:b.clone(),full_key:full_key.into(),nonce,phase:"live".into(),digest:None};
    ensure!(valid(&r,&r.scope),"invalid WPS live original witness");
    if !schema(&tx)?{tx.execute_batch(DDL)?;}
    let changed=if let Some(old)=old{
        tx.execute("UPDATE main.wps_remote_original_receipt_v1 SET baseline=?1,full_key=?2,nonce=?3 WHERE path=?4 AND phase='live' AND nonce=?5 AND baseline=?6",
            params![r.baseline_raw,r.full_key,r.nonce,r.path,old.nonce,old.baseline_raw])?
    }else{
        tx.execute("INSERT OR ABORT INTO main.wps_remote_original_receipt_v1 VALUES(?1,?2,'off',?3,?4,?5,'live',NULL)",
            params![r.path,r.scope,r.baseline_raw,r.full_key,r.nonce])?
    };
    ensure!(changed==1&&read_all(&tx)?.iter().any(|v|v==&r),"WPS original witness readback differs");
    tx.commit()?;Ok(())
}
/// Called in the existing durable DELETE arm transaction. Defaults without
/// the optional table remain unchanged. Opt-in deletion cannot lose an
/// original witness silently.
pub(super) fn arm_if_witnessed(db:&Connection,path:&str,b:&Baseline,required:bool)->Result<()>{
    let rows=read_all(db)?;
    let old=rows.iter().find(|r|r.path==path);
    if let Some(r)=old{
        if r.phase=="live"&&r.baseline==*b&&baseline_raw(db,path,b)?==r.baseline_raw{
            ensure!(db.execute("UPDATE main.wps_remote_original_receipt_v1 SET phase='armed' WHERE path=?1 AND nonce=?2 AND phase='live' AND baseline=?3",
                params![path,r.nonce,r.baseline_raw])?==1,"WPS original witness arm changed");
            ensure!(read_all(db)?.iter().any(|v|v.path==path&&v.nonce==r.nonce&&v.phase=="armed"),"WPS original witness arm readback differs");return Ok(())
        }
        if r.phase=="verified"{ensure!(!required,"previous verified original history retained; new tracking witness revision required");return Ok(())}
        ensure!(r.phase=="live","WPS original deletion receipt unresolved; no overwrite");
    }
    ensure!(!required,"WPS original tracking has no exact prior physical witness; remote deletion held");Ok(())
}
/// Called only after the existing exact terminal remote absence and local
/// absence, inside the same transaction that removes the old baseline/intent.
pub(super) fn settle_if_armed(db:&Connection,path:&str,b:&Baseline)->Result<()>{
    let rows=read_all(db)?;
    let Some(r)=rows.iter().find(|r|r.path==path) else{return Ok(())};
    if matches!(r.phase.as_str(),"live"|"verified"){return Ok(())}
    ensure!(r.phase=="armed"&&r.baseline==*b&&baseline_raw(db,path,b)?==r.baseline_raw,
        "WPS original deletion arm differs from terminal baseline");
    let digest=terminal_digest(r);
    ensure!(db.execute("UPDATE main.wps_remote_original_receipt_v1 SET phase='deleted',receipt_digest=?1 WHERE path=?2 AND nonce=?3 AND phase='armed' AND baseline=?4",
        params![digest,path,r.nonce,r.baseline_raw])?==1,"WPS original terminal receipt changed");
    ensure!(read_all(db)?.iter().any(|v|v.path==path&&v.phase=="deleted"&&v.digest.as_deref()==Some(digest.as_str())),
        "WPS original terminal receipt readback differs");Ok(())
}
pub(super) fn validate_pending(db:&Connection,pending_path:Option<&str>)->Result<()>{
    let rows=read_all(db)?;
    for r in &rows{
        if r.phase=="armed"{ensure!(pending_path==Some(r.path.as_str()),"orphan WPS original deletion arm");}
    }
    Ok(())
}
/// Tombstones for absent originals do not stall other work. If the exact
/// namespace, an alias or the original ID returns, keep ordinary planner from
/// uploading a replacement or deleting it before explicit disposition.
pub(super) fn protect_returned(db:&Connection,baseline:&BTreeMap<String,Baseline>,local:&BTreeMap<String,Entry>,remote:&BTreeMap<String,RemoteNode>,shield:&mut LocalRecycleShield)->Result<()>{
    let deleted:Vec<_>=read_all(db)?.into_iter().filter(|r|r.phase=="deleted").collect();
    if deleted.is_empty(){return Ok(())}
    let mut paths=BTreeMap::<String,Vec<&Receipt>>::new();let mut keys=BTreeMap::<&str,Vec<&Receipt>>::new();
    let mut ids=BTreeMap::<(i64,i64),Vec<&Receipt>>::new();let mut names=BTreeMap::<(i64,i64,String),Vec<&Receipt>>::new();
    for r in &deleted{let b=&r.baseline;paths.entry(r.path.to_lowercase()).or_default().push(r);keys.entry(&b.local_file_key).or_default().push(r);
        ids.entry((b.group_id,b.remote_id)).or_default().push(r);names.entry((b.group_id,b.parent_id,b.remote_name.to_lowercase())).or_default().push(r);}
    let pending=super::recycle_restore::pending_tombstone_path(db)?;
    let mut add=|r:&Receipt,actual:&str|->Result<()>{let b=&r.baseline;shield.add_path(&r.path)?;shield.add_path(actual)?;
        shield.ids.insert((b.group_id,b.remote_id));shield.names.insert((b.group_id,b.parent_id,b.remote_name.clone()));shield.local_keys.insert(b.local_file_key.clone());
        if b.parent_id>0{shield.parents.insert((b.group_id,b.parent_id));}Ok(())};
    if let Some(path)=pending.as_deref(){let r=deleted.iter().find(|r|r.path==path).context("WPS pending tombstone absent")?;add(r,path)?;}
    for(p,b)in baseline{
        for r in paths.get(&p.to_lowercase()).into_iter().flatten().chain(keys.get(b.local_file_key.as_str()).into_iter().flatten())
            .chain(ids.get(&(b.group_id,b.remote_id)).into_iter().flatten()).chain(names.get(&(b.group_id,b.parent_id,b.remote_name.to_lowercase())).into_iter().flatten()){add(r,p)?;}
    }
    for(p,e)in local{
        for r in paths.get(&p.to_lowercase()).into_iter().flatten().chain(keys.get(e.file_key.as_str()).into_iter().flatten()){add(r,p)?;}
    }
    for(p,n)in remote{
        for r in paths.get(&p.to_lowercase()).into_iter().flatten().chain(ids.get(&(n.group_id,n.id)).into_iter().flatten())
            .chain(names.get(&(n.group_id,n.parent_id,n.remote_name.to_lowercase())).into_iter().flatten()){add(r,p)?;}
    }
    Ok(())
}
#[cfg(windows)]
struct HeldWitness{file:fs::File,path:PathBuf,_ancestors:Vec<fs::File>,legacy:String,full:String}
#[cfg(windows)]
impl HeldWitness{
    fn open(w:&Workspace,path:&str,b:&Baseline)->Result<Self>{
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT,FILE_SHARE_READ,GetFileInformationByHandle,BY_HANDLE_FILE_INFORMATION};
        use std::os::windows::io::AsRawHandle;
        let target=w.path(path)?;let parent=target.parent().context("WPS witness parent unavailable")?;
        cloudsync_base::managed_local_security::local_ntfs(parent)?;
        let paths:Vec<_>=parent.ancestors().filter(|p|p.is_absolute()).collect();
        ensure!(!paths.is_empty()&&paths.len()<=64,"WPS witness ancestor bound");
        let mut ancestors=Vec::new();for p in paths.into_iter().rev(){ancestors.push(model::ordinary_directory_lease(p)?);}
        ensure!(w.path(path)?==target,"WPS witness local namespace changed");
        let file=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&target)?;
        let mut info:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
        ensure!(unsafe{GetFileInformationByHandle(file.as_raw_handle() as _,&mut info)}!=0&&info.nNumberOfLinks==1&&
            info.dwFileAttributes&(0x10|0x400|0x1000|0x40000|0x400000)==0,"WPS original witness must be a resident ordinary singleton");
        let(legacy,full)=seed_only_source_identity(&file)?;
        ensure!(legacy==b.local_file_key,"WPS local original witness differs from baseline");
        let mut out=Self{file,path:target,_ancestors:ancestors,legacy,full};out.verify(w,path,b)?;Ok(out)
    }
    fn verify(&mut self,w:&Workspace,path:&str,b:&Baseline)->Result<()>{
        w.verify()?;ensure!(w.path(path)?==self.path,"WPS original witness path drift");
        seed_only_held_path_matches(&self.file,&self.path)?;
        ensure!(seed_only_source_identity(&self.file)?==(self.legacy.clone(),self.full.clone()),"WPS held original witness identity drift");
        let bytes=recovery_bytes(&mut self.file,b.size)?;
        ensure!(bytes.size==b.size&&bytes.blake3==b.hash&&bytes.size==b.remote_size&&bytes.sha1.eq_ignore_ascii_case(&b.fsha),"WPS witness exact content differs");
        Ok(())
    }
}
/// Capture only new, exact current ordinary baseline witnesses after a
/// successful pass. Bound total work; an opt-in deletion without a witness
/// will HOLD before the request rather than silently lose original recovery.
#[cfg(windows)]
pub(super) fn capture_pass(sync:&mut WpsSync,rules:&Rules)->Result<()>{
    sync.original_tracking_lease.as_ref().context("WPS original tracking exact index owner unavailable")?.verify(sync)?;
    let rows=read_all(&sync.db)?;
    let existing:BTreeMap<&str,&Receipt>=rows.iter().map(|r|(r.path.as_str(),r)).collect();
    let mut seen=0usize;let mut attempted=0usize;let mut new_slots=MAX_ROWS.saturating_sub(rows.len());let mut skipped=0usize;let mut bytes=0u64;
    for(path,b)in &sync.baseline{
        if b.kind!="file"||!sync.is_synced_path(rules,path){continue}
        if existing.get(path.as_str()).is_some_and(|r|r.phase!="live"){skipped+=1;continue}
        if existing.get(path.as_str()).is_some_and(|r|r.phase=="live"&&r.baseline==*b){continue}
        let new_path=!existing.contains_key(path.as_str());
        if attempted>=MAX_ROWS||(new_path&&new_slots==0)||b.size.checked_mul(2).and_then(|n|bytes.checked_add(n)).is_none_or(|n|n>TRACK_READ_BUDGET){skipped+=1;continue}
        attempted+=1;bytes=bytes.saturating_add(b.size.saturating_mul(2));
        let mut held=match HeldWitness::open(&sync.w,path,b){Ok(v)=>v,Err(_)=>{skipped+=1;continue}};
        seen+=1;if new_path{new_slots-=1;}
        held.verify(&sync.w,path,b)?;
        sync.original_tracking_lease.as_ref().context("WPS original tracking exact index owner unavailable")?.verify(sync)?;
        save_live(&mut sync.db,path,b,&held.full)?;
        sync.original_tracking_lease.as_ref().context("WPS original tracking exact index owner unavailable")?.verify(sync)?;
    }
    if skipped!=0{eprintln!("WPS original tracking: {seen} new qualified witnesses; {skipped} not captured, deletion will be held without an exact witness.");}
    Ok(())
}
#[cfg(any(test,windows))]
pub(super) fn ensure_unoccupied(db:&Connection,r:&Receipt)->Result<()>{
    // A stale old baseline under the same name, remote object or local
    // physical identity is not overwritten or silently reclassified.
    {
        let mut q=db.prepare("SELECT CASE WHEN length(CAST(path AS BLOB))<=8192 THEN path END,
            CASE WHEN length(CAST(data AS BLOB))<=1048576 THEN data END FROM main.wps_base LIMIT 100001")?;
        let mut rows=q.query([])?;let mut count=0usize;let mut budget=0usize;
        while let Some(row)=rows.next()?{
            count+=1;ensure!(count<=100000,"WPS original restore baseline census bound");
            let path:String=row.get(0)?;let raw:String=row.get(1)?;let b:Baseline=serde_json::from_str(&raw)?;
            budget=budget.checked_add(path.len()+raw.len()).context("WPS original restore baseline census overflow")?;
            ensure!(budget<=64*1024*1024,"WPS original restore baseline census byte bound");
            ensure!(path.to_lowercase()!=r.path.to_lowercase()&&b.local_file_key!=r.baseline.local_file_key&&
                !(b.group_id==r.baseline.group_id&&(b.remote_id==r.baseline.remote_id||
                    b.parent_id==r.baseline.parent_id&&b.remote_name.to_lowercase()==r.baseline.remote_name.to_lowercase())),
                "WPS original tombstone baseline target or alias already occupied");
        }
    }
    Ok(())
}
/// Exact tombstone-origin restore completion. Caller has independently
/// observed the original live provider metadata and held returned local
/// original. No old baseline row is overwritten, and verified history stays.
#[cfg(any(test,windows))]
pub(super) fn commit_restored_tombstone(db:&mut Connection,r:&Receipt,attempt_raw:&str)->Result<()>{
    let tx=db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;durable(&tx)?;
    let current=get_deleted(&tx,&r.path)?.context("WPS original terminal receipt unavailable")?;
    ensure!(&current==r,"WPS terminal original receipt changed before restore");
    super::recycle_restore::check_attempt(&tx,false)?;
    ensure!(super::recycle_restore::pending_tombstone_path(&tx)?.as_deref()==Some(r.path.as_str()),
        "WPS tombstone restore durable attempt unavailable");
    ensure_unoccupied(&tx,r)?;
    ensure!(tx.execute("INSERT OR ABORT INTO main.wps_base(path,data) VALUES(?1,?2)",params![r.path,r.baseline_raw])?==1,
        "WPS original baseline insert failed");
    ensure!(tx.execute("UPDATE main.wps_remote_original_receipt_v1 SET phase='verified' WHERE path=?1 AND nonce=?2 AND phase='deleted' AND baseline=?3 AND receipt_digest=?4",
        params![r.path,r.nonce,r.baseline_raw,r.digest])?==1,"WPS original tombstone verified phase changed");
    super::recycle_restore::clear_tombstone_attempt(&tx,&r.path,attempt_raw)?;
    let readback=get_terminal(&tx,&r.path)?.context("WPS original verified receipt missing")?;
    ensure!(readback.phase=="verified"&&readback.nonce==r.nonce&&readback.baseline_raw==r.baseline_raw&&
        baseline_raw(&tx,&r.path,&r.baseline)?==r.baseline_raw,"WPS original verified baseline readback differs");
    tx.commit()?;Ok(())
}
#[cfg(test)]
mod tests{
    use super::*;
    fn db(path:&Path)->Connection{
        let db=Connection::open(path).unwrap();
        db.execute_batch("PRAGMA journal_mode=WAL;PRAGMA synchronous=FULL;CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;").unwrap();
        db.execute("INSERT INTO wps_meta VALUES('binding',?1)",["a".repeat(64)]).unwrap();
        db.execute("INSERT INTO wps_meta VALUES('transform_fingerprint','off')",[]).unwrap();db
    }
    fn base()->Baseline{Baseline{upload_revision:None,stored_codec:None,kind:"file".into(),hash:"b".repeat(64),size:5,local_mtime:1,local_file_key:"1:2".into(),
        group_id:10,remote_id:11,parent_id:12,remote_name:"file".into(),fver:13,remote_mtime:2,remote_size:5,fsha:"c".repeat(40)}}
    fn arm(db:&mut Connection,path:&str,b:&Baseline,required:bool)->Result<super::super::remote_delete::Intent>{
        #[cfg(feature="owned-wps-loopback-fixture")]
        {super::super::remote_delete::Intent::arm_with_tracking(db,path,b,required,false)}
        #[cfg(not(feature="owned-wps-loopback-fixture"))]
        {super::super::remote_delete::Intent::arm_with_tracking(db,path,b,required)}
    }
    #[test]
    fn optional_original_receipt_durable_arm_terminal_and_returned_shield(){
        let temp=tempfile::tempdir().unwrap();let path=temp.path().join("index.db");let mut db=db(&path);
        let logical="root/file";let b=base();let raw=serde_json::to_string(&b).unwrap();
        db.execute("INSERT INTO wps_base VALUES(?1,?2)",params![logical,raw]).unwrap();
        assert!(!schema(&db).unwrap()&&arm(&mut db,logical,&b,true).is_err());
        assert!(!schema(&db).unwrap()&&super::super::remote_delete::Intent::load(&db).unwrap().is_none());
        save_live(&mut db,logical,&b,"0000000000000001:00000000000000000000000000000002").unwrap();
        let live=read_all(&db).unwrap().remove(0);assert_eq!(live.phase,"live");
        arm(&mut db,logical,&b,true).unwrap();assert_eq!(read_all(&db).unwrap()[0].phase,"armed");
        drop(db);let mut db=Connection::open(&path).unwrap();db.execute_batch("PRAGMA synchronous=FULL").unwrap();
        assert!(super::super::remote_delete::Intent::load(&db).unwrap().is_some());
        // Synthetic terminal absence supplied by the test only. Production
        // caller reaches this helper from existing verified delete settle.
        {let tx=db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).unwrap();settle_if_armed(&tx,logical,&b).unwrap();
         tx.execute("DELETE FROM wps_base WHERE path=?1",[logical]).unwrap();
         tx.execute("DELETE FROM wps_meta WHERE key='remote_delete_intent_v1'",[]).unwrap();tx.commit().unwrap();}
        let receipt=get_deleted(&db,logical).unwrap().unwrap();assert_eq!(receipt.baseline,b);assert_eq!(receipt.baseline_raw,raw);
        assert_eq!(receipt.full_key,live.full_key);assert_eq!(receipt.nonce,live.nonce);assert_eq!(receipt.digest.as_deref(),Some(terminal_digest(&receipt).as_str()));
        assert!(super::super::remote_delete::Intent::load(&db).unwrap().is_none());
        let mut shield=LocalRecycleShield::default();protect_returned(&db,&BTreeMap::new(),&BTreeMap::new(),&BTreeMap::new(),&mut shield).unwrap();assert!(!shield.active());
        // Wrong local FileID but same logical destination must HOLD rather
        // than upload; recognition itself still requires exact full FileID.
        let local=BTreeMap::from([(logical.into(),Entry{kind:"file".into(),file_key:"different".into(),..Entry::default()})]);
        protect_returned(&db,&BTreeMap::new(),&local,&BTreeMap::new(),&mut shield).unwrap();assert!(shield.retain_baseline(logical));
        db.execute("UPDATE wps_remote_original_receipt_v1 SET receipt_digest=?1",["f".repeat(64)]).unwrap();
        assert!(read_all(&db).is_err());
    }
    #[test]
    fn automatic_original_opt_in_and_snapshot_detector_do_not_infer_identity(){
        assert!(!automatic_restore_option(None,false).unwrap());
        assert!(!automatic_restore_option(Some("false"),true).unwrap());
        assert!(automatic_restore_option(Some("true"),false).is_err());
        assert!(automatic_restore_option(Some("TRUE"),true).is_err());
        assert!(automatic_restore_option(Some("true"),true).unwrap());
        let temp=tempfile::tempdir().unwrap();let mut db=db(&temp.path().join("index.db"));
        let logical="root/file";let b=base();let raw=serde_json::to_string(&b).unwrap();
        db.execute("INSERT INTO wps_base VALUES(?1,?2)",params![logical,raw]).unwrap();
        save_live(&mut db,logical,&b,"0000000000000001:00000000000000000000000000000002").unwrap();
        arm(&mut db,logical,&b,true).unwrap();
        {let tx=db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).unwrap();settle_if_armed(&tx,logical,&b).unwrap();
         tx.execute("DELETE FROM wps_base WHERE path=?1",[logical]).unwrap();
         tx.execute("DELETE FROM wps_meta WHERE key='remote_delete_intent_v1'",[]).unwrap();tx.commit().unwrap();}
        let receipt=get_deleted(&db,logical).unwrap().unwrap();
        let mut local=BTreeMap::new();let remote=BTreeMap::new();
        assert!(detected_return(&db,&local,&remote).unwrap().is_none());
        let entry=Entry{kind:"file".into(),file_key:b.local_file_key.clone(),hash:b.hash.clone(),size:b.size,..Entry::default()};
        local.insert(logical.into(),entry.clone());
        assert_eq!(detected_return(&db,&local,&remote).unwrap(),Some(receipt.clone()));
        local.get_mut(logical).unwrap().file_key="different".into();
        assert!(detected_return(&db,&local,&remote).unwrap().is_none());
        local.insert(logical.into(),entry.clone());local.insert("root/FILE".into(),entry.clone());
        assert!(detected_return(&db,&local,&remote).unwrap().is_none());
        local.remove("root/FILE");
        let remote_alias=RemoteNode{path:"root/FILE".into(),group_id:b.group_id,id:b.remote_id+100,parent_id:b.parent_id,kind:"file".into(),remote_name:b.remote_name.to_uppercase(),size:b.size,mtime:0,fver:b.fver,fsha:b.fsha.clone(),is_root:false};
        let occupied=BTreeMap::from([("root/FILE".into(),remote_alias)]);
        assert!(detected_return(&db,&local,&occupied).unwrap().is_none());
        local.get_mut(logical).unwrap().hash="0".repeat(64);
        assert!(detected_return(&db,&local,&remote).unwrap().is_none());
        assert_eq!(get_deleted(&db,logical).unwrap(),Some(receipt.clone()));
        // A second independently tracked terminal object with no aliases is
        // still ambiguous for automatic action; both old receipts stay exact.
        let other="root/second";let mut second=b.clone();
        second.local_file_key="1:3".into();second.remote_id+=1;second.remote_name="second".into();
        db.execute("INSERT INTO wps_base VALUES(?1,?2)",params![other,serde_json::to_string(&second).unwrap()]).unwrap();
        save_live(&mut db,other,&second,"0000000000000001:00000000000000000000000000000003").unwrap();
        arm(&mut db,other,&second,true).unwrap();
        {let tx=db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).unwrap();settle_if_armed(&tx,other,&second).unwrap();
         tx.execute("DELETE FROM wps_base WHERE path=?1",[other]).unwrap();
         tx.execute("DELETE FROM wps_meta WHERE key='remote_delete_intent_v1'",[]).unwrap();tx.commit().unwrap();}
        let second_receipt=get_deleted(&db,other).unwrap().unwrap();
        local.insert(logical.into(),entry);
        local.insert(other.into(),Entry{kind:"file".into(),file_key:second.local_file_key.clone(),hash:second.hash.clone(),size:second.size,..Entry::default()});
        assert!(detected_return(&db,&local,&remote).is_err());
        assert_eq!(get_deleted(&db,logical).unwrap(),Some(receipt));
        assert_eq!(get_deleted(&db,other).unwrap(),Some(second_receipt));
        assert!(!schema(&Connection::open_in_memory().unwrap()).unwrap());
    }
    #[test]
    fn legacy_delete_without_tracking_does_not_create_receipt_table(){
        let temp=tempfile::tempdir().unwrap();let mut db=db(&temp.path().join("index.db"));let b=base();
        db.execute("INSERT INTO wps_base VALUES('root/file',?1)",[serde_json::to_string(&b).unwrap()]).unwrap();
        arm(&mut db,"root/file",&b,false).unwrap();assert!(!schema(&db).unwrap());
        settle_if_armed(&db,"root/file",&b).unwrap();assert!(!schema(&db).unwrap());
    }
    #[cfg(windows)]
    #[test]
    fn returned_original_full_identity_matches_only_same_physical_file(){
        use protocol_digest::Digest;
        let temp=tempfile::tempdir().unwrap();let root=temp.path().join("root");let state=temp.path().join("state");
        fs::create_dir(&root).unwrap();fs::create_dir(&state).unwrap();
        let w=Workspace::open(&root,&state).unwrap();fs::create_dir(w.root.join("folder")).unwrap();
        let leaf=w.root.join("folder").join("file");let body=b"owned original";
        fs::write(&leaf,body).unwrap();let e=w.inspect("folder/file",None,true).unwrap();let mut b=base();
        b.local_file_key=e.file_key;b.hash=e.hash;b.size=e.size;b.remote_size=e.size;
        let mut sha=protocol_digest::Sha1::new();sha.update(body);b.fsha=::hex::encode(sha.finalize());
        let original=HeldWitness::open(&w,"folder/file",&b).unwrap();let full=original.full.clone();drop(original);
        let outside=root.join("parked");fs::rename(&leaf,&outside).unwrap();fs::write(&leaf,body).unwrap();
        assert!(HeldWitness::open(&w,"folder/file",&b).is_err());
        fs::remove_file(&leaf).unwrap();fs::rename(&outside,&leaf).unwrap();
        let same=HeldWitness::open(&w,"folder/file",&b).unwrap();assert_eq!(same.full,full);
        // Rename is a synthetic identity witness, not a Shell Recycle Bin
        // operation or proof of a real provider recycle entry.
    }
}
