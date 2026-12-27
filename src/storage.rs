//! Retention of retired ordinary files and bounded staging storage.
use crate::{index::{Index,Pending},model::*};
use anyhow::{ensure,Context,Result};
use rusqlite::{params,Connection,OptionalExtension};
use serde::{Deserialize,Serialize};
use std::{fs::{self,File},path::Path,time::{SystemTime,UNIX_EPOCH}};

#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Policy{
    pub history_days:u64,
    pub history_bytes:u64,
    pub staging_days:u64,
    pub staging_bytes:u64,
    pub workspace_bytes:u64,
}
impl Default for Policy{
    fn default()->Self{Self{history_days:30,history_bytes:10*1024*1024*1024,staging_days:7,staging_bytes:0,workspace_bytes:0}}
}
impl Policy{
    pub fn validate(&self)->Result<()>{
        ensure!(self.history_days<=36500&&(1..=36500).contains(&self.staging_days),"invalid retention period");
        ensure!([self.history_bytes,self.staging_bytes,self.workspace_bytes].iter().all(|&n|n<=i64::MAX as u64),"storage limit exceeds supported range");Ok(())
    }
}
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Version{pub id:String,pub path:String,pub entry:Entry,pub created:u64}
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Usage{
    pub live_bytes:u64,pub history_bytes:u64,pub staging_bytes:u64,pub unmanaged_bytes:u64,
}
pub fn now()->u64{SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()}
pub fn init(db:&Connection)->Result<()>{
    init_with_fresh_history(db,false)
}
fn history_object_exists(db:&Connection)->Result<bool>{
    Ok(db.query_row("SELECT EXISTS(SELECT 1 FROM main.sqlite_schema
        WHERE name='history' COLLATE NOCASE OR name='history_path' COLLATE NOCASE)",[],|r|r.get(0))?)
}
pub(crate) fn init_with_fresh_history(db:&Connection,initially_empty_schema:bool)->Result<()>{
    // Do not upgrade, repair or replace any prior history_path from routine open.
    // A known-empty index may bootstrap the table and correctly ordered index
    // together; recheck under the write transaction rather than assume no race.
    if initially_empty_schema&&!history_object_exists(db)?{
        let t=rusqlite::Transaction::new_unchecked(db,rusqlite::TransactionBehavior::Immediate)?;
        if !history_object_exists(&t)?{
            t.execute_batch("CREATE TABLE main.history(id TEXT PRIMARY KEY,path TEXT NOT NULL,entry TEXT NOT NULL,created INTEGER NOT NULL,size INTEGER NOT NULL);
                CREATE INDEX main.history_path ON history(path,created DESC,id DESC);")?;
            verify_history_path_index(&t,HistoryPathIndex::Descending)?;
        }
        t.commit()?;
    }
    // Qualify the existing derived accounting objects *before* creating
    // missing infrastructure. A retained usage_version marker does not prove
    // the counter or its triggers survived a database recovery.
    let t=rusqlite::Transaction::new_unchecked(db,rusqlite::TransactionBehavior::Immediate)?;
    let shadow:bool=t.query_row("SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE name COLLATE NOCASE IN ('usage','entries','meta'))",[],|r|r.get(0))?;
    ensure!(!shadow,"temporary storage accounting objects differ; retain existing entries");
    let table=usage_object(&t,"usage","table","usage",USAGE_TABLE_SQL)?;
    let mut complete=table;
    if table{
        let counter:Option<u64>=t.query_row("SELECT bytes FROM main.usage WHERE id=1",[],|r|r.get(0)).optional()?;
        complete&=counter.is_some();
    }
    for (name,sql) in USAGE_TRIGGERS{
        complete&=usage_object(&t,name,"trigger","entries",sql)?;
    }
    t.execute_batch("CREATE TABLE IF NOT EXISTS history(id TEXT PRIMARY KEY,path TEXT NOT NULL,entry TEXT NOT NULL,created INTEGER NOT NULL,size INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS history_age ON history(created,id);")?;
    if !table{t.execute_batch(USAGE_TABLE_SQL)?;}
    t.execute("INSERT OR IGNORE INTO main.usage VALUES(1,0)",[])?;
    for (name,sql) in USAGE_TRIGGERS{
        if !usage_object(&t,name,"trigger","entries",sql)?{t.execute_batch(sql)?;}
    }
    let init:Option<String>=t.query_row("SELECT value FROM main.meta WHERE key='usage_version'",[],|r|r.get(0)).optional()?;
    if init.as_deref()!=Some("1")||!complete{
        // Known incomplete derived state only. Reject ambiguous indexed size
        // values instead of coercing them into an inaccurate quota counter.
        let bad:bool=t.query_row("SELECT EXISTS(SELECT 1 FROM main.entries WHERE json_type(entry,'$.size') IS NOT 'integer' OR json_extract(entry,'$.size')<0)",[],|r|r.get(0))?;
        ensure!(!bad,"indexed storage accounting differs; retain existing entries");
        let bytes:i64=t.query_row("SELECT COALESCE(SUM(json_extract(entry,'$.size')),0) FROM main.entries",[],|r|r.get(0))?;
        ensure!(bytes>=0,"indexed storage accounting differs; retain existing entries");
        ensure!(t.execute("UPDATE main.usage SET bytes=?1 WHERE id=1",[bytes])?==1,"storage usage counter unavailable");
        t.execute("INSERT INTO main.meta VALUES('usage_version','1') ON CONFLICT(key) DO UPDATE SET value=excluded.value",[])?;
    }
    t.commit()?;
    Ok(())
}
const USAGE_TABLE_SQL:&str="CREATE TABLE usage(id INTEGER PRIMARY KEY CHECK(id=1),bytes INTEGER NOT NULL)";
const USAGE_TRIGGERS:[(&str,&str);3]=[
    ("entries_usage_insert","CREATE TRIGGER entries_usage_insert AFTER INSERT ON entries BEGIN UPDATE usage SET bytes=bytes+CAST(json_extract(new.entry,'$.size') AS INTEGER) WHERE id=1; END"),
    ("entries_usage_delete","CREATE TRIGGER entries_usage_delete AFTER DELETE ON entries BEGIN UPDATE usage SET bytes=bytes-CAST(json_extract(old.entry,'$.size') AS INTEGER) WHERE id=1; END"),
    ("entries_usage_update","CREATE TRIGGER entries_usage_update AFTER UPDATE OF entry ON entries BEGIN UPDATE usage SET bytes=bytes+CAST(json_extract(new.entry,'$.size') AS INTEGER)-CAST(json_extract(old.entry,'$.size') AS INTEGER) WHERE id=1; END"),
];
fn normalize_usage_sql(sql:&str)->String{
    // SQLite may retain IF NOT EXISTS and original indentation. Compare the
    // known fixed statements, not an arbitrary trigger with the same name.
    sql.trim().trim_end_matches(';').split_whitespace().collect::<Vec<_>>().join(" ")
        .replacen("CREATE TABLE IF NOT EXISTS ","CREATE TABLE ",1)
        .replacen("CREATE TRIGGER IF NOT EXISTS ","CREATE TRIGGER ",1)
}
fn usage_object(db:&Connection,name:&str,kind:&str,table:&str,expected:&str)->Result<bool>{
    let mut q=db.prepare("SELECT name,type,tbl_name,sql FROM main.sqlite_schema WHERE name=?1 COLLATE NOCASE")?;
    let mut rows=q.query([name])?;
    let Some(row)=rows.next()? else{return Ok(false)};
    let actual_name:String=row.get(0)?;let actual_kind:String=row.get(1)?;let actual_table:String=row.get(2)?;let sql:String=row.get(3)?;
    ensure!(actual_name==name&&actual_kind==kind&&actual_table==table&&normalize_usage_sql(&sql)==expected,
        "storage usage schema differs; retain existing entries");
    ensure!(rows.next()?.is_none(),"storage usage schema ambiguous; retain existing entries");
    Ok(true)
}
fn valid_id(id:&str)->bool{id.len()==32&&id.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
fn backup_id(name:&str)->Option<&str>{name.strip_prefix("retired-").filter(|s|valid_id(s))}
pub(crate) fn independent_history_id(backup:&str)->Option<String>{
    let id=backup_id(backup)?;
    let hashed=blake3::hash(format!("cloudsync-independent-history-v1:{id}").as_bytes()).to_hex();
    Some(hashed.as_str()[..32].to_string())
}
pub fn record(db:&Connection,p:&Pending,w:&Workspace)->Result<()>{
    if p.apply.old.kind!="file"||p.apply.old.same(&p.apply.new){return Ok(());}
    let Some(history_id)=independent_history_id(&p.apply.backup)else{return Ok(());};
    // Only register the immutable copy prepared by Workspace::apply before
    // publishing new visible contents. The original rollback is not history.
    let independent=w.work.join(format!("retired-{history_id}"));
    w.verify_prepared_history(&independent,&p.apply.old)?;
    record_pending_version(db,&history_id,&p.apply.path,&p.apply.old)
}
// Only the pending acknowledgement transaction uses this check. The shared
// capture_tree caller and existing INSERT OR IGNORE behavior are untouched.
// An exact duplicate keeps its original creation timestamp, but a mismatched
// historical row must never acknowledge another version's archive.
fn record_pending_version(db:&Connection,id:&str,p:&str,e:&Entry)->Result<()>{
    record_version(db,id,p,e)?;
    let (path,raw,size):(String,String,i64)=db.query_row(
        "SELECT path,entry,size FROM main.history WHERE id=?1 COLLATE BINARY",[id],
        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
    let recorded:Entry=serde_json::from_str(&raw)?;
    ensure!(path==p&&recorded==e.wire()&&size==e.size as i64,"pending history version metadata differs");
    Ok(())
}
pub fn record_version(db:&Connection,id:&str,p:&str,e:&Entry)->Result<()>{
    ensure!(valid_id(id)&&valid_path(p)&&e.kind=="file"&&e.valid()&&e.size<=i64::MAX as u64,"invalid history version");
    db.execute("INSERT OR IGNORE INTO history VALUES (?1,?2,?3,?4,?5)",params![id,p,serde_json::to_string(&e.wire())?,now() as i64,e.size as i64])?;Ok(())
}
#[cfg(test)]
#[test]
fn pending_history_metadata_exact_duplicate_and_conflicts()->Result<()>{
    for wrong in 0..4{
        let db=Connection::open_in_memory()?;
        db.execute_batch(HISTORY_TABLE_SQL)?;
        let id="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";let p="item.bin";
        let e=Entry{kind:"file".into(),hash:digest(b"owned history metadata"),size:b"owned history metadata".len() as u64,revision:7,..Default::default()};
        let mut foreign=e.wire();if wrong==2{foreign.revision+=1;}
        let path=if wrong==1{"other.bin"}else{p};
        let size=e.size as i64+i64::from(wrong==3);
        let raw=serde_json::to_string(&foreign)?;
        db.execute("INSERT INTO history VALUES(?1,?2,?3,19,?4)",params![id,path,&raw,size])?;
        {
            let tx=db.unchecked_transaction()?;
            let result=record_pending_version(&tx,id,p,&e);
            ensure!(result.is_ok()==(wrong==0),"history metadata conflict decision differs");
            if wrong==0{tx.commit()?;}
            else{tx.rollback()?;}
        }
        let actual:(String,String,i64,i64)=db.query_row("SELECT path,entry,created,size FROM history WHERE id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
        ensure!(actual==(path.to_owned(),raw,19,size),"existing history metadata changed");
    }
    let db=Connection::open_in_memory()?;db.execute_batch(HISTORY_TABLE_SQL)?;
    let e=Entry{kind:"file".into(),hash:digest(b"fresh"),size:5,..Default::default()};
    let id="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let tx=db.unchecked_transaction()?;record_pending_version(&tx,id,"fresh.bin",&e)?;tx.commit()?;
    let count:i64=db.query_row("SELECT COUNT(*) FROM history",[],|r|r.get(0))?;
    ensure!(count==1,"fresh history record missing");Ok(())
}
pub fn version(db:&Index,id:&str)->Result<Version>{
    ensure!(valid_id(id),"invalid history identifier");
    let (p,e,t):(String,String,u64)=db.db.query_row("SELECT path,entry,created FROM history WHERE id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
    Ok(Version{id:id.into(),path:p,entry:serde_json::from_str(&e)?,created:t})
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum HistoryPathIndex{Mixed,Descending}
pub(crate) const HISTORY_TABLE_SQL:&str="CREATE TABLE history(id TEXT PRIMARY KEY,path TEXT NOT NULL,entry TEXT NOT NULL,created INTEGER NOT NULL,size INTEGER NOT NULL)";
const HISTORY_PATH_MIXED_SQL:&str="CREATE INDEX history_path ON history(path,created DESC,id)";
const HISTORY_PATH_DESCENDING_SQL:&str="CREATE INDEX history_path ON history(path,created DESC,id DESC)";

fn history_path_definition(db:&Connection)->Result<Option<HistoryPathIndex>>{
    // Read only canonical DDL produced by supported releases. Never normalize an
    // unfamiliar or customized definition into one we are permitted to replace.
    let mut q=db.prepare_cached("SELECT i.sql FROM main.sqlite_schema i
        WHERE i.type='index' AND i.name='history_path' AND i.tbl_name='history'
        AND EXISTS(SELECT 1 FROM main.sqlite_schema h WHERE h.type='table' AND h.name='history' AND h.sql=?1)
        AND NOT EXISTS(SELECT 1 FROM temp.sqlite_schema t WHERE t.name='history' COLLATE NOCASE)")?;
    let ddl:Option<String>=q.query_row([HISTORY_TABLE_SQL],|row|row.get(0)).optional()?;
    Ok(match ddl.as_deref(){
        Some(HISTORY_PATH_MIXED_SQL)=>Some(HistoryPathIndex::Mixed),
        Some(HISTORY_PATH_DESCENDING_SQL)=>Some(HistoryPathIndex::Descending),
        _=>None,
    })
}

fn verify_history_path_index(db:&Connection,shape:HistoryPathIndex)->Result<()>{
    ensure!(history_path_definition(db)?==Some(shape),"unsupported history_path definition");
    let mut q=db.prepare("PRAGMA main.index_list('history')")?;
    let mut rows=q.query([])?;let mut found=false;
    while let Some(row)=rows.next()?{
        if row.get::<_,String>(1)?=="history_path"{
            ensure!(!found&&row.get::<_,i64>(2)?==0&&row.get::<_,String>(3)?=="c"&&row.get::<_,i64>(4)?==0,
                "unsupported history_path index kind");
            found=true;
        }
    }
    ensure!(found,"missing history_path index");
    let mut q=db.prepare("PRAGMA main.index_xinfo('history_path')")?;
    let mut rows=q.query([])?;
    let expected=[(1,Some("path"),0,1),(3,Some("created"),1,1),
        (0,Some("id"),i64::from(shape==HistoryPathIndex::Descending),1),(-1,None,0,0)];
    for (n,(cid,name,descending,key)) in expected.into_iter().enumerate(){
        let row=rows.next()?.context("incomplete history_path index")?;
        ensure!(row.get::<_,i64>(0)?==n as i64&&row.get::<_,i64>(1)?==cid
            &&row.get::<_,Option<String>>(2)?.as_deref()==name&&row.get::<_,i64>(3)?==descending
            &&row.get::<_,String>(4)?=="BINARY"&&row.get::<_,i64>(5)?==key,"unsupported history_path columns");
    }
    ensure!(rows.next()?.is_none(),"unexpected history_path index columns");
    Ok(())
}

/// For an already verified, exclusively maintained Native Server workspace.
/// Not called on client/server startup or from a request; caller must hold its
/// normal workspace ownership lock and check rebuild/WAL space before invoking.
pub fn maintain_history_path_order(db:&mut Index)->Result<bool>{
    let t=db.db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let mode:String=t.pragma_query_value(Some(rusqlite::DatabaseName::Main),"journal_mode",|row|row.get(0))?;
    let synchronous:i64=t.pragma_query_value(Some(rusqlite::DatabaseName::Main),"synchronous",|row|row.get(0))?;
    ensure!(mode=="wal"&&synchronous>=2,"history index maintenance requires existing WAL/FULL");
    let shape=history_path_definition(&t)?.context("unsupported history index; existing schema left unchanged")?;
    verify_history_path_index(&t,shape)?;
    if shape==HistoryPathIndex::Descending{
        t.commit()?;
        return Ok(false);
    }
    t.execute_batch("DROP INDEX main.history_path;CREATE INDEX main.history_path ON history(path,created DESC,id DESC);")?;
    verify_history_path_index(&t,HistoryPathIndex::Descending)?;
    {
        let mut q=t.prepare("PRAGMA main.integrity_check('history')")?;
        let mut rows=q.query([])?;
        ensure!(rows.next()?.context("missing history integrity check")?.get::<_,String>(0)?=="ok"
            &&rows.next()?.is_none(),"history integrity check failed");
    }
    t.commit()?;
    Ok(true)
}


#[derive(Clone,Copy)]
pub(crate) enum HistoryListPlan{Legacy,VerifiedDescending}

pub(crate) fn exclusive_history_list_plan(db:&Index)->HistoryListPlan{
    // Call once on the exclusively locked Native Server connection, after normal
    // open/recovery. A maintenance transition uses the same owner lock offline
    // and is picked up only on ordinary reopen. Shared workspaces stay legacy.
    if verify_history_path_index(&db.db,HistoryPathIndex::Descending).is_ok(){
        HistoryListPlan::VerifiedDescending
    }else{HistoryListPlan::Legacy}
}

pub fn list(db:&Index,path:Option<&str>,before:Option<&str>,limit:usize)->Result<Vec<Version>>{
    list_with_plan(db,path,before,limit,HistoryListPlan::Legacy)
}
pub(crate) fn list_with_plan(db:&Index,path:Option<&str>,before:Option<&str>,limit:usize,plan:HistoryListPlan)->Result<Vec<Version>>{
    ensure!((1..=512).contains(&limit)&&path.is_none_or(valid_path)&&before.is_none_or(valid_id),"invalid history query");
    let key=before.map(|id|version(db,id)).transpose()?;
    let time=key.as_ref().map_or(i64::MAX,|x|x.created as i64);
    let id=key.as_ref().map_or("~",|x|x.id.as_str());
    let sql=if path.is_some()&&matches!(plan,HistoryListPlan::VerifiedDescending){
        "SELECT id,path,entry,created FROM main.history WHERE path=?1 AND (created,id)<(?2,?3) ORDER BY created DESC,id DESC LIMIT ?4"
    }else if path.is_none()&&matches!(plan,HistoryListPlan::VerifiedDescending){
        // Keep the full (created,id) cutoff on the existing global age index.
        // The verified exclusive connection has the canonical table and no temp shadow.
        "SELECT id,path,entry,created FROM main.history WHERE ?1 IS NULL AND (created,id)<(?2,?3) ORDER BY created DESC,id DESC LIMIT ?4"
    }else{
        "SELECT id,path,entry,created FROM history WHERE (?1 IS NULL OR path=?1) AND (created<?2 OR (created=?2 AND id<?3)) ORDER BY created DESC,id DESC LIMIT ?4"
    };
    let mut q=db.db.prepare_cached(sql)?;
    let mut rows=q.query(params![path,time,id,limit as i64])?;let mut out=vec![];
    while let Some(r)=rows.next()?{out.push(Version{id:r.get(0)?,path:r.get(1)?,entry:serde_json::from_str(&r.get::<_,String>(2)?)?,created:r.get(3)?});}
    Ok(out)
}
pub fn file(w:&Workspace,v:&Version)->Result<File>{
    w.verify()?;ensure!(valid_id(&v.id),"invalid version identifier");
    let path=w.work.join(format!("retired-{}",v.id));
    let m=fs::symlink_metadata(&path)?;ensure!(m.is_file()&&!m.file_type().is_symlink(),"invalid historical file");
    verify_file(&path,&v.entry)?;
    Ok(File::open(path)?)
}
// Separate read-only public download from the existing restore/prune file path.
pub(crate) fn download_file(w:&Workspace,v:&Version)->Result<File>{
    w.verify()?;ensure!(valid_id(&v.id),"invalid version identifier");
    let path=w.work.join(format!("retired-{}",v.id));
    let file=open_verified_history_download(&path,&v.entry)?;
    w.verify()?;
    Ok(file)
}
#[cfg(any(windows,unix))]
#[cfg(test)]
#[test]
fn history_download_verified_handle_reads_legacy_bytes_from_start(){
    use std::io::{Read,Seek};
    let t=tempfile::tempdir().unwrap();
    let root=t.path().join("files");let state=t.path().join("state");
    fs::create_dir(&root).unwrap();
    let w=Workspace::open(&root,&state).unwrap();
    let original=b"ordinary historical bytes";
    fs::write(root.join("visible"),original).unwrap();
    let mut entry=w.inspect("visible",None,true).unwrap();entry.file_key.clear();
    let v=Version{id:"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),path:"visible".into(),entry,created:1};
    let archive=w.work.join(format!("retired-{}",v.id));fs::write(&archive,original).unwrap();
    // A legacy entry has no old FileID and the ordinary archive doesn't need
    // the newer private ACL/independent-copy contract merely to be read.
    assert!(v.entry.file_key.is_empty());
    let mut reader=download_file(&w,&v).unwrap();
    assert_eq!(reader.stream_position().unwrap(),0);
    let mut actual=Vec::new();reader.read_to_end(&mut actual).unwrap();
    assert_eq!(actual,original);drop(reader);
    let wrong=Version{id:v.id.clone(),path:v.path.clone(),entry:Entry{hash:digest(b"ordinary corrupted bytes"),..v.entry.clone()},created:1};
    assert!(download_file(&w,&wrong).is_err());
    let missing=Version{id:"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),path:v.path.clone(),entry:v.entry.clone(),created:1};
    assert!(download_file(&w,&missing).is_err());
    assert_eq!(fs::read(&archive).unwrap(),original);
    assert_eq!(fs::read(root.join("visible")).unwrap(),original);
}
#[cfg(windows)]
fn capture_windows_history(w:&Workspace,db:&Index,id:&str,path:&str,e:&Entry,from:&mut impl std::io::Read)->Result<()>{
    use crate::managed_local_security as security;
    use std::io::{Read,Seek,SeekFrom};
    ensure!(valid_id(id)&&valid_path(path)&&e.kind=="file"&&e.valid(),"invalid historical capture");
    w.verify()?;
    let backup=w.work.join(format!("retired-{id}"));
    let _parent=ordinary_directory_lease(&w.work)?;
    w.verify()?;
    // CREATE_NEW plus an exclusive DELETE-capable handle. On an occupied
    // name or an unqualifiable new object we never attempt pathname cleanup.
    let mut to=security::open_move_locked(&backup,true)?;
    let identity=security::locked_id(&to)?;
    let prepared=(||->Result<()>{
        let limit=e.size.checked_add(1).context("history capture size overflow")?;
        let n=std::io::copy(&mut from.take(limit),&mut to)?;
        ensure!(n==e.size,"history capture size changed");
        to.sync_all()?;
        to.seek(SeekFrom::Start(0))?;
        let mut hash=blake3::Hasher::new();
        let n=std::io::copy(&mut (&mut to).take(limit),&mut hash)?;
        ensure!(n==e.size&&hash.finalize().to_hex().as_str()==e.hash
            &&to.metadata()?.len()==e.size&&security::locked_id(&to)?==identity,"history capture bytes or identity changed");
        w.verify()?;
        sync_dir(&w.work)?;
        Ok(())
    })();
    if let Err(err)=prepared{
        // Only a known pre-record failure of this process's newly-created
        // ordinary object can be cleaned. Unknown qualification retains it.
        if w.verify().is_ok()&&security::locked_id(&to).is_ok_and(|id|id==identity){
            let _=security::delete_locked(&to);
        }
        return Err(err);
    }
    // A failed SQLite recording can be outcome-uncertain. Keep the complete
    // held archive rather than deleting the name on any record error.
    record_version(&db.db,id,path,e)
}
pub fn capture_tree(w:&Workspace,db:&Index,root:&str)->Result<()>{
    let entries=crate::moves::scan(w,root)?;
    for (path,mut e) in entries{
        if e.kind!="file"{continue;}
        let old=db.entry(&path)?;
        if old.same(&e){e.revision=old.revision;e.object_id=old.object_id;}
        let duplicate:bool=db.db.query_row("SELECT EXISTS(SELECT 1 FROM history WHERE path=?1 AND json_extract(entry,'$.hash')=?2 AND json_extract(entry,'$.revision')=?3)",params![path,e.hash,e.revision],|r|r.get(0))?;
        if duplicate{continue;}
        let id=new_id();
        let mut from=File::open(w.path(&path)?)?;
        #[cfg(windows)]
        capture_windows_history(w,db,&id,&path,&e,&mut from)?;
        #[cfg(not(windows))]
        {
            let backup=w.work.join(format!("retired-{id}"));
            let mut to=fs::OpenOptions::new().create_new(true).write(true).open(&backup)?;
            let result=(||->Result<()>{
                std::io::copy(&mut from,&mut to)?;to.sync_all()?;drop(to);
                verify_file(&backup,&e)?;sync_dir(&w.work)?;
                record_version(&db.db,&id,&path,&e)
            })();
            if result.is_err(){let _=fs::remove_file(&backup);}
            result?;
        }
    }
    Ok(())
}
pub fn live(db:&Index)->Result<u64>{Ok(db.db.query_row("SELECT bytes FROM usage WHERE id=1",[],|r|r.get(0))?)}
pub fn check_live(db:&Index,policy:&Policy,removed:u64,added:u64)->Result<()>{
    if policy.workspace_bytes==0{return Ok(());}
    let used=live(db)?;
    let target=used.checked_sub(removed).context("workspace usage accounting differs; retain existing data")?.checked_add(added).context("workspace size overflow")?;
    ensure!(target<=policy.workspace_bytes||target<=used,"workspace storage quota exceeded");
    Ok(())
}
fn stage_name(name:&str)->bool{
    name.strip_prefix("upload-").is_some_and(|s|valid_hash(s)||s.strip_suffix(".json").is_some_and(valid_hash))
        ||name.strip_prefix("publish-").is_some_and(valid_hash)
        ||name.strip_prefix("download-").is_some_and(valid_hash)
        ||name.strip_prefix("meta-").is_some_and(valid_id)
        ||name.strip_prefix("restore-").is_some_and(valid_id)
}
pub fn staging(w:&Workspace)->Result<u64>{
    let mut bytes=0u64;
    for e in fs::read_dir(&w.work)?{
        let e=e?;let name=e.file_name();let Some(name)=name.to_str()else{continue;};
        if stage_name(name)&&!name.ends_with(".json")&&!name.starts_with("meta-"){let m=e.metadata()?;if m.is_file(){bytes=bytes.checked_add(m.len()).context("staging size overflow")?;}}
    }Ok(bytes)
}
pub fn check_stage(w:&Workspace,policy:&Policy,previous:u64,requested:u64)->Result<()>{
    if policy.staging_bytes==0{return Ok(());}
    let used=staging(w)?;
    let next=used.checked_sub(previous).context("staging usage accounting differs; retain existing data")?.checked_add(requested).context("staging size overflow")?;
    ensure!(next<=policy.staging_bytes||next<=used,"staging storage quota exceeded");Ok(())
}
pub fn usage(w:&Workspace,db:&Index)->Result<Usage>{
    let history:u64=db.db.query_row("SELECT COALESCE(SUM(size),0) FROM history",[],|r|r.get(0))?;
    let mut unmanaged=0u64;
    for e in fs::read_dir(&w.work)?{
        let e=e?;let name=e.file_name();let Some(name)=name.to_str()else{continue;};
        if let Some(id)=backup_id(name){
            let known:bool=db.db.query_row("SELECT EXISTS(SELECT 1 FROM history WHERE id=?1)",[id],|r|r.get(0))?;
            if !known{unmanaged=unmanaged.saturating_add(e.metadata()?.len());}
        }else if name.starts_with("history-copy-"){
            // A crash may leave a private, unpublished history copy. Retain it
            // and report its physical bytes, rather than counting only DB rows.
            let p=e.path();let m=fs::symlink_metadata(&p)?;
            #[cfg(windows)] {use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"unexpected history-copy reparse point");}
            ensure!(!m.file_type().is_symlink(),"unexpected history-copy link");
            if m.is_file(){unmanaged=unmanaged.checked_add(m.len()).context("history copy size overflow")?;}
            else if m.is_dir(){for child in fs::read_dir(&p)?{let child=child?;let cm=fs::symlink_metadata(child.path())?;
                #[cfg(windows)] {use std::os::windows::fs::MetadataExt;ensure!(cm.file_attributes()&0x400==0,"unexpected history-copy reparse child");}
                ensure!(cm.is_file()&&!cm.file_type().is_symlink(),"unexpected history-copy child");unmanaged=unmanaged.checked_add(cm.len()).context("history copy size overflow")?;}}
            else{anyhow::bail!("unexpected history-copy path");}
        }
    }
    Ok(Usage{live_bytes:live(db)?,history_bytes:history,staging_bytes:staging(w)?,unmanaged_bytes:unmanaged})
}
pub fn old_enough(path:&Path,seconds:u64)->bool{
    fs::symlink_metadata(path).is_ok_and(|m|m.is_file()&&!m.file_type().is_symlink()&&m.modified().is_ok_and(|t|SystemTime::now().duration_since(t).is_ok_and(|d|d.as_secs()>=seconds)))
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum HistoryPathPresence{Present,Missing,Unknown}
fn history_path_presence(result:std::io::Result<bool>)->HistoryPathPresence{
    match result{
        Ok(true)=>HistoryPathPresence::Present,
        Ok(false)=>HistoryPathPresence::Missing,
        Err(_)=>HistoryPathPresence::Unknown,
    }
}
#[cfg(test)]
#[test]
fn history_path_presence_distinguishes_missing_from_io_error(){
    use std::io::{Error,ErrorKind};
    assert_eq!(history_path_presence(Ok(true)),HistoryPathPresence::Present);
    assert_eq!(history_path_presence(Ok(false)),HistoryPathPresence::Missing);
    for kind in [ErrorKind::PermissionDenied,ErrorKind::Interrupted,ErrorKind::Other,ErrorKind::NotFound]{
        assert_eq!(history_path_presence(Err(Error::from(kind))),HistoryPathPresence::Unknown);
    }
}
// The first try_exists() false may mean an unavailable ancestor, or a
// dangling link rather than an absent directory entry. Recheck the existing
// workspace identity around a no-follow name probe before retiring metadata.
// This is a bounded ordinary-filesystem check, not an atomic FS+SQL snapshot.
fn confirmed_missing_history(mut verify:impl FnMut()->Result<()>,probe:impl FnOnce()->std::io::Result<()>)->Result<bool>{
    verify()?;
    let missing=matches!(probe(),Err(e) if e.kind()==std::io::ErrorKind::NotFound);
    verify()?;
    Ok(missing)
}
#[cfg(test)]
#[test]
fn history_missing_requires_second_name_probe_and_workspace_identity(){
    use std::cell::Cell;
    use std::io::{Error,ErrorKind};
    for (probe,expected) in [(Ok(()),false),(Err(Error::from(ErrorKind::NotFound)),true),
        (Err(Error::from(ErrorKind::PermissionDenied)),false),(Err(Error::from(ErrorKind::Interrupted)),false)]{
        let calls=Cell::new(0usize);
        let decision=confirmed_missing_history(||{calls.set(calls.get()+1);Ok(())},||{
            calls.set(calls.get()+10);probe
        }).unwrap();
        assert_eq!(decision,expected);assert_eq!(calls.get(),12);
    }
    for fail_at in [1,2]{
        let calls=Cell::new(0usize);let probed=Cell::new(false);
        let result=confirmed_missing_history(||{
            calls.set(calls.get()+1);
            if calls.get()==fail_at{anyhow::bail!("synthetic workspace identity unavailable");}
            Ok(())
        },||{probed.set(true);Err(Error::from(ErrorKind::NotFound))});
        assert!(result.is_err());assert_eq!(calls.get(),fail_at);assert_eq!(probed.get(),fail_at==2);
    }
}
// The total is charged from history.size, while each successful removal
// subtracts Entry.size. A malformed or legacy inconsistent row would make
// the retention budget drift and could over-prune later valid versions.
// Qualify the whole exact accounting table before touching even its first row.
fn verify_history_size_accounting(db:&Connection)->Result<()>{
    let shadow:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE name='history' COLLATE NOCASE)",[],|r|r.get(0))?;
    ensure!(!shadow,"history size accounting unavailable; retain all history");
    // Stream the same Entry decoder used by pruning, without accumulating
    // rows, so malformed/duplicate fields also fail before any removal.
    // The cursor starts at (0,""). A negative or noninteger creation
    // value can be charged by SUM but skipped or rejected after a partial
    // prune. Qualify it with the same whole-table pass; zero is valid.
    let mut q=db.prepare("SELECT entry,size,created,id,path FROM main.history")?;
    let mut rows=q.query([])?;
    while let Some(row)=rows.next()?{
        let raw:String=row.get(0).context("history size accounting unavailable; retain all history")?;
        let size:i64=row.get(1).context("history size accounting unavailable; retain all history")?;
        let created:i64=row.get(2).context("history creation order unavailable; retain all history")?;
        ensure!(created>=0,"history creation order differs; retain all history");
        // NULL or empty IDs can be charged but fall outside the pruning
        // cursor. Check every archive key before probing even missing files.
        let id:String=row.get(3).context("history identifier unavailable; retain all history")?;
        let path:String=row.get(4).context("history path unavailable; retain all history")?;
        ensure!(valid_id(&id)&&valid_path(&path),"invalid history identity; retain all history");
        let entry:Entry=serde_json::from_str(&raw).context("history size accounting unavailable; retain all history")?;
        ensure!(size>=0&&entry.size==size as u64,"history size accounting differs; retain all history");
    }
    Ok(())
}
#[cfg(test)]
#[test]
fn history_size_accounting_refuses_malformed_and_mismatched_legacy_rows()->Result<()>{
    use rusqlite::types::Value;
    let db=Connection::open_in_memory()?;db.execute_batch(HISTORY_TABLE_SQL)?;
    let valid=serde_json::to_string(&Entry{kind:"file".into(),hash:digest(b"old"),size:3,..Default::default()})?;
    let alternative=|size:&str|valid.replacen(r#""size":3"#,&format!(r#""size":{size}"#),1);
    for (raw,size) in [
        (valid.clone(),Value::Integer(5)),
        (alternative("4"),Value::Integer(3)),
        ("malformed".into(),Value::Integer(3)),
        (alternative("3.0"),Value::Integer(3)),
        (alternative(r#""3""#),Value::Integer(3)),
        (alternative("true"),Value::Integer(1)),
        (valid.replacen(r#""size":3,"#,"",1),Value::Integer(0)),
        (alternative("-1"),Value::Integer(-1)),
        (alternative("9223372036854775808"),Value::Integer(i64::MAX)),
        (alternative(r#"3,"size":3"#),Value::Integer(3)),
        (valid.clone(),Value::Text("unknown".into())),
    ]{
        db.execute("INSERT INTO history VALUES('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','item.bin',?1,1,?2)",params![raw,&size])?;
        ensure!(verify_history_size_accounting(&db).is_err(),"unqualified history accounting accepted");
        let actual:(String,Value)=db.query_row("SELECT entry,size FROM history WHERE id='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
        ensure!(actual==(raw,size),"accounting check edited legacy row");
        db.execute("DELETE FROM history WHERE id='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'",[])?;
    }
    verify_history_size_accounting(&db)?;
    for (id,raw,size) in [("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",valid.clone(),3),("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",alternative("0"),0),("cccccccccccccccccccccccccccccccc",alternative("9223372036854775807"),i64::MAX)]{
        db.execute("INSERT INTO history VALUES(?1,'item.bin',?2,1,?3)",params![id,raw,size])?;
    }
    verify_history_size_accounting(&db)?;
    db.execute_batch("CREATE TEMP TABLE history(size INTEGER)")?;
    ensure!(verify_history_size_accounting(&db).is_err(),"shadowed accounting table accepted");
    Ok(())
}
#[cfg(all(test,any(windows,unix)))]
#[test]
fn history_prune_size_mismatch_retains_all_owned_files_before_valid_prune()->Result<()>{
    let mut t=tempfile::tempdir()?;t.disable_cleanup(true);
    let root=t.path().join("root");let state=t.path().join("state");fs::create_dir(&root)?;
    let w=Workspace::open(&root,&state)?;let db=Index::open(&w.state.join("index.db"),&w.root)?;
    let neighbor=root.join("neighbor");fs::write(&neighbor,b"owned neighbor")?;
    let first="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";let second="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let a=w.work.join(format!("retired-{first}"));let b=w.work.join(format!("retired-{second}"));
    let ea=manifest(&b"old"[..])?.entry();let eb=manifest(&b"keep"[..])?.entry();
    fs::write(&a,b"old")?;fs::write(&b,b"keep")?;
    let aid=file_key(&a,&fs::symlink_metadata(&a)?);let bid=file_key(&b,&fs::symlink_metadata(&b)?);
    ensure!(!aid.is_empty()&&!bid.is_empty()&&aid!=bid,"fixture history identity unavailable");
    record_version(&db.db,first,"first.bin",&ea)?;record_version(&db.db,second,"second.bin",&eb)?;
    let current=now() as i64;
    db.db.execute("UPDATE history SET created=?1 WHERE id=?2",params![current.saturating_sub(1),first])?;
    db.db.execute("UPDATE history SET created=?1 WHERE id=?2",params![current,second])?;
    let row=|id:&str|->Result<(String,String,i64,i64)>{Ok(db.db.query_row(
        "SELECT path,entry,created,size FROM history WHERE id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?)};
    let original_a=row(first)?;let original_b=row(second)?;
    let policy=Policy{history_days:36500,history_bytes:4,..Default::default()};
    // The later inconsistent row would distort the budget after removing
    // the older valid archive; reject the entire pass instead.
    for (raw,size) in [(original_b.1.clone(),9i64),("malformed".into(),4i64),(original_b.1.clone(),1i64)]{
        db.db.execute("UPDATE history SET entry=?1,size=?2 WHERE id=?3",params![raw,size,second])?;
        let bad=row(second)?;
        ensure!(prune_history(&w,&db,&policy).is_err(),"inconsistent history was pruned");
        ensure!(row(first)?==original_a&&row(second)?==bad,"failed accounting pass edited metadata");
        ensure!(fs::read(&a)?==b"old"&&fs::read(&b)?==b"keep"&&file_key(&a,&fs::symlink_metadata(&a)?)==aid&&file_key(&b,&fs::symlink_metadata(&b)?)==bid,"failed accounting pass changed history bytes or identity");
    }
    // Restore only the disposable fixture row, then exercise the unchanged
    // valid budget: remove the older 3 bytes and retain exactly the newer 4.
    db.db.execute("UPDATE history SET entry=?1,size=?2 WHERE id=?3",params![&original_b.1,original_b.3,second])?;
    ensure!(prune_history(&w,&db,&policy)?==1,"valid history budget did not prune exactly one");
    ensure!(fs::symlink_metadata(&a).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"old fixture archive not removed");
    let count:i64=db.db.query_row("SELECT COUNT(*) FROM history",[],|r|r.get(0))?;
    ensure!(count==1&&row(second)?==original_b&&fs::read(&b)?==b"keep"&&file_key(&b,&fs::symlink_metadata(&b)?)==bid&&usage(&w,&db)?.history_bytes==4&&fs::read(&neighbor)?==b"owned neighbor","valid budget changed retained history or neighbor");
    ensure!(prune_history(&w,&db,&policy)?==0,"valid settled budget was pruned again");
    drop(db);drop(w);t.disable_cleanup(false);Ok(())
}
#[cfg(test)]
#[test]
fn history_creation_order_refuses_invalid_legacy_values()->Result<()>{
    use rusqlite::types::Value;
    let db=Connection::open_in_memory()?;db.execute_batch(HISTORY_TABLE_SQL)?;
    let e=manifest(&b"owned"[..])?.entry();
    let id="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    for value in [Value::Integer(-1),Value::Text("unknown".into()),Value::Real(1.25),Value::Blob(vec![1]) ]{
        db.execute("INSERT INTO history VALUES(?1,'item.bin',?2,?3,?4)",params![id,serde_json::to_string(&e)?,&value,e.size as i64])?;
        let before:(String,Value,i64)=db.query_row("SELECT entry,created,size FROM history WHERE id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
        ensure!(before.1==value,"fixture creation storage class changed");
        ensure!(verify_history_size_accounting(&db).is_err(),"invalid history creation order accepted");
        let after:(String,Value,i64)=db.query_row("SELECT entry,created,size FROM history WHERE id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
        ensure!(before==after,"history order preflight edited row");
        db.execute("DELETE FROM history WHERE id=?1",[id])?;
    }
    for created in [0i64,1,i64::MAX]{
        db.execute("INSERT INTO history VALUES(?1,'item.bin',?2,?3,?4)",params![id,serde_json::to_string(&e)?,created,e.size as i64])?;
        verify_history_size_accounting(&db)?;
        db.execute("DELETE FROM history WHERE id=?1",[id])?;
    }
    Ok(())
}
#[cfg(all(test,any(windows,unix)))]
#[test]
fn history_prune_invalid_creation_order_retains_all_owned_archives()->Result<()>{
    let mut t=tempfile::tempdir()?;t.disable_cleanup(true);
    let root=t.path().join("root");let state=t.path().join("state");fs::create_dir(&root)?;
    let w=Workspace::open(&root,&state)?;let db=Index::open(&w.state.join("index.db"),&w.root)?;
    let neighbor=root.join("neighbor");fs::write(&neighbor,b"owned neighbor")?;
    let ids=["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","cccccccccccccccccccccccccccccccc"];
    let payloads:[&[u8];3]=[b"bad!",b"old",b"keep"];
    let paths=ids.map(|id|w.work.join(format!("retired-{id}")));
    let mut identities=vec![];
    let now=now() as i64;
    for i in 0..3{
        fs::write(&paths[i],payloads[i])?;
        identities.push(file_key(&paths[i],&fs::symlink_metadata(&paths[i])?));
        let e=manifest(payloads[i])?.entry();
        record_version(&db.db,ids[i],&format!("item-{i}.bin"),&e)?;
        let created=match i{0=>-1,1=>now.saturating_sub(1),_=>now};
        db.db.execute("UPDATE history SET created=?1 WHERE id=?2",params![created,ids[i]])?;
    }
    ensure!(identities.iter().all(|s|!s.is_empty())&&identities[0]!=identities[1]&&identities[0]!=identities[2]&&identities[1]!=identities[2],"fixture history identity unavailable");
    let rows=||->Result<Vec<(String,String,String,i64,i64)>>{
        let mut q=db.db.prepare("SELECT id,path,entry,created,size FROM history ORDER BY id")?;
        let mapped=q.query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
        Ok(mapped.collect::<rusqlite::Result<Vec<_>>>()?)
    };
    let before=rows()?;
    let policy=Policy{history_days:36500,history_bytes:4,..Default::default()};
    ensure!(usage(&w,&db)?.history_bytes==11,"fixture history charge differs");
    // The malformed row is charged but earlier than the initial cursor;
    // neither of the two other healthy archives may be removed.
    ensure!(prune_history(&w,&db,&policy).is_err(),"invalid history order was pruned");
    ensure!(rows()?==before,"invalid order changed history metadata");
    for i in 0..3{
        ensure!(fs::read(&paths[i])?==payloads[i]&&file_key(&paths[i],&fs::symlink_metadata(&paths[i])?)==identities[i],"invalid order changed owned history bytes or identity");
    }
    ensure!(fs::read(&neighbor)?==b"owned neighbor","neighbor changed");
    // Restore only the disposable test metadata. The legitimate zero time
    // must be included in ordered pruning followed by the older valid row.
    db.db.execute("UPDATE history SET created=0 WHERE id=?1",[ids[0]])?;
    // The first row still costs four bytes. An empty key at time zero
    // would skip it and push both healthy archives out of the quota.
    for (id,path) in [("","item-0.bin"),("invalid","item-0.bin"),(ids[0],"../invalid")]{
        db.db.execute("UPDATE history SET id=?1,path=?2 WHERE created=0",params![id,path])?;
        let malformed=rows()?;
        ensure!(prune_history(&w,&db,&policy).is_err(),"invalid history identity accepted");
        ensure!(rows()?==malformed&&usage(&w,&db)?.history_bytes==11,"identity failure changed history accounting");
        for i in 0..3{
            ensure!(fs::read(&paths[i])?==payloads[i]&&file_key(&paths[i],&fs::symlink_metadata(&paths[i])?)==identities[i],"identity failure changed archive");
        }
    }
    db.db.execute("UPDATE history SET path='item-0.bin' WHERE created=0",[])?;
    ensure!(prune_history(&w,&db,&policy)?==2,"valid history ordering did not prune exact oldest two");
    for p in &paths[..2]{ensure!(fs::symlink_metadata(p).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"old fixture archive not removed");}
    ensure!(rows()?==vec![before[2].clone()]&&fs::read(&paths[2])?==payloads[2]&&file_key(&paths[2],&fs::symlink_metadata(&paths[2])?)==identities[2]&&usage(&w,&db)?.history_bytes==4&&fs::read(&neighbor)?==b"owned neighbor","valid order changed retained archive or neighbor");
    ensure!(prune_history(&w,&db,&policy)?==0,"settled valid order pruned again");
    drop(db);drop(w);t.disable_cleanup(false);Ok(())
}
// Do not prune an unverified retired file: a still-open writer may have
// changed it after the original namespace operation.
#[cfg(windows)]
fn prune_verified_history(w:&Workspace,v:&Version)->Result<bool>{
    use crate::managed_local_security as security;
    use std::os::windows::fs::MetadataExt;
    w.verify()?;
    ensure!(valid_id(&v.id)&&v.entry.kind=="file"&&v.entry.valid(),"invalid historical file");
    let path=w.work.join(format!("retired-{}",v.id));
    // Hold the workspace metadata parent and exact ordinary file against
    // rename/delete/write. Hash and dispose through the *same* held file;
    // never reopen its pathname with removal access after verification.
    let _parent=ordinary_directory_lease(&w.work)?;
    w.verify()?;
    let mut f=security::open_move_locked(&path,false)?;
    let id=security::locked_id(&f)?;
    let before=f.metadata()?;
    const SPECIAL:u32=0x400|0x1000|0x40000|0x400000;
    ensure!(before.file_attributes()&SPECIAL==0&&before.len()==v.entry.size,"historical file metadata changed");
    let mut hash=blake3::Hasher::new();
    let max=v.entry.size.checked_add(1).context("historical size overflow")?;
    let count=std::io::copy(&mut std::io::Read::take(&mut f,max),&mut hash)?;
    let after=f.metadata()?;
    ensure!(count==v.entry.size&&hash.finalize().to_hex().as_str()==v.entry.hash
        &&security::locked_id(&f)?==id&&after.len()==v.entry.size&&after.modified()?==before.modified()?
        &&after.file_attributes()&SPECIAL==0,"historical file changed");
    w.verify()?;
    security::delete_locked(&f)?;
    drop(f);
    // A delete-pending, replaced, inaccessible or otherwise ambiguous name
    // is not proof that the archive's history row can be retired.
    w.verify()?;
    Ok(fs::symlink_metadata(&path).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound))
}
pub fn prune_history(w:&Workspace,db:&Index,policy:&Policy)->Result<usize>{
    w.verify()?;
    verify_history_size_accounting(&db.db)?;
    let original_pins=crate::index::original_history_retention_enabled(&db.db)?;
    let mut total:u64=db.db.query_row("SELECT COALESCE(SUM(size),0) FROM history",[],|r|r.get(0))?;
    let cutoff=now().saturating_sub(policy.history_days.saturating_mul(86400));let mut removed=0;
    let mut cursor:(u64,String)=(0,String::new());
    loop{
        let rows={
            let mut q=db.db.prepare("SELECT id,path,entry,created FROM history WHERE created>?1 OR (created=?1 AND id>?2) ORDER BY created,id LIMIT 128")?;
            let rows=q.query_map(params![cursor.0,cursor.1],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,u64>(3)?)))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        if rows.is_empty(){break;}
        for(id,path,e,created)in rows{
            cursor=(created,id.clone());
            if created>cutoff&&(policy.history_bytes==0||total<=policy.history_bytes){return Ok(removed);}
            // Held original history stays charged; never remove bytes or metadata.
            if original_pins&&crate::index::original_history_retained(&db.db,&id)?{continue;}
            let v=Version{id:id.clone(),path,entry:serde_json::from_str(&e)?,created};
            let p=w.work.join(format!("retired-{id}"));
            match history_path_presence(p.try_exists()){
                HistoryPathPresence::Missing=>{
                    if confirmed_missing_history(||w.verify(),||fs::symlink_metadata(&p).map(|_|()))?{
                        db.db.execute("DELETE FROM history WHERE id=?1",[&id])?;total=total.saturating_sub(v.entry.size);
                    }
                    continue;
                }
                HistoryPathPresence::Unknown=>continue,
                HistoryPathPresence::Present=>{},
            }
            #[cfg(windows)]
            let retired=prune_verified_history(w,&v).unwrap_or(false);
            #[cfg(not(windows))]
            let retired={
                if let Ok(f)=file(w,&v){drop(f);}else{continue;}
                fs::remove_file(&p).is_ok()
            };
            if retired{db.db.execute("DELETE FROM history WHERE id=?1",[&id])?;total=total.saturating_sub(v.entry.size);removed+=1;}
        }
    }
    Ok(removed)
}
pub fn cleanup_client(w:&Workspace,db:&Index,policy:&Policy)->Result<()>{
    prune_history(w,db,policy)?;
    if db.pending()?.is_some(){return Ok(());}
    for e in fs::read_dir(&w.work)?{
        let e=e?;let name=e.file_name();let Some(name)=name.to_str()else{continue;};
        if name.strip_prefix("download-").is_some_and(valid_hash)&&old_enough(&e.path(),policy.staging_days*86400){
            let _=fs::remove_file(e.path());
        }
    }
    Ok(())
}


#[cfg(test)]
#[test]
fn ordinary_usage_reopen_repairs_only_missing_derived_accounting()->Result<()>{
    let t=tempfile::tempdir()?;let path=t.path().join("quota.db");
    let entry=|bytes:&[u8]|serde_json::to_string(&Entry{kind:"file".into(),hash:digest(bytes),size:bytes.len() as u64,revision:1,..Default::default()});
    let original=entry(b"12345678")?;let neighbor=entry(b"keep")?;let updated=entry(b"123456789")?;
    let history=entry(b"old")?;
    let db=Connection::open(&path)?;
    db.execute_batch("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL); CREATE TABLE entries(path TEXT PRIMARY KEY,entry TEXT NOT NULL,bucket INTEGER NOT NULL);")?;
    db.execute("INSERT INTO entries VALUES('item.bin',?1,0),('neighbor.bin',?2,1)",params![&original,&neighbor])?;
    // Existing indexed rows predate quota accounting. Bootstrap must charge
    // them, and only the derived state is repaired when later reopened.
    init(&db)?;
    db.execute("INSERT INTO history VALUES(?1,'item.bin',?2,19,3)",params!["a".repeat(32),&history])?;
    let bytes=|db:&Connection|db.query_row("SELECT bytes FROM main.usage WHERE id=1",[],|r|r.get::<_,u64>(0));
    let version=|db:&Connection|db.query_row("SELECT value FROM main.meta WHERE key='usage_version'",[],|r|r.get::<_,String>(0));
    let unchanged=|db:&Connection,expected:&str|->Result<()>{
        ensure!(db.query_row("SELECT entry FROM main.entries WHERE path='item.bin'",[],|r|r.get::<_,String>(0))?==expected,"indexed item changed");
        ensure!(db.query_row("SELECT entry FROM main.entries WHERE path='neighbor.bin'",[],|r|r.get::<_,String>(0))?==neighbor,"neighbor changed");
        ensure!(db.query_row("SELECT entry FROM main.history WHERE id=?1",["a".repeat(32)],|r|r.get::<_,String>(0))?==history,"history changed");
        Ok(())
    };
    ensure!(bytes(&db)?==12&&version(&db)?=="1","legacy counter not initialized");
    db.execute("DELETE FROM main.usage WHERE id=1",[])?;drop(db);
    let db=Connection::open(&path)?;init(&db)?;
    ensure!(bytes(&db)?==12&&version(&db)?=="1","missing usage row not rebuilt");unchanged(&db,&original)?;
    db.execute_batch("DROP TRIGGER main.entries_usage_update;")?;
    db.execute("UPDATE main.entries SET entry=?1 WHERE path='item.bin'",[&updated])?;
    ensure!(bytes(&db)?==12,"missing trigger fixture unexpectedly updated counter");drop(db);
    let db=Connection::open(&path)?;init(&db)?;
    ensure!(bytes(&db)?==13,"counter not repaired after missing trigger");unchanged(&db,&updated)?;
    db.execute_batch("DROP TABLE main.usage;")?;drop(db);
    let db=Connection::open(&path)?;init(&db)?;
    ensure!(bytes(&db)?==13,"missing usage table not rebuilt");unchanged(&db,&updated)?;
    // Exact restored trigger remains live for subsequent operations.
    db.execute("UPDATE main.entries SET entry=?1 WHERE path='item.bin'",[&original])?;
    ensure!(bytes(&db)?==12,"repaired update trigger not active");
    db.execute_batch("DROP TRIGGER main.entries_usage_update; CREATE TRIGGER entries_usage_update AFTER UPDATE OF entry ON entries BEGIN SELECT 1; END;")?;
    let raw:String=db.query_row("SELECT sql FROM main.sqlite_schema WHERE name='entries_usage_update'",[],|r|r.get(0))?;
    drop(db);
    let db=Connection::open(&path)?;
    let err=init(&db).err().context("unknown usage trigger was accepted")?;
    ensure!(err.to_string()=="storage usage schema differs; retain existing entries","wrong schema failure");
    ensure!(bytes(&db)?==12&&db.query_row("SELECT sql FROM main.sqlite_schema WHERE name='entries_usage_update'",[],|r|r.get::<_,String>(0))?==raw,"unknown trigger or counter changed");
    unchanged(&db,&original)?;
    // Incomplete state with an invalid stored size must roll back the attempted
    // repair, including the newly-created trigger and counter row.
    db.execute_batch("DROP TRIGGER main.entries_usage_update; DELETE FROM main.usage;")?;
    db.execute("UPDATE main.entries SET entry='{\"size\":-1}' WHERE path='item.bin'",[])?;
    drop(db);
    let db=Connection::open(&path)?;
    let err=init(&db).err().context("invalid indexed size was repaired")?;
    ensure!(err.to_string()=="indexed storage accounting differs; retain existing entries","wrong invalid-size error");
    ensure!(db.query_row("SELECT COUNT(*) FROM main.usage",[],|r|r.get::<_,u64>(0))?==0
        &&!usage_object(&db,"entries_usage_update","trigger","entries",USAGE_TRIGGERS[2].1)?
        &&version(&db)?=="1","failed repair changed derived schema or counter");
    unchanged(&db,"{\"size\":-1}")?;
    Ok(())
}


#[cfg(all(test,windows))]
#[test]
fn history_prune_held_file_preserves_locked_changed_and_neighbor()->Result<()>{
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
    let mut t=tempfile::tempdir()?;t.disable_cleanup(true);
    let root=t.path().join("root");let state=t.path().join("state");fs::create_dir(&root)?;
    let w=Workspace::open(&root,&state)?;let db=Index::open(&w.state.join("index.db"),&w.root)?;
    let good="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";let busy="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";let changed="cccccccccccccccccccccccccccccccc";
    let gp=w.work.join(format!("retired-{good}"));let bp=w.work.join(format!("retired-{busy}"));let cp=w.work.join(format!("retired-{changed}"));
    let neighbor=root.join("neighbor");fs::write(&neighbor,b"owned neighbor")?;
    fs::write(&gp,b"oldA")?;fs::write(&bp,b"oldB")?;fs::write(&cp,b"newC")?;
    for (id,name,bytes) in [(good,"good.bin",b"oldA"),(busy,"busy.bin",b"oldB"),(changed,"changed.bin",b"oldC")]{
        record_version(&db.db,id,name,&manifest(&bytes[..])?.entry())?;
    }
    let busy_id=file_key(&bp,&fs::symlink_metadata(&bp)?);let changed_id=file_key(&cp,&fs::symlink_metadata(&cp)?);
    ensure!(!busy_id.is_empty()&&!changed_id.is_empty(),"fixture identity unavailable");
    let policy=Policy{history_bytes:1,..Default::default()};
    let held=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(&bp)?;
    // No delete permission is available on the busy object; mismatched bytes
    // likewise do not qualify even though the archive has the expected size.
    ensure!(prune_history(&w,&db,&policy)?==1,"prune should remove only verified unlocked archive");
    ensure!(fs::symlink_metadata(&gp).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"qualified archive remains");
    ensure!(usage(&w,&db)?.history_bytes==8&&fs::read(&cp)?==b"newC","unexpected history quota or content");
    drop(held);
    ensure!(fs::read(&bp)?==b"oldB"&&file_key(&bp,&fs::symlink_metadata(&bp)?)==busy_id,"busy archive changed");
    ensure!(prune_history(&w,&db,&policy)?==1,"released verified archive was not pruned");
    ensure!(fs::symlink_metadata(&bp).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"released archive remains");
    let ids:Vec<String>={
        let mut q=db.db.prepare("SELECT id FROM history ORDER BY id")?;
        let rows=q.query_map([],|r|r.get(0))?;rows.collect::<rusqlite::Result<_>>()?
    };
    ensure!(ids==vec![changed.to_owned()]&&usage(&w,&db)?.history_bytes==4&&fs::read(&cp)?==b"newC"
        &&file_key(&cp,&fs::symlink_metadata(&cp)?)==changed_id&&fs::read(&neighbor)?==b"owned neighbor","retained archive or unrelated file changed");
    ensure!(prune_history(&w,&db,&policy)?==0,"mismatched archive was later pruned");
    drop(db);drop(w);t.disable_cleanup(false);Ok(())
}

#[cfg(all(test,windows))]
#[test]
fn webdav_history_capture_preserves_unknown_and_cleans_only_owned_partial()->Result<()>{
    use std::io::{self,Read};
    struct Broken(bool);
    impl Read for Broken{
        fn read(&mut self,b:&mut [u8])->io::Result<usize>{
            if self.0{return Err(io::Error::other("synthetic source failure"));}
            if b.is_empty(){return Ok(0);}
            self.0=true;b[0]=b'x';Ok(1)
        }
    }
    let mut t=tempfile::tempdir()?;t.disable_cleanup(true);
    let root=t.path().join("root");let state=t.path().join("state");fs::create_dir(&root)?;
    let w=Workspace::open(&root,&state)?;let db=Index::open(&w.state.join("index.db"),&w.root)?;
    let existing="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";let partial="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";let uncertain="cccccccccccccccccccccccccccccccc";
    let occupied=w.work.join(format!("retired-{existing}"));let failed=w.work.join(format!("retired-{partial}"));let retained=w.work.join(format!("retired-{uncertain}"));
    fs::write(&occupied,b"independent archive")?;
    let occupied_id=file_key(&occupied,&fs::symlink_metadata(&occupied)?);
    let expected=manifest(&b"oldA"[..])?.entry();
    ensure!(capture_windows_history(&w,&db,existing,"item.bin",&expected,&mut &b"oldA"[..]).is_err(),"occupied history name was accepted");
    ensure!(fs::read(&occupied)?==b"independent archive"&&file_key(&occupied,&fs::symlink_metadata(&occupied)?)==occupied_id,"unknown archive changed");
    ensure!(capture_windows_history(&w,&db,partial,"item.bin",&expected,&mut Broken(false)).is_err(),"broken source was accepted");
    ensure!(fs::symlink_metadata(&failed).is_err_and(|e|e.kind()==io::ErrorKind::NotFound),"owned partial archive not cleared");
    db.db.execute_batch("CREATE TRIGGER fixture_record_failure BEFORE INSERT ON history BEGIN SELECT RAISE(ABORT,'synthetic record failure'); END;")?;
    ensure!(capture_windows_history(&w,&db,uncertain,"item.bin",&expected,&mut &b"oldA"[..]).is_err(),"failed history recording was acknowledged");
    ensure!(fs::read(&retained)?==b"oldA"&&db.db.query_row("SELECT COUNT(*) FROM history",[],|r|r.get::<_,u64>(0))?==0,"record failure lost verified archive or changed history");
    db.db.execute_batch("DROP TRIGGER fixture_record_failure;")?;
    let item=root.join("item.bin");let neighbor=root.join("neighbor.bin");fs::write(&item,b"oldA")?;fs::write(&neighbor,b"keep")?;
    capture_tree(&w,&db,"item.bin")?;
    let versions=list(&db,Some("item.bin"),None,10)?;
    ensure!(versions.len()==1&&versions[0].entry.hash==expected.hash,"actual capture_tree did not record verified history");
    let archive=w.work.join(format!("retired-{}",versions[0].id));
    ensure!(fs::read(&archive)?==b"oldA"&&fs::read(&item)?==b"oldA"&&fs::read(&neighbor)?==b"keep"
        &&fs::read(&occupied)?==b"independent archive"&&fs::read(&retained)?==b"oldA","actual capture altered retained or live bytes");
    capture_tree(&w,&db,"item.bin")?;
    ensure!(list(&db,Some("item.bin"),None,10)?.len()==1,"duplicate capture semantics changed");
    drop(db);drop(w);t.disable_cleanup(false);Ok(())
}


#[cfg(all(test,windows))]
#[tokio::test]
async fn history_prune_four_classes_verify_originals_quota_index_and_restart()->Result<()>{
    use crate::{index::Mutation,server::{Missing,Server,Upload}};
    use axum::{body::{to_bytes,Body},http::{Method,Request,StatusCode},Router};
    use std::io::{Read,Seek,SeekFrom};
    use std::os::windows::fs::OpenOptionsExt;
    use tower::ServiceExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

    const TOK:&str="disposable-wave29-e1-history-token";
    async fn req(app:&Router,method:Method,uri:&str,data:Vec<u8>)->(StatusCode,Vec<u8>){
        let r=app.clone().oneshot(Request::builder().method(method).uri(uri)
            .header("authorization",format!("Bearer {TOK}"))
            .header("content-type","application/json")
            .body(Body::from(data)).unwrap()).await.unwrap();
        (r.status(),to_bytes(r.into_body(),8*1024*1024).await.unwrap().to_vec())
    }
    async fn put_version(s:&Server,app:&Router,tag:&str,path:&str,bytes:&[u8])->Result<()>{
        let (epoch,basis)={
            let db=s.db.lock().unwrap();
            let cur=db.entry(path)?;
            (db.epoch()?,if cur.exists(){cur.revision}else{0})
        };
        let mf=manifest(bytes)?;
        let m=Mutation{id:digest(format!("e1-{tag}-{path}").as_bytes()),path:path.into(),epoch,basis,entry:mf.entry()};
        let (st,body)=req(app,Method::POST,"/v1/upload",serde_json::to_vec(&Upload{mutation:m.clone(),manifest:mf.clone()})?).await;
        ensure!(st.is_success(),"upload init failed for {path}");
        let missing:Missing=serde_json::from_slice(&body)?;
        for idx in missing.missing{
            let c=&mf.chunks[idx];
            let chunk=bytes[c.offset as usize..c.offset as usize+c.len as usize].to_vec();
            let (cs,_)=req(app,Method::PUT,&format!("/v1/upload/chunk?id={}&index={idx}",m.id),chunk).await;
            ensure!(cs==StatusCode::NO_CONTENT,"chunk upload failed for {path}");
        }
        let (cs,_)=req(app,Method::POST,"/v1/commit",serde_json::to_vec(&m)?).await;
        ensure!(cs==StatusCode::OK,"commit failed for {path}");
        Ok(())
    }
    fn check_sqlite_integrity(conn:&Connection)->Result<()>{
        let ic:String=conn.query_row("PRAGMA main.integrity_check",[],|r|r.get(0))?;
        ensure!(ic=="ok","SQLite integrity_check failed: {ic}");
        let fk_issues:i64=conn.query_row("SELECT COUNT(*) FROM pragma_foreign_key_check",[],|r|r.get(0))?;
        ensure!(fk_issues==0,"SQLite foreign_key_check issues: {fk_issues}");
        Ok(())
    }

    let mut t=tempfile::tempdir()?;t.disable_cleanup(true);
    let root=t.path().join("root");let state=t.path().join("state");fs::create_dir(&root)?;
    let s=Server::open_with_policy(&root,&state,TOK.into(),Policy::default())?;
    let app=s.router();

    put_version(&s,&app,"v1","locked_read.bin",b"locked-r-v1").await?;
    put_version(&s,&app,"v2","locked_read.bin",b"locked-r-live-v2").await?;

    put_version(&s,&app,"v1","locked_reader.bin",b"locked-d-v1").await?;
    put_version(&s,&app,"v2","locked_reader.bin",b"locked-d-live-v2").await?;

    put_version(&s,&app,"v1","changed_same.bin",b"chg-same-v1").await?;
    put_version(&s,&app,"v2","changed_same.bin",b"chg-same-live-v2").await?;

    put_version(&s,&app,"v1","changed_size.bin",b"chg-size-v1").await?;
    put_version(&s,&app,"v2","changed_size.bin",b"chg-size-live-v2").await?;

    put_version(&s,&app,"v1","reclaimable.bin",b"reclaim-v1").await?;
    put_version(&s,&app,"v2","reclaimable.bin",b"reclaim-mid-v2!").await?;
    put_version(&s,&app,"v3","reclaimable.bin",b"reclaim-live-v3").await?;

    put_version(&s,&app,"v1","neighbor.bin",b"neighbor-hist-v1").await?;
    put_version(&s,&app,"v2","neighbor.bin",b"neighbor-live-v2").await?;

    put_version(&s,&app,"v1","untouched.bin",b"untouched-live").await?;

    let live_expected:[(&str,&[u8]);7]=[
        ("locked_read.bin",b"locked-r-live-v2"),
        ("locked_reader.bin",b"locked-d-live-v2"),
        ("changed_same.bin",b"chg-same-live-v2"),
        ("changed_size.bin",b"chg-size-live-v2"),
        ("reclaimable.bin",b"reclaim-live-v3"),
        ("neighbor.bin",b"neighbor-live-v2"),
        ("untouched.bin",b"untouched-live"),
    ];
    let mut live_keys=std::collections::BTreeMap::new();
    for (name,bytes) in live_expected{
        let p=root.join(name);
        ensure!(fs::read(&p)?==bytes,"initial live bytes mismatch for {name}");
        let k=file_key(&p,&fs::symlink_metadata(&p)?);
        ensure!(!k.is_empty(),"missing live file_key for {name}");
        live_keys.insert(name.to_string(),k);
    }

    // Each of the 7 overwrites produces an independent history archive (85 B total in history_bytes)
    // plus its separate transaction rollback object (85 B total in unmanaged_bytes), which prune_history must leave untouched.
    let (id_locked_r,id_locked_d,id_chg_same,id_chg_size,id_reclaim_v1,id_reclaim_v2_nb,id_neighbor_v1)={
        let db=s.db.lock().unwrap();
        let one=|p:&str|->Result<String>{
            let v=list(&db,Some(p),None,8)?;ensure!(v.len()==1,"expected 1 history row for {p}");Ok(v[0].id.clone())
        };
        let lr=one("locked_read.bin")?;
        let ld=one("locked_reader.bin")?;
        let cs=one("changed_same.bin")?;
        let cz=one("changed_size.bin")?;
        let nb=one("neighbor.bin")?;
        let rec=list(&db,Some("reclaimable.bin"),None,8)?;
        ensure!(rec.len()==2,"expected 2 history rows for reclaimable.bin");
        let (r_v1,r_v2)=if rec[0].entry.size==10{(rec[0].id.clone(),rec[1].id.clone())}else{(rec[1].id.clone(),rec[0].id.clone())};
        for (id,ts) in [(&lr,10i64),(&ld,11),(&cs,20),(&cz,21),(&r_v1,30),(&r_v2,40),(&nb,41)]{
            db.db.execute("UPDATE main.history SET created=?1 WHERE id=?2",params![ts,id])?;
        }
        let u=usage(&s.w,&db)?;
        ensure!(u.live_bytes==109&&u.history_bytes==85&&u.staging_bytes==0&&u.unmanaged_bytes==85,
            "initial usage mismatch: live={} hist={} stage={} unmgd={}",u.live_bytes,u.history_bytes,u.staging_bytes,u.unmanaged_bytes);
        check_sqlite_integrity(&db.db)?;
        (lr,ld,cs,cz,r_v1,r_v2,nb)
    };

    let p_locked_r=s.w.work.join(format!("retired-{id_locked_r}"));
    let p_locked_d=s.w.work.join(format!("retired-{id_locked_d}"));
    let p_chg_same=s.w.work.join(format!("retired-{id_chg_same}"));
    let p_chg_size=s.w.work.join(format!("retired-{id_chg_size}"));
    let p_reclaim_v1=s.w.work.join(format!("retired-{id_reclaim_v1}"));
    let p_reclaim_v2_nb=s.w.work.join(format!("retired-{id_reclaim_v2_nb}"));
    let p_neighbor_v1=s.w.work.join(format!("retired-{id_neighbor_v1}"));

    fs::write(&p_chg_same,b"chg-MUTATED")?;
    fs::write(&p_chg_size,b"chg-MUTATED-18BYTE")?;

    let k_locked_r=file_key(&p_locked_r,&fs::symlink_metadata(&p_locked_r)?);
    let k_locked_d=file_key(&p_locked_d,&fs::symlink_metadata(&p_locked_d)?);
    let k_chg_same=file_key(&p_chg_same,&fs::symlink_metadata(&p_chg_same)?);
    let k_chg_size=file_key(&p_chg_size,&fs::symlink_metadata(&p_chg_size)?);
    let k_reclaim_v2_nb=file_key(&p_reclaim_v2_nb,&fs::symlink_metadata(&p_reclaim_v2_nb)?);
    let k_neighbor_v1=file_key(&p_neighbor_v1,&fs::symlink_metadata(&p_neighbor_v1)?);

    let held_read=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(&p_locked_r)?;
    let mut held_reader=File::open(&p_locked_d)?;

    let policy_75=Policy{history_days:36500,history_bytes:75,..Default::default()};
    {
        let db=s.db.lock().unwrap();
        ensure!(prune_history(&s.w,&db,&policy_75)?==1,"expected exact 1 normal reclaimable archive pruned");
    }

    let verify_six_state=|srv:&Server|->Result<()>{
        for (name,bytes) in live_expected{
            let p=root.join(name);
            ensure!(fs::read(&p)?==bytes&&file_key(&p,&fs::symlink_metadata(&p)?)==live_keys[name],"live original changed for {name}");
        }
        ensure!(fs::symlink_metadata(&p_reclaim_v1).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"reclaimable archive still on disk");
        for (p,bytes,k) in [
            (&p_locked_r,&b"locked-r-v1"[..],&k_locked_r),
            (&p_locked_d,&b"locked-d-v1"[..],&k_locked_d),
            (&p_chg_same,&b"chg-MUTATED"[..],&k_chg_same),
            (&p_chg_size,&b"chg-MUTATED-18BYTE"[..],&k_chg_size),
            (&p_reclaim_v2_nb,&b"reclaim-mid-v2!"[..],&k_reclaim_v2_nb),
            (&p_neighbor_v1,&b"neighbor-hist-v1"[..],&k_neighbor_v1),
        ]{
            ensure!(fs::read(p)?==bytes&&file_key(p,&fs::symlink_metadata(p)?)==*k,"retained archive bytes or file_key changed");
        }
        let db=srv.db.lock().unwrap();
        let u=usage(&srv.w,&db)?;
        ensure!(u.live_bytes==109&&u.history_bytes==75&&u.staging_bytes==0&&u.unmanaged_bytes==85,"quota accounting mismatch after 6-archive prune");
        let rows=list(&db,None,None,32)?;
        let actual_ids:Vec<String>=rows.iter().map(|v|v.id.clone()).collect();
        let expected_ids=vec![
            id_neighbor_v1.clone(),
            id_reclaim_v2_nb.clone(),
            id_chg_size.clone(),
            id_chg_same.clone(),
            id_locked_d.clone(),
            id_locked_r.clone(),
        ];
        ensure!(actual_ids==expected_ids,"indexed history rows mismatch after 6-archive prune");
        ensure!(version(&db,&id_reclaim_v1).is_err(),"pruned history row still present in index");
        for (name,bytes) in live_expected{
            let e=db.entry(name)?;
            ensure!(e.exists()&&e.size==bytes.len() as u64&&e.hash==digest(bytes),"indexed live entry mismatch for {name}");
        }
        check_sqlite_integrity(&db.db)?;
        Ok(())
    };
    verify_six_state(&s)?;
    held_reader.seek(SeekFrom::Start(0))?;
    let mut reader_buf=Vec::new();held_reader.read_to_end(&mut reader_buf)?;
    ensure!(reader_buf==b"locked-d-v1","active reader handle lost bytes during prune");

    // Restart 1 while locks remain held
    drop(app);drop(s);
    let s=Server::open_with_policy(&root,&state,TOK.into(),policy_75.clone())?;
    let app=s.router();
    verify_six_state(&s)?;
    let (us,ub)=req(&app,Method::GET,"/v1/usage",vec![]).await;
    ensure!(us==StatusCode::OK,"usage endpoint failed after restart 1");
    let http_usage:Usage=serde_json::from_slice(&ub)?;
    ensure!(http_usage.live_bytes==109&&http_usage.history_bytes==75&&http_usage.staging_bytes==0&&http_usage.unmanaged_bytes==85,"HTTP usage mismatch after restart 1");
    for (id,expected) in [(&id_reclaim_v2_nb,&b"reclaim-mid-v2!"[..]),(&id_neighbor_v1,&b"neighbor-hist-v1"[..])]{
        let (st,b)=req(&app,Method::GET,&format!("/v1/history/file?id={id}"),vec![]).await;
        ensure!(st==StatusCode::OK&&b==expected,"neighbor history download failed after restart 1");
    }
    for bad_id in [&id_chg_same,&id_chg_size,&id_reclaim_v1]{
        let (st,_)=req(&app,Method::GET,&format!("/v1/history/file?id={bad_id}"),vec![]).await;
        ensure!(!st.is_success(),"corrupted or pruned history unexpectedly served");
    }

    // Release both held handles and perform Restart 2 with tighter budget 53 (= 75 - 11 - 11)
    drop(held_read);drop(held_reader);
    drop(app);drop(s);
    let policy_53=Policy{history_days:36500,history_bytes:53,..Default::default()};
    let s=Server::open_with_policy(&root,&state,TOK.into(),policy_53.clone())?;
    let app=s.router();
    ensure!(fs::symlink_metadata(&p_locked_r).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"unlocked archive r remained after restart 2");
    ensure!(fs::symlink_metadata(&p_locked_d).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"unlocked archive d remained after restart 2");
    for (p,bytes,k) in [
        (&p_chg_same,&b"chg-MUTATED"[..],&k_chg_same),
        (&p_chg_size,&b"chg-MUTATED-18BYTE"[..],&k_chg_size),
        (&p_reclaim_v2_nb,&b"reclaim-mid-v2!"[..],&k_reclaim_v2_nb),
        (&p_neighbor_v1,&b"neighbor-hist-v1"[..],&k_neighbor_v1),
    ]{
        ensure!(fs::read(p)?==bytes&&file_key(p,&fs::symlink_metadata(p)?)==*k,"retained archive altered after restart 2");
    }
    {
        let db=s.db.lock().unwrap();
        let u=usage(&s.w,&db)?;
        ensure!(u.live_bytes==109&&u.history_bytes==53&&u.staging_bytes==0&&u.unmanaged_bytes==85,"quota mismatch after restart 2");
        let rows=list(&db,None,None,32)?;
        let ids:Vec<String>=rows.iter().map(|v|v.id.clone()).collect();
        ensure!(ids==vec![id_neighbor_v1.clone(),id_reclaim_v2_nb.clone(),id_chg_size.clone(),id_chg_same.clone()],"index rows mismatch after restart 2");
        ensure!(prune_history(&s.w,&db,&policy_53)?==0,"settled budget pruned again after restart 2");
        check_sqlite_integrity(&db.db)?;
    }

    // Verify retained neighbor history executes end-to-end restore after pruning & restarts
    let (epoch,basis)={let db=s.db.lock().unwrap();(db.epoch()?,db.entry("neighbor.bin")?.revision)};
    let restore_body=serde_json::json!({
        "id": id_neighbor_v1,
        "operation": digest(b"e1-post-restart-restore-neighbor"),
        "epoch": epoch,
        "basis": basis,
        "path": "neighbor.bin"
    });
    let (rs,_)=req(&app,Method::POST,"/v1/history/restore",serde_json::to_vec(&restore_body)?).await;
    ensure!(rs==StatusCode::OK,"post-restart neighbor history restore failed");
    ensure!(fs::read(root.join("neighbor.bin"))?==b"neighbor-hist-v1","restored neighbor bytes mismatch");
    {
        let db=s.db.lock().unwrap();
        check_sqlite_integrity(&db.db)?;
    }

    drop(app);drop(s);t.disable_cleanup(false);Ok(())
}
