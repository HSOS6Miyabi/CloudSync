use cloudsync_base::model::*;
use anyhow::{ensure,Context,Result};
use rusqlite::{params,Connection,OptionalExtension,Transaction};
use serde::{Deserialize,Serialize};
use std::{collections::{BTreeMap,BTreeSet},path::Path};

pub const RETENTION:u64=65536;
const ADMISSION_COLLISION_SQL:&str="SELECT EXISTS(SELECT 1 FROM entries WHERE cloudsync_fold(path)=?1 AND path<>?2)";
const PARTIAL_COLLISION_SQL:&str="SELECT EXISTS(SELECT 1 FROM entries e
    WHERE cloudsync_fold(e.path)=?1 AND e.path<>?2
    AND NOT EXISTS(SELECT 1 FROM scan_remove r WHERE r.path=e.path AND NOT EXISTS(SELECT 1 FROM scan_stage v WHERE v.path=e.path)))";
const PARTIAL_MOVE_SQL:&str="SELECT json_extract(o.entry,'$.object_id') FROM entries o
    WHERE json_extract(o.entry,'$.file_key')=?1
    AND EXISTS(SELECT 1 FROM scan_remove r WHERE r.path=o.path)
    AND NOT EXISTS(SELECT 1 FROM scan_stage v WHERE v.path=o.path)
    AND (SELECT count(*) FROM (SELECT 1 FROM entries x WHERE json_extract(x.entry,'$.file_key')=?1 LIMIT 2))=1
    AND (SELECT count(*) FROM (SELECT 1 FROM scan_stage x WHERE x.file_key=?1 LIMIT 2))=1 LIMIT 1";
const FULL_MOVE_SQL:&str="SELECT json_extract(o.entry,'$.object_id') FROM entries o
    WHERE json_extract(o.entry,'$.file_key')=?1
    AND NOT EXISTS(SELECT 1 FROM scan_stage v WHERE v.path=o.path)
    AND (SELECT count(*) FROM (SELECT 1 FROM entries x WHERE json_extract(x.entry,'$.file_key')=?1 LIMIT 2))=1
    AND (SELECT count(*) FROM (SELECT 1 FROM scan_stage x WHERE x.file_key=?1 LIMIT 2))=1 LIMIT 1";

#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Change{pub seq:u64,pub path:String,pub entry:Entry}
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Snapshot{pub epoch:String,pub seq:u64,pub entries:Entries}
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct SnapshotPage{pub epoch:String,pub seq:u64,pub entries:Entries,pub next:Option<String>}
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Page{
    pub epoch:String,pub seq:u64,pub floor:u64,pub reset:bool,pub changes:Vec<Change>,
    #[serde(default)]pub anchor:Option<String>,
    #[serde(default)]pub checkpoint:Option<String>,
    #[serde(default)]pub head_checkpoint:Option<String>,
}
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Ranges{
    pub epoch:String,pub seq:u64,pub groups:BTreeMap<u8,String>,
    #[serde(default)]pub checkpoint:Option<String>,
}
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Mutation{pub id:String,pub path:String,pub epoch:String,pub basis:u64,pub entry:Entry}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pending{pub apply:Apply,pub mutation:Option<Mutation>}

/// Original history restore request. Keep None distinct from an explicitly
/// chosen path, even when both resolve to the same destination.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
#[doc(hidden)] pub struct RestoreQuery{pub id:String,pub operation:String,pub epoch:String,pub basis:u64,pub path:Option<String>}
impl RestoreQuery{
    #[doc(hidden)] pub fn validate(&self,epoch:&str)->Result<()>{
        ensure!(self.epoch==epoch&&valid_hash(&self.operation)&&self.id.len()==32&&
            self.id.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())&&
            self.path.as_deref().is_none_or(valid_path),"invalid restore request");
        Ok(())
    }
    fn verify_mutation(&self,m:&Mutation)->Result<()>{
        ensure!(m.id==self.operation&&m.epoch==self.epoch&&m.basis==self.basis&&valid_path(&m.path)&&
            self.path.as_deref().is_none_or(|p|p==m.path)&&m.entry.kind=="file"&&m.entry.valid(),
            "restore receipt binding is inconsistent");
        Ok(())
    }
    fn verify_pending<'a>(&self,p:&'a Pending)->Result<&'a Mutation>{
        let m=p.mutation.as_ref().context("restore pending mutation missing")?;
        self.verify_mutation(m)?;
        ensure!(p.apply.path==m.path&&p.apply.old.revision==m.basis&&p.apply.new==m.entry,
            "restore pending state does not match its mutation");
        Ok(m)
    }
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct RestorePendingV1{request:RestoreQuery,pending:Pending}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct TaggedRestorePending{restore_pending_v1:RestorePendingV1}
#[cfg(any(windows,target_os="linux",target_os="macos"))]
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerCreatePendingV2{intent:crate::server::server_single_stage::NewCreateIntent,pending:Pending}
#[cfg(any(windows,target_os="linux",target_os="macos"))]
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct TaggedServerCreatePending{server_create_single_stage_v2:ServerCreatePendingV2}
#[cfg(windows)]
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerReplacementPendingV3{intent:cloudsync_base::native_replacement::NativeReplacementIntent,pending:Pending}
#[cfg(windows)]
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct TaggedServerReplacementPending{server_replacement_single_stage_v3:ServerReplacementPendingV3}
#[cfg(windows)]
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreReplacementPendingV2{request:RestoreQuery,intent:cloudsync_base::native_replacement::NativeReplacementIntent,pending:Pending}
#[cfg(windows)]
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct TaggedRestoreReplacementPending{restore_replacement_v2:RestoreReplacementPendingV2}
#[derive(Deserialize)]
#[serde(untagged)]
enum PendingRecord{
    #[cfg(any(windows,target_os="linux",target_os="macos"))]
    ServerCreate(TaggedServerCreatePending),
    #[cfg(windows)]
    ServerReplacement(TaggedServerReplacementPending),
    #[cfg(windows)]
    RestoreReplacement(TaggedRestoreReplacementPending),
    Restore(TaggedRestorePending),Ordinary(Pending)
}
#[cfg(any(windows,target_os="linux",target_os="macos"))]
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerCreateReceiptV2{intent:crate::server::server_single_stage::NewCreateIntent,mutation:Mutation}
#[cfg(any(windows,target_os="linux",target_os="macos"))]
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct TaggedServerCreateReceipt{server_create_single_stage_v2:ServerCreateReceiptV2}
#[cfg(windows)]
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerReplacementReceiptV3{intent:cloudsync_base::native_replacement::NativeReplacementIntent,mutation:Mutation}
#[cfg(windows)]
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct TaggedServerReplacementReceipt{server_replacement_single_stage_v3:ServerReplacementReceiptV3}
#[cfg(windows)]
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreReplacementReceiptV2{request:RestoreQuery,intent:cloudsync_base::native_replacement::NativeReplacementIntent,mutation:Mutation}
#[cfg(windows)]
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct TaggedRestoreReplacementReceipt{restore_receipt_v2:RestoreReplacementReceiptV2}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreReceiptV1{request:RestoreQuery,mutation:Mutation}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct TaggedRestoreReceipt{restore_receipt_v1:RestoreReceiptV1}
#[derive(Clone,Debug,Default,Serialize,Deserialize)]
pub struct ClientState{pub epoch:String,pub seq:u64,pub base:Entries,pub remote:Entries,pub observed:Entries}
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Activity{
    pub path:String,
    pub action:String,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub kind:Option<String>,
    pub size:u64,
    pub time:u64,
}
pub struct Index{pub db:Connection}
#[derive(Debug)]
#[doc(hidden)] pub struct SharedIndexUnavailable;
impl std::fmt::Display for SharedIndexUnavailable{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        f.write_str("SHARED_INDEX_UNAVAILABLE: workspace owner snapshot unavailable or recovery pending")
    }
}
impl std::error::Error for SharedIndexUnavailable{}
#[derive(Debug)]
#[doc(hidden)] pub struct SharedOwnerPending;
impl std::fmt::Display for SharedOwnerPending{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        f.write_str("workspace owner recovery pending")
    }
}
impl std::error::Error for SharedOwnerPending{}
#[cfg(all(windows,test))]
std::thread_local! {
    static TEST_ORDINARY_PUBLISH_PRECOMMIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
fn json<T:Serialize>(x:&T)->Result<String>{Ok(serde_json::to_string(x)?)}
fn meta(c:&Connection,k:&str)->Result<Option<String>>{Ok(c.prepare_cached("SELECT value FROM meta WHERE key=?1")?.query_row([k],|r|r.get(0)).optional()?)}
fn set(c:&Connection,k:&str,v:&str)->Result<()>{c.prepare_cached("INSERT INTO meta VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value")?.execute(params![k,v])?;Ok(())}
fn number(c:&Connection,k:&str)->Result<u64>{Ok(meta(c,k)?.unwrap_or_default().parse().unwrap_or_default())}
fn get_entry(c:&Connection,p:&str)->Result<Entry>{
    let v:Option<String>=c.prepare_cached("SELECT entry FROM entries WHERE path=?1")?.query_row([p],|r|r.get(0)).optional()?;
    Ok(v.map(|x|serde_json::from_str(&x)).transpose()?.unwrap_or_default())
}
const HELD_FILES:&str="server_held_files";
/// See `Workspace::begin_scan`.
const LAST_SCAN:&str="last_scan";
pub(crate) fn last_scan(c:&Connection)->Result<Option<u64>>{
    meta(c,LAST_SCAN)?.map(|v|v.parse::<u64>().context("invalid stored scan-time evidence")).transpose()
}
const SCAN_UNPROVEN:&str="scan_unproven";
pub(crate) fn scan_unproven(c:&Connection)->Result<BTreeSet<String>>{
    Ok(meta(c,SCAN_UNPROVEN)?.map(|v|serde_json::from_str(&v)).transpose()?.unwrap_or_default())
}
pub(crate) fn set_scan_unproven(c:&Connection,names:&BTreeSet<String>)->Result<()>{set(c,SCAN_UNPROVEN,&json(names)?)}
pub(crate) fn store_scan(c:&Connection,w:&Workspace)->Result<Option<u64>>{
    let started=w.finished_scan();
    if let Some(started)=started{set(c,LAST_SCAN,&started.to_string())?;}
    Ok(started)
}
fn held_files(c:&Connection)->Result<BTreeSet<String>>{
    let raw:Option<String>=c.query_row("SELECT value FROM meta WHERE key=?1",[HELD_FILES],|r|r.get(0)).optional()?;
    Ok(raw.map(|v|serde_json::from_str(&v)).transpose()?.unwrap_or_default())
}
/// A file with a foreign hard link is on hold: not published, and never taken
/// for deleted. Stage again what the index knows about it, under its own name
/// or the name it was moved from. Returns every name to look at again.
fn keep_held(c:&Connection,w:&Workspace,held:&BTreeSet<String>,visit:&mut dyn FnMut(String,Entry,Option<Manifest>)->Result<()>)->Result<BTreeSet<String>>{
    if held.is_empty(){return Ok(BTreeSet::new());}
    c.execute_batch("CREATE INDEX IF NOT EXISTS entries_file_key ON entries(json_extract(entry,'$.file_key'));")?;
    let rows=|sql:&str,args:&[&str]|->Result<Vec<(String,Entry)>>{
        let mut q=c.prepare_cached(sql)?;
        let rows=q.query_map(rusqlite::params_from_iter(args),|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))?;
        rows.map(|r|{let(p,e)=r?;Ok((p,serde_json::from_str(&e)?))}).collect()
    };
    let gone=|p:&str|->Result<bool>{Ok(matches!(std::fs::symlink_metadata(w.path(p)?),
        Err(e) if matches!(e.kind(),std::io::ErrorKind::NotFound|std::io::ErrorKind::NotADirectory)))};
    let mut keep=Entries::new();let mut again=held.clone();
    for p in held{
        let old=get_entry(c,p)?;
        if old.exists(){
            if old.kind=="dir"{keep.extend(rows("SELECT path,entry FROM entries WHERE path>?1||'/' AND path<?1||'0'",&[p])?);}
            keep.insert(p.clone(),old);continue;
        }
        let path=w.path(p)?;let key=file_key(&path,&std::fs::symlink_metadata(&path)?);
        if key.is_empty(){continue;}
        for (q,e) in rows("SELECT path,entry FROM entries WHERE json_extract(entry,'$.file_key')=?1",&[&key])?{
            if q.to_lowercase()!=p.to_lowercase()&&!gone(&q)?{continue;}
            // The folders above a kept name stay as well.
            for (i,_) in q.match_indices('/'){
                let parent=get_entry(c,&q[..i])?;
                if parent.exists(){again.insert(q[..i].into());keep.insert(q[..i].into(),parent);}
            }
            again.insert(q.clone());keep.insert(q,e);
        }
    }
    for (p,e) in keep{
        let seen:bool=c.prepare_cached("SELECT EXISTS(SELECT 1 FROM temp.scan_stage WHERE folded=?1)")?.query_row([p.to_lowercase()],|r|r.get(0))?;
        if !seen{visit(p,e,None)?;}
    }
    Ok(again)
}
fn save_held(c:&Connection,held:&BTreeSet<String>)->Result<()>{
    let before=held_files(c)?;
    if *held==before{return Ok(());}
    for p in held.difference(&before){eprintln!("FILE ON HOLD {p}: {}",cloudsync_base::upload_source::UploadSourceError::Linked);}
    for p in before.difference(held){eprintln!("FILE NO LONGER ON HOLD {p}");}
    c.execute("INSERT INTO meta VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",params![HELD_FILES,json(held)?])?;Ok(())
}
fn entries(c:&Connection)->Result<Entries>{
    let mut stmt=c.prepare("SELECT path, entry FROM entries ORDER BY path")?;
    let mut rows=stmt.query([])?;let mut out=Entries::new();
    while let Some(r)=rows.next()?{let p:String=r.get(0)?;let s:String=r.get(1)?;out.insert(p,serde_json::from_str(&s)?);}
    Ok(out)
}
fn checkpoint(c:&Connection,seq:u64)->Result<Option<String>>{
    if seq>i64::MAX as u64{return Ok(None);}
    Ok(c.prepare_cached("SELECT hash FROM history_checkpoints WHERE seq=?1")?.query_row([seq as i64],|r|r.get(0)).optional()?)
}
fn init_checkpoints(db:&Connection)->Result<()>{
    db.execute_batch("CREATE TABLE IF NOT EXISTS history_checkpoints(seq INTEGER PRIMARY KEY,hash TEXT NOT NULL);")?;
    let t=db.unchecked_transaction()?;
    let seq=number(&t,"seq")?;
    if meta(&t,"history_checkpoint_version")?.is_none(){
        ensure!(seq<=i64::MAX as u64,"invalid history sequence");
        t.execute("INSERT INTO history_checkpoints VALUES(?1,?2)",params![seq as i64,digest(new_id().as_bytes())])?;
        set(&t,"history_checkpoint_version","1")?;
    }
    ensure!(checkpoint(&t,seq)?.is_some_and(|hash|valid_hash(&hash)),"missing current history checkpoint");
    t.commit()?;Ok(())
}
fn append_checkpoint(t:&Transaction,n:u64,p:&str,entry:&Entry)->Result<()>{
    let previous=checkpoint(t,n-1)?.context("missing previous history checkpoint")?;
    let mut hash=blake3::Hasher::new_derive_key("CloudSync history checkpoint v1");
    hash.update(previous.as_bytes());hash.update(&n.to_le_bytes());
    hash.update(&(p.len() as u64).to_le_bytes());hash.update(p.as_bytes());
    serde_json::to_writer(&mut hash,&entry.wire())?;
    t.prepare_cached("INSERT INTO history_checkpoints VALUES(?1,?2)")?.execute(params![n as i64,hash.finalize().to_hex().to_string()])?;
    Ok(())
}
fn update(t:&Transaction,p:&str,mut e:Entry)->Result<Entry>{
    let old=get_entry(t,p)?;
    if e.exists(){
        if old.kind==e.kind&&!old.object_id.is_empty(){e.object_id=old.object_id.clone();}
        if e.object_id.is_empty(){e.object_id=new_id();}
    }
    if old.same(&e)&&old.object_id==e.object_id{
        e.revision=old.revision;
        if e.exists()&&e!=old{t.prepare_cached("UPDATE entries SET entry=?1 WHERE path=?2")?.execute(params![json(&e)?,p])?;}
        return Ok(e);
    }
    let n=number(t,"seq")?.checked_add(1).filter(|n|*n<=i64::MAX as u64).context("history sequence overflow")?;e.revision=n;
    if e.exists(){t.prepare_cached("INSERT INTO entries(path, entry, bucket) VALUES (?1,?2,?3) ON CONFLICT(path) DO UPDATE SET entry=excluded.entry")?.execute(params![p,json(&e)?,prefix(p) as i64])?;}
    else{t.prepare_cached("DELETE FROM entries WHERE path=?1")?.execute([p])?;}
    crate::catalog::set_path(t,p,&e)?;
    crate::sketch::set(t,p,&e)?;
    t.prepare_cached("INSERT INTO changes VALUES (?1,?2,?3)")?.execute(params![n as i64,p,json(&e.wire())?])?;
    append_checkpoint(t,n,p,&e)?;
    set(t,"seq",&n.to_string())?;

    t.prepare_cached("INSERT OR IGNORE INTO dirty_groups VALUES (?1)")?.execute([prefix(p) as i64])?;
    Ok(e)
}
fn prune_changes(t:&Transaction)->Result<()>{
    let n=number(t,"seq")?;
    let floor=n.saturating_sub(RETENTION).max(number(t,"floor")?);
    if floor>0{t.execute("DELETE FROM changes WHERE seq<=?1",[floor as i64])?;set(t,"floor",&floor.to_string())?;}
    Ok(())
}
// The range digest is wire compatibility, not an implementation detail.
// Both dirty-bucket persistence and read-only shared-owner snapshots must
// hash the same byte stream. Keep the path length in UTF-8 bytes, little
// endian, and retain wire revisions/object IDs while excluding local mtime
// and file_key. The client counterpart is clientdb::digest_rows.
fn hash_range_entry(h:&mut blake3::Hasher,path:&str,entry:&Entry)->Result<()> {
    let mut entry=entry.wire();
    entry.modified=0;
    h.update(&(path.len() as u64).to_le_bytes());
    h.update(path.as_bytes());
    serde_json::to_writer(h,&entry)?;
    Ok(())
}
fn flush_groups(t:&Transaction)->Result<()>{
    let groups:Vec<i64>={let mut s=t.prepare_cached("SELECT bucket FROM dirty_groups")?;let v=s.query_map([],|r|r.get(0))?.collect::<rusqlite::Result<_>>()?;v};
    if groups.is_empty(){return Ok(());}
    let mut sel=t.prepare_cached("SELECT path,entry FROM entries WHERE bucket=?1 ORDER BY path")?;
    let mut put=t.prepare_cached("INSERT INTO groups VALUES (?1,?2) ON CONFLICT(bucket) DO UPDATE SET hash=excluded.hash")?;
    let mut del=t.prepare_cached("DELETE FROM groups WHERE bucket=?1")?;
    for g in groups{
        let mut rows=sel.query([g])?;let mut h=blake3::Hasher::new();let mut any=false;
        while let Some(r)=rows.next()?{
            let p:String=r.get(0)?;let x:String=r.get(1)?;let e:Entry=serde_json::from_str(&x)?;
            hash_range_entry(&mut h,&p,&e)?;any=true;
        }
        if any{put.execute(params![g,h.finalize().to_hex().to_string()])?;}
        else {del.execute([g])?;}
    }
    t.prepare_cached("DELETE FROM dirty_groups")?.execute([])?;Ok(())
}
impl Index{
    pub fn open(path:&Path,root:&Path)->Result<Self>{
        let state_dir=path.parent().unwrap_or_else(||Path::new("."));
        let recovered=cloudsync_base::db_recovery::open_or_recover_sqlite(
            path,
            state_dir,
            "index",
            true,
            ||cloudsync_base::db_recovery::staged_work_safety(&root.join(WORK),state_dir),
        )?;
        Self::initialize(recovered.conn,root,false)
    }
    #[doc(hidden)] pub fn memory_observation(root:&Path)->Result<Self>{
        Self::initialize(Connection::open_in_memory()?,root,true)
    }
    fn initialize(db:Connection,root:&Path,memory:bool)->Result<Self>{
        db.busy_timeout(std::time::Duration::from_secs(10))?;
        db.set_prepared_statement_cache_capacity(128);
        // This is a read before any normal bootstrap DDL, not a database-file age or size guess.
        let initially_empty_schema:bool=db.query_row("SELECT NOT EXISTS(SELECT 1 FROM main.sqlite_schema)",[],|r|r.get(0))?;
        crate::clientdb::register(&db)?;
        crate::range_tree::register(&db)?;
        db.execute_batch(if memory{"PRAGMA temp_store=MEMORY;"}else{"PRAGMA trusted_schema=OFF; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA temp_store=FILE;"})?;
        // A million-file client must stay within 256 MiB (tests/client_scale.rs).
        // Temporary tables therefore spill to disk, and the file is not mapped:
        // mapped pages count as resident memory.
        db.execute_batch(" PRAGMA cache_size=-32768; PRAGMA temp.cache_size=-8192; CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);CREATE TABLE IF NOT EXISTS entries(path TEXT PRIMARY KEY,entry TEXT NOT NULL,bucket INTEGER NOT NULL);CREATE INDEX IF NOT EXISTS bucket_index ON entries(bucket,path);CREATE TABLE IF NOT EXISTS changes(seq INTEGER PRIMARY KEY,path TEXT,entry TEXT);CREATE TABLE IF NOT EXISTS receipts(id TEXT PRIMARY KEY,mutation TEXT NOT NULL,entry TEXT NOT NULL);CREATE TABLE IF NOT EXISTS groups(bucket INTEGER PRIMARY KEY,hash TEXT);CREATE TABLE IF NOT EXISTS dirty_groups(bucket INTEGER PRIMARY KEY);CREATE TABLE IF NOT EXISTS client_entries(scope INTEGER NOT NULL,path TEXT NOT NULL,entry TEXT NOT NULL,PRIMARY KEY(scope,path)) WITHOUT ROWID;CREATE TABLE IF NOT EXISTS activity(id INTEGER PRIMARY KEY,entry TEXT NOT NULL);CREATE TABLE IF NOT EXISTS client_operations(path TEXT PRIMARY KEY,fingerprint TEXT NOT NULL,mutation TEXT NOT NULL);CREATE TABLE IF NOT EXISTS move_receipts(id TEXT PRIMARY KEY,request TEXT NOT NULL,receipt TEXT NOT NULL);")?;
        let name=root.to_string_lossy();
        let metadata=std::fs::metadata(root).context("read workspace root identity")?;
        ensure!(metadata.is_dir(),"workspace root is not a directory");
        let identity=file_key(root,&metadata);
        #[cfg(any(unix,windows))]
        ensure!(!identity.is_empty(),"cannot determine workspace root identity");
        let binding=db.unchecked_transaction()?;
        if let Some(old)=meta(&binding,"root")?{ensure!(old==name,"state belongs to another root");}
        else{set(&binding,"root",&name)?;}
        if !identity.is_empty(){
            if let Some(old)=meta(&binding,"root_identity")?{
                ensure!(old==identity,"workspace root identity changed; reconnect the original filesystem before synchronization");
            }else{set(&binding,"root_identity",&identity)?;}
        }
        binding.commit()?;
        if meta(&db,"epoch")?.is_none(){set(&db,"epoch",&new_id())?;}
        init_checkpoints(&db)?;
        let result=Self{db};
        if let Some(raw)=meta(&result.db,"client")?{let old:ClientState=serde_json::from_str(&raw)?;result.save_remote(&Entries::new(),&old.remote,&old.epoch,old.seq)?;result.save_observed(&Entries::new(),&old.observed)?;for(p,e)in old.base{result.save_base(&p,&e)?;}result.db.execute("DELETE FROM meta WHERE key='client'",[])?;}
        crate::catalog::init(&result.db)?;
        crate::sketch::init(&result.db)?;
        crate::storage::init_with_fresh_history(&result.db,initially_empty_schema)?;
        crate::clientdb::init(&result.db)?;
        crate::range_tree::init(&result.db)?;
        result.db.execute_batch("CREATE INDEX IF NOT EXISTS entries_object_id ON entries(json_extract(entry,'$.object_id'));
            CREATE INDEX IF NOT EXISTS entries_file_key ON entries(json_extract(entry,'$.file_key'));
            CREATE INDEX IF NOT EXISTS entries_folded_path ON entries(cloudsync_fold(path));")?;
        Ok(result)
    }
    /// Existing owner database only. Live WAL is read through SQLite, not
    /// immutable mode (which would ignore a current owner's uncheckpointed data).
    /// No CREATE, schema migration, bootstrap, recovery, observation or pruning.
    #[doc(hidden)] pub fn open_shared_readonly(path:&Path,w:&Workspace)->Result<Self>{
        (||->Result<Self>{
            w.verify()?;let before=std::fs::symlink_metadata(path)?;
            ensure!(before.is_file()&&!before.file_type().is_symlink(),"shared index is not an existing ordinary file");
            #[cfg(windows)]{
                use std::os::windows::fs::MetadataExt;
                let attrs=before.file_attributes();
                ensure!(attrs&(0x1000|0x40000|0x400000)==0,"shared index requires resident ordinary file");
                ensure!(attrs&0x400==0||(crate::cloud::path_is_work_or_child(path)&&crate::cloud::is_local_excluded_path(path)),"shared index requires resident ordinary file");
            }
            let identity=file_key(path,&before);
            ensure!(!identity.is_empty(),"shared index physical identity unavailable");
            let db=Connection::open_with_flags(path,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY|rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
            db.busy_timeout(std::time::Duration::from_secs(3))?;
            db.set_prepared_statement_cache_capacity(128);
            crate::clientdb::register(&db)?;crate::range_tree::register(&db)?;
            db.execute_batch("PRAGMA query_only=ON;")?;
            let out=Self{db};
            {
                let tx=out.db.unchecked_transaction()?;
                out.require_shared_binding(w)?;
                tx.rollback()?;
            }
            let after=std::fs::symlink_metadata(path)?;
            ensure!(after.is_file()&&!after.file_type().is_symlink()&&file_key(path,&after)==identity,
                "shared index physical identity changed on open");
            Ok(out)
        })().context(SharedIndexUnavailable)
    }
    /// Explicit Direct route status only. On Windows, a real existing WAL
    /// pair is read under short native metadata-name leases. A checkpointed
    /// index is inspected immutable only after denying write/delete access to
    /// the actual main file; no SQLite sidecar creation or recovery.
    #[cfg(windows)]
    #[doc(hidden)] pub fn inspect_direct_status_noncreating<T>(w:&Workspace,read:impl FnOnce(&Self)->Result<T>)->Result<T>{
        use std::{fs::{self,File,OpenOptions},os::windows::fs::OpenOptionsExt,path::PathBuf};
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_OPEN_NO_RECALL};
        use cloudsync_base::managed_local_security as security;
        let parent=ordinary_directory_lease(&w.state)?;
        let parent_id=ordinary_directory_full_identity_handle(&parent)?;
        w.verify()?;
        let main=w.state.join("direct.db");
        let side=|suffix:&str|->PathBuf{let mut name=main.as_os_str().to_os_string();name.push(suffix);PathBuf::from(name)};
        let wal=side("-wal");let shm=side("-shm");let rollback=side("-journal");
        let present=|p:&Path|->Result<bool>{match fs::symlink_metadata(p){Ok(_)=>Ok(true),Err(e)if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),Err(e)=>Err(e.into())}};
        ensure!(!present(&rollback)?,"Direct status rollback journal present; HOLD");
        let (have_wal,have_shm)=(present(&wal)?,present(&shm)?);
        ensure!(have_wal==have_shm,"Direct status incomplete WAL pair; HOLD");
        let lease=|p:&Path,allow_write:bool|->Result<(File,String)>{
            // Actual read access participates in Windows sharing. Attributes
            // alone do not establish a no-delete/no-write name fence.
            let f=OpenOptions::new().read(true).share_mode(if allow_write{FILE_SHARE_READ|FILE_SHARE_WRITE}else{FILE_SHARE_READ})
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(p)?;
            let id=security::full_file_identity_handle(&f)?;
            security::locked_path_matches(&f,p)?;
            Ok((f,id))
        };
        let (main_held,main_id)=lease(&main,have_wal)?;
        let check_parent=||->Result<()>{
            w.verify()?;
            security::locked_path_matches(&parent,&w.state)?;
            ensure!(ordinary_directory_full_identity_handle(&parent)?==parent_id&&ordinary_directory_full_identity(&w.state)?==parent_id
                &&security::full_file_identity_handle(&main_held)?==main_id,"Direct status main/parent identity changed");
            security::locked_path_matches(&main_held,&main)?;
            ensure!(!present(&rollback)?,"Direct status rollback journal appeared");
            Ok(())
        };
        let result=if have_wal{
            let (wal_held,wal_id)=lease(&wal,true)?;let (shm_held,shm_id)=lease(&shm,true)?;
            check_parent()?;
            let db=Self::open_shared_readonly(&main,w)?;
            ensure!(db.db.pragma_query_value(None,"journal_mode",|r|r.get::<_,String>(0))?.eq_ignore_ascii_case("wal"),
                "Direct status existing pair is not live WAL");
            let value=db.with_shared_snapshot(w,read)?;
            drop(db);
            check_parent()?;
            security::locked_path_matches(&wal_held,&wal)?;security::locked_path_matches(&shm_held,&shm)?;
            ensure!(security::full_file_identity_handle(&wal_held)?==wal_id&&security::full_file_identity_handle(&shm_held)?==shm_id,
                "Direct status live sidecar identity changed");
            value
        }else{
            check_parent()?;
            ensure!(!present(&wal)?&&!present(&shm)?,"Direct status checkpointed index became active");
            let uri=crate::direct_selection::immutable_uri(&main)?;
            let db=Connection::open_with_flags(Path::new(&uri),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY|
                rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX|rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW|rusqlite::OpenFlags::SQLITE_OPEN_URI)?;
            db.busy_timeout(std::time::Duration::from_millis(500))?;
            crate::clientdb::register(&db)?;crate::range_tree::register(&db)?;
            db.execute_batch("PRAGMA query_only=ON;")?;
            let db=Self{db};
            let value=db.with_shared_snapshot(w,read)?;
            drop(db);check_parent()?;
            ensure!(!present(&wal)?&&!present(&shm)?,"Direct status checkpointed index gained sidecar");
            value
        };
        Ok(result)
    }
    fn require_shared_binding(&self,w:&Workspace)->Result<()>{
        w.verify()?;
        ensure!(self.db.query_row("PRAGMA query_only",[],|r|r.get::<_,i64>(0))?==1,"shared index query-only guard lost");
        let identity=file_key(&w.root,&std::fs::metadata(&w.root)?);
        ensure!(!identity.is_empty()&&meta(&self.db,"root")?.as_deref()==w.root.to_str()
            &&meta(&self.db,"root_identity")?.as_deref()==Some(identity.as_str()),"shared index root binding changed");
        let epoch=self.epoch()?;ensure!(!epoch.is_empty()&&self.history_checkpoint(self.seq()?)?.is_some_and(|h|valid_hash(&h)),
            "shared index owner history unavailable");
        Ok(())
    }
    #[doc(hidden)] pub fn with_shared_snapshot<T>(&self,w:&Workspace,read:impl FnOnce(&Self)->Result<T>)->Result<T>{
        // A short SQLite read transaction pins all index queries in this
        // callback to the same committed WAL snapshot. It does not lock or
        // claim a cross-object filesystem snapshot.
        let tx=self.db.unchecked_transaction().context(SharedIndexUnavailable)?;
        (||->Result<()>{
            self.require_shared_binding(w)?;
            ensure!(self.db.query_row("SELECT count(*) FROM meta WHERE key IN ('pending','pending_move')",[],|r|r.get::<_,i64>(0))?==0,
                SharedOwnerPending);
            Ok(())
        })().context(SharedIndexUnavailable)?;
        let value=read(self);
        tx.rollback().context(SharedIndexUnavailable)?;
        value
    }
    #[doc(hidden)] pub fn shared_ranges_readonly(&self)->Result<Ranges>{
        // Preserve ordinary range hashes without flushing dirty_groups or
        // publishing derived tables on another owner's database.
        let mut query=self.db.prepare("SELECT bucket,path,entry FROM entries ORDER BY bucket,path")?;
        let mut rows=query.query([])?;let mut groups=BTreeMap::<u8,blake3::Hasher>::new();
        while let Some(row)=rows.next()?{
            let bucket:u8=row.get::<_,i64>(0)?.try_into()?;
            let path:String=row.get(1)?;let raw:String=row.get(2)?;
            let e:Entry=serde_json::from_str(&raw)?;
            let h=groups.entry(bucket).or_insert_with(blake3::Hasher::new);
            hash_range_entry(h,&path,&e)?;
        }
        let seq=self.seq()?;
        Ok(Ranges{epoch:self.epoch()?,seq,groups:groups.into_iter().map(|(k,h)|(k,h.finalize().to_hex().to_string())).collect(),
            checkpoint:self.history_checkpoint(seq)?})
    }
    pub fn epoch(&self)->Result<String>{meta(&self.db,"epoch")?.context("missing epoch")}
    pub fn seq(&self)->Result<u64>{number(&self.db,"seq")}
    pub fn history_checkpoint(&self,seq:u64)->Result<Option<String>>{checkpoint(&self.db,seq)}
    /// Begin a new server history after an administrator restores the workspace.
    /// The caller must hold the exclusive workspace and index locks.
    pub fn start_recovery_history(&mut self,w:&Workspace)->Result<String>{
        w.verify()?;
        let t=self.db.transaction()?;
        ensure!(meta(&t,"root")?.as_deref()==w.root.to_str(),"index belongs to another workspace");
        ensure!(meta(&t,"endpoint")?.is_none(),"a client index cannot begin a server history");
        ensure!(meta(&t,"pending")?.is_none()&&meta(&t,"pending_move")?.is_none(),"unresolved filesystem transaction; preserve the index and staged files before recovery");
        let seq=number(&t,"seq")?;
        let epoch=new_id();
        t.execute_batch("DELETE FROM changes;DELETE FROM receipts;DELETE FROM move_receipts;
            DELETE FROM history_checkpoints;DELETE FROM meta WHERE key='ntfs_usn_cursor';")?;
        set(&t,"epoch",&epoch)?;set(&t,"floor",&seq.to_string())?;
        t.execute("INSERT INTO history_checkpoints VALUES(?1,?2)",params![seq as i64,digest(new_id().as_bytes())])?;
        t.commit()?;Ok(epoch)
    }
    pub fn entry(&self,p:&str)->Result<Entry>{get_entry(&self.db,p)}
    #[doc(hidden)] pub fn has_case_collision(&self,path:&str)->Result<bool>{
        let mut check=self.db.prepare_cached(ADMISSION_COLLISION_SQL)?;
        // Probe each ancestor and the leaf with the same fold as scan_stage.
        for end in path.match_indices('/').map(|(i,_)|i).chain([path.len()]){
            let p=&path[..end];
            if check.query_row(params![p.to_lowercase(),p],|r|r.get(0))?{return Ok(true);}
        }
        Ok(false)
    }
    pub fn resolve_file(&self,path:&str,hash:&str,object_id:Option<&str>)->Result<(String,Entry)>{
        ensure!(valid_path(path)&&valid_hash(hash),"invalid file locator");
        let object=object_id.filter(|id|!id.is_empty());
        if let Some(id)=object{ensure!(id.len()==32&&id.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()),"invalid object identity");}
        let e=self.entry(path)?;
        if e.kind=="file"&&e.hash==hash&&object.is_none_or(|id|e.object_id==id){return Ok((path.into(),e));}
        let id=object.context("file version unavailable")?;
        let mut q=self.db.prepare_cached("SELECT path,entry FROM entries WHERE json_extract(entry,'$.object_id')=?1 LIMIT 2")?;
        let mut rows=q.query([id])?;
        let (p,e)=if let Some(r)=rows.next()?{(r.get::<_,String>(0)?,serde_json::from_str::<Entry>(&r.get::<_,String>(1)?)?)}else{anyhow::bail!("file version unavailable");};
        ensure!(rows.next()?.is_none()&&e.kind=="file"&&e.hash==hash,"file version unavailable");
        Ok((p,e))
    }
    pub fn local_entries(&self)->Result<Entries>{entries(&self.db)}
    pub fn snapshot(&self)->Result<Snapshot>{Ok(Snapshot{epoch:self.epoch()?,seq:self.seq()?,entries:entries(&self.db)?.into_iter().map(|(p,e)|(p,e.wire())).collect()})}
    pub fn observe_scan(&mut self,mut now:Entries)->Result<bool>{
        let old=entries(&self.db)?;let before=self.seq()?;
        let mut src:std::collections::HashMap<String,Vec<&Entry>>=std::collections::HashMap::new();
        for (p,e) in &old{if !now.contains_key(p)&&!e.file_key.is_empty(){src.entry(e.file_key.clone()).or_default().push(e);}}
        let mut counts=std::collections::HashMap::new();
        for e in now.values(){*counts.entry(e.file_key.clone()).or_insert(0usize)+=1;}
        for (p,e) in &mut now{if !old.contains_key(p)&&counts.get(&e.file_key)==Some(&1){if let Some(v)=src.get(&e.file_key){if v.len()==1{e.object_id=v[0].object_id.clone();}}}}
        let t=self.db.transaction()?;
        for p in old.keys(){if !now.contains_key(p){update(&t,p,Entry::default())?;}}
        for (p,e) in now{
            let unchanged=old.get(&p).is_some_and(|x|x.same(&e)&&x.modified==e.modified&&x.file_key==e.file_key&&!x.object_id.is_empty());
            if !unchanged{update(&t,&p,e)?;}
        }
        prune_changes(&t)?;t.commit()?;Ok(self.seq()?>before)
    }
    // A complete scan is staged in a disk-backed SQLite temporary table.
    // No namespace change is published until enumeration and validation finish.
    pub fn observe_stream(&mut self,produce:impl FnOnce(&Connection,&mut dyn FnMut(String,Entry,Option<Manifest>)->Result<()>)->Result<()>)->Result<bool>{
        self.observe_staged(false,produce)
    }
    fn observe_staged(&mut self,partial:bool,produce:impl FnOnce(&Connection,&mut dyn FnMut(String,Entry,Option<Manifest>)->Result<()>)->Result<()>)->Result<bool>{
        let before=self.seq()?;
        let started=std::time::Instant::now();
        let t=self.db.transaction()?;
        t.execute_batch("DROP TABLE IF EXISTS temp.scan_remove;DROP TABLE IF EXISTS temp.scan_stage;
            CREATE TEMP TABLE scan_remove(path TEXT PRIMARY KEY) WITHOUT ROWID;
            CREATE TEMP TABLE scan_stage(path TEXT PRIMARY KEY,folded TEXT UNIQUE NOT NULL,entry TEXT NOT NULL,file_key TEXT NOT NULL,moved_id TEXT) WITHOUT ROWID;")?;
        {
            let mut insert=t.prepare_cached("INSERT INTO scan_stage(path,folded,entry,file_key) VALUES(?1,?2,?3,?4)")?;
            let mut batch=crate::catalog::Batch::default();
            produce(&t,&mut |p,e,m|{
                ensure!(valid_path(&p)&&e.exists()&&e.valid(),"invalid scan entry");
                insert.execute(params![p,p.to_lowercase(),json(&e)?,e.file_key])?;
                if let Some(m)=m{batch.add(m,&mut |ms|crate::catalog::store_in(&t,ms))?;}
                Ok(())
            })?;
            batch.flush(&mut |ms|crate::catalog::store_in(&t,ms))?;
        }
        if !partial{eprintln!("INDEX SCAN staged_ms={}",started.elapsed().as_millis());}
        t.execute_batch("CREATE INDEX scan_stage_key ON scan_stage(file_key);
            CREATE INDEX IF NOT EXISTS entries_file_key ON entries(json_extract(entry,'$.file_key'));")?;
        if partial{
            // Bind the folded path as a parameter: a correlated expression
            // comparison can cause SQLite to scan the complete entries index.
            let mut staged=t.prepare("SELECT path,folded FROM scan_stage")?;
            let mut rows=staged.query([])?;
            let mut check=t.prepare_cached(PARTIAL_COLLISION_SQL)?;
            while let Some(r)=rows.next()?{
                let p:String=r.get(0)?;let folded:String=r.get(1)?;
                let collision:bool=check.query_row(params![folded,p],|r|r.get(0))?;
                ensure!(!collision,"case collision in changed paths: {p}");
            }
        }
        // Match unambiguous file identities before removing old namespace
        // entries. Use parameterized index lookups, including for partial scans.
        if before>0{
            let sql=if partial{PARTIAL_MOVE_SQL}else{FULL_MOVE_SQL};
            let mut after=String::new();
            loop{
                let candidates={
                    let mut q=t.prepare_cached("SELECT s.path,s.file_key FROM scan_stage s LEFT JOIN entries e ON e.path=s.path
                        WHERE s.path>?1 AND s.file_key<>'' AND e.path IS NULL ORDER BY s.path LIMIT 1024")?;
                    let rows=q.query_map([&after],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))?;
                    rows.collect::<rusqlite::Result<Vec<_>>>()?
                };
                if candidates.is_empty(){break;}
                after=candidates.last().unwrap().0.clone();
                let mut lookup=t.prepare_cached(sql)?;
                let mut update_stage=t.prepare_cached("UPDATE scan_stage SET moved_id=?2 WHERE path=?1")?;
                for(p,key)in candidates{
                    let moved:Option<String>=lookup.query_row([&key],|r|r.get(0)).optional()?.flatten();
                    if let Some(id)=moved{update_stage.execute(params![p,id])?;}
                }
            }
        }
        let mut after=String::new();
        let mut writes_since_prune=0usize;
        loop{
            let removed={
                let sql=if partial{
                    "SELECT e.path FROM scan_remove e WHERE e.path>?1 AND NOT EXISTS(SELECT 1 FROM scan_stage s WHERE s.path=e.path) ORDER BY e.path LIMIT 1024"
                }else{"SELECT e.path FROM entries e WHERE e.path>?1 AND NOT EXISTS(SELECT 1 FROM scan_stage s WHERE s.path=e.path) ORDER BY e.path LIMIT 1024"};
                let mut q=t.prepare_cached(sql)?;
                let rows=q.query_map([&after],|r|r.get::<_,String>(0))?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };
            if removed.is_empty(){break;}
            after=removed.last().unwrap().clone();
            for p in removed{update(&t,&p,Entry::default())?;writes_since_prune+=1;}
            if writes_since_prune>=8192{prune_changes(&t)?;writes_since_prune=0;}
        }
        after.clear();
        loop{
            let changed={
                let mut q=t.prepare_cached("SELECT s.path,s.entry,s.moved_id,e.entry FROM scan_stage s LEFT JOIN entries e ON e.path=s.path WHERE s.path>?1 ORDER BY s.path LIMIT 1024")?;
                let rows=q.query_map([&after],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,Option<String>>(3)?)))?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };
            if changed.is_empty(){break;}
            after=changed.last().unwrap().0.clone();
            for(p,raw,moved,old)in changed{
                let mut e:Entry=serde_json::from_str(&raw)?;
                if let Some(old)=old{
                    let old:Entry=serde_json::from_str(&old)?;
                    if old.same(&e)&&old.modified==e.modified&&old.file_key==e.file_key&&!old.object_id.is_empty(){continue;}
                }
                if let Some(id)=moved{e.object_id=id;}
                update(&t,&p,e)?;writes_since_prune+=1;
            }
            if writes_since_prune>=8192{prune_changes(&t)?;writes_since_prune=0;}
        }
        t.execute_batch("DROP TABLE scan_stage;DROP TABLE scan_remove;")?;
        prune_changes(&t)?;t.commit()?;
        if !partial{eprintln!("INDEX SCAN committed_ms={}",started.elapsed().as_millis());}
        Ok(self.seq()?>before)
    }
    /// Files on hold because of a foreign hard link, see `keep_held`.
    pub fn held_files(&self)->Result<BTreeSet<String>>{held_files(&self.db)}
    pub fn observe_filesystem(&mut self,w:&Workspace,force:bool)->Result<bool>{
        w.begin_scan(last_scan(&self.db)?);let mut proven=None;
        let changed=self.observe_stream(|db,visit|{
            w.scan_each(force,|p|{
                let e=get_entry(db,p)?;Ok(e.exists().then_some(e))
            },|p,e,m|visit(p,e,m))?;
            proven=store_scan(db,w)?;Ok(())
        })?;
        if let Some(started)=proven{w.scan_stored(started);}
        Ok(changed)
    }
    /// Server's retained committed publish aliases are not ordinary shared
    /// user hardlinks. Classify only actual Linked source observations via
    /// the server's durable exact-receipt qualifier; any unknown/path-race
    /// remains a failed census, never a missing row or a successful receipt.
    pub(crate) fn observe_filesystem_receipt_aliases(&mut self,w:&Workspace,force:bool,
        qualify:impl FnMut(&Connection,&str,&Entry)->Result<Option<(Entry,Manifest)>>)->Result<bool>{
        self.observe_filesystem_owned_receipt_aliases(w,force,qualify,|_,_|Ok(false))
    }
    #[doc(hidden)] pub fn observe_filesystem_owned_receipt_aliases(&mut self,w:&Workspace,force:bool,
        mut qualify:impl FnMut(&Connection,&str,&Entry)->Result<Option<(Entry,Manifest)>>,
        mut owned:impl FnMut(&str,&Path)->Result<bool>)->Result<bool>{
        w.begin_scan(last_scan(&self.db)?);let mut proven=None;
        let changed=self.observe_stream(|db,visit|{
            let prior=held_files(db)?;
            let deferred=w.scan_each_filtered_deferred_with_owned(force,|p|{
                let mut e=get_entry(db,p)?;
                // No scan read a file while it was on hold.
                if prior.contains(p)||p.match_indices('/').any(|(i,_)|prior.contains(&p[..i])){e.modified=0;}
                Ok(e.exists().then_some(e))
            },|p,e,m|visit(p,e,m),|_,_|true,|p,path|owned(p,path))?;
            let mut held=BTreeSet::new();
            for (p,error) in deferred{
                // Every other reason passes by itself and leaves the scan incomplete.
                if !matches!(error,cloudsync_base::upload_source::UploadSourceError::Linked){return Err(error.into());}
                let old=get_entry(db,&p)?;
                if let Some((entry,manifest))=qualify(db,&p,&old)?{visit(p,entry,Some(manifest))?;}else{held.insert(p);}
            }
            let held=keep_held(db,w,&held,visit)?;save_held(db,&held)?;
            proven=store_scan(db,w)?;
            w.verify()
        })?;
        if let Some(started)=proven{w.scan_stored(started);}
        Ok(changed)
    }
    /// Reconcile only affected paths, staging complete affected subtrees before
    /// committing. Unrelated rows are neither enumerated nor deserialized.
    pub fn observe_paths(&mut self,w:&Workspace,paths:BTreeMap<String,bool>)->Result<bool>{
        self.observe_paths_with_owned(w,paths,|_,_|Ok(false))
    }
    #[doc(hidden)] pub fn observe_paths_with_owned(&mut self,w:&Workspace,paths:BTreeMap<String,bool>,
        mut owned:impl FnMut(&str,&Path)->Result<bool>)->Result<bool>{
        if paths.is_empty(){w.verify()?;return Ok(false);}
        self.observe_staged(true,|db,visit|{
            w.verify()?;
            let mut paths:Vec<_>=paths.into_iter().collect();
            paths.sort_by_key(|(p,_)|(p.matches('/').count(),p.clone()));
            let mut covered=std::collections::BTreeSet::new();
            let mut held=BTreeSet::new();
            let prior=held_files(db)?;let mut seen=BTreeSet::new();
            for(p,structural)in paths{
                ensure!(valid_path(&p),"invalid changed path");
                if p.match_indices('/').any(|(i,_)|covered.contains(&p[..i])){continue;}
                let old=get_entry(db,&p)?;
                seen.insert(p.clone());
                if owned(&p,&w.path(&p)?)?{
                    ensure!(!old.exists(),"owned transaction leaf was previously indexed; retain");
                    continue;
                }
                let (e,m)=match w.inspect_content(&p,Some(&old),true,true,false){
                    Err(error) if cloudsync_base::upload_source::is_foreign_link(error.as_ref())=>{if old.kind=="dir"{covered.insert(p.clone());}held.insert(p);continue;}
                    observed=>observed?,
                };
                let subtree=!e.exists()||old.kind=="dir"&&e.kind!="dir"||e.kind=="dir"&&(structural||old.kind!="dir");
                if subtree{
                    let lo=format!("{p}/");let hi=format!("{p}0");
                    db.execute("INSERT OR IGNORE INTO scan_remove SELECT path FROM entries WHERE path=?1 OR (path>=?2 AND path<?3)",params![p,lo,hi])?;
                    covered.insert(p.clone());
                }else{
                    db.execute("INSERT OR IGNORE INTO scan_remove SELECT path FROM entries WHERE path=?1",[&p])?;
                }
                if !e.exists(){continue;}
                let directory=e.kind=="dir";visit(p.clone(),e,m)?;
                if directory&&subtree{
                    for d in walkdir::WalkDir::new(w.path(&p)?).min_depth(1).into_iter()
                        .filter_entry(|d|!d.file_name().to_string_lossy().eq_ignore_ascii_case(WORK)){
                        let d=d?;let name=d.path().strip_prefix(&w.root)?.to_str().context("non-UTF8 path")?.replace('\\',"/");
                        let old=get_entry(db,&name)?;
                        if owned(&name,d.path())?{
                            ensure!(!old.exists(),"owned transaction descendant was previously indexed; retain");
                            continue;
                        }
                        let (e,m)=match w.inspect_content(&name,Some(&old),true,true,false){
                            Err(error) if cloudsync_base::upload_source::is_foreign_link(error.as_ref())=>{held.insert(name);continue;}
                            observed=>observed?,
                        };
                        ensure!(e.exists(),"entry changed during observation");visit(name,e,m)?;
                    }
                }
            }
            // A name that was not looked at in this pass stays on hold.
            let unseen=prior.into_iter().filter(|p|!seen.contains(p)&&!p.match_indices('/').any(|(i,_)|covered.contains(&p[..i])));
            held.extend(unseen);
            let held=keep_held(db,w,&held,visit)?;save_held(db,&held)?;
            w.verify()
        })
    }
    pub fn page(&self,epoch:&str,after:u64)->Result<Page>{
        let mut page=Page{epoch:self.epoch()?,seq:self.seq()?,floor:number(&self.db,"floor")?,reset:false,changes:Vec::new(),anchor:None,checkpoint:None,head_checkpoint:None};
        page.head_checkpoint=self.history_checkpoint(page.seq)?;
        if page.epoch==epoch&&after<=page.seq{page.anchor=self.history_checkpoint(after)?;}
        page.reset=page.epoch!=epoch||after<page.floor||after>page.seq;
        if !page.reset{
            let mut s=self.db.prepare("SELECT seq,path,entry FROM changes WHERE seq>?1 ORDER BY seq LIMIT 1024")?;
            let mut rows=s.query([after as i64])?;while let Some(r)=rows.next()?{let seq:i64=r.get(0)?;let path:String=r.get(1)?;let e:String=r.get(2)?;page.changes.push(Change{seq:seq as u64,path,entry:serde_json::from_str(&e)?});}
        }
        page.checkpoint=if page.reset{page.head_checkpoint.clone()}else{self.history_checkpoint(page.changes.last().map_or(after,|ch|ch.seq))?};
        Ok(page)
    }
    pub fn snapshot_page(&self,epoch:&str,seq:u64,after:&str,limit:usize)->Result<SnapshotPage>{
        ensure!(epoch==self.epoch()?&&seq==self.seq()?,"snapshot changed");
        ensure!((1..=2048).contains(&limit)&&(after.is_empty()||valid_path(after)),"invalid snapshot cursor");
        let mut stmt=self.db.prepare_cached("SELECT path,entry FROM entries WHERE path>?1 ORDER BY path LIMIT ?2")?;
        let mut rows=stmt.query(params![after,(limit+1) as i64])?;let mut entries=Entries::new();let mut next=None;
        while let Some(r)=rows.next()?{
            if entries.len()==limit{next=entries.last_key_value().map(|(p,_)|p.clone());break;}
            let p:String=r.get(0)?;let e:Entry=serde_json::from_str(&r.get::<_,String>(1)?)?;entries.insert(p,e.wire());
        }
        Ok(SnapshotPage{epoch:epoch.into(),seq,entries,next})
    }
    pub fn ranges(&self)->Result<Ranges>{
        // Most synchronization passes use the journal. Rebuild partition
        // digests only when a reconciliation request actually needs them.
        {let t=self.db.unchecked_transaction()?;flush_groups(&t)?;t.commit()?;}
        let mut s=self.db.prepare("SELECT bucket,hash FROM groups")?;
        let rows=s.query_map([],|r|Ok((r.get::<_,i64>(0)? as u8,r.get::<_,String>(1)?)))?;
        let seq=self.seq()?;
        Ok(Ranges{epoch:self.epoch()?,seq,groups:rows.collect::<rusqlite::Result<_>>()?,checkpoint:self.history_checkpoint(seq)?})
    }
    pub fn bucket(&self,epoch:&str,seq:u64,g:u8)->Result<Entries>{
        ensure!(epoch==self.epoch()?&&seq==self.seq()?,"snapshot changed");
        let mut s=self.db.prepare("SELECT path,entry FROM entries WHERE bucket=?1 ORDER BY path")?;
        let mut rows=s.query([g as i64])?;let mut out=Entries::new();while let Some(r)=rows.next()?{let p:String=r.get(0)?;let e:String=r.get(1)?;let e:Entry=serde_json::from_str(&e)?;out.insert(p,e.wire());}Ok(out)
    }
    pub fn receipt(&self,m:&Mutation)->Result<Option<Entry>>{
        let row:Option<(String,String)>=self.db.query_row("SELECT mutation,entry FROM receipts WHERE id=?1",[&m.id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        if let Some((a,b))=row{
            if a==json(m)?{return Ok(Some(serde_json::from_str(&b)?))}
            #[cfg(any(windows,target_os="linux",target_os="macos"))]
            if let Ok(tag)=serde_json::from_str::<TaggedServerCreateReceipt>(&a){
                ensure!(json(&tag)?==a,"unrecognized v2 create receipt encoding");
                let saved=tag.server_create_single_stage_v2;
                ensure!(json(&saved.mutation)?==json(m)?,"operation identifier reused");
                saved.intent.validate_receipt(m)?;
                let entry:Entry=serde_json::from_str(&b)?;
                ensure!(entry.valid()&&entry.same(&m.entry)&&entry.file_key.is_empty()&&entry.revision>=m.basis&&entry.revision<=self.seq()?,
                    "v2 create receipt metadata differs");
                return Ok(Some(entry))
            }
            #[cfg(windows)]
            if let Ok(tag)=serde_json::from_str::<TaggedServerReplacementReceipt>(&a){
                ensure!(json(&tag)?==a,"unrecognized Server replacement receipt encoding");
                let saved=tag.server_replacement_single_stage_v3;
                ensure!(json(&saved.mutation)?==json(m)?,"operation identifier reused");
                saved.intent.validate_receipt_entry(&m.id,&m.path,&m.entry)?;
                let entry:Entry=serde_json::from_str(&b)?;
                ensure!(json(&entry)?==b&&entry.valid()&&entry.same(&m.entry)&&entry.file_key.is_empty()
                    &&entry.revision>=m.basis&&entry.revision<=self.seq()?,"Server replacement receipt projection differs");
                return Ok(Some(entry));
            }
            anyhow::bail!("operation identifier reused")
        }
        Ok(None)
    }
    #[cfg(any(windows,target_os="linux",target_os="macos"))]
    #[doc(hidden)] pub fn server_create_receipt(&self,id:&str)->Result<bool>{
        ensure!(valid_hash(id),"invalid v2 receipt identity");
        let row:Option<String>=self.db.query_row("SELECT mutation FROM receipts WHERE id=?1",[id],|r|r.get(0)).optional()?;
        let Some(row)=row else{return Ok(false)};
        if let Ok(tag)=serde_json::from_str::<TaggedServerCreateReceipt>(&row){
            ensure!(json(&tag)?==row&&tag.server_create_single_stage_v2.mutation.id==id,"invalid v2 create receipt");
            tag.server_create_single_stage_v2.intent.validate_receipt(&tag.server_create_single_stage_v2.mutation)?;
            return Ok(true)
        }
        #[cfg(windows)]
        if let Ok(tag)=serde_json::from_str::<TaggedServerReplacementReceipt>(&row){
            ensure!(json(&tag)?==row&&tag.server_replacement_single_stage_v3.mutation.id==id,"invalid Server replacement receipt");
            let saved=tag.server_replacement_single_stage_v3;
            saved.intent.validate_receipt_entry(id,&saved.mutation.path,&saved.mutation.entry)?;
            return Ok(false);
        }
        let ordinary=serde_json::from_str::<Mutation>(&row).ok()
            .is_some_and(|m|m.id==id&&json(&m).ok().as_deref()==Some(row.as_str()));
        let restore=serde_json::from_str::<TaggedRestoreReceipt>(&row).ok()
            .is_some_and(|tag|tag.restore_receipt_v1.mutation.id==id&&json(&tag).ok().as_deref()==Some(row.as_str()));
        #[cfg(windows)]
        let restore_v2=serde_json::from_str::<TaggedRestoreReplacementReceipt>(&row).ok()
            .is_some_and(|tag|tag.restore_receipt_v2.mutation.id==id&&json(&tag).ok().as_deref()==Some(row.as_str()));
        #[cfg(not(windows))]
        let restore_v2=false;
        ensure!(ordinary||restore||restore_v2,"unrecognized receipt; preserve possibly recreated upload stage");
        Ok(false)
    }
    #[cfg(windows)]
    #[doc(hidden)] pub fn settle_server_replacement_projection(&self,w:&Workspace,m:&Mutation)->Result<()>{
        let row:Option<(String,String)>=self.db.query_row("SELECT mutation,entry FROM receipts WHERE id=?1",[&m.id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        let Some((raw,entry))=row else{return Ok(())};
        let Ok(tag)=serde_json::from_str::<TaggedServerReplacementReceipt>(&raw) else{return Ok(())};
        ensure!(json(&tag)?==raw&&self.receipt(m)?.is_some(),"Server replacement Index receipt differs");
        let saved=tag.server_replacement_single_stage_v3;
        let projection=digest(&serde_json::to_vec(&(raw,entry))?);
        crate::server::server_replacement_stage::project_index_receipt(w,&m.id,&m.path,&saved.intent,&projection)
    }
    #[cfg(windows)]
    #[doc(hidden)] pub fn settle_server_replacement_projection_by_id(&self,w:&Workspace,op:&str,target:&str)->Result<()>{
        let (raw,entry):(String,String)=self.db.query_row("SELECT mutation,entry FROM receipts WHERE id=?1",[op],|r|Ok((r.get(0)?,r.get(1)?)))
            .context("Server native committed but Index receipt absent; retain")?;
        if let Ok(tag)=serde_json::from_str::<TaggedServerReplacementReceipt>(&raw){
            ensure!(json(&tag)?==raw,"Server replacement Index receipt encoding differs");
            let m=tag.server_replacement_single_stage_v3.mutation;
            ensure!(m.id==op&&m.path==target,"Server replacement projection target differs");
            return self.settle_server_replacement_projection(w,&m);
        }
        if let Ok(tag)=serde_json::from_str::<TaggedRestoreReplacementReceipt>(&raw){
            ensure!(json(&tag)?==raw,"Server restore replacement Index receipt encoding differs");
            let saved=tag.restore_receipt_v2;
            ensure!(saved.mutation.id==op&&saved.mutation.path==target,"Server restore replacement projection target differs");
            ensure!(self.restore_receipt(&saved.request)?.is_some(),"Server restore replacement Index receipt differs");
            let projection=digest(&serde_json::to_vec(&(raw,entry))?);
            return crate::server::server_replacement_stage::project_index_receipt(w,&saved.mutation.id,&saved.mutation.path,&saved.intent,&projection);
        }
        anyhow::bail!("Server replacement Index receipt encoding differs")
    }
    // Tagged restore receipts inhabit the existing namespace. Ordinary receipt()
    // accepts only the exact native mutation or its explicit verified v2-create envelope.
    #[doc(hidden)] pub fn restore_receipt(&self,q:&RestoreQuery)->Result<Option<(String,Entry)>>{
        q.validate(&self.epoch()?)?;
        let row:Option<(String,String)>=self.db.query_row(
            "SELECT mutation,entry FROM receipts WHERE id=?1",[&q.operation],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        let Some((stored,ack))=row else{return Ok(None)};
        #[cfg(windows)]
        if let Ok(tagged)=serde_json::from_str::<TaggedRestoreReplacementReceipt>(&stored){
            ensure!(json(&tagged)?==stored,"unrecognized restore replacement receipt encoding");
            let saved=tagged.restore_receipt_v2;
            ensure!(saved.request==*q,"restore operation identifier reused");
            saved.request.verify_mutation(&saved.mutation)?;
            saved.intent.validate_receipt_entry(&saved.mutation.id,&saved.mutation.path,&saved.mutation.entry)?;
            let entry:Entry=serde_json::from_str(&ack)?;
            ensure!(json(&entry)?==ack&&entry.file_key.is_empty()&&entry.valid()&&entry.same(&saved.mutation.entry)&&entry.revision>=saved.mutation.basis&&entry.revision<=self.seq()?,
                "restore acknowledgement does not match its recorded mutation");
            return Ok(Some((saved.mutation.path,entry)));
        }
        let tagged:TaggedRestoreReceipt=serde_json::from_str(&stored)
            .context("operation has no verified restore request binding")?;
        ensure!(json(&tagged)?==stored,"unrecognized restore receipt encoding");
        let saved=tagged.restore_receipt_v1;
        ensure!(saved.request==*q,"restore operation identifier reused");
        saved.request.verify_mutation(&saved.mutation)?;
        let entry:Entry=serde_json::from_str(&ack)?;
        ensure!(json(&entry)?==ack&&entry.file_key.is_empty()&&entry.valid()&&entry.same(&saved.mutation.entry)&&entry.revision>=saved.mutation.basis&&entry.revision<=self.seq()?,
            "restore acknowledgement does not match its recorded mutation");
        Ok(Some((saved.mutation.path,entry)))
    }
    // Preserve the existing ordinary JSON shape. A compare-and-create
    // insert (not a read-then-upsert) owns the one durable pending slot.
    fn create_pending(db:&Connection,raw:&str)->Result<()>{
        ensure!(db.execute("INSERT INTO meta(key,value) VALUES('pending',?1) ON CONFLICT(key) DO NOTHING",[raw])?==1,
            "pending operation");Ok(())
    }
    fn verify_ordinary_pending(db:&Connection,p:&Pending)->Result<()>{
        ensure!(valid_path(&p.apply.path)&&p.apply.old.valid()&&p.apply.new.valid(),
            "ordinary pending apply state invalid; retain journal");
        if let Some(m)=&p.mutation{
            ensure!(valid_hash(&m.id)&&m.epoch==meta(db,"epoch")?.context("missing epoch")?
                &&m.path==p.apply.path&&m.basis==p.apply.old.revision&&m.entry==p.apply.new,
                "ordinary pending mutation binding inconsistent; retain journal");
        }
        Ok(())
    }
    pub fn prepare(&self,p:&Pending)->Result<()>{
        ensure!(!p.apply.stage.starts_with("single-stage-v2-")&&!p.apply.stage.starts_with("native-replacement-v3-")&&!p.apply.stage.starts_with("native-restore-v2-"),"native publication requires typed pending binding");
        let t=self.db.unchecked_transaction()?;
        Self::verify_ordinary_pending(&t,p)?;
        Self::create_pending(&t,&json(p)?)?;
        t.commit()?;Ok(())
    }
    #[cfg(any(windows,target_os="linux",target_os="macos"))]
    #[doc(hidden)] pub fn prepare_server_create(&self,p:&Pending,intent:&crate::server::server_single_stage::NewCreateIntent)->Result<()>{
        let mode:String=self.db.query_row("PRAGMA journal_mode",[],|r|r.get(0))?;
        let synchronous:i64=self.db.query_row("PRAGMA synchronous",[],|r|r.get(0))?;
        ensure!(self.db.path().is_some_and(|path|!path.is_empty())&&self.db.is_autocommit()&&
            synchronous>=2&&matches!(mode.as_str(),"delete"|"truncate"|"persist"|"wal"),
            "v2 Server create requires a durable FULL journal");
        intent.validate(p)?;
        let t=self.db.unchecked_transaction()?;
        Self::verify_ordinary_pending(&t,p)?;
        Self::create_pending(&t,&json(&TaggedServerCreatePending{
            server_create_single_stage_v2:ServerCreatePendingV2{intent:intent.clone(),pending:p.clone()}
        })?)?;
        t.commit()?;
        Ok(())
    }
    #[cfg(windows)]
    fn validate_server_replacement_pending(p:&Pending,intent:&cloudsync_base::native_replacement::NativeReplacementIntent)->Result<()>{
        let m=p.mutation.as_ref().context("Server replacement mutation absent")?;
        ensure!(p.apply.stage==format!("native-replacement-v3-{}",m.id),"Server replacement marker differs");
        intent.validate_projection(&m.id,&m.path,&p.apply.backup,&p.apply.old,&p.apply.new)
    }
    #[cfg(windows)]
    #[doc(hidden)] pub fn prepare_server_replacement(&self,p:&Pending,intent:&cloudsync_base::native_replacement::NativeReplacementIntent)->Result<()>{
        let mode:String=self.db.query_row("PRAGMA journal_mode",[],|r|r.get(0))?;
        let synchronous:i64=self.db.query_row("PRAGMA synchronous",[],|r|r.get(0))?;
        ensure!(self.db.path().is_some_and(|path|!path.is_empty())&&self.db.is_autocommit()&&synchronous>=2
            &&matches!(mode.as_str(),"delete"|"truncate"|"persist"|"wal"),"Server replacement requires durable FULL Index journal");
        Self::validate_server_replacement_pending(p,intent)?;
        let t=self.db.unchecked_transaction()?;
        Self::verify_ordinary_pending(&t,p)?;
        Self::create_pending(&t,&json(&TaggedServerReplacementPending{
            server_replacement_single_stage_v3:ServerReplacementPendingV3{intent:intent.clone(),pending:p.clone()}})?)?;
        t.commit()?;Ok(())
    }
    #[cfg(windows)]
    fn validate_restore_replacement_pending(p:&Pending,q:&RestoreQuery,intent:&cloudsync_base::native_replacement::NativeReplacementIntent)->Result<()>{
        let m=q.verify_pending(p)?;
        ensure!(p.apply.stage==format!("native-restore-v2-{}",q.operation),"Server restore replacement marker differs");
        intent.validate_projection(&m.id,&m.path,&p.apply.backup,&p.apply.old,&p.apply.new)
    }
    #[cfg(windows)]
    #[doc(hidden)] pub fn prepare_server_restore_replacement(&self,p:&Pending,q:&RestoreQuery,intent:&cloudsync_base::native_replacement::NativeReplacementIntent)->Result<()>{
        let mode:String=self.db.query_row("PRAGMA journal_mode",[],|r|r.get(0))?;
        let synchronous:i64=self.db.query_row("PRAGMA synchronous",[],|r|r.get(0))?;
        ensure!(self.db.path().is_some_and(|path|!path.is_empty())&&self.db.is_autocommit()&&synchronous>=2
            &&matches!(mode.as_str(),"delete"|"truncate"|"persist"|"wal"),"Server restore replacement requires durable FULL Index journal");
        let t=self.db.unchecked_transaction()?;
        q.validate(&meta(&t,"epoch")?.context("missing epoch")?)?;
        Self::validate_restore_replacement_pending(p,q,intent)?;
        Self::verify_ordinary_pending(&t,p)?;
        ensure!(self.restore_receipt(q)?.is_none(),"restore operation already completed");
        Self::create_pending(&t,&json(&TaggedRestoreReplacementPending{
            restore_replacement_v2:RestoreReplacementPendingV2{request:q.clone(),intent:intent.clone(),pending:p.clone()}})?)?;
        t.commit()?;Ok(())
    }
    #[doc(hidden)] pub fn prepare_restore(&self,p:&Pending,q:&RestoreQuery)->Result<()>{
        let t=self.db.unchecked_transaction()?;
        q.validate(&meta(&t,"epoch")?.context("missing epoch")?)?;q.verify_pending(p)?;
        ensure!(self.restore_receipt(q)?.is_none(),"restore operation already completed");
        // Nest rather than flatten: an older binary refuses this pending
        // format instead of replaying it as an unbound ordinary mutation.
        Self::create_pending(&t,&json(&TaggedRestorePending{
            restore_pending_v1:RestorePendingV1{request:q.clone(),pending:p.clone()}})?)?;
        t.commit()?;Ok(())
    }
    // Windows exact tagged server replacements use the current-owner private
    // history factory, both here and after revalidating the durable binding
    // in recover(). Ordinary pending recovery still uses w.apply().
    #[doc(hidden)] pub fn prepare_and_apply_restore(&self,p:&Pending,q:&RestoreQuery,w:&Workspace)->Result<()>{
        self.prepare_restore(p,q)?;
        #[cfg(windows)]
        if p.apply.old.kind=="file"&&p.apply.new.kind=="file"&&!p.apply.old.same(&p.apply.new){
            ensure!(Self::restore_binding_at_finish(&self.db,p,Some(q))?.is_some(),"fresh restore journal not bound");
            return w.apply_fresh_server_restore(&p.apply);
        }
        w.apply(&p.apply)
    }
    fn pending_record(db:&Connection)->Result<Option<(String,PendingRecord)>>{
        let Some(raw)=meta(db,"pending")? else{return Ok(None)};
        let record:PendingRecord=serde_json::from_str(&raw)
            .context("unrecognized pending operation; preserve staged data")?;
        match &record{
            #[cfg(any(windows,target_os="linux",target_os="macos"))]
            PendingRecord::ServerCreate(tag)=>{
                ensure!(json(tag)?==raw,"unrecognized v2 Server creation journal encoding");
                let v=&tag.server_create_single_stage_v2;
                Self::verify_ordinary_pending(db,&v.pending)?;
                v.intent.validate(&v.pending)?;
            }
            #[cfg(windows)]
            PendingRecord::ServerReplacement(tag)=>{
                ensure!(json(tag)?==raw,"unrecognized Server replacement journal encoding");
                let v=&tag.server_replacement_single_stage_v3;
                Self::verify_ordinary_pending(db,&v.pending)?;
                Self::validate_server_replacement_pending(&v.pending,&v.intent)?;
            }
            #[cfg(windows)]
            PendingRecord::RestoreReplacement(tag)=>{
                ensure!(json(tag)?==raw,"unrecognized restore replacement journal encoding; preserve staged data");
                let v=&tag.restore_replacement_v2;
                v.request.validate(&meta(db,"epoch")?.context("missing epoch")?)?;
                Self::verify_ordinary_pending(db,&v.pending)?;
                Self::validate_restore_replacement_pending(&v.pending,&v.request,&v.intent)?;
            }
            PendingRecord::Restore(tag)=>{
                ensure!(json(tag)?==raw,"unrecognized restore journal encoding; preserve staged data");
                let v=&tag.restore_pending_v1;
                v.request.validate(&meta(db,"epoch")?.context("missing epoch")?)?;
                v.request.verify_pending(&v.pending)?;
            }
            PendingRecord::Ordinary(p)=>{
                ensure!(!p.apply.stage.starts_with("single-stage-v2-")&&!p.apply.stage.starts_with("native-replacement-v3-")&&!p.apply.stage.starts_with("native-restore-v2-"),"unbound native pending; preserve stage");
                Self::verify_ordinary_pending(db,p)?
            },
        }
        Ok(Some((raw,record)))
    }
    pub fn pending(&self)->Result<Option<Pending>>{
        Ok(Self::pending_record(&self.db)?.map(|(_,p)|match p{
            #[cfg(any(windows,target_os="linux",target_os="macos"))]
            PendingRecord::ServerCreate(v)=>v.server_create_single_stage_v2.pending,
            #[cfg(windows)]
            PendingRecord::ServerReplacement(v)=>v.server_replacement_single_stage_v3.pending,
            #[cfg(windows)]
            PendingRecord::RestoreReplacement(v)=>v.restore_replacement_v2.pending,
            PendingRecord::Restore(v)=>v.restore_pending_v1.pending,
            PendingRecord::Ordinary(p)=>p,
        }))
    }
    // Same transaction as receipt/index publication. Typed equality preserves
    // compatible historic ordinary JSON encodings; exact original raw bytes
    // are retained separately for the conditional delete of this record.
    fn pending_binding_at_finish(db:&Connection,p:&Pending,expected:Option<&RestoreQuery>)->Result<(String,Option<String>)>{
        let(raw,record)=Self::pending_record(db)?.context("pending journal missing before commit")?;
        let tagged=match record{
            #[cfg(any(windows,target_os="linux",target_os="macos"))]
            PendingRecord::ServerCreate(v)=>{
                ensure!(expected.is_none(),"v2 creation cannot settle a restore");
                let v=v.server_create_single_stage_v2;
                ensure!(json(&v.pending)?==json(p)?,"v2 creation journal changed before commit");
                v.intent.validate(p)?;
                let mutation=p.mutation.as_ref().context("v2 create mutation missing")?.clone();
                Some(json(&TaggedServerCreateReceipt{
                    server_create_single_stage_v2:ServerCreateReceiptV2{intent:v.intent,mutation}
                })?)
            }
            #[cfg(windows)]
            PendingRecord::ServerReplacement(v)=>{
                ensure!(expected.is_none(),"Server replacement cannot finish a restore");
                let v=v.server_replacement_single_stage_v3;
                ensure!(json(&v.pending)?==json(p)?,"Server replacement pending changed");
                Self::validate_server_replacement_pending(p,&v.intent)?;
                let mutation=p.mutation.as_ref().context("Server replacement mutation absent")?.clone();
                Some(json(&TaggedServerReplacementReceipt{server_replacement_single_stage_v3:ServerReplacementReceiptV3{intent:v.intent,mutation}})?)
            }
            #[cfg(windows)]
            PendingRecord::RestoreReplacement(v)=>{
                let v=v.restore_replacement_v2;
                let q=expected.context("ordinary commit cannot finish a tagged restore replacement")?;
                ensure!(*q==v.request&&json(&v.pending)?==json(p)?,"restore replacement journal changed before commit");
                Self::validate_restore_replacement_pending(p,q,&v.intent)?;
                let mutation=q.verify_pending(p)?.clone();
                Some(json(&TaggedRestoreReplacementReceipt{restore_receipt_v2:RestoreReplacementReceiptV2{
                    request:v.request,intent:v.intent,mutation,
                }})?)
            }
            PendingRecord::Restore(v)=>{
                let v=v.restore_pending_v1;
                let q=expected.context("ordinary commit cannot finish a tagged restore")?;
                ensure!(*q==v.request&&json(&v.pending)?==json(p)?,"restore journal changed before commit");
                let m=q.verify_pending(p)?;
                Some(json(&TaggedRestoreReceipt{restore_receipt_v1:RestoreReceiptV1{
                    request:v.request,mutation:m.clone(),
                }})?)
            }
            PendingRecord::Ordinary(saved)=>{
                ensure!(expected.is_none(),"expected restore journal is missing or unbound");
                Self::verify_ordinary_pending(db,p)?;
                ensure!(json(&saved)?==json(p)?,"ordinary pending journal changed before commit");
                None
            }
        };
        Ok((raw,tagged))
    }
    fn restore_binding_at_finish(db:&Connection,p:&Pending,expected:Option<&RestoreQuery>)->Result<Option<String>>{
        Ok(Self::pending_binding_at_finish(db,p,expected)?.1)
    }
    fn delete_bound_pending(db:&Connection,raw:&str)->Result<()>{
        ensure!(db.execute("DELETE FROM meta WHERE key='pending' AND value=?1",[raw])?==1,
            "pending journal delete CAS refused");Ok(())
    }
    #[doc(hidden)] pub fn finish_restore(&mut self,p:&Pending,e:Entry,w:&Workspace,q:&RestoreQuery)->Result<Entry>{
        self.finish_pending(p,Some(e),w,Some(q),None)
    }
    pub fn finish(&mut self,p:&Pending,e:Entry,w:&Workspace)->Result<Entry>{
        self.finish_pending(p,Some(e),w,None,None)
    }
    /// Native replacement has no intermediate observed Entry. Its current
    /// metadata and B3 are derived only by the final protected projection.
    #[cfg(windows)]
    #[doc(hidden)] pub fn finish_server_replacement(&mut self,p:&Pending,w:&Workspace)->Result<Entry>{
        self.finish_pending(p,None,w,None,None)
    }
    #[cfg(windows)]
    #[doc(hidden)] pub fn finish_server_restore_replacement(&mut self,p:&Pending,w:&Workspace,q:&RestoreQuery)->Result<Entry>{
        self.finish_pending(p,None,w,Some(q),None)
    }
    fn finish_pending(&mut self,p:&Pending,e:Option<Entry>,w:&Workspace,q:Option<&RestoreQuery>,expected_raw:Option<&str>)->Result<Entry>{
        let t=self.db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        // Read the durable exact typed identity in the same SQLite transaction
        // that publishes index/receipt changes. For recovery also preserve
        // the literal raw record observed before filesystem replay.
        let(raw,tagged)=Self::pending_binding_at_finish(&t,p,q)?;
        ensure!(expected_raw.is_none_or(|v|v==raw),"pending recovery journal changed before commit");
        #[cfg(any(windows,target_os="linux",target_os="macos"))]
        let server_create_lease=match Self::pending_record(&t)?.context("pending journal missing before commit")?.1{
            PendingRecord::ServerCreate(v)=>{
                Some(crate::server::server_single_stage::verify_new_create(w,p,&v.server_create_single_stage_v2.intent,e.as_ref().context("Server creation actual observation absent")?)?)
            }
            _=>None
        };
        #[cfg(windows)]
        let server_replacement=match Self::pending_record(&t)?.context("pending journal missing before commit")?.1{
            PendingRecord::ServerReplacement(tag)=>{
                let v=tag.server_replacement_single_stage_v3;
                Some((v.intent.clone(),crate::server::server_replacement_stage::hold_index_projection(w,p,&v.intent)?))
            }
            PendingRecord::RestoreReplacement(tag)=>{
                let v=tag.restore_replacement_v2;
                Some((v.intent.clone(),crate::server::server_replacement_stage::hold_index_projection(w,p,&v.intent)?))
            }
            _=>None
        };
        #[cfg(windows)]
        let e=if let Some((_,(_,hold)))=&server_replacement{
            ensure!(e.is_none(),"native replacement requires actual held projection, not an intermediate observation");
            hold.current().clone()
        }else{e.context("ordinary publication actual observation absent")?};
        #[cfg(not(windows))]
        let e=e.context("ordinary publication actual observation absent")?;
        if let Some(q)=q{
            ensure!(e.same(&q.verify_pending(p)?.entry),"restored content differs before acknowledgement");
        }else if let Some(m)=&p.mutation{
            // A visible ordinary file can have been edited after apply and
            // before inspection. Never acknowledge different content as
            // this mutation; leave the durable pending for normal recovery.
            ensure!(m.entry.same(&p.apply.new)&&e.valid()&&e.same(&p.apply.new),
                "published content differs before ordinary acknowledgement");
        }
        // For an exact R2 ordinary upload or a typed history restore, hold
        // the revalidated live file read-share-only through receipt commit.
        // An earlier Entry observation does not exclude a later Windows
        // writer or leaf rename. On error the transaction rolls back and
        // the pending journal and independent recovery bytes survive.
        // Do not pretend Unix advisory sharing excludes external writers.
        #[cfg(windows)]
        let _ordinary_publish_lease=if server_replacement.is_none()&&p.apply.new.kind=="file"&&
            (q.is_some()||p.mutation.as_ref().is_some_and(|m|p.apply.stage==format!("publish-{}",m.id))){
            Some(w.hold_ordinary_publish_readback(&p.apply.path,&p.apply.new,&e)
                .with_context(||if q.is_some(){"restored content differs before acknowledgement"}else{"published content differs before ordinary acknowledgement"})?)
        }else{None};
        // Same-content upload has no body or physical stage. A metadata
        // hit is insufficient; independently prove the actual current
        // logical bytes under a shared source and recheck before receipt.
        let no_body=if p.mutation.is_some()&&p.apply.stage.is_empty()&&p.apply.old.kind=="file"&&p.apply.old.same(&p.apply.new){
            let source=cloudsync_base::upload_source::StableUploadSource::open(&w.path(&p.apply.path)?)?;
            ensure!(!p.apply.old.file_key.is_empty()&&source.legacy_file_key()==p.apply.old.file_key
                &&e.file_key==p.apply.old.file_key,"same-content upload identity differs");
            source.verify_expected_entry(&p.apply.new)?;
            Some(source)
        }else{None};
        #[cfg(windows)]
        let native_replacement=server_replacement.is_some();
        #[cfg(not(windows))]
        let native_replacement=false;
        if native_replacement{
            let id=cloudsync_base::history_id::backup_id(&p.apply.backup).context("native replacement history identity absent")?;
            crate::storage::record_pending_version(&t,id,&p.apply.path,&p.apply.old)?;
        }else{crate::storage::record(&t,p,w)?;}
        let e=if p.mutation.is_some(){update(&t,&p.apply.path,e)?}else{e};
        if let Some(m)=&p.mutation{
            let body=match tagged{Some(v)=>v,None=>json(m)?};
            t.execute("INSERT INTO receipts VALUES (?1,?2,?3)",params![m.id,body,json(&e.wire())?])?;
        }
        Self::delete_bound_pending(&t,&raw)?;prune_changes(&t)?;
        #[cfg(all(windows,test))]
        if _ordinary_publish_lease.is_some()&&TEST_ORDINARY_PUBLISH_PRECOMMIT.with(|armed|armed.replace(false)){
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE};
            // Real receipt transaction still open, live lease must deny writer.
            assert!(std::fs::OpenOptions::new().write(true)
                .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
                .open(w.path(&p.apply.path)?).is_err());
        }
        #[cfg(any(windows,target_os="linux",target_os="macos"))]
        if let Some(lease)=server_create_lease.as_ref(){lease.verify(w)?;}
        if let Some(source)=no_body.as_ref(){source.verify_unchanged()?;}
        t.commit()?;
        #[cfg(any(windows,target_os="linux",target_os="macos"))]
        drop(server_create_lease);
        #[cfg(windows)]
        drop(_ordinary_publish_lease);
        #[cfg(windows)]
        if server_replacement.is_some(){
            drop(server_replacement);
            let m=p.mutation.as_ref().context("Server replacement mutation absent")?;
            self.settle_server_replacement_projection_by_id(w,&m.id,&m.path)?;
        }
        Ok(e)
    }
    pub fn subtree_entries(&self,root:&str)->Result<Entries>{
        ensure!(valid_path(root),"invalid subtree path");
        let prefix=format!("{root}/");let end=format!("{root}0");
        let mut q=self.db.prepare_cached("SELECT path,entry FROM entries WHERE path=?1 OR (path>=?2 AND path<?3) ORDER BY path")?;
        let mut rows=q.query(params![root,prefix,end])?;let mut out=Entries::new();
        while let Some(r)=rows.next()?{out.insert(r.get(0)?,serde_json::from_str(&r.get::<_,String>(1)?)?);}
        Ok(out)
    }
    pub fn move_receipt(&self,m:&crate::moves::MoveRequest)->Result<Option<crate::moves::MoveReceipt>>{
        let r:Option<(String,String)>=self.db.query_row("SELECT request,receipt FROM move_receipts WHERE id=?1",[&m.id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        if let Some((req,receipt))=r{ensure!(req==json(m)?,"move identifier reused");return Ok(Some(serde_json::from_str(&receipt)?));}
        Ok(None)
    }
    pub fn prepare_move(&self,p:&crate::moves::MovePending)->Result<()>{
        ensure!(self.pending()?.is_none()&&self.pending_move()?.is_none(),"pending filesystem mutation");
        set(&self.db,"pending_move",&json(p)?)
    }
    pub fn pending_move(&self)->Result<Option<crate::moves::MovePending>>{Ok(meta(&self.db,"pending_move")?.map(|s|serde_json::from_str(&s)).transpose()?)}
    pub fn clear_move(&self)->Result<()>{self.db.execute("DELETE FROM meta WHERE key='pending_move'",[])?;Ok(())}
    pub fn finish_move(&mut self,p:&crate::moves::MovePending,old:&Entries,dest:Entries,source:Entries)->Result<()>{
        let m=&p.request;let t=self.db.transaction()?;
        for name in old.keys(){update(&t,name,Entry::default())?;}
        for(name,mut e)in dest{
            let former=format!("{}{}",m.source,&name[m.destination.len()..]);
            if let Some(previous)=old.get(&former){
                // Unknown physical identity is not positive evidence of a move.
                if !previous.file_key.is_empty()&&previous.file_key==e.file_key{e.object_id=previous.object_id.clone();}
            }
            update(&t,&name,e)?;
        }
        for(name,e)in source{update(&t,&name,e)?;}
        let receipt=crate::moves::MoveReceipt{seq:number(&t,"seq")?};
        t.execute("INSERT INTO move_receipts VALUES (?1,?2,?3)",params![m.id,json(m)?,json(&receipt)?])?;
        t.execute("DELETE FROM meta WHERE key='pending_move'",[])?;prune_changes(&t)?;t.commit()?;Ok(())
    }
    pub fn recover(&mut self,w:&Workspace)->Result<()>{
        w.require_exclusive_owner()?;
        let pending=Self::pending_record(&self.db)?;
        crate::moves::recover(w,self)?;
        if let Some((raw,record))=pending{
            #[cfg(any(windows,target_os="linux",target_os="macos"))]
            let record=match record{
                PendingRecord::ServerCreate(v)=>{
                    let v=v.server_create_single_stage_v2;
                    let p=v.pending;
                    // This exact typed route never enters legacy hardlink/
                    // generic competing-writer settlement or cleanup.
                    let t=self.db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                    let (saved,_)=Self::pending_binding_at_finish(&t,&p,None)?;
                    ensure!(saved==raw,"v2 creation journal changed before recovery");
                    crate::server::server_single_stage::apply_new_create(w,&p,&v.intent)?;
                    t.commit()?;
                    self.finish_pending(&p,Some(w.inspect(&p.apply.path,None,true)?),w,None,Some(&raw))?;
                    return Ok(())
                }
                #[cfg(windows)]
                PendingRecord::ServerReplacement(tag)=>{
                    let v=tag.server_replacement_single_stage_v3;
                    let p=v.pending;
                    let t=self.db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                    let(saved,_)=Self::pending_binding_at_finish(&t,&p,None)?;
                    ensure!(saved==raw,"Server replacement pending changed before recovery");
                    crate::server::server_replacement_stage::recover_pending(w,&p,&v.intent)?;
                    t.commit()?;
                    self.finish_pending(&p,None,w,None,Some(&raw))?;
                    return Ok(())
                }
                #[cfg(windows)]
                PendingRecord::RestoreReplacement(tag)=>{
                    let v=tag.restore_replacement_v2;
                    let p=v.pending;
                    let t=self.db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                    let(saved,_)=Self::pending_binding_at_finish(&t,&p,Some(&v.request))?;
                    ensure!(saved==raw,"Server restore replacement pending changed before recovery");
                    crate::server::server_replacement_stage::recover_pending(w,&p,&v.intent)?;
                    t.commit()?;
                    self.finish_pending(&p,None,w,Some(&v.request),Some(&raw))?;
                    return Ok(())
                }
                other=>other
            };
            let (p,restore)=match record{
                #[cfg(any(windows,target_os="linux",target_os="macos"))]
                PendingRecord::ServerCreate(_)=>unreachable!("handled v2 creation above"),
                #[cfg(windows)]
                PendingRecord::ServerReplacement(_)=>unreachable!("handled v3 replacement above"),
                #[cfg(windows)]
                PendingRecord::RestoreReplacement(_)=>unreachable!("handled v2 restore replacement above"),
                PendingRecord::Restore(r)=>(r.restore_pending_v1.pending,Some(r.restore_pending_v1.request)),
                PendingRecord::Ordinary(p)=>(p,None),
            };
            // Exclude a competing database writer while replaying the exact
            // captured filesystem journal. Workspace's normal owner lock is
            // still required; the SQLite writer lease isn't a filesystem lock.
            let t=self.db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let(current_raw,_)=Self::pending_binding_at_finish(&t,&p,restore.as_ref())?;
            ensure!(current_raw==raw,"pending recovery journal changed before replay");
            if restore.is_none()&&p.mutation.is_none(){
                if p.apply.stage.starts_with(cloudsync_base::history_id::NATIVE_CLIENT_REPLACEMENT_STAGE_PREFIX){
                    // A durable native Client receipt is the only publication authority.
                    // Neither a generic rollback copy nor competing-writer settlement
                    // is permitted on any replay/held projection failure.
                    #[cfg(windows)]
                    {
                        ensure!(cloudsync_base::history_id::native_client_replacement_op(&p.apply.stage).is_some()
                            &&p.apply.old.kind=="file"&&p.apply.new.kind=="file"&&!p.apply.old.same(&p.apply.new),
                            "invalid native Client replacement pending; HOLD");
                        let(intent,receipt,_)=w.apply_native_client_replacement(&p.apply,&mut |_|Ok(()))?;
                        let owner=||->Result<()>{w.require_exclusive_owner()?;w.verify()};
                        let hold=intent.hold_projection_current(&receipt,w,&p.apply.old,&p.apply.new,&owner)?;
                        ensure!(hold.current().same(&p.apply.new),"native Client projection differs; HOLD");
                        t.commit()?;
                        self.finish_pending(&p,Some(p.apply.new.clone()),w,None,Some(&raw))?;
                        drop(hold);
                        // Existing Phase 7 reconciliation handles exact index commit ->
                        // Phase 8 separately, including a crash between these steps.
                        return Ok(())
                    }
                    #[cfg(not(windows))]
                    anyhow::bail!("native Client replacement pending is not qualified on this platform; HOLD");
                }
                if p.apply.old.kind=="file"&&p.apply.new.kind=="file"&&!p.apply.old.same(&p.apply.new)
                    &&p.apply.stage==format!("download-{}",digest(format!("{}\0{}",p.apply.path,p.apply.new.hash).as_bytes())){
                    anyhow::bail!("legacy Client replacement pending has no single-inode receipt; HOLD without full-copy replay");
                }
            }
            let applied={
                #[cfg(windows)]
                if let Some(q)=restore.as_ref(){
                    if p.apply.old.kind=="file"&&p.apply.new.kind=="file"&&!p.apply.old.same(&p.apply.new){
                        Self::restore_binding_at_finish(&t,&p,Some(q))?
                            .context("fresh restore journal not bound")
                            .and_then(|_|w.apply_fresh_server_restore(&p.apply))
                    }else{w.apply(&p.apply)}
                }else{w.apply(&p.apply)}
                #[cfg(not(windows))]
                w.apply(&p.apply)
            };
            if let Err(err)=applied{
                let path=w.path(&p.apply.path)?;
                let backup=w.work.join(&p.apply.backup);
                // The exact bound Apply above is the only authority for an
                // internal stage/destination pair. Do not classify that
                // expected temporary second link as a competing user edit.
                let mut current=w.inspect_apply_destination(&p.apply)?;
                if !current.exists()&&backup.is_file(){
                    w.independent_history_copy(&backup,&path,&p.apply.old,false,false)?;
                    sync_dir(path.parent().unwrap())?;
                    current=w.inspect_apply_destination(&p.apply)?;
                }
                if current.same(&p.apply.new){return Err(err);}
                if !current.exists()&&p.apply.old.exists(){return Err(err);}
                // An exact tagged restore failure with the verified prior file
                // still visible and no backup is not a competing write. Keep
                // its pending binding (and any staged bytes) without a receipt.
                if restore.is_some()&&!backup.exists()&&p.apply.old.kind=="file"&&p.apply.new.kind=="file"
                    &&current.same(&p.apply.old)&&!p.apply.old.file_key.is_empty()&&current.file_key==p.apply.old.file_key{
                    if let Some(q)=restore.as_ref(){
                        if Self::restore_binding_at_finish(&t,&p,Some(q)).ok().flatten().is_some()
                            &&p.apply.stage.strip_prefix("restore-").is_some_and(|id|id.len()==32&&id.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())){
                            return Err(err.context("tagged restore recovery retained unchanged prior file and pending stage"));
                        }
                    }
                }
                // A failed native upload with the previous file still visible
                // is not evidence of a competing write. A legacy upload has
                // no separate publish-candidate shield: clearing its journal
                // could expose its only complete staged bytes to expiry.
                // Preserve this exact upload pending record on the pre-apply
                // failure; do not turn an unchanged old file into success.
                if restore.is_none()&&p.apply.old.kind=="file"&&p.apply.new.kind=="file"&&current.same(&p.apply.old)
                    &&!p.apply.old.file_key.is_empty()&&current.file_key==p.apply.old.file_key{
                    if let Some(m)=&p.mutation{
                        if valid_hash(&m.id)&&m.path==p.apply.path&&m.basis==p.apply.old.revision
                            &&m.entry.same(&p.apply.new)&&meta(&t,"epoch")?.is_some_and(|epoch|epoch==m.epoch)
                            &&(p.apply.stage==format!("upload-{}",m.id)||p.apply.stage==format!("publish-{}",m.id)){
                            return Err(err.context("ordinary upload recovery retained unchanged prior file and pending stage"));
                        }
                    }
                }
                if restore.is_none()&&p.apply.old.kind=="file"&&p.apply.new.kind.is_empty()&&p.apply.new.valid()
                    &&p.apply.stage.is_empty()&&current.same(&p.apply.old)
                    &&!p.apply.old.file_key.is_empty()&&current.file_key==p.apply.old.file_key{
                    if let Some(m)=&p.mutation{
                        if valid_hash(&m.id)&&m.path==p.apply.path&&m.basis==p.apply.old.revision
                            &&m.entry.same(&p.apply.new)&&meta(&t,"epoch")?.is_some_and(|epoch|epoch==m.epoch){
                            return Err(err.context("ordinary tombstone recovery retained unchanged prior file and pending journal"));
                        }
                    }
                }
                // A missing/unqualified new independent publish marker cannot
                // establish the evidence shield after clearing the pending row.
                // Preserve the journal and original upload rather than expiry.
                if let Some(m)=&p.mutation{
                    if p.apply.stage==format!("publish-{}",m.id){
                        let candidate=std::fs::symlink_metadata(w.work.join(&p.apply.stage));
                        let ordinary=candidate.is_ok_and(|v|{
                            #[cfg(windows)] {use std::os::windows::fs::MetadataExt;if v.file_attributes()&0x400!=0{return false;}}
                            v.is_file()&&!v.file_type().is_symlink()
                        });
                        if !ordinary{return Err(err);}
                    }
                }
                // A competing writer owns the current path. Retain the stage and
                // retired version, and index the observed state without a receipt.
                let(current_raw,_)=Self::pending_binding_at_finish(&t,&p,restore.as_ref())?;
                ensure!(current_raw==raw,"pending recovery journal changed before settlement");
                if p.mutation.is_some(){update(&t,&p.apply.path,current)?;}
                Self::delete_bound_pending(&t,&raw)?;prune_changes(&t)?;t.commit()?;
                return Ok(());
            }
            // Successful apply releases the writer lease before the existing
            // finish transaction, which independently rechecks exact raw
            // identity and content before acknowledging; no blind clearing.
            t.commit()?;
            self.finish_pending(&p,Some(w.inspect_apply_destination(&p.apply)?),w,restore.as_ref(),Some(&raw))?;
            // A restarted native independent publication has no durable
            // physical identity for its stage. In particular apply's
            // already-visible fast path need not inspect that pathname.
            // The live receipt is valid, but it does not authorize deleting
            // an unknown object now at the stage name. Keep the candidate
            // marker and original upload/descriptor protected from expiry.
            // Ordinary live commit cleanup and legacy/restore recovery paths
            // retain their existing behavior.
            let retain_native_publish=restore.is_none()&&p.mutation.as_ref().is_some_and(|m|
                valid_hash(&m.id)&&p.apply.stage==format!("publish-{}",m.id));
            if !retain_native_publish&&!p.apply.stage.is_empty(){let _=std::fs::remove_file(w.work.join(&p.apply.stage));}
        }Ok(())
    }
    fn client_map(&self,scope:i64)->Result<Entries>{
        let mut q=self.db.prepare("SELECT path,entry FROM client_entries WHERE scope=?1 ORDER BY path")?;
        let mut rows=q.query([scope])?;let mut result=Entries::new();
        while let Some(r)=rows.next()?{let p:String=r.get(0)?;let v:String=r.get(1)?;result.insert(p,serde_json::from_str(&v)?);}Ok(result)
    }
    fn map_update(t:&Transaction,scope:i64,old:&Entries,next:&Entries)->Result<()>{
        let mut del=t.prepare_cached("DELETE FROM client_entries WHERE scope=?1 AND path=?2")?;
        let mut put=t.prepare_cached("INSERT INTO client_entries VALUES (?1,?2,?3) ON CONFLICT(scope,path) DO UPDATE SET entry=excluded.entry")?;
        // During migration the catalog may not yet exist. It is rebuilt once
        // from the migrated observation table when Index::open finishes.
        let catalog=scope==2&&t.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='content_paths')",[],|r|r.get::<_,bool>(0))?;
        for p in old.keys(){if !next.contains_key(p){del.execute(params![scope,p])?;if catalog{crate::catalog::set_path(t,p,&Entry::default())?;}}}
        for (p,e) in next{if old.get(p)!=Some(e){put.execute(params![scope,p,json(e)?])?;if catalog{crate::catalog::set_path(t,p,e)?;}}}Ok(())
    }
    pub fn client_state(&self)->Result<ClientState>{Ok(ClientState{epoch:meta(&self.db,"remote_epoch")?.unwrap_or_default(),seq:number(&self.db,"remote_seq")?,base:self.client_map(0)?,remote:self.client_map(1)?,observed:self.client_map(2)?})}
    pub fn save_remote(&self,old:&Entries,next:&Entries,epoch:&str,seq:u64)->Result<()>{
        if old==next&&meta(&self.db,"remote_epoch")?.as_deref()==Some(epoch)&&number(&self.db,"remote_seq")?==seq{return Ok(());}
        let t=self.db.unchecked_transaction()?;Self::map_update(&t,1,old,next)?;set(&t,"remote_epoch",epoch)?;set(&t,"remote_seq",&seq.to_string())?;crate::clientdb::set_checkpoint(&t,None)?;t.commit()?;Ok(())
    }
    pub fn apply_remote_page(&self,epoch:&str,after:u64,changes:&[Change])->Result<()>{
        self.apply_remote_page_checked(epoch,after,changes,None)
    }
    pub fn apply_remote_page_checked(&self,epoch:&str,after:u64,changes:&[Change],checkpoint:Option<&str>)->Result<()>{
        ensure!(meta(&self.db,"remote_epoch")?.as_deref()==Some(epoch)&&number(&self.db,"remote_seq")?==after,"remote cursor changed");
        let t=self.db.unchecked_transaction()?;
        let mut seq=after;
        {
            let mut put=t.prepare_cached("INSERT INTO client_entries VALUES(1,?1,?2) ON CONFLICT(scope,path) DO UPDATE SET entry=excluded.entry")?;
            let mut del=t.prepare_cached("DELETE FROM client_entries WHERE scope=1 AND path=?1")?;
            for ch in changes{
                ensure!(ch.seq==seq.checked_add(1).context("journal sequence overflow")?&&valid_path(&ch.path)&&ch.entry.valid(),"invalid change");
                if ch.entry.exists(){put.execute(params![ch.path,json(&ch.entry)?])?;}else{del.execute([&ch.path])?;}
                seq=ch.seq;
            }
        }
        set(&t,"remote_seq",&seq.to_string())?;
        crate::clientdb::set_checkpoint(&t,checkpoint)?;
        crate::range_tree::refresh(&t,crate::range_tree::REMOTE)?;
        t.commit()?;Ok(())
    }
    pub fn save_observed_delta(&self,removed:&[String],added:&Entries)->Result<()>{
        let t=self.db.unchecked_transaction()?;
        {
            let mut put=t.prepare_cached("INSERT INTO client_entries VALUES(2,?1,?2) ON CONFLICT(scope,path) DO UPDATE SET entry=excluded.entry")?;
            let mut del=t.prepare_cached("DELETE FROM client_entries WHERE scope=2 AND path=?1")?;
            for p in removed{del.execute([p])?;crate::catalog::set_path(&t,p,&Entry::default())?;}
            for (p,e) in added{put.execute(params![p,json(e)?])?;crate::catalog::set_path(&t,p,e)?;}
        }
        t.commit()?;Ok(())
    }
    pub fn save_observed(&self,old:&Entries,next:&Entries)->Result<()>{
        if old==next{return Ok(());}let t=self.db.unchecked_transaction()?;Self::map_update(&t,2,old,next)?;t.commit()?;Ok(())
    }
    pub fn recent_activity(&self)->Result<Vec<Activity>>{
        let mut q=self.db.prepare("SELECT entry FROM activity ORDER BY id DESC LIMIT 100")?;
        let rows=q.query_map([],|r|r.get::<_,String>(0))?;
        let mut result=Vec::new();for row in rows{result.push(serde_json::from_str(&row?)?);}
        result.reverse();Ok(result)
    }
    pub fn record_activity(&self,a:&Activity)->Result<()>{
        let t=self.db.unchecked_transaction()?;
        t.execute("INSERT INTO activity(entry) VALUES (?1)",[json(a)?])?;
        t.execute("DELETE FROM activity WHERE id <= (SELECT MAX(id)-100 FROM activity)",[])?;
        t.commit()?;Ok(())
    }
    pub fn operation(&self,epoch:&str,p:&str,basis:u64,e:&Entry)->Result<Mutation>{
        let mut target=e.wire();target.modified=0;target.revision=0;target.object_id.clear();
        let fingerprint=digest(&serde_json::to_vec(&(epoch,p,basis,&target))?);
        let old:Option<(String,String)>=self.db.query_row("SELECT fingerprint,mutation FROM client_operations WHERE path=?1",[p],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        if let Some((f,m))=old{if f==fingerprint{return Ok(serde_json::from_str(&m)?);}}
        let mutation=Mutation{id:digest(new_id().as_bytes()),path:p.into(),epoch:epoch.into(),basis,entry:target};
        self.db.execute("INSERT INTO client_operations VALUES (?1,?2,?3) ON CONFLICT(path) DO UPDATE SET fingerprint=excluded.fingerprint,mutation=excluded.mutation",params![p,fingerprint,json(&mutation)?])?;
        Ok(mutation)
    }
    pub fn save_base(&self,p:&str,e:&Entry)->Result<()>{self.save_reconciled(p,e,None)}
    pub fn save_reconciled(&self,p:&str,e:&Entry,actual:Option<&Entry>)->Result<()>{
        let t=self.db.unchecked_transaction()?;
        if e.exists(){t.execute("INSERT INTO client_entries VALUES (0,?1,?2) ON CONFLICT(scope,path) DO UPDATE SET entry=excluded.entry",params![p,json(e)?])?;}
        else{t.execute("DELETE FROM client_entries WHERE scope=0 AND path=?1",[p])?;}
        if let Some(actual)=actual{
            if actual.exists(){t.execute("INSERT INTO client_entries VALUES (2,?1,?2) ON CONFLICT(scope,path) DO UPDATE SET entry=excluded.entry",params![p,json(actual)?])?;}
            else{t.execute("DELETE FROM client_entries WHERE scope=2 AND path=?1",[p])?;}
            crate::catalog::set_path(&t,p,actual)?;
        }
        t.execute("DELETE FROM client_operations WHERE path=?1",[p])?;
        t.commit()?;Ok(())
    }
}

#[cfg(test)]
pub(crate) mod scan_clock_tests{
    use super::*;
    pub(crate) const SECOND:u64=1_000_000_000;
    fn write(w:&Workspace,bytes:&[u8],time:u64){write_to(w,"a.txt",bytes,time);}
    pub(crate) fn write_to(w:&Workspace,name:&str,bytes:&[u8],time:u64){
        std::fs::write(w.root.join(name),bytes).unwrap();
        std::fs::File::options().write(true).open(w.root.join(name)).unwrap()
            .set_modified(std::time::UNIX_EPOCH+std::time::Duration::from_nanos(time)).unwrap();
    }
    /// Runs every scenario with the scan of the server or the one of the client.
    pub(crate) fn scenarios(scan:fn(&Workspace,&mut Index)->Result<()>,known:fn(&Index)->Entry){
        let start=1_700_000_000*SECOND;
        let open=||{
            let t=tempfile::tempdir().unwrap();let root=t.path().join("root");std::fs::create_dir(&root).unwrap();
            let w=Workspace::open(&root,&t.path().join("state")).unwrap();
            let mut db=Index::open(&w.state.join("index.db"),&w.root).unwrap();
            w.set_disk_time(start);write(&w,b"one",start);scan(&w,&mut db).unwrap();
            (t,w,db)
        };
        // How many files the scan at this time read. It must know this content.
        let reads=|w:&Workspace,db:&mut Index,time:u64,content:&[u8]|{
            w.take_files_read();w.set_disk_time(time);scan(w,db).unwrap();
            assert_eq!(known(db).hash,digest(content),"{}",String::from_utf8_lossy(content));
            w.take_files_read()
        };
        {
            // Two edits in one step of the clock with a scan in between.
            let (_t,w,mut db)=open();
            write(&w,b"two",start);
            assert_eq!(reads(&w,&mut db,start+3*SECOND,b"two"),1);
            assert_eq!(reads(&w,&mut db,start+4*SECOND,b"two"),0,"read once more, then known");
            // Also after a restart.
            drop(db);let root=w.root.clone();let state=w.state.clone();drop(w);
            let w=Workspace::open(&root,&state).unwrap();
            let mut db=Index::open(&w.state.join("index.db"),&w.root).unwrap();
            assert_eq!(reads(&w,&mut db,start+5*SECOND,b"two"),0);
        }
        {
            // A clock that was set back gives an edit the old time again.
            let (_t,w,mut db)=open();
            assert_eq!(reads(&w,&mut db,start+100*SECOND,b"one"),1);
            write(&w,b"two",start);
            assert_eq!(reads(&w,&mut db,start,b"two"),1);
        }
        {
            // A wrong date far in the future does not cost a read each time.
            let (_t,w,mut db)=open();
            write(&w,b"two",start+3600*SECOND);
            assert_eq!(reads(&w,&mut db,start+10*SECOND,b"two"),1);
            for i in 11..14{assert_eq!(reads(&w,&mut db,start+i*SECOND,b"two"),0);}
        }
        {
            // A program from before this value updates the entries only.
            let (_t,w,mut db)=open();
            assert_eq!(reads(&w,&mut db,start+10*SECOND,b"one"),1);
            let stored=last_scan(&db.db).unwrap();
            write(&w,b"two",start+20*SECOND);
            assert_eq!(reads(&w,&mut db,start+20*SECOND,b"two"),1);
            set(&db.db,LAST_SCAN,&stored.unwrap().to_string()).unwrap();
            write(&w,b"six",start+20*SECOND);
            assert_eq!(reads(&w,&mut db,start+30*SECOND,b"six"),1);
            assert_eq!(reads(&w,&mut db,start+40*SECOND,b"six"),0);
            // Its own index is trusted once more. Nothing tells when it was written.
            db.db.execute("DELETE FROM meta WHERE key=?1",[LAST_SCAN]).unwrap();
            assert_eq!(reads(&w,&mut db,start+50*SECOND,b"six"),0);
            assert_eq!(last_scan(&db.db).unwrap(),Some(start+50*SECOND));
        }
        {
            // A scan whose result is lost proves nothing.
            let (_t,w,mut db)=open();
            db.db.execute_batch("CREATE TEMP TRIGGER lost BEFORE UPDATE ON main.meta WHEN NEW.key='last_scan' BEGIN SELECT RAISE(ABORT,'lost'); END;").unwrap();
            w.set_disk_time(start+3*SECOND);
            assert!(scan(&w,&mut db).is_err());
            db.db.execute_batch("DROP TRIGGER temp.lost").unwrap();
            write(&w,b"two",start);
            assert_eq!(reads(&w,&mut db,start+4*SECOND,b"two"),1);
        }
    }
    #[test]
    fn the_server_scan_reads_a_fresh_file_again(){
        scenarios(|w,db|db.observe_filesystem(w,false).map(|_|()),|db|db.entry("a.txt").unwrap());
    }
}
#[cfg(test)]
mod indexed_observation_tests{
    use super::*;
    #[test]
    fn shared_range_digest_preserves_original_wire_bytes()->Result<()> {
        let records=[
            ("a",Entry{modified:42,file_key:"local-dir".into(),revision:7,object_id:"dir-id".into(),..Entry::directory()}),
            ("a/file",Entry{kind:"file".into(),hash:digest(b"synthetic file"),size:14,revision:8,modified:99,object_id:"file-id".into(),file_key:"local-file".into()}),
            ("research/科研-_%",Entry{revision:9,..Entry::default()}),
        ];
        let mut actual=blake3::Hasher::new();
        let mut original=blake3::Hasher::new();
        for (path,entry) in records {
            let mut wire=entry.wire();wire.modified=0;
            original.update(&(path.len() as u64).to_le_bytes());
            original.update(path.as_bytes());
            original.update(&serde_json::to_vec(&wire)?);
            hash_range_entry(&mut actual,path,&entry)?;
            assert_eq!(actual.finalize(),original.finalize());
        }
        Ok(())
    }
    #[test]
    fn move_finish_preserves_only_proven_child_identity(){
        let t=tempfile::tempdir().unwrap();
        let mut db=Index::open(&t.path().join("index.db"),t.path()).unwrap();
        let dir=Entry{file_key:"known-directory".into(),..Entry::directory()};
        let file=|key:&str|Entry{kind:"file".into(),hash:digest(b"ordinary fixture"),size:16,file_key:key.into(),..Entry::default()};
        db.observe_scan(Entries::from([
            ("old".into(),dir.clone()),
            ("old/known".into(),file("known-child")),
            ("old/unknown".into(),file("")),
        ])).unwrap();
        let old=db.subtree_entries("old").unwrap();
        let known_id=old["old/known"].object_id.clone();
        let unknown_id=old["old/unknown"].object_id.clone();
        let m=crate::moves::MoveRequest{id:digest(b"ordinary synthetic move"),epoch:db.epoch().unwrap(),
            source:"old".into(),destination:"new".into(),basis:crate::moves::digest_tree(&old,"old",true)};
        let pending=crate::moves::MovePending{request:m.clone(),file_key:dir.file_key.clone()};
        db.prepare_move(&pending).unwrap();
        db.finish_move(&pending,&old,Entries::from([
            ("new".into(),dir),
            ("new/known".into(),file("known-child")),
            ("new/unknown".into(),file("")),
        ]),Entries::new()).unwrap();
        assert!(db.subtree_entries("old").unwrap().is_empty());
        assert_eq!(db.entry("new").unwrap().object_id,old["old"].object_id);
        assert_eq!(db.entry("new/known").unwrap().object_id,known_id);
        let unknown=db.entry("new/unknown").unwrap();
        assert!(!unknown.object_id.is_empty());
        assert_ne!(unknown.object_id,unknown_id);
        assert_eq!(unknown.hash,old["old/unknown"].hash);
        assert_eq!(db.resolve_file("old/known",&old["old/known"].hash,Some(&known_id)).unwrap().0,"new/known");
        assert!(db.resolve_file("old/unknown",&unknown.hash,Some(&unknown_id)).is_err());
        assert_eq!(db.move_receipt(&m).unwrap().unwrap().seq,db.seq().unwrap());
        assert!(db.pending_move().unwrap().is_none());
    }
    #[cfg(windows)]
    #[test]
    fn ordinary_finish_revalidates_stale_observation_and_holds_live_writer_exclusion(){
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE};
        for stale in [true,false]{
            let t=tempfile::tempdir().unwrap();
            let root=t.path().join("files");let state=t.path().join("state");
            std::fs::create_dir(&root).unwrap();
            let w=Workspace::open(&root,&state).unwrap();
            let live=root.join("file");cloudsync_base::managed_local_security::fixture_create_owned_index_live_import(&t,b"before").unwrap();
            let index=state.join("index.db");let mut db=Index::open(&index,&w.root).unwrap();
            db.observe_scan(w.scan(&Entries::new(),true).unwrap()).unwrap();
            let old=db.entry("file").unwrap();let seq=db.seq().unwrap();let epoch=db.epoch().unwrap();
            let new=manifest(&b"wanted"[..]).unwrap().entry();
            let m=Mutation{id:digest(b"ordinary stale observation synthetic"),path:"file".into(),
                epoch:epoch.clone(),basis:old.revision,entry:new.clone()};
            let pending=Pending{apply:Apply{path:"file".into(),old:old.clone(),new:new.clone(),
                stage:format!("publish-{}",m.id),backup:format!("retired-{}",new_id())},mutation:Some(m.clone())};
            let original=w.work.join(format!("upload-{}",m.id));
            let publish=w.work.join(&pending.apply.stage);let backup=w.work.join(&pending.apply.backup);
            let history_id=crate::storage::independent_history_id(&pending.apply.backup).unwrap();
            cloudsync_base::managed_local_security::fixture_create_owned_index_source(&t,&w,&original,b"wanted").unwrap();
            let original_id=file_key(&original,&std::fs::metadata(&original).unwrap());
            assert!(!original_id.is_empty());
            w.independent_history_copy(&original,&publish,&new.wire(),false,false).unwrap();
            db.prepare(&pending).unwrap();w.apply(&pending.apply).unwrap();
            let observed=w.inspect("file",None,true).unwrap();assert!(observed.same(&new));
            assert!(!observed.file_key.is_empty());
            // Same-size edit after successful inspect, or an open writable
            // handle that allows reads but denies the new read-only lease.
            let writer=if stale{std::fs::write(&live,b"edited").unwrap();None}
                else{Some(std::fs::OpenOptions::new().write(true)
                    .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE).open(&live).unwrap())};
            let err=db.finish(&pending,observed.clone(),&w).unwrap_err();
            assert!(err.to_string().contains("ordinary acknowledgement"));
            assert_eq!(json(&db.pending().unwrap().unwrap()).unwrap(),json(&pending).unwrap());
            assert!(db.receipt(&m).unwrap().is_none());assert_eq!(db.seq().unwrap(),seq);
            assert_eq!(db.entry("file").unwrap(),old);
            assert_eq!(std::fs::read(&original).unwrap(),b"wanted");
            assert_eq!(file_key(&original,&std::fs::metadata(&original).unwrap()),original_id);
            assert_eq!(std::fs::read(&backup).unwrap(),b"before");
            drop(writer);
            if stale{
                drop(db);drop(w);
                let w=Workspace::open(&root,&state).unwrap();
                let mut db=Index::open(&index,&w.root).unwrap();
                db.recover(&w).unwrap();
                assert!(db.pending().unwrap().is_none());assert!(db.receipt(&m).unwrap().is_none());
                assert_eq!(db.seq().unwrap(),seq+1);
                assert_eq!(std::fs::read(&live).unwrap(),b"edited");
                assert_eq!(std::fs::read(&publish).unwrap(),b"edited");
                assert_eq!(std::fs::read(&original).unwrap(),b"wanted");
                assert!(crate::storage::version(&db,&history_id).is_err());
            }else{
                let fresh=w.inspect("file",None,true).unwrap();
                let lease=w.hold_ordinary_publish_readback("file",&new,&fresh).unwrap();
                assert!(std::fs::OpenOptions::new().write(true)
                    .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE).open(&live).is_err());
                drop(lease);
                TEST_ORDINARY_PUBLISH_PRECOMMIT.with(|armed|assert!(!armed.replace(true)));
                let ack=db.finish(&pending,fresh,&w).unwrap();
                TEST_ORDINARY_PUBLISH_PRECOMMIT.with(|armed|assert!(!armed.get(),"real precommit hook did not execute"));
                // Commit has completed and explicitly dropped the lease.
                let writer=std::fs::OpenOptions::new().write(true)
                    .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE).open(&live).unwrap();
                drop(writer);
                assert!(ack.same(&new));assert!(db.receipt(&m).unwrap().is_some());
                assert!(db.pending().unwrap().is_none());
                assert_eq!(std::fs::read(&live).unwrap(),b"wanted");
            }
        }
    }
    #[cfg(windows)]
    #[test]
    fn typed_restore_finish_revalidates_and_holds_live_writer_exclusion(){
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE};
        for stale in [true,false]{
            let t=tempfile::tempdir().unwrap();
            let root=t.path().join("files");let state=t.path().join("state");
            std::fs::create_dir(&root).unwrap();
            let w=Workspace::open(&root,&state).unwrap();let live=root.join("file");
            cloudsync_base::managed_local_security::fixture_create_owned_index_live_import(&t,b"wanted").unwrap();
            let index=state.join("index.db");let mut db=Index::open(&index,&w.root).unwrap();
            db.observe_scan(w.scan(&Entries::new(),true).unwrap()).unwrap();
            let initial=db.entry("file").unwrap();let epoch=db.epoch().unwrap();
            let before=manifest(&b"before"[..]).unwrap().entry();
            let first=Mutation{id:digest(b"synthetic history creation"),path:"file".into(),epoch:epoch.clone(),basis:initial.revision,entry:before.clone()};
            let first_pending=Pending{apply:Apply{path:"file".into(),old:initial,new:before.clone(),
                stage:format!("publish-{}",first.id),backup:format!("retired-{}",new_id())},mutation:Some(first)};
            let source=w.work.join("fixture-source");let first_stage=w.work.join(&first_pending.apply.stage);
            cloudsync_base::managed_local_security::fixture_create_owned_index_source(&t,&w,&source,b"before").unwrap();
            w.independent_history_copy(&source,&first_stage,&before.wire(),false,false).unwrap();
            let history_id=crate::storage::independent_history_id(&first_pending.apply.backup).unwrap();
            db.prepare(&first_pending).unwrap();w.apply(&first_pending.apply).unwrap();
            db.finish(&first_pending,w.inspect("file",None,true).unwrap(),&w).unwrap();
            std::fs::remove_file(&first_stage).unwrap();
            let old=db.entry("file").unwrap();let seq=db.seq().unwrap();
            let version=crate::storage::version(&db,&history_id).unwrap();
            let history=w.work.join(format!("retired-{history_id}"));
            assert_eq!(std::fs::read(&history).unwrap(),b"wanted");
            let q=RestoreQuery{id:history_id.clone(),operation:digest(b"synthetic typed restore"),epoch:epoch.clone(),basis:old.revision,path:Some("file".into())};
            let m=Mutation{id:q.operation.clone(),path:"file".into(),epoch,basis:old.revision,entry:version.entry.clone()};
            let pending=Pending{apply:Apply{path:"file".into(),old:old.clone(),new:version.entry.clone(),
                stage:format!("restore-{}",new_id()),backup:format!("retired-{}",new_id())},mutation:Some(m)};
            let stage=w.work.join(&pending.apply.stage);let backup=w.work.join(&pending.apply.backup);
            let mut from=crate::storage::download_file(&w,&version).unwrap();
            let mut to=std::fs::OpenOptions::new().create_new(true).write(true).open(&stage).unwrap();
            std::io::copy(&mut from,&mut to).unwrap();to.sync_all().unwrap();drop(to);drop(from);
            db.prepare_restore(&pending,&q).unwrap();w.apply(&pending.apply).unwrap();
            let observed=w.inspect("file",None,true).unwrap();assert!(observed.same(&version.entry));
            let writer=if stale{std::fs::write(&live,b"edited").unwrap();None}else{
                Some(std::fs::OpenOptions::new().write(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE).open(&live).unwrap())};
            let error=db.finish_restore(&pending,observed,&w,&q).unwrap_err();
            assert!(error.to_string().contains("restored content differs before acknowledgement"));
            assert_eq!(json(&db.pending().unwrap().unwrap()).unwrap(),json(&pending).unwrap());
            assert!(db.restore_receipt(&q).unwrap().is_none());assert_eq!(db.seq().unwrap(),seq);
            assert_eq!(db.entry("file").unwrap(),old);assert_eq!(std::fs::read(&history).unwrap(),b"wanted");
            assert_eq!(std::fs::read(&backup).unwrap(),b"before");drop(writer);
            if stale{
                drop(db);drop(w);
                let w=Workspace::open(&root,&state).unwrap();let mut db=Index::open(&index,&w.root).unwrap();
                db.recover(&w).unwrap();
                assert!(db.pending().unwrap().is_none()&&db.restore_receipt(&q).unwrap().is_none());
                assert_eq!(std::fs::read(&live).unwrap(),b"edited");
                assert_eq!(std::fs::read(&history).unwrap(),b"wanted");
                assert_eq!(std::fs::read(&backup).unwrap(),b"before");
            }else{
                TEST_ORDINARY_PUBLISH_PRECOMMIT.with(|armed|assert!(!armed.replace(true)));
                let ack=db.finish_restore(&pending,w.inspect("file",None,true).unwrap(),&w,&q).unwrap();
                TEST_ORDINARY_PUBLISH_PRECOMMIT.with(|armed|assert!(!armed.get(),"restore precommit lease hook did not execute"));
                assert!(ack.same(&version.entry));assert!(db.pending().unwrap().is_none());
                let (target,saved)=db.restore_receipt(&q).unwrap().unwrap();assert_eq!(target,"file");assert_eq!(saved,ack.wire());
                let writer=std::fs::OpenOptions::new().write(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE).open(&live).unwrap();drop(writer);
                assert_eq!(std::fs::read(&live).unwrap(),b"wanted");
                assert_eq!(std::fs::read(&history).unwrap(),b"wanted");
            }
        }
    }
    #[cfg(any(windows,unix))]
    #[test]
    fn ordinary_finish_rejects_post_apply_changed_content_and_recovers_without_receipt(){
        for changed in [false,true]{
            let t=tempfile::tempdir().unwrap();
            let root=t.path().join("files");let state=t.path().join("state");
            std::fs::create_dir(&root).unwrap();
            let w=Workspace::open(&root,&state).unwrap();
            let live=root.join("file");
            #[cfg(windows)]
            cloudsync_base::managed_local_security::fixture_create_owned_index_live_import(&t,b"before").unwrap();
            #[cfg(not(windows))]
            std::fs::write(&live,b"before").unwrap();
            let index=state.join("index.db");let mut db=Index::open(&index,&w.root).unwrap();
            db.observe_scan(w.scan(&Entries::new(),true).unwrap()).unwrap();
            let old=db.entry("file").unwrap();let seq=db.seq().unwrap();let epoch=db.epoch().unwrap();
            let new=manifest(&b"wanted"[..]).unwrap().entry();
            let m=Mutation{id:digest(b"ordinary synthetic publication"),path:"file".into(),
                epoch:epoch.clone(),basis:old.revision,entry:new.clone()};
            let pending=Pending{apply:Apply{path:"file".into(),old:old.clone(),new:new.clone(),
                stage:format!("publish-{}",m.id),backup:format!("retired-{}",new_id())},mutation:Some(m.clone())};
            let stage=w.work.join(format!("upload-{}",m.id));let publish=w.work.join(&pending.apply.stage);
            let backup=w.work.join(&pending.apply.backup);
            let history_id=crate::storage::independent_history_id(&pending.apply.backup).unwrap();
            let history=w.work.join(format!("retired-{history_id}"));
            #[cfg(windows)]
            cloudsync_base::managed_local_security::fixture_create_owned_index_source(&t,&w,&stage,b"wanted").unwrap();
            #[cfg(not(windows))]
            std::fs::write(&stage,b"wanted").unwrap();
            std::fs::OpenOptions::new().write(true).open(&stage).unwrap().sync_all().unwrap();
            let original_id=file_key(&stage,&std::fs::metadata(&stage).unwrap());assert!(!original_id.is_empty());
            w.independent_history_copy(&stage,&publish,&new.wire(),false,false).unwrap();
            assert_ne!(file_key(&publish,&std::fs::metadata(&publish).unwrap()),original_id);
            db.prepare(&pending).unwrap();w.apply(&pending.apply).unwrap();
            assert_ne!(file_key(&live,&std::fs::metadata(&live).unwrap()),original_id);
            assert_eq!(std::fs::read(&live).unwrap(),b"wanted");
            assert_eq!(std::fs::read(&backup).unwrap(),b"before");
            assert_eq!(std::fs::read(&history).unwrap(),b"before");
            if changed{std::fs::write(&live,b"edited").unwrap();}
            let observed=w.inspect("file",None,true).unwrap();
            if changed{
                assert!(!observed.same(&new));assert_eq!(observed.size,new.size);
                assert_eq!(std::fs::read(&stage).unwrap(),b"wanted");assert_eq!(std::fs::read(&publish).unwrap(),b"edited"); // only publish candidate aliases live
                let err=db.finish(&pending,observed.clone(),&w).unwrap_err();
                assert!(err.to_string().contains("ordinary acknowledgement"));
                assert_eq!(json(&db.pending().unwrap().unwrap()).unwrap(),json(&pending).unwrap());
                assert!(db.receipt(&m).unwrap().is_none());
                assert_eq!(db.seq().unwrap(),seq);assert_eq!(db.entry("file").unwrap(),old);
                assert_eq!(db.epoch().unwrap(),epoch);
                assert!(crate::storage::version(&db,&history_id).is_err()); // no false history row
                drop(db);drop(w);
                let w=Workspace::open(&root,&state).unwrap();
                let mut db=Index::open(&index,&w.root).unwrap();db.recover(&w).unwrap();
                assert!(db.pending().unwrap().is_none());assert!(db.receipt(&m).unwrap().is_none());
                assert_eq!(db.seq().unwrap(),seq+1);assert_eq!(db.epoch().unwrap(),epoch);
                assert!(db.entry("file").unwrap().same(&observed));
                assert_eq!(std::fs::read(&live).unwrap(),b"edited");
                assert_eq!(std::fs::read(&stage).unwrap(),b"wanted");assert_eq!(std::fs::read(&publish).unwrap(),b"edited");assert_eq!(file_key(&stage,&std::fs::metadata(&stage).unwrap()),original_id);
                assert_eq!(std::fs::read(&backup).unwrap(),b"before");
                assert_eq!(std::fs::read(&history).unwrap(),b"before");
            }else{
                let ack=db.finish(&pending,observed,&w).unwrap();
                assert!(ack.same(&new));assert_eq!(db.receipt(&m).unwrap().unwrap(),ack.wire());
                assert!(db.pending().unwrap().is_none());assert_eq!(db.seq().unwrap(),seq+1);
                assert_eq!(crate::storage::version(&db,&history_id).unwrap().entry.hash,old.hash);
                assert_eq!(std::fs::read(&live).unwrap(),b"wanted");
            }
        }
    }
    #[test]
    fn partial_observation_uses_identity_and_path_indexes(){
        let t=tempfile::tempdir().unwrap();
        let db=Index::open(&t.path().join("index.db"),t.path()).unwrap();
        db.db.execute_batch("CREATE TEMP TABLE scan_remove(path TEXT PRIMARY KEY) WITHOUT ROWID;
            CREATE TEMP TABLE scan_stage(path TEXT PRIMARY KEY,folded TEXT UNIQUE,file_key TEXT) WITHOUT ROWID;
            CREATE INDEX scan_stage_key ON scan_stage(file_key);").unwrap();
        let plan=|sql:&str,args:&[&dyn rusqlite::ToSql]|{
            let mut q=db.db.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let rows=q.query_map(args,|r|r.get::<_,String>(3)).unwrap();
            rows.collect::<rusqlite::Result<Vec<_>>>().unwrap()
        };
        let collision=plan(PARTIAL_COLLISION_SQL,&[&"a",&"A"]);
        assert!(collision.iter().any(|s|s.contains("SEARCH")&&s.contains("entries_folded_path")),"{collision:?}");
        let admission=plan(ADMISSION_COLLISION_SQL,&[&"a",&"A"]);
        assert!(admission.iter().any(|s|s.contains("SEARCH")&&s.contains("entries_folded_path")),"{admission:?}");
        for sql in [PARTIAL_MOVE_SQL,FULL_MOVE_SQL]{
            let move_plan=plan(sql,&[&"a:1"]);
            assert!(move_plan.iter().any(|s|s.contains("SEARCH")&&s.contains("entries_file_key")),"{move_plan:?}");
            assert!(move_plan.iter().any(|s|s.contains("SEARCH")&&s.contains("scan_stage_key")),"{move_plan:?}");
        }
    }
}

// Native current indexed metadata only. It does not establish a managed
// catalog/processor-policy mapping, nor certify that a local file is hydrated.
// The ordinary server token protects this metadata exactly as its snapshot.
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
#[doc(hidden)] pub struct NativePreviewQuery{
 pub epoch:String,pub seq:u64,pub checkpoint:String,pub path:String,
 pub object_id:String,pub directory_id:String,pub parent_id:String,
 pub revision:u64,pub hash:String,pub size:u64,pub modified:u64,
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
#[doc(hidden)] pub struct NativeIndexedPreview{
 pub query:NativePreviewQuery,pub item:Entry,pub directory:Entry,pub parent:Entry,
}
fn native_preview_id(s:&str)->bool{s.len()==32&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
impl NativePreviewQuery{
 #[doc(hidden)] pub fn paths(&self)->Result<(&str,&str)>{
  ensure!(cloudsync_formats::desktop_preview::valid_path(&self.path)&&native_preview_id(&self.epoch)&&self.seq>0&&
   valid_hash(&self.checkpoint)&&valid_hash(&self.hash)&&self.revision>0&&self.revision<=self.seq&&[&self.object_id,&self.directory_id,&self.parent_id].iter().all(|x|native_preview_id(x))&&
   self.object_id!=self.directory_id&&self.object_id!=self.parent_id&&self.directory_id!=self.parent_id,
   "invalid Native preview observation request");
  let (dir,_)=self.path.rsplit_once('/').context("explicit preview directory unavailable")?;
  let (parent,_)=dir.rsplit_once('/').context("explicit preview parent unavailable")?;
  Ok((dir,parent))
 }
}
impl NativeIndexedPreview{
 #[doc(hidden)] pub fn check(&self,q:&NativePreviewQuery)->Result<()>{
  q.paths()?;
  ensure!(self.query==*q&&self.item.kind=="file"&&self.directory.kind=="dir"&&self.parent.kind=="dir"&&
   self.item.object_id==q.object_id&&self.directory.object_id==q.directory_id&&self.parent.object_id==q.parent_id&&
   self.item.revision==q.revision&&self.item.hash==q.hash&&self.item.size==q.size&&self.item.modified==q.modified&&
   [&self.item,&self.directory,&self.parent].iter().all(|e|e.valid()&&e.revision>0&&e.revision<=q.seq&&e.file_key.is_empty()),
   "Native preview observation identity mismatch");
  Ok(())
 }
}
impl Index{
 #[doc(hidden)] pub fn native_indexed_preview(&self,q:&NativePreviewQuery)->Result<NativeIndexedPreview>{
  let (dir,parent)=q.paths()?;
  ensure!(self.pending()?.is_none()&&self.pending_move()?.is_none(),"Native observation has unresolved owner work");
  ensure!(self.epoch()?==q.epoch&&self.seq()?==q.seq&&self.history_checkpoint(q.seq)?.as_deref()==Some(q.checkpoint.as_str()),
   "Native preview observation is stale");
  // Exact current names only. Do not use resolve_file (rename fallback) or
  // access any bytes of the original file.
  let v=NativeIndexedPreview{query:q.clone(),item:self.entry(&q.path)?.wire(),directory:self.entry(dir)?.wire(),parent:self.entry(parent)?.wire()};
  v.check(q)?;
  ensure!(self.epoch()?==q.epoch&&self.seq()?==q.seq&&self.history_checkpoint(q.seq)?.as_deref()==Some(q.checkpoint.as_str())&&
   self.pending()?.is_none()&&self.pending_move()?.is_none(),"Native preview observation changed");
  Ok(v)
 }
}

#[cfg(test)]
#[test]
fn native_indexed_preview_exact_metadata_refuses_stale_rename_and_delete(){
 #[cfg(windows)]
 assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
 let t=tempfile::tempdir().unwrap();let root=t.path().join("files");let state=t.path().join("state");
 std::fs::create_dir(&root).unwrap();std::fs::create_dir_all(root.join("Projects/Docs")).unwrap();
 std::fs::write(root.join("Projects/Docs/Photo.PNG"),b"ordinary source witness").unwrap();
 let w=Workspace::open(&root,&state).unwrap();let mut db=Index::open(&w.state.join("index.db"),&w.root).unwrap();
 db.observe_scan(w.scan(&Entries::new(),true).unwrap()).unwrap();
 let query=|db:&Index,path:&str|{
  let item=db.entry(path).unwrap();
  NativePreviewQuery{epoch:db.epoch().unwrap(),seq:db.seq().unwrap(),checkpoint:db.history_checkpoint(db.seq().unwrap()).unwrap().unwrap(),
   path:path.into(),object_id:db.entry(path).unwrap().object_id,directory_id:db.entry("Projects/Docs").unwrap().object_id,
   parent_id:db.entry("Projects").unwrap().object_id,revision:item.revision,hash:item.hash,size:item.size,modified:item.modified}
 };
 let q=query(&db,"Projects/Docs/Photo.PNG");let observed=db.native_indexed_preview(&q).unwrap();
 assert_eq!(observed.item.hash,digest(b"ordinary source witness"));assert_eq!(observed.item.size,b"ordinary source witness".len() as u64);
 assert_eq!(observed.item.modified,db.entry(&q.path).unwrap().modified);
 assert_eq!(db.native_indexed_preview(&q).unwrap(),observed);
 let mut bad=q.clone();bad.epoch="0".repeat(32);assert!(db.native_indexed_preview(&bad).is_err());
 let mut bad=q.clone();bad.checkpoint="0".repeat(64);assert!(db.native_indexed_preview(&bad).is_err());
 let mut bad=q.clone();bad.object_id="0".repeat(32);assert!(db.native_indexed_preview(&bad).is_err());
 let mut bad=q.clone();bad.directory_id="0".repeat(32);assert!(db.native_indexed_preview(&bad).is_err());
 let mut bad=q.clone();bad.hash="0".repeat(64);assert!(db.native_indexed_preview(&bad).is_err());
 let mut bad=q.clone();bad.modified=bad.modified.saturating_add(1);assert!(db.native_indexed_preview(&bad).is_err());
 let mut bad=q.clone();bad.path="projects/docs/photo.png".into();assert!(db.native_indexed_preview(&bad).is_err());
 std::fs::rename(root.join("Projects/Docs/Photo.PNG"),root.join("Projects/Docs/Renamed.PNG")).unwrap();
 db.observe_scan(w.scan(&Entries::new(),true).unwrap()).unwrap();
 assert!(db.native_indexed_preview(&q).is_err());
 let mut old_path=q.clone();old_path.seq=db.seq().unwrap();old_path.checkpoint=db.history_checkpoint(old_path.seq).unwrap().unwrap();
 assert!(db.native_indexed_preview(&old_path).is_err());
 let renamed=query(&db,"Projects/Docs/Renamed.PNG");assert!(db.native_indexed_preview(&renamed).is_ok());
 std::fs::remove_file(root.join("Projects/Docs/Renamed.PNG")).unwrap();
 db.observe_scan(w.scan(&Entries::new(),true).unwrap()).unwrap();assert!(db.native_indexed_preview(&renamed).is_err());
}

// Detached opt-in original-ID deletion ledger. No current caller or startup
// registration. The future owning mutation transaction must independently
// qualify authority and physical deletion/archive; old history is not a tombstone.
#[allow(dead_code)]
mod original_id_deletion_ledger_candidate {
    use super::*;
    const DDL:&str="CREATE TABLE native_original_delete_v1(object_id TEXT PRIMARY KEY,epoch TEXT NOT NULL,path TEXT NOT NULL,parent_id TEXT NOT NULL,old_revision INTEGER NOT NULL,deleted_revision INTEGER NOT NULL,history_id TEXT NOT NULL UNIQUE,old_entry TEXT NOT NULL,delete_operation TEXT NOT NULL UNIQUE,delete_ack TEXT NOT NULL) WITHOUT ROWID";
    fn id(v:&str)->bool{v.len()==32&&v.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
    fn schema(t:&Transaction)->Result<bool>{
        let row:Option<(String,String)>=t.query_row("SELECT type,sql FROM main.sqlite_schema WHERE name='native_original_delete_v1' COLLATE NOCASE",[],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        match row {None=>Ok(false),Some((kind,sql))=>{ensure!(kind=="table"&&sql==DDL,"original deletion ledger schema differs");Ok(true)}}
    }
    // All original tombstone history remains pinned, even after a revive,
    // until a separate explicitly qualified retirement protocol exists.
    // No startup table creation or retroactive inference from old history.
    pub(super) fn retention_enabled(db:&Connection)->Result<bool>{
        let row:Option<(String,String)>=db.query_row("SELECT type,sql FROM main.sqlite_schema WHERE name='native_original_delete_v1' COLLATE NOCASE",[],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        let shadow:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE name='native_original_delete_v1' COLLATE NOCASE)",[],|r|r.get(0))?;
        ensure!(!shadow,"original deletion ledger shadowed; retain history");
        let Some((kind,sql))=row else{return Ok(false)};
        ensure!(kind=="table"&&sql==DDL,"original deletion ledger schema differs; retain history");
        let history_exact:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name='history' AND sql=?1)
          AND NOT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE name='history' COLLATE NOCASE)",
          [crate::storage::HISTORY_TABLE_SQL],|r|r.get(0))?;
        ensure!(history_exact,"original retained history schema differs; retain history");
        let bad:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM main.native_original_delete_v1 d
          WHERE typeof(d.history_id)<>'text' OR length(d.history_id)<>32 OR d.history_id GLOB '*[^0-9a-f]*'
          OR NOT EXISTS(SELECT 1 FROM main.history h WHERE h.id=d.history_id AND h.path=d.path AND h.entry=d.old_entry))",[],|r|r.get(0))?;
        ensure!(!bad,"original deletion history reference unqualified; retain history");
        Ok(true)
    }
    pub(super) fn retained(db:&Connection,history_id:&str)->Result<bool>{
        ensure!(id(history_id),"invalid history ID");
        Ok(db.query_row("SELECT EXISTS(SELECT 1 FROM main.native_original_delete_v1 WHERE history_id=?1)",[history_id],|r|r.get(0))?)
    }
    // No call on legacy startup or ordinary APIs. Only explicit qualified
    // capability may invoke this in its mutation transaction.
    fn initialize(t:&Transaction)->Result<()>{if !schema(t)?{t.execute_batch(DDL)?;}ensure!(schema(t)?,"ledger schema unavailable");Ok(())}
    #[derive(Clone,Debug,PartialEq,Eq)]
    struct Consent{epoch:String,object_id:String,path:String,parent_id:String,old_revision:u64,operation:String,history_id:String}
    struct Prepared<'a,'db>{t:&'a Transaction<'db>,consent:Consent,old:Entry,head:u64}
    fn prepare<'a,'db>(t:&'a Transaction<'db>,c:&Consent)->Result<Prepared<'a,'db>>{
        ensure!(schema(t)?,"original deletion capability unavailable");
        ensure!(id(&c.epoch)&&id(&c.object_id)&&id(&c.parent_id)&&id(&c.history_id)&&c.object_id!=c.parent_id&&
            valid_path(&c.path)&&valid_hash(&c.operation)&&c.old_revision>0,"invalid explicit deletion witness");
        let parent=c.path.rsplit_once('/').context("top-level original deletion unsupported")?.0;
        let old=get_entry(t,&c.path)?;let dir=get_entry(t,parent)?;
        let head=number(t,"seq")?;
        ensure!(meta(t,"epoch")?.as_deref()==Some(c.epoch.as_str())&&old.kind=="file"&&old.valid()&&
            old.revision==c.old_revision&&old.object_id==c.object_id&&head>=old.revision&&
            dir.kind=="dir"&&dir.object_id==c.parent_id,"original deletion scope not current");
        let live:i64=t.query_row("SELECT count(*) FROM (SELECT 1 FROM entries WHERE json_extract(entry,'$.object_id')=?1 LIMIT 2)",[&c.object_id],|r|r.get(0))?;
        ensure!(live==1,"original live object not unique");
        let used:bool=t.query_row("SELECT EXISTS(SELECT 1 FROM native_original_delete_v1 WHERE object_id=?1 OR history_id=?2 OR delete_operation=?3)",params![c.object_id,c.history_id,c.operation],|r|r.get(0))?;
        ensure!(!used,"original deletion already recorded");
        Ok(Prepared{t,consent:c.clone(),old,head})
    }
    // Prepare and record use the SAME borrowed SQLite Transaction. Future
    // caller must call only after independently verified immutable history
    // and exact physical removal, in the transaction writing legacy ACK.
    impl Prepared<'_,'_>{
        fn record(self)->Result<()>{
            let t=self.t;let c=self.consent;
            let deleted=self.head.checked_add(1).filter(|v|*v<=i64::MAX as u64).context("deletion sequence overflow")?;
            ensure!(number(t,"seq")?==deleted&&meta(t,"epoch")?.as_deref()==Some(c.epoch.as_str()),"deletion epoch/head changed");
            let parent=c.path.rsplit_once('/').context("missing parent")?.0;let dir=get_entry(t,parent)?;
            ensure!(dir.kind=="dir"&&dir.object_id==c.parent_id&&!get_entry(t,&c.path)?.exists(),"deletion path or parent differs");
            let live:bool=t.query_row("SELECT EXISTS(SELECT 1 FROM entries WHERE json_extract(entry,'$.object_id')=?1)",[&c.object_id],|r|r.get(0))?;
            ensure!(!live,"original identity remains live");
            let (hp,he):(String,String)=t.query_row("SELECT path,entry FROM history WHERE id=?1",[&c.history_id],|r|Ok((r.get(0)?,r.get(1)?)))?;
            ensure!(hp==c.path&&he==json(&self.old.wire())?,"immutable original history metadata differs");
            let (change_path,change):(String,String)=t.query_row("SELECT path,entry FROM changes WHERE seq=?1",[deleted],|r|Ok((r.get(0)?,r.get(1)?)))?;
            let (mutation,ack):(String,String)=t.query_row("SELECT mutation,entry FROM receipts WHERE id=?1",[&c.operation],|r|Ok((r.get(0)?,r.get(1)?)))?;
            let m:Mutation=serde_json::from_str(&mutation)?;
            let e:Entry=serde_json::from_str(&ack)?;
            ensure!(json(&m)?==mutation&&m.id==c.operation&&m.epoch==c.epoch&&m.path==c.path&&
                m.basis==c.old_revision&&!m.entry.exists()&&m.entry.valid()&&
                !e.exists()&&e.valid()&&e.revision==deleted&&json(&e)?==ack&&
                change_path==c.path&&change==ack,"deletion receipt or change differs");
            ensure!(t.execute("INSERT INTO native_original_delete_v1 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                params![c.object_id,c.epoch,c.path,c.parent_id,c.old_revision,deleted,c.history_id,json(&self.old.wire())?,c.operation,ack])?==1,
                "deletion witness not inserted");Ok(())
        }
    }
    const REVIVE_DDL:&str="CREATE TABLE native_original_revive_v1(operation TEXT PRIMARY KEY,object_id TEXT NOT NULL UNIQUE,request TEXT NOT NULL,entry TEXT NOT NULL) WITHOUT ROWID";
    fn revive_schema(t:&Transaction)->Result<bool>{
        let row:Option<(String,String)>=t.query_row("SELECT type,sql FROM main.sqlite_schema WHERE name='native_original_revive_v1' COLLATE NOCASE",[],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        match row{None=>Ok(false),Some((kind,sql))=>{ensure!(kind=="table"&&sql==REVIVE_DDL,"original revive ledger schema differs");Ok(true)}}
    }
    fn initialize_revive(t:&Transaction)->Result<()>{
        ensure!(schema(t)?,"original deletion ledger unavailable");
        if !revive_schema(t)?{t.execute_batch(REVIVE_DDL)?;}
        ensure!(revive_schema(t)?,"original revive ledger unavailable");Ok(())
    }
    #[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ReviveConsent{
        epoch:String,object_id:String,path:String,parent_id:String,deleted_revision:u64,
        head:u64,history_id:String,operation:String,hash:String,size:u64
    }
    // This typed fact is not created from metadata. A future owner must
    // independently open and verify the immutable history's actual bytes,
    // retain the stage/parent scope, and bind the qualified proof here.
    #[derive(Clone,Debug,PartialEq,Eq)]
    struct VerifiedHistory{epoch:String,history_id:String,hash:String,size:u64}
    struct PreparedRevive<'a,'db>{t:&'a Transaction<'db>,consent:ReviveConsent,old:Entry}
    fn prepare_revive<'a,'db>(t:&'a Transaction<'db>,c:&ReviveConsent,h:&VerifiedHistory)->Result<PreparedRevive<'a,'db>>{
        ensure!(schema(t)?&&revive_schema(t)?,"original revive capability unavailable");
        ensure!(id(&c.epoch)&&id(&c.object_id)&&id(&c.parent_id)&&c.object_id!=c.parent_id&&
            id(&c.history_id)&&valid_hash(&c.operation)&&valid_hash(&c.hash)&&valid_path(&c.path)&&
            c.deleted_revision>0&&c.head>=c.deleted_revision&&c.head<i64::MAX as u64,"invalid revive request");
        ensure!(h.epoch==c.epoch&&h.history_id==c.history_id&&h.hash==c.hash&&h.size==c.size,
            "authenticated history evidence differs");
        let (epoch,path,parent_id,deleted,history_id,old_entry,delete_op):(String,String,String,u64,String,String,String)=
            t.query_row("SELECT epoch,path,parent_id,deleted_revision,history_id,old_entry,delete_operation FROM native_original_delete_v1 WHERE object_id=?1",
                [&c.object_id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?)))?;
        let old:Entry=serde_json::from_str(&old_entry)?;
        ensure!(epoch==c.epoch&&path==c.path&&parent_id==c.parent_id&&deleted==c.deleted_revision&&history_id==c.history_id&&
            old.kind=="file"&&old.valid()&&old.object_id==c.object_id&&old.hash==c.hash&&old.size==c.size&&
            old.revision>0&&old.revision<deleted&&json(&old.wire())?==old_entry,"original tombstone differs");
        let (hp,he):(String,String)=t.query_row("SELECT path,entry FROM history WHERE id=?1",[&c.history_id],|r|Ok((r.get(0)?,r.get(1)?)))?;
        ensure!(hp==c.path&&he==old_entry,"original retained history metadata differs");
        let parent=c.path.rsplit_once('/').context("top-level original revive unsupported")?.0;let dir=get_entry(t,parent)?;
        ensure!(meta(t,"epoch")?.as_deref()==Some(c.epoch.as_str())&&number(t,"seq")?==c.head&&
            dir.kind=="dir"&&dir.object_id==c.parent_id&&!get_entry(t,&c.path)?.exists(),"revive path/head differs");
        let conflict:bool=t.query_row("SELECT EXISTS(SELECT 1 FROM entries WHERE json_extract(entry,'$.object_id')=?1)
            OR EXISTS(SELECT 1 FROM native_original_revive_v1 WHERE object_id=?1 OR operation=?2)
            OR EXISTS(SELECT 1 FROM receipts WHERE id=?2) OR EXISTS(SELECT 1 FROM move_receipts WHERE id=?2)",
            params![c.object_id,c.operation],|r|r.get(0))?;
        ensure!(!conflict&&delete_op!=c.operation,"revive object or operation already in use");
        Ok(PreparedRevive{t,consent:c.clone(),old})
    }
    impl PreparedRevive<'_,'_>{
        // After actual same-stage publication, the future qualified owner
        // feeds the actual inspected physical Entry through existing update,
        // with the original ID only after this check. No legacy call added.
        fn qualified_entry(&self,mut actual:Entry)->Result<Entry>{
            ensure!(actual.kind=="file"&&actual.valid()&&actual.same(&self.old)&&
                !actual.file_key.is_empty()&&actual.object_id.is_empty(),"stage publication evidence differs");
            actual.object_id=self.consent.object_id.clone();Ok(actual)
        }
        // Consume + receipt in SAME transaction as new live Entry and
        // revision. Tombstone and history are retained; no row is purged.
        fn record(self,actual:&Entry)->Result<()>{
            let t=self.t;let c=self.consent;
            let revision=c.head.checked_add(1).context("revive revision overflow")?;
            let live=get_entry(t,&c.path)?;
            let parent=c.path.rsplit_once('/').context("missing parent")?.0;let dir=get_entry(t,parent)?;
            ensure!(number(t,"seq")?==revision&&meta(t,"epoch")?.as_deref()==Some(c.epoch.as_str())&&
                dir.kind=="dir"&&dir.object_id==c.parent_id&&live==*actual&&live.revision==revision&&
                live.object_id==c.object_id&&live.same(&self.old)&&!live.file_key.is_empty(),"original revive publication differs");
            let count:i64=t.query_row("SELECT count(*) FROM (SELECT 1 FROM entries WHERE json_extract(entry,'$.object_id')=?1 LIMIT 2)",[&c.object_id],|r|r.get(0))?;
            let (hp,he):(String,String)=t.query_row("SELECT path,entry FROM history WHERE id=?1",[&c.history_id],|r|Ok((r.get(0)?,r.get(1)?)))?;
            let (change_path,change):(String,String)=t.query_row("SELECT path,entry FROM changes WHERE seq=?1",[revision],|r|Ok((r.get(0)?,r.get(1)?)))?;
            ensure!(count==1&&hp==c.path&&he==json(&self.old.wire())?&&change_path==c.path&&change==json(&live.wire())?,
                "original revive history/identity/change differs");
            ensure!(t.execute("INSERT INTO native_original_revive_v1 VALUES(?1,?2,?3,?4)",params![c.operation,c.object_id,json(&c)?,json(&live.wire())?])?==1,
                "original revive receipt not inserted");Ok(())
        }
    }
    fn revive_ack(t:&Transaction,c:&ReviveConsent)->Result<Option<Entry>>{
        ensure!(schema(t)?&&revive_schema(t)?,"original revive capability unavailable");
        ensure!(meta(t,"epoch")?.as_deref()==Some(c.epoch.as_str()),"original revive acknowledgement epoch differs");
        let row:Option<(String,String,String)>=t.query_row("SELECT object_id,request,entry FROM native_original_revive_v1 WHERE operation=?1",
            [&c.operation],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
        let Some((id,request,entry))=row else{return Ok(None)};
        let e:Entry=serde_json::from_str(&entry)?;
        ensure!(id==c.object_id&&request==json(c)?&&json(&e)?==entry&&e.kind=="file"&&e.valid()&&
            e.object_id==c.object_id&&e.hash==c.hash&&e.size==c.size&&c.head.checked_add(1)==Some(e.revision),
            "original revive acknowledgement differs");Ok(Some(e))
    }
    #[cfg(test)]
    mod tests{
        use super::*;
        #[test]
        fn original_delete_history_ack_and_ledger_share_transaction(){
            let mut db=Connection::open_in_memory().unwrap();
            qualified_delete_revive_scenario(&mut db);
        }
        fn qualified_delete_revive_scenario(db:&mut Connection)->ReviveConsent{
            db.execute_batch("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);CREATE TABLE entries(path TEXT PRIMARY KEY,entry TEXT NOT NULL);CREATE TABLE history(id TEXT PRIMARY KEY,path TEXT NOT NULL,entry TEXT NOT NULL,created INTEGER NOT NULL,size INTEGER NOT NULL);CREATE TABLE changes(seq INTEGER PRIMARY KEY,path TEXT,entry TEXT);CREATE TABLE receipts(id TEXT PRIMARY KEY,mutation TEXT NOT NULL,entry TEXT NOT NULL);").unwrap();
            let c=Consent{epoch:"a".repeat(32),object_id:"b".repeat(32),path:"dir/file".into(),parent_id:"c".repeat(32),old_revision:7,operation:"d".repeat(64),history_id:"e".repeat(32)};
            let old=Entry{kind:"file".into(),hash:"f".repeat(64),size:5,revision:7,object_id:c.object_id.clone(),..Entry::default()};
            let dir=Entry{object_id:c.parent_id.clone(),..Entry::directory()};
            db.execute("INSERT INTO meta VALUES('epoch',?1),('seq','7')",[&c.epoch]).unwrap();
            db.execute("INSERT INTO entries VALUES('dir',?1),('dir/file',?2)",params![json(&dir).unwrap(),json(&old).unwrap()]).unwrap();
            {
                let t=db.transaction().unwrap();assert!(!schema(&t).unwrap());assert!(prepare(&t,&c).is_err());initialize(&t).unwrap();
                let p=prepare(&t,&c).unwrap();
                // Receipt is absent; do not write a tombstone. Rollback also
                // removes newly created optional schema.
                assert!(p.record().is_err());t.rollback().unwrap();
            }
            {
                let t=db.transaction().unwrap();assert!(!schema(&t).unwrap());initialize(&t).unwrap();
                let p=prepare(&t,&c).unwrap();
                let m=Mutation{id:c.operation.clone(),path:c.path.clone(),epoch:c.epoch.clone(),basis:7,entry:Entry::default()};
                let ack=Entry{revision:8,..Entry::default()};
                t.execute("INSERT INTO history VALUES(?1,?2,?3,1,?4)",params![c.history_id,c.path,json(&old.wire()).unwrap(),old.size]).unwrap();
                t.execute("DELETE FROM entries WHERE path=?1",[&c.path]).unwrap();
                t.execute("UPDATE meta SET value='8' WHERE key='seq'",[]).unwrap();
                t.execute("INSERT INTO changes VALUES(8,?1,?2)",params![c.path,json(&ack).unwrap()]).unwrap();
                t.execute("INSERT INTO receipts VALUES(?1,?2,?3)",params![c.operation,json(&m).unwrap(),json(&ack).unwrap()]).unwrap();
                p.record().unwrap();assert!(prepare(&t,&c).is_err());t.commit().unwrap();
            }
            let (saved_id,saved_entry,rev):(String,String,u64)=db.query_row("SELECT object_id,old_entry,deleted_revision FROM native_original_delete_v1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
            assert_eq!(saved_id,c.object_id);assert_eq!(saved_entry,json(&old.wire()).unwrap());assert_eq!(rev,8);
            assert!(!get_entry(&db,&c.path).unwrap().exists());
            db.execute_batch("CREATE TABLE move_receipts(id TEXT PRIMARY KEY,request TEXT NOT NULL,receipt TEXT NOT NULL)").unwrap();
            let restore=ReviveConsent{epoch:c.epoch.clone(),object_id:c.object_id.clone(),path:c.path.clone(),
                parent_id:c.parent_id.clone(),deleted_revision:8,head:8,history_id:c.history_id.clone(),
                operation:"1".repeat(64),hash:old.hash.clone(),size:old.size};
            let history=VerifiedHistory{epoch:restore.epoch.clone(),history_id:restore.history_id.clone(),hash:restore.hash.clone(),size:restore.size};
            {
                let t=db.transaction().unwrap();initialize_revive(&t).unwrap();
                let mut wrong=history.clone();wrong.hash="2".repeat(64);
                assert!(prepare_revive(&t,&restore,&wrong).is_err());
                let mut stale=restore.clone();stale.head=9;assert!(prepare_revive(&t,&stale,&history).is_err());
                let pending=prepare_revive(&t,&restore,&history).unwrap();
                assert!(pending.record(&Entry::default()).is_err());
                t.rollback().unwrap();
            }
            {
                let t=db.transaction().unwrap();initialize_revive(&t).unwrap();
                let pending=prepare_revive(&t,&restore,&history).unwrap();
                let observed=Entry{kind:"file".into(),hash:old.hash.clone(),size:old.size,file_key:"synthetic new physical key".into(),..Entry::default()};
                let mut live=pending.qualified_entry(observed).unwrap();live.revision=9;
                t.execute("INSERT INTO entries VALUES(?1,?2)",params![c.path,json(&live).unwrap()]).unwrap();
                t.execute("INSERT INTO changes VALUES(9,?1,?2)",params![c.path,json(&live.wire()).unwrap()]).unwrap();
                t.execute("UPDATE meta SET value='9' WHERE key='seq'",[]).unwrap();
                pending.record(&live).unwrap();
                assert!(prepare_revive(&t,&restore,&history).is_err());
                assert_eq!(revive_ack(&t,&restore).unwrap().unwrap().object_id,c.object_id);
                t.commit().unwrap();
            }
            assert_eq!(get_entry(&db,&c.path).unwrap().object_id,c.object_id);
            assert_eq!(db.query_row("SELECT count(*) FROM native_original_delete_v1",[],|r|r.get::<_,i64>(0)).unwrap(),1);
            assert_eq!(db.query_row("SELECT count(*) FROM history",[],|r|r.get::<_,i64>(0)).unwrap(),1);
            // The old version remains pinned after successful revival; a
            // malformed/missing private history reference holds all pruning.
            assert!(retention_enabled(&db).unwrap());
            assert!(retained(&db,&c.history_id).unwrap());
            assert!(!retained(&db,&"0".repeat(32)).unwrap());
            db.execute_batch("CREATE TEMP TABLE history(id TEXT)").unwrap();
            assert!(retention_enabled(&db).is_err());
            db.execute_batch("DROP TABLE temp.history").unwrap();
            assert!(retention_enabled(&db).unwrap());
            {
                let t=db.transaction().unwrap();
                t.execute("DELETE FROM history WHERE id=?1",[&c.history_id]).unwrap();
                assert!(retention_enabled(&t).is_err());t.rollback().unwrap();
            }
            restore
        }
        // Test only: scoped synthetic SQLite, no physical operation or
        // production pending format/authority. It proves restart-visible
        // transaction/receipt behavior, not real crash-safe publication.
        #[test]
        #[ignore="requires independent private synthetic TEMP owner qualification"]
        fn original_revive_lost_receipt_reopen_preserves_history_and_current_replacement(){
            let owner=tempfile::tempdir().unwrap();
            let path=owner.path().join("owned-ledger-test.db");
            let mut db=Connection::open(&path).unwrap();
            db.execute_batch("PRAGMA journal_mode=WAL;PRAGMA synchronous=FULL;").unwrap();
            let restore=qualified_delete_revive_scenario(&mut db);
            // Simulate loss of response: transaction committed but caller
            // receives no acknowledgment, then connection disappears.
            drop(db);
            let mut db=Connection::open(&path).unwrap();
            let t=db.transaction().unwrap();
            let ack=revive_ack(&t,&restore).unwrap().expect("durably committed original receipt");
            assert_eq!(ack.object_id,restore.object_id);assert_eq!(ack.revision,9);
            let history=VerifiedHistory{epoch:restore.epoch.clone(),history_id:restore.history_id.clone(),
                hash:restore.hash.clone(),size:restore.size};
            assert!(prepare_revive(&t,&restore,&history).is_err());
            assert!(retained(&t,&restore.history_id).unwrap());
            // Independent later replacement, even same bytes, has new ID
            // and must not be adopted or altered by historical ACK lookup.
            let replacement=Entry{kind:"file".into(),hash:restore.hash.clone(),size:restore.size,
                object_id:"9".repeat(32),file_key:"different synthetic physical identity".into(),revision:10,..Entry::default()};
            t.execute("UPDATE entries SET entry=?1 WHERE path=?2",params![json(&replacement).unwrap(),restore.path]).unwrap();
            t.execute("UPDATE meta SET value='10' WHERE key='seq'",[]).unwrap();t.commit().unwrap();
            drop(db);
            let mut db=Connection::open(&path).unwrap();
            let t=db.transaction().unwrap();
            assert_eq!(revive_ack(&t,&restore).unwrap().unwrap(),ack);
            assert_eq!(get_entry(&t,&restore.path).unwrap(),replacement);
            let mut retry=restore.clone();retry.operation="8".repeat(64);retry.head=10;
            assert!(prepare_revive(&t,&retry,&history).is_err());
            assert!(retained(&t,&restore.history_id).unwrap());t.rollback().unwrap();
        }
    }
}
// Read-only retention consultation by existing storage policy. No table
// creation and no new authority. The caller owns the existing Index guard.
pub(crate) fn original_history_retention_enabled(db:&Connection)->Result<bool>{
    original_id_deletion_ledger_candidate::retention_enabled(db)
}
pub(crate) fn original_history_retained(db:&Connection,history_id:&str)->Result<bool>{
    original_id_deletion_ledger_candidate::retained(db,history_id)
}
#[cfg(all(test,windows))]
mod sqlite_owned_longpath_fixture_tests{
    use super::*;
    use std::os::windows::ffi::OsStrExt;
    use rusqlite::{Connection,OpenFlags};

    // Explicit owned fixture only. Do not modify environment, cwd, global VFS
    // defaults or existing DB. Preserve own evidence on failure; outer fixture
    // owner handles authorized scoped cleanup.
    fn owned_longpath_wal(vfs:Option<&str>)->anyhow::Result<()>{
        let owner=tempfile::tempdir()?.keep().canonicalize()?;
        let mut parent=owner.clone();
        let mut depth=0usize;
        while parent.as_os_str().encode_wide().count()<300{
            anyhow::ensure!(depth<16,"owned path depth bound");
            parent=parent.join(format!("sqlite-ntfs-owned-fixture-{depth:02}"));
            std::fs::create_dir(&parent)?;
            depth+=1;
        }
        let parent=parent.canonicalize()?;
        anyhow::ensure!(parent.starts_with(&owner)&&parent.as_os_str().encode_wide().count()<=512,
            "owned long path bound");
        // Canonicalize existing parent, not nonexistent DB; preserve extended
        // Windows form and avoid a lossy path rewrite or VFS fallback.
        let path=parent.join("fixture.db");
        let chars=path.as_os_str().encode_wide().count();
        anyhow::ensure!(chars>260&&chars<=530,"fixture not a bounded long path");
        let open=||->rusqlite::Result<Connection>{
            match vfs{
                None=>Connection::open(&path),
                Some(v)=>Connection::open_with_flags_and_vfs(&path,OpenFlags::default(),v),
            }
        };
        let mut db=open()?;
        let mode:String=db.query_row("PRAGMA journal_mode=WAL",[],|r|r.get(0))?;
        anyhow::ensure!(mode.eq_ignore_ascii_case("wal"),"WAL activation not confirmed");
        db.execute_batch("PRAGMA synchronous=FULL; CREATE TABLE fixture(id INTEGER PRIMARY KEY,data BLOB NOT NULL);")?;
        let sync:i64=db.query_row("PRAGMA synchronous",[],|r|r.get(0))?;
        anyhow::ensure!(sync>=2,"FULL not confirmed");
        let payload=b"synthetic owned long-path WAL data";
        {let t=db.transaction()?;t.execute("INSERT INTO fixture VALUES(1,?1)",[payload.as_slice()])?;t.commit()?;}
        let wal=parent.join("fixture.db-wal");let shm=parent.join("fixture.db-shm");
        anyhow::ensure!(std::fs::metadata(&wal)?.len()>0&&std::fs::metadata(&shm)?.len()>0,"WAL sidecars not observed");
        drop(db);
        let db=open()?;
        let got:Vec<u8>=db.query_row("SELECT data FROM fixture WHERE id=1",[],|r|r.get(0))?;
        anyhow::ensure!(got==payload,"reopen bytes differ");
        Ok(())
    }

    #[test]
    #[ignore="requires independently owned private synthetic TEMP and native SQLite slot"]
    fn sqlite_owned_canonical_longpath_default_wal_reopen()->anyhow::Result<()>{
        owned_longpath_wal(None)
    }
    #[test]
    #[ignore="requires independently owned private synthetic TEMP and native SQLite slot"]
    fn sqlite_owned_canonical_longpath_named_locking_vfs_wal_reopen()->anyhow::Result<()>{
        owned_longpath_wal(Some("win32-longpath"))
    }
}

// In-memory only: exercise the typed restore journal/receipt binding without
// creating a Workspace, applying a file, or qualifying native ownership.
#[cfg(test)]
mod typed_restore_binding_memory_tests {
    use super::*;
    fn fixture()->Result<(Index,RestoreQuery,Pending)>{
        let db=Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
            CREATE TABLE receipts(id TEXT PRIMARY KEY,mutation TEXT NOT NULL,entry TEXT NOT NULL);")?;
        let epoch="synthetic-restore-epoch".to_owned();
        set(&db,"epoch",&epoch)?;set(&db,"seq","7")?;
        let mut old=manifest(&b"synthetic current"[..])?.entry();
        old.revision=7;old.file_key="synthetic old physical witness".into();
        let new=manifest(&b"synthetic restored"[..])?.entry();
        let q=RestoreQuery{id:"a".repeat(32),operation:digest(b"synthetic typed binding"),
            epoch:epoch.clone(),basis:old.revision,path:None};
        let mutation=Mutation{id:q.operation.clone(),path:"file.bin".into(),epoch,basis:q.basis,entry:new.clone()};
        let p=Pending{apply:Apply{path:"file.bin".into(),old,new,
            stage:format!("restore-{}","b".repeat(32)),backup:format!("retired-{}","c".repeat(32))},mutation:Some(mutation)};
        Ok((Index{db},q,p))
    }
    type MemorySnapshot=(Option<String>,Option<String>,Vec<(String,String,String)>);
    fn snapshot(i:&Index)->Result<MemorySnapshot>{
        let mut s=i.db.prepare("SELECT id,mutation,entry FROM receipts ORDER BY id")?;
        let rows=s.query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
        Ok((meta(&i.db,"pending")?,meta(&i.db,"seq")?,rows.collect::<rusqlite::Result<_>>()?))
    }
    fn receipt_json(q:&RestoreQuery,m:&Mutation)->Result<String>{
        json(&TaggedRestoreReceipt{restore_receipt_v1:RestoreReceiptV1{request:q.clone(),mutation:m.clone()}})
    }

    #[test]
    fn invalid_restore_prepare_preserves_empty_memory_journal()->Result<()>{
        let(i,q,p)=fixture()?;
        let before=snapshot(&i)?;
        let mut cases=Vec::new();
        let mut x=q.clone();x.epoch="other epoch".into();cases.push(("epoch",x,p.clone()));
        let mut x=q.clone();x.operation=digest(b"different operation");cases.push(("operation",x,p.clone()));
        let mut x=q.clone();x.basis+=1;cases.push(("basis",x,p.clone()));
        let mut x=q.clone();x.path=Some("other.bin".into());cases.push(("explicit target",x,p.clone()));
        let mut x=p.clone();x.mutation=None;cases.push(("missing mutation",q.clone(),x));
        let mut x=p.clone();x.apply.path="other.bin".into();cases.push(("apply target",q.clone(),x));
        let mut x=p.clone();x.apply.old.revision+=1;cases.push(("old revision",q.clone(),x));
        let mut x=p.clone();x.apply.new=manifest(&b"other synthetic data"[..])?.entry();cases.push(("new entry",q.clone(),x));
        for (name,bad_q,bad_p) in cases{
            ensure!(i.prepare_restore(&bad_p,&bad_q).is_err(),"invalid {name} accepted");
            ensure!(snapshot(&i)?==before,"prepare for {name} changed memory journal");
        }
        i.prepare_restore(&p,&q)?;
        ensure!(i.pending()?.is_some(),"valid prepare did not bind pending");
        let state=snapshot(&i)?;
        ensure!(i.prepare_restore(&p,&q).is_err(),"duplicate prepare accepted");
        ensure!(snapshot(&i)?==state,"duplicate prepare changed memory journal");
        Ok(())
    }

    #[test]
    fn exact_restore_binding_rejects_changed_or_downgraded_memory_pending()->Result<()>{
        let(i,q,p)=fixture()?;
        i.prepare_restore(&p,&q)?;
        let exact=snapshot(&i)?;
        let tagged=exact.0.clone().context("missing exact tagged journal")?;
        let m=p.mutation.as_ref().context("missing fixture mutation")?;
        ensure!(Index::restore_binding_at_finish(&i.db,&p,Some(&q))?==Some(receipt_json(&q,m)?),"exact binding differs");
        let mut changed=Vec::new();
        // These changes retain the content and request mutation binding; the
        // durable exact journal (not merely the file hash) must reject them.
        let mut x=p.clone();x.apply.stage=format!("restore-{}","d".repeat(32));changed.push(("stage",x));
        let mut x=p.clone();x.apply.backup=format!("retired-{}","e".repeat(32));changed.push(("backup",x));
        let mut x=p.clone();x.apply.old.file_key="different physical witness".into();changed.push(("old identity",x));
        for (name,wrong) in changed{
            q.verify_pending(&wrong)?;
            ensure!(Index::restore_binding_at_finish(&i.db,&wrong,Some(&q)).is_err(),"changed {name} bound");
            ensure!(snapshot(&i)?==exact,"changed {name} altered journal");
        }
        let mut explicit=q.clone();explicit.path=Some("file.bin".into());
        explicit.verify_pending(&p)?;
        ensure!(Index::restore_binding_at_finish(&i.db,&p,Some(&explicit)).is_err(),"default target conflated with explicit target");
        ensure!(Index::restore_binding_at_finish(&i.db,&p,None).is_err(),"ordinary finish accepted tagged restore");
        ensure!(snapshot(&i)?==exact,"incorrect request altered journal");

        // Simulate a downgraded or noncanonical durable encoding in memory,
        // then prove the actual binding API neither acknowledges nor edits it.
        for (name,raw) in [("ordinary downgrade",json(&p)?),("noncanonical tagged",format!(" {tagged}"))]{
            set(&i.db,"pending",&raw)?;
            let before=snapshot(&i)?;
            ensure!(Index::restore_binding_at_finish(&i.db,&p,Some(&q)).is_err(),"{name} bound");
            ensure!(snapshot(&i)?==before,"{name} changed journal");
        }
        i.db.execute("DELETE FROM meta WHERE key='pending'",[])?;
        let none=snapshot(&i)?;
        ensure!(Index::restore_binding_at_finish(&i.db,&p,Some(&q)).is_err(),"missing pending bound");
        ensure!(snapshot(&i)?==none,"missing pending check changed journal");
        Ok(())
    }

    #[test]
    fn typed_restore_replay_rejects_wrong_ack_and_namespace_crossing_in_memory()->Result<()>{
        let(i,q,p)=fixture()?;
        let m=p.mutation.as_ref().context("fixture mutation absent")?;
        let tagged=receipt_json(&q,m)?;
        let mut ack=m.entry.wire();ack.revision=q.basis+1;set(&i.db,"seq",&ack.revision.to_string())?;
        let ack_text=json(&ack)?;
        i.db.execute("INSERT INTO receipts VALUES(?1,?2,?3)",params![q.operation,tagged,ack_text])?;
        let exact=snapshot(&i)?;
        ensure!(i.restore_receipt(&q)?==Some((m.path.clone(),ack.clone())),"exact replay target or acknowledgement differs");
        ensure!(i.receipt(m).is_err(),"ordinary API accepted typed receipt");
        // Later committed changes must not invalidate an older typed receipt.
        set(&i.db,"seq",&(ack.revision+1).to_string())?;
        ensure!(i.restore_receipt(&q)?==Some((m.path.clone(),ack.clone())),"older receipt stopped replaying after sequence advance");
        set(&i.db,"seq",&ack.revision.to_string())?;
        ensure!(snapshot(&i)?==exact,"sequence test changed receipt");
        let mut explicit=q.clone();explicit.path=Some(m.path.clone());
        let mut different=q.clone();different.id="d".repeat(32);
        let mut basis=q.clone();basis.basis+=1;
        for wrong in [explicit,different,basis]{
            ensure!(i.restore_receipt(&wrong).is_err(),"reused operation accepted another request");
            ensure!(snapshot(&i)?==exact,"reused operation altered receipt");
        }
        ensure!(i.prepare_restore(&p,&q).is_err(),"already acknowledged restore prepared again");
        ensure!(snapshot(&i)?==exact,"repeated prepare altered receipt");

        let mut wrong_content=manifest(&b"wrong synthetic acknowledgement"[..])?.entry();wrong_content.revision=ack.revision;
        let mut wrong_revision=ack.clone();wrong_revision.revision=q.basis-1;
        let mut future_revision=ack.clone();future_revision.revision=i.seq()?+1;
        let mut nonwire_ack=ack.clone();nonwire_ack.file_key="synthetic local cache identity".into();
        let mut wrong_mutation=m.clone();wrong_mutation.id=digest(b"wrong recorded operation");
        for (name,stored,entry) in [
            ("wrong content",tagged.clone(),json(&wrong_content)?),
            ("wrong revision",tagged.clone(),json(&wrong_revision)?),
            ("future revision",tagged.clone(),json(&future_revision)?),
            ("nonwire acknowledgement",tagged.clone(),json(&nonwire_ack)?),
            ("wrong recorded mutation",receipt_json(&q,&wrong_mutation)?,ack_text.clone()),
            ("noncanonical receipt",format!(" {tagged}"),ack_text.clone()),
            ("noncanonical acknowledgement",tagged.clone(),format!(" {ack_text}")),
        ]{
            i.db.execute("UPDATE receipts SET mutation=?1,entry=?2 WHERE id=?3",params![stored,entry,q.operation])?;
            let before=snapshot(&i)?;
            ensure!(i.restore_receipt(&q).is_err(),"{name} replay accepted");
            ensure!(snapshot(&i)?==before,"{name} replay modified receipt");
        }
        // Ordinary historical encoding remains ordinary; it cannot be
        // reinterpreted as a restore, and it is not rewritten on rejection.
        i.db.execute("UPDATE receipts SET mutation=?1,entry=?2 WHERE id=?3",params![json(m)?,ack_text,q.operation])?;
        let ordinary=snapshot(&i)?;
        ensure!(i.receipt(m)?==Some(ack),"ordinary compatibility changed");
        ensure!(i.restore_receipt(&q).is_err(),"naked ordinary receipt accepted as restore");
        ensure!(snapshot(&i)?==ordinary,"namespace rejection altered receipt");
        // Do not impose the typed-only restrictions on the legacy reader.
        let mut legacy=nonwire_ack;legacy.revision=future_revision.revision;
        i.db.execute("UPDATE receipts SET entry=?1 WHERE id=?2",params![json(&legacy)?,q.operation])?;
        let ordinary_legacy=snapshot(&i)?;
        ensure!(i.receipt(m)?==Some(legacy),"legacy ordinary receipt changed");
        ensure!(snapshot(&i)?==ordinary_legacy,"ordinary compatibility check changed receipt");
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn tagged_restore_pre_apply_failure_retains_pending_and_prior_without_receipt()->Result<()>{
        use cloudsync_base::managed_local_security as security;
        let mut t=tempfile::tempdir()?;t.disable_cleanup(true);
        let root=t.path().join("files");let state=t.path().join("state");std::fs::create_dir(&root)?;
        let current=b"owned pre-apply failure visible";
        let restored=b"owned pre-apply failure target";
        security::fixture_create_owned_index_live_import(&t,current)?;
        let live=root.join("file");
        let current_id=security::identity(&live,false)?;
        let current_acl=security::acl_fingerprint(&live)?;
        let w=Workspace::open(&root,&state)?;
        let mut db=Index::open(&w.state.join("index.db"),&w.root)?;
        let inspected=w.inspect("file",None,true)?;
        {let tx=db.db.transaction()?;update(&tx,"file",inspected)?;tx.commit()?;}
        let old=db.entry("file")?;
        let seq=db.seq()?;
        let new_entry=manifest(&restored[..])?.entry();
        let q=RestoreQuery{
            id:"a".repeat(32),
            operation:digest(b"owned tagged pre-apply failure op"),
            epoch:db.epoch()?,
            basis:old.revision,
            path:Some("file".into()),
        };
        let m=Mutation{id:q.operation.clone(),path:"file".into(),epoch:q.epoch.clone(),basis:q.basis,entry:new_entry.clone()};
        let p=Pending{
            apply:Apply{
                path:"file".into(),
                old,
                new:new_entry,
                stage:format!("restore-{}","b".repeat(32)),
                backup:format!("retired-{}","c".repeat(32)),
            },
            mutation:Some(m),
        };
        let backup=w.work.join(&p.apply.backup);
        db.prepare_restore(&p,&q)?;
        drop(db);drop(w);

        let w=Workspace::open(&root,&state)?;
        let mut db=Index::open(&w.state.join("index.db"),&w.root)?;
        let err=db.recover(&w).expect_err("pre-apply tagged restore failure must not return Ok without receipt");
        assert!(format!("{err:#}").contains("tagged restore recovery retained unchanged prior file and pending stage"),"unexpected error: {err:#}");
        assert!(db.restore_receipt(&q)?.is_none(),"must not emit restore receipt on pre-apply failure");
        let saved=db.pending()?.context("durable tagged restore pending must survive pre-apply failure")?;
        assert_eq!(serde_json::to_vec(&saved)?,serde_json::to_vec(&p)?);
        assert_eq!(db.seq()?,seq);
        assert_eq!(security::identity(&live,false)?,current_id);
        assert_eq!(security::acl_fingerprint(&live)?,current_acl);
        assert_eq!(std::fs::read(&live)?,current);
        assert!(!backup.exists());
        drop(db);drop(w);t.disable_cleanup(false);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn ordinary_tombstone_pre_apply_failure_retains_pending_and_prior_without_receipt()->Result<()>{
        use cloudsync_base::managed_local_security as security;
        let mut t=tempfile::tempdir()?;t.disable_cleanup(true);
        let root=t.path().join("files");let state=t.path().join("state");std::fs::create_dir(&root)?;
        let current=b"owned tombstone pre-apply visible";
        security::fixture_create_owned_index_live_import(&t,current)?;
        let live=root.join("file");
        let current_id=security::identity(&live,false)?;
        let current_acl=security::acl_fingerprint(&live)?;
        let w=Workspace::open(&root,&state)?;
        let mut db=Index::open(&w.state.join("index.db"),&w.root)?;
        let inspected=w.inspect("file",None,true)?;
        {let tx=db.db.transaction()?;update(&tx,"file",inspected)?;tx.commit()?;}
        let old=db.entry("file")?;
        let seq=db.seq()?;
        let epoch=db.epoch()?;
        let m=Mutation{
            id:digest(b"owned tombstone pre-apply failure op"),
            path:"file".into(),
            epoch,
            basis:old.revision,
            entry:Entry::default(),
        };
        let backup_name=format!("retired-{}","d".repeat(32));
        let history_id=crate::storage::independent_history_id(&backup_name).context("tombstone history id")?;
        let occupied_archive=w.work.join(format!("retired-{history_id}"));
        security::fixture_write_owned_file(&occupied_archive,b"foreign occupied archive")?;
        let p=Pending{
            apply:Apply{
                path:"file".into(),
                old:old.clone(),
                new:Entry::default(),
                stage:String::new(),
                backup:backup_name.clone(),
            },
            mutation:Some(m.clone()),
        };
        db.prepare(&p)?;
        drop(db);drop(w);

        let w=Workspace::open(&root,&state)?;
        let mut db=Index::open(&w.state.join("index.db"),&w.root)?;
        let err=db.recover(&w).expect_err("pre-apply tombstone failure must retain pending journal");
        assert!(format!("{err:#}").contains("ordinary tombstone recovery retained unchanged prior file and pending journal"),"unexpected error: {err:#}");
        assert!(db.receipt(&m)?.is_none(),"must not emit delete receipt on pre-apply failure");
        let saved=db.pending()?.context("durable tombstone pending must survive pre-apply failure")?;
        assert_eq!(serde_json::to_vec(&saved)?,serde_json::to_vec(&p)?);
        assert_eq!(db.seq()?,seq);
        assert_eq!(db.entry("file")?,old);
        assert_eq!(security::identity(&live,false)?,current_id);
        assert_eq!(security::acl_fingerprint(&live)?,current_acl);
        assert_eq!(std::fs::read(&live)?,current);
        assert!(!w.work.join(&backup_name).exists());
        drop(db);drop(w);t.disable_cleanup(false);
        Ok(())
    }
}

#[cfg(test)]
mod ordinary_pending_identity_memory_tests{
    use super::*;
    fn fixture()->Result<(Index,Pending)>{
        let db=Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
            CREATE TABLE receipts(id TEXT PRIMARY KEY,mutation TEXT NOT NULL,entry TEXT NOT NULL);")?;
        set(&db,"epoch","owned-synthetic-epoch")?;set(&db,"seq","4")?;
        let mut old=manifest(&b"prior synthetic bytes"[..])?.entry();old.revision=4;
        let new=manifest(&b"new synthetic bytes"[..])?.entry();
        let m=Mutation{id:digest(b"local fixture mutation"),path:"owned.bin".into(),
            epoch:"owned-synthetic-epoch".into(),basis:old.revision,entry:new.clone()};
        let p=Pending{apply:Apply{path:m.path.clone(),old,new,stage:format!("upload-{}",m.id),
            backup:format!("retired-{}","a".repeat(32))},mutation:Some(m)};
        Ok((Index{db},p))
    }
    fn snapshot(i:&Index)->Result<(Option<String>,Option<String>,i64)>{
        Ok((meta(&i.db,"pending")?,meta(&i.db,"seq")?,
            i.db.query_row("SELECT count(*) FROM receipts",[],|r|r.get(0))?))
    }
    #[test]
    fn ordinary_pending_create_only_exact_typed_binding_and_raw_cas()->Result<()>{
        let(i,p)=fixture()?;
        assert!(Index::pending_binding_at_finish(&i.db,&p,None).is_err());
        i.prepare(&p)?;let exact=snapshot(&i)?;
        assert!(i.prepare(&p).is_err());assert_eq!(snapshot(&i)?,exact);
        let mut wrong=p.clone();wrong.apply.backup=format!("retired-{}","b".repeat(32));
        assert!(Index::pending_binding_at_finish(&i.db,&wrong,None).is_err());
        assert_eq!(snapshot(&i)?,exact);
        let(raw,tagged)=Index::pending_binding_at_finish(&i.db,&p,None)?;
        assert!(tagged.is_none());assert_eq!(Some(raw.as_str()),exact.0.as_deref());
        // Historically equivalent pretty ordinary JSON is still understood;
        // however a stale literal raw record cannot clear it.
        let pretty=serde_json::to_string_pretty(&p)?;
        assert_ne!(pretty,raw);set(&i.db,"pending",&pretty)?;
        let changed=snapshot(&i)?;
        assert!(Index::delete_bound_pending(&i.db,&raw).is_err());assert_eq!(snapshot(&i)?,changed);
        let(bound,tagged)=Index::pending_binding_at_finish(&i.db,&p,None)?;
        assert_eq!(bound,pretty);assert!(tagged.is_none());
        Index::delete_bound_pending(&i.db,&bound)?;
        assert!(i.pending()?.is_none());assert_eq!(snapshot(&i)?.1,exact.1);assert_eq!(snapshot(&i)?.2,0);
        Ok(())
    }
    #[test]
    fn ordinary_pending_invalid_binding_refused_before_prepare_or_recovery()->Result<()>{
        let(i,p)=fixture()?;let empty=snapshot(&i)?;
        let mut wrong=p.clone();wrong.mutation.as_mut().unwrap().basis+=1;
        assert!(i.prepare(&wrong).is_err());assert_eq!(snapshot(&i)?,empty);
        // An invalid durable record remains in place; reading the journal
        // for recovery rejects it before any filesystem path is used.
        let malformed=json(&wrong)?;set(&i.db,"pending",&malformed)?;
        let retained=snapshot(&i)?;
        assert!(i.pending().is_err());assert!(Index::pending_binding_at_finish(&i.db,&p,None).is_err());
        assert_eq!(snapshot(&i)?,retained);
        // Client downloads without a Mutation retain their established
        // representation and can still use exact ordinary settlement.
        i.db.execute("DELETE FROM meta WHERE key='pending'",[])?;
        let mut client=p.clone();client.mutation=None;
        i.prepare(&client)?;
        let(raw,tagged)=Index::pending_binding_at_finish(&i.db,&client,None)?;
        assert!(tagged.is_none());assert_eq!(raw,json(&client)?);
        Index::delete_bound_pending(&i.db,&raw)?;assert!(i.pending()?.is_none());
        Ok(())
    }
    #[cfg(windows)]
    #[test]
    fn actual_direct_status_live_wal_checkpointed_and_orphan_holds_without_sidecar_create()->Result<()>{
        let t=tempfile::tempdir()?;let root=t.path().join("root");let state=t.path().join("state");
        std::fs::create_dir(&root)?;
        let w=Workspace::open(&root,&state)?;
        let path=w.state.join("direct.db");let wal=w.state.join("direct.db-wal");let shm=w.state.join("direct.db-shm");
        let journal=w.state.join("direct.db-journal");
        let writer=Index::open(&path,&w.root)?;
        set(&writer.db,"direct_destination","fixture-destination")?;
        let shared=Workspace::open_shared(&root,&state)?;
        let epoch=writer.epoch()?;
        assert!(wal.is_file()&&shm.is_file());
        let native=|p:&Path|->Result<String>{cloudsync_base::managed_local_security::full_file_identity_handle(&std::fs::File::open(p)?)};
        let identities=(native(&path)?,native(&wal)?,native(&shm)?);
        let value=Index::inspect_direct_status_noncreating(&shared,|db|{
            Ok((db.epoch()?,meta(&db.db,"direct_destination")?))
        })?;
        assert_eq!(value,(epoch.clone(),Some("fixture-destination".into())));
        assert_eq!((native(&path)?,native(&wal)?,native(&shm)?),identities);
        assert!(!journal.exists());
        set(&writer.db,"pending","fixture deliberately retained pending evidence")?;
        assert!(Index::inspect_direct_status_noncreating(&shared,|_|Ok(())).is_err());
        assert_eq!(meta(&writer.db,"pending")?.as_deref(),Some("fixture deliberately retained pending evidence"));
        writer.db.execute("DELETE FROM meta WHERE key='pending'",[])?;
        writer.db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        drop(writer);
        assert!(!wal.exists()&&!shm.exists()&&!journal.exists());
        assert_eq!(Index::inspect_direct_status_noncreating(&shared,|db|db.epoch())?,epoch);
        assert!(!wal.exists()&&!shm.exists()&&!journal.exists());
        std::fs::write(&wal,b"foreign orphan wal retained")?;
        assert!(Index::inspect_direct_status_noncreating(&shared,|_|Ok(())).is_err());
        assert_eq!(std::fs::read(&wal)?,b"foreign orphan wal retained");
        assert!(!shm.exists()&&!journal.exists());
        Ok(())
    }
    #[test]
    fn ordinary_pending_disk_legacy_json_cas_and_owner_only_recovery()->Result<()>{
        let t=tempfile::tempdir()?;let root=t.path().join("root");let state=t.path().join("state");
        std::fs::create_dir(&root)?;std::fs::write(root.join("base.txt"),b"base")?;
        let owner_w=Workspace::open(&root,&state)?;
        let mut owner_db=Index::open(&owner_w.state.join("index.db"),&owner_w.root)?;
        owner_db.observe_filesystem(&owner_w,true)?;
        let epoch=owner_db.epoch()?;let seq0=owner_db.seq()?;
        let shared_w=Workspace::open_shared(&root,&state)?;
        let mut shared_db=Index::open_shared_readonly(&owner_w.state.join("index.db"),&shared_w)?;

        let payload=b"disk legacy ordinary recovery payload";
        let stage=format!("upload-{}",digest(b"disk-legacy-ordinary-op"));
        let staged_path=owner_w.work.join(&stage);
        std::fs::write(&staged_path,payload)?;
        let new_entry=manifest(&payload[..])?.entry();
        let mutation=Mutation{id:digest(b"disk-legacy-ordinary-op"),path:"legacy.bin".into(),
            epoch:epoch.clone(),basis:0,entry:new_entry.clone()};
        let pending=Pending{apply:Apply{path:"legacy.bin".into(),old:Entry::default(),new:new_entry,
            stage:stage.clone(),backup:format!("retired-{}",new_id())},mutation:Some(mutation.clone())};

        // Atomic create-only on real disk SQLite.
        owner_db.prepare(&pending)?;
        assert!(owner_db.prepare(&pending).is_err());

        // Replace compact JSON with historically compatible pretty-printed JSON on disk.
        let pretty=serde_json::to_string_pretty(&pending)?;
        assert_ne!(pretty,json(&pending)?);
        set(&owner_db.db,"pending",&pretty)?;
        assert_eq!(meta(&owner_db.db,"pending")?.as_deref(),Some(pretty.as_str()));

        // Shared reader is refused recovery before touching DB or filesystem.
        assert!(shared_db.recover(&shared_w).is_err());
        assert!(!root.join("legacy.bin").exists());
        assert_eq!(std::fs::read(&staged_path)?,payload);
        assert_eq!(meta(&owner_db.db,"pending")?.as_deref(),Some(pretty.as_str()));

        // Exclusive owner recovers the legacy JSON record and deletes it via exact raw CAS.
        owner_db.recover(&owner_w)?;
        assert!(owner_db.pending()?.is_none());
        assert_eq!(owner_db.seq()?,seq0+1);
        assert_eq!(std::fs::read(root.join("legacy.bin"))?,payload);
        assert!(owner_db.receipt(&mutation)?.is_some());

        // An invalid durable ordinary pending record on disk is refused before replay.
        let bad_stage=format!("upload-{}",digest(b"disk-invalid-ordinary-op"));
        let bad_staged=owner_w.work.join(&bad_stage);
        std::fs::write(&bad_staged,b"must-not-be-applied")?;
        let bad_entry=manifest(&b"must-not-be-applied"[..])?.entry();
        let bad_mutation=Mutation{id:digest(b"disk-invalid-ordinary-op"),path:"bad.bin".into(),
            epoch,basis:999,entry:bad_entry.clone()};
        let bad_pending=Pending{apply:Apply{path:"bad.bin".into(),old:Entry::default(),new:bad_entry,
            stage:bad_stage,backup:format!("retired-{}",new_id())},mutation:Some(bad_mutation)};
        let bad_raw=json(&bad_pending)?;
        set(&owner_db.db,"pending",&bad_raw)?;
        assert!(owner_db.recover(&owner_w).is_err());
        assert!(!root.join("bad.bin").exists());
        assert_eq!(std::fs::read(&bad_staged)?,b"must-not-be-applied");
        assert_eq!(meta(&owner_db.db,"pending")?.as_deref(),Some(bad_raw.as_str()));
        Ok(())
    }
}

#[cfg(test)]
mod corrupt_index_tests{
    use super::*;
    // The internal index sits inside the staging directory it must not count.
    fn damaged()->Result<(tempfile::TempDir,Workspace,std::path::PathBuf)>{
        let t=tempfile::tempdir()?;
        let w=Workspace::open(t.path(),&t.path().join(WORK).join(INTERNAL_INDEX))?;
        let path=w.state.join("index.db");
        set(&Index::open(&path,&w.root)?.db,"marker","kept")?;
        cloudsync_base::db_recovery::break_schema_entry(&path,"bucket_index");
        Ok((t,w,path))
    }
    #[test]
    fn idle_internal_index_is_recovered_with_its_rows()->Result<()>{
        let (_t,w,path)=damaged()?;
        assert_eq!(meta(&Index::open(&path,&w.root)?.db,"marker")?.as_deref(),Some("kept"));
        Ok(())
    }
    #[test]
    fn staged_file_holds_recovery_and_leaves_the_index_untouched()->Result<()>{
        let (_t,w,path)=damaged()?;
        std::fs::write(w.work.join(".tmpAbC123"),b"staged upload")?;
        let original=std::fs::read(&path)?;
        let error=Index::open(&path,&w.root).err().context("recovered over staged work")?;
        assert!(format!("{error:#}").contains("staged"),"{error:#}");
        assert_eq!(std::fs::read(&path)?,original);
        assert!(w.work.join(".tmpAbC123").exists());
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn legacy_client_replacement_recovery_holds_without_copy_or_settlement()->Result<()>{
    // Both a still-live source and an already-retired original must be retained
    // byte-for-byte along with the unqualified legacy pending/stage.
    for retired in [false,true]{
        let tmp=tempfile::tempdir()?;let root=tmp.path().canonicalize()?.join("root");
        let state=tmp.path().canonicalize()?.join("state");std::fs::create_dir(&root)?;
        let target=root.join("owned.bin");std::fs::write(&target,b"owned old bytes")?;
        let w=Workspace::open(&root,&state)?;let mut db=Index::open(&w.state.join("index.db"),&w.root)?;
        let old=w.inspect("owned.bin",None,true)?;let new=manifest(&b"owned new bytes"[..])?.entry();
        let stage=format!("download-{}",digest(format!("owned.bin\0{}",new.hash).as_bytes()));
        let backup=format!("retired-{}",new_id());let history_id=cloudsync_base::history_id::independent_history_id(&backup).context("history ID")?;
        let staged=w.work.join(&stage);let backed=w.work.join(&backup);let archive=w.work.join(format!("retired-{history_id}"));
        std::fs::write(&staged,b"owned new bytes")?;
        let p=Pending{apply:Apply{path:"owned.bin".into(),old,new,stage,backup},mutation:None};
        db.prepare(&p)?;
        if retired{std::fs::rename(&target,&backed)?;}
        let err=db.recover(&w).expect_err("legacy Client replacement must HOLD");
        assert!(format!("{err:#}").contains("legacy Client replacement pending"));
        assert_eq!(serde_json::to_string(&db.pending()?.context("pending lost")?)?,serde_json::to_string(&p)?);
        assert_eq!(std::fs::read(&staged)?,b"owned new bytes");assert!(!archive.exists());
        if retired{assert!(!target.exists());assert_eq!(std::fs::read(&backed)?,b"owned old bytes");}
        else{assert_eq!(std::fs::read(&target)?,b"owned old bytes");assert!(!backed.exists());}
        assert!(crate::storage::list(&db,Some("owned.bin"),None,16)?.is_empty());
    }
    Ok(())
}
