/*!
OneDrive internal SQLite index and one-time validated legacy import.
Uses parent's existing serde/BLAKE3 checksum and validate; destination
authority switches only after readback and same-volume no-clobber publication.
All entry points require the real Workspace instance lease held by State.
*/
use super::{ordinary, open_state_file, checksum, validate, Baseline, Binding, Snapshot, State, INDEX};
use super::super::Item;
use cloudsync_base::model::{file_key, sync_dir};
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection, OpenFlags, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::{collections::{BTreeMap, BTreeSet}, fs, io::{BufReader, ErrorKind}, path::Path};

pub(super) const DB: &str = cloudsync_base::storage_config::ONEDRIVE_INDEX_NAME;
pub(super) const MIGRATION: &str = ".onedrive-v1-stage-sqlite-migration-";
const SCHEMA: &str = "
CREATE TABLE authority(singleton INTEGER PRIMARY KEY CHECK(singleton=1), binding TEXT NOT NULL,
  origin_kind TEXT NOT NULL CHECK(origin_kind IN ('legacy-v1','fresh-v2')), origin_digest TEXT NOT NULL, content_digest TEXT NOT NULL, generation INTEGER NOT NULL CHECK(generation>0));
CREATE TABLE snapshot(singleton INTEGER PRIMARY KEY CHECK(singleton=1), cursor TEXT, auxiliary TEXT);
CREATE TABLE remote_item(id TEXT PRIMARY KEY NOT NULL,item TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE baseline(path TEXT PRIMARY KEY NOT NULL,entry TEXT NOT NULL) WITHOUT ROWID;
";
const TABLES: [&str;4] = ["authority","baseline","remote_item","snapshot"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Authority { Legacy, Sqlite, Fresh }
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Auxiliary {
    logical_names: BTreeMap<String,String>,
    resync_upload: bool,
    retained_remote_missing: BTreeSet<String>,
    review_base: BTreeMap<String,Item>,
}
impl From<&Snapshot> for Auxiliary {
    fn from(s:&Snapshot)->Self {
        Self{logical_names:s.logical_names.clone(),resync_upload:s.resync_upload,
             retained_remote_missing:s.retained_remote_missing.clone(),review_base:s.review_base.clone()}
    }
}
fn path_exists(p:&Path)->Result<bool> {
    match fs::symlink_metadata(p){Ok(_)=>Ok(true), Err(e) if e.kind()==ErrorKind::NotFound=>Ok(false),Err(e)=>Err(e.into())}
}
pub(super) fn authority(dir:&Path,initialize:bool)->Result<Authority>{
    let db=path_exists(&dir.join(DB))?;
    let old=path_exists(&dir.join(INDEX))?;
    for suffix in ["-journal","-wal","-shm"] {
        let p=dir.join(format!("{DB}{suffix}"));
        if path_exists(&p)? {
            ensure!(db,"orphan OneDrive SQLite sidecar; HOLD");
            identity(&p)?;
        }
    }
    if db {
        ensure!(!initialize,"OneDrive SQLite already exists; cannot initialize");
        ordinary(&dir.join(DB),false)?;
        return Ok(Authority::Sqlite); // No fallback even when unreadable/corrupt.
    }
    if old {ensure!(!initialize,"OneDrive legacy already exists");return Ok(Authority::Legacy)}
    ensure!(initialize,"missing OneDrive authority; HOLD (not fresh)");
    ensure!(!path_exists(&dir.join("onedrive-v1.last-good.json"))?,
        "OneDrive primary absent but independent legacy recovery evidence exists; HOLD");
    // Explicit new-workspace initialization must separately pass the owner's
    // exact existing registry/fresh-state gate, not merely a missing filename.
    Ok(Authority::Fresh)
}
fn legacy(path:&Path,binding:&Binding)->Result<(String,Option<Snapshot>,Baseline)> {
    // Migration intentionally does not run legacy auto-repair or fallback LKG.
    // First restore through existing reviewed recovery workflow, if needed.
    let (hash,data):(String,(Binding,Option<Snapshot>,Baseline))=
        serde_json::from_reader(BufReader::new(open_state_file(path)?))?;
    ensure!(checksum(&data)?==hash,"legacy checksum mismatch");
    ensure!(data.0==*binding,"legacy physical/remote binding differs");
    validate_pair(binding,&data.1,&data.2)?;
    Ok((hash,data.1,data.2))
}
fn validate_pair(b:&Binding,s:&Option<Snapshot>,a:&Baseline)->Result<()> {
    if let Some(s)=s.as_ref(){validate(&b.root_id,s,a)}else{
        ensure!(a.is_empty(),"cursorless OneDrive baseline");Ok(())
    }
}
fn identity(path:&Path)->Result<String>{
    let m=ordinary(path,false)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_OPEN_NO_RECALL,FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE};
        let f=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(path)?;
        cloudsync_base::managed_local_security::locked_path_matches(&f,path)?;
        use std::os::windows::fs::MetadataExt;
        ensure!(f.metadata()?.file_attributes()&(0x40|0x400|0x1000|0x40000|0x100000|0x400000)==0,
                "unexpected SQLite file attributes");
        return cloudsync_base::model::ordinary_handle_identity(&f,false);
    }
    #[cfg(not(windows))]
    {
        let id=file_key(path,&m);
        ensure!(!id.is_empty(),"SQLite physical file identity unavailable");
        Ok(id)
    }
}
fn check_schema(db:&Connection)->Result<()> {
    let mut q=db.prepare("SELECT type,name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY name")?;
    let mut rows=q.query([])?;
    let mut names=Vec::new();
    while let Some(r)=rows.next()?{
        ensure!(r.get::<_,String>(0)?=="table","unknown SQLite schema object");
        names.push(r.get::<_,String>(1)?);
    }
    ensure!(names.iter().map(String::as_str).eq(TABLES),"unknown SQLite tables");
    // Match the exact private CREATE statements. Only whitespace is ignored;
    // unknown columns, constraints, generated columns, triggers and views HOLD.
    let expected=SCHEMA.split(';').filter_map(|sql|{
        let text=sql.trim();
        let name=text.strip_prefix("CREATE TABLE ")?.split('(').next()?;
        Some((name,text.split_whitespace().collect::<Vec<_>>().join(" ")))
    }).collect::<BTreeMap<_,_>>();
    for (name,sql) in expected {
        let found:String=db.query_row("SELECT sql FROM sqlite_schema WHERE type='table' AND name=?1",[name],|r|r.get(0))?;
        ensure!(found.split_whitespace().collect::<Vec<_>>().join(" ")==sql,"unknown SQLite table shape: {name}");
    }
    ensure!(db.query_row("PRAGMA user_version",[],|r|r.get::<_,i64>(0))?==2,"unsupported SQLite schema version");
    ensure!(db.query_row("PRAGMA application_id",[],|r|r.get::<_,i64>(0))?==0x43534f44,"unexpected SQLite application");
    Ok(())
}
fn full_check(db:&Connection)->Result<()> {
    let mut q=db.prepare("PRAGMA integrity_check")?;
    let mut rows=q.query([])?;
    let r=rows.next()?.context("integrity_check no result")?;
    ensure!(r.get::<_,String>(0)?=="ok" && rows.next()?.is_none(),"OneDrive SQLite integrity failure");
    Ok(())
}
fn exactly_one(db:&Connection,name:&str)->Result<()> {
    // Fixed private callers only: authority/snapshot, not path/remote input.
    let q=match name {"authority"=>"SELECT count(*) FROM authority","snapshot"=>"SELECT count(*) FROM snapshot",_=>unreachable!()};
    ensure!(db.query_row(q,[],|r|r.get::<_,i64>(0))?==1,"invalid SQLite singleton count");
    Ok(())
}
fn read(db:&Connection,binding:&Binding)->Result<(String,i64,Option<Snapshot>,Baseline)>{
    check_schema(db)?;
    exactly_one(db,"authority")?;exactly_one(db,"snapshot")?;
    let (raw,origin_kind,legacy_digest,expected,generation):(String,String,String,String,i64)=db.query_row(
        "SELECT binding,origin_kind,origin_digest,content_digest,generation FROM authority WHERE singleton=1",[],
        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
    let saved:Binding=serde_json::from_str(&raw)?;
    ensure!(saved==*binding && matches!(origin_kind.as_str(),"legacy-v1"|"fresh-v2") && generation>0 && cloudsync_base::model::valid_hash(&legacy_digest)
            && cloudsync_base::model::valid_hash(&expected),"SQLite owner/digest/generation mismatch");
    let (cursor,aux):(Option<String>,Option<String>)=db.query_row("SELECT cursor,auxiliary FROM snapshot WHERE singleton=1",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
    let mut items=BTreeMap::new();
    {
        let mut q=db.prepare("SELECT id,item FROM remote_item ORDER BY id")?;
        let mut rows=q.query([])?;
        while let Some(r)=rows.next()? {
            let id:String=r.get(0)?;
            let item:Item=serde_json::from_str(&r.get::<_,String>(1)?)?;
            ensure!(id==item.id&&items.insert(id,item).is_none(),"remote ID mismatch");
        }
    }
    let snapshot=match (cursor,aux){
        (Some(cursor),Some(aux))=>{
            let a:Auxiliary=serde_json::from_str(&aux)?;
            Some(Snapshot{cursor,items,logical_names:a.logical_names,resync_upload:a.resync_upload,
                retained_remote_missing:a.retained_remote_missing,review_base:a.review_base})
        }
        (None,None)=>{ensure!(items.is_empty(),"cursorless remote items");None}
        _=>anyhow::bail!("incomplete SQLite snapshot"),
    };
    let mut baseline=Baseline::new();
    {
        let mut q=db.prepare("SELECT path,entry FROM baseline ORDER BY path")?;
        let mut rows=q.query([])?;
        while let Some(r)=rows.next()?{
            let k:String=r.get(0)?;
            ensure!(baseline.insert(k,serde_json::from_str(&r.get::<_,String>(1)?)?).is_none(),"duplicate baseline");
        }
    }
    validate_pair(binding,&snapshot,&baseline)?;
    ensure!(checksum(&(binding,&snapshot,&baseline))?==expected,"SQLite logical content digest differs");
    Ok((legacy_digest,generation,snapshot,baseline))
}
fn open_existing(path:&Path,readonly:bool)->Result<(Connection,String)>{
    let id=identity(path)?;
    // Path/sidecars validated in owner lease. Do not use CREATE, generic
    // recovery, or SQLite URI supplied by user/remote text.
    let flags=if readonly{OpenFlags::SQLITE_OPEN_READ_ONLY}else{OpenFlags::SQLITE_OPEN_READ_WRITE};
    let db=Connection::open_with_flags(path,flags|OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON;")?;
    ensure!(identity(path)?==id,"SQLite file replaced during open");
    Ok((db,id))
}
fn insert_generation(db:&Connection,binding:&Binding,origin_kind:&str,legacy_digest:&str,generation:i64,
    snapshot:&Option<Snapshot>,baseline:&Baseline)->Result<()>{
    validate_pair(binding,snapshot,baseline)?;
    let content=checksum(&(binding,snapshot,baseline))?;
    db.execute("INSERT INTO authority VALUES(1,?1,?2,?3,?4,?5)",
        params![serde_json::to_string(binding)?,origin_kind,legacy_digest,content,generation])?;
    let aux=snapshot.as_ref().map(|s|serde_json::to_string(&Auxiliary::from(s))).transpose()?;
    db.execute("INSERT INTO snapshot VALUES(1,?1,?2)",params![snapshot.as_ref().map(|s|&s.cursor),aux])?;
    if let Some(s)=snapshot{
        let mut insert=db.prepare("INSERT INTO remote_item VALUES(?1,?2)")?;
        for (id,item) in &s.items{insert.execute(params![id,serde_json::to_string(item)?])?;}
    }
    let mut insert=db.prepare("INSERT INTO baseline VALUES(?1,?2)")?;
    for (path,entry) in baseline {insert.execute(params![path,serde_json::to_string(entry)?])?;}
    Ok(())
}
pub(super) fn load(owner:&State)->Result<(Option<Snapshot>,Baseline)> {
    owner.verify_state_directory()?;
    ensure!(authority(&owner.workspace.state,false)?==Authority::Sqlite,"not SQLite authority");
    let p=owner.workspace.state.join(DB);
    let (db,id)=open_existing(&p,false)?; // owner lease permits SQLite hot journal recovery
    let (_,_,snapshot,baseline)=read(&db,&owner.binding)?;
    drop(db);
    ensure!(identity(&p)?==id,"SQLite replaced during read");
    owner.verify_state_directory()?;
    Ok((snapshot,baseline))
}
/// Deliberate authorized migration entry; NOT automatic on old JSON startup.
/// Caller established current owner/instance lease and validated external
/// state/recovery prerequisites. No user payload or credential is touched.
pub(super) fn migrate(owner:&State)->Result<()> {
    owner.verify_state_directory()?;
    let dir=&owner.workspace.state;
    match authority(dir,false)? {
        Authority::Sqlite=>{load(owner)?;return Ok(())}
        Authority::Legacy=>{}
        Authority::Fresh=>anyhow::bail!("cannot migrate fresh state"),
    }
    for c in fs::read_dir(dir)? {
        ensure!(!c?.file_name().to_string_lossy().starts_with(MIGRATION),
            "unpublished SQLite migration stage exists; retain and HOLD");
    }
    let legacy_path=dir.join(INDEX);
    let legacy_id=identity(&legacy_path)?;
    let (legacy_digest,snapshot,baseline)=legacy(&legacy_path,&owner.binding)?;
    // Random, same-directory private stage: legacy layout allows this prefix.
    // keep() intentionally leaves a witness after an error/crash, avoiding
    // deletion of diagnostic/unknown state. No automatic retry with stale stage.
    let f=tempfile::Builder::new().prefix(MIGRATION).tempfile_in(dir)?;
    let (file,stage)=f.keep()?;
    drop(file);
    let (mut db,stage_id)=open_existing(&stage,false)?;
    db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;")?;
    {
        let tx=db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch("PRAGMA application_id=1129533252; PRAGMA user_version=2;")?;
        tx.execute_batch(SCHEMA)?;
        insert_generation(&tx,&owner.binding,"legacy-v1",&legacy_digest,1,&snapshot,&baseline)?;
        tx.commit()?;
    }
    full_check(&db)?;
    let (found,generation,ss,aa)=read(&db,&owner.binding)?;
    // Entry::PartialEq deliberately ignores wire metadata; compare canonical
    // serde/BLAKE3 instead of relying on map/entry PartialEq.
    ensure!(found==legacy_digest&&generation==1
        &&checksum(&(&owner.binding,&ss,&aa))?==legacy_digest,"migration readback mismatch");
    drop(db);
    fs::OpenOptions::new().read(true).write(true).open(&stage)?.sync_all()?;
    ensure!(identity(&stage)?==stage_id,"migration stage replaced");
    owner.verify_state_directory()?;
    ensure!(identity(&legacy_path)?==legacy_id,"legacy replaced before publication");
    let (again,_,_)=legacy(&legacy_path,&owner.binding)?;
    ensure!(again==legacy_digest,"legacy changed before publication");
    ensure!(authority(dir,false)?==Authority::Legacy,"authority changed");
    let dest=dir.join(DB);
    // MoveFileExW without REPLACE_EXISTING/ALLOW_COPY is same-volume,
    // no-clobber publication; old layout rejects this filename. On a failed
    // rename the private stage remains a witness and legacy stays authoritative.
    publish_noclobber(&stage,&dest)?;
    sync_dir(dir)?;
    ensure!(identity(&dest)?==stage_id,"published SQLite identity mismatch; HOLD");
    load(owner)?;
    Ok(())
}
#[cfg(windows)]
fn publish_noclobber(from:&Path,to:&Path)->Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{MoveFileExW,MOVEFILE_WRITE_THROUGH};
    let a:Vec<u16>=from.as_os_str().encode_wide().chain(Some(0)).collect();
    let b:Vec<u16>=to.as_os_str().encode_wide().chain(Some(0)).collect();
    ensure!(!a[..a.len()-1].contains(&0)&&!b[..b.len()-1].contains(&0),"invalid path");
    if unsafe{MoveFileExW(a.as_ptr(),b.as_ptr(),MOVEFILE_WRITE_THROUGH)}==0 {
        return Err(std::io::Error::last_os_error().into())
    }
    Ok(())
}
#[cfg(target_os="linux")]
fn publish_noclobber(from:&Path,to:&Path)->Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let a=std::ffi::CString::new(from.as_os_str().as_bytes())?;
    let b=std::ffi::CString::new(to.as_os_str().as_bytes())?;
    if unsafe{libc::renameat2(libc::AT_FDCWD,a.as_ptr(),libc::AT_FDCWD,b.as_ptr(),libc::RENAME_NOREPLACE)}!=0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}
#[cfg(target_os="macos")]
fn publish_noclobber(from:&Path,to:&Path)->Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let a=std::ffi::CString::new(from.as_os_str().as_bytes())?;
    let b=std::ffi::CString::new(to.as_os_str().as_bytes())?;
    if unsafe{libc::renamex_np(a.as_ptr(),b.as_ptr(),libc::RENAME_EXCL)}!=0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}
#[cfg(not(any(windows,target_os="linux",target_os="macos")))]
fn publish_noclobber(_from:&Path,_to:&Path)->Result<()> {
    anyhow::bail!("OneDrive SQLite no-replace publication unavailable on this platform")
}

/// Existing confirmed-authority path: baseline/cursor/tree are updated in one
/// transaction; unchanged remote rows stay untouched. No legacy JSON writes.
pub(super) fn commit(owner:&State,snapshot:&Snapshot,baseline:&Baseline)->Result<()> {
    owner.verify_state_directory()?;
    let dir=&owner.workspace.state;
    ensure!(authority(dir,false)?==Authority::Sqlite,"SQLite authority required");
    let p=dir.join(DB);
    let (mut db,id)=open_existing(&p,false)?;
    db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;")?;
    {
        let tx=db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (legacy_digest,generation,old_snapshot,old_baseline)=read(&tx,&owner.binding)?;
        ensure!(checksum(&(&owner.binding,&old_snapshot,&old_baseline))?
            ==checksum(&(&owner.binding,&owner.snapshot,&owner.baseline))?,
            "SQLite authority changed since load");
        validate(&owner.binding.root_id,snapshot,baseline)?;
        // Item IDs are stable keys. Compare serialized representations rather
        // than PartialEq, which may intentionally ignore fields.
        {
            let mut del=tx.prepare("DELETE FROM remote_item WHERE id=?1")?;
            if let Some(s)=old_snapshot.as_ref(){
                for k in s.items.keys() {if !snapshot.items.contains_key(k){del.execute([k])?;}}
            }
            let mut up=tx.prepare("INSERT INTO remote_item(id,item) VALUES(?1,?2) ON CONFLICT(id) DO UPDATE SET item=excluded.item")?;
            for (k,v) in &snapshot.items{
                let new=serde_json::to_string(v)?;
                if old_snapshot.as_ref().and_then(|s|s.items.get(k)).map(serde_json::to_string).transpose()?.as_deref()!=Some(new.as_str()){
                    up.execute(params![k,new])?;
                }
            }
        }
        {
            let mut del=tx.prepare("DELETE FROM baseline WHERE path=?1")?;
            for k in old_baseline.keys(){if !baseline.contains_key(k){del.execute([k])?;}}
            let mut up=tx.prepare("INSERT INTO baseline(path,entry) VALUES(?1,?2) ON CONFLICT(path) DO UPDATE SET entry=excluded.entry")?;
            for (k,v) in baseline{
                let new=serde_json::to_string(v)?;
                if old_baseline.get(k).map(serde_json::to_string).transpose()?.as_deref()!=Some(new.as_str()){
                    up.execute(params![k,new])?;
                }
            }
        }
        let aux=serde_json::to_string(&Auxiliary::from(snapshot))?;
        ensure!(tx.execute("UPDATE snapshot SET cursor=?1,auxiliary=?2 WHERE singleton=1",params![&snapshot.cursor,aux])?==1,
            "snapshot row missing");
        let gen=generation.checked_add(1).context("SQLite generation exhausted")?;
        let expected=checksum(&(&owner.binding,&Some(&snapshot),&baseline))?;
        ensure!(tx.execute("UPDATE authority SET generation=?1,content_digest=?2 WHERE singleton=1 AND origin_digest=?3 AND generation=?4",
            params![gen,expected,legacy_digest,generation])?==1,"authority row changed");
        // Do not rehash unrelated source content. This is metadata consistency.
        // Full logical readback before COMMIT is initially conservative; later
        // optimize using per-table delta proofs only if equally fail-closed.
        let (_,after,ss,aa)=read(&tx,&owner.binding)?;
        ensure!(after==gen&&checksum(&(&owner.binding,&ss,&aa))?==expected,
            "SQLite generation readback differs");
        tx.commit()?;
    }
    drop(db);
    ensure!(identity(&p)?==id,"SQLite replaced after update; HOLD");
    owner.verify_state_directory()?;
    Ok(())
}

/// Call only for explicitly authorized new workspaces after the existing
/// registry/owner fresh-state check. Absence is not authorization.
pub(super) fn initialize_fresh(owner:&State)->Result<()>{
    owner.verify_state_directory()?;
    let dir=&owner.workspace.state;
    ensure!(authority(dir,true)?==Authority::Fresh,"not fresh");
    for c in fs::read_dir(dir)?{
        ensure!(!c?.file_name().to_string_lossy().starts_with(MIGRATION),
            "unpublished SQLite stage exists; HOLD");
    }
    let snapshot=None;let baseline=Baseline::new();
    let origin=checksum(&(&owner.binding,&snapshot,&baseline))?;
    let f=tempfile::Builder::new().prefix(MIGRATION).tempfile_in(dir)?;
    let (file,stage)=f.keep()?;drop(file);
    let (mut db,stage_id)=open_existing(&stage,false)?;
    db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;")?;
    {
        let tx=db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch("PRAGMA application_id=1129533252; PRAGMA user_version=2;")?;
        tx.execute_batch(SCHEMA)?;
        insert_generation(&tx,&owner.binding,"fresh-v2",&origin,1,&snapshot,&baseline)?;
        tx.commit()?;
    }
    full_check(&db)?;
    let (found,generation,ss,aa)=read(&db,&owner.binding)?;
    ensure!(found==origin&&generation==1&&ss.is_none()&&aa.is_empty(),"fresh readback");
    drop(db);
    fs::OpenOptions::new().read(true).write(true).open(&stage)?.sync_all()?;
    owner.verify_state_directory()?;
    ensure!(authority(dir,true)?==Authority::Fresh&&identity(&stage)?==stage_id,"fresh stage replaced");
    let dest=dir.join(DB);
    publish_noclobber(&stage,&dest)?;
    sync_dir(dir)?;
    ensure!(identity(&dest)?==stage_id,"published SQLite identity differs");
    load(owner)?;
    Ok(())
}
