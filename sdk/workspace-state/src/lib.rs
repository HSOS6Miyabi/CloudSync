//! Durable, shared workspace state. Unlike a derived synchronization index,
//! this database is never automatically rebuilt on corruption or ambiguity.
pub mod allocation_retry;
mod wps_legacy_artifact;
pub use wps_legacy_artifact::{WpsLegacyArtifact,WpsLegacyArtifactAnchor,read_wps_legacy_artifact,observe_wps_legacy_artifact,wps_legacy_artifact_name};
use anyhow::{bail, ensure, Context, Result};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior};
use std::{fs, io::{Read,Write}, path::{Path, PathBuf}, time::Duration};

pub const DATABASE_FILE: &str = "state.db";
const APPLICATION_ID: i64 = 0x43535354; // CSST
pub const AUTHORITY_WITNESS:&str=".cloudsync-state-v1";
const FIRST_INITIALIZER_WINDOW:Duration=Duration::from_secs(2);
pub struct LocalExcludedScope<'a>{
    state_dir:&'a std::path::Path,
    prove:&'a dyn Fn(&std::path::Path,&std::fs::File,bool)->Result<()>,
}
impl<'a> LocalExcludedScope<'a>{
    pub fn new(state_dir:&'a std::path::Path,
        prove:&'a dyn Fn(&std::path::Path,&std::fs::File,bool)->Result<()>)->Result<Self>{
        anyhow::ensure!(state_dir.is_absolute(),"scoped state path must be exact absolute owner path");
        Ok(Self{state_dir,prove})
    }
    fn prove_path(&self,path:&std::path::Path,f:&std::fs::File,directory:bool)->Result<()>{
        let allowed=if directory{path==self.state_dir}else{
            path.parent()==Some(self.state_dir)
            &&path.file_name().and_then(|v|v.to_str()).is_some_and(|name|matches!(name,
                "state.db"|"state.db-wal"|"state.db-shm"|"state.db-journal"|".cloudsync-state-v1"))
        };
        anyhow::ensure!(allowed,"unqualified reparse state path");
        (self.prove)(path,f,directory)
    }
}

const SCHEMA: &str = "CREATE TABLE schema_versions (module TEXT PRIMARY KEY NOT NULL, version INTEGER NOT NULL CHECK(version>0)) WITHOUT ROWID;";

fn ordinary(path: &Path, directory: bool, scope:Option<&LocalExcludedScope<'_>>) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(!metadata.file_type().is_symlink() && if directory { metadata.is_dir() } else { metadata.is_file() }, "workspace state object is not ordinary");
    #[cfg(windows)] {
        use std::os::windows::fs::MetadataExt;
        ensure!(metadata.file_attributes() & 0x400 == 0 || scope.is_some(), "workspace state reparse point");
    }
    Ok(())
}
fn present(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind()==std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}
// Prototype: durable independent authority witness bound to actual state
// directory physical identity. It carries no policy or business state.
#[cfg(windows)]
fn win_id(file:&fs::File,path:&Path,directory:bool,scope:Option<&LocalExcludedScope<'_>>)->Result<String>{
    win_id_mode(file,path,directory,scope,None)
}
#[cfg(windows)]
fn win_id_mode(file:&fs::File,path:&Path,directory:bool,
    scope:Option<&LocalExcludedScope<'_>>,artifact_leaf:Option<&str>)->Result<String>{
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle,GetFileInformationByHandleEx,BY_HANDLE_FILE_INFORMATION,FILE_ID_INFO,FileIdInfo};
    let mut link:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
    let mut id:FILE_ID_INFO=unsafe{std::mem::zeroed()};
    let h=file.as_raw_handle() as _;
    anyhow::ensure!(unsafe{GetFileInformationByHandle(h,&mut link)}!=0
        &&unsafe{GetFileInformationByHandleEx(h,FileIdInfo,(&mut id as *mut FILE_ID_INFO).cast(),
          std::mem::size_of::<FILE_ID_INFO>() as u32)}!=0,"state physical identity unavailable");
    let attrs=link.dwFileAttributes;
    anyhow::ensure!(((attrs&0x10)!=0)==directory&&(directory||link.nNumberOfLinks==1)
        &&attrs&(0x40|0x1000|0x40000|0x400000)==0&&id.VolumeSerialNumber!=0
        &&id.FileId.Identifier!=[0;16],"nonordinary/nonresident state identity");
    if attrs&0x400!=0{
        use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_TAG_INFO,FileAttributeTagInfo};
        use windows_sys::Win32::System::SystemServices::{IO_REPARSE_TAG_CLOUD,IO_REPARSE_TAG_CLOUD_MASK};
        let mut tag:FILE_ATTRIBUTE_TAG_INFO=unsafe{std::mem::zeroed()};
        anyhow::ensure!(unsafe{GetFileInformationByHandleEx(h,FileAttributeTagInfo,
            (&mut tag as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32)}!=0
            &&(tag.ReparseTag & !IO_REPARSE_TAG_CLOUD_MASK)==IO_REPARSE_TAG_CLOUD,
            "state reparse object is not a Cloud Filter placeholder");
        // Reject arbitrary reparse point by default. Even a syntactically
        // valid Cloud Filter tag is NOT sufficient. App must prove the exact
        // held local-excluded object, including ownership and current residency.
        let scope=scope.ok_or_else(||anyhow::anyhow!("state reparse point not admitted"))?;
        if let Some(leaf)=artifact_leaf{
            ensure!(!directory&&wps_legacy_artifact_name(leaf)&&path.parent()==Some(scope.state_dir)
                &&path.file_name().and_then(|v|v.to_str())==Some(leaf),"unqualified WPS legacy artifact path");
            (scope.prove)(path,file,false)?;
        }else{scope.prove_path(path,file,directory)?;}
    }else{
        anyhow::ensure!(attrs&0x100000==0,"ordinary source nonresident state");
    }
    // Actual excluded attrs carry UNPINNED; allowed only by the positive
    // local-exclusion proof above. OFFLINE/RECALL were rejected before proof.
    let leaf=id.FileId.Identifier.iter().map(|b|format!("{b:02x}")).collect::<String>();
    Ok(format!("win:{:016x}:{leaf}",id.VolumeSerialNumber))
}

fn checked_open_scoped(path:&Path,directory:bool,scope:Option<&LocalExcludedScope<'_>>)->Result<(fs::File,String)>{
    ordinary(path,directory,scope)?;
    let mut o=fs::OpenOptions::new();o.read(true);
    #[cfg(windows)]{
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_OPEN_NO_RECALL,FILE_FLAG_BACKUP_SEMANTICS,FILE_READ_ATTRIBUTES,FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE};
        o.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL|if directory{FILE_FLAG_BACKUP_SEMANTICS}else{0})
            .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE);
        if directory{o.access_mode(FILE_READ_ATTRIBUTES);}
        let f=o.open(path)?;
        let id=win_id(&f,path,directory,scope)?;
        return Ok((f,id))
    }
    #[cfg(unix)]{
        use std::os::unix::fs::{MetadataExt,OpenOptionsExt};
        o.custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|if directory{libc::O_DIRECTORY}else{0});
        let file=o.open(path)?;
        let m=file.metadata()?;
        ensure!(if directory{m.is_dir()}else{m.is_file()&&m.nlink()==1},"nonordinary state identity");
        return Ok((file,format!("unix:{}:{}",m.dev(),m.ino())))
    }
    #[cfg(not(any(windows,unix)))] anyhow::bail!("physical state identity unavailable")
}
#[cfg(test)]fn checked_open(path:&Path,directory:bool)->Result<(fs::File,String)>{checked_open_scoped(path,directory,None)}
fn directory_identity_scoped(dir:&Path,scope:Option<&LocalExcludedScope<'_>>)->Result<String>{Ok(checked_open_scoped(dir,true,scope)?.1)}
#[cfg(test)]fn directory_identity(dir:&Path)->Result<String>{directory_identity_scoped(dir,None)}
fn witness_value(dir:&Path,scope:Option<&LocalExcludedScope<'_>>)->Result<Vec<u8>>{
    Ok(format!("CSST-WITNESS-V1\n{}\n",directory_identity_scoped(dir,scope)?).into_bytes())
}
pub fn authority_witness_present(dir:&Path)->Result<bool>{authority_witness_present_scoped(dir,None)}
pub fn authority_witness_present_scoped(dir:&Path,scope:Option<&LocalExcludedScope<'_>>)->Result<bool>{
    let p=dir.join(AUTHORITY_WITNESS);
    if !present(&p)?{return Ok(false)}
    let (f,key)=checked_open_scoped(&p,false,scope)?;
    let mut bytes=Vec::new();(&f).take(257).read_to_end(&mut bytes)?;
    ensure!(bytes==witness_value(dir,scope)?,"workspace state authority witness binding/corruption");
    ensure!(checked_open_scoped(&p,false,scope)?.1==key,"authority witness replaced");
    Ok(true)
}
fn collision(e:&anyhow::Error)->bool{
    e.chain().filter_map(|v|v.downcast_ref::<std::io::Error>()).any(|e|e.kind()==std::io::ErrorKind::AlreadyExists
        ||matches!(e.raw_os_error(),Some(80|183)))
}
fn create_witness(dir:&Path,scope:Option<&LocalExcludedScope<'_>>)->Result<bool>{
    // private candidate is completely written and flushed before atomic
    // create-new by-name publication. Winner alone owns DB initialization.
    let mut f=tempfile::Builder::new().prefix(".cloudsync-state-witness-stage-").suffix(".tmp").tempfile_in(dir)?;
    f.write_all(&witness_value(dir,scope)?)?;f.as_file_mut().sync_all()?;
    match publish_new(f.into_temp_path(),&dir.join(AUTHORITY_WITNESS)){
        Ok(())=>{#[cfg(unix)]fs::File::open(dir)?.sync_all()?;ensure!(authority_witness_present_scoped(dir,scope)?,"witness readback");Ok(true)}
        Err(e) if collision(&e)=>{ensure!(authority_witness_present_scoped(dir,scope)?,"concurrent witness mismatch");Ok(false)}
        Err(e)=>Err(e)
    }
}
fn wait_for_first_creator(dir:&Path,path:&Path,scope:Option<&LocalExcludedScope<'_>>)->Result<()>{
    // Immutable witness from a previous installation with lost main DB
    // is never permission to recreate. A newly published marker may be a
    // competing first initializer; wait briefly for its winner only.
    ensure!(authority_witness_present_scoped(dir,scope)?,"workspace authority witness absent");
    let age=fs::metadata(dir.join(AUTHORITY_WITNESS))?.modified()?.elapsed().unwrap_or_default();
    if age<=FIRST_INITIALIZER_WINDOW{
        let start=std::time::Instant::now();
        while start.elapsed()<FIRST_INITIALIZER_WINDOW{
            if present(path)?{return Ok(())}
            std::thread::sleep(Duration::from_millis(25));
        }
    }
    ensure!(present(path)?,"workspace state main missing with durable authority witness (HOLD)");
    Ok(())
}
fn checked_main_header(path:&Path,scope:Option<&LocalExcludedScope<'_>>)->Result<String>{
    // Read header before READ_WRITE SQLite can recover a foreign hot journal.
    let (mut file,id)=checked_open_scoped(path,false,scope)?;
    let mut header=[0u8;100];file.read_exact(&mut header)?;
    ensure!(&header[..16]==b"SQLite format 3\0"
        &&i64::from(u32::from_be_bytes(header[68..72].try_into()?))==APPLICATION_ID,
        "foreign or corrupt state main header (never rebuild)");
    ensure!(checked_open_scoped(path,false,scope)?.1==id,"state main replaced");
    Ok(id)
}
/// Transitional explicit adoption: caller provides qualified physical owner
/// identity and a closure proving the existing component/state binding.
pub fn adopt_existing(state_dir:&Path,expected_directory_identity:&str,
    qualify:impl FnOnce(&Connection)->Result<()>)->Result<Connection>{
    adopt_existing_scoped(state_dir,expected_directory_identity,None,qualify)
}
pub fn adopt_existing_scoped(state_dir:&Path,expected_directory_identity:&str,
    scope:Option<&LocalExcludedScope<'_>>,qualify:impl FnOnce(&Connection)->Result<()>)->Result<Connection>{
    ensure!(directory_identity_scoped(state_dir,scope)?==expected_directory_identity,"adoption directory differs");
    let path=state_dir.join(DATABASE_FILE);let id=checked_main_header(&path,scope)?;
    let conn=connect(&path,scope)?;check_identity(&conn)?;
    qualify(&conn)?;
    ensure!(checked_open_scoped(&path,false,scope)?.1==id&&directory_identity_scoped(state_dir,scope)?==expected_directory_identity,
        "adoption owner changed");
    if !authority_witness_present_scoped(state_dir,scope)? {create_witness(state_dir,scope)?;}
    ensure!(authority_witness_present_scoped(state_dir,scope)?,"authority adoption unavailable");
    Ok(conn)
}
fn sidecars(path: &Path,scope:Option<&LocalExcludedScope<'_>>) -> Result<()> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut name=path.as_os_str().to_os_string();name.push(suffix);
        let leaf=PathBuf::from(name);
        if present(&leaf)? { checked_open_scoped(&leaf,false,scope)?; }
    }
    Ok(())
}
fn connect(path: &Path,scope:Option<&LocalExcludedScope<'_>>) -> Result<Connection> {
    checked_open_scoped(path,false,scope)?;
    sidecars(path,scope)?;
    let conn=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
    conn.busy_timeout(Duration::from_secs(15))?;
    conn.pragma_update(None,"foreign_keys",true)?;
    conn.pragma_update(None,"trusted_schema",false)?;
    conn.pragma_update(None,"synchronous","FULL")?;
    Ok(conn)
}
fn check_identity(conn: &Connection) -> Result<()> {
    let id: i64=conn.pragma_query_value(None,"application_id",|r|r.get(0))?;
    ensure!(id==APPLICATION_ID,"unknown or corrupt workspace state database (never rebuild)");
    let count: i64=conn.query_row("SELECT count(*) FROM sqlite_schema WHERE type='table' AND name='schema_versions'",[],|r|r.get(0))?;
    ensure!(count==1,"workspace state has no schema registry");
    // Exercise the registry shape; ordinary I/O or SQLITE_CORRUPT propagates.
    let _=conn.prepare("SELECT module, version FROM schema_versions LIMIT 0")?;
    let actual:String=conn.query_row("SELECT sql FROM sqlite_schema WHERE type='table' AND name='schema_versions'",[],|r|r.get(0))?;
    let canonical=|v:&str|v.trim_end_matches(';').split_whitespace().collect::<Vec<_>>().join(" ");
    ensure!(canonical(&actual)==canonical(SCHEMA),"unknown state schema registry shape");
    Ok(())
}
#[cfg(test)] fn create_first(dir:&Path,path:&Path)->Result<()>{create_first_scoped(dir,path,None)}
fn create_first_scoped(dir: &Path,path:&Path,scope:Option<&LocalExcludedScope<'_>>) -> Result<()> {
    // No pending remote request can exist before the first initialized database
    // is durably published. Create a fully formed SQLite file in this directory;
    // do not initialize an existing zero-byte/foreign/corrupt state.db in place.
    let candidate=tempfile::Builder::new().prefix(".cloudsync-state-init-").suffix(".tmp").tempfile_in(dir)?.into_temp_path();
    let mut conn=connect(&candidate,scope)?;
    let mode:String=conn.query_row("PRAGMA journal_mode=WAL",[],|r|r.get(0))?;
    ensure!(mode.eq_ignore_ascii_case("wal"),"workspace state durable WAL unavailable");
    let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.pragma_update(None,"application_id",APPLICATION_ID)?;
    tx.execute_batch(SCHEMA)?;
    tx.commit()?;
    check_identity(&conn)?;
    let (busy,_,_):(i64,i64,i64)=conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
    ensure!(busy==0,"first state DB checkpoint failed");
    conn.close().map_err(|(_,e)|e)?;
    // WAL mode is persistent; after private checkpoint and close there is no WAL to orphan on publication.
    fs::OpenOptions::new().read(true).write(true).open(&candidate)?.sync_all()?;
    let result=publish_new(candidate, path);
    if let Err(error)=result {
        // An independently initialized winner is allowed, but never overwrite a
        // file that appeared. The caller validates the actual winner below.
        if !collision(&error)||!present(path)? { return Err(error); }
    }
    #[cfg(unix)] fs::File::open(dir)?.sync_all()?;
    Ok(())
}
#[cfg(windows)]
fn publish_new(mut candidate:tempfile::TempPath,path:&Path)->Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{GetFileAttributesW,SetFileAttributesW,MoveFileExW,FILE_ATTRIBUTE_TEMPORARY,FILE_ATTRIBUTE_NORMAL,MOVEFILE_WRITE_THROUGH};
    let src:Vec<u16>=candidate.as_os_str().encode_wide().chain(Some(0)).collect();
    let dest:Vec<u16>=path.as_os_str().encode_wide().chain(Some(0)).collect();
    // Preserve other attributes, clear only our generated temporary attribute.
    let attrs=unsafe {GetFileAttributesW(src.as_ptr())};
    ensure!(attrs!=u32::MAX,"workspace state temp attributes unavailable");
    if attrs & FILE_ATTRIBUTE_TEMPORARY != 0 {
        let new=attrs & !FILE_ATTRIBUTE_TEMPORARY;
        if unsafe {SetFileAttributesW(src.as_ptr(),if new==0{FILE_ATTRIBUTE_NORMAL}else{new})}==0 {return Err(std::io::Error::last_os_error().into());}
    }
    // No REPLACE_EXISTING; write-through on the same volume before returning.
    // Disarm previous name before rename so another file at that name is never deleted.
    candidate.disable_cleanup(true);
    if unsafe {MoveFileExW(src.as_ptr(),dest.as_ptr(),MOVEFILE_WRITE_THROUGH)}==0 {
        let error=std::io::Error::last_os_error();
        // On collision, this same private randomly-created source was not moved.
        // Its original TempPath may clean it; all ambiguous errors retain evidence.
        if matches!(error.raw_os_error(),Some(80|183)) {candidate.disable_cleanup(false);}
        return Err(error.into());
    }
    Ok(())
}
#[cfg(not(windows))]
fn publish_new(mut candidate:tempfile::TempPath,path:&Path)->Result<()> {
    candidate.persist_noclobber(path)?;Ok(())
}
/// Open the one durable workspace state database. The caller supplies an
/// already-qualified, existing workspace index directory, never a user path.
/// File-system access errors, invalid identity, or corruption are returned to
/// the caller as HOLD; no fallback-to-new, automatic repair, or index reset.
pub fn open(state_dir: &Path) -> Result<Connection> {
    open_mode(state_dir,true,None)
}
/// Require an existing durable authority; do not recreate a lost main DB.
pub fn open_existing(state_dir:&Path)->Result<Connection>{open_mode(state_dir,false,None)}
/// Only a separately authorized application owner may supply this scope.
/// The SDK still checks actual Cloud Filter tag, exact path and physical ID.
pub fn open_scoped(state_dir:&Path,scope:&LocalExcludedScope<'_>)->Result<Connection>{open_mode(state_dir,true,Some(scope))}
pub fn open_existing_scoped(state_dir:&Path,scope:&LocalExcludedScope<'_>)->Result<Connection>{open_mode(state_dir,false,Some(scope))}
fn open_mode(state_dir:&Path, allow_create:bool,scope:Option<&LocalExcludedScope<'_>>)->Result<Connection>{
    if let Some(sc)=scope{ensure!(sc.state_dir==state_dir,"scope root mismatch");}
    checked_open_scoped(state_dir,true,scope)?;
    let path=state_dir.join(DATABASE_FILE);
    let witness=authority_witness_present_scoped(state_dir,scope)?;
    if !present(&path)? {
        ensure!(allow_create,"workspace state authority missing (never recreate on normal reopen)");
        // Main missing with old marker never falls back to legacy import.
        if witness { wait_for_first_creator(state_dir,&path,scope)?; }
        else{
            for suffix in ["-wal","-shm","-journal"]{
                ensure!(!present(&state_dir.join(format!("{DATABASE_FILE}{suffix}")))?,
                    "workspace state main DB missing with surviving journal");
            }
            let won=create_witness(state_dir,scope)?;
            if won {
                // No other successful marker publisher may call create_first.
                ensure!(!present(&path)?,"unexpected main before first creator");
                create_first_scoped(state_dir,&path,scope)?;
            }else{wait_for_first_creator(state_dir,&path,scope)?;}
        }
    }
    ensure!(authority_witness_present_scoped(state_dir,scope)?,"existing state main lacks authority witness; qualified adoption required");
    let main_id=checked_main_header(&path,scope)?;
    let conn=connect(&path,scope)?;
    check_identity(&conn)?;
    ensure!(checked_open_scoped(&path,false,scope)?.1==main_id,"main replaced during open");
    let mode:String=conn.query_row("PRAGMA journal_mode",[],|r|r.get(0))?;
    ensure!(mode.eq_ignore_ascii_case("wal"),"workspace state durable WAL unavailable");
    conn.pragma_update(None,"synchronous","FULL")?;
    Ok(conn)
}
/// Read-only authority observation for a higher-level derived-index fresh
/// gate. No provider meaning is inferred from the mere presence of a DB.
/// Caller must qualify owner root/remote binding and known/pending component
/// states in one consistent read snapshot (callback below).
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct AuthoritySeal {
    pub directory_id:String,
    pub main_id:String,
    pub witness_id:String,
    pub schema_modules:std::collections::BTreeMap<String,i64>,
}
pub fn inspect_authority_readonly(dir:&Path)->Result<AuthoritySeal>{
    inspect_qualified_authority(dir,|_,_|Ok(())).map(|(seal,_)|seal)
}
// Immutable SQLite is safe only for a checkpointed main file with no
// sidecar evidence. This is a read-only preflight, not a substitute for the
// caller repeating qualification while holding the real workspace owner lease.
#[derive(Debug,PartialEq,Eq)]
struct MainObservation{identity:String,length:u64,modified:std::time::SystemTime,header:[u8;100]}
fn checkpointed_main(path:&Path,scope:Option<&LocalExcludedScope<'_>>)->Result<MainObservation>{
    for suffix in ["-wal","-shm","-journal"]{
        let mut name=path.as_os_str().to_os_string();name.push(suffix);
        ensure!(!present(Path::new(&name))?,"state main not checkpointed or actively open; HOLD");
    }
    let (mut f,identity)=checked_open_scoped(path,false,scope)?;
    let m=f.metadata()?;let mut header=[0u8;100];f.read_exact(&mut header)?;
    ensure!(&header[..16]==b"SQLite format 3\0"
        &&i64::from(u32::from_be_bytes(header[68..72].try_into()?))==APPLICATION_ID,
        "foreign state main");
    ensure!(checked_open_scoped(path,false,scope)?.1==identity,"checkpointed state replaced");
    Ok(MainObservation{identity,length:m.len(),modified:m.modified()?,header})
}
fn immutable_uri(path:&Path)->Result<String>{
    let canon=path.canonicalize()?;
    let raw=canon.to_str().context("SQLite immutable path not Unicode")?;
    #[cfg(windows)]let raw=raw.strip_prefix(r"\\?\").unwrap_or(raw);
    let raw=raw.replace('\\',"/");
    // Do not guess UNC authority or allow URI option injection by a path.
    ensure!(!raw.starts_with("//"),"immutable state inspection requires local path");
    #[cfg(windows)]ensure!(raw.as_bytes().get(1)==Some(&b':'),"immutable state drive unavailable");
    let mut encoded=String::new();
    for b in raw.trim_start_matches('/').bytes(){
        if b.is_ascii_alphanumeric()||matches!(b,b'/'|b':'|b'-'|b'_'|b'.'|b'~'){encoded.push(char::from(b));}
        else{encoded.push_str(&format!("%{b:02X}"));}
    }
    Ok(format!("file:///{encoded}?mode=ro&immutable=1"))
}
pub fn inspect_qualified_authority<T>(dir:&Path,
    qualify:impl FnOnce(&Transaction<'_>,&AuthoritySeal)->Result<T>)->Result<(AuthoritySeal,T)>{
    inspect_qualified_authority_scoped(dir,None,qualify)
}
pub fn inspect_qualified_authority_scoped<T>(dir:&Path,scope:Option<&LocalExcludedScope<'_>>,
    qualify:impl FnOnce(&Transaction<'_>,&AuthoritySeal)->Result<T>)->Result<(AuthoritySeal,T)>{
    if let Some(sc)=scope{ensure!(sc.state_dir==dir,"scope root mismatch");}
    let directory_id=directory_identity_scoped(dir,scope)?;
    ensure!(authority_witness_present_scoped(dir,scope)?,"state authority witness absent");
    let witness_id=checked_open_scoped(&dir.join(AUTHORITY_WITNESS),false,scope)?.1;
    let path=dir.join(DATABASE_FILE);
    ensure!(present(&path)?,"state authority missing");
    let before=checkpointed_main(&path,scope)?;
    let main_id=before.identity.clone();
    let uri=immutable_uri(&path)?;
    let mut db=Connection::open_with_flags(Path::new(&uri),OpenFlags::SQLITE_OPEN_READ_ONLY
        |OpenFlags::SQLITE_OPEN_NO_MUTEX|OpenFlags::SQLITE_OPEN_NOFOLLOW|OpenFlags::SQLITE_OPEN_URI)?;
    db.busy_timeout(Duration::from_millis(500))?;
    db.pragma_update(None,"query_only",true)?;
    db.pragma_update(None,"trusted_schema",false)?;
    let tx=db.transaction_with_behavior(TransactionBehavior::Deferred)?;
    check_identity(&tx)?;
    let mut schema_modules=std::collections::BTreeMap::new();
    {
        let mut q=tx.prepare("SELECT module,version FROM schema_versions ORDER BY module")?;
        let mut rows=q.query([])?;
        while let Some(row)=rows.next()?{
            let module:String=row.get(0)?;let version:i64=row.get(1)?;
            ensure!(!module.is_empty()&&module.len()<=64&&module.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'_')
                &&version>0&&schema_modules.insert(module,version).is_none(),"invalid state component registry");
        }
    }
    let seal=AuthoritySeal{directory_id,main_id,witness_id,schema_modules};
    let result=qualify(&tx,&seal)?;
    tx.commit()?;drop(db);
    ensure!(directory_identity_scoped(dir,scope)?==seal.directory_id&&authority_witness_present_scoped(dir,scope)?
        &&checked_open_scoped(&dir.join(AUTHORITY_WITNESS),false,scope)?.1==seal.witness_id
        &&checkpointed_main(&path,scope)?==before,"state authority changed during read");
    Ok((seal,result))
}
/// Initialize a named component schema exactly once in a short IMMEDIATE
/// transaction. No component owns global user_version. Version mismatch or a
/// failed DDL transaction leaves existing durable evidence untouched.
pub fn ensure_schema(conn:&mut Connection,module:&str,version:i64,init:impl FnOnce(&Transaction<'_>)->Result<()>) -> Result<()> {
    ensure!(version>0 && !module.is_empty() && module.len()<=64 && module.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b==b'_'),"invalid state schema module/version");
    check_identity(conn)?;
    // Normal read/known schema requires no write transaction. Only the first
    // component bootstrap takes IMMEDIATE, then rechecks after acquisition.
    let existing:Option<i64>=conn.query_row("SELECT version FROM schema_versions WHERE module=?1",[module],|r|r.get(0)).optional()?;
    if let Some(found)=existing {
        ensure!(found==version,"workspace state component schema mismatch: {module} version {found}, expected {version}");
        return Ok(());
    }
    let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let old:Option<i64>=tx.query_row("SELECT version FROM schema_versions WHERE module=?1",[module],|r|r.get(0)).optional()?;
    match old {
        Some(found) if found==version => {},
        Some(found) => bail!("workspace state component schema mismatch: {module} version {found}, expected {version}"),
        None => {init(&tx).context("workspace state component initialization")?;tx.execute("INSERT INTO schema_versions(module,version) VALUES (?1,?2)",(module,version))?;}
    }
    tx.commit()?;Ok(())
}
#[cfg(test)] mod tests {
    use super::*;
    #[test] fn two_components_one_authority() -> Result<()> {
        let d=tempfile::tempdir()?;let mut a=open(d.path())?;
        ensure_schema(&mut a,"wps_block",1,|tx|{tx.execute_batch("CREATE TABLE wps_block_attempts(id INTEGER PRIMARY KEY,phase TEXT); INSERT INTO wps_block_attempts VALUES(1,'commit-armed');")?;Ok(())})?;
        let mut b=open(d.path())?;ensure_schema(&mut b,"processor",1,|tx|{tx.execute_batch("CREATE TABLE processor_policy(id INTEGER PRIMARY KEY,body TEXT);")?;Ok(())})?;
        ensure_schema(&mut b,"wps_block",1,|_|bail!("must not rerun init"))?;
        assert!(ensure_schema(&mut b,"wps_block",2,|_|Ok(())).is_err());
        assert_eq!(a.query_row("SELECT phase FROM wps_block_attempts",[],|r|r.get::<_,String>(0))?,"commit-armed");
        assert_eq!(a.pragma_query_value(None,"synchronous",|r|r.get::<_,i64>(0))?,2);
        assert_eq!(a.pragma_query_value(None,"journal_mode",|r|r.get::<_,String>(0))?,"wal");Ok(())
    }
    #[test] fn init_rollback() -> Result<()> {
        let d=tempfile::tempdir()?;let mut a=open(d.path())?;
        assert!(ensure_schema(&mut a,"server",1,|tx|{tx.execute_batch("CREATE TABLE server_intents(id INTEGER)")?;bail!("synthetic interruption")}).is_err());
        assert_eq!(a.query_row("SELECT count(*) FROM sqlite_master WHERE name='server_intents'",[],|r|r.get::<_,i64>(0))?,0);
        ensure_schema(&mut a,"server",1,|tx|{tx.execute_batch("CREATE TABLE server_intents(id INTEGER)")?;Ok(())})?;Ok(())
    }
    #[test] fn never_rebuild_foreign_or_corrupt() -> Result<()> {
        for bytes in [b"".as_slice(),b"not sqlite".as_slice()] {let d=tempfile::tempdir()?;let path=d.path().join(DATABASE_FILE);fs::write(&path,bytes)?;assert!(open(d.path()).is_err());assert_eq!(fs::read(path)?,bytes);}
        let d=tempfile::tempdir()?;let conn=Connection::open(d.path().join(DATABASE_FILE))?;conn.execute_batch("CREATE TABLE foreign_table(x INTEGER)")?;drop(conn);assert!(open(d.path()).is_err());Ok(())
    }
    #[test] fn normal_reopen_requires_existing(){let d=tempfile::tempdir().unwrap();assert!(open_existing(d.path()).is_err());assert!(!d.path().join(DATABASE_FILE).exists());}
    #[test] fn missing_main_with_wal_holds() -> Result<()> {
        let d=tempfile::tempdir()?;fs::write(d.path().join("state.db-wal"),b"evidence")?;assert!(open(d.path()).is_err());assert!(!d.path().join(DATABASE_FILE).exists());Ok(())
    }
    #[test] fn concurrent_creation_preserves_authority() -> Result<()> {
        let d=tempfile::tempdir()?;let barrier=std::sync::Arc::new(std::sync::Barrier::new(4));let mut handles=Vec::new();
        for i in 0..4 {let dir=d.path().to_owned();let barrier=barrier.clone();handles.push(std::thread::spawn(move || -> Result<()> {barrier.wait();let mut conn=open(&dir)?;ensure_schema(&mut conn,"shared",1,|tx|{tx.execute_batch("CREATE TABLE shared_receipts(id INTEGER PRIMARY KEY)")?;Ok(())})?;conn.execute("INSERT INTO shared_receipts VALUES(?1)",[i])?;Ok(())}));}
        for h in handles {h.join().unwrap()?;}let conn=open(d.path())?;assert_eq!(conn.query_row("SELECT count(*) FROM shared_receipts",[],|r|r.get::<_,i64>(0))?,4);assert!(!fs::read_dir(d.path())?.any(|e|e.unwrap().file_name().to_string_lossy().starts_with(".cloudsync-state-init-")));Ok(())
    }

    #[test] fn lost_main_never_recreates_even_explicit_init() -> Result<()> {
        let d=tempfile::tempdir()?;let conn=open(d.path())?;drop(conn);
        assert!(authority_witness_present(d.path())?);
        fs::remove_file(d.path().join(DATABASE_FILE))?;
        assert!(open_existing(d.path()).is_err());assert!(open(d.path()).is_err());
        assert!(!d.path().join(DATABASE_FILE).exists());
        assert!(authority_witness_present(d.path())?);Ok(())
    }
    #[test] fn malformed_and_foreign_witness_do_not_initialize() -> Result<()> {
        let d=tempfile::tempdir()?;fs::write(d.path().join(AUTHORITY_WITNESS),b"bad")?;
        assert!(open(d.path()).is_err());assert!(!d.path().join(DATABASE_FILE).exists());
        assert_eq!(fs::read(d.path().join(AUTHORITY_WITNESS))?,b"bad");
        let a=tempfile::tempdir()?;let b=tempfile::tempdir()?;drop(open(a.path())?);
        fs::copy(a.path().join(AUTHORITY_WITNESS),b.path().join(AUTHORITY_WITNESS))?;
        assert!(open(b.path()).is_err());assert!(!b.path().join(DATABASE_FILE).exists());Ok(())
    }
    #[test] fn qualified_adoption_retains_existing_data_and_blocks_unknown_main() -> Result<()> {
        let d=tempfile::tempdir()?;create_first(d.path(),&d.path().join(DATABASE_FILE))?;
        assert!(open(d.path()).is_err());assert!(!d.path().join(AUTHORITY_WITNESS).exists());
        let id=directory_identity(d.path())?;
        assert!(adopt_existing(d.path(),"foreign-owner",|_|Ok(())).is_err());
        assert!(adopt_existing(d.path(),&id,|_|bail!("unknown owner")).is_err());
        assert!(!d.path().join(AUTHORITY_WITNESS).exists());
        let mut conn=adopt_existing(d.path(),&id,|conn|{check_identity(conn)})?;
        ensure_schema(&mut conn,"qualified",1,|tx|{tx.execute_batch("CREATE TABLE adopted(x INTEGER); INSERT INTO adopted VALUES(17)")?;Ok(())})?;
        drop(conn);
        let conn=open_existing(d.path())?;
        assert_eq!(conn.query_row("SELECT x FROM adopted",[],|r|r.get::<_,i64>(0))?,17);
        assert!(!fs::read_dir(d.path())?.any(|e|e.unwrap().file_name().to_string_lossy().starts_with(".cloudsync-state-witness-stage-")));
        Ok(())
    }

    #[test] fn readonly_direct_pristine_gate_and_module_change() -> Result<()> {
        let d=tempfile::tempdir()?;
        let mut db=open(d.path())?;
        ensure_schema(&mut db,"processor_policy",1,|tx|{
            tx.execute_batch("CREATE TABLE processor_policy_bundle(id INTEGER PRIMARY KEY, owner TEXT); INSERT INTO processor_policy_bundle VALUES(1,'qualified-root'); CREATE TABLE processor_external_intent(id INTEGER PRIMARY KEY);")?;
            Ok(())
        })?;drop(db);
        let files=||->Result<std::collections::BTreeSet<String>>{
            Ok(fs::read_dir(d.path())?.collect::<std::io::Result<Vec<_>>>()?.iter()
                .map(|e|e.file_name().to_string_lossy().to_string()).collect())
        };
        let before=files()?;
        let expected=std::collections::BTreeMap::from([("processor_policy".to_owned(),1)]);
        let gate=|tx:&Transaction<'_>,seal:&AuthoritySeal|->Result<()>{
            ensure!(seal.schema_modules==expected,"unknown component; not pristine");
            let owner:String=tx.query_row("SELECT owner FROM processor_policy_bundle WHERE id=1",[],|r|r.get(0))?;
            ensure!(owner=="qualified-root","foreign policy binding");
            ensure!(tx.query_row("SELECT count(*) FROM processor_external_intent",[],|r|r.get::<_,i64>(0))?==0,"unresolved intent");
            Ok(())
        };
        let (seal,_)=inspect_qualified_authority(d.path(),gate)?;
        assert_eq!(inspect_authority_readonly(d.path())?,seal);
        assert_eq!(files()?,before); // no sidecar/init/marker residual from readonly inspect
        let mut db=open(d.path())?;
        db.execute("INSERT INTO processor_external_intent VALUES(1)",[])?;
        let live_files=files()?;
        assert!(inspect_authority_readonly(d.path()).is_err());
        assert_eq!(files()?,live_files); // active WAL/SHM not touched by preflight
        drop(db);
        assert!(inspect_qualified_authority(d.path(),gate).is_err());
        let mut db=open(d.path())?;
        db.execute("DELETE FROM processor_external_intent",[])?;
        ensure_schema(&mut db,"direct_receipts",1,|tx|{tx.execute_batch("CREATE TABLE direct_receipts(id INTEGER)")?;Ok(())})?;
        drop(db);
        assert!(inspect_qualified_authority(d.path(),gate).is_err());
        assert_ne!(inspect_authority_readonly(d.path())?,seal);
        assert_eq!(files()?,before);
        fs::remove_file(d.path().join(DATABASE_FILE))?;
        assert!(inspect_authority_readonly(d.path()).is_err());
        assert!(!d.path().join(DATABASE_FILE).exists());
        Ok(())
    }
}
