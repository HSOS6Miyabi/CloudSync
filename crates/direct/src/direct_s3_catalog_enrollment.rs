// Explicit, local-only enrollment draft. No Store construction, credential
// resolution, provider observation, owner qualification, publishing or replay.
// This schema is separate from both ordinary Direct and a qualified catalog.
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection, DropBehavior, OpenFlags, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::{fs::{self, File, OpenOptions},io::{Read,Seek,SeekFrom,Write},path::{Path,PathBuf}};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_NO_RECALL,FILE_FLAG_OPEN_REPARSE_POINT,FILE_SHARE_READ};
use cloudsync_base::{managed_local_security as security,model};
use crate::{remote_store::Config,direct::DirectIndexPreflight};

const LEAF:&str="direct-s3-catalog-enrollment-v1.sqlite";
const INTENT:&str="direct-s3-catalog-enrollment-v1.intent";
const SCHEMA:&str="CREATE TABLE cs_s3_enrollment_v1(slot INTEGER PRIMARY KEY CHECK(slot=1),record_raw BLOB NOT NULL,record_digest TEXT NOT NULL)";
const APP_ID:i64=0x43534531; // CSE1, dedicated draft only
const MAX_CONFIG:u64=1024*1024;
const MAX_RECORD:usize=16*1024;
const MAX_DB:u64=4*1024*1024;

fn resident(m:&fs::Metadata)->Result<()> {
    ensure!(m.file_attributes()&(0x400|0x1000|0x40000|0x400000)==0,"enrollment requires ordinary resident path");
    Ok(())
}
fn absent(path:&Path)->Result<bool>{
    match fs::symlink_metadata(path){Ok(_)=>Ok(false),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(true),Err(e)=>Err(e.into())}
}
struct DirectoryFence{path:PathBuf, id:String, held:Vec<(PathBuf,File,String)>}
impl DirectoryFence{
    fn open(path:&Path)->Result<Self>{
        let absolute=std::path::absolute(path)?;
        ensure!(!absolute.components().any(|c|matches!(c,std::path::Component::ParentDir)),"enrollment path not canonical");
        let mut held=Vec::new();
        for p in absolute.ancestors().filter(|p|!p.as_os_str().is_empty()){
            resident(&fs::symlink_metadata(p)?)?;
            let id=security::identity(p,true)?;
            let f=model::ordinary_directory_lease(p)?;
            ensure!(model::ordinary_handle_identity(&f,true)?==id,"enrollment directory changed");
            held.push((p.to_owned(),f,id));
        }
        let canonical=absolute.canonicalize()?;
        security::local_ntfs(&canonical)?;
        let id=security::identity(&canonical,true)?;
        let out=Self{path:canonical,id,held};
        out.verify()?;
        Ok(out)
    }
    fn verify(&self)->Result<()>{
        ensure!(!self.held.is_empty()&&security::identity(&self.path,true)?==self.id,"enrollment canonical directory changed");
        for(p,h,id)in &self.held{
            resident(&fs::symlink_metadata(p)?)?;resident(&h.metadata()?)?;
            ensure!(model::ordinary_handle_identity(h,true)?==*id&&security::identity(p,true)?==*id,"enrollment held directory changed");
        }
        Ok(())
    }
}
fn separated(a:&Path,b:&Path)->bool{
    // Windows aliases and case-normalized ancestor overlap must fail closed.
    let a=PathBuf::from(a.to_string_lossy().to_lowercase());let b=PathBuf::from(b.to_string_lossy().to_lowercase());
    !a.starts_with(&b)&&!b.starts_with(&a)
}
fn read_config(storage:&Path,root:&Path,state:&Path)->Result<String>{
    let parent=DirectoryFence::open(storage.parent().filter(|p|!p.as_os_str().is_empty()).context("absolute storage parent required")?)?;
    let p=parent.path.join(storage.file_name().context("storage config leaf required")?);
    ensure!(separated(&p,root)&&separated(&p,state),"storage file outside new workspace and state required");
    let m=fs::symlink_metadata(&p)?;resident(&m)?;ensure!(m.is_file()&&m.len()>0&&m.len()<=MAX_CONFIG,"storage config extent");
    let mut f=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(&p)?;
    let id=security::locked_id(&f)?;resident(&f.metadata()?)?;security::locked_path_matches(&f,&p)?;
    let mut raw=Vec::new();(&mut f).take(MAX_CONFIG+1).read_to_end(&mut raw)?;
    ensure!(raw.len() as u64==m.len()&&security::locked_id(&f)?==id,"storage config changed");
    resident(&f.metadata()?)?;parent.verify()?;
    let config:Config=serde_json::from_slice(&raw).context("invalid enrollment storage configuration")?;
    ensure!(config.backend=="s3"&&config.options.get("bucket").is_some_and(|v|!v.trim().is_empty())
        &&config.options.get("root").is_some_and(|v|!v.trim().is_empty()&&v!="/")
        &&["endpoint","root","bucket"].iter().all(|k|!config.credentials.contains_key(*k)),
        "enrollment requires literal dedicated S3 bucket and non-root prefix");
    // Only existing destination binding digest; never open backend or resolve
    // credential environment names. No credential values or raw config saved.
    config.destination_fingerprint()
}
#[derive(Serialize,Deserialize,Eq,PartialEq)]
#[serde(deny_unknown_fields)]
struct Draft{
    schema:u32,phase:String,root_id:String,state_id:String,work_id:String,work_lock_id:String,state_lock_id:String,intent_id:String,intent_digest:String,database_id:String,destination_digest:String,
    generation:u64,catalog_rows:u64,provider_qualified:bool,sync_active:bool,
}
fn expected(root:&DirectoryFence,state:&DirectoryFence,layout:&LockLayout,intent:&IntentProof,db_id:String,destination:String)->Draft{
    Draft{schema:1,phase:"unqualified".into(),root_id:root.id.clone(),state_id:state.id.clone(),
        work_id:layout.work.id.clone(),work_lock_id:layout.work_lock_id.clone(),state_lock_id:layout.state_lock_id.clone(),
        intent_id:intent.id.clone(),intent_digest:digest(&intent.raw),database_id:db_id,destination_digest:destination,generation:0,catalog_rows:0,
        provider_qualified:false,sync_active:false}
}
#[derive(Serialize)]
pub struct EnrollmentStatus{
    pub status:&'static str,pub generation:u64,pub catalog_rows:u64,pub provider_qualified:bool,
    pub sync_active:bool,pub remote_mutations:bool,pub exclusive_root_reserved:bool,pub scope_digest:String,
}
fn digest(raw:&[u8])->String{blake3::hash(raw).to_hex().to_string()}
fn raw_record(d:&Draft)->Result<Vec<u8>>{
    let b=serde_json::to_vec(d)?;ensure!(!b.is_empty()&&b.len()<=MAX_RECORD,"enrollment scope extent");Ok(b)
}
fn status(d:&Draft)->Result<EnrollmentStatus>{
    Ok(EnrollmentStatus{status:"local_draft_unqualified",generation:0,catalog_rows:0,
        provider_qualified:false,sync_active:false,remote_mutations:false,exclusive_root_reserved:false,scope_digest:digest(&raw_record(d)?)})
}
fn scope(root:&DirectoryFence,state:&DirectoryFence)->Result<()>{
    root.verify()?;state.verify()?;security::private_dir(&state.path)?;
    ensure!(separated(&root.path,&state.path),"enrollment requires separate private state");
    Ok(())
}
fn exact_names(dir:&Path,names:&[&str])->Result<()>{
    let mut actual=std::collections::BTreeSet::new();
    for item in fs::read_dir(dir)?{
        let item=item?;let name=item.file_name().into_string().map_err(|_|anyhow::anyhow!("unknown enrollment name"))?;
        ensure!(names.contains(&name.as_str())&&actual.insert(name),"enrollment contains unknown/recovery files; retained");
    }
    ensure!(actual.len()==names.len(),"enrollment layout incomplete; retained");Ok(())
}
fn lock_id(file:&File,path:&Path)->Result<String>{
    resident(&file.metadata()?)?;
    let id=security::locked_id(file)?;
    security::locked_path_matches(file,path)?;
    ensure!(file.metadata()?.len()==0&&security::identity(path,false)?==id,"enrollment lock changed");
    Ok(id)
}
fn readonly_lock(path:&Path)->Result<File>{
    let m=fs::symlink_metadata(path)?;resident(&m)?;
    ensure!(m.is_file()&&m.len()==0,"enrollment lock is not ordinary empty file");
    Ok(OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(path)?)
}
struct LockLayout{
    work:DirectoryFence,work_lock:File,state_lock:File,work_lock_id:String,state_lock_id:String,
}
impl LockLayout{
    fn new(root:&DirectoryFence,state:&DirectoryFence,locks:(File,File))->Result<Self>{
        let work=DirectoryFence::open(&root.path.join(model::WORK))?;
        let (work_lock,state_lock)=locks;
        let work_lock_id=lock_id(&work_lock,&work.path.join("instance.lock"))?;
        let state_lock_id=lock_id(&state_lock,&state.path.join("instance.lock"))?;
        let layout=Self{work,work_lock,state_lock,work_lock_id,state_lock_id};
        layout.verify_locks(root,state)?;Ok(layout)
    }
    fn inspect(root:&DirectoryFence,state:&DirectoryFence)->Result<Self>{
        // Holds no-writing/no-deleting read handles. Active ordinary or draft
        // exclusive read/write lock owners cannot coexist with these handles.
        let held_work=DirectoryFence::open(&root.path.join(model::WORK))?;
        let a=readonly_lock(&held_work.path.join("instance.lock"))?;
        let b=readonly_lock(&state.path.join("instance.lock"))?;
        held_work.verify()?;Self::new(root,state,(a,b))
    }
    fn verify_locks(&self,root:&DirectoryFence,state:&DirectoryFence)->Result<()>{
        scope(root,state)?;self.work.verify()?;
        ensure!(self.work.path==root.path.join(model::WORK)
            &&lock_id(&self.work_lock,&self.work.path.join("instance.lock"))?==self.work_lock_id
            &&lock_id(&self.state_lock,&state.path.join("instance.lock"))?==self.state_lock_id,"enrollment lock owner changed");
        // Legacy drafts may have only the original lock. A new cosmetic
        // entry is valid only after exact owned bytes/attributes/resource
        // validation; no other unknown/recovery file becomes admissible.
        if model::verify_owned_work_ini(&self.work.path)?{
            exact_names(&self.work.path,&["instance.lock","desktop.ini"])
        }else{
            exact_names(&self.work.path,&["instance.lock"])
        }
    }
    fn verify(&self,root:&DirectoryFence,state:&DirectoryFence,intent_exists:bool,db_exists:bool)->Result<()>{
        self.verify_locks(root,state)?;
        match(intent_exists,db_exists){
            (false,false)=>exact_names(&state.path,&["instance.lock"]),
            (true,false)=>exact_names(&state.path,&["instance.lock",INTENT]),
            (true,true)=>exact_names(&state.path,&["instance.lock",INTENT,LEAF]),
            (false,true)=>anyhow::bail!("enrollment intent absent; original retained"),
        }
    }
}
// Persistent local intent is not a commit receipt or provider qualification.
// Even a partially written CREATE_NEW marker blocks ordinary Direct by name;
// only exact complete scope bytes may qualify a later read-only inspection.
#[derive(Serialize)]
struct Intent<'a>{
    schema:u32,phase:&'static str,root_id:&'a str,state_id:&'a str,work_id:&'a str,
    work_lock_id:&'a str,state_lock_id:&'a str,destination_digest:&'a str,
}
fn intent_bytes(root:&DirectoryFence,state:&DirectoryFence,layout:&LockLayout,destination:&str)->Result<Vec<u8>>{
    let raw=serde_json::to_vec(&Intent{schema:1,phase:"unqualified_enrollment_intent",
        root_id:&root.id,state_id:&state.id,work_id:&layout.work.id,
        work_lock_id:&layout.work_lock_id,state_lock_id:&layout.state_lock_id,destination_digest:destination})?;
    ensure!(!raw.is_empty()&&raw.len()<=MAX_RECORD,"enrollment intent extent");Ok(raw)
}
struct IntentProof{file:File,id:String,raw:Vec<u8>}
impl IntentProof{
    fn new(file:File,path:&Path,raw:Vec<u8>)->Result<Self>{
        let id=security::locked_id(&file)?;
        let out=Self{file,id,raw};out.verify(path)?;Ok(out)
    }
    fn create(root:&DirectoryFence,state:&DirectoryFence,layout:&LockLayout,destination:&str)->Result<Self>{
        layout.verify(root,state,false,false)?;
        let raw=intent_bytes(root,state,layout,destination)?;
        let path=state.path.join(INTENT);
        let mut file=security::create_direct_s3_enrollment_intent(&path)?;
        security::private_file_locked(&file)?;security::locked_path_matches(&file,&path)?;
        file.write_all(&raw)?;file.sync_all()?;
        let out=Self::new(file,&path,raw)?;
        layout.verify(root,state,true,false)?;Ok(out)
    }
    fn inspect(root:&DirectoryFence,state:&DirectoryFence,layout:&LockLayout,destination:&str)->Result<Self>{
        layout.verify(root,state,true,true)?;
        let path=state.path.join(INTENT);let m=fs::symlink_metadata(&path)?;resident(&m)?;
        ensure!(m.is_file()&&m.len()>0&&m.len()<=MAX_RECORD as u64,"enrollment intent extent");
        let file=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(&path)?;
        Self::new(file,&path,intent_bytes(root,state,layout,destination)?)
    }
    fn verify(&self,path:&Path)->Result<()>{
        resident(&self.file.metadata()?)?;security::private_file_locked(&self.file)?;
        security::locked_path_matches(&self.file,path)?;
        ensure!(security::locked_id(&self.file)?==self.id&&security::identity(path,false)?==self.id
            &&self.file.metadata()?.len()==self.raw.len() as u64,"enrollment intent identity or extent changed");
        let mut f=self.file.try_clone()?;f.seek(SeekFrom::Start(0))?;
        let mut actual=Vec::new();f.take(MAX_RECORD as u64+1).read_to_end(&mut actual)?;
        ensure!(actual==self.raw,"enrollment intent bytes changed");
        Ok(())
    }
}
fn qualify_db(f:&File,p:&Path)->Result<String>{
    let id=security::locked_id(f)?;security::private_file_locked(f)?;security::locked_path_matches(f,p)?;
    let m=f.metadata()?;resident(&m)?;ensure!(m.len()<=MAX_DB,"enrollment database extent");
    ensure!(security::identity(p,false)?==id,"enrollment database identity changed");
    Ok(id)
}
// SQLite's immutable URI is an exact local drive path, not a user-supplied URI.
// Refuse even a WAL-mode header without sidecars before opening SQLite.
fn immutable_uri(path:&Path)->Result<reqwest::Url>{
    let text=path.to_str().context("enrollment index path not representable")?;
    let drive=text.strip_prefix(r"\\?\").unwrap_or(text);
    ensure!(drive.as_bytes().get(1)==Some(&b':')&&Path::new(drive).canonicalize()?==path,
        "enrollment index URI mapping changed");
    let mut url=reqwest::Url::from_file_path(Path::new(drive)).map_err(|_|anyhow::anyhow!("enrollment index URI unavailable"))?;
    url.set_query(Some("mode=ro&immutable=1"));Ok(url)
}
fn cold_header(f:&File)->Result<()>{
    let mut input=f.try_clone()?;
    input.seek(SeekFrom::Start(0))?;
    let mut h=[0u8;100];input.read_exact(&mut h)?;
    ensure!(&h[..16]==b"SQLite format 3\0"&&h[18]==1&&h[19]==1,
        "enrollment requires cold rollback-format SQLite; WAL or unknown header retained");
    ensure!(u32::from_be_bytes(h[60..64].try_into()?)==1&&u32::from_be_bytes(h[68..72].try_into()?)==APP_ID as u32,
        "enrollment header role/version mismatch");
    Ok(())
}
fn open_held_draft(root:&DirectoryFence,state:&DirectoryFence,layout:&LockLayout,intent:&IntentProof,path:&Path,destination:String,expected_id:Option<&str>)->Result<(File,Draft)>{
    layout.verify(root,state,true,true)?;intent.verify(&state.path.join(INTENT))?;
    let m=fs::symlink_metadata(path)?;resident(&m)?;ensure!(m.is_file()&&m.len()>=100&&m.len()<=MAX_DB,"unknown enrollment database extent");
    // Hold read/no-write/no-delete while inspecting. No SQLite recovery or
    // checkpoint may run. Recheck after the immutable connection closes.
    let f=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(path)?;
    let id=qualify_db(&f,path)?;
    ensure!(expected_id.is_none_or(|want|want==id),"enrollment database replaced before inspection");
    cold_header(&f)?;layout.verify(root,state,true,true)?;intent.verify(&state.path.join(INTENT))?;
    let want=expected(root,state,layout,intent,id.clone(),destination);
    let uri=immutable_uri(path)?;
    let db=Connection::open_with_flags(uri.as_str(),OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NO_MUTEX|OpenFlags::SQLITE_OPEN_URI)?;
    inspect_db(&db,&want)?;drop(db);layout.verify(root,state,true,true)?;intent.verify(&state.path.join(INTENT))?;
    ensure!(qualify_db(&f,path)?==id&&f.metadata()?.len()==m.len(),"enrollment readback changed");
    cold_header(&f)?;
    Ok((f,want))
}
fn inspect_held(root:&DirectoryFence,state:&DirectoryFence,layout:&LockLayout,intent:&IntentProof,path:&Path,destination:String,expected_id:Option<&str>)->Result<EnrollmentStatus>{
    let (_held,want)=open_held_draft(root,state,layout,intent,path,destination,expected_id)?;
    status(&want)
}
fn held_database_digest(file:&File)->Result<(u64,String)>{
    let extent=file.metadata()?.len();
    ensure!((100..=MAX_DB).contains(&extent),"enrollment database extent");
    let mut input=file.try_clone()?;input.seek(SeekFrom::Start(0))?;
    let mut raw=Vec::new();input.take(MAX_DB+1).read_to_end(&mut raw)?;
    ensure!(raw.len() as u64==extent&&file.metadata()?.len()==extent,"enrollment database changed");
    Ok((extent,digest(&raw)))
}
// Held local draft observation only. No Serialize/Deserialize/Clone, backend
// connection, provider grant, qualification ticket or write authority.
// Read/no-write/no-delete handles exclude ordinary read/write Workspace
// owners but do not exclude another observer. A real issuer needs its own
// exclusive durable admission; this witness cannot authorize that step.
pub(crate) struct LocalDraftRequalification{
    root:DirectoryFence,state:DirectoryFence,layout:LockLayout,intent:IntentProof,
    database:File,draft:Draft,storage:PathBuf,scope_digest:String,
    database_extent:u64,database_digest:String,
}
impl LocalDraftRequalification{
    pub(crate) fn verify(&self)->Result<()>{
        self.layout.verify(&self.root,&self.state,true,true)?;
        self.intent.verify(&self.state.path.join(INTENT))?;
        let path=self.state.path.join(LEAF);
        ensure!(qualify_db(&self.database,&path)?==self.draft.database_id,"requalification database identity");
        cold_header(&self.database)?;
        ensure!(held_database_digest(&self.database)?==(self.database_extent,self.database_digest.clone()),"requalification database bytes changed");
        ensure!(read_config(&self.storage,&self.root.path,&self.state.path)?==self.draft.destination_digest,"requalification storage destination changed");
        ensure!(digest(&raw_record(&self.draft)?)==self.scope_digest,"requalification scope changed");
        self.layout.verify(&self.root,&self.state,true,true)?;
        self.intent.verify(&self.state.path.join(INTENT))?;
        ensure!(qualify_db(&self.database,&path)?==self.draft.database_id,"requalification database identity changed");
        Ok(())
    }
}
// Explicit reviewed local requalification only. The digest is the previously
// observed local scope, not credentials or remote authorization. Never
// create lock files, intent, DB, sidecars or ordinary Store/Index.
pub(crate) fn requalify_existing_local_draft(root:&Path,state:&Path,storage:&Path,reviewed_scope:&str,explicit:bool)->Result<LocalDraftRequalification>{
    ensure!(explicit&&reviewed_scope.len()==64&&reviewed_scope.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)),
        "explicit reviewed local draft scope required");
    let root=DirectoryFence::open(root)?;let state=DirectoryFence::open(state)?;scope(&root,&state)?;
    let storage=std::path::absolute(storage)?;
    let destination=read_config(&storage,&root.path,&state.path)?;
    let layout=LockLayout::inspect(&root,&state)?;
    let intent=IntentProof::inspect(&root,&state,&layout,&destination)?;
    let (database,draft)=open_held_draft(&root,&state,&layout,&intent,&state.path.join(LEAF),destination,None)?;
    let scope_digest=digest(&raw_record(&draft)?);
    ensure!(scope_digest==reviewed_scope,"reviewed local draft scope stale");
    let (database_extent,database_digest)=held_database_digest(&database)?;
    let witness=LocalDraftRequalification{root,state,layout,intent,database,draft,storage,scope_digest,database_extent,database_digest};
    witness.verify()?;Ok(witness)
}
fn inspect_db(db:&Connection,want:&Draft)->Result<()>{
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
    let tx=db.unchecked_transaction()?;
    let version:i64=tx.query_row("PRAGMA user_version",[],|r|r.get(0))?;
    let app:i64=tx.query_row("PRAGMA application_id",[],|r|r.get(0))?;
    ensure!(version==1&&app==APP_ID,"unknown enrollment schema");
    let schema:i64=tx.query_row("SELECT count(*) FROM main.sqlite_schema",[],|r|r.get(0))?;
    let qualified:i64=tx.query_row("SELECT count(*) FROM main.sqlite_schema WHERE type='table' AND name='cs_s3_enrollment_v1' AND tbl_name=name AND sql=?1",[SCHEMA],|r|r.get(0))?;
    ensure!(schema==1&&qualified==1,"unknown enrollment schema objects");
    let count:i64=tx.query_row("SELECT count(*) FROM main.cs_s3_enrollment_v1",[],|r|r.get(0))?;
    let qualified:i64=tx.query_row("SELECT count(*) FROM main.cs_s3_enrollment_v1 WHERE slot=1 AND typeof(record_raw)='blob' AND length(record_raw) BETWEEN 1 AND ?1 AND typeof(record_digest)='text' AND length(CAST(record_digest AS BLOB))=64",[MAX_RECORD as i64],|r|r.get(0))?;
    ensure!(count==1&&qualified==1,"unknown enrollment record");
    let(raw,seal):(Vec<u8>,String)=tx.query_row("SELECT record_raw,record_digest FROM main.cs_s3_enrollment_v1 WHERE slot=1",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
    // Compare exact current expected bytes directly without deserializing
    // unknown DB input into a host, owner or authority.
    ensure!(raw==raw_record(want)?&&digest(&raw)==seal,"enrollment scope or record changed");
    tx.rollback()?;
    Ok(())
}
/// Isolated Windows CLI entry. Execute creates only the ordinary shared lock
/// markers and one new local draft in an existing private external state.
/// Inspect is read-only; no ordinary Store/Index or provider operation.
pub fn run(root:&Path,state:&Path,storage:&Path,execute:bool,inspect:bool)->Result<EnrollmentStatus>{
    run_inner(root,state,storage,execute,inspect,||Ok(()))
}
fn run_inner(root:&Path,state:&Path,storage:&Path,execute:bool,inspect:bool,after_locks:impl FnOnce()->Result<()>)->Result<EnrollmentStatus>{
    ensure!(execute!=inspect,"explicit execute or inspect required");
    let root=DirectoryFence::open(root)?;let state=DirectoryFence::open(state)?;scope(&root,&state)?;
    let destination=read_config(storage,&root.path,&state.path)?;
    let path=state.path.join(LEAF);
    if execute{
        ensure!(absent(&root.path.join(model::WORK))?&&fs::read_dir(&state.path)?.next().is_none(),
            "enrollment requires new root/empty state; existing workspace retained");
        let checked=DirectIndexPreflight::inspect_processor_fresh(&root.path,&state.path,true)?;
        ensure!(checked.is_fresh(),"enrollment state not fresh");
        scope(&root,&state)?;
        let workspace=model::Workspace::open_fresh_processor_draft(&root.path,&state.path)?;
        checked.verify_processor_fresh_locked(&workspace)?;
        let layout=LockLayout::new(&root,&state,workspace.processor_draft_lock_names()?)?;
        let intent=IntentProof::create(&root,&state,&layout,&destination)?;
        after_locks()?;
        layout.verify(&root,&state,true,false)?;intent.verify(&state.path.join(INTENT))?;
        let f=security::create_direct_s3_enrollment_child(&path)?;
        let id=qualify_db(&f,&path)?;
        let want=expected(&root,&state,&layout,&intent,id.clone(),destination);
        let raw=raw_record(&want)?;let seal=digest(&raw);
        let mut db=Connection::open_with_flags(&path,OpenFlags::SQLITE_OPEN_READ_WRITE|OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        ensure!(qualify_db(&f,&path)?==id,"enrollment database changed during opening");
        db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;")?;
        let mut tx=db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result=(||->Result<()>{
            tx.execute_batch(SCHEMA)?;
            tx.pragma_update(None,"application_id",APP_ID)?;tx.pragma_update(None,"user_version",1i64)?;
            ensure!(tx.execute("INSERT INTO main.cs_s3_enrollment_v1 VALUES(1,?1,?2)",params![raw,seal])?==1,"enrollment record insert");
            layout.verify_locks(&root,&state)?;workspace.verify()?;intent.verify(&state.path.join(INTENT))?;ensure!(qualify_db(&f,&path)?==id,"enrollment database changed");
            Ok(())
        })();
        tx.set_drop_behavior(DropBehavior::Ignore);
        if let Err(e)=result{tx.rollback().context("enrollment rollback uncertain; retained; do not retry")?;return Err(e)}
        tx.commit().context("enrollment result uncertain; retained; inspect, do not retry")?;
        drop(db);f.sync_all()?;layout.verify(&root,&state,true,true)?;intent.verify(&state.path.join(INTENT))?;workspace.verify()?;
        ensure!(qualify_db(&f,&path)?==id,"enrollment database changed after commit");
        // Switch from the now-closed writer to a share-deny-write inspection
        // handle. Any replacement in the gap is a HOLD, never another create.
        drop(f);
        let out=inspect_held(&root,&state,&layout,&intent,&path,want.destination_digest,Some(&id))?;
        workspace.verify()?;layout.verify(&root,&state,true,true)?;intent.verify(&state.path.join(INTENT))?;Ok(out)
    }else{
        let layout=LockLayout::inspect(&root,&state)?;
        let intent=IntentProof::inspect(&root,&state,&layout,&destination)?;
        inspect_held(&root,&state,&layout,&intent,&path,destination,None)
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn direct_s3_existing_draft_requalification_holds_exact_local_scope()->Result<()>{
        let tmp=tempfile::tempdir()?;let outer=tmp.path().canonicalize()?;
        let root=outer.join("root");let state=outer.join("state");let cfg=outer.join("storage.json");
        fs::create_dir(&root)?;security::create_private(&state)?;
        let config=br#"{"backend":"s3","processor_family":"cloudsync","options":{"bucket":"owned-fixture","root":"/local-draft/","endpoint":"https://unreachable.invalid"},"credentials":{}}"#;
        fs::write(&cfg,config)?;
        let status=run(&root,&state,&cfg,true,false)?;
        let db=state.join(LEAF);let intent=state.join(INTENT);let lock=state.join("instance.lock");
        let work_lock=root.join(model::WORK).join("instance.lock");
        let saved=(fs::read(&db)?,fs::read(&intent)?,security::identity(&db,false)?,security::identity(&intent,false)?,security::identity(&lock,false)?,security::identity(&work_lock,false)?);
        assert!(requalify_existing_local_draft(&root,&state,&cfg,&status.scope_digest,false).is_err());
        assert!(requalify_existing_local_draft(&root,&state,&cfg,&"0".repeat(64),true).is_err());
        let witness=requalify_existing_local_draft(&root,&state,&cfg,&status.scope_digest,true)?;
        assert_eq!(witness.scope_digest,status.scope_digest);
        assert_eq!(witness.database_digest,digest(&saved.0));assert_eq!(witness.database_extent,saved.0.len() as u64);
        witness.verify()?;
        for p in [&db,&intent,&lock,&work_lock]{
            assert!(OpenOptions::new().write(true).open(p).is_err(),"held object admitted a writer");
            assert!(fs::rename(p,outer.join("unexpected-rename")).is_err(),"held object renamed");
        }
        fs::write(&cfg,br#"{"backend":"s3","processor_family":"cloudsync","options":{"bucket":"different-fixture","root":"/local-draft/","endpoint":"https://unreachable.invalid"},"credentials":{}}"#)?;
        assert!(witness.verify().is_err(),"changed destination admitted");
        fs::write(&cfg,config)?;witness.verify()?;drop(witness);
        // A stopped observer must reject an actual shared-domain owner and
        // retain all existing files. No ordinary Store/Index is opened.
        let presentation=root.join(model::WORK).join("desktop.ini");
        let exact_presentation=fs::read(&presentation)?;
        assert!(model::verify_owned_work_ini(&root.join(model::WORK))?);
        {
            let mut f=OpenOptions::new().write(true).open(&presentation)?;
            f.seek(SeekFrom::End(0))?;f.write_all(&[b'X',0])?;f.sync_all()?;
        }
        assert!(requalify_existing_local_draft(&root,&state,&cfg,&status.scope_digest,true).is_err(),
            "foreign extra Shell settings were treated as owned metadata");
        assert!(fs::read(&presentation)?.ends_with(&[b'X',0]),"unknown presentation bytes changed");
        {
            let mut f=OpenOptions::new().write(true).open(&presentation)?;
            f.write_all(&exact_presentation)?;f.set_len(exact_presentation.len() as u64)?;f.sync_all()?;
        }
        let active=model::Workspace::open(&root,&state)?;
        assert!(requalify_existing_local_draft(&root,&state,&cfg,&status.scope_digest,true).is_err());
        drop(active);
        let retained=outer.join("retained-state-lock");fs::rename(&lock,&retained)?;
        drop(OpenOptions::new().write(true).create_new(true).open(&lock)?);
        assert_ne!(security::identity(&lock,false)?,saved.4);
        assert!(requalify_existing_local_draft(&root,&state,&cfg,&status.scope_digest,true).is_err());
        fs::rename(&lock,outer.join("retained-substitute-lock"))?;fs::rename(&retained,&lock)?;
        let witness=requalify_existing_local_draft(&root,&state,&cfg,&status.scope_digest,true)?;
        witness.verify()?;drop(witness);
        assert_eq!(saved,(fs::read(&db)?,fs::read(&intent)?,security::identity(&db,false)?,security::identity(&intent,false)?,security::identity(&lock,false)?,security::identity(&work_lock,false)?));
        assert_eq!(fs::read_dir(&state)?.count(),3);assert!(model::verify_owned_work_ini(&root.join(model::WORK))?);assert_eq!(fs::read_dir(root.join(model::WORK))?.count(),2);
        Ok(())
    }
    #[test]
    fn direct_s3_catalog_enrollment_product_cli_local_draft_only()->Result<()>{
        let tmp=tempfile::tempdir()?;let outer=tmp.path().canonicalize()?;
        let root=outer.join("root");let state=outer.join("state");let cfg=outer.join("storage.json");
        fs::create_dir(&root)?;security::create_private(&state)?;
        fs::write(&cfg,br#"{"backend":"s3","processor_family":"cloudsync","options":{"bucket":"fixture","root":"/draft-only/","endpoint":"https://unreachable.invalid"},"credentials":{"access_key_id":"UNSET_FIXTURE_CREDENTIAL"} }"#)?;
        assert!(run(&root,&state,&cfg,false,false).is_err());
        assert!(run(&root,&state,&cfg,false,true).is_err());
        assert!(fs::read_dir(&state)?.next().is_none());
        let ordinary_first_root=outer.join("ordinary-first-root");fs::create_dir(&ordinary_first_root)?;
        let ordinary_first_state=outer.join("ordinary-first-state");security::create_private(&ordinary_first_state)?;
        let ordinary_first=model::Workspace::open(&ordinary_first_root,&ordinary_first_state)?;
        let old_work_lock=ordinary_first.work.join("instance.lock");
        let old_state_lock=ordinary_first.state.join("instance.lock");
        let old_ids=(security::identity(&old_work_lock,false)?,security::identity(&old_state_lock,false)?);
        assert!(run(&ordinary_first_root,&ordinary_first_state,&cfg,true,false).is_err());
        assert_eq!(fs::read_dir(&ordinary_first_state)?.count(),1);
        assert_eq!(old_ids,(security::identity(&old_work_lock,false)?,security::identity(&old_state_lock,false)?));
        assert_eq!(fs::metadata(&old_work_lock)?.len(),0);assert_eq!(fs::metadata(&old_state_lock)?.len(),0);
        assert!(!ordinary_first_state.join(LEAF).exists()&&!ordinary_first_state.join("direct.db").exists());
        drop(ordinary_first);
        // Interrupted explicit draft acquisition retains its own lock markers,
        // without fabricating a DB/receipt or re-entering initialization.
        let interrupted_root=outer.join("interrupted-root");fs::create_dir(&interrupted_root)?;
        let interrupted_state=outer.join("interrupted-state");security::create_private(&interrupted_state)?;
        let stale_ordinary=crate::direct::Direct::preflight_index(&interrupted_root,&interrupted_state,true)?;
        let err=run_inner(&interrupted_root,&interrupted_state,&cfg,true,false,
            ||anyhow::bail!("owned interrupted draft fixture")).err().context("draft interruption ignored")?;
        assert!(format!("{err:#}").contains("owned interrupted draft fixture"));
        let a=interrupted_root.join(model::WORK).join("instance.lock");
        let b=interrupted_state.join("instance.lock");
        let saved=(security::identity(&a,false)?,security::identity(&b,false)?);
        let intent_path=interrupted_state.join(INTENT);
        let intent_bytes=fs::read(&intent_path)?;
        let intent_id=security::identity(&intent_path,false)?;
        assert!(!intent_bytes.is_empty());
        // A stale ordinary preflight acquired before the draft cannot get
        // past the exact reserved intent even after the failed draft dropped
        // both fs2 locks. It never reaches Store or Index.
        let stale_owner=model::Workspace::open(&interrupted_root,&interrupted_state)?;
        let err=stale_ordinary.verify_processor_fresh_locked(&stale_owner).err()
            .context("stale ordinary preflight bypassed aborted enrollment intent")?;
        assert!(format!("{err:#}").contains("processor draft state is not an ordinary Direct index"));
        drop(stale_owner);
        assert_eq!(fs::read(&intent_path)?,intent_bytes);
        assert_eq!(security::identity(&intent_path,false)?,intent_id);
        assert!(run(&interrupted_root,&interrupted_state,&cfg,true,false).is_err());
        assert!(run(&interrupted_root,&interrupted_state,&cfg,false,true).is_err());
        assert_eq!(saved,(security::identity(&a,false)?,security::identity(&b,false)?));
        assert_eq!(fs::read_dir(&interrupted_state)?.count(),2);
        assert!(model::verify_owned_work_ini(&interrupted_root.join(model::WORK))?);assert_eq!(fs::read_dir(interrupted_root.join(model::WORK))?.count(),2);
        assert!(!interrupted_state.join(LEAF).exists()&&!interrupted_state.join("direct.db").exists());
        // An ordinary preflight can finish before our acquisition. Its next
        // existing Workspace::open still has to acquire exactly the same lock
        // domain, before any Store/Index open. Attempt it while draft owns both.
        let ordinary_preflight=crate::direct::Direct::preflight_index(&root,&state,true)?;
        let out=run_inner(&root,&state,&cfg,true,false,||{
            let err=model::Workspace::open(&root,&state).err().context("ordinary Workspace bypassed draft lock")?;
            assert!(format!("{err:#}").contains("workspace or index already in use"));
            assert!(!state.join("direct.db").exists()&&!state.join(LEAF).exists()&&state.join(INTENT).is_file());
            assert!(!run(&root,&state,&cfg,false,true).is_ok(),"active draft inspect admitted");
            Ok(())
        })?;
        drop(ordinary_preflight);
        assert!(!out.provider_qualified&&!out.sync_active&&!out.remote_mutations&&!out.exclusive_root_reserved&&out.generation==0&&out.catalog_rows==0);
        let p=state.join(LEAF);let bytes=fs::read(&p)?;let id=security::identity(&p,false)?;
        let intent_path=state.join(INTENT);let intent_saved=fs::read(&intent_path)?;
        let intent_id=security::identity(&intent_path,false)?;
        let looked=run(&root,&state,&cfg,false,true)?;
        assert_eq!(looked.scope_digest,out.scope_digest);
        assert!(run(&root,&state,&cfg,true,false).is_err());
        assert_eq!(fs::read(&p)?,bytes);assert_eq!(security::identity(&p,false)?,id);
        // The ordinary Direct entry never adopts this draft directory,
        // including when a real legacy direct.db is later present.
        for initialize in [false,true]{
            let e=crate::direct::Direct::preflight_index(&root,&state,initialize).err().context("draft-only ordinary Direct admitted")?;
            assert!(format!("{e:#}").contains("processor draft state is not an ordinary Direct index"));
        }
        assert_eq!(fs::read(&p)?,bytes);assert_eq!(fs::read_dir(&state)?.count(),3);
        let legacy=state.join("direct.db");
        let old_index=cloudsync_engine::index::Index::open(&legacy,&root)?;
        drop(old_index);
        let old_bytes=fs::read(&legacy)?;let old_id=security::identity(&legacy,false)?;
        let e=crate::direct::Direct::preflight_index(&root,&state,false).err().context("mixed ordinary Direct admitted")?;
        assert!(format!("{e:#}").contains("processor draft state is not an ordinary Direct index"));
        assert_eq!(fs::read(&legacy)?,old_bytes);assert_eq!(security::identity(&legacy,false)?,old_id);
        assert_eq!(fs::read(&p)?,bytes);assert_eq!(security::identity(&p,false)?,id);
        assert_eq!(fs::read_dir(&state)?.count(),4);
        fs::rename(&legacy,outer.join("retained-synthetic-direct.db"))?;
        // Owned negative fixture: change only SQLite read/write versions.
        // No sidecar exists initially. A plain read-only SQLite open could
        // otherwise create SHM/WAL; inspect must refuse before opening it.
        let mut wal_header=bytes.clone();wal_header[18]=2;wal_header[19]=2;
        fs::write(&p,&wal_header)?;
        let err=run(&root,&state,&cfg,false,true).err().context("WAL header admitted")?;
        assert!(format!("{err:#}").contains("cold rollback-format"));
        assert_eq!(fs::read(&p)?,wal_header);assert_eq!(security::identity(&p,false)?,id);
        assert_eq!(fs::read_dir(&state)?.count(),3);
        fs::write(&p,&bytes)?;
        let journal=state.join(format!("{LEAF}-journal"));fs::write(&journal,b"owned retained recovery sentinel")?;
        let err=run(&root,&state,&cfg,false,true).err().context("retained journal admitted")?;
        assert!(format!("{err:#}").contains("unknown/recovery files"));
        assert_eq!(fs::read(&journal)?,b"owned retained recovery sentinel");
        assert_eq!(fs::read(&p)?,bytes);assert_eq!(fs::read_dir(&state)?.count(),4);
        // Keep the fixture's own journal, never delete it as recovery. Move it
        // out of the synthetic state before continuing other independent gates.
        fs::rename(&journal,outer.join("retained-synthetic-journal"))?;
        assert_eq!(run(&root,&state,&cfg,false,true)?.scope_digest,out.scope_digest);
        let old_state=outer.join("legacy-with-reserved-sidecar");security::create_private(&old_state)?;
        let old_index=cloudsync_engine::index::Index::open(&old_state.join("direct.db"),&root)?;drop(old_index);
        let old_bytes=fs::read(old_state.join("direct.db"))?;
        for suffix in ["-wal","-shm","-journal"]{
            let leaf=old_state.join(format!("{LEAF}{suffix}"));fs::write(&leaf,b"owned recovery sentinel")?;
            let e=crate::direct::Direct::preflight_index(&root,&old_state,false).err().context("reserved recovery-only ordinary Direct admitted")?;
            assert!(format!("{e:#}").contains("processor draft state is not an ordinary Direct index"));
            assert_eq!(fs::read(&leaf)?,b"owned recovery sentinel");
            assert_eq!(fs::read(old_state.join("direct.db"))?,old_bytes);
            assert_eq!(fs::read_dir(&old_state)?.count(),2);
            fs::rename(&leaf,outer.join(format!("retained-reserved{suffix}")))?;
        }
        let other=outer.join("other");fs::create_dir(&other)?;
        assert!(run(&other,&state,&cfg,false,true).is_err());
        let old=outer.join("oldstate");security::create_private(&old)?;
        fs::write(old.join("direct.db"),b"old index retained")?;
        assert!(run(&other,&old,&cfg,true,false).is_err());
        assert_eq!(fs::read(old.join("direct.db"))?,b"old index retained");
        assert_eq!(fs::read_dir(&old)?.count(),1);
        // Same bytes but different physical database identity is not adoptable.
        let wrong_state=outer.join("wrong-state");security::create_private(&wrong_state)?;
        let wrong=wrong_state.join(LEAF);let mut f=security::create_direct_s3_enrollment_child(&wrong)?;
        f.write_all(&bytes)?;f.sync_all()?;drop(f);
        assert!(run(&root,&wrong_state,&cfg,false,true).is_err());
        assert!(model::verify_owned_work_ini(&root.join(model::WORK))?);assert_eq!(fs::read_dir(root.join(model::WORK))?.count(),2);
        // The persisted zero-length lock FID, not merely its name/contents,
        // is part of the exact local scope.
        let lock=state.join("instance.lock");let original_lock_id=security::identity(&lock,false)?;
        let held_lock=outer.join("retained-original-state-lock");
        fs::rename(&lock,&held_lock)?;
        drop(OpenOptions::new().write(true).create_new(true).open(&lock)?);
        assert_ne!(security::identity(&lock,false)?,original_lock_id);
        assert!(run(&root,&state,&cfg,false,true).is_err());
        fs::rename(&lock,outer.join("retained-replacement-state-lock"))?;
        fs::rename(&held_lock,&lock)?;
        assert_eq!(run(&root,&state,&cfg,false,true)?.scope_digest,out.scope_digest);
        // A retained but altered intent never qualifies even if the DB and
        // locks are unchanged; no automatic repair or replacement.
        fs::write(&intent_path,b"owned changed enrollment intent")?;
        let err=run(&root,&state,&cfg,false,true).err().context("changed enrollment intent admitted")?;
        assert!(format!("{err:#}").contains("enrollment intent"));
        assert_eq!(fs::read(&intent_path)?,b"owned changed enrollment intent");
        assert_eq!(security::identity(&intent_path,false)?,intent_id);
        fs::write(&intent_path,&intent_saved)?;
        assert_eq!(run(&root,&state,&cfg,false,true)?.scope_digest,out.scope_digest);
        // Same state and same saved bytes, different file identity. Preserve
        // the original in this owned synthetic outer directory.
        let retained=outer.join("retained-original.sqlite");
        fs::rename(&p,&retained)?;
        assert_eq!(security::identity(&retained,false)?,id);
        let mut replacement=security::create_direct_s3_enrollment_child(&p)?;
        replacement.write_all(&bytes)?;replacement.sync_all()?;drop(replacement);
        assert_ne!(security::identity(&p,false)?,id);
        assert!(run(&root,&state,&cfg,false,true).is_err());
        assert_eq!(fs::read(&retained)?,bytes);
        assert_eq!(fs::read(&p)?,bytes);assert_eq!(fs::read_dir(&state)?.count(),3);
        Ok(())
    }
}

#[path="direct_s3_active_grant.rs"]
mod active_grant;
#[doc(hidden)] pub use active_grant::{ActiveS3Grant,qualify_owned_loopback_draft,open_existing_qualified_prepublication};
#[doc(hidden)] pub use active_grant::{ActiveS3GrantV2,qualify_owned_loopback_v2,PhysicalWitnessRef,CatalogCreatedWitness,
    SessionPlannedWitness,SessionCreatedWitness,DispatchArmedWitness,PublicationVerifiedWitness,HostAckWitness,ReadonlyS3ProcessorGrant,ReadonlySessionWitness,CurrentDirectV2Layout,DirectV2ProjectionAnchor,DirectV2AnchorRole};
