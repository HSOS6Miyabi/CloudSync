//! Admission of an existing ordinary Direct index before workspace registration
//! or creation. SQLite only opens verified private local snapshots.
use anyhow::{ensure,Context,Result};
use rusqlite::{Connection,OpenFlags,OptionalExtension,functions::FunctionFlags};
use std::{fs::{self,File,Metadata,OpenOptions},io::{Read,Seek,SeekFrom},path::{Path,PathBuf},time::SystemTime};
use cloudsync_base::model::{self,Workspace};

const DB:&str="direct.db";
const WAL:&str="direct.db-wal";
const SHM:&str="direct.db-shm";
const JOURNAL:&str="direct.db-journal";
const SIDECARS:[&str;3]=[WAL,SHM,JOURNAL];

fn metadata_if_present(path:&Path)->Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(m)=>Ok(Some(m)),
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(None),
        Err(e)=>Err(e.into()),
    }
}
fn ordinary(path:&Path,m:&Metadata,directory:bool)->Result<()> {
    ensure!(!m.file_type().is_symlink()&&if directory{m.is_dir()}else{m.is_file()},"invalid Direct index path; original retained");
    #[cfg(windows)] {
        use std::os::windows::fs::MetadataExt;
        let attrs = m.file_attributes();
        ensure!(attrs&(0x1000|0x40000|0x400000)==0,"Direct index path must be resident; original retained");
        ensure!(
            attrs&0x400==0
                || (cloudsync_engine::cloud::path_is_work_or_child(path)
                    && cloudsync_engine::cloud::is_local_excluded_path(path)),
            "Direct index path is a reparse point; original retained"
        );
    }
    #[cfg(not(windows))]
    let _ = path;
    Ok(())
}
// This new, explicitly reserved draft naming family is never an ordinary
// Direct index. A mixed directory (including an existing direct.db) must not
// be opened or bootstrapped by the legacy route. Do not touch these leaves.
fn no_processor_draft_state(state:&Path)->Result<()>{
    for name in ["direct-s3-catalog-enrollment-v1.intent",
        "direct-s3-catalog-enrollment-v1.sqlite",
        "direct-s3-catalog-enrollment-v1.sqlite-wal",
        "direct-s3-catalog-enrollment-v1.sqlite-shm",
        "direct-s3-catalog-enrollment-v1.sqlite-journal"]{
        ensure!(metadata_if_present(&state.join(name))?.is_none(),
            "Direct S3 processor draft state is not an ordinary Direct index; all retained");
    }
    Ok(())
}
fn sidecars(state:&Path)->Result<Vec<&'static str>> {
    let mut found=Vec::new();
    for name in SIDECARS {
        let p=state.join(name);
        if let Some(m)=metadata_if_present(&p)?{ordinary(&p,&m,false)?;found.push(name);}
    }
    Ok(found)
}
fn read_original(path:&Path)->Result<File> {
    let mut opts=OpenOptions::new();opts.read(true);
    #[cfg(windows)] {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT,FILE_SHARE_READ};
        opts.share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(unix)] std::os::unix::fs::OpenOptionsExt::custom_flags(&mut opts,libc::O_NOFOLLOW|libc::O_NONBLOCK);
    let f=opts.open(path).context("read existing Direct index without modification")?;
    ordinary(path,&f.metadata()?,false)?;
    Ok(f)
}
fn hash_open(file:&mut File)->Result<String> {
    file.seek(SeekFrom::Start(0))?;
    let mut h=blake3::Hasher::new();let mut buf=[0u8;64*1024];
    loop {let n=file.read(&mut buf)?;if n==0{break}h.update(&buf[..n]);}
    Ok(h.finalize().to_hex().to_string())
}
fn root_identity(root:&Path)->Result<String> {
    let m=fs::metadata(root)?;ensure!(m.is_dir(),"workspace root is not a directory");
    let id=model::file_key(root,&m);ensure!(!id.is_empty(),"cannot determine workspace root identity");Ok(id)
}
fn query_meta(db:&Connection,key:&str)->Result<Option<String>> {
    Ok(db.query_row("SELECT value FROM meta WHERE key=?1",[key],|r|r.get(0)).optional()?)
}
/// Windows denies writing while the files are held. Unix can only notice it:
/// `changed` cannot be set back like the other values, and the copies are made
/// between two complete checks of all files, which repeat under the workspace lock.
#[derive(PartialEq,Eq)]
struct Fingerprint {id:String,len:u64,modified:SystemTime,changed:(i64,i64)}
fn fingerprint(path:&Path)->Result<Fingerprint>{
    let m=fs::symlink_metadata(path)?;ordinary(path,&m,false)?;
    let id=model::file_key(path,&m);ensure!(!id.is_empty(),"cannot determine Direct index file identity");
    #[cfg(unix)] let changed={
        use std::os::unix::fs::MetadataExt;
        ensure!(m.nlink()==1,"Direct index file has another name; original retained");
        (m.ctime(),m.ctime_nsec())
    };
    #[cfg(not(unix))] let changed=(0,0);
    Ok(Fingerprint{id,len:m.len(),modified:m.modified()?,changed})
}
struct Held {name:&'static str,file:File,original:Fingerprint,hash:String}
impl Held {
    fn open(state:&Path,name:&'static str)->Result<Self>{
        let path=state.join(name);let original=fingerprint(&path)?;let mut file=read_original(&path)?;
        let m=file.metadata()?;ensure!(m.len()==original.len&&m.modified()?==original.modified,"Direct index changed during preflight; original retained");
        // Empty only while SQLite writes the first page; its journal tells.
        if name==DB&&!(original.len==0&&sidecars(state)?==[JOURNAL]){
            let mut header=[0u8;16];ensure!(file.read_exact(&mut header).is_ok()&&&header==b"SQLite format 3\0","Direct index is not a database; original retained");
        }
        let hash=hash_open(&mut file)?;
        ensure!(fingerprint(&path)?==original,"Direct index changed during preflight; original retained");
        Ok(Self{name,file,original,hash})
    }
    fn verify(&mut self,state:&Path)->Result<()>{
        let path=state.join(self.name);
        ensure!(fingerprint(&path)?==self.original&&hash_open(&mut self.file)?==self.hash&&fingerprint(&path)?==self.original,"Direct index changed during preflight; original retained");Ok(())
    }
    fn copy_to(&mut self,stage:&Path)->Result<()>{
        let path=stage.join(self.name);let mut output=private_file(&path)?;
        self.file.seek(SeekFrom::Start(0))?;
        ensure!(std::io::copy(&mut self.file,&mut output)?==self.original.len,"Direct index changed during snapshot");
        ensure!(hash_open(&mut output)?==self.hash,"Direct index snapshot does not match original");
        output.sync_all()?;Ok(())
    }
}
// The first byte is not copied until a fresh private stage and its file have
// been verified. Do not modify ACLs of any existing folder or original index.
fn verify_private_dir(path:&Path)->Result<String>{
    #[cfg(windows)] {
        cloudsync_base::managed_local_security::private_dir(path)?;
        return cloudsync_base::managed_local_security::identity(path,true);
    }
    #[cfg(unix)] {
        use std::os::unix::fs::MetadataExt;
        let m=fs::symlink_metadata(path)?;ordinary(path,&m,true)?;
        ensure!(m.mode()&0o077==0,"Direct snapshot directory is not private");
        let id=model::file_key(path,&m);ensure!(!id.is_empty(),"unverified Direct snapshot directory identity");return Ok(id);
    }
    #[cfg(not(any(windows,unix)))] {anyhow::bail!("private Direct snapshot directory is unavailable on this platform")}
}
fn create_private_dir(path:&Path)->Result<String>{
    #[cfg(windows)] cloudsync_base::managed_local_security::create_private(path)?;
    #[cfg(unix)] {use std::os::unix::fs::DirBuilderExt;let mut b=fs::DirBuilder::new();b.mode(0o700);b.create(path)?;}
    verify_private_dir(path)
}
fn private_file(path:&Path)->Result<File>{
    #[cfg(windows)] {
        let f=cloudsync_base::managed_local_security::create_direct_index_snapshot_child(path)?;
        cloudsync_base::managed_local_security::private_file_locked(&f)?;return Ok(f);
    }
    #[cfg(unix)] {
        use std::os::unix::fs::{OpenOptionsExt,MetadataExt};
        let f=OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(path)?;
        let m=f.metadata()?;ordinary(path,&m,false)?;ensure!(m.mode()&0o077==0&&m.nlink()==1,"Direct snapshot file is not private");return Ok(f);
    }
    #[cfg(not(any(windows,unix)))] {anyhow::bail!("private Direct snapshot file is unavailable on this platform")}
}
/// On Linux the ordinary temporary folder is often kept in memory, and a copy
/// of a large index would use it up. A folder the user chose is respected.
fn stage_parents(chosen:Option<&std::ffi::OsStr>)->Vec<PathBuf>{
    let mut parents=Vec::new();
    if cfg!(target_os="linux")&&chosen.is_none_or(|v|v.is_empty()){parents.push(PathBuf::from("/var/tmp"));}
    parents.push(std::env::temp_dir());parents
}
fn require_space(parent:&Path,needed:u64,free:u64)->Result<()>{
    ensure!(free>=needed,"checking the Direct index needs {} MiB of free space in {}, but only {} MiB are free; nothing was changed. Free some space there, or set {} to another folder",
        needed.div_ceil(1<<20),parent.display(),free>>20,if cfg!(windows){"TEMP"}else{"TMPDIR"});
    Ok(())
}
struct PrivateStage {root:PathBuf,id:String,children:Vec<(PathBuf,String)>}
impl PrivateStage{
    /// `log` is the length of the WAL or journal: then the index is copied with
    /// and without it, and SQLite may write all of it into the copy.
    fn new(index:u64,log:u64)->Result<Self>{
        let needed=if log==0{index}else{index.saturating_add(log).saturating_mul(2)}.saturating_add(1<<20);
        let mut failed=None;
        for parent in stage_parents(std::env::var_os("TMPDIR").as_deref()){
            let root=match parent.canonicalize(){Ok(p)=>p,Err(e)=>{failed=Some(e.into());continue}};
            // Too little space is an answer: the next folder may be in memory.
            require_space(&root,needed,fs2::available_space(&root)?)?;
            let root=root.join(format!("cloudsync-direct-index-check-{}",model::new_id()));
            match create_private_dir(&root){Ok(id)=>return Ok(Self{root,id,children:Vec::new()}),Err(e)=>failed=Some(e)}
        }
        Err(failed.context("no temporary folder")?)
    }
    fn child(&mut self,name:&str)->Result<PathBuf>{
        ensure!(verify_private_dir(&self.root)?==self.id,"Direct snapshot directory changed");
        let path=self.root.join(name);let id=create_private_dir(&path)?;self.children.push((path.clone(),id));Ok(path)
    }
    fn verify_child(&self,path:&Path)->Result<()>{
        ensure!(verify_private_dir(&self.root)?==self.id,"Direct snapshot directory changed");
        let (_,id)=self.children.iter().find(|(p,_)|p==path).context("unknown Direct snapshot directory")?;
        ensure!(&verify_private_dir(path)?==id,"Direct snapshot child changed");Ok(())
    }
}
impl Drop for PrivateStage{
    fn drop(&mut self){
        // No recursive path removal. Unknown or changed objects are retained.
        if verify_private_dir(&self.root).ok().as_ref()!=Some(&self.id){return;}
        for (path,id) in &self.children{
            if verify_private_dir(path).ok().as_ref()!=Some(id){continue;}
            if let Ok(entries)=fs::read_dir(path){
                for entry in entries.flatten(){
                    let name=entry.file_name();
                    if ![DB,WAL,SHM,JOURNAL].iter().any(|n|name==std::ffi::OsStr::new(n)){continue;}
                    let p=entry.path();if fs::symlink_metadata(&p).ok().is_some_and(|m|ordinary(&p,&m,false).is_ok()){let _=fs::remove_file(p);}
                }
            }
            let _=fs::remove_dir(path);
        }
        let _=fs::remove_dir(&self.root);
    }
}
#[derive(PartialEq,Eq)]
struct Binding {epoch:String,destination:Option<String>}
/// An index whose first start was interrupted before it had an epoch. The
/// epoch is written before any other content and before any storage operation,
/// so there is nothing to lose: only our tables, all empty, and at most this root.
fn never_used(db:&Connection,root:&Path,root_id:&str)->Result<bool>{
    let tables:Vec<String>=db.prepare("SELECT name FROM main.sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\'")?
        .query_map([],|r|r.get(0))?.collect::<rusqlite::Result<_>>()?;
    for name in &tables{
        if name=="meta"{continue;}
        let used:bool=db.query_row(&format!("SELECT EXISTS(SELECT 1 FROM main.\"{}\")",name.replace('"',"\"\"")),[],|r|r.get(0))?;
        if used{return Ok(false);}
    }
    if !tables.iter().any(|name|name=="meta"){return Ok(tables.is_empty());}
    let mut rows=db.prepare("SELECT key,value FROM main.meta")?;
    for row in rows.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))?{
        let (key,value)=row?;
        if !(key=="root"&&value==root.to_string_lossy()||key=="root_identity"&&value==root_id){return Ok(false);}
    }
    Ok(true)
}
/// An empty index is also what remains when an index was lost. A workspace that
/// ever worked leaves more than the files of its first seconds.
fn verify_no_trace_of_use(root:&Path,state:&Path)->Result<()>{
    let work=root.join(model::WORK);
    let mut clear=metadata_if_present(&work)?.is_none()
        ||cloudsync_base::db_recovery::staged_work_safety(&work,state)==cloudsync_base::db_recovery::RebuildSafety::SafeNonDeletingRebuild;
    for entry in fs::read_dir(state)?{
        clear&=matches!(entry?.file_name().to_str(),Some(DB|WAL|SHM|JOURNAL|"instance.lock"|".cloudsync-state-v1"|"state.db"|model::INTERNAL_MARKER));
    }
    ensure!(clear,"the Direct index is empty, but this workspace was used before; all retained");Ok(())
}
fn snapshot_view(path:&Path,root:&Path,root_id:&str,write_clone:bool)->Result<(Connection,Option<Binding>)>{
    let flags=if write_clone{OpenFlags::SQLITE_OPEN_READ_WRITE}else{OpenFlags::SQLITE_OPEN_READ_ONLY};
    let db=Connection::open_with_flags(path,flags|OpenFlags::SQLITE_OPEN_NO_MUTEX).context("read Direct index snapshot; original retained")?;
    db.execute_batch("PRAGMA trusted_schema=OFF;")?;
    if !write_clone{db.execute_batch("PRAGMA query_only=ON;")?;}
    let flags=FunctionFlags::SQLITE_UTF8|FunctionFlags::SQLITE_DETERMINISTIC|FunctionFlags::SQLITE_INNOCUOUS;
    db.create_scalar_function("cloudsync_fold",1,flags,|ctx|Ok(ctx.get::<String>(0)?.to_lowercase()))?;
    db.create_scalar_function("cloudsync_leaf",1,flags,|ctx|Ok(i64::from(cloudsync_engine::range_tree::leaf(&ctx.get::<String>(0)?))))?;
    {
        let mut q=db.prepare("PRAGMA quick_check")?;let mut rows=q.query([])?;
        let first:Option<String>=rows.next()?.map(|r|r.get(0)).transpose()?;
        ensure!(first.as_deref()==Some("ok")&&rows.next()?.is_none(),"Direct index integrity check failed; original retained");
    }
    if never_used(&db,root,root_id)?{return Ok((db,None));}
    let bound=query_meta(&db,"root")?.context("existing Direct index has no root binding; original retained")?;
    ensure!(bound==root.to_string_lossy(),"state belongs to another root");
    let id=query_meta(&db,"root_identity")?.context("existing Direct index has no root identity; original retained")?;
    ensure!(id==root_id,"workspace root identity changed; reconnect the original filesystem before synchronization");
    let epoch=query_meta(&db,"epoch")?.filter(|v|!v.is_empty()).context("existing Direct index has no epoch; original retained")?;
    let destination=query_meta(&db,"direct_destination")?;
    Ok((db,Some(Binding{epoch,destination})))
}
fn wal_word(bytes:&[u8],start:usize)->u32 {
    u32::from_be_bytes(bytes[start..start+4].try_into().expect("fixed WAL word"))
}
fn wal_checksum(data:&[u8],little_endian:bool,mut state:(u32,u32))->(u32,u32){
    debug_assert_eq!(data.len()%8,0);
    for pair in data.chunks_exact(8) {
        let a: [u8;4]=pair[..4].try_into().expect("fixed WAL word");
        let b: [u8;4]=pair[4..].try_into().expect("fixed WAL word");
        let x=if little_endian{u32::from_le_bytes(a)}else{u32::from_be_bytes(a)};
        let y=if little_endian{u32::from_le_bytes(b)}else{u32::from_be_bytes(b)};
        state.0=state.0.wrapping_add(x).wrapping_add(state.1);
        state.1=state.1.wrapping_add(y).wrapping_add(state.0);
    }
    state
}
/// Whether the WAL held more than it does now: a tail cut off from outside leaves
/// a valid but older index. After a hard kill SQLite's shared file remains, and
/// both copies of its header still count the committed frames. `frames` is what
/// the clone recovered. Without that file nothing is known, so the answer is yes.
fn wal_was_longer(wal:&mut Held,shm:Option<&mut Held>,frames:u64)->Result<bool>{
    // This function is reached only when a WAL sidecar exists. Zero
    // bytes may be a legitimate emptied WAL or an external truncation;
    // without its header witness neither can authorize two-way deletion.
    let Some(shm)=shm else{return Ok(true)};
    if shm.original.len<96{return Ok(true);}
    let mut header=[0u8;96];shm.file.seek(SeekFrom::Start(0))?;shm.file.read_exact(&mut header)?;
    let mut salts=[0u8;8];
    if wal.original.len>=32{wal.file.seek(SeekFrom::Start(16))?;wal.file.read_exact(&mut salts)?;}
    Ok(header.chunks_exact(48).any(|copy|{
        let count=u64::from(u32::from_ne_bytes(copy[16..20].try_into().expect("four bytes")));
        // No frames under other salts: the next cycle has begun, and it only
        // begins once all of this WAL is in the main file.
        if count==0{copy[..4]==[0;4]&&wal.original.len>0}else{copy[32..40]!=salts||count>frames}
    }))
}
/// Explain every byte behind the last commit that the SQLite clone accepted;
/// `end` is where that commit ends. Only two things may follow, in this order:
/// 1. Frames of a transaction that was interrupted, in an unbroken checksum
///    chain. Its last frame may be cut off or still carry an old page. The index
///    commits with synchronous=FULL, so nothing ever acted on them. A commit
///    mark among them may be a damaged commit instead.
/// 2. Frames of earlier cycles, which a reset WAL keeps until they are
///    overwritten. Each reset raises the first salt by one.
fn explained_wal_tail(wal:&mut Held,page:u64,end:u64)->Result<bool>{
    let frame=page.checked_add(24).context("Direct WAL frame overflow")?;
    if !(512..=65536).contains(&page)||!page.is_power_of_two()||end<32||(end-32)%frame!=0||wal.original.len<end{return Ok(false);}
    let mut file=std::io::BufReader::with_capacity(1<<18,&mut wal.file);
    file.seek(SeekFrom::Start(0))?;
    let mut header=[0u8;32];file.read_exact(&mut header)?;
    let magic=wal_word(&header,0);let little=magic==0x377f0682;
    let current=(wal_word(&header,16),wal_word(&header,20));
    let mut chain=(wal_word(&header,24),wal_word(&header,28));
    if !matches!(magic,0x377f0682|0x377f0683)||wal_word(&header,4)!=3_007_000||u64::from(wal_word(&header,8))!=page
        ||wal_checksum(&header[..24],little,(0,0))!=chain{return Ok(false);}
    let mut h=[0u8;24];
    if end>32{
        file.seek(SeekFrom::Start(end-frame))?;file.read_exact(&mut h)?;
        if wal_word(&h,0)==0||wal_word(&h,4)==0||(wal_word(&h,8),wal_word(&h,12))!=current{return Ok(false);}
        chain=(wal_word(&h,16),wal_word(&h,20));
    }
    file.seek(SeekFrom::Start(end))?;
    let mut body=vec![0u8;page as usize];
    let mut at=end;
    let mut finished=false; // the interrupted transaction reached its last frame
    let mut older=None; // age and second salt of the earlier cycle being read
    while at<wal.original.len{
        let left=wal.original.len-at;
        if left<24{return Ok(false);}
        file.read_exact(&mut h)?;
        let salts=(wal_word(&h,8),wal_word(&h,12));
        let stored=(wal_word(&h,16),wal_word(&h,20));
        if wal_word(&h,0)==0{return Ok(false);}
        if salts==current{
            if finished||older.is_some()||wal_word(&h,4)!=0{return Ok(false);}
            if left<frame{return Ok(true);}
            file.read_exact(&mut body)?;
            finished=wal_checksum(&body,little,wal_checksum(&h[..8],little,chain))!=stored;
        }else{
            if left<frame{return Ok(false);}
            file.read_exact(&mut body)?;
            let age=current.0.wrapping_sub(salts.0);
            if !(1..=65536).contains(&age)||salts.1==current.1{return Ok(false);}
            match older{
                // The first frame of a cycle has lost its predecessor; its salts
                // alone identify it. All others must continue the chain.
                Some((known,second)) if known==age=>if second!=salts.1
                    ||wal_checksum(&body,little,wal_checksum(&h[..8],little,chain))!=stored{return Ok(false);},
                Some((known,_)) if known>age=>return Ok(false),
                _=>{}
            }
            older=Some((age,salts.1));
        }
        chain=stored;at+=frame;
    }
    Ok(true)
}

/// Returns whether the recovered index was never used, and its number of frames.
fn validate_wal(main:&mut Held,wal:&mut Held,stage:&mut PrivateStage,root:&Path,root_id:&str)->Result<(bool,u64)>{
    // Complete checkpointed binding is independent evidence; it never alone
    // authorizes recovery when a WAL exists.
    let base=stage.child("base")?;stage.verify_child(&base)?;main.copy_to(&base)?;
    let (base_db,base_binding)=snapshot_view(&base.join(DB),root,root_id,false)?;drop(base_db);
    // A first sync that is killed before the first checkpoint has everything,
    // the binding too, in the WAL. Its own root and identity are checked below.
    let full=stage.child("full")?;stage.verify_child(&full)?;main.copy_to(&full)?;wal.copy_to(&full)?;
    let (db,recovered)=snapshot_view(&full.join(DB),root,root_id,true)?;
    ensure!(base_binding.is_none()||recovered==base_binding,"Direct WAL binding differs from checkpointed index; original retained");
    let page:u64=db.query_row("PRAGMA page_size",[],|r|r.get(0))?;
    // The clone took every commit it can read. Whatever it ignored must be
    // explained, or the WAL stays as it is.
    let (busy,frames,done):(i64,i64,i64)=db.query_row("PRAGMA wal_checkpoint(PASSIVE)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
    ensure!(busy==0&&frames>=0&&done==frames,"Direct WAL committed recovery could not be verified; original retained. Close other applications accessing this sync index, then reconnect normally. If this continues, keep the index and recovery files intact for diagnosis; do not delete them manually.");
    let bytes=(frames as u64).checked_mul(page.checked_add(24).context("WAL frame size")?).and_then(|n|n.checked_add(32)).context("WAL length overflow")?;
    ensure!(explained_wal_tail(wal,page,bytes)?,"Direct WAL has an ambiguous tail; original retained");
    super::direct_webdav_move::gate(&db)?; // authoritative recovered snapshot, before opening Store
    super::direct_s3_publication::gate(&db)?;
    drop(db);Ok((recovered.is_none(),frames as u64))
}

/// A rollback journal exists only while a new file is switched to WAL, before
/// its first table. Anything else with a journal stays held.
fn admit_unfinished_new_file(main:&mut Held,journal:&mut Held,stage:&mut PrivateStage,root:&Path,root_id:&str)->Result<()>{
    let full=stage.child("full")?;stage.verify_child(&full)?;main.copy_to(&full)?;journal.copy_to(&full)?;
    let empty=snapshot_view(&full.join(DB),root,root_id,true).is_ok_and(|(db,binding)|binding.is_none()
        &&db.query_row("SELECT NOT EXISTS(SELECT 1 FROM main.sqlite_schema)",[],|r|r.get(0)).unwrap_or(false));
    ensure!(empty,"unverified Direct index recovery sidecars; all retained");Ok(())
}

/// Admit a main file that holds every committed page by itself.
fn admit_checkpointed(main:&mut Held,stage:&mut PrivateStage,root:&Path,root_id:&str)->Result<bool>{
    let base=stage.child("base")?;stage.verify_child(&base)?;main.copy_to(&base)?;
    let (db,binding)=snapshot_view(&base.join(DB),root,root_id,false)?;
    super::direct_webdav_move::gate(&db)?;super::direct_s3_publication::gate(&db)?;
    Ok(binding.is_none())
}

pub struct DirectIndexPreflight {root:PathBuf,root_id:String,state:PathBuf,state_before:Option<(PathBuf,String)>,files:Vec<Held>,never_used:bool,older:bool,sidecars:Vec<&'static str>,fresh_neighbors:Option<model::DirectFreshNeighbors>}
impl DirectIndexPreflight {
    pub(super) fn inspect(root:&Path,state:&Path,initialize:bool,allow_empty_lock_retry:bool)->Result<Self> {
        let root=root.canonicalize().context(super::StartupIssue::RootUnavailable)?;let root_id=root_identity(&root)?;
        let state=std::path::absolute(state)?;
        let state_before=if let Some(m)=metadata_if_present(&state)? {
            ordinary(&state,&m,true)?;let canonical=state.canonicalize()?;let id=model::file_key(&canonical,&m);
            ensure!(!id.is_empty(),"cannot determine Direct state identity");Some((canonical,id))
        }else{None};
        no_processor_draft_state(&state)?;
        let path=state.join(DB);
        let mut files=Vec::new();let mut fresh_neighbors=None;let mut never_used=false;let mut older=false;
        let seen=match metadata_if_present(&path)? {
            None=>{
                ensure!(sidecars(&state)?.is_empty(),"Direct index recovery sidecars exist without a main database; all retained");
                ensure!(initialize,super::StartupIssue::IndexRequired);
                fresh_neighbors=Some(cloudsync_base::model::verify_direct_fresh_state(&root,&state,allow_empty_lock_retry,false)?);
                Vec::new()
            },
            Some(m)=>{
                ordinary(&path,&m,false)?;
                let mut main=Held::open(&state,DB)?;
                let seen=sidecars(&state)?;
                let unfinished=seen==[JOURNAL];
                ensure!(unfinished||!seen.contains(&JOURNAL)&&(!seen.contains(&SHM)||seen.contains(&WAL)),"unverified Direct index recovery sidecars; all retained");
                let log=if unfinished{Some(JOURNAL)}else{seen.contains(&WAL).then_some(WAL)};
                let log=log.map(|name|metadata_if_present(&state.join(name))).transpose()?.flatten().map_or(0,|m|m.len());
                let mut stage=PrivateStage::new(main.original.len,log)?;
                if unfinished{
                    let mut journal=Held::open(&state,JOURNAL)?;
                    admit_unfinished_new_file(&mut main,&mut journal,&mut stage,&root,&root_id)?;never_used=true;
                    files.push(main);files.push(journal);
                }else if seen.contains(&WAL)&&metadata_if_present(&state.join(WAL))?.is_some_and(|m|m.len()==0){
                    // Zero bytes hold no frame, so the main file is complete and
                    // SQLite drops both sidecars on its next open. They are
                    // checked again under the workspace lock: a WAL that grew
                    // meanwhile belongs to a live writer and is held.
                    for &name in &seen{
                        let held=Held::open(&state,name)?;
                        ensure!(name!=WAL||held.original.len==0,"Direct recovery files changed; original retained");
                        files.push(held);
                    }
                    let (wal,shm)=files.split_first_mut().context("empty Direct WAL")?;
                    older=wal_was_longer(wal,shm.first_mut(),0)?;
                    never_used=admit_checkpointed(&mut main,&mut stage,&root,&root_id)?;files.insert(0,main);
                } else if seen.contains(&WAL){
                    let mut wal=Held::open(&state,WAL)?;
                    let mut shm=if seen.contains(&SHM){Some(Held::open(&state,SHM)?)}else{None};
                    ensure!(sidecars(&state)?==seen,"Direct recovery files changed; original retained");
                    let frames;(never_used,frames)=validate_wal(&mut main,&mut wal,&mut stage,&root,&root_id)?;
                    older=wal_was_longer(&mut wal,shm.as_mut(),frames)?;
                    files.push(main);files.push(wal);if let Some(shm)=shm{files.push(shm);}
                } else {
                    never_used=admit_checkpointed(&mut main,&mut stage,&root,&root_id)?;files.push(main);
                }
                ensure!(sidecars(&state)?==seen,"Direct recovery files changed; original retained");
                for f in &mut files{f.verify(&state)?;}
                if never_used{verify_no_trace_of_use(&root,&state)?;}
                seen
            }
        };
        Ok(Self{root,root_id,state,state_before,files,never_used,older,sidecars:seen,fresh_neighbors})
    }
    // Detached prospective opt-in admission only. Never route the existing
    // ordinary Direct mode through this gate and never initialize a database
    // merely to inspect it. After a positive fresh observation the future
    // caller must still qualify workspace/remote owner and lock/recheck.
    #[cfg(windows)]
    pub(crate) fn inspect_processor_fresh(root:&Path,state:&Path,explicit_opt_in:bool)->Result<Self>{
        ensure!(explicit_opt_in,"explicit Direct S3 processor enrollment required");
        let mut checked=Self::inspect(root,state,true,false)?;
        if checked.is_fresh(){
            ensure!(checked.fresh_neighbors.as_ref().is_some_and(|n|n.is_empty()),
                "Direct S3 processor enrollment requires dedicated empty state; neighbors retained");
            return Ok(checked);
        }
        // Existing WAL/SHM means even the historical view is not a fresh
        // enrollment. Ordinary inspect has already qualified only a private
        // clone; never checkpoint or change the original here.
        ensure!(checked.sidecars.is_empty(),"Direct S3 processor enrollment refuses historical recovery sidecars; originals retained");
        let main=checked.files.iter_mut().find(|f|f.name==DB).context("Direct main held proof missing")?;
        let mut stage=PrivateStage::new(main.original.len,0)?;
        let base=stage.child("base")?;stage.verify_child(&base)?;
        main.copy_to(&base)?;
        let (db,_)=snapshot_view(&base.join(DB),&checked.root,&checked.root_id,false)?;
        let version:i64=db.query_row("PRAGMA main.user_version",[],|r|r.get(0))?;
        let application:i64=db.query_row("PRAGMA main.application_id",[],|r|r.get(0))?;
        // Ordinary Direct currently has no version migration protocol. Even a
        // known legacy version is not permission to adopt any existing index.
        ensure!(version==0&&application==0,"Direct S3 processor enrollment unknown legacy index version; original retained");
        let ordinary_meta:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name='meta' AND tbl_name='meta')",[],|r|r.get(0))?;
        ensure!(ordinary_meta,"Direct S3 processor enrollment unknown legacy schema; original retained");
        let legacy:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM main.meta WHERE key='client')",[],|r|r.get(0))?;
        ensure!(!legacy,"Direct S3 processor enrollment legacy client state requires separate migration; original retained");
        drop(db);
        // No old Direct schema, even one that passes ordinary preflight, is
        // admitted into the new dedicated processor index. No Index::open,
        // Workspace::open, Store::open, migration, or pending reconciliation.
        anyhow::bail!("Direct S3 processor enrollment existing ordinary index not eligible; original retained")
    }
    pub fn is_fresh(&self)->bool{self.files.is_empty()}
    /// The index exists, but its first start never got as far as an epoch.
    pub(super) fn never_used(&self)->bool{self.never_used}
    /// The index may be older than what was already synchronized.
    pub(super) fn older(&self)->bool{self.older}
    #[cfg(windows)]
    pub(crate) fn verify_processor_fresh_locked(self,w:&Workspace)->Result<()>{
        ensure!(self.is_fresh()&&self.fresh_neighbors.as_ref().is_some_and(|n|n.is_empty()),
            "processor draft preflight was not dedicated fresh state");
        self.verify_locked(w)
    }
    pub(super) fn verify_locked(self,w:&Workspace)->Result<()> {
        self.verify_locked_inner(w,None)
    }
    pub(super) fn verify_locked_registered(self,w:&Workspace,config:&crate::remote_store::Config,verified:&cloudsync_engine::processor_family_gate::VerifiedProcessorFamily)->Result<()> {
        if self.is_fresh()||self.never_used{
            // No missing index becomes fresh just because there is a valid
            // established family seal. Only the fresh owner witness qualifies.
            let never_used=self.never_used;
            let proof=||if never_used{verified.verify_unused_authority_only(w,config)}else{verified.verify_fresh_authority_only(w,config)};
            let before=proof()?;
            self.verify_locked_inner(w,Some(()))?;
            let after=proof()?;
            ensure!(before==after,"fresh Direct family authority changed during index admission");
            Ok(())
        }else{self.verify_locked(w)}
    }
    fn verify_locked_inner(mut self,w:&Workspace,fresh_family:Option<()>)->Result<()> {
        w.verify()?;
        ensure!(w.root==self.root&&root_identity(&w.root)?==self.root_id,"workspace root identity changed during preflight");
        ensure!(self.state.canonicalize()?==w.state,"Direct index location changed during preflight");
        if let Some((path,id))=&self.state_before{let m=fs::symlink_metadata(&w.state)?;ordinary(&w.state,&m,true)?;ensure!(path==&w.state&&model::file_key(&w.state,&m)==*id,"Direct index directory identity changed during preflight");}
        no_processor_draft_state(&w.state)?;
        ensure!(sidecars(&w.state)?==self.sidecars,"Direct recovery files changed during preflight");
        if self.files.is_empty(){ensure!(metadata_if_present(&w.state.join(DB))?.is_none(),"Direct index appeared during preflight; retry or preserve");let actual=if fresh_family.is_some(){cloudsync_base::model::verify_direct_fresh_state_with_family(&w.root,&w.state)?}else{cloudsync_base::model::verify_direct_fresh_state(&w.root,&w.state,false,true)?};ensure!(self.fresh_neighbors.as_ref()==Some(&actual),"Direct external neighbors changed during preflight; original retained");}
        else {for f in &mut self.files{f.verify(&w.state)?;}if self.never_used{verify_no_trace_of_use(&w.root,&w.state)?;}}
        no_processor_draft_state(&w.state)?;
        ensure!(sidecars(&w.state)?==self.sidecars,"Direct recovery files changed during preflight");Ok(())
    }
}

#[cfg(test)]
mod stage_tests {
    use super::*;
    #[test]
    fn copies_avoid_memory_unless_the_user_chose_the_folder(){
        let usual=vec![std::env::temp_dir()];
        assert_eq!(stage_parents(Some(std::ffi::OsStr::new("/chosen"))),usual);
        for unset in [None,Some(std::ffi::OsStr::new(""))]{
            let found=stage_parents(unset);
            if cfg!(target_os="linux"){assert_eq!(found[0],Path::new("/var/tmp"));}
            assert_eq!(found.last(),usual.last());
        }
    }
    #[test]
    fn too_little_space_is_refused_before_anything_is_created(){
        let error=format!("{:#}",require_space(Path::new("somewhere"),3<<20,(3<<20)-1).unwrap_err());
        assert!(["3 MiB","somewhere","2 MiB","nothing was changed"].iter().all(|part|error.contains(part)),"{error}");
        require_space(Path::new("somewhere"),3<<20,3<<20).unwrap();
        // More than any disk has; also where the sum does not fit in 64 bits.
        for index in [1<<60,u64::MAX]{
            let error=format!("{:#}",PrivateStage::new(index,1).err().unwrap());
            assert!(error.contains("free space in"),"{error}");
        }
    }
    #[cfg(unix)]
    #[test]
    fn the_copy_is_private_and_removed(){
        use std::os::unix::fs::MetadataExt;
        let mut stage=PrivateStage::new(1,0).unwrap();let root=stage.root.clone();
        drop(private_file(&stage.child("base").unwrap().join(DB)).unwrap());
        assert_eq!(fs::metadata(&root).unwrap().mode()&0o777,0o700);
        drop(stage);assert!(!root.exists());
    }
}
#[cfg(test)]
mod empty_wal_tests {
    use super::*;
    // What an interrupted read-only probe leaves behind: no frame in the WAL.
    fn indexed(wal:&[u8])->(tempfile::TempDir,PathBuf,PathBuf){
        let t=tempfile::tempdir().unwrap();
        let (root,state)=(t.path().join("root"),t.path().join("state"));
        fs::create_dir(&root).unwrap();fs::create_dir(&state).unwrap();
        let root=root.canonicalize().unwrap();
        let index=cloudsync_engine::index::Index::open(&state.join(DB),&root).unwrap();
        index.db.execute("INSERT INTO meta VALUES('direct_destination','kept')",[]).unwrap();drop(index);
        assert!(sidecars(&state).unwrap().is_empty());
        fs::write(state.join(WAL),wal).unwrap();
        (t,root,state)
    }
    #[test]
    fn empty_wal_is_admitted_and_the_index_opens_with_its_rows(){
        for shm in [false,true]{
            let (_t,root,state)=indexed(b"");
            if shm{fs::write(state.join(SHM),vec![0xffu8;32*1024]).unwrap();}
            for _ in 0..2{
                let checked=DirectIndexPreflight::inspect(&root,&state,false,false).unwrap();
                let w=Workspace::open(&root,&state).unwrap();checked.verify_locked(&w).unwrap();
                let index=cloudsync_engine::index::Index::open(&state.join(DB),&root).unwrap();
                assert_eq!(query_meta(&index.db,"direct_destination").unwrap().as_deref(),Some("kept"));
            }
            assert!(sidecars(&state).unwrap().is_empty(),"SQLite did not clean up the empty WAL");
        }
    }
    #[test]
    fn wal_that_may_hold_frames_stays_held(){
        let (_t,root,state)=indexed(b"x");
        let before=fs::read(state.join(DB)).unwrap();
        assert!(DirectIndexPreflight::inspect(&root,&state,false,false).is_err());
        assert_eq!(fs::read(state.join(WAL)).unwrap(),b"x");
        assert_eq!(fs::read(state.join(DB)).unwrap(),before);

        fs::remove_file(state.join(WAL)).unwrap();fs::create_dir(state.join(WAL)).unwrap();
        assert!(DirectIndexPreflight::inspect(&root,&state,false,false).is_err());
    }
    #[test]
    fn wal_that_grows_before_the_lock_is_taken_stays_held(){
        let (_t,root,state)=indexed(b"");
        let checked=DirectIndexPreflight::inspect(&root,&state,false,false).unwrap();
        let w=Workspace::open(&root,&state).unwrap();
        // Windows holds the file without write sharing until the check is done.
        if let Err(e)=fs::write(state.join(WAL),b"frames"){assert!(cfg!(windows),"{e}");return;}
        assert!(checked.verify_locked(&w).is_err());
        assert_eq!(fs::read(state.join(WAL)).unwrap(),b"frames");
    }
}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    include!("direct_s3_preflight_wal_fixture.rs");
    use super::*;
    fn fixture()->(tempfile::TempDir,PathBuf,PathBuf){
        let t=tempfile::Builder::new().prefix("cloudsync-direct-wal-fixture-").tempdir().unwrap();
        let root=t.path().join("root");let state=t.path().join("state");fs::create_dir(&root).unwrap();fs::create_dir(&state).unwrap();
        (t,root.canonicalize().unwrap(),state)
    }
    #[cfg(windows)]
    #[test]
    fn direct_private_snapshot_child_owner_group_dacl_noclobber_readback()->Result<()>{
        use std::io::Write;
        use cloudsync_base::managed_local_security as security;
        let (_t,_root,state)=fixture();
        let original=state.join(DB);
        let db=Connection::open(&original)?;
        db.execute_batch("CREATE TABLE fixture(v TEXT); INSERT INTO fixture VALUES ('owned snapshot');")?;
        drop(db);
        let original_bytes=fs::read(&original)?;
        let mut held=Held::open(&state,DB)?;
        let mut stage=PrivateStage::new(held.original.len,0)?;
        let base=stage.child("base")?;stage.verify_child(&base)?;
        // The default-created sibling is used ONLY to compare inherited
        // group/DACL. It need not have the correct current-user owner.
        let reference=base.join(SHM);
        drop(OpenOptions::new().write(true).create_new(true).open(&reference)?);
        let expected=security::fixture_private_child_group_dacl(&reference)?;
        held.copy_to(&base)?;
        let base_db=base.join(DB);
        let copied_id=security::identity(&base_db,false)?;
        security::private_file(&base_db)?;
        ensure!(security::fixture_private_child_group_dacl(&base_db)?==expected&&fs::read(&base_db)?==original_bytes,"base snapshot descriptor or bytes differ");
        ensure!(private_file(&base_db).is_err()&&security::identity(&base_db,false)?==copied_id&&fs::read(&base_db)?==original_bytes,"base collision altered existing snapshot");
        held.verify(&state)?;
        ensure!(fs::read(&original)?==original_bytes,"original changed");

        let full=stage.child("full")?;stage.verify_child(&full)?;
        let full_reference=full.join(SHM);
        drop(OpenOptions::new().write(true).create_new(true).open(&full_reference)?);
        let full_expected=security::fixture_private_child_group_dacl(&full_reference)?;
        held.copy_to(&full)?;
        let full_db=full.join(DB);security::private_file(&full_db)?;
        ensure!(security::fixture_private_child_group_dacl(&full_db)?==full_expected&&fs::read(&full_db)?==original_bytes,"full snapshot descriptor or bytes differ");
        held.verify(&state)?;
        let wal=full.join(WAL);let mut f=private_file(&wal)?;
        security::private_file_locked(&f)?;
        let id=security::locked_id(&f)?;
        ensure!(f.metadata()?.len()==0,"snapshot leaf not new");
        ensure!(OpenOptions::new().read(true).open(&wal).is_err()&&OpenOptions::new().write(true).open(&wal).is_err(),"snapshot no longer exclusively held");
        f.write_all(b"owned synthetic WAL payload")?;f.sync_all()?;
        f.seek(SeekFrom::Start(0))?;let mut payload=Vec::new();f.read_to_end(&mut payload)?;
        ensure!(payload==b"owned synthetic WAL payload"&&security::locked_id(&f)?==id,"held snapshot readback differs");
        drop(f);
        security::private_file(&wal)?;
        ensure!(security::identity(&wal,false)?==id&&security::fixture_private_child_group_dacl(&wal)?==full_expected,"snapshot group/DACL or identity changed");
        let collision=private_file(&wal).err().context("snapshot collision accepted")?;
        ensure!(collision.downcast_ref::<std::io::Error>().is_some_and(|e|e.kind()==std::io::ErrorKind::AlreadyExists),"snapshot collision not CREATE_NEW refusal");
        ensure!(fs::read(&wal)?==payload&&security::identity(&wal,false)?==id&&security::fixture_private_child_group_dacl(&wal)?==full_expected,"occupied snapshot changed");
        let invalid=base.join(WAL);
        ensure!(private_file(&invalid).is_err()&&metadata_if_present(&invalid)?.is_none(),"unsupported base WAL leaf created");
        let outside=state.join(WAL);
        ensure!(private_file(&outside).is_err()&&metadata_if_present(&outside)?.is_none(),"outside snapshot created");
        stage.verify_child(&base)?;stage.verify_child(&full)?;
        Ok(())
    }
    fn inventory(state:&Path)->Vec<(String,Vec<u8>)>{
        let mut v=fs::read_dir(state).unwrap().map(|e|{let e=e.unwrap();(e.file_name().into_string().unwrap(),fs::read(e.path()).unwrap())}).collect::<Vec<_>>();
        v.sort_by(|a,b|a.0.cmp(&b.0));v
    }
    #[test]
    fn healthy_wal_worker(){
        let Some(p)=std::env::var_os("CS_DIRECT_INDEX_WAL_TEST_STATE")else{return};
        let state=PathBuf::from(p).canonicalize().unwrap();
        let parent=state.parent().unwrap();
        assert_eq!(state.file_name().unwrap(),"state");assert_eq!(parent.parent(),Some(std::env::temp_dir().canonicalize().unwrap().as_path()));
        assert!(parent.file_name().unwrap().to_str().unwrap().starts_with("cloudsync-direct-wal-fixture-"));
        if let Some(stage)=std::env::var_os("CS_DIRECT_INDEX_FIRST_START"){
            first_start(&parent.join("root"),&state,stage.to_str().unwrap());return;
        }
        let db=Connection::open_with_flags(state.join(DB),OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
        cloudsync_engine::clientdb::register(&db).unwrap();cloudsync_engine::range_tree::register(&db).unwrap();
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;").unwrap();
        if std::env::var_os("CS_DIRECT_INDEX_WAL_RESTART").is_some(){
        let t=db.unchecked_transaction().unwrap();
        for n in 0..32{
            t.execute("INSERT INTO meta(key,value) VALUES(?1,?2)",[format!("direct_wal_previous_{n}"),"x".repeat(6144)]).unwrap();
        }
        t.commit().unwrap();
        let old_len=state.join(WAL).metadata().unwrap().len();
        let (busy,frames,done):(i64,i64,i64)=db.query_row("PRAGMA wal_checkpoint(RESTART)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        assert!(busy==0&&frames>10&&done==frames);
        db.execute("INSERT INTO meta(key,value) VALUES('direct_wal_test_marker','committed after ordinary checkpoint restart')",[]).unwrap();
        assert_eq!(state.join(WAL).metadata().unwrap().len(),old_len);
    }else if std::env::var_os("CS_DIRECT_INDEX_WAL_WRONG").is_some(){
            db.execute("UPDATE meta SET value='foreign fixture root' WHERE key='root'",[]).unwrap();
        }else{db.execute("INSERT INTO meta(key,value) VALUES('direct_wal_test_marker','committed but uncheckpointed')",[]).unwrap();}
        assert!(state.join(WAL).metadata().unwrap().len()>32);
        // OS closes handles on the isolated child exit, but no SQLite clean-close
        // checkpoint runs. No process other than this fixture owns the paths.
        std::mem::forget(db);
    }
    // The index as a client leaves it that is killed during its first start.
    fn first_start(root:&Path,state:&Path,stage:&str){
        let root=root.canonicalize().unwrap();
        if stage=="created"{
            // Killed before the first page: an empty file and a journal header.
            let mut journal=vec![0u8;512];
            journal[..8].copy_from_slice(&[0xd9,0xd5,0x05,0xf9,0x20,0xa1,0x63,0xd7]);
            journal[20..28].copy_from_slice(&[0,0,2,0,0,0,0x10,0]);
            fs::write(state.join(DB),b"").unwrap();fs::write(state.join(JOURNAL),journal).unwrap();return;
        }
        if stage=="journal"{
            // Killed while the new file is switched to WAL.
            let db=Connection::open(state.join(DB)).unwrap();
            db.execute_batch("PRAGMA page_size=4096; PRAGMA user_version=0; BEGIN IMMEDIATE; CREATE TABLE t(a); ").unwrap();
            db.cache_flush().unwrap();std::mem::forget(db);return;
        }
        if stage=="tables"{
            let db=Connection::open(state.join(DB)).unwrap();
            db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL); CREATE TABLE entries(path TEXT PRIMARY KEY,entry TEXT NOT NULL,bucket INTEGER NOT NULL);").unwrap();
            std::mem::forget(db);return;
        }
        let index=cloudsync_engine::index::Index::open(&state.join(DB),&root).unwrap();
        index.db.execute("INSERT INTO meta VALUES('direct_destination','first destination')",[]).unwrap();
        if stage.starts_with("cycles"){
            for n in [160usize,96,48,28,20,19]{
                index.db.execute("INSERT INTO meta VALUES(?1,?2)",[format!("direct_cycle_{n}"),"x".repeat(n*4092)]).unwrap();
                index.db.query_row("PRAGMA wal_checkpoint(RESTART)",[],|_|Ok(())).unwrap();
            }
            index.db.execute("INSERT INTO meta VALUES('direct_new_cycle','kept')",[]).unwrap();
        }
        if stage=="large"||stage=="large later"||stage=="cycles interrupted"{
            if stage=="large later"{
                index.db.execute("INSERT INTO meta VALUES('direct_old_cycle',?1)",["x".repeat(600_000)]).unwrap();
                index.db.query_row("PRAGMA wal_checkpoint(RESTART)",[],|_|Ok(())).unwrap();
                index.db.execute("INSERT INTO meta VALUES('direct_new_cycle','kept')",[]).unwrap();
            }
            index.db.execute_batch("PRAGMA cache_size=10; BEGIN").unwrap();
            for n in 0..64{index.db.execute("INSERT INTO meta VALUES(?1,?2)",[format!("lost_{n}"),"y".repeat(4000)]).unwrap();}
        }
        std::mem::forget(index);
    }
    fn killed_first_start(stage:&str)->(tempfile::TempDir,PathBuf,PathBuf){
        let(t,root,state)=fixture();
        let output=std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact","direct::direct_index_preflight::tests::healthy_wal_worker","--test-threads=1"])
            .env("CS_DIRECT_INDEX_WAL_TEST_STATE",&state).env("CS_DIRECT_INDEX_FIRST_START",stage)
            .env_remove("CS_DIRECT_INDEX_WAL_WRONG").env_remove("CS_DIRECT_INDEX_WAL_RESTART").output().unwrap();
        assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stdout));
        (t,root,state)
    }
    #[test]
    fn an_index_killed_during_its_first_sync_starts_again_with_everything_committed(){
        for stage in ["created","journal","tables","bound","large","large later"]{
            let(_t,root,state)=killed_first_start(stage);
            let found=sidecars(&state).unwrap();
            assert_eq!(found.contains(&JOURNAL),matches!(stage,"created"|"journal"),"{stage}: {found:?}");
            let before=inventory(&state);
            let checked=DirectIndexPreflight::inspect(&root,&state,false,false).unwrap_or_else(|e|panic!("{stage}: {e:#}"));
            assert_eq!(inventory(&state),before,"{stage}");
            let w=Workspace::open(&root,&state).unwrap();checked.verify_locked(&w).unwrap();
            let index=cloudsync_engine::index::Index::open(&state.join(DB),&root).unwrap();
            let bound=(!matches!(stage,"created"|"journal"|"tables")).then_some("first destination");
            assert_eq!(query_meta(&index.db,"direct_destination").unwrap().as_deref(),bound,"{stage}");
            assert_eq!(query_meta(&index.db,"direct_new_cycle").unwrap().is_some(),stage=="large later");
            assert_eq!(query_meta(&index.db,"lost_0").unwrap(),None);
        }
    }
    // Rewrites one frame after the last commit; SQLite ignores all of them.
    fn with_wal(state:&Path,change:impl Fn(&mut Vec<u8>,usize)){
        let mut bytes=fs::read(state.join(WAL)).unwrap();
        let frame=wal_word(&bytes,8) as usize+24;
        let last=(32..bytes.len()-23).step_by(frame).filter(|&at|wal_word(&bytes,at+4)!=0&&bytes[at+8..at+16]==bytes[16..24]).last().unwrap();
        change(&mut bytes,last+frame);fs::write(state.join(WAL),bytes).unwrap();
    }
    #[test]
    fn a_wal_tail_that_may_hold_a_damaged_commit_stays_held(){
        let refused=|root:&Path,state:&Path,why:&str|{
            let before=inventory(state);
            let error=match DirectIndexPreflight::inspect(root,state,false,false){Err(e)=>e,Ok(_)=>panic!("{why} was admitted")};
            assert!(format!("{error:#}").contains("ambiguous tail"),"{why}: {error:#}");
            assert_eq!(inventory(state),before,"{why}");
        };
        let(_t,root,state)=killed_first_start("large");
        let frame=with_frame(&state);
        with_wal(&state,|b,tail|b.truncate(tail+2*frame+100)); // cut off while it was written
        DirectIndexPreflight::inspect(&root,&state,false,false).unwrap();
        let whole=fs::read(state.join(WAL)).unwrap();
        for (why,change) in [
            ("a commit mark after the last valid commit",Box::new(|b:&mut Vec<u8>,tail:usize|b[tail+frame+7]=9) as Box<dyn Fn(&mut Vec<u8>,usize)>),
            ("a commit mark in the cut frame",Box::new(|b,tail|b[tail+2*frame+7]=9)),
            ("a cut frame header",Box::new(|b,tail|b.truncate(tail+2*frame+23))),
            ("a frame of an unknown cycle",Box::new(|b,tail|b[tail+frame+8]^=0x55)),
        ]{
            fs::write(state.join(WAL),&whole).unwrap();with_wal(&state,change);refused(&root,&state,why);
        }
        // Damage inside the last commit itself: its mark is behind the last valid one.
        let(_t,root,state)=killed_first_start("bound");
        with_wal(&state,|b,tail|b[tail-1]^=0xff);refused(&root,&state,"a damaged last commit");
    }
    // A workspace in daily use: every reset keeps the unused rest of the cycle before.
    #[test]
    fn a_wal_with_many_earlier_cycles_is_admitted_and_their_damage_is_not(){
        let cycles=|state:&Path|{
            let bytes=fs::read(state.join(WAL)).unwrap();let frame=wal_word(&bytes,8) as usize+24;
            let mut runs:Vec<(u32,usize)>=Vec::new();
            for h in bytes[32..].chunks_exact(frame){let salt=wal_word(h,8);
                match runs.last_mut(){Some((known,n)) if *known==salt=>*n+=1,_=>runs.push((salt,1))}}
            runs.iter().map(|(_,n)|*n).collect::<Vec<_>>()
        };
        for stage in ["cycles","cycles interrupted"]{
            let(_t,root,state)=killed_first_start(stage);
            let found=cycles(&state);
            assert!(if stage=="cycles"{found.len()>=6&&found.contains(&1)}else{found.len()>=3},"{found:?}");
            let before=inventory(&state);
            let checked=DirectIndexPreflight::inspect(&root,&state,false,false).unwrap_or_else(|e|panic!("{stage}: {e:#}"));
            assert_eq!(inventory(&state),before);
            let w=Workspace::open(&root,&state).unwrap();checked.verify_locked(&w).unwrap();
            let index=cloudsync_engine::index::Index::open(&state.join(DB),&root).unwrap();
            assert_eq!(query_meta(&index.db,"direct_new_cycle").unwrap().as_deref(),Some("kept"));
            assert_eq!(query_meta(&index.db,"lost_0").unwrap(),None);
        }
        // The last current commit turned into something that only looks old, and
        // an older cycle in front of a younger one.
        let(_t,root,state)=killed_first_start("cycles");
        let whole=fs::read(state.join(WAL)).unwrap();let frame=wal_word(&whole,8) as usize+24;
        let first_old=(32..whole.len()).step_by(frame).find(|&at|whole[at+8..at+16]!=whole[16..24]).unwrap();
        for (why,change) in [
            ("the last commit with a foreign cycle",Box::new(|b:&mut Vec<u8>|b[first_old-frame+8]^=0x40) as Box<dyn Fn(&mut Vec<u8>)>),
            ("the last commit with only its first salt lowered",Box::new(|b|{let v=wal_word(b,first_old-frame+8).wrapping_sub(1).to_be_bytes();b[first_old-frame+8..first_old-frame+12].copy_from_slice(&v)})),
            ("cycles out of order",Box::new(|b|{let old=b[b.len()-frame..].to_vec();b[first_old..first_old+frame].copy_from_slice(&old)})),
        ]{
            let mut bytes=whole.clone();change(&mut bytes);fs::write(state.join(WAL),&bytes).unwrap();
            let before=inventory(&state);
            assert!(DirectIndexPreflight::inspect(&root,&state,false,false).is_err(),"{why}");
            assert_eq!(inventory(&state),before,"{why}");
        }
    }
    fn with_frame(state:&Path)->usize{wal_word(&fs::read(state.join(WAL)).unwrap(),8) as usize+24}
    #[test]
    fn an_index_without_binding_is_only_admitted_while_it_is_unused(){
        // A row, a foreign root or a foreign file means that it was in use.
        for sql in ["INSERT INTO entries VALUES('a','{}',0)","INSERT INTO meta VALUES('direct_destination','x')","INSERT INTO meta VALUES('root','C:\\other')"]{
            let(_t,root,state)=killed_first_start("tables");
            {let db=Connection::open(state.join(DB)).unwrap();db.execute_batch(sql).unwrap();}
            let before=inventory(&state);
            assert!(DirectIndexPreflight::inspect(&root,&state,false,false).is_err(),"{sql}");
            assert_eq!(inventory(&state),before,"{sql}");
        }
        let(_t,root,state)=killed_first_start("bound");
        {let other=Connection::open(state.join("other.db")).unwrap();other.execute_batch("CREATE TABLE foreign_table(a)").unwrap();}
        fs::rename(state.join("other.db"),state.join(DB)).unwrap();
        assert!(DirectIndexPreflight::inspect(&root,&state,false,false).is_err(),"WAL beside another main file");
    }
    #[test]
    fn an_empty_index_with_traces_of_earlier_use_stays_held(){
        for (trace,inside) in [("direct-cache.db",false),("download-1",true)]{
            let(_t,root,state)=killed_first_start("tables");
            if inside{fs::create_dir(root.join(model::WORK)).unwrap();fs::write(root.join(model::WORK).join(trace),b"x").unwrap();}
            else{fs::write(state.join(trace),b"x").unwrap();}
            let before=inventory(&state);
            let error=match DirectIndexPreflight::inspect(&root,&state,false,false){Err(e)=>e,Ok(_)=>panic!("{trace}")};
            assert!(format!("{error:#}").contains("was used before"),"{error:#}");
            assert_eq!(inventory(&state),before);
        }
    }
    fn committed_wal(root:&Path,state:&Path,wrong:bool){
        let index=cloudsync_engine::index::Index::open(&state.join(DB),root).unwrap();
        index.db.execute("INSERT INTO meta VALUES('direct_destination','synthetic destination')",[]).unwrap();drop(index);
        assert!(sidecars(state).unwrap().is_empty());
        let mut child=std::process::Command::new(std::env::current_exe().unwrap());
        child.args(["--exact","direct::direct_index_preflight::tests::healthy_wal_worker","--test-threads=1"])
            .env("CS_DIRECT_INDEX_WAL_TEST_STATE",state).env_remove("CS_DIRECT_INDEX_WAL_WRONG").env_remove("CS_DIRECT_INDEX_WAL_RESTART");
        if wrong{child.env("CS_DIRECT_INDEX_WAL_WRONG","1");}
        let output=child.output().unwrap();assert!(output.status.success(),"isolated WAL fixture worker failed");
        assert!(state.join(WAL).metadata().unwrap().len()>32);
    }
    #[test]
    fn healthy_committed_wal_admission_and_recovery_preserve_bytes(){
        let(_t,root,state)=fixture();committed_wal(&root,&state,false);
        let before=inventory(&state);
        let checked=DirectIndexPreflight::inspect(&root,&state,false,false).unwrap();
        assert_eq!(inventory(&state),before);
        let w=Workspace::open(&root,&state).unwrap();checked.verify_locked(&w).unwrap();
        let index=cloudsync_engine::index::Index::open(&state.join(DB),&root).unwrap();
        assert_eq!(query_meta(&index.db,"direct_wal_test_marker").unwrap().as_deref(),Some("committed but uncheckpointed"));
        drop(index);drop(w);
        // A normal clean shutdown can reopen by the ordinary no-sidecar path.
        let clean=inventory(&state);drop(DirectIndexPreflight::inspect(&root,&state,false,false).unwrap());assert_eq!(inventory(&state),clean);
    }

    fn restarted_wal(root:&Path,state:&Path){
        let index=cloudsync_engine::index::Index::open(&state.join(DB),root).unwrap();
        index.db.execute("INSERT INTO meta VALUES('direct_destination','synthetic destination')",[]).unwrap();drop(index);
        assert!(sidecars(state).unwrap().is_empty());
        let output=std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact","direct::direct_index_preflight::tests::healthy_wal_worker","--test-threads=1"])
            .env("CS_DIRECT_INDEX_WAL_TEST_STATE",state)
            .env_remove("CS_DIRECT_INDEX_WAL_WRONG").env("CS_DIRECT_INDEX_WAL_RESTART","1")
            .output().unwrap();
        assert!(output.status.success(),"ordinary SQLite restart fixture failed");
    }
    #[test]
    fn ordinary_wal_restart_with_verified_previous_extent_preserves_and_recovers(){
        let(_t,root,state)=fixture();restarted_wal(&root,&state);
        let before=inventory(&state);
        let check=DirectIndexPreflight::inspect(&root,&state,false,false).unwrap();
        assert_eq!(inventory(&state),before,"ordinary preflight must not alter DB, WAL or SHM");
        let w=Workspace::open(&root,&state).unwrap();check.verify_locked(&w).unwrap();
        let index=cloudsync_engine::index::Index::open(&state.join(DB),&root).unwrap();
        assert_eq!(query_meta(&index.db,"direct_wal_test_marker").unwrap().as_deref(),Some("committed after ordinary checkpoint restart"));
        assert_eq!(query_meta(&index.db,"direct_destination").unwrap().as_deref(),Some("synthetic destination"));
        assert_eq!(query_meta(&index.db,"direct_wal_previous_31").unwrap().unwrap().len(),6144);
    }
    #[test]
    fn restarted_wal_with_ambiguous_partial_tail_is_refused_without_mutation(){
        use std::io::Write;
        let(_t,root,state)=fixture();restarted_wal(&root,&state);
        // Negative control: one deliberately incomplete trailing byte in this
        // disposable *test* WAL; not a recovery procedure and never archived user data.
        let mut output=OpenOptions::new().append(true).open(state.join(WAL)).unwrap();
        output.write_all(&[0]).unwrap();output.sync_all().unwrap();drop(output);
        let before=inventory(&state);
        let failure=match DirectIndexPreflight::inspect(&root,&state,false,false){
            Err(error)=>error,Ok(_)=>panic!("an ambiguous partial tail was admitted"),
        };
        assert!(format!("{failure:#}").contains("ambiguous tail"));
        assert_eq!(inventory(&state),before);
        assert!(!root.join(model::WORK).exists());
    }

    #[test]
    fn restarted_wal_complete_unproven_prior_extent_refuses_and_retains_origins(){
        use std::io::Write;
        // These are two independently generated, disposable, ordinary
        // SQLite restart fixtures. The current committed prefix is never
        // changed. No product repair or user WAL is written.
        for case in 0..2 {
            let(_t,root,state)=fixture();restarted_wal(&root,&state);
            let wal_path=state.join(WAL);
            let mut bytes=fs::read(&wal_path).unwrap();
            assert!(bytes.len()>32,"synthetic WAL missing");
            let page=wal_word(&bytes,8) as usize;
            assert!((512..=65536).contains(&page)&&page.is_power_of_two(),"synthetic page size");
            let frame=page+24;
            assert_eq!((bytes.len()-32)%frame,0,"fixture must contain complete frames");
            let current=(wal_word(&bytes,16),wal_word(&bytes,20));
            let first_prior=bytes[32..].chunks_exact(frame)
                .position(|h|(wal_word(h,8),wal_word(h,12))!=current)
                .expect("fixture did not contain a previous-cycle extent");
            assert!(first_prior>0,"fixture has no current prefix");
            let end=32+first_prior*frame;
            assert!((bytes.len()-end)/frame>=2,"fixture must have at least two prior frames");
            // Establish the existing positive proof on the actual unmodified
            // prior extent before making any negative fixture. An invalid
            // baseline is a failed test, not a passing rejection.
            let mut held=Held::open(&state,WAL).unwrap();
            assert!(explained_wal_tail(&mut held,page as u64,end as u64).unwrap(),
                "ordinary prior extent was not positively recognized");
            drop(held);
            let before_good=inventory(&state);
            drop(DirectIndexPreflight::inspect(&root,&state,false,false).unwrap());
            assert!(inventory(&state)==before_good,"positive preflight altered originals");
            let original_prefix=bytes[..end].to_vec();
            let original_len=bytes.len();
            match case {
                // Keep the complete second prior frame and change only its
                // ignored checksum field (the first prior frame remains intact).
                0=>bytes[end+frame+16]^=1,
                // Keep complete lengths but invalidate the same prior salt chain.
                1=>bytes[end+frame+12]^=1,
                _=>unreachable!(),
            }
            assert!(bytes[..end]==original_prefix[..],"current prefix changed");
            assert_eq!((bytes.len()-32)%frame,0,"negative is not a partial-frame case");
            assert_eq!(bytes.len(),original_len);
            let mut output=OpenOptions::new().write(true).truncate(true).open(&wal_path).unwrap();
            output.write_all(&bytes).unwrap();output.sync_all().unwrap();drop(output);
            let mut held=Held::open(&state,WAL).unwrap();
            assert!(!explained_wal_tail(&mut held,page as u64,end as u64).unwrap(),
                "unproven prior extent was recognized");
            drop(held);
            let before=inventory(&state);
            let originals:Vec<_>=before.iter().map(|(name,_)|
                (name.clone(),fingerprint(&state.join(name)).unwrap())).collect();
            let error=match DirectIndexPreflight::inspect(&root,&state,false,false){
                Err(e)=>e,Ok(_)=>panic!("an unproven complete-frame prior extent was admitted"),
            };
            assert!(format!("{error:#}").contains("ambiguous tail"),
                "preflight did not reach the precise prior-tail qualification");
            assert!(inventory(&state)==before,"negative preflight modified original bytes or membership");
            assert!(originals.iter().all(|(name,id)|fingerprint(&state.join(name)).ok().as_ref()==Some(id)),
                "negative preflight modified an original identity or metadata");
            assert!(!root.join(model::WORK).exists(),"negative preflight created workspace state");
        }
        println!("DIRECT_WAL_COMPLETE_NEGATIVE_PASS checksum=1 salt=1 originals_retained=2 precise_ambiguous_tail=2");
    }

    #[test]
    fn wal_wrong_binding_rejected_without_origins_changed(){
        let(_t,root,state)=fixture();committed_wal(&root,&state,true);
        let before=inventory(&state);assert!(DirectIndexPreflight::inspect(&root,&state,false,false).is_err());
        assert_eq!(inventory(&state),before);assert!(!root.join(model::WORK).exists());
    }
    #[cfg(windows)]
    #[test]
    fn direct_s3_processor_fresh_opt_in_preserves_legacy_index_and_sidecars()->Result<()>{
        let(_t,root,state)=fixture();
        assert!(DirectIndexPreflight::inspect_processor_fresh(&root,&state,false).is_err());
        assert!(inventory(&state).is_empty()&&!root.join(model::WORK).exists());
        assert!(DirectIndexPreflight::inspect_processor_fresh(&root,&state,true)?.is_fresh());
        assert!(inventory(&state).is_empty()&&!root.join(model::WORK).exists());
        fs::write(state.join("ordinary-neighbor.txt"),b"keep existing neighbor")?;
        let before=inventory(&state);
        assert!(DirectIndexPreflight::inspect_processor_fresh(&root,&state,true).is_err());
        assert_eq!(inventory(&state),before);
        // Independent historic fixtures: matching root and epoch are not
        // enough to admit a new processor index. Preserve actual byte images.
        for case in 0..4{
            let(_t,root,state)=fixture();
            if case==3 {
                committed_wal(&root,&state,false);
                // Actual prior committed WAL and its original membership are
                // protected, not a synthetic fabricated/corrupt WAL prefix.
                assert!(state.join(WAL).is_file());
            }else{
                let index=cloudsync_engine::index::Index::open(&state.join(DB),&root)?;
                match case{
                    0=>index.db.execute_batch("PRAGMA user_version=77;")?,
                    1=>{index.db.execute("INSERT INTO meta VALUES('client','legacy fixture must not migrate')",[])?;},
                    2=>{},
                    _=>unreachable!(),
                }
                drop(index);
                assert!(sidecars(&state)?.is_empty());
            }
            let before=inventory(&state);
            let identities:Vec<_>=before.iter().map(|(name,_)|(name.clone(),fingerprint(&state.join(name)).unwrap())).collect();
            let error=DirectIndexPreflight::inspect_processor_fresh(&root,&state,true).err().context("historic processor enrollment admitted")?;
            let want=match case{0=>"unknown legacy index version",1=>"legacy client state",2=>"existing ordinary index not eligible",3=>"historical recovery sidecars",_=>unreachable!()};
            assert!(format!("{error:#}").contains(want),"wrong admission guard: {error:#}");
            assert_eq!(inventory(&state),before);
            assert!(identities.iter().all(|(name,id)|fingerprint(&state.join(name)).ok().as_ref()==Some(id)));
            assert!(!root.join(model::WORK).exists());
        }
        Ok(())
    }
    #[test]
    fn direct_fresh_empty_and_marker_allowed_unknown_state_refused(){
        let(_t,root,state)=fixture();
        assert!(DirectIndexPreflight::inspect(&root,&state,false,false).is_err());
        assert!(DirectIndexPreflight::inspect(&root,&state,true,false).unwrap().is_fresh());
        assert!(inventory(&state).is_empty());
        fs::write(state.join("ordinary-neighbor.txt"),b"retain external").unwrap();
        let before=inventory(&state);
        let pending=DirectIndexPreflight::inspect(&root,&state,true,false).unwrap();assert_eq!(inventory(&state),before);
        let w=Workspace::open(&root,&state).unwrap();pending.verify_locked(&w).unwrap();drop(w);
        assert_eq!(fs::read(state.join("ordinary-neighbor.txt")).unwrap(),b"retain external");
        let before=inventory(&state);assert!(DirectIndexPreflight::inspect(&root,&state,true,true).is_err());assert_eq!(inventory(&state),before);
        let internal=root.join(model::WORK).join(model::INTERNAL_INDEX);
        cloudsync_base::model::prepare_state_directory(&root,&internal,true).unwrap();
        let before=inventory(&internal);assert!(DirectIndexPreflight::inspect(&root,&internal,true,false).unwrap().is_fresh());assert_eq!(inventory(&internal),before);
        File::create(internal.join("instance.lock")).unwrap();
        let before=inventory(&internal);assert!(DirectIndexPreflight::inspect(&root,&internal,true,false).is_err());
        let pending=DirectIndexPreflight::inspect(&root,&internal,true,true).unwrap();assert_eq!(inventory(&internal),before);
        let w=Workspace::open(&root,&internal).unwrap();pending.verify_locked(&w).unwrap();
        let(_u,root2,state2)=fixture();fs::write(state2.join("exclusions.manual.txt"),b"reserved state").unwrap();
        let before=inventory(&state2);assert!(DirectIndexPreflight::inspect(&root2,&state2,true,false).is_err());assert_eq!(inventory(&state2),before);
        let(_v,root3,state3)=fixture();fs::create_dir(state3.join("unknown-history")).unwrap();
        assert!(DirectIndexPreflight::inspect(&root3,&state3,true,false).is_err());assert!(state3.join("unknown-history").is_dir());
    }
    #[test]
    fn external_neighbor_change_during_admission_is_refused(){
        let(_t,root,state)=fixture();let neighbor=state.join("ordinary-neighbor.txt");fs::write(&neighbor,b"old").unwrap();
        let pending=DirectIndexPreflight::inspect(&root,&state,true,false).unwrap();
        let w=Workspace::open(&root,&state).unwrap();fs::write(&neighbor,b"changed bytes").unwrap();
        assert!(pending.verify_locked(&w).is_err());assert_eq!(fs::read(neighbor).unwrap(),b"changed bytes");assert!(!state.join(DB).exists());
    }
}
