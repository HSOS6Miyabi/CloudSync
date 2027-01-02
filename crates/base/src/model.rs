use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs::{self, File}, io::{Read, Seek, SeekFrom, Write}, path::{Path, PathBuf}, time::UNIX_EPOCH};
use walkdir::WalkDir;

pub use wps365_sdk::model::{
    digest, has_reserved_dot_segment, is_reserved_dot_segment, valid_hash, valid_path, Entry, WORK,
};
#[path="ordinary_root_claim.rs"] #[doc(hidden)] pub mod ordinary_root_claim;
#[cfg(windows)] #[path="workspace_shell_decoration.rs"] mod workspace_shell_decoration;
#[cfg(windows)] #[doc(hidden)] pub use workspace_shell_decoration::verify_owned_work_ini;

pub const MAX_CHUNK: usize = 1024 * 1024;
pub type Entries = BTreeMap<String, Entry>;
/// An exclusive file lock that ends with this value. On Unix a process being
/// spawned holds copies of every descriptor until it calls exec, so closing the
/// file alone can leave the lock held after its owner is gone.
#[doc(hidden)] pub struct ExclusiveLock(File);
impl ExclusiveLock {
    #[doc(hidden)] pub fn try_new(file: File) -> std::io::Result<Self> {
        fs2::FileExt::try_lock_exclusive(&file)?;
        Ok(Self(file))
    }
}
impl std::ops::Deref for ExclusiveLock {
    type Target = File;
    fn deref(&self) -> &File { &self.0 }
}
impl Drop for ExclusiveLock {
    fn drop(&mut self) { let _ = fs2::FileExt::unlock(&self.0); }
}
#[derive(Clone)]
pub struct Workspace { pub root: PathBuf, pub state: PathBuf, pub work: PathBuf, identity: String, work_identity: String, internal_state_identity: Option<String>, _locks: Option<std::sync::Arc<(ExclusiveLock,ExclusiveLock)>>, clock: std::sync::Arc<ScanClock> }

/// The scanner's SQL lookup already owns Entry. A proven cache hit may
/// move that allocation into the visitor; public borrowed inspections still
/// clone exactly as before. Static monomorphization, no runtime dispatch.
trait KnownScanEntry {
    fn as_entry(&self)->&Entry;
    fn into_entry(self)->Entry;
}
impl KnownScanEntry for Entry{
    #[inline] fn as_entry(&self)->&Entry{self}
    #[inline] fn into_entry(self)->Entry{self}
}
impl KnownScanEntry for &Entry{
    #[inline] fn as_entry(&self)->&Entry{*self}
    #[inline] fn into_entry(self)->Entry{(*self).clone()}
}

pub const INTERNAL_INDEX: &str="index";
#[doc(hidden)]
pub const INTERNAL_MARKER: &str=".cloudsync-index-v1";
const INTERNAL_MARKER_CONTENT:&[u8]=b"CloudSync internal index v1\n";

/// Two edits within one step of the file system clock leave the same time, so a
/// time proves a known digest only if the file was read at least this long after
/// it. FAT, the coarsest, counts in steps of 2 s. A program that changes a file
/// and then restores its time is not noticed, unless the size changes as well.
const TIME_STEP:u64=2_000_000_000;

/// Which known digests are proven, in the time of the file system.
#[derive(Default)]
struct ScanClock{
    last_scan:std::sync::atomic::AtomicU64,
    started:std::sync::Mutex<Option<(std::time::Instant,u64)>>,
    /// Files the last scan does not vouch for.
    unproven:std::sync::Mutex<std::collections::BTreeSet<String>>,
    // A false observation skips the mutex only when no path is unproven.
    // Publish transitions while holding the same set mutex.
    has_unproven:std::sync::atomic::AtomicBool,
    store:std::sync::atomic::AtomicBool,
    #[cfg(any(test,feature="test-fixtures"))] fixed:std::sync::atomic::AtomicU64,
    #[cfg(any(test,feature="test-fixtures"))] read:std::sync::atomic::AtomicU64,
}

impl ScanClock{
    fn set_unproven(&self,names:std::collections::BTreeSet<String>){
        use std::sync::atomic::Ordering::Release;
        let mut current=self.unproven.lock().unwrap_or_else(|e|e.into_inner());
        // Nonempty: publish true before replacing, so any reader taking the
        // slow path waits for the actual new set. Empty: publish false only
        // after the set is clear. Concurrent setters serialize on this mutex.
        if !names.is_empty(){self.has_unproven.store(true,Release);}
        *current=names;
        if current.is_empty(){self.has_unproven.store(false,Release);}
    }
    #[inline]
    fn is_unproven(&self,name:&str)->bool{
        use std::sync::atomic::Ordering::Acquire;
        self.has_unproven.load(Acquire)&&self.unproven.lock().unwrap_or_else(|e|e.into_inner()).contains(name)
    }
}

#[cfg(test)]
mod scan_clock_fast_path_tests{
    use super::ScanClock;
    use std::{collections::BTreeSet,sync::{Arc,mpsc,Barrier,atomic::Ordering::{Acquire,Release}},thread,time::{Duration,Instant}};
    fn marked()->BTreeSet<String>{BTreeSet::from(["held".into()])}

    #[test]
    fn empty_unproven_skips_held_mutex_and_nonempty_uses_actual_set(){
        let clock=Arc::new(ScanClock::default());
        let guard=clock.unproven.lock().unwrap();
        let(tx,rx)=mpsc::channel();let c=clock.clone();
        let task=thread::spawn(move||tx.send(c.is_unproven("held")).unwrap());
        // A positive result before releasing the existing set mutex is a
        // behavioral assertion of the empty fast path, not a timing benchmark.
        let empty=rx.recv_timeout(Duration::from_secs(3));drop(guard);task.join().unwrap();
        assert_eq!(empty.unwrap(),false);
        clock.set_unproven(marked());assert!(clock.has_unproven.load(Acquire));
        assert!(clock.is_unproven("held"));assert!(!clock.is_unproven("other"));
        let guard=clock.unproven.lock().unwrap();
        let(start,entered)=mpsc::channel();let(tx,rx)=mpsc::channel();let c=clock.clone();
        let task=thread::spawn(move||{start.send(()).unwrap();tx.send(c.is_unproven("held")).unwrap();});
        entered.recv_timeout(Duration::from_secs(3)).unwrap();
        let early=rx.recv_timeout(Duration::from_millis(50));drop(guard);
        let blocked=matches!(early,Err(mpsc::RecvTimeoutError::Timeout));
        let actual=if early.is_err(){rx.recv_timeout(Duration::from_secs(3)).unwrap()}else{early.unwrap()};
        task.join().unwrap();assert!(blocked&&actual); // the actual nonempty set cannot be lost
        clock.set_unproven(BTreeSet::new());assert!(!clock.has_unproven.load(Acquire));assert!(!clock.is_unproven("held"));
    }

    #[test]
    fn newer_scan_clock_never_precedes_its_unproven_publication(){
        let clock=Arc::new(ScanClock::default());let c=clock.clone();let(tx,rx)=mpsc::channel();
        let writer=thread::spawn(move||{
            for epoch in 1..=128u64{
                c.set_unproven(if epoch%2==1{marked()}else{BTreeSet::new()});
                c.last_scan.store(epoch,Release);
                // Keep this actual publication current until the reader has
                // observed it. There is no reader barrier before the Acquire.
                rx.recv_timeout(Duration::from_secs(3)).unwrap();
            }
        });
        for expected in 1..=128u64{
            let deadline=Instant::now()+Duration::from_secs(3);
            while clock.last_scan.load(Acquire)<expected{
                assert!(Instant::now()<deadline,"scan clock publication unavailable");thread::yield_now();
            }
            assert_eq!(clock.last_scan.load(Acquire),expected);
            assert_eq!(clock.is_unproven("held"),expected%2==1,"new clock observed with old set");
            assert!(!clock.is_unproven("other"));tx.send(()).unwrap();
        }
        writer.join().unwrap();assert!(!clock.is_unproven("held"));
    }

    #[cfg(windows)]
    #[test]
    fn actual_proven_scan_moves_owned_cached_entry_without_payload_read()->anyhow::Result<()>{
        use super::{Workspace,TIME_STEP};
        let t=tempfile::tempdir()?;let root=t.path().join("root");std::fs::create_dir(&root)?;
        let w=Workspace::open(&root,&t.path().join("state"))?;
        let name="cached.bin";let bytes=b"actual owned cached file fixture";std::fs::write(root.join(name),bytes)?;
        let cached=w.inspect(name,None,true)?;
        assert_eq!(cached.hash,blake3::hash(bytes).to_hex().to_string());assert!(!cached.file_key.is_empty());
        // Real initial native file evidence, with the fixture-only disk clock
        // sufficiently beyond its modification time to admit a proven hit.
        let proven_at=cached.modified.checked_add(TIME_STEP*2).unwrap();
        w.set_disk_time(proven_at);w.set_unproven(BTreeSet::new());w.begin_scan(Some(proven_at));
        assert_eq!(w.take_files_read(),1);
        let hash_address=cached.hash.as_ptr() as usize;let key_address=cached.file_key.as_ptr() as usize;
        let mut old=Some(cached);let mut visited=None;
        w.scan_each(false,|path|Ok(if path==name{old.take()}else{None}),|path,entry,manifest|{
            if path==name{
                assert!(manifest.is_none(),"proven cached hit must not read/hash content");
                assert_eq!(entry.hash.as_ptr() as usize,hash_address,"already-owned digest allocation was cloned");
                assert_eq!(entry.file_key.as_ptr() as usize,key_address,"already-owned native key allocation was cloned");
                visited=Some(entry);
            }Ok(())
        })?;
        assert!(old.is_none());let hit=visited.expect("actual cached leaf visited");assert_eq!(w.take_files_read(),0);
        // Borrowed API still returns an independent owned answer and leaves
        // the caller's Entry intact, preserving existing API semantics.
        let borrowed=w.inspect(name,Some(&hit),false)?;
        assert_eq!(borrowed.hash,hit.hash);assert_eq!(borrowed.file_key,hit.file_key);
        assert_ne!(borrowed.hash.as_ptr(),hit.hash.as_ptr());assert_ne!(borrowed.file_key.as_ptr(),hit.file_key.as_ptr());
        assert_eq!(w.take_files_read(),0);assert_eq!(std::fs::read(root.join(name))?,bytes);Ok(())
    }

    #[test]
    fn concurrent_setters_leave_flag_equal_to_the_serialized_actual_set(){
        let clock=Arc::new(ScanClock::default());
        for _ in 0..32{
            let ready=Arc::new(Barrier::new(3));let c=clock.clone();let b=ready.clone();
            let a=thread::spawn(move||{b.wait();c.set_unproven(marked());});
            let c=clock.clone();let b=ready.clone();
            let z=thread::spawn(move||{b.wait();c.set_unproven(BTreeSet::new());});
            ready.wait();a.join().unwrap();z.join().unwrap();
            let actual=clock.unproven.lock().unwrap().contains("held");
            assert_eq!(clock.has_unproven.load(Acquire),actual);assert_eq!(clock.is_unproven("held"),actual);
        }
    }
}

fn ordinary_directory(p:&Path)->Result<fs::Metadata>{
    let m=fs::symlink_metadata(p)?;
    ensure!(m.is_dir()&&!m.file_type().is_symlink(),"invalid local metadata directory");
    #[cfg(windows)]{
        use std::os::windows::fs::MetadataExt;
        let attrs=m.file_attributes();
        ensure!(attrs&(0x1000|0x40000|0x400000)==0,"local metadata directory must be resident");
        ensure!(attrs&0x400==0||(crate::cloud_native::path_is_work_or_child(p)&&crate::cloud_native::is_local_excluded_path(p)),"local metadata directory must not be a reparse point");
    }
    Ok(m)
}
/// A permissive umask would make new folders writable by the group. Owned files
/// are only removed from a folder nobody else can write to.
fn own_folders()->fs::DirBuilder{
    #[allow(unused_mut)] let mut builder=fs::DirBuilder::new();
    #[cfg(unix)] std::os::unix::fs::DirBuilderExt::mode(&mut builder,0o755);
    builder
}
fn make_directory(p:&Path)->Result<()>{
    match own_folders().create(p){
        Ok(())=>Ok(()),
        Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>Ok(()),
        Err(e)=>Err(e.into()),
    }
}
#[doc(hidden)] pub fn proposed_path(p:&Path)->Result<PathBuf>{
    let absolute=std::path::absolute(p)?;
    let mut ancestor=absolute.as_path();
    let mut suffix=Vec::new();
    loop{
        match fs::symlink_metadata(ancestor){
            Ok(_)=>break,
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{
                suffix.push(ancestor.file_name().context("invalid local metadata path")?.to_owned());
                ancestor=ancestor.parent().context("invalid local metadata parent")?;
            },
            Err(e)=>return Err(e.into()),
        }
    }
    let mut result=ancestor.canonicalize()?;
    for component in suffix.into_iter().rev(){result.push(component);}
    Ok(result)
}
fn internal_marker(state:&Path,allow_create:bool)->Result<()>{
    let marker=state.join(INTERNAL_MARKER);
    match fs::symlink_metadata(&marker){
        Ok(m)=>{
            ensure!(m.is_file()&&!m.file_type().is_symlink()&&m.len()==INTERNAL_MARKER_CONTENT.len() as u64,"invalid internal index owner marker");
            #[cfg(windows)]{
                use std::os::windows::fs::MetadataExt;
                let attrs=m.file_attributes();
                ensure!(attrs&(0x1000|0x40000|0x400000)==0,"invalid internal index owner marker offline");
                ensure!(attrs&0x400==0||(crate::cloud_native::path_is_work_or_child(&marker)&&crate::cloud_native::is_local_excluded_path(&marker)),"invalid internal index owner marker reparse point");
            }
            #[cfg(unix)]
            let bytes={
                use std::os::unix::fs::OpenOptionsExt;
                let mut f=fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC).open(&marker)?;
                ensure!(f.metadata()?.is_file(),"invalid internal index owner marker");
                let mut buf=Vec::with_capacity(INTERNAL_MARKER_CONTENT.len());
                f.take(INTERNAL_MARKER_CONTENT.len() as u64 + 1).read_to_end(&mut buf)?;
                buf
            };
            #[cfg(not(unix))]
            let bytes=fs::read(&marker)?;
            ensure!(bytes==INTERNAL_MARKER_CONTENT,"invalid internal index owner marker");
        },
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{
            ensure!(allow_create&&fs::read_dir(state)?.next().is_none(),"refusing to claim an existing unowned internal index directory");
            let mut opts=fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]{
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC);
            }
            let mut f=opts.open(&marker)?;
            f.write_all(INTERNAL_MARKER_CONTENT)?;
            f.sync_all()?;
            sync_dir(state)?;
        },
        Err(e)=>return Err(e.into()),
    }
    Ok(())
}

/// No instance locks is only a valid first-open state if the metadata still
/// has exactly the shape produced by prepare_state_directory. In particular,
/// never infer a fresh workspace just because both lock files disappeared.
#[cfg(windows)]
#[doc(hidden)] pub fn hold_unstarted_layout(root:&Path,state:&Path)->Result<Vec<File>>{
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT,FILE_SHARE_READ};
    let work=root.join(WORK);
    let internal=state==work.join(INTERNAL_INDEX);
    let mut held=vec![ordinary_directory_lease(root)?,ordinary_directory_lease(state)?];
    ensure!(root.canonicalize()?==root&&state.canonicalize()?==state&&root!=state
        &&!root.starts_with(state)&&(internal||!state.starts_with(root)),
        "unverified workspace or index layout");
    match fs::symlink_metadata(&work){
        Ok(_)=>{
            held.push(ordinary_directory_lease(&work)?);
            for entry in fs::read_dir(&work)?{
                ensure!(internal&&entry?.path()==state,"workspace metadata exists without instance locks");
            }
        }
        Err(e) if !internal&&e.kind()==std::io::ErrorKind::NotFound=>{}
        Err(e)=>return Err(e.into()),
    }
    if internal{
        let marker=state.join(INTERNAL_MARKER);
        let mut file=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&marker)?;
        ordinary_handle_identity(&file,false)?;
        let mut bytes=[0u8;INTERNAL_MARKER_CONTENT.len()];
        ensure!(file.metadata()?.len()==bytes.len() as u64,"invalid internal index owner marker");
        file.read_exact(&mut bytes)?;
        ensure!(bytes.as_slice()==INTERNAL_MARKER_CONTENT,"invalid internal index owner marker");
        held.push(file);
    }
    for entry in fs::read_dir(state)?{
        let entry=entry?;
        ensure!((internal&&entry.file_name()==std::ffi::OsStr::new(INTERNAL_MARKER))||prepared_exclusions(&entry)?,
            "index metadata exists without instance locks");
    }
    Ok(held)
}

/// The user may write the exclusions before the first start. Nothing else may
/// already be in a new index folder.
#[doc(hidden)] pub fn prepared_exclusions(entry:&fs::DirEntry)->Result<bool>{
    if entry.file_name()!="exclusions.txt"{return Ok(false)}
    let m=fs::symlink_metadata(entry.path())?;
    #[cfg(windows)]
    if std::os::windows::fs::MetadataExt::file_attributes(&m)&0x400!=0{return Ok(false)}
    Ok(m.is_file()&&!m.file_type().is_symlink())
}

/// The only supported overlapping index path is the already-reserved
/// root/.cloudsync-work/index. Verify intent, canonical location and ownership
/// before opening state, and keep all existing external indexes untouched.
#[doc(hidden)] pub fn prepare_state_directory(root:&Path,state:&Path,allow_create:bool)->Result<(PathBuf,bool)>{
    let state=std::path::absolute(state)?;
    let work=root.join(WORK);
    let expected=work.join(INTERNAL_INDEX);
    let intended_internal=state.file_name().is_some_and(|n|n.to_string_lossy().eq_ignore_ascii_case(INTERNAL_INDEX))
        &&state.parent().and_then(Path::file_name).is_some_and(|n|n.to_string_lossy().eq_ignore_ascii_case(WORK))
        &&state.parent().and_then(Path::parent).and_then(|p|p.canonicalize().ok()).is_some_and(|p|p==root);
    if intended_internal{
        if allow_create{make_directory(&work)?;}
        ordinary_directory(&work)?;
        ensure!(work.canonicalize()?==work,"internal work path is not canonical");
        if allow_create{make_directory(&expected)?;}
        ordinary_directory(&expected)?;
        ensure!(expected.canonicalize()?==expected,"internal index path is not canonical");
        internal_marker(&expected,allow_create)?;
        #[cfg(windows)]
        if allow_create{
            crate::platform::hide_qualified_internal_directory(&work)?;
            crate::platform::hide_qualified_internal_directory(&expected)?;
        }
        return Ok((expected,true));
    }
    // Reject other overlapping paths before creating anything in the workspace.
    let proposed=proposed_path(&state)?;
    ensure!(!proposed.starts_with(root),"state must be outside workspace or its reserved .cloudsync-work/index");
    if allow_create{own_folders().recursive(true).create(&state)?;}else{ordinary_directory(&state)?;}
    let state=state.canonicalize()?;
    ensure!(!state.starts_with(root),"state must be outside workspace or its reserved .cloudsync-work/index");
    Ok((state,false))
}
/// Direct first-use allows unrelated regular external neighbors without
/// reading or modifying their content. Known control/history names, directory
/// entries and unverified locks stay HOLD. Return a stable metadata inventory
/// for the second check under ordinary workspace exclusivity.
#[doc(hidden)] pub type DirectFreshNeighbors=std::collections::BTreeMap<std::ffi::OsString,(String,u64,std::time::SystemTime)>;
fn direct_reserved_neighbor(name:&std::ffi::OsStr)->bool{
    let Some(name)=name.to_str() else{return true};
    let n=name.to_lowercase();
    n.starts_with(".cloudsync")||n.starts_with("cloudsync")||n.starts_with("direct.")||n.starts_with("direct-")||
    n.starts_with("wps-")||n.starts_with("restic-")||n.starts_with("exclusions.")||n=="exclusions.txt"||n=="owner.json"||
    n.ends_with(".db")||n.ends_with(".sqlite")||n.ends_with(".sqlite3")||n.ends_with("-wal")||n.ends_with("-shm")||
    n.ends_with("-journal")||n.ends_with(".lock")||n.ends_with(".request")
}
#[doc(hidden)] pub fn verify_direct_fresh_state(root:&Path,state:&Path,allow_empty_lock_retry:bool,locked:bool)->Result<DirectFreshNeighbors>{
    verify_direct_fresh_state_inner(root,state,allow_empty_lock_retry,locked,false)
}
/// Only used after the actual fresh family seal is validated by the Direct
/// locked preflight. This is not general permission to skip state evidence.
#[doc(hidden)] pub fn verify_direct_fresh_state_with_family(root:&Path,state:&Path)->Result<DirectFreshNeighbors>{
    verify_direct_fresh_state_inner(root,state,false,true,true)
}
fn verify_direct_fresh_state_inner(root:&Path,state:&Path,allow_empty_lock_retry:bool,locked:bool,fresh_family_authority:bool)->Result<DirectFreshNeighbors>{
    let mut neighbors=DirectFreshNeighbors::new();
    let m=match fs::symlink_metadata(state){Ok(m)=>m,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(neighbors),Err(e)=>return Err(e.into())};
    ensure!(m.is_dir(),"invalid Direct index directory");ordinary_directory(state)?;
    let internal=state.canonicalize()?==root.join(WORK).join(INTERNAL_INDEX);
    let mut saw_marker=false;let mut saw_lock=false;
    for entry in fs::read_dir(state)?{
        let entry=entry?;let name=entry.file_name();
        if internal&&name==std::ffi::OsStr::new(INTERNAL_MARKER){internal_marker(state,false)?;saw_marker=true;continue;}
        if fresh_family_authority&&matches!(name.to_str(),Some("state.db"|".cloudsync-state-v1")){
            // Caller independently binds these exact native authority artifacts
            // before and after this namespace census; no sidecars exempted.
            continue;
        }
        if name==std::ffi::OsStr::new("instance.lock"){
            let m=fs::symlink_metadata(entry.path())?;
            ensure!(m.is_file()&&!m.file_type().is_symlink()&&m.len()==0,"unexpected Direct instance lock; retained");
            #[cfg(windows)] {use std::os::windows::fs::MetadataExt;let attrs=m.file_attributes();ensure!(attrs&(0x1000|0x40000|0x400000)==0,"unexpected Direct instance lock; retained");ensure!(attrs&0x400==0||(internal&&crate::cloud_native::is_local_excluded_path(&entry.path())),"unexpected Direct instance lock; retained");}
            saw_lock=true;continue;
        }
        ensure!(!internal&&!direct_reserved_neighbor(&name),"Direct index missing from nonempty historical state; original retained");
        let path=entry.path();let m=fs::symlink_metadata(&path)?;
        ensure!(m.is_file()&&!m.file_type().is_symlink(),"Direct external index has an unverified neighbor; retained");
        #[cfg(windows)] {use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"Direct external index has a reparse neighbor; retained");}
        let id=file_key(&path,&m);ensure!(!id.is_empty(),"cannot determine Direct external neighbor identity");
        neighbors.insert(name,(id,m.len(),m.modified()?));
    }
    if locked{
        ensure!(saw_lock&&(!internal||saw_marker),"fresh Direct state changed during locked verification; retained");
    }else if saw_lock{
        ensure!(allow_empty_lock_retry&&internal&&saw_marker,"Direct index missing from ambiguous historical lock state; retained");
    }
    Ok(neighbors)
}
impl Workspace {
    pub fn open(root: &Path, state: &Path) -> Result<Self> {
        Self::open_mode(root, state, false)
    }
    /// Explicit fresh family enrollment only. Registry has already checked
    /// prior owner absence and created the exact unstarted index layout.
    /// Acquire new lock names, never adopt an old instance's lock files.
    #[doc(hidden)] pub fn open_fresh_family_workspace(root:&Path,state:&Path)->Result<Self>{
        let root=root.canonicalize()?;
        let (state,internal)=prepare_state_directory(&root,state,false)?;
        let root_id=file_key(&root,&ordinary_directory(&root)?);
        let state_id=file_key(&state,&ordinary_directory(&state)?);
        ensure!(!root_id.is_empty()&&!state_id.is_empty(),"fresh family owner identities unavailable");
        #[cfg(windows)]
        let _layout=hold_unstarted_layout(&root,&state)?;
        #[cfg(not(windows))]
        {
            let work=root.join(WORK);
            match fs::symlink_metadata(&work){
                Ok(_)=>{ordinary_directory(&work)?;for e in fs::read_dir(&work)?{ensure!(internal&&e?.path()==state,"foreign unstarted work metadata");}},
                Err(e) if !internal&&e.kind()==std::io::ErrorKind::NotFound=>{},
                Err(e)=>return Err(e.into()),
            }
            for e in fs::read_dir(&state)?{let e=e?;ensure!((internal&&e.file_name()==std::ffi::OsStr::new(INTERNAL_MARKER))||prepared_exclusions(&e)?,"foreign unstarted index metadata");}
        }
        let w=Self::open_mode_impl(&root,&state,false,true)?;
        ensure!(file_key(&w.root,&ordinary_directory(&w.root)?)==root_id
            &&file_key(&w.state,&ordinary_directory(&w.state)?)==state_id,
            "fresh family owner changed during acquisition");
        w.require_exclusive_owner()?;
        Ok(w)
    }
    // New explicit processor draft only: share the ordinary Workspace lock
    // names/order, but do not adopt pre-existing directories or lock files.
    // On failure retain any created owner markers; no retry or migration.
    #[cfg(windows)]
    #[doc(hidden)] pub fn open_fresh_processor_draft(root:&Path,state:&Path)->Result<Self>{
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_OPEN_NO_RECALL,FILE_SHARE_READ,FILE_SHARE_WRITE};
        ensure!(root.canonicalize()?==root&&state.canonicalize()?==state&&root!=state
            &&!root.starts_with(state)&&!state.starts_with(root),"processor draft requires separate canonical paths");
        let root_lease=ordinary_directory_lease(root)?;
        let state_lease=ordinary_directory_lease(state)?;
        crate::managed_local_security::private_dir(state)?;
        ensure!(fs::read_dir(state)?.next().is_none(),"processor draft state no longer empty");
        let work=root.join(WORK);
        fs::create_dir(&work).context("processor draft work directory occupied; retained")?;
        let work_lease=ordinary_directory_lease(&work)?;
        let new_lock=|path:&Path|->Result<ExclusiveLock>{
            let f=fs::OpenOptions::new().read(true).write(true).create_new(true)
                .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(path)?;
            ensure!(ordinary_handle_identity(&f,false)?==crate::managed_local_security::identity(path,false)?
                &&f.metadata()?.len()==0,"processor draft lock identity changed");
            ExclusiveLock::try_new(f).context("processor draft workspace already in use")
        };
        let locks=(new_lock(&work.join("instance.lock"))?,new_lock(&state.join("instance.lock"))?);
        let identity=file_key(root,&ordinary_directory(root)?);
        let work_identity=file_key(&work,&ordinary_directory(&work)?);
        ensure!(ordinary_handle_identity(&root_lease,true)?==crate::managed_local_security::identity(root,true)?
            &&ordinary_handle_identity(&state_lease,true)?==crate::managed_local_security::identity(state,true)?
            &&ordinary_handle_identity(&work_lease,true)?==crate::managed_local_security::identity(&work,true)?
            &&!identity.is_empty()&&!work_identity.is_empty(),"processor draft workspace changed");
        let workspace=Self{root:root.to_owned(),state:state.to_owned(),work,identity,work_identity,
            internal_state_identity:None,_locks:Some(std::sync::Arc::new(locks)),clock:Default::default()};
        workspace.decorate_index_folder();
        Ok(workspace)
    }
    #[cfg(windows)]
    #[doc(hidden)] pub fn processor_draft_lock_names(&self)->Result<(File,File)>{
        self.verify()?;
        let locks=self._locks.as_ref().context("processor draft exclusive locks absent")?;
        let a=wps_session_lock_name_lease(&self.work.join("instance.lock"),&locks.0)?;
        let b=wps_session_lock_name_lease(&self.state.join("instance.lock"),&locks.1)?;
        ensure!(a.metadata()?.len()==0&&b.metadata()?.len()==0,"processor draft lock extent changed");
        Ok((a,b))
    }
    /// Open a second, read-mostly view over a workspace whose exclusive locks
    /// are owned by another process.
    ///
    /// The Windows desktop WPS mode runs a loopback-only cloud-media HTTP
    /// server next to the `wps` sync agent. The agent owns `instance.lock`;
    /// the server only reads the index, the WPS baseline and serves
    /// authenticated GET endpoints. It must not perform workspace-owned
    /// destructive transitions (detach, recovery, local edits) in this mode.
    pub fn open_shared(root: &Path, state: &Path) -> Result<Self> {
        Self::open_mode(root, state, true)
    }
    fn open_mode(root: &Path, state: &Path, shared: bool) -> Result<Self> {
        Self::open_mode_impl(root,state,shared,false)
    }
    fn open_mode_impl(root:&Path,state:&Path,shared:bool,fresh_family:bool)->Result<Self> {
        ensure!(!fresh_family||!shared,"fresh owner must be exclusive");
        #[cfg(windows)]
        crate::managed_local_security::own_created_objects()?;
        let root=root.canonicalize().context("open workspace")?;
        ensure!(root.is_dir(),"workspace must be a directory");
        let (state,internal)=prepare_state_directory(&root,state,!shared)?;
        let work=root.join(WORK);
        if !shared{make_directory(&work)?;}
        let m=ordinary_directory(&work)?;
        let internal_state_identity=if internal{
            let m=ordinary_directory(&state)?;
            let id=file_key(&state,&m);
            ensure!(!id.is_empty(),"cannot determine internal index identity");
            Some(id)
        }else{None};
        let identity=file_key(&root,&fs::metadata(&root)?);
        let work_identity=file_key(&work,&m);
        #[cfg(any(unix,windows))]
        ensure!(!identity.is_empty()&&!work_identity.is_empty(),"cannot determine workspace identity");
        fn lock(p:&Path,fresh:bool)->Result<ExclusiveLock>{
            if let Ok(m)=fs::symlink_metadata(p){ensure!(!fresh&&m.is_file()&&!m.file_type().is_symlink(),"invalid/family-existing workspace lock");}
            let mut opts=fs::OpenOptions::new();
            opts.create(!fresh).create_new(fresh).truncate(false).read(true).write(true);
            #[cfg(unix)]{
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC);
            }
            let f=opts.open(p)?;
            ExclusiveLock::try_new(f).with_context(||format!("workspace or index already in use: {}",p.display()))
        }
        let locks=if shared{None}else{Some(std::sync::Arc::new((lock(&work.join("instance.lock"),fresh_family)?,lock(&state.join("instance.lock"),fresh_family)?)))};
        if fresh_family{
            for e in fs::read_dir(&work)?{
                let e=e?;ensure!(e.file_name()==std::ffi::OsStr::new("instance.lock")||(internal&&e.path()==state),"foreign metadata appeared during family creation");
            }
            for e in fs::read_dir(&state)?{
                let e=e?;ensure!(e.file_name()==std::ffi::OsStr::new("instance.lock")||(internal&&e.file_name()==std::ffi::OsStr::new(INTERNAL_MARKER))||prepared_exclusions(&e)?,"foreign index metadata appeared during family creation");
            }
        }
        // Somebody may share an existing folder on purpose, so it stays as it is.
        #[cfg(unix)] if !shared{for dir in [&work,&state]{
            use std::os::unix::fs::MetadataExt;
            if fs::symlink_metadata(dir)?.mode()&0o022!=0{
                eprintln!("{}: others can write to this folder, so CloudSync leaves its finished temporary files there; to change that: chmod go-w",dir.display());
            }
        }}
        let workspace=Self{root,state,work,identity,work_identity,internal_state_identity,_locks:locks,clock:Default::default()};
        #[cfg(windows)]
        if !shared{workspace.decorate_index_folder();}
        Ok(workspace)
    }
    #[cfg(windows)]
    #[doc(hidden)] pub fn open_existing_wps_seed_only(root:&Path,state:&Path)->Result<(Self,WpsSessionCacheOwner)>{
        // Refuse unsafe paths before the normal Workspace opener can create
        // lock/work objects. Hold ordinary name leases until its exclusive
        // Workspace qualification has retained its own exact witnesses.
        let work=root.join(WORK);
        let mut preflight=Vec::new();
        let work_exists=match fs::symlink_metadata(&work){
            Ok(_)=>true,
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>false,
            Err(e)=>return Err(e.into()),
        };
        let mut paths=vec![root,state];
        if work_exists{paths.push(work.as_path());}
        for path in paths{
            ensure!(path.is_absolute(),"saved-seed test requires absolute existing workspace paths");
            let ancestors=path.ancestors().filter(|p|p.is_absolute()).collect::<Vec<_>>();
            ensure!(!ancestors.is_empty()&&ancestors.len()<=64,"saved-seed test ancestor bound");
            for ancestor in ancestors.into_iter().rev(){preflight.push(ordinary_directory_lease(ancestor)?);}
            crate::managed_local_security::local_ntfs(path)?;
        }
        crate::managed_local_security::private_dir(state)?;
        ensure!(!crate::cloud_native::owned_root(&root.canonicalize()?)?,"saved-seed test cannot use a Cloud Filter root");
        // Existing lock leaves must be ordinary and retained before attempting
        // the normal exclusive opener; absent ones are created only under
        // the already retained dedicated ordinary root/state.
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT,FILE_READ_DATA,FILE_READ_ATTRIBUTES,FILE_SHARE_READ,FILE_SHARE_WRITE};
        for path in [work.join("instance.lock"),state.join("instance.lock")]{
            match fs::symlink_metadata(&path){
                Ok(_)=>{
                    let f=fs::OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES|FILE_READ_DATA).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
                        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path)?;
                    let _=ordinary_handle_identity(&f,false)?;
                    preflight.push(f);
                }
                Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{}
                Err(e)=>return Err(e.into()),
            }
        }
        let workspace=Self::open(root,state)?;
        let owner=workspace.qualify_wps_session_cache_owner()?;
        drop(preflight);
        Ok((workspace,owner))
    }
    #[cfg(windows)]
    #[doc(hidden)] pub fn qualify_wps_session_cache_owner(&self)->Result<WpsSessionCacheOwner>{
        self.verify()?;
        let locks=self._locks.as_ref().context("shared workspace cannot own a WPS session cache")?;
        let root=self.root.clone();let work=self.work.clone();let state=self.state.clone();
        // No state creation, ACL changes, or pathname traversal across a
        // reparse component. The existing owner must already be private NTFS.
        for path in [&root,&work,&state]{crate::managed_local_security::local_ntfs(path)?;}
        let mut leases=Vec::new();let mut leaf_ids=Vec::new();
        for path in [&root,&work,&state] {
            ensure!(path.is_absolute(),"WPS session state path is not absolute");
            let ancestors=path.ancestors().filter(|p|p.is_absolute()).collect::<Vec<_>>();
            ensure!(!ancestors.is_empty()&&ancestors.len()<=64,"WPS session state ancestor bound");
            for ancestor in ancestors.into_iter().rev(){
                let lease=ordinary_directory_lease(ancestor)?;
                if ancestor==path{leaf_ids.push(ordinary_handle_identity(&lease,true)?);}
                leases.push(lease);
            }
        }
        ensure!(leaf_ids.len()==3,"WPS session leaf identity unavailable");
        ensure!(root.canonicalize()?==root&&work.canonicalize()?==work&&state.canonicalize()?==state,
            "WPS session owner canonical identity changed");
        crate::managed_local_security::private_dir(&state)?;
        let root_id=leaf_ids[0].clone();let work_id=leaf_ids[1].clone();let state_id=leaf_ids[2].clone();
        // Both original exclusive lock names must still identify the held
        // objects. Retain no-delete name handles without obtaining a new
        // lock or trusting another workspace's replacement lock.
        let work_lock=wps_session_lock_name_lease(&work.join("instance.lock"),&locks.0)?;
        let state_lock=wps_session_lock_name_lease(&state.join("instance.lock"),&locks.1)?;
        let owner=WpsSessionCacheOwner{workspace:self.clone(),root_id,work_id,state_id,leases,work_lock,state_lock};
        owner.verify()?;Ok(owner)
    }
    #[doc(hidden)] pub fn root_identity(&self)->&str{&self.identity}
    #[cfg(windows)]
    fn decorate_index_folder(&self){
        // Cosmetic only, strictly after both existing owner locks and
        // physical Workspace identities. Never turn a failed decoration
        // into a provider/synchronization failure or a new owner claim.
        let _=self.require_exclusive_owner().and_then(|_|
            workspace_shell_decoration::decorate_claimed_work(&self.root,&self.work,&self.work_identity));
    }
    #[doc(hidden)] pub fn is_shared_observation(&self)->bool{self._locks.is_none()}
    #[doc(hidden)] pub fn require_exclusive_owner(&self)->Result<()>{
        ensure!(self._locks.is_some(),"exclusive workspace owner required; shared reader cannot recover");
        self.verify()
    }
    #[cfg(test)]
    pub(crate) fn copy_lock_descriptors(&self)->Vec<File>{
        let locks=self._locks.as_ref().expect("exclusive workspace");
        [&locks.0,&locks.1].map(|f|f.try_clone().expect("copy lock descriptor")).into()
    }
    pub fn verify(&self)->Result<()> {
        let m=fs::metadata(&self.root)?;
        ensure!(m.is_dir() && file_key(&self.root,&m)==self.identity,"workspace unavailable or replaced");
        let work=ordinary_directory(&self.work)?;
        ensure!(file_key(&self.work,&work)==self.work_identity,"workspace staging directory replaced");
        if let Some(identity)=&self.internal_state_identity{
            let state=ordinary_directory(&self.state)?;
            ensure!(file_key(&self.state,&state)==*identity,"internal index directory replaced");
        }
        Ok(())
    }
    pub fn path(&self, name: &str) -> Result<PathBuf> {
        self.checked_path(name,true,false)?.context("parent is not a directory")
    }
    fn checked_path(&self,name:&str,verify:bool,inspect:bool)->Result<Option<PathBuf>>{
        ensure!(valid_path(name),"invalid path");
        if verify{self.verify()?;}
        let mut p=self.root.clone();
        let mut it=name.split('/').peekable();
        while let Some(part)=it.next(){
            p.push(part);
            match fs::symlink_metadata(&p){
                Ok(m)=>{
                    if m.file_type().is_symlink() {
                        ensure!(inspect && it.peek().is_none(), "symbolic link in workspace path");
                        return Ok(Some(p));
                    }
                    let approved_junc = it.peek().is_some() && crate::links::is_approved_junction(&p, &self.root);
                    if it.peek().is_some()&&!m.is_dir()&&!approved_junc{if inspect{return Ok(None);}ensure!(false,"parent is not a directory");}
                    else if it.peek().is_none(){ensure!(m.is_dir()||m.is_file()||crate::cloud_native::is_placeholder(&p)||crate::links::is_approved_junction(&p,&self.root),"unsupported file type");}
                }
                Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
                Err(e)=>return Err(e.into()),
            }
        }
        Ok(Some(p))
    }
    /// The listed name and entry if `name` is a symbolic link. Links are
    /// synchronized as `.strm` text and their targets are never read.
    pub(crate) fn link_entry(&self,name:&str)->Result<Option<(String,Entry)>>{
        // Validate the parents before touching even symlink metadata. A missing
        // entry may be normal; access/sharing errors are not absence.
        let Some(p)=self.checked_path(name,false,true)? else{return Ok(None);};
        let meta=match fs::symlink_metadata(&p){
            Ok(meta)=>meta,
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),
            Err(e)=>return Err(e.into()),
        };
        if !meta.file_type().is_symlink()||crate::links::is_approved_junction(&p,&self.root){return Ok(None);}
        let (listed,_,entry)=crate::links::inspect_symlink_as_strm(&p,name,&self.root)?.context("workspace link changed during inspection")?;
        Ok(Some((listed,entry)))
    }
    /// Call before a scan that may keep known digests. `last_scan` is the value of
    /// `finished_scan` that was last stored with an index, `None` if there is none.
    /// A file whose time is not older than that is read again. An index from before
    /// this value existed is trusted once more: nothing tells when it was written.
    /// A program that does not know the value leaves an older one behind, which
    /// only means that more files are read again.
    pub fn begin_scan(&self,last_scan:Option<u64>){
        use std::sync::atomic::Ordering::Relaxed;
        let now=self.disk_time();
        *self.clock.started.lock().unwrap_or_else(|e|e.into_inner())=Some((std::time::Instant::now(),now));
        // A clock that was set back must not prove what is written from now on.
        self.clock.last_scan.store(last_scan.unwrap_or(u64::MAX).min(now),std::sync::atomic::Ordering::Release);
        self.clock.store.store(last_scan.is_none(),Relaxed);
    }
    /// What to store in the same transaction as the result of the scan. `None` if
    /// it proved nothing new. Call `scan_stored` once it is stored.
    pub fn finished_scan(&self)->Option<u64>{
        if !self.clock.store.load(std::sync::atomic::Ordering::Relaxed){return None;}
        self.clock.started.lock().unwrap_or_else(|e|e.into_inner()).map(|(_,now)|now)
    }
    pub fn scan_stored(&self,started:u64){self.clock.last_scan.store(started,std::sync::atomic::Ordering::Release);}
    /// Files the last complete scan did not see. Their digests are older than it.
    pub fn set_unproven(&self,names:std::collections::BTreeSet<String>){self.clock.set_unproven(names);}
    fn proven(&self,name:&str,modified:u64)->bool{
        use std::sync::atomic::Ordering::Relaxed;
        // Snapshot the proven clock before consulting the current unproven
        // set. The owner publishes that set before advancing the scan clock;
        // an Acquire of the newer clock cannot miss its published unknowns.
        let last_scan=self.clock.last_scan.load(std::sync::atomic::Ordering::Acquire);
        let listed=self.clock.is_unproven(name);
        if !listed&&modified.saturating_add(TIME_STEP)<=last_scan{return true;}
        // An edit leaves the current time. A wrong date in the far future is no
        // edit, and must not have a large file read in every scan.
        let started=*self.clock.started.lock().unwrap_or_else(|e|e.into_inner());
        if !listed&&started.is_some_and(|(at,now)|modified>now.saturating_add(at.elapsed().as_nanos() as u64).saturating_add(TIME_STEP)){return true;}
        self.clock.store.store(true,Relaxed);
        false
    }
    /// The time a file gets that is written now. A server can have another clock
    /// than this computer, which is only asked if nothing can be written here.
    /// The file has no name or is removed by the system with its handle, so that
    /// a stopped process leaves nothing among the files of the workspace.
    fn disk_time(&self)->u64{
        #[cfg(any(test,feature="test-fixtures"))]{
            let fixed=self.clock.fixed.load(std::sync::atomic::Ordering::Relaxed);
            if fixed!=0{return fixed;}
        }
        tempfile::tempfile_in(&self.work).and_then(|f|f.metadata()).map(|m|mtime(&m))
            .unwrap_or_else(|_|std::time::SystemTime::now().duration_since(UNIX_EPOCH).map_or(0,|d|d.as_nanos() as u64))
    }
    /// The next scans start at this time of the file system.
    #[cfg(any(test,feature="test-fixtures"))]
    #[doc(hidden)] pub fn set_disk_time(&self,nanoseconds:u64){self.clock.fixed.store(nanoseconds,std::sync::atomic::Ordering::Relaxed);}
    /// How many files were read for their digest since the last call.
    #[cfg(any(test,feature="test-fixtures"))]
    #[doc(hidden)] pub fn take_files_read(&self)->u64{self.clock.read.swap(0,std::sync::atomic::Ordering::Relaxed)}
    pub fn inspect(&self,name:&str,old:Option<&Entry>,force:bool)->Result<Entry>{
        Ok(self.inspect_content(name,old,force,false,true)?.0)
    }
    /// Reads the file only if its time, size or identity changed. For a place whose
    /// mistake the next scan corrects, such as a notification or a file that was
    /// just written. Never decide with it whether a file may be replaced.
    pub fn inspect_by_time(&self,name:&str,old:&Entry)->Result<Entry>{
        Ok(self.inspect_known(name,Some(old),false,false,true,true)?.0)
    }
    pub fn inspect_content(&self,name:&str,old:Option<&Entry>,force:bool,catalog:bool,verify_root:bool)->Result<(Entry,Option<Manifest>)>{
        self.inspect_known(name,old,force,catalog,verify_root,false)
    }
    fn inspect_known<K:KnownScanEntry>(&self,name:&str,old:Option<K>,force:bool,catalog:bool,verify_root:bool,trust_time:bool)->Result<(Entry,Option<Manifest>)>{
        let Some(p)=self.checked_path(name,verify_root,true)? else{return Ok((Entry::default(),None));};
        let m=match fs::symlink_metadata(&p){Ok(m)=>m,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{if let Some((_,_,entry))=crate::links::read_symlink_strm_for_rel(&self.root,name)?{let mf=catalog.then(||Manifest::for_link(&entry));return Ok((entry,mf));}return Ok((Entry::default(),None));},Err(e)=>return Err(e.into())};
        if m.file_type().is_symlink() {
            // Never open the link target as an upload source; preserve the
            // projected logical name and catalog the actual .strm text.
            let (listed,entry)=self.link_entry(name)?.context("workspace link changed during inspection")?;
            ensure!(listed==name,"inspect symbolic link by its projected name");
            let mf=catalog.then(||Manifest::for_link(&entry));
            return Ok((entry,mf));
        }
        if m.is_dir(){return Ok((Entry{file_key:file_key(&p,&m),..Entry::directory()},None));}
        #[cfg(windows)]
        let(key,cloud)=crate::platform::native_file_identity_and_cloud(&p);
        #[cfg(not(windows))]
        let(key,cloud)=(file_key(&p,&m),crate::cloud_native::is_placeholder(&p));
        if cloud{if let Some(mut e)=crate::cloud_native::placeholder_at(&p,name)?{e.file_key=key;return Ok((e,None));}}
        let modified=mtime(&m);
        // A clean on-demand placeholder was returned above. For a resident
        // in-sync placeholder (transformed/non-range synced file), reuse the
        // cached BLAKE3 entry only when `!force`, metadata matches, and the
        // kernel reports IN_SYNC with the exact matching resident hash. Dirty
        // placeholders always fall through to hash the real bytes on disk.
        if !force {
            if let Some(known)=old {
                let e=known.as_entry();
                // Windows itself reports a change to a synchronized placeholder.
                if e.kind=="file"&&e.modified==modified&&e.size==m.len()&&e.file_key==key&&(cloud||trust_time||self.proven(name,modified)){
                    if !cloud || crate::cloud_native::resident_placeholder_clean_hash(&p,m.len()).ok().flatten().as_deref()==Some(e.hash.as_str()){
                        return Ok((known.into_entry(),None));
                    }
                }
            }
        }
        // The normal scanner and every provider hash actual bytes through
        // the same shared-readable version fence as uploads. No extra file
        // snapshot, no PID enumeration, and no re-reading the content merely
        // to validate identity. A partial/foreign cloud placeholder is not
        // an ordinary local file; scanning must not silently recall it.
        use crate::upload_source::{StableUploadSource,UploadSourceError};
        // The leaf was present in the initial observation. A subsequent
        // NotFound at any source-fence step is an observed race, not absence.
        let changed_if_missing=|e:UploadSourceError|match e{
            UploadSourceError::Io(io) if io.kind()==std::io::ErrorKind::NotFound=>UploadSourceError::Changed,
            other=>other,
        };
        let source=if cloud {
            StableUploadSource::open_qualified_resident_placeholder(&p,&self.root).map_err(changed_if_missing)?
        }else{
            match StableUploadSource::open(&p){
                Err(UploadSourceError::Linked) if crate::links::is_approved_hardlink(&p,&self.root)=>
                    StableUploadSource::open_approved_hardlink(&p,&self.root).map_err(changed_if_missing)?,
                Err(UploadSourceError::Io(e)) if e.kind()==std::io::ErrorKind::NotFound=>
                    return Err(UploadSourceError::Changed.into()),
                other=>other?,
            }
        };
        if source.len()!=m.len()||source.modified_ns()!=modified||source.legacy_file_key()!=key {
            return Err(UploadSourceError::Changed.into());
        }
        let file=source.open_reader().map_err(changed_if_missing)?;
        #[cfg(any(test,feature="test-fixtures"))] self.clock.read.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
        let mut input=cloudsync_transfer_io::file::input(&file)?;
        let (n,hash,content)=if catalog{
            let mf=manifest(&mut input)?;
            (mf.size,mf.hash.clone(),Some(mf))
        }else{
            let mut h=blake3::Hasher::new();
            let n=std::io::copy(&mut input,&mut h)?;
            (n,h.finalize().to_hex().to_string(),None)
        };
        drop(input);
        drop(file);
        source.verify_unchanged().map_err(changed_if_missing)?;
        if n!=source.len(){return Err(UploadSourceError::Changed.into());}
        Ok((Entry{kind:"file".into(),hash,size:n,modified,file_key:key,..Entry::default()},content))
    }
    pub fn scan(&self,old:&Entries,force:bool)->Result<Entries>{self.scan_content(old,force,false,&mut |_|Ok(()))}
    pub fn scan_each(&self,force:bool,lookup:impl FnMut(&str)->Result<Option<Entry>>,visit:impl FnMut(String,Entry,Option<Manifest>)->Result<()>)->Result<()>{
        self.scan_each_filtered(force,lookup,visit,|_|true)
    }
    pub fn scan_each_filtered(&self,force:bool,lookup:impl FnMut(&str)->Result<Option<Entry>>,visit:impl FnMut(String,Entry,Option<Manifest>)->Result<()>,include:impl Fn(&str)->bool)->Result<()>{
        self.scan_each_filtered_typed(force,lookup,visit,|path,_|include(path))
    }
    pub fn scan_each_filtered_typed(&self,force:bool,lookup:impl FnMut(&str)->Result<Option<Entry>>,visit:impl FnMut(String,Entry,Option<Manifest>)->Result<()>,include:impl Fn(&str,bool)->bool)->Result<()>{
        self.scan_each_filtered_guarded(force,lookup,visit,include,|_,_|Ok(false),|_,_,error|Err(error))
    }
    /// Observe independent paths while returning an explicit hold for a
    /// known, transient file-local fault. No path absent from the callback
    /// can be considered missing without consulting the returned hold map.
    pub fn scan_each_filtered_deferred(&self,force:bool,lookup:impl FnMut(&str)->Result<Option<Entry>>,visit:impl FnMut(String,Entry,Option<Manifest>)->Result<()>,include:impl Fn(&str,bool)->bool)
        ->Result<BTreeMap<String,crate::upload_source::UploadSourceError>>{
        self.scan_each_filtered_deferred_with_owned(force,lookup,visit,include,|_,_|Ok(false))
    }
    /// A caller-supplied exact transaction-ownership proof is evaluated
    /// at each actually encountered leaf. Path spelling alone grants no
    /// exclusion. Unknown provenance remains an error, never absence.
    #[doc(hidden)] pub fn scan_each_filtered_deferred_with_owned(&self,force:bool,
        lookup:impl FnMut(&str)->Result<Option<Entry>>,visit:impl FnMut(String,Entry,Option<Manifest>)->Result<()>,
        include:impl Fn(&str,bool)->bool,owned:impl FnMut(&str,&Path)->Result<bool>)
        ->Result<BTreeMap<String,crate::upload_source::UploadSourceError>>{
        let mut deferred=BTreeMap::new();
        self.scan_each_filtered_guarded(force,lookup,visit,include,owned,|name,path,error|{
            let Some(reason)=crate::upload_source::scan_deferred(path,error.as_ref())else{return Err(error)};
            deferred.insert(name,reason);Ok(())
        })?;
        Ok(deferred)
    }
    fn scan_each_filtered_guarded(&self,force:bool,mut lookup:impl FnMut(&str)->Result<Option<Entry>>,mut visit:impl FnMut(String,Entry,Option<Manifest>)->Result<()>,include:impl Fn(&str,bool)->bool,
        mut owned:impl FnMut(&str,&Path)->Result<bool>,mut defer:impl FnMut(String,&Path,anyhow::Error)->Result<()>)->Result<()>{
        self.verify()?;
        let mut stack = vec![self.root.clone()];
        let mut seen_dirs = std::collections::HashSet::new();
        let changed=||anyhow::Error::from(crate::upload_source::UploadSourceError::Changed);
        let nested_error=|error:std::io::Error|if error.kind()==std::io::ErrorKind::NotFound{changed()}else{error.into()};
        while let Some(dir) = stack.pop() {
            let items=match fs::read_dir(&dir){
                Ok(items)=>items,
                Err(error) if dir!=self.root=>{
                    let name=dir.strip_prefix(&self.root)?.to_str().context("non-UTF8 path")?.replace('\\',"/");
                    defer(name,&dir,nested_error(error))?;continue;
                }
                Err(error)=>return Err(error.into()),
            };
            for item in items {
                let item=match item{
                    Ok(item)=>item,
                    Err(error) if dir!=self.root=>{
                        let name=dir.strip_prefix(&self.root)?.to_str().context("non-UTF8 path")?.replace('\\',"/");
                        defer(name,&dir,nested_error(error))?;break;
                    }
                    Err(error)=>return Err(error.into()),
                };
                let full = item.path();
                let fname = item.file_name();
                if dir == self.root && fname.to_string_lossy().eq_ignore_ascii_case(WORK) {
                    continue;
                }
                let name = full.strip_prefix(&self.root)?.to_str().context("non-UTF8 path")?.replace('\\', "/");
                ensure!(valid_path(&name), "unsupported path: {name}");
                if owned(&name,&full)?{
                    ensure!(lookup(&name)?.is_none_or(|entry|!entry.exists()),"owned transaction leaf was previously indexed; retain");
                    continue;
                }
                #[cfg(windows)]
                if crate::native_replacement::is_target_parent_candidate_name(&full)&&!self.is_shared_observation(){
                    if native_client_replacement::observe_owned_candidate(self,&full)?{
                        ensure!(lookup(&name)?.is_none_or(|entry|!entry.exists()),"owned client replacement leaf was previously indexed; retain");
                        continue;
                    }
                }
                let md=match fs::symlink_metadata(&full){
                    Ok(md)=>md,
                    Err(error)=>{
                        if include(&name,false)||include(&name,true) {
                            defer(name,&full,nested_error(error))?;
                        }
                        continue;
                    }
                };
                // Project local symbolic links as relative .strm or native absolute .strma entries.
                if md.file_type().is_symlink() {
                    let projected=match crate::links::inspect_symlink_as_strm(&full,&name,&self.root){
                        Ok(projected)=>projected,
                        Err(error)=>{
                            // Both logical projections can represent this
                            // physical link; an unreadable one is not absence.
                            defer(name,&full,error)?;
                            continue;
                        }
                    };
                    if let Some((strm_rel, _bytes, strm_entry)) = projected {
                        if include(&strm_rel, false) {
                            let mf = Manifest::for_link(&strm_entry);
                            visit(strm_rel, strm_entry, Some(mf))?;
                        }
                        continue;
                    }
                }
                let approved_junc = crate::links::is_approved_junction(&full, &self.root);
                let is_dir = approved_junc || md.is_dir();
                if !include(&name, is_dir) {
                    continue;
                }
                if is_dir {
                    let key = if approved_junc {
                        let tmd=match fs::metadata(&full){
                            Ok(md)=>md,
                            Err(error)=>{defer(name,&full,nested_error(error))?;continue;}
                        };
                        file_key(&full, &tmd)
                    } else {
                        file_key(&full, &md)
                    };
                    if !key.is_empty() && !seen_dirs.insert(key.clone()) {
                        continue;
                    }
                    visit(name, Entry { file_key: key, ..Entry::directory() }, None)?;
                    stack.push(full);
                    continue;
                }
                let old = if force { None } else { lookup(&name)? };
                match self.inspect_known(&name,old,force,true,false,false){
                    Ok((e,m)) if e.exists()=>visit(name,e,m)?,
                    Ok(_)=>defer(name,&full,changed())?,
                    Err(error)=>defer(name,&full,error)?,
                }
            }
        }
        self.verify()
    }
    pub fn scan_content(&self,old:&Entries,force:bool,catalog:bool,record:&mut impl FnMut(Manifest)->Result<()>)->Result<Entries>{
        self.verify()?;
        let mut out=Entries::new();
        let mut folded=std::collections::HashSet::new();
        for d in WalkDir::new(&self.root).min_depth(1).into_iter().filter_entry(|d| !d.file_name().to_string_lossy().eq_ignore_ascii_case(WORK)){
            let d=d?;
            let name=d.path().strip_prefix(&self.root)?.to_str().context("non-UTF8 path")?.replace('\\',"/");
            ensure!(valid_path(&name),"unsupported path: {name}");
            let (name,e,m)=match self.link_entry(&name)?{
                Some((listed,entry))=>{let mf=catalog.then(||Manifest::for_link(&entry));(listed,entry,mf)},
                None=>{let (e,m)=self.inspect_content(&name,old.get(&name),force,catalog,false)?;(name,e,m)}
            };
            ensure!(folded.insert(name.to_lowercase()),"case collision: {name}");
            if let Some(m)=m{record(m)?;}
            ensure!(e.exists(),"entry changed during scan");
            out.insert(name,e);
        }
        self.verify()?;
        Ok(out)
    }
}
fn mtime(m:&fs::Metadata)->u64 {m.modified().ok().and_then(|x|x.duration_since(UNIX_EPOCH).ok()).map(|x|x.as_nanos().min(u64::MAX as u128) as u64).unwrap_or_default()}
#[cfg(unix)]
#[doc(hidden)] pub fn file_key(_: &Path,m:&fs::Metadata)->String{use std::os::unix::fs::MetadataExt;format!("{}:{}",m.dev(),m.ino())}
#[cfg(windows)]
#[doc(hidden)] pub fn file_key(p:&Path,_:&fs::Metadata)->String{crate::platform::native_file_identity(p).unwrap_or_default()}
#[cfg(not(any(unix,windows)))]
pub(crate) fn file_key(_: &Path,_:&fs::Metadata)->String{String::new()}

#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
pub struct Chunk {pub offset:u64,pub len:u32,pub hash:String}
#[derive(Debug,Clone,Default,Serialize,Deserialize,PartialEq,Eq)]
pub struct Manifest {pub size:u64,pub hash:String,pub chunks:Vec<Chunk>}
impl Manifest {
    // Projected text fits in one chunk. Reuse its verified content digest.
    #[doc(hidden)] pub fn for_link(e:&Entry)->Self{
        const { assert!(crate::links::MAX_STRM_BYTES < MIN_CHUNK as u64); }
        Self{size:e.size,hash:e.hash.clone(),chunks:vec![Chunk{offset:0,len:e.size as u32,hash:e.hash.clone()}]}
    }
    pub fn valid(&self)->bool{
        let mut at=0u64;
        for c in &self.chunks{
            if c.offset!=at||c.len==0||c.len as usize>MAX_CHUNK||!valid_hash(&c.hash){return false}
            match at.checked_add(c.len as u64){Some(n)=>at=n,None=>return false}
        }
        at==self.size&&valid_hash(&self.hash)
    }
    pub fn entry(&self)->Entry{Entry{kind:"file".into(),size:self.size,hash:self.hash.clone(),..Entry::default()}}
}
const fn gear(b:u8)->u64{let mut x=(b as u64).wrapping_add(0x9e3779b97f4a7c15);x=(x^(x>>30)).wrapping_mul(0xbf58476d1ce4e5b9);x=(x^(x>>27)).wrapping_mul(0x94d049bb133111eb);x^(x>>31)}
const GEAR:[u64;256]={let mut t=[0;256];let mut i=0;while i<256{t[i]=gear(i as u8);i+=1;}t};
// The gear recurrence forgets all preceding bytes after 64 shifts.
// Candidate boundaries in separate regions can therefore be evaluated in
// parallel without changing the existing on-wire chunking algorithm.
const MIN_CHUNK:usize=65536;
const NORMAL_CHUNK:usize=262144;
const WINDOW:usize=8*1024*1024;
const REGION:usize=512*1024;
fn hash_pool()->&'static rayon::ThreadPool{
    static POOL:std::sync::OnceLock<rayon::ThreadPool>=std::sync::OnceLock::new();
    POOL.get_or_init(||rayon::ThreadPoolBuilder::new()
        .num_threads(std::thread::available_parallelism().map(|n|n.get()).unwrap_or(1).min(8))
        .thread_name(|i|format!("cloudsync-hash-{i}")).build().expect("hash worker pool"))
}
#[doc(hidden)] pub fn candidates(bytes:&[u8],start:usize,end:usize)->Vec<(usize,bool)>{
    let mut rolling=0u64;let mut out=Vec::new();
    // No cut is legal before MIN_CHUNK. Retain the complete 64-byte
    // warm-up at the first eligible position and at every region boundary.
    let start=start.max(MIN_CHUNK-1);
    if start>=end{return out}
    let aligned=start+bytes[start..end].as_ptr().align_offset(64).min(end-start);
    for &byte in &bytes[start-64..start]{
        rolling=rolling.wrapping_shl(1).wrapping_add(GEAR[byte as usize]);
    }
    const MASK:u64=(1<<17)-1;
    const SLAB:usize=4096;
    // Compute 4*h + 2*a + b independently of the intermediate candidate.
    // Keep both original positions eligible. The odd byte is part of the
    // stream, including when it ends the unaligned prefix.
    #[inline(always)]
    fn scan(bytes:&[u8],base:usize,rolling:&mut u64,out:&mut Vec<(usize,bool)>){
        let mut i=0;
        while i+1<bytes.len(){
            let a=GEAR[bytes[i] as usize];
            let b=GEAR[bytes[i+1] as usize];
            let first=(*rolling<<1).wrapping_add(a);
            let second=(*rolling<<2).wrapping_add(a<<1).wrapping_add(b);
            if first&MASK==0{out.push((base+i+1,first&((1<<19)-1)==0));}
            if second&MASK==0{out.push((base+i+2,second&((1<<19)-1)==0));}
            *rolling=second;
            i+=2;
        }
        if i<bytes.len(){
            *rolling=(*rolling<<1).wrapping_add(GEAR[bytes[i] as usize]);
            if *rolling&MASK==0{out.push((base+i+1,*rolling&((1<<19)-1)==0));}
        }
    }
    scan(&bytes[start..aligned],start,&mut rolling,&mut out);
    for (block,slab) in bytes[aligned..end].chunks(SLAB).enumerate(){
        // For a run of b, h' = 2*h + GEAR[b] reaches -GEAR[b] after
        // 64 steps (mod 2^64). Keep the transition and never skip a
        // fixed point that is itself a candidate. Compare entire blocks.
        let prefix=if slab.len()==SLAB && GEAR[slab[0] as usize]&MASK!=0 &&
            slab.chunks_exact(64).all(|part|part==[slab[0];64]){
            &slab[..64]
        }else{slab};
        scan(prefix,aligned+block*SLAB,&mut rolling,&mut out);
    }
    out
}
fn boundaries(bytes:&[u8],eof:bool,parallel:bool)->Vec<(usize,usize)>{
    use rayon::prelude::*;
    let mut positions=if parallel&&bytes.len()>=2*REGION{
        hash_pool().install(||(0..bytes.len().div_ceil(REGION)).into_par_iter().map(|i|{
            let start=i*REGION;candidates(bytes,start,(start+REGION).min(bytes.len()))
        }).collect::<Vec<_>>()).into_iter().flatten().peekable()
    }else{vec![candidates(bytes,0,bytes.len())].into_iter().flatten().peekable()};
    let mut out=Vec::new();let mut start=0usize;
    while start<bytes.len(){
        let max=start+MAX_CHUNK;let mut cut=None;
        while let Some(&(at,strict))=positions.peek(){
            if at>max{break;}
            positions.next();
            let n=at-start;
            if n>=MIN_CHUNK&&(n>=NORMAL_CHUNK||strict){cut=Some(at);break;}
        }
        let end=if let Some(end)=cut{end}else if max<=bytes.len(){max}else if eof{bytes.len()}else{break};
        out.push((start,end));start=end;
    }
    out
}
pub fn manifest(r:impl Read)->Result<Manifest>{manifest_with(r,true)}
pub fn manifest_with(mut r:impl Read,parallel:bool)->Result<Manifest>{
    use rayon::prelude::*;
    let mut h=blake3::Hasher::new();let mut out=Manifest::default();
    let mut bytes=Vec::with_capacity(MIN_CHUNK);
    loop{
        let capacity=WINDOW-bytes.len();
        let n=(&mut r).take(capacity as u64).read_to_end(&mut bytes)?;
        let eof=n<capacity;
        if bytes.is_empty(){break;}
        let cuts=boundaries(&bytes,eof,parallel);
        let consumed=cuts.last().map_or(0,|p|p.1);
        ensure!(consumed>0,"chunking did not advance");
        let base=out.size;
        let build=|(a,b):(usize,usize)|Chunk{offset:base+a as u64,len:(b-a) as u32,hash:digest(&bytes[a..b])};
        // At confirmed EOF a sole chunk spans the exact same bytes as the
        // whole file. Reuse its identity in both serial and parallel modes.
        if base == 0 && eof && cuts.len() == 1 && consumed == bytes.len() {
            let chunk = build(cuts[0]);
            out.hash = chunk.hash.clone();
            out.size = consumed as u64;
            out.chunks.push(chunk);
            return Ok(out);
        }
        let chunks:Vec<Chunk>=if parallel&&consumed>=2*REGION{
            hash_pool().install(||{
                let (chunks,())=rayon::join(||cuts.par_iter().copied().map(build).collect(),||{h.update_rayon(&bytes[..consumed]);});
                chunks
            })
        }else{h.update(&bytes[..consumed]);cuts.into_iter().map(build).collect()};
        out.chunks.extend(chunks);out.size+=consumed as u64;
        if eof{break;}
        bytes.copy_within(consumed..,0);bytes.truncate(bytes.len()-consumed);
    }
    out.hash=h.finalize().to_hex().to_string();Ok(out)
}
#[cfg(all(test,unix))]
mod folder_permission_tests{
    use super::*;
    use std::os::unix::{fs::PermissionsExt,process::CommandExt};
    #[test]
    fn new_folders_are_closed_to_the_group_and_shared_ones_stay_shared(){
        // The umask belongs to the whole process, so a child changes its own.
        if std::env::var_os("CS_TEST_OPEN_UMASK").is_none(){
            let mut child=std::process::Command::new(std::env::current_exe().unwrap());
            child.args(["--exact","model::folder_permission_tests::new_folders_are_closed_to_the_group_and_shared_ones_stay_shared"]).env("CS_TEST_OPEN_UMASK","1");
            unsafe{child.pre_exec(||{libc::umask(0o002);Ok(())});}
            let output=child.output().unwrap();let text=String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success()&&text.contains("1 passed"),"{text}");return;
        }
        let t=tempfile::tempdir().unwrap();let root=t.path().join("root");fs::create_dir(&root).unwrap();
        let mode=|p:&Path|fs::metadata(p).unwrap().permissions().mode()&0o777;
        let w=Workspace::open(&root,&t.path().join("new/state")).unwrap();
        assert_eq!((mode(&root),mode(&w.work),mode(&w.state)),(0o775,0o755,0o755));drop(w);
        let shared=t.path().join("shared");fs::create_dir(&shared).unwrap();
        fs::set_permissions(root.join(WORK),fs::Permissions::from_mode(0o775)).unwrap();
        let w=Workspace::open(&root,&shared).unwrap();
        assert_eq!((mode(&w.work),mode(&w.state)),(0o775,0o775));
    }
}
#[cfg(test)]
mod chunk_tests{
    use super::*;
    fn reference(bytes:&[u8])->Manifest{
        let mut out=Manifest{size:bytes.len() as u64,hash:digest(bytes),chunks:vec![]};
        let mut start=0;let mut rolling=0u64;
        for(i,&v)in bytes.iter().enumerate(){
            rolling=rolling.wrapping_shl(1).wrapping_add(GEAR[v as usize]);
            let n=i+1-start;
            if n==MAX_CHUNK||(n>=MIN_CHUNK&&rolling&(if n<NORMAL_CHUNK{(1<<19)-1}else{(1<<17)-1})==0){
                out.chunks.push(Chunk{offset:start as u64,len:n as u32,hash:digest(&bytes[start..i+1])});start=i+1;rolling=0;
            }
        }
        if start<bytes.len(){out.chunks.push(Chunk{offset:start as u64,len:(bytes.len()-start) as u32,hash:digest(&bytes[start..])});}
        out
    }
    #[test]
    fn candidate_runs_keep_transition_and_region_offsets(){
        let mut bytes=vec![0;REGION*2+65537];
        for (i,block) in bytes.chunks_mut(8193).enumerate(){block.fill(i as u8);}
        let mut x=391u64;
        for b in &mut bytes[..REGION]{x^=x<<13;x^=x>>7;x^=x<<17;*b=x as u8;}
        for at in (0..bytes.len()).step_by(32767){bytes[at]^=127;}
        let mut expected=Vec::new();
        let mut rolling=0u64;
        for (at,&b) in bytes.iter().enumerate(){
            rolling=rolling.wrapping_shl(1).wrapping_add(GEAR[b as usize]);
            if at+1>=MIN_CHUNK && rolling&0x1ffff==0{expected.push((at+1,rolling&0x7ffff==0));}
        }
        assert!(!expected.is_empty());
        for stride in [65535,65536,65537,REGION,bytes.len()]{
            let actual:Vec<_>=(0..bytes.len()).step_by(stride)
                .flat_map(|at|candidates(&bytes,at,(at+stride).min(bytes.len()))).collect();
            assert_eq!(actual,expected);
        }
    }
    #[test]
    fn parallel_chunk_boundaries_are_wire_compatible(){
        let mut x=391u64;
        let data:Vec<u8>=(0..WINDOW*2+12345).map(|_|{x^=x<<13;x^=x>>7;x^=x<<17;x as u8}).collect();
        for n in [0,1,65535,65536,262144,MAX_CHUNK,WINDOW-1,WINDOW,WINDOW+1,data.len()]{
            let b=&data[..n];let expected=reference(b);
            assert_eq!(manifest_with(b,false).unwrap(),expected);
            assert_eq!(manifest(b).unwrap(),expected);
        }
        let zero=vec![0;WINDOW+17];assert_eq!(manifest(&zero[..]).unwrap(),reference(&zero));
    }
}
/// Owned immutable bytes checked against the source chunk's BLAKE3.
/// A different offset may reuse them, but neither a changed hash nor
/// extent can acquire this proof. This is not a durable disk receipt.
pub struct VerifiedChunk {
    data:Vec<u8>,
    hash:String,
}
impl VerifiedChunk {
    pub fn as_bytes_for(&self,c:&Chunk)->Result<&[u8]>{
        ensure!(self.data.len()==c.len as usize&&self.hash==c.hash,"verified chunk descriptor differs");
        Ok(&self.data)
    }
    pub fn into_bytes(self)->Vec<u8>{self.data}
}
pub fn read_verified_chunk(f:&mut File,c:&Chunk)->Result<VerifiedChunk>{
    let mut b=vec![0;c.len as usize];cloudsync_transfer_io::file::Reader::new(f,c.offset)?.read_exact(&mut b)?;
    let hash=digest(&b);ensure!(hash==c.hash,"chunk changed");Ok(VerifiedChunk{data:b,hash})
}
pub fn read_chunk(f:&mut File,c:&Chunk)->Result<Vec<u8>>{
    Ok(read_verified_chunk(f,c)?.into_bytes())
}
pub fn write_verified_chunk(f:&mut File,c:&Chunk,b:&VerifiedChunk)->Result<()>{
    let data=b.as_bytes_for(c)?;
    cloudsync_transfer_io::file::Writer::new(f,c.offset)?.write_all(data)?;Ok(())
}
#[cfg(test)]
#[test]
fn verified_chunk_reuse_exact_digest_extent_and_offset_without_second_hash()->Result<()>{
    let t=tempfile::tempdir()?;let from=t.path().join("from");let to=t.path().join("to");
    fs::write(&from,b"xxabczz")?;
    let source=Chunk{offset:2,len:3,hash:digest(b"abc")};
    let bytes=read_verified_chunk(&mut File::open(&from)?,&source)?;
    fs::write(&from,b"xxabdzz")?; // the owned immutable bytes do not borrow the file
    assert!(read_verified_chunk(&mut File::open(&from)?,&source).is_err());
    let mut target=File::create(&to)?;
    let dest=Chunk{offset:4,..source.clone()};
    write_verified_chunk(&mut target,&dest,&bytes)?;
    let wrong=Chunk{hash:digest(b"abd"),..dest.clone()};
    assert!(write_verified_chunk(&mut target,&wrong,&bytes).is_err());
    let wrong=Chunk{len:2,..dest};
    assert!(write_verified_chunk(&mut target,&wrong,&bytes).is_err());
    drop(target);assert_eq!(fs::read(&to)?,b"\0\0\0\0abc");Ok(())
}
pub fn write_chunk(f:&mut File,c:&Chunk,b:&[u8])->Result<()>{
    ensure!(b.len()==c.len as usize && digest(b)==c.hash,"invalid chunk");
    cloudsync_transfer_io::file::Writer::new(f,c.offset)?.write_all(b)?;Ok(())
}
pub fn sync_dir(p:&Path)->Result<()>{
    #[cfg(unix)] { File::open(p)?.sync_all()?; }
    #[cfg(not(unix))] let _=p;
    Ok(())
}
pub fn verify_manifest(p:&Path,m:&Manifest)->Result<()>{
    ensure!(m.valid(),"invalid manifest");
    let file=File::open(p)?;ensure!(file.metadata()?.len()==m.size,"file size mismatch");
    // valid() proves contiguous offsets; this freshly opened handle is at 0.
    verify_valid_manifest_stream(cloudsync_transfer_io::file::input(&file)?,m)
}
#[doc(hidden)] pub fn verify_valid_manifest_stream(mut file:impl Read,m:&Manifest)->Result<()>{
    let mut h=blake3::Hasher::new();let mut data=Vec::new();
    for c in &m.chunks{
        data.resize(c.len as usize,0);file.read_exact(&mut data)?;
        ensure!(digest(&data)==c.hash,"chunk changed");h.update(&data);
    }
    ensure!(h.finalize().to_hex().as_str()==m.hash,"file hash mismatch");Ok(())
}
#[cfg(test)]
#[test]
fn sequential_manifest_verify_retains_chunk_whole_hash_short_read_and_random_seek_checks(){
    let t=tempfile::tempdir().unwrap();let p=t.path().join("synthetic.bin");
    let body=b"abcdefghijk";let parts=[2usize,7,2];let mut at=0;
    let chunks=parts.into_iter().map(|n|{let c=Chunk{offset:at as u64,len:n as u32,hash:digest(&body[at..at+n])};at+=n;c}).collect();
    let m=Manifest{size:body.len() as u64,hash:digest(body),chunks};
    assert!(m.valid());std::fs::write(&p,body).unwrap();verify_manifest(&p,&m).unwrap();
    let mut random=File::open(&p).unwrap();
    assert_eq!(read_chunk(&mut random,&m.chunks[1]).unwrap(),b"cdefghi");
    assert_eq!(read_chunk(&mut random,&m.chunks[0]).unwrap(),b"ab");
    let mut wrong_chunk=m.clone();wrong_chunk.chunks[1].hash=digest(b"synthetic different chunk");
    assert!(verify_manifest(&p,&wrong_chunk).unwrap_err().to_string().contains("chunk changed"));
    let mut wrong_whole=m.clone();wrong_whole.hash=digest(b"synthetic different whole");
    assert!(verify_manifest(&p,&wrong_whole).unwrap_err().to_string().contains("file hash mismatch"));
    let mut invalid=m.clone();invalid.chunks[1].offset+=1;
    assert!(verify_manifest(&p,&invalid).unwrap_err().to_string().contains("invalid manifest"));
    // A deterministic short stream after successful size checking must still
    // surface read_exact's error, not hash an old tail of the reused buffer.
    let err=verify_valid_manifest_stream(std::io::Cursor::new(&body[..body.len()-1]),&m).unwrap_err();
    assert_eq!(err.downcast_ref::<std::io::Error>().unwrap().kind(),std::io::ErrorKind::UnexpectedEof);
    struct FailingRead;
    impl Read for FailingRead{fn read(&mut self,_:&mut [u8])->std::io::Result<usize>{Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))}}
    let err=verify_valid_manifest_stream(FailingRead,&m).unwrap_err();
    assert_eq!(err.downcast_ref::<std::io::Error>().unwrap().kind(),std::io::ErrorKind::PermissionDenied);
    std::fs::write(&p,&body[..body.len()-1]).unwrap();
    assert!(verify_manifest(&p,&m).unwrap_err().to_string().contains("file size mismatch"));
}
pub fn verify_file(p:&Path,e:&Entry)->Result<()>{
    let f=File::open(p)?;
    let mut h=blake3::Hasher::new();
    let n=std::io::copy(&mut cloudsync_transfer_io::file::input(&f)?,&mut h)?;
    ensure!(n==e.size&&h.finalize().to_hex().as_str()==e.hash,"file hash mismatch");Ok(())
}
fn ordinary_history_metadata(m:&fs::Metadata)->Result<()>{
    ensure!(m.is_file()&&!m.file_type().is_symlink(),"history source must be an ordinary file");
    #[cfg(windows)] {use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"history reparse point refused");}
    Ok(())
}
#[doc(hidden)] pub fn history_handle_key(f:&File)->Result<(String,u64)>{
    #[cfg(windows)] {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle,BY_HANDLE_FILE_INFORMATION};
        let mut i:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
        ensure!(unsafe{GetFileInformationByHandle(f.as_raw_handle() as _,&mut i)}!=0&&i.dwFileAttributes&0x410==0,"history handle identity unavailable");
        return Ok((format!("{:x}:{:x}",i.dwVolumeSerialNumber,((i.nFileIndexHigh as u64)<<32)|i.nFileIndexLow as u64),i.nNumberOfLinks as u64));
    }
    #[cfg(unix)] {
        use std::os::unix::fs::MetadataExt;
        let m=f.metadata()?;ordinary_history_metadata(&m)?;
        return Ok((format!("{}:{}",m.dev(),m.ino()),m.nlink()));
    }
    #[cfg(not(any(windows,unix)))] bail!("history identity not supported")
}
#[doc(hidden)] pub fn open_history_read(path:&Path)->Result<File>{
    ordinary_history_metadata(&fs::symlink_metadata(path)?)?;
    let mut opts=fs::OpenOptions::new();opts.read(true);
    #[cfg(windows)] {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_FLAG_OPEN_REPARSE_POINT};
        opts.share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(unix)] {use std::os::unix::fs::OpenOptionsExt;opts.custom_flags(libc::O_NOFOLLOW);}
    let f=opts.open(path)?;ordinary_history_metadata(&f.metadata()?)?;Ok(f)
}
// A stage handle protects the exact ordinary object for this operation only.
// Legacy upload descriptions do not establish durable physical ownership
// across a restart. No new ACL/DELETE access or pathname cleanup is used.
#[doc(hidden)] pub struct ScopedUploadStage {
    #[doc(hidden)] pub file:File,
    path:PathBuf,
    key:String,
    #[cfg(windows)]
    _parent:Option<File>,
}
impl ScopedUploadStage {
    #[doc(hidden)] pub fn open(w:&Workspace,path:&Path,read:bool,create_new:bool)->Result<Self>{
        w.verify()?;
        ensure!(path.parent()==Some(w.work.as_path())&&
            path.file_name().and_then(|s|s.to_str()).and_then(|s|s.strip_prefix("upload-")).is_some_and(valid_hash),
            "upload stage outside workspace");
        // Retain an ordinary parent no-delete lease where already available.
        // No new directory permission is required for legacy ordinary uploads.
        #[cfg(windows)]
        let parent=ordinary_directory_lease(&w.work).ok();
        let observed=if create_new{None}else{
            let metadata=fs::symlink_metadata(path)?;
            ordinary_history_metadata(&metadata)?;
            let key=file_key(path,&metadata);ensure!(!key.is_empty(),"upload stage identity unavailable");
            Some(key)
        };
        w.verify()?;
        let mut opts=fs::OpenOptions::new();
        opts.read(read).write(true).create_new(create_new);
        #[cfg(windows)] {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_FLAG_OPEN_REPARSE_POINT};
            // Multiple authorized chunk writers may coexist; no DELETE sharing.
            opts.share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        #[cfg(unix)] {
            use std::os::unix::fs::OpenOptionsExt;
            if create_new { opts.mode(0o644); }
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(windows)]
        let file=if create_new{
            ensure!(read,"fresh ordinary upload stage requires the original read/write mode");
            crate::managed_local_security::create_server_upload_stage(path)?
        }else{opts.open(path)?};
        #[cfg(not(windows))]
        let file=opts.open(path)?;
        #[cfg(windows)] let _=ordinary_handle_identity(&file,false)?;
        let (key,links)=history_handle_key(&file)?;
        ensure!(!key.is_empty()&&links==1&&observed.as_ref().is_none_or(|v|v==&key),
            "upload stage identity changed or linked");
        let stage=Self{file,path:path.to_owned(),key,#[cfg(windows)] _parent:parent};
        stage.verify(w)?;Ok(stage)
    }
    #[doc(hidden)] pub fn open_private(w:&Workspace,path:&Path)->Result<Self>{
        w.verify()?;
        ensure!(path.parent()==Some(w.work.as_path())&&
            path.file_name().and_then(|s|s.to_str()).and_then(|s|s.strip_prefix("upload-")).is_some_and(valid_hash),
            "upload stage outside workspace");
        #[cfg(windows)]
        let parent=ordinary_directory_lease(&w.work).ok();
        w.verify()?;
        #[cfg(windows)]
        let file=crate::managed_local_security::create_dav_private_stage(path)?;
        #[cfg(unix)]
        let file={
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(path)?
        };
        #[cfg(not(any(windows,unix)))]
        let file=fs::OpenOptions::new().read(true).write(true).create_new(true).open(path)?;
        #[cfg(windows)] let _=ordinary_handle_identity(&file,false)?;
        let (key,links)=history_handle_key(&file)?;
        ensure!(!key.is_empty()&&links==1,"upload stage identity changed or linked");
        let stage=Self{file,path:path.to_owned(),key,#[cfg(windows)] _parent:parent};
        stage.verify(w)?;Ok(stage)
    }
    #[doc(hidden)] pub fn verify(&self,w:&Workspace)->Result<()>{
        w.verify()?;
        ensure!(self.path.parent()==Some(w.work.as_path()),"upload stage parent changed");
        let metadata=fs::symlink_metadata(&self.path)?;
        ordinary_history_metadata(&metadata)?;
        let held=self.file.metadata()?;
        ordinary_history_metadata(&held)?;
        let (key,links)=history_handle_key(&self.file)?;
        ensure!(links==1&&key==self.key&&file_key(&self.path,&metadata)==key,
            "upload stage identity changed or linked");
        #[cfg(windows)] if let Some(parent)=&self._parent{
            let prepared=ordinary_handle_identity(parent,true)?;
            let now=ordinary_directory_lease(&w.work)?;
            ensure!(ordinary_handle_identity(&now,true)?==prepared,"upload stage parent identity changed");
        }
        w.verify()
    }
}

fn history_verify_handle(f:&mut File,path:&Path,e:&Entry,key:&str,modified:std::time::SystemTime)->Result<()>{
    let m=f.metadata()?;let current=fs::symlink_metadata(path)?;ordinary_history_metadata(&current)?;
    ensure!(history_handle_key(f)?.0==key&&file_key(path,&current)==key&&m.len()==e.size&&current.len()==e.size&&m.modified()?==modified&&current.modified()?==modified,"history source identity or metadata changed");
    let mut h=blake3::Hasher::new();
    let n=std::io::copy(&mut cloudsync_transfer_io::file::input(f)?,&mut h)?;
    let after=f.metadata()?;let current=fs::symlink_metadata(path)?;ordinary_history_metadata(&current)?;
    ensure!(n==e.size&&h.finalize().to_hex().as_str()==e.hash&&history_handle_key(f)?.0==key&&file_key(path,&current)==key&&after.len()==e.size&&current.len()==e.size&&after.modified()?==modified&&current.modified()?==modified,"history bytes or identity changed");
    Ok(())
}
// The stream must consume the same ordinary handle that passed the full hash.
// Old history metadata need not carry a source FileID or newer private ACL.
// On Unix no mandatory writer exclusion is implied after validation.
#[doc(hidden)] pub fn open_verified_history_download(path:&Path,e:&Entry)->Result<File>{
    let mut file=open_history_read(path)?;
    let (key,_)=history_handle_key(&file)?;
    let stamp=file.metadata()?.modified()?;
    history_verify_handle(&mut file,path,e,&key,stamp)?;
    file.seek(SeekFrom::Start(0))?;
    Ok(file)
}
#[cfg(windows)]
fn server_upload_scope_matches(work:&Path,source:&Path,target:&Path)->bool{
    source.parent()==Some(work)&&target.parent()==Some(work)&&
    source.file_name().and_then(|s|s.to_str()).and_then(|s|s.strip_prefix("upload-")).is_some_and(valid_hash)&&
    source.file_name().and_then(|s|s.to_str()).and_then(|s|s.strip_prefix("upload-"))==target.file_name().and_then(|s|s.to_str()).and_then(|s|s.strip_prefix("publish-"))
}
#[cfg(all(test,windows))]
#[test]
fn ordinary_upload_fresh_owner_pair_scope_is_exact(){
    let work=Path::new("owned-fixture-work");let id="a".repeat(64);
    let source=work.join(format!("upload-{id}"));let target=work.join(format!("publish-{id}"));
    assert!(server_upload_scope_matches(work,&source,&target));
    assert!(!server_upload_scope_matches(work,&source,&work.join(format!("publish-{}","b".repeat(64)))));
    assert!(!server_upload_scope_matches(work,&source,&work.join("nested").join(format!("publish-{id}"))));
    assert!(!server_upload_scope_matches(work,&work.join("upload-invalid"),&work.join("publish-invalid")));
    assert!(!server_upload_scope_matches(work,&source,&work.join(format!("retired-{id}"))));
}
struct HistoryCopyDirectory(PathBuf);
impl Drop for HistoryCopyDirectory{fn drop(&mut self){let _=fs::remove_dir(&self.0);}}
impl Workspace{
    // Windows ordinary direct publish: a caller's earlier inspect() is not a
    // durable content observation. Deny writes and deletes to this exact leaf
    // from revalidation through the SQLite receipt transaction.
    #[cfg(windows)]
    #[doc(hidden)] pub fn hold_ordinary_publish_readback(&self,name:&str,expected:&Entry,observed:&Entry)->Result<File>{
        self.verify()?;
        ensure!(expected.kind=="file"&&observed.same(expected)&&!observed.file_key.is_empty(),
            "ordinary publication readback identity unavailable");
        let path=self.path(name)?;
        let mut f=open_history_read(&path)?;
        let (key,_)=history_handle_key(&f)?;
        let metadata=f.metadata()?;
        ensure!(key==observed.file_key&&mtime(&metadata)==observed.modified,
            "ordinary publication readback identity or metadata changed");
        history_verify_handle(&mut f,&path,expected,&key,metadata.modified()?)?;
        self.verify()?;
        Ok(f)
    }
    #[doc(hidden)] pub fn verify_prepared_history(&self,target:&Path,e:&Entry)->Result<()>{
        self.verify()?;ensure!(e.kind=="file"&&e.valid()&&!e.file_key.is_empty(),"history source identity was not journaled");
        let mut f=open_history_read(target)?;let (id,links)=history_handle_key(&f)?;
        #[cfg(windows)]
        let single_inode_committed=id==e.file_key
            &&links==1
            &&native_client_replacement::is_committed_single_inode_archive(self,target,&f,e)?;
        #[cfg(not(windows))]
        let single_inode_committed=false;
        ensure!((id!=e.file_key||single_inode_committed)&&links==1,"published history is not independent");
        #[cfg(windows)] crate::managed_local_security::private_file_locked(&f)?;
        #[cfg(unix)] {use std::os::unix::fs::MetadataExt;ensure!(f.metadata()?.mode()&0o077==0,"history is not private");}
        let stamp=f.metadata()?.modified()?;
        history_verify_handle(&mut f,target,e,&id,stamp)?;self.verify()?;Ok(())
    }
    /// Keep the transaction rollback object separate from any published history or restored file.
    #[doc(hidden)] pub fn independent_history_copy(&self,source:&Path,target:&Path,e:&Entry,private:bool,replay:bool)->Result<()> {
        self.independent_history_copy_inner(source,target,e,private,replay,false,false)
    }
    /// Native server fresh publication only, not history restore/replay.
    #[cfg(windows)]
    #[doc(hidden)] pub fn independent_upload_publish_copy(&self,source:&Path,target:&Path,e:&Entry)->Result<()> {
        ensure!(server_upload_scope_matches(&self.work,source,target),"ordinary upload publication scope changed");
        self.independent_history_copy_inner(source,target,e,false,false,true,false)
    }
    fn independent_history_copy_inner(&self,source:&Path,target:&Path,e:&Entry,private:bool,replay:bool,server_upload:bool,native_private_history:bool)->Result<()> {
        #[cfg(not(windows))] let _=(server_upload,native_private_history);
        #[cfg(windows)] if native_private_history{
            ensure!(private&&replay&&!server_upload&&target.parent()==Some(self.work.as_path()),"fresh native private history scope changed");
        }
        self.verify()?;ensure!(e.kind=="file"&&e.valid(),"invalid history copy entry");
        let mut from=open_history_read(source)?;
        let (original_id,_)=history_handle_key(&from)?;
        let modified=from.metadata()?.modified()?;
        ensure!(e.file_key.is_empty()||e.file_key==original_id,"history rollback identity changed");
        history_verify_handle(&mut from,source,e,&original_id,modified)?;
        // Only an ordinary copy keeps the source's ACL. A private copy gets its
        // own, so its source may belong to another account (an elevated process
        // creates files owned by Administrators).
        #[cfg(windows)] let original_acl=if private{None}else{Some(crate::managed_local_security::acl_fingerprint_handle(&from)?)};
        // A replay is accepted only after checking independent identity and complete bytes.
        let validate_target=|dest:&Path,expected:Option<&str>|->Result<()>{
            let mut f=open_history_read(dest)?;let (id,links)=history_handle_key(&f)?;
            ensure!(id!=original_id&&links==1&&expected.is_none_or(|x|x==id),"history copy is not independent");
            #[cfg(windows)] {
                if private{crate::managed_local_security::private_file_locked(&f)?;}
                else{ensure!(crate::managed_local_security::acl_fingerprint_handle(&f).map(Some)?==original_acl,"ordinary restore ACL changed");}
            }
            let stamp=f.metadata()?.modified()?;history_verify_handle(&mut f,dest,e,&id,stamp)
        };
        match fs::symlink_metadata(target){
            Ok(_)=>{ensure!(replay,"history restore destination occupied");validate_target(target,None)?;history_verify_handle(&mut from,source,e,&original_id,modified)?;self.verify()?;return Ok(());}
            Err(err) if err.kind()==std::io::ErrorKind::NotFound=>{},
            Err(err)=>return Err(err.into()),
        }
        let stage_dir=if private{
            let folder=self.work.join(format!("history-copy-{}",new_id()));
            #[cfg(windows)] crate::managed_local_security::create_private(&folder)?;
            #[cfg(unix)] {use std::os::unix::fs::DirBuilderExt;fs::DirBuilder::new().mode(0o700).create(&folder)?;}
            Some(HistoryCopyDirectory(folder))
        }else{None};
        let stage_parent=stage_dir.as_ref().map(|x|x.0.as_path()).unwrap_or(&self.work);
        let mut builder=tempfile::Builder::new();builder.prefix("history-copy-");
        #[cfg(windows)]
        let mut stage=if server_upload{
            ensure!(!private&&!replay&&stage_parent==self.work.as_path(),"ordinary upload candidate scope changed");
            builder.make_in(stage_parent,crate::managed_local_security::create_server_upload_candidate)?
        }else if native_private_history{
            ensure!(stage_dir.is_some()&&stage_parent.parent()==Some(self.work.as_path()),"fresh native private history stage scope changed");
            builder.make_in(stage_parent,crate::managed_local_security::create_server_private_history_child)?
        }else if private{
            // The ordinary recovery path also creates a fresh owned, private
            // history child. Reuse the existing exact CREATE_NEW owner helper;
            // replay of existing files and source ACL checks remain unchanged.
            ensure!(stage_dir.is_some()&&stage_parent.parent()==Some(self.work.as_path()),"private recovery history stage scope changed");
            builder.make_in(stage_parent,crate::managed_local_security::create_server_private_history_child)?
        }else{
            // The generated ordinary rollback/restore sibling lives in work.
            // Explicit TokenUser owner only; normal group/DACL inheritance and
            // the exact comparison with the original ACL still qualify bytes.
            ensure!(stage_dir.is_none()&&stage_parent==self.work.as_path(),"ordinary recovery history stage scope changed");
            builder.make_in(stage_parent,crate::managed_local_security::create_server_upload_candidate)?
        };
        #[cfg(not(windows))]
        let mut stage=builder.tempfile_in(stage_parent)?;
        let (new_id,links)=history_handle_key(stage.as_file())?;
        ensure!(new_id!=original_id&&links==1,"history stage identity unavailable");
        // Never write old bytes into a broad-access history stage or a different
        // ordinary ACL. On uncertain ordinary ACLs, retain the rollback and stop.
        #[cfg(windows)] {
            if private{crate::managed_local_security::private_file_locked(stage.as_file())?;}
            else{ensure!(crate::managed_local_security::acl_fingerprint_handle(stage.as_file()).map(Some)?==original_acl,"ordinary restore ACL cannot be preserved");}
        }
        #[cfg(unix)] if !private{use std::os::unix::fs::{MetadataExt,PermissionsExt};let mode=from.metadata()?.mode()&0o777;stage.as_file().set_permissions(fs::Permissions::from_mode(mode))?;let sm=stage.as_file().metadata()?;let fm=from.metadata()?;ensure!(sm.uid()==fm.uid()&&sm.gid()==fm.gid()&&(sm.mode()&0o777)==mode,"ordinary restore owner or mode cannot be preserved");}
        let mut reader=cloudsync_transfer_io::file::input(&from)?;
        let mut writer=cloudsync_transfer_io::file::Writer::new(stage.as_file(),0)?;
        // The reserved copy must never write beyond the verified length,
        // even if a non-mandatory-share platform observes a growing source.
        ensure!(std::io::copy(&mut (&mut reader).take(e.size),&mut writer)?==e.size,"short history copy");
        let mut excess=[0u8;1];ensure!(reader.read(&mut excess)?==0,"history source grew during copy");
        drop((reader,writer));
        stage.as_file().sync_all()?;
        let stamp=stage.as_file().metadata()?.modified()?;let stage_path=stage.path().to_path_buf();
        history_verify_handle(stage.as_file_mut(),&stage_path,e,&new_id,stamp)?;
        history_verify_handle(&mut from,source,e,&original_id,modified)?;
        self.verify()?;
        // Persist without replacing any existing destination; stage and source are
        // never aliases. A failure leaves the old rollback and pending journal.
        let output=stage.persist_noclobber(target).map_err(|x|x.error)?;
        output.sync_all()?;drop(output);
        sync_dir(target.parent().context("history target parent")?)?;
        validate_target(target,Some(&new_id))?;history_verify_handle(&mut from,source,e,&original_id,modified)?;
        self.verify()?;Ok(())
    }
}
#[derive(Clone,Serialize,Deserialize,Debug)]
pub struct Apply { pub path:String,pub old:Entry,pub new:Entry,pub stage:String,pub backup:String }
impl Workspace {
    pub fn apply(&self,a:&Apply)->Result<()>{
        self.apply_inner(a,false)
    }
    /// Execute or recover a single-inode native client download replacement
    /// bound to the shared `ReplacementJournal` (`state.db`). Retires the
    /// original old physical inode in place (`old -> quarantine -> archive`)
    /// and promotes the received stage inode (`stage -> target`) with zero
    /// full-file secondary copies.
    #[cfg(windows)]
    #[doc(hidden)] pub fn apply_native_client_replacement(
        &self,
        a:&Apply,
        after_phase:&mut dyn FnMut(crate::native_replacement_journal::Phase)->Result<()>,
    )->Result<(
        crate::native_replacement::NativeReplacementIntent,
        crate::native_replacement::NativeReplacementReceipt,
        native_client_replacement::ClientDownloadReplacementBasis,
    )>{
        native_client_replacement::execute_or_recover(self,a,after_phase)
    }

    // Fresh server file replacement only. Recovery and ordinary callers still
    // enter apply() and cannot opt in to a new archive stage creator.
    #[cfg(windows)]
    #[doc(hidden)] pub fn apply_fresh_server_upload(&self,a:&Apply,mutation_id:&str)->Result<()>{
        ensure!(valid_hash(mutation_id)&&a.stage==format!("publish-{mutation_id}")&&a.old.kind=="file"&&a.new.kind=="file"&&crate::history_id::independent_history_id(&a.backup).is_some(),"fresh server history application scope changed");
        self.apply_inner(a,true)
    }
    // Fresh ordinary server file deletion uses the same qualified private
    // history creator. No upload stage, directory/type replacement or
    // recovery/restore path is admitted here.
    #[cfg(windows)]
    #[doc(hidden)] pub fn apply_fresh_server_tombstone(&self,a:&Apply,mutation_id:&str)->Result<()>{
        ensure!(valid_hash(mutation_id)&&a.stage.is_empty()&&a.old.kind=="file"&&a.new.kind.is_empty()&&a.new.valid()&&crate::history_id::independent_history_id(&a.backup).is_some(),"fresh server tombstone history scope changed");
        self.apply_inner(a,true)
    }
    // Called only for a durably bound, exact tagged server file replacement,
    // including restart after recover() revalidates that binding. The private
    // history factory creates a new current-owner child; ordinary recovery
    // and import continue to use their existing entry points.
    #[cfg(windows)]
    #[doc(hidden)] pub fn apply_fresh_server_restore(&self,a:&Apply)->Result<()>{
        ensure!(fresh_server_restore_history_scope_matches(a),"fresh server restore history scope changed");
        self.apply_inner(a,true)
    }
    /// Verify exactly the visible destination of a validated, still-pending
    /// Apply. Publishing with hard_link intentionally retains the private
    /// stage until the journal is durably settled. This is an internal pair,
    /// not an approval for normal workspace user hardlinks or scanning.
    #[doc(hidden)] pub fn inspect_apply_destination(&self,a:&Apply)->Result<Entry>{
        self.verify()?;
        let dest=self.path(&a.path)?;
        if a.new.kind!="file"||a.stage.is_empty(){
            return self.inspect(&a.path,None,true)
        }
        let stage_name=&a.stage;
        // These are the existing private stage contracts of the journal
        // writers; a lexical path from an untrusted/unknown journal cannot
        // qualify the alias. Client downloads additionally bind path+hash.
        if !known_apply_stage(a)||!a.new.valid(){return self.inspect(&a.path,None,true)}
        let stage=self.work.join(stage_name);
        // Ordinary pre-apply path or recovery after stage cleanup: preserve
        // existing inspection rules. Only a same-object pair may use the
        // private reader, and a third link is NEVER accepted.
        let stage_meta=match fs::symlink_metadata(&stage){
            Ok(m)=>m,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return self.inspect(&a.path,None,true),
            Err(e)=>return Err(e.into()),
        };
        let dest_meta=match fs::symlink_metadata(&dest){
            Ok(m)=>m,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return self.inspect(&a.path,None,true),
            Err(e)=>return Err(e.into()),
        };
        if !stage_meta.is_file()||stage_meta.file_type().is_symlink()||!dest_meta.is_file()||dest_meta.file_type().is_symlink(){
            return self.inspect(&a.path,None,true)
        }
        let stage_key=file_key(&stage,&stage_meta);
        let dest_key=file_key(&dest,&dest_meta);
        if stage_key.is_empty()||stage_key!=dest_key{return self.inspect(&a.path,None,true)}
        ensure!(stage.parent()==Some(self.work.as_path())&&stage!=dest,"Apply stage name mismatch");
        // An edit through the published name also changes its stage. Report what
        // is there, so callers see a competing edit instead of a lasting error.
        if dest_meta.len()!=a.new.size{return self.inspect(&a.path,None,true)}
        // The caller checked a durable, exact Apply intent before invoking
        // this function. Bind the source reader to the exact same stage inode
        // at open, every fresh read handle and the final verification.
        let expected_size=a.new.size;
        let scope_stage=stage.clone();
        let scope_dest=dest.clone();
        let source=cloudsync_transfer_io::source::StableSource::open_special(&dest,
            cloudsync_transfer_io::source::SpecialKind::ApprovedHardlink,
            move |held,path,size|{
                use cloudsync_transfer_io::source::UploadSourceError;
                if path!=scope_dest||size!=expected_size{return Err(UploadSourceError::Changed)}
                let witness=open_apply_alias_name(&scope_stage).map_err(UploadSourceError::from)?;
                let visible=open_apply_alias_name(path).map_err(UploadSourceError::from)?;
                let held_id=apply_alias_id(held).map_err(UploadSourceError::from)?;
                if apply_alias_id(&witness).map_err(UploadSourceError::from)?!=held_id
                    ||apply_alias_id(&visible).map_err(UploadSourceError::from)?!=held_id {
                    return Err(UploadSourceError::Changed)
                }
                Ok(())
            })?;
        if source.len()!=expected_size{return Err(crate::upload_source::UploadSourceError::Changed.into())}
        let file=source.open_reader()?;
        let mut reader=cloudsync_transfer_io::file::input(&file)?.take(expected_size.saturating_add(1));
        let mut hash=blake3::Hasher::new();
        let count=std::io::copy(&mut reader,&mut hash)?;
        source.verify_unchanged()?;
        self.verify()?;
        if count!=expected_size||hash.finalize().to_hex().as_str()!=a.new.hash{
            return self.inspect(&a.path,None,true)
        }
        Ok(Entry{kind:"file".into(),size:count,hash:a.new.hash.clone(),modified:source.modified_ns(),
            file_key:source.legacy_file_key().to_owned(),..Entry::default()})
    }
    /// A server caller has independently qualified a *committed* ordinary
    /// publication receipt and its retained source-stage metadata. Reading
    /// the current visible alias may use the same native two-name/two-link
    /// check as a pending Apply, but this grants no cleanup or mutation right.
    #[doc(hidden)] pub fn inspect_committed_publish_alias(&self,path:&str,entry:&Entry,id:&str)->Result<Entry>{
        ensure!(entry.valid()&&entry.kind=="file"&&valid_hash(id),"invalid committed alias identity");
        self.inspect_apply_destination(&Apply{path:path.to_owned(),old:Entry::default(),
            new:entry.clone(),stage:format!("publish-{id}"),backup:String::new()})
    }
    /// Clear only the exact journal-owned stage alias after successful
    /// publication, while the journal is still durable. A cleanup failure
    /// leaves recovery intent intact; never blindly unlink a substituted
    /// private name or treat a third hardlink as ours.
    #[doc(hidden)] pub fn cleanup_apply_stage_alias(&self,a:&Apply)->Result<()>{
        self.verify()?;
        ensure!(a.new.kind=="file"&&a.new.valid()&&known_apply_stage(a),"invalid Apply stage cleanup");
        let dest=self.path(&a.path)?;
        let stage=self.work.join(&a.stage);
        ensure!(stage.parent()==Some(self.work.as_path())&&stage!=dest,"Apply stage cleanup outside owner");
        let visible=open_apply_alias_name(&dest)?;
        #[cfg(windows)]
        let witness={
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{DELETE,FILE_READ_ATTRIBUTES,FILE_READ_DATA,FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_OPEN_NO_RECALL,FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE};
            fs::OpenOptions::new().access_mode(DELETE|FILE_READ_ATTRIBUTES|FILE_READ_DATA)
                .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(&stage)?
        };
        #[cfg(not(windows))]
        let witness=open_apply_alias_name(&stage)?;
        let id=apply_alias_id(&witness)?;
        ensure!(apply_alias_id(&visible)?==id,"Apply stage/destination identity differs");
        let mut input=cloudsync_transfer_io::file::input(&witness)?.take(a.new.size.saturating_add(1));
        let mut h=blake3::Hasher::new();
        let n=std::io::copy(&mut input,&mut h)?;
        ensure!(n==a.new.size&&h.finalize().to_hex().as_str()==a.new.hash,"Apply cleanup content changed");
        drop(input);
        self.verify()?;
        let stage_now=open_apply_alias_name(&stage)?;
        let dest_now=open_apply_alias_name(&dest)?;
        ensure!(apply_alias_id(&witness)?==id&&apply_alias_id(&stage_now)?==id
            &&apply_alias_id(&dest_now)?==id,"Apply stage alias changed before cleanup");
        #[cfg(windows)]
        {
            // Delete the opened name, not a second path lookup. The DELETE
            // handle shares read/write/delete; a conflicting open defers the
            // cleanup without clearing the journal or blocking other apps.
            crate::managed_local_security::locked_path_matches(&witness,&stage)?;
            crate::managed_local_security::delete_locked(&witness)?;
        }
        #[cfg(unix)]
        {
            // POSIX unlink is by name. The instance lease and checked private
            // work directory bind this journal name; keep both file witnesses
            // live and check identity immediately before unlink.
            fs::remove_file(&stage)?;
        }
        #[cfg(not(any(windows,unix)))] anyhow::bail!("Apply cleanup not supported");
        drop(stage_now);drop(dest_now);drop(visible);drop(witness);
        match fs::symlink_metadata(&stage){
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
            Ok(_)=>anyhow::bail!("Apply stage cleanup not completed; retain journal"),
            Err(e)=>return Err(e.into())
        }
        sync_dir(&self.work)?;
        // Journal still exists. If this verification fails, recovery can
        // retry with the now single-linked visible destination.
        ensure!(self.inspect(&a.path,None,true)?.same(&a.new),"Apply destination differs after cleanup");
        Ok(())
    }
    fn apply_inner(&self,a:&Apply,native_private_history:bool)->Result<()>{
        #[cfg(not(windows))] let _=native_private_history;
        #[cfg(windows)]
        if crate::history_id::native_client_replacement_op(&a.stage).is_some(){
            native_client_replacement::execute_or_recover(self,a,&mut |_|Ok(()))?;
            return Ok(());
        }
        let p=self.path(&a.path)?;
        let before=self.inspect_apply_destination(a)?;
        let backup=self.work.join(&a.backup);
        let stage=self.work.join(&a.stage);
        let history=crate::history_id::independent_history_id(&a.backup).map(|id|self.work.join(format!("retired-{id}")));
        let history=history.filter(|_|a.old.kind=="file"&&!a.old.same(&a.new));
        if before.same(&a.new){
            if a.old.kind=="file"&&a.old.same(&a.new)&&!a.old.file_key.is_empty()&&before.file_key!=a.old.file_key{
                let staged_match=!a.stage.is_empty()&&fs::symlink_metadata(&stage).ok()
                    .filter(|m|m.is_file()&&!m.file_type().is_symlink())
                    .is_some_and(|m|file_key(&stage,&m)==before.file_key);
                ensure!(staged_match||backup.exists(),"destination changed");
            }
            // Never manufacture missing history after new bytes are already visible.
            if let Some(path)=&history{self.verify_prepared_history(path,&a.old)?;}
            return sync_dir(p.parent().unwrap())
        }
        ensure!(before.same(&a.old)||(!before.exists()&&(backup.exists()||a.old.kind=="dir")),"destination changed");
        if history.is_none()&&before.kind=="file"&&a.old.kind=="file"&&!a.old.file_key.is_empty(){
            ensure!(before.file_key==a.old.file_key,"destination changed");
        }
        if a.new.kind=="file"{verify_file(&stage,&a.new)?;}
        if before.kind=="dir"{ensure!(a.new.kind!="dir","directory conflict");fs::remove_dir(&p)?;}
        if let Some(path)=&history{
            // The pending Apply already binds this deterministic history ID.
            // Verify/copy the old bytes before any original pathname mutation.
            ensure!(!a.old.file_key.is_empty(),"history source identity was not journaled");
            #[cfg(unix)]
            if std::env::var_os("CLOUDSYNC_SERVER_REQUIRE_SINGLE_STAGE_V2").is_some(){
                // Strict single-stage mode never falls back to full-file
                // independent_history_copy on Unix; callers must qualify and
                // use unix_native_retirement or HOLD explicitly.
                return Err(unix_native_retirement::UnixOverwriteHoldError(
                    unix_native_retirement::UnixOverwriteHoldReason::NoAtomicTargetIdentityCas,
                ).into());
            }
            if before.kind=="file"{
                ensure!(!backup.exists(),"retired version already exists");
                #[cfg(windows)]
                if native_private_history{
                    // Only the existing visible old object can enter the new
                    // stage creator, after the unchanged source checks.
                    self.independent_history_copy_inner(&p,path,&a.old,true,true,false,true)?;
                }else{self.independent_history_copy(&p,path,&a.old,true,true)?;}
                #[cfg(not(windows))]
                self.independent_history_copy(&p,path,&a.old,true,true)?;
            }else if !before.exists()&&backup.is_file(){
                self.independent_history_copy(&backup,path,&a.old,true,true)?;
            }else{bail!("cannot establish original version for history");}
            self.verify_prepared_history(path,&a.old)?;
        }
        if before.kind=="file"{
            ensure!(!backup.exists(),"retired version already exists");
            fs::rename(&p,&backup)?;sync_dir(&self.work)?;
            verify_file(&backup,&a.old).context("retired transaction original retained; recovery required")?;
        }
        if !before.exists()&&backup.exists()&&a.old.kind=="file"{verify_file(&backup,&a.old)?;}
        if a.new.kind=="dir"{fs::create_dir(&p)?;}
        else if a.new.kind=="file"{fs::hard_link(&stage,&p)?;}
        else if a.new.exists(){bail!("unsupported entry");}
        sync_dir(p.parent().unwrap())?;Ok(())
    }
}
fn known_apply_stage(a:&Apply)->bool{
    owned_stage_name(&a.stage)&&(!a.stage.starts_with("download-")
        ||a.stage==format!("download-{}",digest(format!("{}\0{}",a.path,a.new.hash).as_bytes())))
}
// The private stage names the Apply journal writers generate.
fn owned_stage_name(stage:&str)->bool{
    stage.strip_prefix("google-drive-download-").is_some_and(|v|v.len()==32&&v.bytes().all(|b|b.is_ascii_alphanumeric()))
        ||stage.strip_prefix("download-").is_some_and(valid_hash)
        ||stage.strip_prefix("publish-").is_some_and(valid_hash)
        ||stage.strip_prefix("upload-").is_some_and(valid_hash)
        ||stage.strip_prefix("restore-").is_some_and(|v|v.len()==32&&v.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()))
}
/// Whether the only other name of `path` is the private stage it was published
/// from. Publishing links the stage into place, and the stage outlives its
/// journal when CloudSync stops before removing it or when recovery keeps it.
///
/// The link count must be exactly two, so the two names checked here are all
/// there are: no outside name is ever accepted. Google Drive removes its stage
/// before it clears its journal, so a Drive stage is left to that journal.
pub(crate) fn is_own_published_file(path:&Path,root:&Path)->bool{
    let work=root.join(WORK);
    let Ok(file)=open_apply_alias_name(path)else{return false};
    let Ok(id)=apply_alias_id(&file)else{return false};
    if !fs::symlink_metadata(&work).is_ok_and(|m|m.is_dir()&&!m.file_type().is_symlink()){return false}
    // Inside the work folder both checks could find the same name.
    let(Ok(work),Some(Ok(parent)))=(work.canonicalize(),path.parent().map(Path::canonicalize))else{return false};
    if parent.starts_with(&work){return false}
    let Ok(entries)=fs::read_dir(&work)else{return false};
    entries.flatten().any(|e|e.file_name().to_str().is_some_and(|n|owned_stage_name(n)&&!n.starts_with("google-drive-"))
        &&open_apply_alias_name(&e.path()).and_then(|f|apply_alias_id(&f)).is_ok_and(|v|v==id))
        &&apply_alias_id(&file).is_ok_and(|v|v==id)
}
#[cfg(test)]
#[test]
fn only_the_private_stage_of_a_published_file_is_an_accepted_second_name()->Result<()>{
    let t=tempfile::tempdir()?;let root=t.path().join("root");fs::create_dir(&root)?;
    let w=Workspace::open(&root,&t.path().join("state"))?;
    let live=root.join("file");let stage=w.work.join(format!("publish-{}",digest(b"id")));
    let refused=|case:&str|{
        assert!(!is_own_published_file(&live,&root),"{case}");
        assert!(w.inspect("file",None,true).is_err_and(|e|crate::upload_source::is_foreign_link(e.as_ref())),"{case}");
    };
    fs::write(&stage,b"new")?;fs::hard_link(&stage,&live)?;
    assert!(w.inspect("file",None,true)?.same(&manifest(&b"new"[..])?.entry()));
    assert!(!is_own_published_file(&stage,&root),"the stage itself");
    fs::hard_link(&live,root.join("third"))?;refused("a third name");
    fs::remove_file(&stage)?;refused("a user's own hard link");
    fs::write(&stage,b"new")?;refused("same bytes in another file");
    fs::remove_file(&stage)?;fs::hard_link(&live,w.work.join("notes"))?;fs::remove_file(root.join("third"))?;
    refused("a name CloudSync does not generate");
    fs::create_dir(w.work.join("nested"))?;
    fs::rename(w.work.join("notes"),w.work.join("nested").join(stage.file_name().unwrap()))?;refused("a nested name");
    Ok(())
}
// Internal Apply stage witness; shared access does not block other writers/
// deleters. The actual reader has the StableSource identity fence. Verify
// exactly two ordinary links and full Windows FILE_ID (not just path text).
fn open_apply_alias_name(path:&Path)->std::io::Result<File>{
    let m=fs::symlink_metadata(path)?;
    if !m.is_file()||m.file_type().is_symlink(){return Err(std::io::Error::other("Apply alias not ordinary"))}
    let mut o=fs::OpenOptions::new();o.read(true);
    #[cfg(windows)]{
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_OPEN_NO_RECALL,FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE};
        o.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL)
            .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE);
    }
    #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;o.custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK);}
    o.open(path)
}
fn apply_alias_id(f:&File)->std::io::Result<(u64,[u8;16])>{
    #[cfg(not(windows))]
    let invalid=||std::io::Error::new(std::io::ErrorKind::InvalidData,"Apply alias must be an ordinary exactly-two-link inode");
    #[cfg(windows)]{
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle,GetFileInformationByHandleEx,BY_HANDLE_FILE_INFORMATION,FILE_ID_INFO,FileIdInfo};
        let mut link:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
        let mut id:FILE_ID_INFO=unsafe{std::mem::zeroed()};
        let h=f.as_raw_handle() as _;
        if unsafe{GetFileInformationByHandle(h,&mut link)}==0||
            unsafe{GetFileInformationByHandleEx(h,FileIdInfo,(&mut id as *mut FILE_ID_INFO).cast(),std::mem::size_of::<FILE_ID_INFO>() as u32)}==0{
            return Err(std::io::Error::last_os_error())
        }
        // FILE_ATTRIBUTE_UNPINNED (0x100000) is only a Windows pin
        // intention. It does not turn an otherwise ordinary data-bearing
        // inode into a placeholder or imply recall. The shared StableSource
        // still requires non-reparse/no-OFFLINE/no-RECALL actual data,
        // exact two names/full native ID, whole B3 and unchanged proof.
        // No exception for CF tags, unknown attributes or third links.
        if link.nNumberOfLinks!=2||link.dwFileAttributes&(0x10|0x40|0x400|0x1000|0x40000|0x400000)!=0
            ||id.VolumeSerialNumber==0||id.FileId.Identifier==[0;16]{
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData,format!(
                "Apply alias must be an ordinary exactly-two-link inode (links={}, attrs=0x{:08x}, native_id_present={})",
                link.nNumberOfLinks,link.dwFileAttributes,id.VolumeSerialNumber!=0&&id.FileId.Identifier!=[0;16])))
        }
        Ok((id.VolumeSerialNumber,id.FileId.Identifier))
    }
    #[cfg(unix)]{
        use std::os::unix::fs::MetadataExt;
        let m=f.metadata()?;
        if !m.is_file()||m.nlink()!=2||m.ino()==0{return Err(invalid())}
        let mut id=[0u8;16];id[..8].copy_from_slice(&m.ino().to_le_bytes());
        Ok((m.dev(),id))
    }
    #[cfg(not(any(windows,unix)))]{let _=f;Err(invalid())}
}
#[cfg(all(test,windows))]
#[test]
fn native_ordinary_apply_alias_unpinned_without_reparse_is_not_recall_or_third_link()->Result<()>{
    use std::os::windows::{ffi::OsStrExt,fs::MetadataExt};
    use windows_sys::Win32::Storage::FileSystem::{SetFileAttributesW,FILE_ATTRIBUTE_UNPINNED,FILE_ATTRIBUTE_PINNED,FILE_ATTRIBUTE_NORMAL};
    let t=tempfile::tempdir()?;
    let root=t.path().join("root");fs::create_dir(&root)?;
    let w=Workspace::open(&root,&t.path().join("state"))?;
    let name="item.bin";
    let payload=b"owned unpinned ordinary exact two names";
    let new=manifest(&payload[..])?.entry();
    let stage_name=format!("download-{}",digest(format!("{name}\0{}",new.hash).as_bytes()));
    let stage=w.work.join(&stage_name);let target=w.root.join(name);
    fs::write(&stage,payload)?;
    fs::hard_link(&stage,&target)?;
    // Real NTFS metadata only on a newly created synthetic file. A host
    // which cannot set the ordinary UNPINNED flag fails qualification.
    let before=fs::symlink_metadata(&stage)?.file_attributes();
    let wide=stage.as_os_str().encode_wide().chain(Some(0)).collect::<Vec<_>>();
    let attrs=(before&!(FILE_ATTRIBUTE_PINNED|FILE_ATTRIBUTE_NORMAL))|FILE_ATTRIBUTE_UNPINNED;
    ensure!(unsafe{SetFileAttributesW(wide.as_ptr(),attrs)}!=0,"ordinary native UNPINNED fixture unavailable: {}",std::io::Error::last_os_error());
    let actual=fs::symlink_metadata(&target)?.file_attributes();
    ensure!(actual&FILE_ATTRIBUTE_UNPINNED!=0&&actual&(0x400|0x1000|0x40000|0x400000)==0,
        "ordinary native UNPINNED fixture not exact, attrs=0x{actual:08x}");
    let apply=Apply{path:name.into(),old:Entry::default(),new,stage:stage_name,backup:String::new()};
    let seen=w.inspect_apply_destination(&apply)?;
    assert!(seen.same(&apply.new));
    assert_eq!(apply_alias_id(&open_apply_alias_name(&target)?)?,apply_alias_id(&open_apply_alias_name(&stage)?)?);
    let foreign=t.path().join("third.bin");fs::hard_link(&target,&foreign)?;
    assert!(w.inspect_apply_destination(&apply).is_err(),"a third native link must never qualify");
    assert_eq!(fs::read(&foreign)?,payload);
    Ok(())
}

#[cfg(any(windows,test))]
fn fresh_server_restore_history_scope_matches(a:&Apply)->bool{
    valid_path(&a.path)&&a.old.kind=="file"&&a.new.kind=="file"&&
        a.old.valid()&&a.new.valid()&&!a.old.same(&a.new)&&!a.old.file_key.is_empty()&&
        a.stage.strip_prefix("restore-").is_some_and(|id|id.len()==32&&id.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()))&&
        crate::history_id::independent_history_id(&a.backup).is_some()
}
#[cfg(test)]
#[test]
fn fresh_server_restore_history_scope_is_exact(){
    let mut old=manifest(&b"owned old"[..]).unwrap().entry();old.file_key="synthetic original identity".into();
    let new=manifest(&b"owned restored"[..]).unwrap().entry();
    let base=Apply{path:"file.bin".into(),old,new,stage:format!("restore-{}","a".repeat(32)),backup:format!("retired-{}","b".repeat(32))};
    assert!(fresh_server_restore_history_scope_matches(&base));
    for stage in ["restore-invalid".into(),format!("restore-{}","A".repeat(32)),format!("publish-{}","a".repeat(64)),format!("nested/restore-{}","a".repeat(32))]{
        let mut a=base.clone();a.stage=stage;assert!(!fresh_server_restore_history_scope_matches(&a));
    }
    for backup in ["retired-invalid".into(),format!("retired-{}","B".repeat(32)),format!("nested/retired-{}","b".repeat(32))]{
        let mut a=base.clone();a.backup=backup;assert!(!fresh_server_restore_history_scope_matches(&a));
    }
    let mut a=base.clone();a.old.file_key.clear();assert!(!fresh_server_restore_history_scope_matches(&a));
    let mut a=base.clone();a.old=Entry::default();assert!(!fresh_server_restore_history_scope_matches(&a));
    let mut a=base.clone();a.new=Entry::directory();assert!(!fresh_server_restore_history_scope_matches(&a));
    let mut a=base.clone();a.new=a.old.clone();assert!(!fresh_server_restore_history_scope_matches(&a));
    let mut a=base.clone();a.path="../file.bin".into();assert!(!fresh_server_restore_history_scope_matches(&a));
}
pub fn new_id()->String{uuid::Uuid::new_v4().simple().to_string()}
pub fn prefix(name:&str)->u8{blake3::hash(name.as_bytes()).as_bytes()[0]}
pub fn summaries(entries:&Entries)->BTreeMap<u8,String>{
    let mut groups:BTreeMap<u8,blake3::Hasher>=BTreeMap::new();
    for (p,e) in entries{
        let h=groups.entry(prefix(p)).or_default();
        h.update(&(p.len() as u64).to_le_bytes());h.update(p.as_bytes());
        let mut v=e.wire();v.modified=0;
        h.update(&serde_json::to_vec(&v).expect("entry serialization"));
    }
    groups.into_iter().map(|(p,h)|(p,h.finalize().to_hex().to_string())).collect()
}

#[cfg(test)]
mod independent_history_tests{
    use super::*;
    #[cfg(windows)]
    #[test]
    fn private_copy_accepts_a_source_owned_by_another_account()->Result<()>{
        let t=tempfile::tempdir()?;let root=t.path().join("files");fs::create_dir(&root)?;
        let w=Workspace::open(&root,&t.path().join("state"))?;
        let source=PathBuf::from(std::env::var_os("SystemRoot").context("SystemRoot")?).join("win.ini");
        assert!(crate::managed_local_security::acl_fingerprint(&source).is_err(),"fixture must not belong to this user");
        let bytes=fs::read(&source)?;let entry=manifest(&bytes[..])?.entry().wire();
        let private=w.work.join(format!("retired-{}",new_id()));
        w.independent_history_copy(&source,&private,&entry,true,false)?;
        assert_eq!(fs::read(&private)?,bytes);
        crate::managed_local_security::private_file(&private)?;
        // An ordinary copy cannot keep that owner, so it still refuses.
        let ordinary=w.work.join(format!("retired-{}",new_id()));
        assert!(w.independent_history_copy(&source,&ordinary,&entry,false,false).is_err());
        assert!(!ordinary.exists());
        Ok(())
    }
    #[cfg(windows)]
    #[test]
    fn generic_history_copy_qualifies_fresh_user_owner_for_both_stages()->Result<()>{
        let t=tempfile::tempdir()?;
        let root=t.path().join("files");let state=t.path().join("state");fs::create_dir(&root)?;
        let w=Workspace::open(&root,&state)?;
        let source=w.work.join("fixture-source");let payload=b"synthetic ordinary recovery prior";
        crate::managed_local_security::fixture_create_owned_index_source(&t,&w,&source,payload)?;
        let entry=manifest(&payload[..])?.entry().wire();
        let original=file_key(&source,&fs::metadata(&source)?);
        let acl=crate::managed_local_security::acl_fingerprint(&source)?;
        for private in [false,true]{
            let target=w.work.join(format!("retired-{}",new_id()));
            w.independent_history_copy(&source,&target,&entry,private,false)?;
            let id=file_key(&target,&fs::metadata(&target)?);assert_ne!(id,original);
            assert_eq!(fs::read(&target)?,payload);
            if private{crate::managed_local_security::private_file(&target)?;}
            else{assert_eq!(crate::managed_local_security::acl_fingerprint(&target)?,acl);}
            assert!(w.independent_history_copy(&source,&target,&entry,private,false).is_err());
            w.independent_history_copy(&source,&target,&entry,private,true)?;
            assert_eq!(file_key(&target,&fs::metadata(&target)?),id);
        }
        assert_eq!(file_key(&source,&fs::metadata(&source)?),original);
        assert_eq!(crate::managed_local_security::acl_fingerprint(&source)?,acl);
        assert_eq!(fs::read(&source)?,payload);
        Ok(())
    }
    #[test]
    fn independent_history_copy_refuses_collision_and_replays_verified_snapshot(){
        let parent=tempfile::tempdir().unwrap();
        let root=parent.path().join("root");fs::create_dir(&root).unwrap();
        let state=parent.path().join("state");
        let w=Workspace::open(&root,&state).unwrap();
        let source=root.join("sample");let old=b"synthetic history payload";
        #[cfg(windows)]
        crate::managed_local_security::fixture_create_owned_model_history_import(&parent,old).unwrap();
        #[cfg(not(windows))]
        fs::write(&source,old).unwrap();
        let entry=w.inspect("sample",None,true).unwrap();
        let rollback=w.work.join(format!("retired-{}",new_id()));
        fs::rename(&source,&rollback).unwrap();
        let occupied=w.work.join(format!("retired-{}",new_id()));
        fs::write(&occupied,b"unrelated synthetic fixture").unwrap();
        assert!(w.independent_history_copy(&rollback,&occupied,&entry,true,true).is_err());
        assert_eq!(fs::read(&occupied).unwrap(),b"unrelated synthetic fixture");
        assert_eq!(fs::read(&rollback).unwrap(),old);
        let target=w.work.join(format!("retired-{}",new_id()));
        w.independent_history_copy(&rollback,&target,&entry,true,true).unwrap();
        let before=file_key(&target,&fs::metadata(&target).unwrap());
        assert_ne!(before,file_key(&rollback,&fs::metadata(&rollback).unwrap()));
        drop(w);
        let w=Workspace::open(&root,&state).unwrap();
        w.independent_history_copy(&rollback,&target,&entry,true,true).unwrap();
        assert_eq!(file_key(&target,&fs::metadata(&target).unwrap()),before);
        assert_eq!(fs::read(&target).unwrap(),old);
        assert_eq!(fs::read(&rollback).unwrap(),old);
    }
    #[test]
    fn history_prepublication_conflict_preserves_old_visible_and_pending_stage(){
        let parent=tempfile::tempdir().unwrap();let root=parent.path().join("root");
        fs::create_dir(&root).unwrap();let state=parent.path().join("state");
        let w=Workspace::open(&root,&state).unwrap();let source=root.join("sample");
        fs::write(&source,b"old synthetic bytes").unwrap();let old=w.inspect("sample",None,true).unwrap();
        let id=file_key(&source,&fs::metadata(&source).unwrap());
        let stage_name=format!("restore-{}",new_id());let stage=w.work.join(&stage_name);
        let replacement=b"new synthetic bytes";fs::write(&stage,replacement).unwrap();
        let new=Entry{kind:"file".into(),hash:digest(replacement),size:replacement.len() as u64,..Entry::default()};
        let backup=format!("retired-{}",new_id());
        let h=crate::history_id::independent_history_id(&backup).unwrap();let occupied=w.work.join(format!("retired-{h}"));
        fs::write(&occupied,b"unrelated fixture").unwrap();
        let a=Apply{path:"sample".into(),old,new,stage:stage_name,backup:backup.clone()};
        assert!(w.apply(&a).is_err());
        assert_eq!(fs::read(&source).unwrap(),b"old synthetic bytes");
        assert_eq!(file_key(&source,&fs::metadata(&source).unwrap()),id);
        assert_eq!(fs::read(&stage).unwrap(),replacement);
        assert_eq!(fs::read(&occupied).unwrap(),b"unrelated fixture");
        assert!(!w.work.join(backup).exists());
    }
    #[test]
    fn apply_same_bytes_different_file_key_refuses_foreign_replacement(){
        let parent=tempfile::tempdir().unwrap();let root=parent.path().join("root");
        fs::create_dir(&root).unwrap();let state=parent.path().join("state");
        let w=Workspace::open(&root,&state).unwrap();let source=root.join("sample");
        let payload=b"identical bytes across replaced physical file";
        fs::write(&source,payload).unwrap();
        let old=w.inspect("sample",None,true).unwrap();
        assert!(!old.file_key.is_empty());
        let contender=root.join("contender.tmp");
        fs::write(&contender,payload).unwrap();
        fs::remove_file(&source).unwrap();
        fs::rename(&contender,&source).unwrap();
        let foreign=w.inspect("sample",None,true).unwrap();
        assert!(foreign.same(&old)&&foreign.file_key!=old.file_key);

        let stage_name=format!("restore-{}",new_id());
        let stage=w.work.join(&stage_name);
        fs::write(&stage,payload).unwrap();
        let same_byte_apply=Apply{
            path:"sample".into(),
            old:old.clone(),
            new:old.wire(),
            stage:stage_name,
            backup:format!("retired-{}",new_id()),
        };
        let err=w.apply(&same_byte_apply).expect_err("foreign same-byte file_key must not be accepted as unchanged");
        assert!(format!("{err:#}").contains("destination changed"),"unexpected err: {err:#}");
        assert_eq!(w.inspect("sample",None,true).unwrap().file_key,foreign.file_key);

        let non_retired_delete=Apply{
            path:"sample".into(),
            old,
            new:Entry::default(),
            stage:String::new(),
            backup:"rollback-non-retired.tmp".into(),
        };
        let err2=w.apply(&non_retired_delete).expect_err("foreign same-byte file_key must not be deleted");
        assert!(format!("{err2:#}").contains("destination changed"),"unexpected err2: {err2:#}");
        assert_eq!(fs::read(&source).unwrap(),payload);
    }
}


// Detached WPS session-cache authority preparation: this type does not itself
// expose a writer or read credential material. Only the exclusive Workspace
// owner can construct it; shared media/history clients cannot do so.
#[cfg(windows)]
#[doc(hidden)] pub struct WpsSessionCacheOwner{
    workspace:Workspace,
    root_id:String,
    work_id:String,
    state_id:String,
    leases:Vec<File>,
    work_lock:File,
    state_lock:File,
}
#[cfg(windows)]
#[doc(hidden)] pub fn ordinary_handle_identity(file:&File,directory:bool)->Result<String>{
    handle_identity(file,directory,||crate::cloud_native::is_local_excluded_handle(file))
}
/// `reparse` proves the one reparse point that the caller accepts.
#[cfg(windows)]
fn handle_identity(file:&File,directory:bool,reparse:impl FnOnce()->bool)->Result<String>{
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle,BY_HANDLE_FILE_INFORMATION};
    let mut info:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
    ensure!(unsafe{GetFileInformationByHandle(file.as_raw_handle() as _,&mut info)}!=0 &&
        info.dwFileAttributes&(0x1000|0x40000|0x400000)==0 &&
        (info.dwFileAttributes&0x400==0 || reparse()) &&
        ((info.dwFileAttributes&0x10)!=0)==directory &&
        (directory||info.nNumberOfLinks==1)&&info.dwVolumeSerialNumber!=0&&
        (info.nFileIndexHigh!=0||info.nFileIndexLow!=0),"ordinary handle identity unavailable");
    Ok(format!("{:08x}:{:08x}{:08x}",info.dwVolumeSerialNumber,info.nFileIndexHigh,info.nFileIndexLow))
}
/// New physical directory authority uses native FILE_ID_INFO (64-bit
/// volume + 128-bit object) instead of the legacy shell/registry ID64.
/// Retain the qualified ordinary directory handle while querying it.
#[cfg(windows)]
#[doc(hidden)] pub fn ordinary_directory_full_identity(path:&Path)->Result<String>{
    let file=ordinary_directory_lease(path)?;
    full_identity_of_qualified_directory(&file)
}
/// The same identity for the root of a workspace. Files On-Demand makes that
/// folder a reparse point of Cloud Filter. It is accepted only if Cloud Filter
/// itself names exactly this directory as a sync root registered by CloudSync.
/// A junction, a placeholder inside a root and the root of another provider
/// stay refused. The held handle denies renaming and deleting, and carries the
/// Cloud Filter tag itself, so the proof by path cannot follow a link and is
/// about the directory whose identity is returned.
#[cfg(windows)]
#[doc(hidden)] pub fn workspace_root_full_identity(path:&Path)->Result<String>{
    let file=directory_handle(path)?;
    let _=handle_identity(&file,true,||has_cloud_filter_tag(&file)&&crate::cloud_native::owned_root(path).unwrap_or(false))?;
    full_identity_of_qualified_directory(&file)
}
#[cfg(windows)]
pub(crate) fn directory_handle_identity_in_cloud_root(file:&File,root:&Path)->Result<String>{
    handle_identity(file,true,||has_cloud_filter_tag(file)&&crate::cloud_native::owned_root(root).unwrap_or(false))
}
#[cfg(windows)]
pub(crate) fn has_cloud_filter_tag(file:&File)->bool{
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::{Storage::FileSystem::{GetFileInformationByHandleEx,FILE_ATTRIBUTE_TAG_INFO,FileAttributeTagInfo},
        System::SystemServices::{IO_REPARSE_TAG_CLOUD,IO_REPARSE_TAG_CLOUD_MASK}};
    let mut info:FILE_ATTRIBUTE_TAG_INFO=unsafe{std::mem::zeroed()};
    (unsafe{GetFileInformationByHandleEx(file.as_raw_handle() as _,FileAttributeTagInfo,
        (&mut info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32)}!=0)
        &&info.ReparseTag&!IO_REPARSE_TAG_CLOUD_MASK==IO_REPARSE_TAG_CLOUD
}
/// Existing held parent: verify ordinary type, then query full native ID.
/// Path opener above already checks the handle, so its hot path is unchanged.
#[cfg(windows)]
#[doc(hidden)] pub fn ordinary_directory_full_identity_handle(file:&File)->Result<String>{
    let _=ordinary_handle_identity(file,true)?;
    full_identity_of_qualified_directory(file)
}
#[cfg(windows)]
#[inline]
fn full_identity_of_qualified_directory(file:&File)->Result<String>{
    use std::{os::windows::io::AsRawHandle,fmt::Write as _};
    use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandleEx,FileIdInfo,FILE_ID_INFO};
    let mut info:FILE_ID_INFO=unsafe{std::mem::zeroed()};
    ensure!(unsafe{GetFileInformationByHandleEx(file.as_raw_handle() as _,FileIdInfo,
        (&mut info as *mut FILE_ID_INFO).cast(),std::mem::size_of::<FILE_ID_INFO>() as u32)}!=0
        &&info.VolumeSerialNumber!=0&&info.FileId.Identifier!=[0;16],"native directory FILE_ID_INFO unavailable");
    let mut result=format!("{:016x}:",info.VolumeSerialNumber);
    for byte in info.FileId.Identifier{write!(&mut result,"{byte:02x}").expect("write String");}
    Ok(result)
}
#[cfg(all(test,windows))]
#[test]
fn native_directory_full_identity_distinguishes_replacement()->Result<()>{
    let d=tempfile::tempdir()?;let p=d.path().join("first");let moved=d.path().join("moved");
    fs::create_dir(&p)?;let first=ordinary_directory_full_identity(&p)?;
    assert_eq!(first.len(),49);
    let held=ordinary_directory_lease(&p)?;assert_eq!(ordinary_directory_full_identity_handle(&held)?,first);drop(held);
    fs::rename(&p,&moved)?;
    assert_eq!(ordinary_directory_full_identity(&moved)?,first);
    fs::create_dir(&p)?;assert_ne!(ordinary_directory_full_identity(&p)?,first);Ok(())
}
#[cfg(windows)]
#[doc(hidden)] pub fn ordinary_directory_lease(path:&Path)->Result<File>{
    let file=directory_handle(path)?;
    let _=ordinary_handle_identity(&file,true)?;
    Ok(file)
}
/// Holds the name of a directory. The caller still has to qualify the handle.
#[cfg(windows)]
fn directory_handle(path:&Path)->Result<File>{
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS,FILE_FLAG_OPEN_REPARSE_POINT,FILE_LIST_DIRECTORY,FILE_READ_ATTRIBUTES,FILE_SHARE_READ,FILE_SHARE_WRITE};
    // Attribute-only handles do not enforce the no-delete share mode.
    Ok(fs::OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES|FILE_LIST_DIRECTORY)
        .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).open(path)?)
}
#[cfg(windows)]
fn wps_session_lock_name_lease(path:&Path,original:&File)->Result<File>{
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT,FILE_READ_DATA,FILE_READ_ATTRIBUTES,FILE_SHARE_READ,FILE_SHARE_WRITE};
    let file=fs::OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES|FILE_READ_DATA)
        .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
    ensure!(ordinary_handle_identity(&file,false)?==ordinary_handle_identity(original,false)?,
        "WPS session exclusive lock identity changed");Ok(file)
}
#[cfg(windows)]
impl WpsSessionCacheOwner{
    #[doc(hidden)] pub fn verify(&self)->Result<()>{
        self.workspace.verify()?;
        ensure!(!self.leases.is_empty(),"WPS session ancestor lease unavailable");
        for lease in &self.leases{let _=ordinary_handle_identity(lease,true)?;}
        for path in [&self.workspace.root,&self.workspace.work,&self.workspace.state]{
            crate::managed_local_security::local_ntfs(path)?;
        }
        ensure!(crate::managed_local_security::identity(&self.workspace.root,true)?==self.root_id &&
            crate::managed_local_security::identity(&self.workspace.work,true)?==self.work_id &&
            crate::managed_local_security::identity(&self.workspace.state,true)?==self.state_id,
            "WPS session state owner changed");
        crate::managed_local_security::private_dir(&self.workspace.state)?;
        let locks=self.workspace._locks.as_ref().context("WPS session exclusive state lock absent")?;
        ensure!(ordinary_handle_identity(&self.work_lock,false)?==ordinary_handle_identity(&locks.0,false)?&&
            ordinary_handle_identity(&self.state_lock,false)?==ordinary_handle_identity(&locks.1,false)?,
            "WPS session exclusive work or state lock changed");
        Ok(())
    }
    // These identities are non-secret physical witnesses, not a grant by
    // themselves. Future SDK cache methods must still call verify while the
    // owner object and all exclusive locks/ancestor handles are retained.
    #[doc(hidden)] pub fn hold_seed_only_child_directory(&self,path:&Path)->Result<File>{
        self.verify()?;
        ensure!(path.parent()==Some(self.workspace.root.as_path()),"saved-seed publication parent outside qualified root");
        let lease=ordinary_directory_lease(path)?;
        ensure!(ordinary_handle_identity(&lease,true)?==crate::managed_local_security::identity(path,true)?,
            "saved-seed publication parent changed");
        Ok(lease)
    }
    pub(crate) fn physical_scope(&self)->Result<(&str,&str)>{
        self.verify()?;Ok((&self.root_id,&self.state_id))
    }
}

#[cfg(all(windows,test))]
#[test]
fn saved_seed_only_owner_holds_directory_and_lock_names_until_drop()->Result<()>{
    let scope=tempfile::tempdir()?;
    let parent=scope.path().join("parent");
    fs::create_dir(&parent)?;
    let root=parent.join("files");
    let state=parent.join("index");
    fs::create_dir(&root)?;
    crate::managed_local_security::create_private(&state)?;
    let child=root.join("selection");
    fs::create_dir(&child)?;
    // Exercise both fresh and existing lock preflight without opening any session.
    for _ in 0..2{
        let (workspace,owner)=Workspace::open_existing_wps_seed_only(&root,&state)?;
        let held=owner.hold_seed_only_child_directory(&child.canonicalize()?)?;
        let names=[child.clone(),state.join("instance.lock"),workspace.work.join("instance.lock"),
            workspace.work.clone(),state.clone(),root.clone(),parent.clone()];
        let moved=scope.path().join("moved");
        for path in &names{
            let err=fs::rename(path,&moved).expect_err("held WPS workspace name could be moved");
            assert!(matches!(err.raw_os_error(),Some(32|5)),"{path:?}: {err}");
            owner.verify()?;
        }
        drop(held);
        drop(owner);
        drop(workspace);
        for path in &names{
            fs::rename(path,&moved)?;
            fs::rename(&moved,path)?;
        }
    }
    Ok(())
}

/// Windows Native Client single-inode download replacement and old-history
/// retirement adapter over the shared `NativeReplacementReservation` /
/// `NativeReplacementIntent` / `ReplacementJournal` (`state.db`) contract.
///
/// Guarantees:
/// - Zero full-file secondary copies of either old or new content:
///   `old_active_inode == archived_history_inode` and
///   `received_stage_inode == new_active_inode`.
/// - Explicit same-volume NTFS, non-reparse ancestry, owner/ACL, DELETE
///   admission, no-clobber, and pending-overlap qualification before any
///   mutation; unsupported, cross-volume, or wrong-ACL paths HOLD without
///   falling back to `independent_history_copy`.
/// - History ON retains the retired original inode at `.cloudsync-work/retired-<id>`
///   with a protected private ACL; history OFF still retires safely through
///   `Phase::Committed` + `Phase::Projected` and disposes only that exact
///   verified inode post-projection via held-handle deletion.
#[cfg(windows)]
#[doc(hidden)]
pub mod native_client_replacement {
    use super::{
        digest, new_id, ordinary_directory_full_identity, valid_hash, valid_path, Apply, Entry,
        Manifest, Workspace,
    };
    use crate::history_id::{
        native_client_replacement_op, native_client_replacement_stage, no_history_backup_name,
        single_inode_history_id,
    };
    use crate::managed_local_security as security;
    use crate::native_replacement::{
        self, NativeBoundCandidate, NativeCandidateProvenance, NativeReplacementIntent,
        NativeReplacementReceipt, NativeReplacementReservation,
    };
    use crate::native_replacement_journal::{Phase, ReplacementJournal};
    use anyhow::{ensure, Context, Result};
    use serde::{Deserialize, Serialize};
    use std::{
        fmt,
        fs::{self, File},
        path::{Path, PathBuf},
    };

    const BASIS_KIND: &str = "native-client-download-v1";

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum ClientReplacementHoldReason {
        CrossVolume {
            work_volume: String,
            target_volume: String,
        },
        UnqualifiedPath {
            detail: String,
        },
        WrongAclOrOwner {
            detail: String,
        },
    }

    impl fmt::Display for ClientReplacementHoldReason {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::CrossVolume {
                    work_volume,
                    target_volume,
                } => write!(
                    f,
                    "native client single-inode replacement HOLD: cross-volume path (work_volume={work_volume}, target_volume={target_volume}); refusing full-file copy fallback"
                ),
                Self::UnqualifiedPath { detail } => write!(
                    f,
                    "native client single-inode replacement HOLD: unqualified or reparse path ({detail}); refusing full-file copy fallback"
                ),
                Self::WrongAclOrOwner { detail } => write!(
                    f,
                    "native client single-inode replacement HOLD: unsupported owner or ACL ({detail}); refusing full-file copy fallback"
                ),
            }
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ClientReplacementHoldError(pub ClientReplacementHoldReason);

    impl fmt::Display for ClientReplacementHoldError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.0.fmt(f)
        }
    }

    impl std::error::Error for ClientReplacementHoldError {}

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct ClientDownloadReplacementBasis {
        pub kind: String,
        pub path: String,
        pub backup: String,
        pub history_id: String,
        pub keep_history: bool,
        pub old_hash: String,
        pub old_size: u64,
        pub old_file_key: String,
        pub new_hash: String,
        pub new_size: u64,
        pub new_revision: u64,
    }

    pub struct PreparedClientStage {
        pub op: String,
        pub basis: ClientDownloadReplacementBasis,
        pub reservation: NativeReplacementReservation<serde_json::Value>,
        pub bound: NativeBoundCandidate,
        pub exclusive: cloudsync_transfer_io::file::Exclusive,
        pub stage_path: PathBuf,
    }

    fn owner_check(w: &Workspace) -> Result<()> {
        w.require_exclusive_owner()?;
        w.verify()
    }

    pub fn scope(w: &Workspace) -> Result<String> {
        owner_check(w)?;
        // The root may be the sync root of Files On-Demand, the index never is.
        let physical = super::workspace_root_full_identity(&w.root)?;
        let state = ordinary_directory_full_identity(&w.state)?;
        let value = digest(&serde_json::to_vec(&(
            "native-client-replacement-v1",
            physical,
            state,
        ))?);
        owner_check(w)?;
        Ok(value)
    }

    pub fn open_journal(w: &Workspace, create: bool) -> Result<Option<ReplacementJournal>> {
        let s = scope(w)?;
        let Some(conn) = crate::owned_workspace_state::open_owned_workspace_state(w, create)? else {
            return Ok(None);
        };
        if create {
            Ok(Some(ReplacementJournal::open(conn, &s)?))
        } else {
            ReplacementJournal::open_existing_module(conn, &s)
        }
    }

    fn volume_prefix(full_id: &str) -> Result<&str> {
        let (vol, obj) = full_id
            .split_once(':')
            .context("native full identity missing volume separator")?;
        ensure!(
            vol.len() == 16
                && obj.len() == 32
                && vol.bytes().any(|b| b != b'0')
                && obj.bytes().any(|b| b != b'0'),
            "invalid native full identity"
        );
        Ok(vol)
    }

    /// Explicit same-volume qualification using 64-bit NTFS `VolumeSerialNumber`.
    /// Cross-volume paths HOLD explicitly and never fall back to full copy.
    pub fn verify_same_volume_ids(
        work_full_id: &str,
        target_parent_full_id: &str,
        target_file_full_id: &str,
    ) -> Result<()> {
        let work_vol = volume_prefix(work_full_id)?;
        let parent_vol = volume_prefix(target_parent_full_id)?;
        if work_vol != parent_vol {
            return Err(ClientReplacementHoldError(
                ClientReplacementHoldReason::CrossVolume {
                    work_volume: work_vol.to_owned(),
                    target_volume: parent_vol.to_owned(),
                },
            )
            .into());
        }
        let file_vol = volume_prefix(target_file_full_id)?;
        if work_vol != file_vol {
            return Err(ClientReplacementHoldError(
                ClientReplacementHoldReason::CrossVolume {
                    work_volume: work_vol.to_owned(),
                    target_volume: file_vol.to_owned(),
                },
            )
            .into());
        }
        Ok(())
    }

    /// Explicitly qualify same-volume NTFS, ordinary non-reparse ancestry,
    /// current-user owner/ACL compatibility, and absence of overlapping
    /// unsettled native replacement intents before reserving any stage.
    pub fn qualify_same_volume_replacement(
        w: &Workspace,
        rel_path: &str,
        old: &Entry,
        new: &Entry,
    ) -> Result<()> {
        owner_check(w)?;
        ensure!(
            valid_path(rel_path)
                && old.kind == "file"
                && new.kind == "file"
                && old.valid()
                && new.valid()
                && !old.same(new)
                && !old.file_key.is_empty(),
            "native client replacement requires distinct existing ordinary file"
        );
        let work_full = ordinary_directory_full_identity(&w.work).map_err(|e| {
            anyhow::Error::new(ClientReplacementHoldError(
                ClientReplacementHoldReason::UnqualifiedPath {
                    detail: format!("work directory: {e:#}"),
                },
            ))
        })?;
        security::local_ntfs(&w.work).map_err(|e| {
            anyhow::Error::new(ClientReplacementHoldError(
                ClientReplacementHoldReason::UnqualifiedPath {
                    detail: format!("work volume: {e:#}"),
                },
            ))
        })?;
        let mut cursor = w.root.clone();
        let mut parent_full = ordinary_directory_full_identity(&cursor).map_err(|e| {
            anyhow::Error::new(ClientReplacementHoldError(
                ClientReplacementHoldReason::UnqualifiedPath {
                    detail: format!("workspace root: {e:#}"),
                },
            ))
        })?;
        security::local_ntfs(&cursor).map_err(|e| {
            anyhow::Error::new(ClientReplacementHoldError(
                ClientReplacementHoldReason::UnqualifiedPath {
                    detail: format!("workspace volume: {e:#}"),
                },
            ))
        })?;
        let parts: Vec<&str> = rel_path.split('/').collect();
        for part in &parts[..parts.len() - 1] {
            cursor.push(part);
            let meta = fs::symlink_metadata(&cursor).map_err(|e| {
                anyhow::Error::new(ClientReplacementHoldError(
                    ClientReplacementHoldReason::UnqualifiedPath {
                        detail: format!("parent metadata: {e}"),
                    },
                ))
            })?;
            use std::os::windows::fs::MetadataExt;
            if !meta.is_dir()
                || meta.file_type().is_symlink()
                || meta.file_attributes() & 0x400 != 0
            {
                return Err(ClientReplacementHoldError(
                    ClientReplacementHoldReason::UnqualifiedPath {
                        detail: format!(
                            "reparse or non-ordinary directory ancestor (attrs=0x{:08x})",
                            meta.file_attributes()
                        ),
                    },
                )
                .into());
            }
            security::local_ntfs(&cursor).map_err(|e| {
                anyhow::Error::new(ClientReplacementHoldError(
                    ClientReplacementHoldReason::UnqualifiedPath {
                        detail: format!("parent volume: {e:#}"),
                    },
                ))
            })?;
            parent_full = ordinary_directory_full_identity(&cursor).map_err(|e| {
                anyhow::Error::new(ClientReplacementHoldError(
                    ClientReplacementHoldReason::UnqualifiedPath {
                        detail: format!("parent identity: {e:#}"),
                    },
                ))
            })?;
            let work_vol = volume_prefix(&work_full)?;
            let dir_vol = volume_prefix(&parent_full)?;
            if work_vol != dir_vol {
                return Err(ClientReplacementHoldError(
                    ClientReplacementHoldReason::CrossVolume {
                        work_volume: work_vol.to_owned(),
                        target_volume: dir_vol.to_owned(),
                    },
                )
                .into());
            }
        }
        let target_path = cursor.join(parts.last().context("missing target leaf")?);
        let tmeta = fs::symlink_metadata(&target_path)?;
        use std::os::windows::fs::MetadataExt;
        if !tmeta.is_file()
            || tmeta.file_type().is_symlink()
            || tmeta.file_attributes() & (0x400 | 0x1000 | 0x40000 | 0x400000) != 0
        {
            return Err(ClientReplacementHoldError(
                ClientReplacementHoldReason::UnqualifiedPath {
                    detail: format!(
                        "target is not an ordinary resident file (attrs=0x{:08x})",
                        tmeta.file_attributes()
                    ),
                },
            )
            .into());
        }
        security::take_over_from_administrators(&target_path,old.size,&old.hash,&old.file_key).map_err(|e| {
            anyhow::Error::new(ClientReplacementHoldError(
                ClientReplacementHoldReason::WrongAclOrOwner {
                    detail: format!("{e:#}"),
                },
            ))
        })?;
        let opened = security::open_regular_read(&target_path).map_err(|e| {
            anyhow::Error::new(ClientReplacementHoldError(
                ClientReplacementHoldReason::UnqualifiedPath {
                    detail: format!("open target: {e:#}"),
                },
            ))
        })?;
        let target_full = security::full_file_identity_handle(&opened).map_err(|e| {
            anyhow::Error::new(ClientReplacementHoldError(
                ClientReplacementHoldReason::UnqualifiedPath {
                    detail: format!("target identity: {e:#}"),
                },
            ))
        })?;
        verify_same_volume_ids(&work_full, &parent_full, &target_full)?;
        security::acl_fingerprint_handle(&opened).map_err(|e| {
            anyhow::Error::new(ClientReplacementHoldError(
                ClientReplacementHoldReason::WrongAclOrOwner {
                    detail: format!("{e:#}"),
                },
            ))
        })?;
        security::history_acl_plan(&opened).map_err(|e| {
            anyhow::Error::new(ClientReplacementHoldError(
                ClientReplacementHoldReason::WrongAclOrOwner {
                    detail: format!("{e:#}"),
                },
            ))
        })?;
        drop(opened);
        require_path_clear(w, rel_path)
    }

    /// The CF route needs the same durable path-overlap admission before
    /// reverting an exact resident placeholder into its ordinary inode.
    pub fn require_path_clear(w: &Workspace, rel_path: &str) -> Result<()> {
        let s = scope(w)?;
        if let Some(conn) = crate::owned_workspace_state::open_owned_workspace_state(w, false)? {
            ReplacementJournal::require_path_clear_existing(&conn, &s, rel_path)?;
        }
        Ok(())
    }

    pub fn prepare_candidate(
        w: &Workspace,
        rel_path: &str,
        old: &Entry,
        new: &Entry,
        keep_history: bool,
    ) -> Result<PreparedClientStage> {
        qualify_same_volume_replacement(w, rel_path, old, new)?;
        let raw_id = new_id();
        let backup = if keep_history {
            format!("retired-{raw_id}")
        } else {
            no_history_backup_name(&raw_id).context("invalid no-history backup identifier")?
        };
        let (history_id, resolved_keep) =
            single_inode_history_id(&backup).context("invalid single-inode history identifier")?;
        ensure!(resolved_keep == keep_history, "history mode mismatch");
        let op = digest(&serde_json::to_vec(&(
            "native-client-download-op-v1",
            rel_path,
            &old.file_key,
            &old.hash,
            &new.hash,
            &raw_id,
        ))?);
        let basis = ClientDownloadReplacementBasis {
            kind: BASIS_KIND.into(),
            path: rel_path.into(),
            backup,
            history_id: history_id.clone(),
            keep_history,
            old_hash: old.hash.clone(),
            old_size: old.size,
            old_file_key: old.file_key.clone(),
            new_hash: new.hash.clone(),
            new_size: new.size,
            new_revision: new.revision,
        };
        let canonical = serde_json::to_value(&basis)?;
        let s = scope(w)?;
        let authority = || owner_check(w);
        let reservation = NativeReplacementReservation::capture(
            &w.root,
            &w.work,
            &s,
            &op,
            rel_path,
            &history_id,
            old,
            canonical,
            &authority,
        )?;
        let mut journal =
            open_journal(w, true)?.context("shared state.db replacement journal unavailable")?;
        reservation.reserve_name(&mut journal)?;
        let (exclusive, bound, stage_path) =
            reservation.create_candidate(&mut journal, &authority)?;
        let work_full = ordinary_directory_full_identity(&w.work)?;
        let parent_full = ordinary_directory_full_identity(
            stage_path.parent().context("stage parent missing")?,
        )?;
        let stage_full = security::full_file_identity_handle(&exclusive)?;
        verify_same_volume_ids(&work_full, &parent_full, &stage_full)?;
        Ok(PreparedClientStage {
            op,
            basis,
            reservation,
            bound,
            exclusive,
            stage_path,
        })
    }

    /// Cleanly dispose only an exact bound unpublished candidate (`phase == -1`)
    /// before any publication dispatch, releasing `target_guard` to `phase = -3`.
    /// Unknown or already-sealed candidates are retained without modification.
    pub fn discard_unpublished(w: &Workspace, stage: PreparedClientStage) -> Result<()> {
        let physical = security::full_file_identity_handle(&stage.exclusive)?;
        let private_acl = security::acl_fingerprint_handle(&stage.exclusive)?;
        ensure!(
            stage.bound.matches_bound_identity(&physical, &private_acl),
            "unpublished client candidate identity changed"
        );
        drop(stage.exclusive);
        let mut journal =
            open_journal(w, false)?.context("shared state.db replacement journal absent")?;
        let authority = || owner_check(w);
        stage.reservation.discard_bound_unpublished(
            &mut journal,
            &physical,
            &private_acl,
            &authority,
        )
    }

    /// Seal a completely downloaded candidate into durable `Phase::Prepared (0)`.
    /// If pre-seal validation fails (e.g., external mutation/replacement of the
    /// old target during download), disposes the exact unpublished stage if it
    /// is still bound and private, and returns the original error.
    pub fn seal_candidate(
        w: &Workspace,
        stage: PreparedClientStage,
        manifest: &Manifest,
    ) -> Result<(String, NativeReplacementIntent)> {
        let physical = security::full_file_identity_handle(&stage.exclusive)?;
        let private_acl = security::acl_fingerprint_handle(&stage.exclusive)?;
        let mut journal =
            open_journal(w, false)?.context("shared state.db replacement journal absent")?;
        let authority = || owner_check(w);
        if let Err(err) = stage.exclusive.sync_all() {
            drop(stage.exclusive);
            let _ = stage.reservation.discard_bound_unpublished(
                &mut journal,
                &physical,
                &private_acl,
                &authority,
            );
            return Err(err.into());
        }
        match stage.reservation.seal_candidate_manifest(
            &mut journal,
            &stage.bound,
            &stage.exclusive,
            manifest,
            &authority,
        ) {
            Ok(intent) => {
                drop(stage.exclusive);
                let token = native_client_replacement_stage(&stage.op)
                    .context("invalid native client replacement stage token")?;
                Ok((token, intent))
            }
            Err(err) => {
                drop(stage.exclusive);
                // Safe best-effort cleanup ONLY if still phase -1 with exact private ACL.
                let _ = stage.reservation.discard_bound_unpublished(
                    &mut journal,
                    &physical,
                    &private_acl,
                    &authority,
                );
                Err(err)
            }
        }
    }

    pub fn load_prepared_basis_and_intent(
        w: &Workspace,
        op: &str,
        rel_path: &str,
    ) -> Result<(ClientDownloadReplacementBasis, NativeReplacementIntent, Phase)> {
        let journal =
            open_journal(w, false)?.context("shared state.db replacement journal absent")?;
        let (reservation, _, _) = journal
            .inspect_candidate::<NativeReplacementReservation<serde_json::Value>, NativeBoundCandidate>(
                op, rel_path,
            )?;
        let basis: ClientDownloadReplacementBasis =
            serde_json::from_value(reservation.remote_basis().clone())?;
        ensure!(
            basis.kind == BASIS_KIND && basis.path == rel_path,
            "client replacement durable basis differs"
        );
        let record = journal.load::<NativeReplacementIntent, NativeReplacementReceipt>(op, rel_path)?;
        Ok((basis, record.intent, record.phase))
    }

    pub fn execute_or_recover(
        w: &Workspace,
        a: &Apply,
        after_phase: &mut dyn FnMut(Phase) -> Result<()>,
    ) -> Result<(
        NativeReplacementIntent,
        NativeReplacementReceipt,
        ClientDownloadReplacementBasis,
    )> {
        owner_check(w)?;
        let op = native_client_replacement_op(&a.stage)
            .context("invalid native client replacement stage token")?;
        let (expected_history_id, expected_keep_history) =
            single_inode_history_id(&a.backup).context("invalid single-inode backup name")?;
        let mut journal =
            open_journal(w, false)?.context("shared state.db replacement journal absent")?;
        let (reservation, _, _) = journal
            .inspect_candidate::<NativeReplacementReservation<serde_json::Value>, NativeBoundCandidate>(
                op, &a.path,
            )?;
        let basis: ClientDownloadReplacementBasis =
            serde_json::from_value(reservation.remote_basis().clone())?;
        ensure!(
            basis.kind == BASIS_KIND
                && basis.path == a.path
                && basis.backup == a.backup
                && basis.history_id == expected_history_id
                && basis.keep_history == expected_keep_history
                && basis.old_hash == a.old.hash
                && basis.old_size == a.old.size
                && basis.old_file_key == a.old.file_key
                && basis.new_hash == a.new.hash
                && basis.new_size == a.new.size,
            "native client replacement Apply basis differs from durable journal"
        );
        let record =
            journal.load::<NativeReplacementIntent, NativeReplacementReceipt>(op, &a.path)?;
        let history_leaf = format!("retired-{expected_history_id}");
        record
            .intent
            .validate_projection(op, &a.path, &history_leaf, &a.old, &a.new)?;
        let authority = || owner_check(w);
        let receipt = record.intent.recover(&mut journal, &authority, after_phase)?;
        Ok((record.intent, receipt, basis))
    }

    fn receipt_archive_witness(
        receipt: &NativeReplacementReceipt,
    ) -> Result<(String, String, String, String, u64, String)> {
        let v = serde_json::to_value(receipt)?;
        let leaf = v
            .get("old_history_leaf")
            .and_then(|x| x.as_str())
            .context("receipt missing old_history_leaf")?
            .to_owned();
        let old = v
            .get("old_archived")
            .context("receipt missing old_archived")?;
        let full_id = old
            .get("full_id")
            .and_then(|x| x.as_str())
            .context("receipt missing old_archived.full_id")?
            .to_owned();
        let legacy_key = old
            .get("legacy_key")
            .and_then(|x| x.as_str())
            .context("receipt missing old_archived.legacy_key")?
            .to_owned();
        let acl = old
            .get("acl")
            .and_then(|x| x.as_str())
            .context("receipt missing old_archived.acl")?
            .to_owned();
        let bytes = old
            .get("bytes")
            .and_then(|x| x.as_u64())
            .context("receipt missing old_archived.bytes")?;
        let b3 = old
            .get("b3")
            .and_then(|x| x.as_str())
            .context("receipt missing old_archived.b3")?
            .to_owned();
        Ok((leaf, full_id, legacy_key, acl, bytes, b3))
    }

    /// Extract canonical `(old_archived_full_id, new_visible_full_id, old_history_leaf)`
    /// from a committed `NativeReplacementReceipt`.
    pub fn receipt_native_identities(
        receipt: &NativeReplacementReceipt,
    ) -> Result<(String, String, String)> {
        let v = serde_json::to_value(receipt)?;
        let old_id = v
            .pointer("/old_archived/full_id")
            .and_then(|x| x.as_str())
            .context("receipt missing old_archived.full_id")?
            .to_owned();
        let new_id = v
            .pointer("/new_visible/full_id")
            .and_then(|x| x.as_str())
            .context("receipt missing new_visible.full_id")?
            .to_owned();
        let leaf = v
            .get("old_history_leaf")
            .and_then(|x| x.as_str())
            .context("receipt missing old_history_leaf")?
            .to_owned();
        Ok((old_id, new_id, leaf))
    }

    fn dispose_committed_no_history_archive(
        w: &Workspace,
        receipt: &NativeReplacementReceipt,
    ) -> Result<()> {
        owner_check(w)?;
        let (leaf, full_id, _legacy_key, acl, bytes, _b3) = receipt_archive_witness(receipt)?;
        let archive_path = w.work.join(&leaf);
        match fs::symlink_metadata(&archive_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        let _parent = super::ordinary_directory_lease(&w.work)?;
        let held = security::open_move_locked(&archive_path, false)?;
        ensure!(
            security::full_file_identity_handle(&held)? == full_id
                && security::acl_fingerprint_handle(&held)? == acl
                && held.metadata()?.len() == bytes,
            "committed no-history retired archive identity or ACL changed; retained"
        );
        security::locked_path_matches(&held, &archive_path)?;
        security::delete_locked(&held)?;
        drop(held);
        ensure!(
            fs::symlink_metadata(&archive_path)
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
            "committed no-history retired archive absence not confirmed"
        );
        super::sync_dir(&w.work)?;
        owner_check(w)?;
        Ok(())
    }

    pub fn mark_projected_and_finalize(
        w: &Workspace,
        op: &str,
        rel_path: &str,
        receipt: &NativeReplacementReceipt,
        projection_digest: &str,
        keep_history: bool,
    ) -> Result<()> {
        owner_check(w)?;
        ensure!(valid_hash(projection_digest), "invalid projection digest");
        let mut journal =
            open_journal(w, false)?.context("shared state.db replacement journal absent")?;
        let record =
            journal.load::<NativeReplacementIntent, NativeReplacementReceipt>(op, rel_path)?;
        ensure!(
            record.receipt.as_ref() == Some(receipt),
            "native client replacement receipt differs at projection"
        );
        if record.phase == Phase::Projected {
            ensure!(
                record.projection.as_deref() == Some(projection_digest),
                "native client replacement projection digest differs"
            );
        } else {
            journal.projected(op, receipt, projection_digest)?;
        }
        drop(journal);
        if !keep_history {
            dispose_committed_no_history_archive(w, receipt)?;
        }
        Ok(())
    }

    /// Verify that `target` (`.cloudsync-work/retired-<id>`) holding `file`
    /// with `id == expected.file_key && links == 1` is genuinely the durably
    /// committed single-inode retired archive recorded in `ReplacementJournal`.
    pub fn is_committed_single_inode_archive(
        w: &Workspace,
        target: &Path,
        file: &File,
        expected: &Entry,
    ) -> Result<bool> {
        if target.parent() != Some(w.work.as_path()) || w.is_shared_observation() {
            return Ok(false);
        }
        let Some(leaf) = target.file_name().and_then(|s| s.to_str()) else {
            return Ok(false);
        };
        if crate::history_id::backup_id(leaf).is_none() {
            return Ok(false);
        }
        let Some(journal) = open_journal(w, false)? else {
            return Ok(false);
        };
        let actual_full = security::full_file_identity_handle(file)?;
        let actual_acl = security::acl_fingerprint_handle(file)?;
        security::locked_path_matches(file, target)?;
        let mut after = String::new();
        loop {
            let page = journal.active_target_page(&after)?;
            if page.is_empty() {
                break;
            }
            for (op, rel_path) in page {
                after = op.clone();
                let Ok(record) =
                    journal.load::<NativeReplacementIntent, NativeReplacementReceipt>(&op, &rel_path)
                else {
                    continue;
                };
                if record.phase != Phase::Committed {
                    continue;
                }
                if record.intent.history_leaf_for_projection() != leaf {
                    continue;
                }
                let Some(receipt) = record.receipt.as_ref() else {
                    continue;
                };
                let (r_leaf, r_full, r_legacy, r_acl, r_bytes, r_b3) =
                    receipt_archive_witness(receipt)?;
                if r_leaf == leaf
                    && r_full == actual_full
                    && r_legacy == expected.file_key
                    && r_acl == actual_acl
                    && r_bytes == expected.size
                    && r_b3 == expected.hash
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    pub fn observe_owned_candidate(w: &Workspace, path: &Path) -> Result<bool> {
        if !native_replacement::is_target_parent_candidate_name(path) {
            return Ok(false);
        }
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        let Ok(s) = scope(w) else {
            return Ok(false);
        };
        match native_replacement::inspect_existing_target_parent_candidate(w, &s, path)? {
            NativeCandidateProvenance::OwnedActive => Ok(true),
            NativeCandidateProvenance::NotTransactionName => Ok(false),
            NativeCandidateProvenance::UnqualifiedRetain => Ok(false),
        }
    }

    /// Reconcile any `Phase::Committed (7)` client replacement records whose
    /// `index.db` settlement completed via `Index::recover` after a crash.
    pub fn reconcile_committed_projections<F>(
        w: &Workspace,
        has_pending: bool,
        mut history_row_verified: F,
    ) -> Result<usize>
    where
        F: FnMut(&str, &ClientDownloadReplacementBasis) -> Result<bool>,
    {
        if has_pending {
            return Ok(0);
        }
        let Some(journal) = open_journal(w, false)? else {
            return Ok(0);
        };
        let mut to_project = Vec::new();
        let mut after = String::new();
        loop {
            let page = journal.active_target_page(&after)?;
            if page.is_empty() {
                break;
            }
            for (op, rel_path) in page {
                after = op.clone();
                let Ok((reservation, _, phase_i64)) = journal.inspect_candidate::<
                    NativeReplacementReservation<serde_json::Value>,
                    NativeBoundCandidate,
                >(&op, &rel_path) else {
                    continue;
                };
                if phase_i64 != Phase::Committed as i64 {
                    continue;
                }
                let Ok(basis) =
                    serde_json::from_value::<ClientDownloadReplacementBasis>(reservation.remote_basis().clone())
                else {
                    continue;
                };
                if basis.kind != BASIS_KIND {
                    continue;
                }
                let record =
                    journal.load::<NativeReplacementIntent, NativeReplacementReceipt>(&op, &rel_path)?;
                if record.phase != Phase::Committed {
                    continue;
                }
                let Some(receipt) = record.receipt else {
                    continue;
                };
                if basis.keep_history && !history_row_verified(&basis.history_id, &basis)? {
                    continue;
                }
                let projection_digest = digest(&serde_json::to_vec(&(
                    "native-client-recovered-projection-v1",
                    &op,
                    &rel_path,
                    &receipt,
                ))?);
                to_project.push((op, rel_path, receipt, projection_digest, basis.keep_history));
            }
        }
        drop(journal);
        let mut count = 0usize;
        for (op, rel_path, receipt, projection_digest, keep_history) in to_project {
            mark_projected_and_finalize(
                w,
                &op,
                &rel_path,
                &receipt,
                &projection_digest,
                keep_history,
            )?;
            count += 1;
        }
        Ok(count)
    }
}

/// Unix existing-target overwrite, deletion, and in-place history retirement
/// qualification gate and durable `(dev, ino)` recovery state machine.
///
/// Ordinary Unix user directories cannot prove OS-enforced atomic
/// target-identity CAS or absence of external same-UID writers/mmaps: neither
/// advisory `flock`, same UID, `0o700` mode, plain `rename`, nor CoW proves
/// immutable history or atomic target-version CAS. Those workspaces MUST HOLD
/// without falling back to full-file copies (`independent_history_copy`).
///
/// When a dedicated server namespace IS explicitly qualified by OS boundary
/// (`UnixTargetIsolation::DedicatedNamespaceQualified`), this module executes
/// zero-copy descriptor-relative `renameat2(RENAME_NOREPLACE)` /
/// `renameatx_np(RENAME_EXCL)` retirement and publication bound to the shared
/// `ReplacementJournal` (`state.db`), preserving exact `(dev, ino)` identities
/// and verifying full BLAKE3 readback at every commit boundary.
#[cfg(unix)]
#[doc(hidden)]
pub mod unix_native_retirement {
    use super::{digest, valid_hash, valid_path, Entry, Workspace};
    use crate::native_replacement_journal::{Phase, ReplacementJournal};
    use crate::rename::rename_no_replace_at;
    use anyhow::{bail, ensure, Context, Result};
    use serde::{Deserialize, Serialize};
    use std::{
        ffi::CString,
        fmt,
        fs::{File, Metadata, OpenOptions, Permissions},
        io::ErrorKind,
        mem::MaybeUninit,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::{
                ffi::OsStrExt,
                fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
            },
        },
        path::Path,
        time::UNIX_EPOCH,
    };

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum UnixTargetIsolation {
        /// Standard shared-UID Unix workspace. Advisory `flock`, same UID,
        /// `0o700` mode, plain `rename`, and CoW do NOT prove atomic
        /// target-identity CAS or exclude open same-UID writers/mmaps.
        /// Qualification MUST return `Hold(NoAtomicTargetIdentityCas)`.
        OrdinarySharedUid,
        /// Explicitly qualified dedicated server namespace where OS isolation
        /// (dedicated service UID / mount namespace / isolated test harness)
        /// excludes external same-UID writers and mmaps.
        DedicatedNamespaceQualified,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum UnixOverwriteHoldReason {
        UnsupportedNoClobberRename,
        NoAtomicTargetIdentityCas,
        CrossVolume { work_dev: u64, target_dev: u64 },
        UnqualifiedParent { detail: String },
        ForeignOrMultiLinkedTarget { detail: String },
        NonEmptyDirectory,
        TargetChangedOrWriterActive { detail: String },
        InodeReuseUnprovable { detail: String },
    }

    impl fmt::Display for UnixOverwriteHoldReason {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::UnsupportedNoClobberRename => f.write_str(
                    "Unix in-place retirement HOLD: OS lacks atomic descriptor-relative no-clobber rename",
                ),
                Self::NoAtomicTargetIdentityCas => f.write_str(
                    "Unix in-place retirement HOLD: ordinary shared-UID directory cannot prove OS-enforced atomic target-identity CAS or writer/mmap isolation; refusing full-file copy fallback",
                ),
                Self::CrossVolume { work_dev, target_dev } => write!(
                    f,
                    "Unix in-place retirement HOLD: cross-volume staging/target (work_dev={work_dev}, target_dev={target_dev})"
                ),
                Self::UnqualifiedParent { detail } => {
                    write!(f, "Unix in-place retirement HOLD: unqualified parent ({detail})")
                }
                Self::ForeignOrMultiLinkedTarget { detail } => {
                    write!(f, "Unix in-place retirement HOLD: foreign/symlink/hardlinked target ({detail})")
                }
                Self::NonEmptyDirectory => f.write_str(
                    "Unix in-place retirement HOLD: target is a non-empty directory",
                ),
                Self::TargetChangedOrWriterActive { detail } => {
                    write!(f, "Unix in-place retirement HOLD: target changed or active writer ({detail})")
                }
                Self::InodeReuseUnprovable { detail } => {
                    write!(f, "Unix in-place retirement HOLD: inode reuse cannot be disambiguated ({detail})")
                }
            }
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct UnixOverwriteHoldError(pub UnixOverwriteHoldReason);

    impl fmt::Display for UnixOverwriteHoldError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.0.fmt(f)
        }
    }

    impl std::error::Error for UnixOverwriteHoldError {}

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum UnixOverwriteQualification {
        Qualified {
            work_dev: u64,
            target_dev: u64,
            target_ino: u64,
            target_nlink: u64,
        },
        Hold(UnixOverwriteHoldReason),
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct UnixInodeWitness {
        pub dev: u64,
        pub ino: u64,
        pub uid: u32,
        pub gid: u32,
        pub mode: u32,
        pub size: u64,
        pub b3: String,
        pub mtime_sec: i64,
        pub mtime_nsec: i64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub btime_sec: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub btime_nsec: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub inode_gen: Option<u64>,
    }

    impl UnixInodeWitness {
        pub fn btime(&self) -> Option<(i64, u32)> {
            self.btime_sec.zip(self.btime_nsec)
        }

        /// True when the filesystem exposed at least one immutable
        /// inode-instance discriminator (`inode_gen` or birth time) capable of
        /// distinguishing an immediately reused inode number with identical bytes.
        pub fn has_reuse_proof(&self) -> bool {
            self.inode_gen.is_some() || self.btime().is_some()
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct UnixRetirementIntent {
        pub version: u32,
        pub op: String,
        pub target: String,
        pub root: String,
        pub root_id: String,
        pub work_id: String,
        pub parent_chain: Vec<(String, String)>,
        pub old: UnixInodeWitness,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub new: Option<UnixInodeWitness>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub stage_leaf: Option<String>,
        pub quarantine_leaf: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub history_leaf: Option<String>,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct UnixRetirementReceipt {
        pub intent_b3: String,
        pub op: String,
        pub target: String,
        pub old_dev: u64,
        pub old_ino: u64,
        pub old_b3: String,
        pub old_size: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub quarantine_ctime_sec: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub quarantine_ctime_nsec: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub archived_leaf: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub new_dev: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub new_ino: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub new_b3: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub new_size: Option<u64>,
    }

    fn native_dir_id(m: &Metadata) -> Result<String> {
        ensure!(m.ino() != 0, "Unix directory native identity unavailable");
        Ok(format!("{}:{}", m.dev(), m.ino()))
    }

    fn check_owned_dir(file: &File) -> Result<String> {
        let m = file.metadata()?;
        ensure!(
            m.is_dir() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o022 == 0,
            "Unix directory must be owned by current euid and not writable by group/other"
        );
        native_dir_id(&m)
    }

    fn open_dir(path: &Path) -> Result<File> {
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        check_owned_dir(&f)?;
        Ok(f)
    }

    fn valid_leaf(name: &std::ffi::OsStr) -> Result<CString> {
        let raw = name.as_bytes();
        ensure!(
            !raw.is_empty() && raw != b"." && raw != b".." && !raw.contains(&b'/'),
            "Unix retirement leaf escaped scope"
        );
        Ok(CString::new(raw)?)
    }

    fn open_at(dir: &File, name: &CString, flags: libc::c_int) -> Result<Option<File>> {
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd >= 0 {
            return Ok(Some(unsafe { File::from_raw_fd(fd) }));
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(err.into())
        }
    }

    fn fstat_exact(dir: &File, name: &CString, dev: u64, ino: u64, uid: u32) -> bool {
        let mut st = MaybeUninit::<libc::stat>::uninit();
        if unsafe {
            libc::fstatat(
                dir.as_raw_fd(),
                name.as_ptr(),
                st.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return false;
        }
        let st = unsafe { st.assume_init() };
        (st.st_dev as u64, st.st_ino as u64, st.st_uid, st.st_nlink as u64) == (dev, ino, uid, 1)
    }

    struct HeldParents {
        work: File,
        target_chain: Vec<File>,
        root_id: String,
        work_id: String,
        chain: Vec<(String, String)>,
        target_leaf: CString,
    }

    impl HeldParents {
        fn capture(w: &Workspace, rel_path: &str) -> Result<Self> {
            w.require_exclusive_owner()?;
            w.verify()?;
            ensure!(valid_path(rel_path), "invalid Unix retirement path");
            // Walk only parent directories descriptor-relatively with O_NOFOLLOW;
            // do not call `w.path(rel_path)` here because a symlink at the target
            // leaf must be classified as `ForeignOrMultiLinkedTarget` rather than
            // `UnqualifiedParent`.
            let mut segments = rel_path.split('/');
            let target_leaf_str = segments
                .next_back()
                .context("Unix retirement target leaf missing")?;
            let target_leaf = valid_leaf(std::ffi::OsStr::new(target_leaf_str))?;
            let root = open_dir(&w.root)?;
            let root_id = check_owned_dir(&root)?;
            let mut current_path = w.root.clone();
            let mut chain = vec![(
                current_path
                    .to_str()
                    .context("Unix root Unicode unavailable")?
                    .to_owned(),
                root_id.clone(),
            )];
            let mut target_chain = vec![root];
            for part in segments {
                let name = valid_leaf(std::ffi::OsStr::new(part))?;
                let f = open_at(
                    target_chain.last().context("Unix root missing")?,
                    &name,
                    libc::O_RDONLY | libc::O_DIRECTORY,
                )?
                .context("Unix retirement parent directory absent")?;
                current_path.push(part);
                let id = check_owned_dir(&f)?;
                chain.push((
                    current_path
                        .to_str()
                        .context("Unix parent Unicode unavailable")?
                        .to_owned(),
                    id,
                ));
                target_chain.push(f);
                ensure!(target_chain.len() <= 256, "Unix retirement parent chain exceeds bound");
            }
            let work = open_dir(&w.work)?;
            let work_id = check_owned_dir(&work)?;
            let dest_dev = target_chain.last().context("Unix parent missing")?.metadata()?.dev();
            let work_dev = work.metadata()?.dev();
            if work_dev != dest_dev {
                return Err(UnixOverwriteHoldError(UnixOverwriteHoldReason::CrossVolume {
                    work_dev,
                    target_dev: dest_dev,
                })
                .into());
            }
            w.verify()?;
            Ok(Self { work, target_chain, root_id, work_id, chain, target_leaf })
        }

        fn dest(&self) -> Result<&File> {
            self.target_chain.last().context("Unix destination parent missing")
        }

        fn verify_against(&self, w: &Workspace, intent: &UnixRetirementIntent) -> Result<()> {
            let now = Self::capture(w, &intent.target)?;
            ensure!(
                w.root.to_str() == Some(intent.root.as_str())
                    && self.root_id == intent.root_id
                    && self.work_id == intent.work_id
                    && self.chain == intent.parent_chain
                    && now.root_id == self.root_id
                    && now.work_id == self.work_id
                    && now.chain == self.chain,
                "Unix retirement root or parent chain generation changed"
            );
            ensure!(
                check_owned_dir(&self.work)? == self.work_id
                    && self.target_chain.len() == self.chain.len(),
                "Unix retirement held work directory changed"
            );
            for (file, (_, id)) in self.target_chain.iter().zip(&self.chain) {
                ensure!(&check_owned_dir(file)? == id, "Unix retirement held parent changed");
            }
            Ok(())
        }
    }

    fn file_btime(m: &Metadata) -> Option<(i64, u32)> {
        let created = m.created().ok()?;
        match created.duration_since(UNIX_EPOCH) {
            Ok(d) => Some((i64::try_from(d.as_secs()).ok()?, d.subsec_nanos())),
            Err(e) => {
                let d = e.duration();
                let secs = i64::try_from(d.as_secs()).ok()?;
                if d.subsec_nanos() == 0 {
                    Some((-secs, 0))
                } else {
                    Some((-secs - 1, 1_000_000_000 - d.subsec_nanos()))
                }
            }
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "x86",
            target_arch = "arm",
            target_arch = "riscv64"
        )
    ))]
    fn file_inode_gen(file: &File) -> Option<u64> {
        // Linux <linux/fs.h>: #define FS_IOC_GETVERSION _IOR('v', 1, long)
        // Filesystems such as ext4/xfs/btrfs populate `i_generation` (low 32 bits)
        // and advance it on inode reuse; tmpfs returns ENOTTY/EOPNOTSUPP -> None.
        const FS_IOC_GETVERSION: u32 = (2u32 << 30)
            | ((std::mem::size_of::<libc::c_long>() as u32) << 16)
            | ((b'v' as u32) << 8)
            | 1;
        let mut inode_gen: libc::c_long = 0;
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_GETVERSION as _, &mut inode_gen) };
        if rc == 0 {
            Some((inode_gen as u64) & 0xffff_ffff)
        } else {
            None
        }
    }

    #[cfg(target_os = "macos")]
    fn file_inode_gen(file: &File) -> Option<u64> {
        let mut st = MaybeUninit::<libc::stat>::uninit();
        if unsafe { libc::fstat(file.as_raw_fd(), st.as_mut_ptr()) } != 0 {
            return None;
        }
        let st = unsafe { st.assume_init() };
        if st.st_gen != 0 {
            Some(st.st_gen as u64)
        } else {
            None
        }
    }

    #[cfg(not(any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "x86",
                target_arch = "arm",
                target_arch = "riscv64"
            )
        )
    )))]
    fn file_inode_gen(_file: &File) -> Option<u64> {
        None
    }

    fn capture_witness(file: &File, expected_size: u64, expected_b3: &str) -> Result<UnixInodeWitness> {
        let before = file.metadata()?;
        let before_btime = file_btime(&before);
        let before_gen = file_inode_gen(file);
        ensure!(
            before.is_file()
                && before.nlink() == 1
                && before.ino() != 0
                && before.uid() == unsafe { libc::geteuid() }
                && before.mode() & 0o022 == 0
                && before.len() == expected_size,
            "Unix inode witness unqualified (type/nlink/owner/mode/size)"
        );
        let read = crate::ordinary_file::copy_checked(
            &mut cloudsync_transfer_io::file::input(file)?,
            &mut std::io::sink(),
            expected_size,
        )?;
        let after = file.metadata()?;
        let after_btime = file_btime(&after);
        let after_gen = file_inode_gen(file);
        ensure!(
            read.size == expected_size
                && read.digest == expected_b3
                && (
                    before.dev(),
                    before.ino(),
                    before.uid(),
                    before.gid(),
                    before.mode(),
                    before.nlink(),
                    before.len(),
                    before.mtime(),
                    before.mtime_nsec(),
                    before.ctime(),
                    before.ctime_nsec(),
                    before_btime,
                    before_gen,
                ) == (
                    after.dev(),
                    after.ino(),
                    after.uid(),
                    after.gid(),
                    after.mode(),
                    after.nlink(),
                    after.len(),
                    after.mtime(),
                    after.mtime_nsec(),
                    after.ctime(),
                    after.ctime_nsec(),
                    after_btime,
                    after_gen,
                ),
            "Unix inode bytes or generation changed during observation"
        );
        Ok(UnixInodeWitness {
            dev: before.dev(),
            ino: before.ino(),
            uid: before.uid(),
            gid: before.gid(),
            mode: before.mode(),
            size: before.len(),
            b3: read.digest,
            mtime_sec: before.mtime(),
            mtime_nsec: before.mtime_nsec(),
            btime_sec: before_btime.map(|(s, _)| s),
            btime_nsec: before_btime.map(|(_, ns)| ns),
            inode_gen: before_gen,
        })
    }

    fn verify_witness(file: &File, expected: &UnixInodeWitness, allow_private_mode: bool) -> Result<()> {
        let before = file.metadata()?;
        let before_btime = file_btime(&before);
        let before_gen = file_inode_gen(file);
        let mode_ok = before.mode() == expected.mode
            || (allow_private_mode
                && (before.mode() & !0o777) == (expected.mode & !0o777)
                && (before.mode() & 0o077) == 0);
        ensure!(
            before.is_file()
                && before.nlink() == 1
                && before.dev() == expected.dev
                && before.ino() == expected.ino
                && before.uid() == expected.uid
                && before.gid() == expected.gid
                && mode_ok
                && before.len() == expected.size
                && before.mtime() == expected.mtime_sec
                && before.mtime_nsec() == expected.mtime_nsec
                && before_btime == expected.btime()
                && before_gen == expected.inode_gen,
            "Unix inode metadata differs from durable intent; preserve all files"
        );
        let read = crate::ordinary_file::copy_checked(
            &mut cloudsync_transfer_io::file::input(file)?,
            &mut std::io::sink(),
            expected.size,
        )?;
        let after = file.metadata()?;
        let after_btime = file_btime(&after);
        let after_gen = file_inode_gen(file);
        ensure!(
            read.size == expected.size
                && read.digest == expected.b3
                && (
                    before.dev(),
                    before.ino(),
                    before.len(),
                    before.mtime(),
                    before.mtime_nsec(),
                    before.ctime(),
                    before.ctime_nsec(),
                    before_btime,
                    before_gen,
                ) == (
                    after.dev(),
                    after.ino(),
                    after.len(),
                    after.mtime(),
                    after.mtime_nsec(),
                    after.ctime(),
                    after.ctime_nsec(),
                    after_btime,
                    after_gen,
                ),
            "Unix inode content or generation changed; preserve all files"
        );
        Ok(())
    }

    fn verify_quarantine_disposal_witness(
        q_file: &File,
        expected: &UnixInodeWitness,
        receipt: &UnixRetirementReceipt,
    ) -> Result<()> {
        if !expected.has_reuse_proof() {
            return Err(UnixOverwriteHoldError(
                UnixOverwriteHoldReason::InodeReuseUnprovable {
                    detail: format!(
                        "dev={} ino={} lacks filesystem inode generation and birth time; refusing ambiguous post-commit disposal",
                        expected.dev, expected.ino
                    ),
                },
            )
            .into());
        }
        verify_witness(q_file, expected, true)?;
        let q_meta = q_file.metadata()?;
        ensure!(
            receipt.quarantine_ctime_sec == Some(q_meta.ctime())
                && receipt.quarantine_ctime_nsec == Some(q_meta.ctime_nsec()),
            "quarantine inode ctime differs from committed receipt; retained"
        );
        Ok(())
    }

    fn validate_intent(intent: &UnixRetirementIntent, op: &str, target: &str) -> Result<()> {
        ensure!(
            intent.version == 1
                && valid_hash(op)
                && intent.op == op
                && valid_path(target)
                && intent.target == target
                && !intent.root.is_empty()
                && !intent.root_id.is_empty()
                && !intent.work_id.is_empty()
                && !intent.parent_chain.is_empty()
                && intent.parent_chain.len() <= 256
                && intent.old.ino != 0
                && valid_hash(&intent.old.b3)
                && intent.old.btime_sec.is_some() == intent.old.btime_nsec.is_some()
                && intent.old.btime_nsec.is_none_or(|n| n < 1_000_000_000)
                && intent.quarantine_leaf == format!("retire-q-{op}")
                && intent.new.is_some() == intent.stage_leaf.is_some(),
            "invalid Unix retirement durable intent"
        );
        if let Some(new) = &intent.new {
            ensure!(
                new.ino != 0
                    && valid_hash(&new.b3)
                    && new.btime_sec.is_some() == new.btime_nsec.is_some()
                    && new.btime_nsec.is_none_or(|n| n < 1_000_000_000)
                    && new.dev == intent.old.dev
                    && new.ino != intent.old.ino,
                "invalid Unix retirement replacement witness"
            );
        }
        if let Some(stage) = &intent.stage_leaf {
            let _ = valid_leaf(std::ffi::OsStr::new(stage))?;
            ensure!(stage != &intent.quarantine_leaf, "stage leaf collides with quarantine");
        }
        if let Some(hist) = &intent.history_leaf {
            ensure!(
                crate::history_id::backup_id(hist).is_some(),
                "Unix retirement history leaf must be a valid retired-<id>"
            );
            ensure!(
                hist != &intent.quarantine_leaf
                    && intent.stage_leaf.as_deref() != Some(hist.as_str()),
                "Unix retirement history leaf collides with stage or quarantine"
            );
        }
        Ok(())
    }

    /// Explicit typed qualification gate for Unix existing-target overwrite,
    /// deletion, and in-place history retirement. Never pretends advisory lock,
    /// same UID, `0o700`, plain `rename`, or CoW proves atomic target-identity
    /// CAS, and never falls back to full-file copies.
    pub fn qualify_unix_in_place_retirement(
        w: &Workspace,
        rel_path: &str,
        expected_old: &Entry,
        isolation: UnixTargetIsolation,
    ) -> Result<UnixOverwriteQualification> {
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (w, rel_path, expected_old, isolation);
            return Ok(UnixOverwriteQualification::Hold(
                UnixOverwriteHoldReason::UnsupportedNoClobberRename,
            ));
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            if isolation != UnixTargetIsolation::DedicatedNamespaceQualified {
                return Ok(UnixOverwriteQualification::Hold(
                    UnixOverwriteHoldReason::NoAtomicTargetIdentityCas,
                ));
            }
            let parents = match HeldParents::capture(w, rel_path) {
                Ok(p) => p,
                Err(e) => {
                    if let Some(hold) = e.downcast_ref::<UnixOverwriteHoldError>() {
                        return Ok(UnixOverwriteQualification::Hold(hold.0.clone()));
                    }
                    return Ok(UnixOverwriteQualification::Hold(
                        UnixOverwriteHoldReason::UnqualifiedParent {
                            detail: format!("{e:#}"),
                        },
                    ));
                }
            };
            let dest = parents.dest()?;
            let work_dev = parents.work.metadata()?.dev();
            let target_file = match open_at(dest, &parents.target_leaf, libc::O_RDONLY) {
                Ok(Some(f)) => f,
                Ok(None) => {
                    return Ok(UnixOverwriteQualification::Hold(
                        UnixOverwriteHoldReason::TargetChangedOrWriterActive {
                            detail: "target absent".into(),
                        },
                    ));
                }
                Err(e) => {
                    return Ok(UnixOverwriteQualification::Hold(
                        UnixOverwriteHoldReason::ForeignOrMultiLinkedTarget {
                            detail: format!("{e:#}"),
                        },
                    ));
                }
            };
            let m = target_file.metadata()?;
            if m.is_dir() {
                let target_path = w.path(rel_path)?;
                if std::fs::read_dir(&target_path)?.next().is_some() {
                    return Ok(UnixOverwriteQualification::Hold(
                        UnixOverwriteHoldReason::NonEmptyDirectory,
                    ));
                }
                return Ok(UnixOverwriteQualification::Hold(
                    UnixOverwriteHoldReason::ForeignOrMultiLinkedTarget {
                        detail: "target is a directory, not an ordinary file".into(),
                    },
                ));
            }
            if !m.is_file() || m.nlink() != 1 || m.ino() == 0 {
                return Ok(UnixOverwriteQualification::Hold(
                    UnixOverwriteHoldReason::ForeignOrMultiLinkedTarget {
                        detail: format!("is_file={}, nlink={}, ino={}", m.is_file(), m.nlink(), m.ino()),
                    },
                ));
            }
            if m.dev() != work_dev {
                return Ok(UnixOverwriteQualification::Hold(
                    UnixOverwriteHoldReason::CrossVolume {
                        work_dev,
                        target_dev: m.dev(),
                    },
                ));
            }
            if m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o022 != 0 {
                return Ok(UnixOverwriteQualification::Hold(
                    UnixOverwriteHoldReason::ForeignOrMultiLinkedTarget {
                        detail: format!("uid={}, mode={:o}", m.uid(), m.mode()),
                    },
                ));
            }
            let actual_key = format!("{}:{}", m.dev(), m.ino());
            if expected_old.kind != "file"
                || (!expected_old.file_key.is_empty() && expected_old.file_key != actual_key)
                || m.len() != expected_old.size
            {
                return Ok(UnixOverwriteQualification::Hold(
                    UnixOverwriteHoldReason::TargetChangedOrWriterActive {
                        detail: format!(
                            "expected key={} size={}, actual key={} size={}",
                            expected_old.file_key,
                            expected_old.size,
                            actual_key,
                            m.len()
                        ),
                    },
                ));
            }
            Ok(UnixOverwriteQualification::Qualified {
                work_dev,
                target_dev: m.dev(),
                target_ino: m.ino(),
                target_nlink: m.nlink(),
            })
        }
    }

    pub fn prepare_unix_in_place_retirement(
        w: &Workspace,
        journal: &mut ReplacementJournal,
        op: &str,
        rel_path: &str,
        expected_old: &Entry,
        stage_leaf: Option<&str>,
        expected_new: Option<&Entry>,
        history_leaf: Option<&str>,
        isolation: UnixTargetIsolation,
    ) -> Result<UnixRetirementIntent> {
        ensure!(valid_hash(op) && valid_path(rel_path), "invalid Unix retirement op/path");
        ensure!(
            stage_leaf.is_some() == expected_new.is_some(),
            "Unix retirement stage and new entry must match"
        );
        match qualify_unix_in_place_retirement(w, rel_path, expected_old, isolation)? {
            UnixOverwriteQualification::Hold(reason) => {
                return Err(UnixOverwriteHoldError(reason).into());
            }
            UnixOverwriteQualification::Qualified { .. } => {}
        }
        let parents = HeldParents::capture(w, rel_path)?;
        let old_file = open_at(parents.dest()?, &parents.target_leaf, libc::O_RDONLY)?
            .context("Unix retirement target disappeared before prepare")?;
        let old_witness = capture_witness(&old_file, expected_old.size, &expected_old.hash)?;
        ensure!(
            expected_old.file_key.is_empty()
                || expected_old.file_key == format!("{}:{}", old_witness.dev, old_witness.ino),
            "Unix retirement target identity differs from journaled basis"
        );
        let new_witness = if let (Some(leaf), Some(new_entry)) = (stage_leaf, expected_new) {
            ensure!(new_entry.kind == "file" && new_entry.valid(), "invalid replacement entry");
            let stage_c = valid_leaf(std::ffi::OsStr::new(leaf))?;
            let stage_file = open_at(&parents.work, &stage_c, libc::O_RDONLY)?
                .context("Unix replacement stage absent before prepare")?;
            let witness = capture_witness(&stage_file, new_entry.size, &new_entry.hash)?;
            ensure!(
                witness.dev == old_witness.dev && witness.ino != old_witness.ino,
                "Unix replacement stage must share volume with distinct inode"
            );
            stage_file.sync_all()?;
            Some(witness)
        } else {
            None
        };
        let quarantine_leaf = format!("retire-q-{op}");
        let quarantine_c = valid_leaf(std::ffi::OsStr::new(&quarantine_leaf))?;
        ensure!(
            open_at(&parents.work, &quarantine_c, libc::O_RDONLY)?.is_none(),
            "Unix retirement quarantine name already occupied; preserve evidence"
        );
        if let Some(hist) = history_leaf {
            let hist_c = valid_leaf(std::ffi::OsStr::new(hist))?;
            ensure!(
                open_at(&parents.work, &hist_c, libc::O_RDONLY)?.is_none(),
                "Unix retirement history destination already occupied; preserve evidence"
            );
        }
        let intent = UnixRetirementIntent {
            version: 1,
            op: op.to_owned(),
            target: rel_path.to_owned(),
            root: w.root.to_str().context("Unix root Unicode unavailable")?.to_owned(),
            root_id: parents.root_id.clone(),
            work_id: parents.work_id.clone(),
            parent_chain: parents.chain.clone(),
            old: old_witness,
            new: new_witness,
            stage_leaf: stage_leaf.map(str::to_owned),
            quarantine_leaf,
            history_leaf: history_leaf.map(str::to_owned),
        };
        validate_intent(&intent, op, rel_path)?;
        parents.verify_against(w, &intent)?;
        journal.reserve(op, rel_path, &intent)?;
        Ok(intent)
    }

    /// Dispose the quarantined old inode ONLY after `Phase::Committed` when no
    /// history/recycle copy is retained. Verifies exact `(dev, ino, uid, nlink==1,
    /// size, b3)` and `fstatat(AT_SYMLINK_NOFOLLOW)` immediately before `unlinkat`.
    pub fn dispose_committed_quarantine(
        w: &Workspace,
        journal: &ReplacementJournal,
        op: &str,
        rel_path: &str,
        isolation: UnixTargetIsolation,
    ) -> Result<bool> {
        if isolation != UnixTargetIsolation::DedicatedNamespaceQualified {
            return Err(
                UnixOverwriteHoldError(UnixOverwriteHoldReason::NoAtomicTargetIdentityCas).into(),
            );
        }
        let record = journal.load::<UnixRetirementIntent, UnixRetirementReceipt>(op, rel_path)?;
        ensure!(
            record.phase as i64 >= Phase::Committed as i64,
            "cannot dispose quarantine before durable commit receipt"
        );
        let receipt = record
            .receipt
            .as_ref()
            .context("cannot dispose quarantine before durable commit receipt")?;
        ensure!(
            record.intent.history_leaf.is_none(),
            "cannot dispose archived history inode"
        );
        validate_intent(&record.intent, op, rel_path)?;
        let parents = HeldParents::capture(w, rel_path)?;
        parents.verify_against(w, &record.intent)?;
        let quarantine_c = valid_leaf(std::ffi::OsStr::new(&record.intent.quarantine_leaf))?;
        let Some(q_file) = open_at(&parents.work, &quarantine_c, libc::O_RDONLY)? else {
            return Ok(false);
        };
        verify_quarantine_disposal_witness(&q_file, &record.intent.old, receipt)?;
        ensure!(
            fstat_exact(
                &parents.work,
                &quarantine_c,
                record.intent.old.dev,
                record.intent.old.ino,
                record.intent.old.uid,
            ),
            "quarantine leaf identity changed before disposal; retained"
        );
        if unsafe { libc::unlinkat(parents.work.as_raw_fd(), quarantine_c.as_ptr(), 0) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        parents.work.sync_all()?;
        ensure!(
            open_at(&parents.work, &quarantine_c, libc::O_RDONLY)?.is_none(),
            "quarantine leaf unexpectedly present after disposal"
        );
        Ok(true)
    }

    pub fn recover_unix_in_place_retirement(
        w: &Workspace,
        journal: &mut ReplacementJournal,
        op: &str,
        rel_path: &str,
        isolation: UnixTargetIsolation,
        stop_after: Option<Phase>,
    ) -> Result<UnixRetirementReceipt> {
        let record = journal.load::<UnixRetirementIntent, UnixRetirementReceipt>(op, rel_path)?;
        let intent = record.intent;
        validate_intent(&intent, op, rel_path)?;
        let intent_b3 = digest(&serde_json::to_vec(&intent)?);
        if record.phase as i64 >= Phase::Committed as i64 {
            let receipt = record
                .receipt
                .context("committed Unix retirement missing durable receipt")?;
            ensure!(
                receipt.intent_b3 == intent_b3
                    && receipt.op == op
                    && receipt.target == rel_path
                    && receipt.old_dev == intent.old.dev
                    && receipt.old_ino == intent.old.ino,
                "Unix retirement durable receipt differs from intent"
            );
            return Ok(receipt);
        }
        if isolation != UnixTargetIsolation::DedicatedNamespaceQualified {
            return Err(
                UnixOverwriteHoldError(UnixOverwriteHoldReason::NoAtomicTargetIdentityCas).into(),
            );
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (w, stop_after);
            return Err(
                UnixOverwriteHoldError(UnixOverwriteHoldReason::UnsupportedNoClobberRename).into(),
            );
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
        let parents = HeldParents::capture(w, rel_path)?;
        parents.verify_against(w, &intent)?;
        let quarantine_c = valid_leaf(std::ffi::OsStr::new(&intent.quarantine_leaf))?;
        let stage_c = intent
            .stage_leaf
            .as_deref()
            .map(|s| valid_leaf(std::ffi::OsStr::new(s)))
            .transpose()?;
        let hist_c = intent
            .history_leaf
            .as_deref()
            .map(|s| valid_leaf(std::ffi::OsStr::new(s)))
            .transpose()?;

        let mut phase = record.phase;
        if stop_after == Some(phase) {
            bail!("unix retirement fixture interrupted at {phase:?}");
        }

        if phase == Phase::Prepared {
            let t = open_at(parents.dest()?, &parents.target_leaf, libc::O_RDONLY)?
                .context("Unix retirement target absent in Prepared")?;
            verify_witness(&t, &intent.old, false)?;
            ensure!(
                open_at(&parents.work, &quarantine_c, libc::O_RDONLY)?.is_none(),
                "Unix retirement quarantine occupied in Prepared"
            );
            if let Some(hc) = &hist_c {
                ensure!(
                    open_at(&parents.work, hc, libc::O_RDONLY)?.is_none(),
                    "Unix retirement history occupied in Prepared"
                );
            }
            if let (Some(sc), Some(new_w)) = (&stage_c, &intent.new) {
                let s = open_at(&parents.work, sc, libc::O_RDONLY)?
                    .context("Unix replacement stage absent in Prepared")?;
                verify_witness(&s, new_w, false)?;
            }
            parents.verify_against(w, &intent)?;
            journal.advance(op, &intent, Phase::Prepared, Phase::OldMoveArmed)?;
            phase = Phase::OldMoveArmed;
            if stop_after == Some(phase) {
                bail!("unix retirement fixture interrupted at {phase:?}");
            }
        }

        if phase == Phase::OldMoveArmed {
            match (
                open_at(parents.dest()?, &parents.target_leaf, libc::O_RDONLY)?,
                open_at(&parents.work, &quarantine_c, libc::O_RDONLY)?,
            ) {
                (Some(t), None) => {
                    verify_witness(&t, &intent.old, false)?;
                    parents.verify_against(w, &intent)?;
                    rename_no_replace_at(
                        parents.dest()?.as_raw_fd(),
                        &parents.target_leaf,
                        parents.work.as_raw_fd(),
                        &quarantine_c,
                    )?;
                    parents.dest()?.sync_all()?;
                    parents.work.sync_all()?;
                }
                (None, Some(q)) => {
                    // A visible quarantined inode is not proof that both
                    // directory fsyncs finished before a crash; repeat them.
                    verify_witness(&q, &intent.old, false)?;
                    q.sync_all()?;
                    parents.dest()?.sync_all()?;
                    parents.work.sync_all()?;
                }
                _ => bail!(
                    "Unix retirement OldMoveArmed state ambiguous or foreign; preserve all files"
                ),
            }
            ensure!(
                open_at(parents.dest()?, &parents.target_leaf, libc::O_RDONLY)?.is_none(),
                "Unix retirement target still present after OldMoveArmed"
            );
            let q = open_at(&parents.work, &quarantine_c, libc::O_RDONLY)?
                .context("Unix retirement quarantine absent after OldMoveArmed")?;
            verify_witness(&q, &intent.old, false)?;
            parents.verify_against(w, &intent)?;
            journal.advance(op, &intent, Phase::OldMoveArmed, Phase::OldQuarantined)?;
            phase = Phase::OldQuarantined;
            if stop_after == Some(phase) {
                bail!("unix retirement fixture interrupted at {phase:?}");
            }
        }

        if phase == Phase::OldQuarantined {
            ensure!(
                open_at(parents.dest()?, &parents.target_leaf, libc::O_RDONLY)?.is_none(),
                "Unix retirement foreign target appeared in OldQuarantined; preserve all files"
            );
            let q = open_at(&parents.work, &quarantine_c, libc::O_RDONLY)?
                .context("Unix retirement quarantine missing in OldQuarantined")?;
            verify_witness(&q, &intent.old, false)?;
            if let (Some(sc), Some(new_w)) = (&stage_c, &intent.new) {
                let s = open_at(&parents.work, sc, libc::O_RDONLY)?
                    .context("Unix replacement stage missing in OldQuarantined")?;
                verify_witness(&s, new_w, false)?;
            }
            parents.verify_against(w, &intent)?;
            journal.advance(op, &intent, Phase::OldQuarantined, Phase::NewMoveArmed)?;
            phase = Phase::NewMoveArmed;
            if stop_after == Some(phase) {
                bail!("unix retirement fixture interrupted at {phase:?}");
            }
        }

        if phase == Phase::NewMoveArmed {
            if let (Some(sc), Some(new_w)) = (&stage_c, &intent.new) {
                match (
                    open_at(&parents.work, sc, libc::O_RDONLY)?,
                    open_at(parents.dest()?, &parents.target_leaf, libc::O_RDONLY)?,
                ) {
                    (Some(s), None) => {
                        verify_witness(&s, new_w, false)?;
                        s.sync_all()?;
                        parents.verify_against(w, &intent)?;
                        rename_no_replace_at(
                            parents.work.as_raw_fd(),
                            sc,
                            parents.dest()?.as_raw_fd(),
                            &parents.target_leaf,
                        )?;
                        parents.work.sync_all()?;
                        parents.dest()?.sync_all()?;
                    }
                    (None, Some(t)) => {
                        // Repeat file and both parent directory fsyncs on crash
                        // recovery before advancing past NewMoveArmed.
                        verify_witness(&t, new_w, false)?;
                        t.sync_all()?;
                        parents.work.sync_all()?;
                        parents.dest()?.sync_all()?;
                    }
                    _ => bail!(
                        "Unix replacement NewMoveArmed state ambiguous or foreign target; preserve all files"
                    ),
                }
                ensure!(
                    open_at(&parents.work, sc, libc::O_RDONLY)?.is_none(),
                    "Unix replacement stage unexpectedly recreated after NewMoveArmed"
                );
                let t = open_at(parents.dest()?, &parents.target_leaf, libc::O_RDONLY)?
                    .context("Unix replacement target missing after NewMoveArmed")?;
                verify_witness(&t, new_w, false)?;
            } else {
                ensure!(
                    open_at(parents.dest()?, &parents.target_leaf, libc::O_RDONLY)?.is_none(),
                    "Unix deletion target unexpectedly occupied in NewMoveArmed; preserve all files"
                );
            }
            parents.verify_against(w, &intent)?;
            journal.advance(op, &intent, Phase::NewMoveArmed, Phase::NewVerified)?;
            phase = Phase::NewVerified;
            if stop_after == Some(phase) {
                bail!("unix retirement fixture interrupted at {phase:?}");
            }
        }

        if phase == Phase::NewVerified {
            if let Some(new_w) = &intent.new {
                let t = open_at(parents.dest()?, &parents.target_leaf, libc::O_RDONLY)?
                    .context("Unix replacement target missing in NewVerified")?;
                verify_witness(&t, new_w, false)?;
            } else {
                ensure!(
                    open_at(parents.dest()?, &parents.target_leaf, libc::O_RDONLY)?.is_none(),
                    "Unix deletion target occupied in NewVerified; preserve all files"
                );
            }
            let q = open_at(&parents.work, &quarantine_c, libc::O_RDONLY)?
                .context("Unix retirement quarantine missing in NewVerified")?;
            verify_witness(&q, &intent.old, false)?;
            if let Some(hc) = &hist_c {
                ensure!(
                    open_at(&parents.work, hc, libc::O_RDONLY)?.is_none(),
                    "Unix retirement history leaf occupied in NewVerified; preserve all files"
                );
            }
            parents.verify_against(w, &intent)?;
            journal.advance(op, &intent, Phase::NewVerified, Phase::ArchiveArmed)?;
            phase = Phase::ArchiveArmed;
            if stop_after == Some(phase) {
                bail!("unix retirement fixture interrupted at {phase:?}");
            }
        }

        if phase == Phase::ArchiveArmed {
            if let Some(hc) = &hist_c {
                match (
                    open_at(&parents.work, &quarantine_c, libc::O_RDONLY)?,
                    open_at(&parents.work, hc, libc::O_RDONLY)?,
                ) {
                    (Some(q), None) => {
                        verify_witness(&q, &intent.old, false)?;
                        parents.verify_against(w, &intent)?;
                        rename_no_replace_at(
                            parents.work.as_raw_fd(),
                            &quarantine_c,
                            parents.work.as_raw_fd(),
                            hc,
                        )?;
                        q.set_permissions(Permissions::from_mode(0o600))?;
                        q.sync_all()?;
                        parents.work.sync_all()?;
                    }
                    (None, Some(h)) => {
                        verify_witness(&h, &intent.old, true)?;
                        if h.metadata()?.mode() & 0o077 != 0 {
                            h.set_permissions(Permissions::from_mode(0o600))?;
                        }
                        h.sync_all()?;
                        parents.work.sync_all()?;
                    }
                    _ => bail!(
                        "Unix retirement ArchiveArmed state ambiguous or foreign history; preserve all files"
                    ),
                }
                ensure!(
                    open_at(&parents.work, &quarantine_c, libc::O_RDONLY)?.is_none(),
                    "Unix retirement quarantine still present after ArchiveArmed"
                );
                let h = open_at(&parents.work, hc, libc::O_RDONLY)?
                    .context("Unix retirement history missing after ArchiveArmed")?;
                ensure!(h.metadata()?.mode() & 0o077 == 0, "Unix archived history is not private");
                verify_witness(&h, &intent.old, true)?;
            } else {
                let q = open_at(&parents.work, &quarantine_c, libc::O_RDONLY)?
                    .context("Unix retirement quarantine missing before no-history commit")?;
                verify_witness(&q, &intent.old, false)?;
            }
            parents.verify_against(w, &intent)?;
            journal.advance(op, &intent, Phase::ArchiveArmed, Phase::Archived)?;
            phase = Phase::Archived;
            if stop_after == Some(phase) {
                bail!("unix retirement fixture interrupted at {phase:?}");
            }
        }

        ensure!(phase == Phase::Archived, "unexpected Unix retirement phase before commit");
        if let Some(new_w) = &intent.new {
            let t = open_at(parents.dest()?, &parents.target_leaf, libc::O_RDONLY)?
                .context("Unix replacement target missing before commit")?;
            verify_witness(&t, new_w, false)?;
        } else {
            ensure!(
                open_at(parents.dest()?, &parents.target_leaf, libc::O_RDONLY)?.is_none(),
                "Unix deletion target occupied before commit"
            );
        }
        let (quarantine_ctime_sec, quarantine_ctime_nsec) = if let Some(hc) = &hist_c {
            let h = open_at(&parents.work, hc, libc::O_RDONLY)?
                .context("Unix retirement history missing before commit")?;
            ensure!(h.metadata()?.mode() & 0o077 == 0, "Unix archived history is not private");
            verify_witness(&h, &intent.old, true)?;
            (None, None)
        } else {
            let q = open_at(&parents.work, &quarantine_c, libc::O_RDONLY)?
                .context("Unix retirement quarantine missing before commit")?;
            verify_witness(&q, &intent.old, false)?;
            let q_meta = q.metadata()?;
            (Some(q_meta.ctime()), Some(q_meta.ctime_nsec()))
        };
        parents.verify_against(w, &intent)?;

        let receipt = UnixRetirementReceipt {
            intent_b3,
            op: op.to_owned(),
            target: rel_path.to_owned(),
            old_dev: intent.old.dev,
            old_ino: intent.old.ino,
            old_b3: intent.old.b3.clone(),
            old_size: intent.old.size,
            quarantine_ctime_sec,
            quarantine_ctime_nsec,
            archived_leaf: intent.history_leaf.clone(),
            new_dev: intent.new.as_ref().map(|n| n.dev),
            new_ino: intent.new.as_ref().map(|n| n.ino),
            new_b3: intent.new.as_ref().map(|n| n.b3.clone()),
            new_size: intent.new.as_ref().map(|n| n.size),
        };
        journal.commit(op, &intent, &receipt)?;
        if intent.history_leaf.is_none() {
            let _ = dispose_committed_quarantine(w, journal, op, rel_path, isolation)?;
        }
        Ok(receipt)
        }
    }

    #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
    mod tests {
        use super::*;
        use std::fs;
        use std::io::Write;

        fn owned_fixture() -> Result<(tempfile::TempDir, Workspace, String)> {
            let t = tempfile::tempdir()?;
            let root = t.path().join("root");
            let state = t.path().join("state");
            fs::create_dir(&root)?;
            fs::set_permissions(&root, Permissions::from_mode(0o755))?;
            let w = Workspace::open(&root, &state)?;
            let scope = digest(format!("unix-retirement-test:{}", root.display()).as_bytes());
            Ok((t, w, scope))
        }

        fn open_journal(w: &Workspace, scope: &str) -> Result<ReplacementJournal> {
            let conn = cloudsync_workspace_state::open(&w.state)?;
            ReplacementJournal::open(conn, scope)
        }

        fn write_owned_file(path: &Path, data: &[u8]) -> Result<(u64, u64)> {
            let mut f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o644)
                .open(path)?;
            f.write_all(data)?;
            f.sync_all()?;
            let m = f.metadata()?;
            Ok((m.dev(), m.ino()))
        }

        #[test]
        fn unix_qualification_holds_ordinary_shared_uid_without_copy_or_advisory_lock_claim(
        ) -> Result<()> {
            let (_t, w, scope) = owned_fixture()?;
            // Even a 0o700 directory owned by current UID with Workspace's
            // exclusive flock MUST still HOLD on OrdinarySharedUid!
            fs::set_permissions(&w.root, Permissions::from_mode(0o700))?;
            let target = w.root.join("doc.bin");
            let (old_dev, old_ino) = write_owned_file(&target, b"important old bytes")?;
            let old_entry = w.inspect("doc.bin", None, true)?;
            let stage_name = format!("upload-{}", digest(b"hold-op"));
            let stage_path = w.work.join(&stage_name);
            let (new_dev, new_ino) = write_owned_file(&stage_path, b"new candidate bytes")?;
            let new_entry = Entry {
                kind: "file".into(),
                hash: digest(b"new candidate bytes"),
                size: b"new candidate bytes".len() as u64,
                ..Default::default()
            };
            assert_eq!(
                qualify_unix_in_place_retirement(
                    &w,
                    "doc.bin",
                    &old_entry,
                    UnixTargetIsolation::OrdinarySharedUid,
                )?,
                UnixOverwriteQualification::Hold(
                    UnixOverwriteHoldReason::NoAtomicTargetIdentityCas
                )
            );
            let mut journal = open_journal(&w, &scope)?;
            let op = digest(b"hold-op");
            let hist = format!("retired-{}", super::super::new_id());
            let err = prepare_unix_in_place_retirement(
                &w,
                &mut journal,
                &op,
                "doc.bin",
                &old_entry,
                Some(&stage_name),
                Some(&new_entry),
                Some(&hist),
                UnixTargetIsolation::OrdinarySharedUid,
            )
            .expect_err("OrdinarySharedUid must HOLD");
            assert_eq!(
                err.downcast_ref::<UnixOverwriteHoldError>(),
                Some(&UnixOverwriteHoldError(
                    UnixOverwriteHoldReason::NoAtomicTargetIdentityCas
                ))
            );
            // Zero copies or mutations occurred.
            let m_old = fs::metadata(&target)?;
            let m_new = fs::metadata(&stage_path)?;
            assert_eq!((m_old.dev(), m_old.ino()), (old_dev, old_ino));
            assert_eq!((m_new.dev(), m_new.ino()), (new_dev, new_ino));
            assert_eq!(fs::read(&target)?, b"important old bytes");
            assert_eq!(fs::read(&stage_path)?, b"new candidate bytes");
            assert!(!w.work.join(&hist).exists());
            Ok(())
        }

        #[test]
        fn unix_in_place_overwrite_preserves_exact_inodes_and_recovers_every_phase() -> Result<()> {
            for stop in [
                Phase::Prepared,
                Phase::OldMoveArmed,
                Phase::OldQuarantined,
                Phase::NewMoveArmed,
                Phase::NewVerified,
                Phase::ArchiveArmed,
                Phase::Archived,
            ] {
                let (_t, w, scope) = owned_fixture()?;
                let target = w.root.join("item.bin");
                let old_bytes = b"original unix inode bytes";
                let new_bytes = b"replacement unix inode bytes";
                let (old_dev, old_ino) = write_owned_file(&target, old_bytes)?;
                let old_entry = w.inspect("item.bin", None, true)?;
                let op = digest(format!("overwrite-{stop:?}").as_bytes());
                let stage_name = format!("upload-{op}");
                let stage_path = w.work.join(&stage_name);
                let (new_dev, new_ino) = write_owned_file(&stage_path, new_bytes)?;
                let new_entry = Entry {
                    kind: "file".into(),
                    hash: digest(new_bytes),
                    size: new_bytes.len() as u64,
                    ..Default::default()
                };
                let hist_leaf = format!("retired-{}", super::super::new_id());
                let hist_path = w.work.join(&hist_leaf);
                {
                    let mut journal = open_journal(&w, &scope)?;
                    prepare_unix_in_place_retirement(
                        &w,
                        &mut journal,
                        &op,
                        "item.bin",
                        &old_entry,
                        Some(&stage_name),
                        Some(&new_entry),
                        Some(&hist_leaf),
                        UnixTargetIsolation::DedicatedNamespaceQualified,
                    )?;
                    assert!(recover_unix_in_place_retirement(
                        &w,
                        &mut journal,
                        &op,
                        "item.bin",
                        UnixTargetIsolation::DedicatedNamespaceQualified,
                        Some(stop),
                    )
                    .is_err());
                }
                // Reopen journal across simulated crash and recover.
                let mut journal = open_journal(&w, &scope)?;
                let receipt = recover_unix_in_place_retirement(
                    &w,
                    &mut journal,
                    &op,
                    "item.bin",
                    UnixTargetIsolation::DedicatedNamespaceQualified,
                    None,
                )?;
                assert_eq!((receipt.old_dev, receipt.old_ino), (old_dev, old_ino));
                assert_eq!((receipt.new_dev, receipt.new_ino), (Some(new_dev), Some(new_ino)));
                assert_eq!(receipt.archived_leaf.as_deref(), Some(hist_leaf.as_str()));
                let live_m = fs::metadata(&target)?;
                let hist_m = fs::metadata(&hist_path)?;
                assert_eq!((live_m.dev(), live_m.ino(), live_m.nlink()), (new_dev, new_ino, 1));
                assert_eq!((hist_m.dev(), hist_m.ino(), hist_m.nlink()), (old_dev, old_ino, 1));
                assert_eq!(hist_m.mode() & 0o077, 0);
                assert_eq!(fs::read(&target)?, new_bytes);
                assert_eq!(fs::read(&hist_path)?, old_bytes);
                assert!(!stage_path.exists());
                assert!(!w.work.join(format!("retire-q-{op}")).exists());
                // Post-commit edit to live target is never overwritten by replay.
                fs::write(&target, b"post-commit third party edit")?;
                let replayed = recover_unix_in_place_retirement(
                    &w,
                    &mut journal,
                    &op,
                    "item.bin",
                    UnixTargetIsolation::DedicatedNamespaceQualified,
                    None,
                )?;
                assert_eq!(replayed, receipt);
                assert_eq!(fs::read(&target)?, b"post-commit third party edit");
            }
            // Same-content foreign inode at target during OldQuarantined must HOLD and preserve all.
            let (_t, w, scope) = owned_fixture()?;
            let target = w.root.join("item.bin");
            let (old_dev, old_ino) = write_owned_file(&target, b"old")?;
            let old_entry = w.inspect("item.bin", None, true)?;
            let op = digest(b"foreign-hold-op");
            let stage_name = format!("upload-{op}");
            let (new_dev, new_ino) = write_owned_file(&w.work.join(&stage_name), b"desired")?;
            let new_entry = Entry {
                kind: "file".into(),
                hash: digest(b"desired"),
                size: 7,
                ..Default::default()
            };
            let hist_leaf = format!("retired-{}", super::super::new_id());
            let mut journal = open_journal(&w, &scope)?;
            prepare_unix_in_place_retirement(
                &w,
                &mut journal,
                &op,
                "item.bin",
                &old_entry,
                Some(&stage_name),
                Some(&new_entry),
                Some(&hist_leaf),
                UnixTargetIsolation::DedicatedNamespaceQualified,
            )?;
            assert!(recover_unix_in_place_retirement(
                &w,
                &mut journal,
                &op,
                "item.bin",
                UnixTargetIsolation::DedicatedNamespaceQualified,
                Some(Phase::OldQuarantined),
            )
            .is_err());
            let (foreign_dev, foreign_ino) = write_owned_file(&target, b"desired")?;
            assert_ne!((foreign_dev, foreign_ino), (new_dev, new_ino));
            assert!(recover_unix_in_place_retirement(
                &w,
                &mut journal,
                &op,
                "item.bin",
                UnixTargetIsolation::DedicatedNamespaceQualified,
                None,
            )
            .is_err());
            assert_eq!(fs::metadata(&target)?.ino(), foreign_ino);
            assert_eq!(fs::metadata(w.work.join(&stage_name))?.ino(), new_ino);
            assert_eq!(fs::metadata(w.work.join(format!("retire-q-{op}")))?.ino(), old_ino);
            assert_eq!(fs::metadata(w.work.join(format!("retire-q-{op}")))?.dev(), old_dev);
            assert!(!w.work.join(&hist_leaf).exists());
            Ok(())
        }

        #[test]
        fn unix_in_place_delete_with_history_and_without_history_preserves_or_disposes_exact_inode(
        ) -> Result<()> {
            // Case 1: Delete with history archives exact old inode with zero copy.
            let (_t, w, scope) = owned_fixture()?;
            let target = w.root.join("gone.bin");
            let (old_dev, old_ino) = write_owned_file(&target, b"archive me")?;
            let old_entry = w.inspect("gone.bin", None, true)?;
            let op = digest(b"delete-with-history");
            let hist_leaf = format!("retired-{}", super::super::new_id());
            let mut journal = open_journal(&w, &scope)?;
            prepare_unix_in_place_retirement(
                &w,
                &mut journal,
                &op,
                "gone.bin",
                &old_entry,
                None,
                None,
                Some(&hist_leaf),
                UnixTargetIsolation::DedicatedNamespaceQualified,
            )?;
            let receipt = recover_unix_in_place_retirement(
                &w,
                &mut journal,
                &op,
                "gone.bin",
                UnixTargetIsolation::DedicatedNamespaceQualified,
                None,
            )?;
            assert!(!target.exists());
            assert_eq!(receipt.archived_leaf.as_deref(), Some(hist_leaf.as_str()));
            assert_eq!(receipt.new_ino, None);
            let hist_m = fs::metadata(w.work.join(&hist_leaf))?;
            assert_eq!((hist_m.dev(), hist_m.ino(), hist_m.nlink()), (old_dev, old_ino, 1));
            assert_eq!(fs::read(w.work.join(&hist_leaf))?, b"archive me");

            // Case 2: Delete without history disposes exact old inode only post-commit.
            let (_t2, w2, scope2) = owned_fixture()?;
            let target2 = w2.root.join("drop.bin");
            let (old_dev2, old_ino2) = write_owned_file(&target2, b"dispose after commit")?;
            let old_entry2 = w2.inspect("drop.bin", None, true)?;
            let op2 = digest(b"delete-no-history");
            let mut journal2 = open_journal(&w2, &scope2)?;
            let intent2 = prepare_unix_in_place_retirement(
                &w2,
                &mut journal2,
                &op2,
                "drop.bin",
                &old_entry2,
                None,
                None,
                None,
                UnixTargetIsolation::DedicatedNamespaceQualified,
            )?;
            assert!(recover_unix_in_place_retirement(
                &w2,
                &mut journal2,
                &op2,
                "drop.bin",
                UnixTargetIsolation::DedicatedNamespaceQualified,
                Some(Phase::Archived),
            )
            .is_err());
            // Before Committed, quarantine still holds exact old inode.
            let q_path = w2.work.join(format!("retire-q-{op2}"));
            assert_eq!(
                (fs::metadata(&q_path)?.dev(), fs::metadata(&q_path)?.ino()),
                (old_dev2, old_ino2)
            );
            // Allocate a foreign file with identical bytes WHILE `q_path` still
            // holds `old_ino2` so the kernel guarantees a distinct inode number.
            let foreign_tmp = w2.work.join("foreign-distinct-inode");
            let (_, foreign_ino) = write_owned_file(&foreign_tmp, b"dispose after commit")?;
            assert_ne!(foreign_ino, old_ino2);
            if intent2.old.has_reuse_proof() {
                let receipt2 = recover_unix_in_place_retirement(
                    &w2,
                    &mut journal2,
                    &op2,
                    "drop.bin",
                    UnixTargetIsolation::DedicatedNamespaceQualified,
                    None,
                )?;
                assert!(receipt2.archived_leaf.is_none());
                assert!(!target2.exists() && !q_path.exists());
                // Move the distinct-inode foreign file into the quarantine name;
                // post-commit disposal must refuse and preserve it intact.
                fs::rename(&foreign_tmp, &q_path)?;
                assert!(dispose_committed_quarantine(
                    &w2,
                    &journal2,
                    &op2,
                    "drop.bin",
                    UnixTargetIsolation::DedicatedNamespaceQualified,
                )
                .is_err());
                assert_eq!(fs::metadata(&q_path)?.ino(), foreign_ino);
                assert_eq!(fs::read(&q_path)?, b"dispose after commit");
            } else {
                // Filesystem exposes neither inode generation nor birth time
                // (e.g. tmpfs): disposal must fail closed with HOLD and retain `q_path`.
                let err = recover_unix_in_place_retirement(
                    &w2,
                    &mut journal2,
                    &op2,
                    "drop.bin",
                    UnixTargetIsolation::DedicatedNamespaceQualified,
                    None,
                )
                .expect_err("filesystem without reuse proof must HOLD quarantine disposal");
                assert!(matches!(
                    err.downcast_ref::<UnixOverwriteHoldError>(),
                    Some(UnixOverwriteHoldError(
                        UnixOverwriteHoldReason::InodeReuseUnprovable { .. }
                    ))
                ));
                assert_eq!(fs::metadata(&q_path)?.ino(), old_ino2);
            }
            Ok(())
        }

        #[test]
        fn unix_in_place_quarantine_disposal_disambiguates_inode_reuse_or_holds() -> Result<()> {
            // Part 1: Immediate same-name, same-content recreation after post-commit
            // disposal (where Linux ext4 may immediately reuse `old_ino`) must NEVER
            // be unlinked by a subsequent `dispose_committed_quarantine` call.
            let (_t, w, scope) = owned_fixture()?;
            let target = w.root.join("reuse.bin");
            let payload = b"same content after immediate inode reuse";
            let (old_dev, old_ino) = write_owned_file(&target, payload)?;
            let old_entry = w.inspect("reuse.bin", None, true)?;
            let op = digest(b"delete-no-history-reuse");
            let mut journal = open_journal(&w, &scope)?;
            let intent = prepare_unix_in_place_retirement(
                &w,
                &mut journal,
                &op,
                "reuse.bin",
                &old_entry,
                None,
                None,
                None,
                UnixTargetIsolation::DedicatedNamespaceQualified,
            )?;
            let q_path = w.work.join(format!("retire-q-{op}"));
            if intent.old.has_reuse_proof() {
                let receipt = recover_unix_in_place_retirement(
                    &w,
                    &mut journal,
                    &op,
                    "reuse.bin",
                    UnixTargetIsolation::DedicatedNamespaceQualified,
                    None,
                )?;
                assert!(receipt.archived_leaf.is_none());
                assert!(!target.exists() && !q_path.exists());
                // Immediately recreate `q_path` with identical bytes; even if the
                // filesystem reuses `old_ino`, disposal must refuse and keep the file.
                let (recreated_dev, recreated_ino) = write_owned_file(&q_path, payload)?;
                assert_eq!(recreated_dev, old_dev);
                assert!(dispose_committed_quarantine(
                    &w,
                    &journal,
                    &op,
                    "reuse.bin",
                    UnixTargetIsolation::DedicatedNamespaceQualified,
                )
                .is_err());
                let after = fs::metadata(&q_path)?;
                assert_eq!((after.dev(), after.ino()), (recreated_dev, recreated_ino));
                assert_eq!(fs::read(&q_path)?, payload);
            } else {
                let err = recover_unix_in_place_retirement(
                    &w,
                    &mut journal,
                    &op,
                    "reuse.bin",
                    UnixTargetIsolation::DedicatedNamespaceQualified,
                    None,
                )
                .expect_err("filesystem without reuse proof must HOLD quarantine disposal");
                assert!(matches!(
                    err.downcast_ref::<UnixOverwriteHoldError>(),
                    Some(UnixOverwriteHoldError(
                        UnixOverwriteHoldReason::InodeReuseUnprovable { .. }
                    ))
                ));
                assert_eq!(fs::metadata(&q_path)?.ino(), old_ino);
            }

            // Part 2: Deterministic same-inode-number, same-content verification
            // against a live file descriptor: generation/btime/ctime mismatch must
            // refuse, and absence of both generation and birth time must fail-closed HOLD.
            let (_t2, w2, _scope2) = owned_fixture()?;
            let probe = w2.work.join("reuse-probe.bin");
            write_owned_file(&probe, payload)?;
            let probe_file = File::open(&probe)?;
            let exact_witness = capture_witness(&probe_file, payload.len() as u64, &digest(payload))?;
            let probe_meta = probe_file.metadata()?;
            let base_receipt = UnixRetirementReceipt {
                intent_b3: digest(b"probe-intent"),
                op: digest(b"probe-op"),
                target: "reuse.bin".into(),
                old_dev: exact_witness.dev,
                old_ino: exact_witness.ino,
                old_b3: exact_witness.b3.clone(),
                old_size: exact_witness.size,
                quarantine_ctime_sec: Some(probe_meta.ctime()),
                quarantine_ctime_nsec: Some(probe_meta.ctime_nsec()),
                archived_leaf: None,
                new_dev: None,
                new_ino: None,
                new_b3: None,
                new_size: None,
            };

            // (a) Different inode_gen on exact same (dev, ino, content) -> refuse.
            let mut gen_mismatch = exact_witness.clone();
            gen_mismatch.inode_gen = Some(exact_witness.inode_gen.unwrap_or(0) ^ 1);
            assert!(verify_quarantine_disposal_witness(&probe_file, &gen_mismatch, &base_receipt).is_err());

            // (b) Different btime on exact same (dev, ino, content) -> refuse.
            let mut btime_mismatch = exact_witness.clone();
            btime_mismatch.btime_sec = Some(exact_witness.btime_sec.unwrap_or(1_700_000_000));
            btime_mismatch.btime_nsec = Some((exact_witness.btime_nsec.unwrap_or(0) + 1) % 1_000_000_000);
            assert!(verify_quarantine_disposal_witness(&probe_file, &btime_mismatch, &base_receipt).is_err());

            // (c) Different quarantine ctime on exact same (dev, ino, content) -> refuse.
            let mut ctime_mismatch = base_receipt.clone();
            ctime_mismatch.quarantine_ctime_nsec = Some(probe_meta.ctime_nsec().wrapping_add(1));
            assert!(verify_quarantine_disposal_witness(&probe_file, &exact_witness, &ctime_mismatch).is_err());

            // (d) Neither inode_gen nor btime available -> fail-closed HOLD (never unlink).
            let mut no_proof = exact_witness.clone();
            no_proof.inode_gen = None;
            no_proof.btime_sec = None;
            no_proof.btime_nsec = None;
            assert!(!no_proof.has_reuse_proof());
            let err = verify_quarantine_disposal_witness(&probe_file, &no_proof, &base_receipt)
                .expect_err("witness without reuse proof must fail-closed HOLD");
            assert!(matches!(
                err.downcast_ref::<UnixOverwriteHoldError>(),
                Some(UnixOverwriteHoldError(
                    UnixOverwriteHoldReason::InodeReuseUnprovable { .. }
                ))
            ));
            if exact_witness.has_reuse_proof() {
                verify_quarantine_disposal_witness(&probe_file, &exact_witness, &base_receipt)?;
            }
            Ok(())
        }

        #[test]
        fn unix_in_place_refuses_symlink_hardlink_nonempty_dir_and_group_writable_parent(
        ) -> Result<()> {
            let (_t, w, _scope) = owned_fixture()?;
            let dummy = Entry {
                kind: "file".into(),
                hash: digest(b"x"),
                size: 1,
                ..Default::default()
            };
            // Symlink at target
            let real = w.root.join("real.bin");
            write_owned_file(&real, b"x")?;
            std::os::unix::fs::symlink(&real, w.root.join("link.bin"))?;
            assert!(matches!(
                qualify_unix_in_place_retirement(
                    &w,
                    "link.bin",
                    &dummy,
                    UnixTargetIsolation::DedicatedNamespaceQualified
                )?,
                UnixOverwriteQualification::Hold(
                    UnixOverwriteHoldReason::ForeignOrMultiLinkedTarget { .. }
                )
            ));
            // Hardlink (nlink == 2)
            fs::hard_link(&real, w.root.join("second.bin"))?;
            assert!(matches!(
                qualify_unix_in_place_retirement(
                    &w,
                    "real.bin",
                    &dummy,
                    UnixTargetIsolation::DedicatedNamespaceQualified
                )?,
                UnixOverwriteQualification::Hold(
                    UnixOverwriteHoldReason::ForeignOrMultiLinkedTarget { .. }
                )
            ));
            // Non-empty directory
            fs::create_dir(w.root.join("folder"))?;
            write_owned_file(&w.root.join("folder/child"), b"c")?;
            assert_eq!(
                qualify_unix_in_place_retirement(
                    &w,
                    "folder",
                    &dummy,
                    UnixTargetIsolation::DedicatedNamespaceQualified
                )?,
                UnixOverwriteQualification::Hold(UnixOverwriteHoldReason::NonEmptyDirectory)
            );
            // Group-writable parent
            fs::create_dir(w.root.join("gw"))?;
            fs::set_permissions(w.root.join("gw"), Permissions::from_mode(0o775))?;
            write_owned_file(&w.root.join("gw/file"), b"x")?;
            assert!(matches!(
                qualify_unix_in_place_retirement(
                    &w,
                    "gw/file",
                    &dummy,
                    UnixTargetIsolation::DedicatedNamespaceQualified
                )?,
                UnixOverwriteQualification::Hold(UnixOverwriteHoldReason::UnqualifiedParent { .. })
            ));
            // Symlink in parent directory must also be refused as UnqualifiedParent.
            fs::create_dir(w.root.join("real_dir"))?;
            fs::set_permissions(w.root.join("real_dir"), Permissions::from_mode(0o755))?;
            write_owned_file(&w.root.join("real_dir/file"), b"x")?;
            std::os::unix::fs::symlink(w.root.join("real_dir"), w.root.join("link_dir"))?;
            assert!(matches!(
                qualify_unix_in_place_retirement(
                    &w,
                    "link_dir/file",
                    &dummy,
                    UnixTargetIsolation::DedicatedNamespaceQualified
                )?,
                UnixOverwriteQualification::Hold(UnixOverwriteHoldReason::UnqualifiedParent { .. })
            ));
            Ok(())
        }

        #[test]
        #[ignore = "real Unix 512 MiB in-place overwrite and history retirement acceptance"]
        fn unix_in_place_real_512mib_overwrite_and_history_zero_copy() -> Result<()> {
            let (_t, w, scope) = owned_fixture()?;
            let write_512mib = |path: &Path, mut seed: u32| -> Result<(u64, u64, String)> {
                let mut f = OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o644)
                    .open(path)?;
                let mut block = vec![0u8; 1024 * 1024];
                let mut h = blake3::Hasher::new();
                for _ in 0..512 {
                    for chunk in block.chunks_exact_mut(4) {
                        seed ^= seed << 13;
                        seed ^= seed >> 17;
                        seed ^= seed << 5;
                        chunk.copy_from_slice(&seed.to_le_bytes());
                    }
                    f.write_all(&block)?;
                    h.update(&block);
                }
                f.sync_all()?;
                let m = f.metadata()?;
                Ok((m.dev(), m.ino(), h.finalize().to_hex().to_string()))
            };
            let target = w.root.join("large.bin");
            let (old_dev, old_ino, old_b3) = write_512mib(&target, 0x13579bdf)?;
            let old_entry = Entry {
                kind: "file".into(),
                hash: old_b3.clone(),
                size: 512 * 1024 * 1024,
                file_key: format!("{old_dev}:{old_ino}"),
                ..Default::default()
            };
            let op = digest(b"unix-512mib-in-place-overwrite");
            let stage_name = format!("upload-{op}");
            let stage_path = w.work.join(&stage_name);
            let (new_dev, new_ino, new_b3) = write_512mib(&stage_path, 0x2468ace1)?;
            let new_entry = Entry {
                kind: "file".into(),
                hash: new_b3.clone(),
                size: 512 * 1024 * 1024,
                ..Default::default()
            };
            let hist_leaf = format!("retired-{}", super::super::new_id());
            let hist_path = w.work.join(&hist_leaf);
            let mut journal = open_journal(&w, &scope)?;
            prepare_unix_in_place_retirement(
                &w,
                &mut journal,
                &op,
                "large.bin",
                &old_entry,
                Some(&stage_name),
                Some(&new_entry),
                Some(&hist_leaf),
                UnixTargetIsolation::DedicatedNamespaceQualified,
            )?;
            let receipt = recover_unix_in_place_retirement(
                &w,
                &mut journal,
                &op,
                "large.bin",
                UnixTargetIsolation::DedicatedNamespaceQualified,
                None,
            )?;
            assert_eq!((receipt.old_dev, receipt.old_ino), (old_dev, old_ino));
            assert_eq!((receipt.new_dev, receipt.new_ino), (Some(new_dev), Some(new_ino)));
            let live_m = fs::metadata(&target)?;
            let hist_m = fs::metadata(&hist_path)?;
            assert_eq!((live_m.dev(), live_m.ino(), live_m.nlink(), live_m.len()), (new_dev, new_ino, 1, 512 * 1024 * 1024));
            assert_eq!((hist_m.dev(), hist_m.ino(), hist_m.nlink(), hist_m.len()), (old_dev, old_ino, 1, 512 * 1024 * 1024));
            assert!(!stage_path.exists());
            // Confirm zero publish-* or history-copy-* files in work dir.
            for entry in fs::read_dir(&w.work)? {
                let name = entry?.file_name();
                let s = name.to_string_lossy();
                assert!(!s.starts_with("publish-") && !s.starts_with("history-copy-"), "unexpected full copy artifact: {s}");
            }
            super::super::verify_file(&target, &new_entry)?;
            super::super::verify_file(&hist_path, &old_entry)?;
            Ok(())
        }
    }
}
