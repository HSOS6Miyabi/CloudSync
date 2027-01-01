use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs::{self, File}, io::{Read, Seek, SeekFrom, Write}, path::{Path, PathBuf}, time::UNIX_EPOCH};
use walkdir::WalkDir;

pub use wps365_sdk::model::{
    digest, has_reserved_dot_segment, is_reserved_dot_segment, valid_hash, valid_path, Entry, WORK,
};
#[path="ordinary_root_claim.rs"] pub(crate) mod ordinary_root_claim;

pub const MAX_CHUNK: usize = 1024 * 1024;
pub type Entries = BTreeMap<String, Entry>;
/// An exclusive file lock that ends with this value. On Unix a process being
/// spawned holds copies of every descriptor until it calls exec, so closing the
/// file alone can leave the lock held after its owner is gone.
pub(crate) struct ExclusiveLock(File);
impl ExclusiveLock {
    pub(crate) fn try_new(file: File) -> std::io::Result<Self> {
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
pub struct Workspace { pub root: PathBuf, pub state: PathBuf, pub work: PathBuf, identity: String, work_identity: String, internal_state_identity: Option<String>, _locks: Option<std::sync::Arc<(ExclusiveLock,ExclusiveLock)>> }

pub const INTERNAL_INDEX: &str="index";
const INTERNAL_MARKER: &str=".cloudsync-index-v1";
const INTERNAL_MARKER_CONTENT:&[u8]=b"CloudSync internal index v1\n";

fn ordinary_directory(p:&Path)->Result<fs::Metadata>{
    let m=fs::symlink_metadata(p)?;
    ensure!(m.is_dir()&&!m.file_type().is_symlink(),"invalid local metadata directory");
    #[cfg(windows)]{
        use std::os::windows::fs::MetadataExt;
        ensure!(m.file_attributes()&0x400==0,"local metadata directory must not be a reparse point");
    }
    Ok(m)
}
fn make_directory(p:&Path)->Result<()>{
    match fs::create_dir(p){
        Ok(())=>Ok(()),
        Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>Ok(()),
        Err(e)=>Err(e.into()),
    }
}
pub(crate) fn proposed_path(p:&Path)->Result<PathBuf>{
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
                ensure!(m.file_attributes()&0x400==0,"invalid internal index owner marker reparse point");
            }
            ensure!(fs::read(&marker)?==INTERNAL_MARKER_CONTENT,"invalid internal index owner marker");
        },
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{
            ensure!(allow_create&&fs::read_dir(state)?.next().is_none(),"refusing to claim an existing unowned internal index directory");
            let mut f=fs::OpenOptions::new().write(true).create_new(true).open(&marker)?;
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
pub(crate) fn hold_unstarted_layout(root:&Path,state:&Path)->Result<Vec<File>>{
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
        ensure!(internal&&entry?.file_name()==std::ffi::OsStr::new(INTERNAL_MARKER),
            "index metadata exists without instance locks");
    }
    Ok(held)
}

/// The only supported overlapping index path is the already-reserved
/// root/.cloudsync-work/index. Verify intent, canonical location and ownership
/// before opening state, and keep all existing external indexes untouched.
pub(crate) fn prepare_state_directory(root:&Path,state:&Path,allow_create:bool)->Result<(PathBuf,bool)>{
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
            crate::cloud::hide_local_directory(&work)?;
            crate::cloud::hide_local_directory(&expected)?;
        }
        return Ok((expected,true));
    }
    // Reject other overlapping paths before creating anything in the workspace.
    let proposed=proposed_path(&state)?;
    ensure!(!proposed.starts_with(root),"state must be outside workspace or its reserved .cloudsync-work/index");
    if allow_create{fs::create_dir_all(&state)?;}else{ordinary_directory(&state)?;}
    let state=state.canonicalize()?;
    ensure!(!state.starts_with(root),"state must be outside workspace or its reserved .cloudsync-work/index");
    Ok((state,false))
}
/// Direct first-use allows unrelated regular external neighbors without
/// reading or modifying their content. Known control/history names, directory
/// entries and unverified locks stay HOLD. Return a stable metadata inventory
/// for the second check under ordinary workspace exclusivity.
pub(crate) type DirectFreshNeighbors=std::collections::BTreeMap<std::ffi::OsString,(String,u64,std::time::SystemTime)>;
fn direct_reserved_neighbor(name:&std::ffi::OsStr)->bool{
    let Some(name)=name.to_str() else{return true};
    let n=name.to_lowercase();
    n.starts_with(".cloudsync")||n.starts_with("cloudsync")||n.starts_with("direct.")||n.starts_with("direct-")||
    n.starts_with("wps-")||n.starts_with("restic-")||n.starts_with("exclusions.")||n=="exclusions.txt"||n=="owner.json"||
    n.ends_with(".db")||n.ends_with(".sqlite")||n.ends_with(".sqlite3")||n.ends_with("-wal")||n.ends_with("-shm")||
    n.ends_with("-journal")||n.ends_with(".lock")||n.ends_with(".request")
}
pub(crate) fn verify_direct_fresh_state(root:&Path,state:&Path,allow_empty_lock_retry:bool,locked:bool)->Result<DirectFreshNeighbors>{
    let mut neighbors=DirectFreshNeighbors::new();
    let m=match fs::symlink_metadata(state){Ok(m)=>m,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(neighbors),Err(e)=>return Err(e.into())};
    ensure!(m.is_dir(),"invalid Direct index directory");ordinary_directory(state)?;
    let internal=state.canonicalize()?==root.join(WORK).join(INTERNAL_INDEX);
    let mut saw_marker=false;let mut saw_lock=false;
    for entry in fs::read_dir(state)?{
        let entry=entry?;let name=entry.file_name();
        if internal&&name==std::ffi::OsStr::new(INTERNAL_MARKER){internal_marker(state,false)?;saw_marker=true;continue;}
        if name==std::ffi::OsStr::new("instance.lock"){
            let m=fs::symlink_metadata(entry.path())?;
            ensure!(m.is_file()&&!m.file_type().is_symlink()&&m.len()==0,"unexpected Direct instance lock; retained");
            #[cfg(windows)] {use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"unexpected Direct instance lock; retained");}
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
    // New explicit processor draft only: share the ordinary Workspace lock
    // names/order, but do not adopt pre-existing directories or lock files.
    // On failure retain any created owner markers; no retry or migration.
    #[cfg(windows)]
    pub(crate) fn open_fresh_processor_draft(root:&Path,state:&Path)->Result<Self>{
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
        Ok(Self{root:root.to_owned(),state:state.to_owned(),work,identity,work_identity,
            internal_state_identity:None,_locks:Some(std::sync::Arc::new(locks))})
    }
    #[cfg(windows)]
    pub(crate) fn processor_draft_lock_names(&self)->Result<(File,File)>{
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
        fn lock(p:&Path)->Result<ExclusiveLock>{
            if let Ok(m)=fs::symlink_metadata(p){ensure!(m.is_file()&&!m.file_type().is_symlink(),"invalid workspace lock");}
            let f=fs::OpenOptions::new().create(true).truncate(false).read(true).write(true).open(p)?;
            ExclusiveLock::try_new(f).with_context(||format!("workspace or index already in use: {}",p.display()))
        }
        let locks=if shared{None}else{Some(std::sync::Arc::new((lock(&work.join("instance.lock"))?,lock(&state.join("instance.lock"))?)))};
        Ok(Self{root,state,work,identity,work_identity,internal_state_identity,_locks:locks})
    }
    #[cfg(windows)]
    pub(crate) fn open_existing_wps_seed_only(root:&Path,state:&Path)->Result<(Self,WpsSessionCacheOwner)>{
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
        ensure!(!crate::cloud::owned_root(&root.canonicalize()?)?,"saved-seed test cannot use a Cloud Filter root");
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
    pub(crate) fn qualify_wps_session_cache_owner(&self)->Result<WpsSessionCacheOwner>{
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
    pub(crate) fn root_identity(&self)->&str{&self.identity}
    pub(crate) fn require_exclusive_owner(&self)->Result<()>{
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
                    else if it.peek().is_none(){ensure!(m.is_dir()||m.is_file()||crate::cloud::is_placeholder(&p)||crate::links::is_approved_junction(&p,&self.root),"unsupported file type");}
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
        let p=self.root.join(name);
        if !fs::symlink_metadata(&p).is_ok_and(|m|m.file_type().is_symlink())||crate::links::is_approved_junction(&p,&self.root){return Ok(None);}
        self.checked_path(name,false,true)?; // the parents must not be links
        Ok(crate::links::inspect_symlink_as_strm(&p,name,&self.root)?.map(|(listed,_,entry)|(listed,entry)))
    }
    pub fn inspect(&self,name:&str,old:Option<&Entry>,force:bool)->Result<Entry>{
        Ok(self.inspect_content(name,old,force,false,true)?.0)
    }
    pub fn inspect_content(&self,name:&str,old:Option<&Entry>,force:bool,catalog:bool,verify_root:bool)->Result<(Entry,Option<Manifest>)>{
        let Some(p)=self.checked_path(name,verify_root,true)? else{return Ok((Entry::default(),None));};
        let m=match fs::symlink_metadata(&p){Ok(m)=>m,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{if let Some((_,_,entry))=crate::links::read_symlink_strm_for_rel(&self.root,name)?{return Ok((entry,None));}return Ok((Entry::default(),None));},Err(e)=>return Err(e.into())};
        if m.file_type().is_symlink()&&!crate::links::is_approved_junction(&p,&self.root){
            // Opening the link here would read the target's content.
            let (listed,entry)=self.link_entry(name)?.context("workspace link changed during inspection")?;
            ensure!(listed==name,"symbolic link in workspace path");
            return Ok((entry,None));
        }
        let key=file_key(&p,&m);
        if m.is_dir(){return Ok((Entry{file_key:key,..Entry::directory()},None));}
        let cloud=crate::cloud::is_placeholder(&p);
        if cloud{if let Some(mut e)=crate::cloud::placeholder_at(&p,name)?{e.file_key=key;return Ok((e,None));}}
        let modified=mtime(&m);
        // A clean on-demand placeholder was returned above. For a resident
        // in-sync placeholder (transformed/non-range synced file), reuse the
        // cached BLAKE3 entry only when `!force`, metadata matches, and the
        // kernel reports IN_SYNC with the exact matching resident hash. Dirty
        // placeholders always fall through to hash the real bytes on disk.
        if !force {
            if let Some(e)=old {
                if e.kind=="file"&&e.modified==modified&&e.size==m.len()&&e.file_key==key{
                    if !cloud || crate::cloud::resident_placeholder_clean_hash(&p,m.len()).ok().flatten().as_deref()==Some(e.hash.as_str()){
                        return Ok((e.clone(),None));
                    }
                }
            }
        }
        let file=File::open(&p)?;
        let before=file.metadata()?;
        let mut input=cloudsync_transfer_io::file::input(&file)?;
        let (n,hash,content)=if catalog{
            let mf=manifest(&mut input)?;
            (mf.size,mf.hash.clone(),Some(mf))
        }else{
            let mut h=blake3::Hasher::new();
            let n=std::io::copy(&mut input,&mut h)?;
            (n,h.finalize().to_hex().to_string(),None)
        };
        let after=file.metadata()?;
        let current=fs::metadata(&p)?;
        ensure!(n==before.len()&&after.len()==n&&mtime(&before)==mtime(&after)&&mtime(&after)==mtime(&current)&&file_key(&p,&current)==key,"file changed while reading");
        Ok((Entry{kind:"file".into(),hash,size:n,modified,file_key:key,..Entry::default()},content))
    }
    pub fn scan(&self,old:&Entries,force:bool)->Result<Entries>{self.scan_content(old,force,false,&mut |_|Ok(()))}
    pub fn scan_each(&self,force:bool,lookup:impl FnMut(&str)->Result<Option<Entry>>,visit:impl FnMut(String,Entry,Option<Manifest>)->Result<()>)->Result<()>{
        self.scan_each_filtered(force,lookup,visit,|_|true)
    }
    pub fn scan_each_filtered(&self,force:bool,lookup:impl FnMut(&str)->Result<Option<Entry>>,visit:impl FnMut(String,Entry,Option<Manifest>)->Result<()>,include:impl Fn(&str)->bool)->Result<()>{
        self.scan_each_filtered_typed(force,lookup,visit,|path,_|include(path))
    }
    pub fn scan_each_filtered_typed(&self,force:bool,mut lookup:impl FnMut(&str)->Result<Option<Entry>>,mut visit:impl FnMut(String,Entry,Option<Manifest>)->Result<()>,include:impl Fn(&str,bool)->bool)->Result<()>{
        self.verify()?;
        let mut stack = vec![self.root.clone()];
        let mut seen_dirs = std::collections::HashSet::new();
        while let Some(dir) = stack.pop() {
            for item in fs::read_dir(&dir)? {
                let item = item?;
                let full = item.path();
                let fname = item.file_name();
                if dir == self.root && fname.to_string_lossy().eq_ignore_ascii_case(WORK) {
                    continue;
                }
                let name = full.strip_prefix(&self.root)?.to_str().context("non-UTF8 path")?.replace('\\', "/");
                ensure!(valid_path(&name), "unsupported path: {name}");
                let md = fs::symlink_metadata(&full)?;
                // Project local symbolic links as OpenList-compatible `.strm` entries.
                if md.file_type().is_symlink() {
                    if let Some((strm_rel, _bytes, strm_entry)) = crate::links::inspect_symlink_as_strm(&full, &name, &self.root)? {
                        if include(&strm_rel, false) {
                            visit(strm_rel, strm_entry, None)?;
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
                        let tmd = fs::metadata(&full)?;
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
                let (e, m) = self.inspect_content(&name, old.as_ref(), force, true, false)?;
                ensure!(e.exists(), "entry changed during scan");
                visit(name, e, m)?;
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
            let (name,(e,m))=match self.link_entry(&name)?{
                Some((listed,entry))=>(listed,(entry,None)),
                None=>{let found=self.inspect_content(&name,old.get(&name),force,catalog,false)?;(name,found)}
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
pub(crate) fn file_key(_: &Path,m:&fs::Metadata)->String{use std::os::unix::fs::MetadataExt;format!("{}:{}",m.dev(),m.ino())}
#[cfg(windows)]
pub(crate) fn file_key(p:&Path,_:&fs::Metadata)->String{crate::cloud::file_id(p).unwrap_or_default()}
#[cfg(not(any(unix,windows)))]
pub(crate) fn file_key(_: &Path,_:&fs::Metadata)->String{String::new()}

#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
pub struct Chunk {pub offset:u64,pub len:u32,pub hash:String}
#[derive(Debug,Clone,Default,Serialize,Deserialize,PartialEq,Eq)]
pub struct Manifest {pub size:u64,pub hash:String,pub chunks:Vec<Chunk>}
impl Manifest {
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
fn candidates(bytes:&[u8],start:usize,end:usize)->Vec<(usize,bool)>{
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
pub fn read_chunk(f:&mut File,c:&Chunk)->Result<Vec<u8>>{
    let mut b=vec![0;c.len as usize];cloudsync_transfer_io::file::Reader::new(f,c.offset)?.read_exact(&mut b)?;
    ensure!(digest(&b)==c.hash,"chunk changed");Ok(b)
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
fn verify_valid_manifest_stream(mut file:impl Read,m:&Manifest)->Result<()>{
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
fn history_handle_key(f:&File)->Result<(String,u64)>{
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
fn open_history_read(path:&Path)->Result<File>{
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
pub(crate) struct ScopedUploadStage {
    pub(crate) file:File,
    path:PathBuf,
    key:String,
    #[cfg(windows)]
    _parent:Option<File>,
}
impl ScopedUploadStage {
    pub(crate) fn open(w:&Workspace,path:&Path,read:bool,create_new:bool)->Result<Self>{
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
    pub(crate) fn open_private(w:&Workspace,path:&Path)->Result<Self>{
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
    pub(crate) fn verify(&self,w:&Workspace)->Result<()>{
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
pub(crate) fn open_verified_history_download(path:&Path,e:&Entry)->Result<File>{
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
    pub(crate) fn hold_ordinary_publish_readback(&self,name:&str,expected:&Entry,observed:&Entry)->Result<File>{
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
    pub(crate) fn verify_prepared_history(&self,target:&Path,e:&Entry)->Result<()>{
        self.verify()?;ensure!(e.kind=="file"&&e.valid()&&!e.file_key.is_empty(),"history source identity was not journaled");
        let mut f=open_history_read(target)?;let (id,links)=history_handle_key(&f)?;
        ensure!(id!=e.file_key&&links==1,"published history is not independent");
        #[cfg(windows)] crate::managed_local_security::private_file_locked(&f)?;
        #[cfg(unix)] {use std::os::unix::fs::MetadataExt;ensure!(f.metadata()?.mode()&0o077==0,"history is not private");}
        let stamp=f.metadata()?.modified()?;
        history_verify_handle(&mut f,target,e,&id,stamp)?;self.verify()?;Ok(())
    }
    /// Keep the transaction rollback object separate from any published history or restored file.
    pub(crate) fn independent_history_copy(&self,source:&Path,target:&Path,e:&Entry,private:bool,replay:bool)->Result<()> {
        self.independent_history_copy_inner(source,target,e,private,replay,false,false)
    }
    /// Native server fresh publication only, not history restore/replay.
    #[cfg(windows)]
    pub(crate) fn independent_upload_publish_copy(&self,source:&Path,target:&Path,e:&Entry)->Result<()> {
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
        #[cfg(windows)] let original_acl=crate::managed_local_security::acl_fingerprint_handle(&from)?;
        // A replay is accepted only after checking independent identity and complete bytes.
        let validate_target=|dest:&Path,expected:Option<&str>|->Result<()>{
            let mut f=open_history_read(dest)?;let (id,links)=history_handle_key(&f)?;
            ensure!(id!=original_id&&links==1&&expected.is_none_or(|x|x==id),"history copy is not independent");
            #[cfg(windows)] {
                if private{crate::managed_local_security::private_file_locked(&f)?;}
                else{ensure!(crate::managed_local_security::acl_fingerprint_handle(&f)?==original_acl,"ordinary restore ACL changed");}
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
            else{ensure!(crate::managed_local_security::acl_fingerprint_handle(stage.as_file())?==original_acl,"ordinary restore ACL cannot be preserved");}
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
    // Fresh Native client replacement only. Bind the private history
    // creator to the exact download key before any old bytes are copied.
    #[cfg(windows)]
    pub(crate) fn apply_fresh_client_download(&self,a:&Apply)->Result<()>{
        let key=digest(format!("{}\0{}",a.path,a.new.hash).as_bytes());
        ensure!(a.old.kind=="file"&&a.new.kind=="file"&&a.stage==format!("download-{key}")&&crate::storage::independent_history_id(&a.backup).is_some(),"fresh client history scope changed");
        self.apply_inner(a,true)
    }
    // Fresh server file replacement only. Recovery and ordinary callers still
    // enter apply() and cannot opt in to a new archive stage creator.
    #[cfg(windows)]
    pub(crate) fn apply_fresh_server_upload(&self,a:&Apply,mutation_id:&str)->Result<()>{
        ensure!(valid_hash(mutation_id)&&a.stage==format!("publish-{mutation_id}")&&a.old.kind=="file"&&a.new.kind=="file"&&crate::storage::independent_history_id(&a.backup).is_some(),"fresh server history application scope changed");
        self.apply_inner(a,true)
    }
    // Fresh ordinary server file deletion uses the same qualified private
    // history creator. No upload stage, directory/type replacement or
    // recovery/restore path is admitted here.
    #[cfg(windows)]
    pub(crate) fn apply_fresh_server_tombstone(&self,a:&Apply,mutation_id:&str)->Result<()>{
        ensure!(valid_hash(mutation_id)&&a.stage.is_empty()&&a.old.kind=="file"&&a.new.kind.is_empty()&&a.new.valid()&&crate::storage::independent_history_id(&a.backup).is_some(),"fresh server tombstone history scope changed");
        self.apply_inner(a,true)
    }
    // Called only for a durably bound, exact tagged server file replacement,
    // including restart after recover() revalidates that binding. The private
    // history factory creates a new current-owner child; ordinary recovery
    // and import continue to use their existing entry points.
    #[cfg(windows)]
    pub(crate) fn apply_fresh_server_restore(&self,a:&Apply)->Result<()>{
        ensure!(fresh_server_restore_history_scope_matches(a),"fresh server restore history scope changed");
        self.apply_inner(a,true)
    }
    fn apply_inner(&self,a:&Apply,native_private_history:bool)->Result<()>{
        #[cfg(not(windows))] let _=native_private_history;
        let p=self.path(&a.path)?;
        let before=self.inspect(&a.path,None,true)?;
        let backup=self.work.join(&a.backup);
        let stage=self.work.join(&a.stage);
        let history=crate::storage::independent_history_id(&a.backup).map(|id|self.work.join(format!("retired-{id}")));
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
#[cfg(any(windows,test))]
fn fresh_server_restore_history_scope_matches(a:&Apply)->bool{
    valid_path(&a.path)&&a.old.kind=="file"&&a.new.kind=="file"&&
        a.old.valid()&&a.new.valid()&&!a.old.same(&a.new)&&!a.old.file_key.is_empty()&&
        a.stage.strip_prefix("restore-").is_some_and(|id|id.len()==32&&id.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()))&&
        crate::storage::independent_history_id(&a.backup).is_some()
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
        let h=crate::storage::independent_history_id(&backup).unwrap();let occupied=w.work.join(format!("retired-{h}"));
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
pub(crate) struct WpsSessionCacheOwner{
    workspace:Workspace,
    root_id:String,
    work_id:String,
    state_id:String,
    leases:Vec<File>,
    work_lock:File,
    state_lock:File,
}
#[cfg(windows)]
pub(crate) fn ordinary_handle_identity(file:&File,directory:bool)->Result<String>{
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle,BY_HANDLE_FILE_INFORMATION};
    let mut info:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
    ensure!(unsafe{GetFileInformationByHandle(file.as_raw_handle() as _,&mut info)}!=0 &&
        info.dwFileAttributes&0x400==0 && ((info.dwFileAttributes&0x10)!=0)==directory &&
        (directory||info.nNumberOfLinks==1)&&info.dwVolumeSerialNumber!=0&&
        (info.nFileIndexHigh!=0||info.nFileIndexLow!=0),"ordinary handle identity unavailable");
    Ok(format!("{:08x}:{:08x}{:08x}",info.dwVolumeSerialNumber,info.nFileIndexHigh,info.nFileIndexLow))
}
#[cfg(windows)]
pub(crate) fn ordinary_directory_lease(path:&Path)->Result<File>{
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS,FILE_FLAG_OPEN_REPARSE_POINT,FILE_LIST_DIRECTORY,FILE_READ_ATTRIBUTES,FILE_SHARE_READ,FILE_SHARE_WRITE};
    // Attribute-only handles do not enforce the no-delete share mode.
    let file=fs::OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES|FILE_LIST_DIRECTORY)
        .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
    let _=ordinary_handle_identity(&file,true)?;
    Ok(file)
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
    pub(crate) fn verify(&self)->Result<()>{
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
    pub(crate) fn hold_seed_only_child_directory(&self,path:&Path)->Result<File>{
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
