//! WPS shared-companion observation: read-only committed local
//! baseline + exact current resident/metadata-only clean CF observations.
//! No config/token/account/network, no hydration, no owner DB mutation,
//! no durable ordinary Index or mutation authority. The caller
//! retains the same existing baseline DB physical lease and an in-memory
//! disposable index only. Ambiguous scope or a pending owner operation HOLD.
use super::*;
use std::{fs::File,io::Read};
// Only coarse, non-secret outcomes cross the media process boundary.
// Never use an error string or an untrusted path to authorize a retry.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[repr(u8)]
pub enum WpsMediaHold {
    Waiting=81,
    Recovery=82,
    Changed=83,
    Identity=84,
    Limit=85,
    Unavailable=86,
}
impl std::fmt::Display for WpsMediaHold {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
        write!(f,"WPS media snapshot unavailable ({self:?})")
    }
}
impl std::error::Error for WpsMediaHold {}
impl WpsMediaHold {
    #[doc(hidden)] pub fn classify(error:&anyhow::Error)->Self {
        if let Some(kind)=error.downcast_ref::<Self>(){return *kind}
        if error.is::<cloudsync_engine::index::SharedOwnerPending>(){return Self::Recovery}
        if let Some(e)=error.downcast_ref::<rusqlite::Error>(){
            if matches!(e.sqlite_error_code(),Some(rusqlite::ErrorCode::DatabaseBusy|rusqlite::ErrorCode::DatabaseLocked)){
                return Self::Waiting
            }
        }
        if let Some(e)=error.downcast_ref::<std::io::Error>(){
            if matches!(e.kind(),std::io::ErrorKind::NotFound|std::io::ErrorKind::WouldBlock|std::io::ErrorKind::UnexpectedEof){
                return Self::Waiting
            }
            #[cfg(windows)]
            if matches!(e.raw_os_error(),Some(32|33)){return Self::Waiting}
        }
        Self::Unavailable
    }
}
const MAX_MEDIA_ROWS:usize=8192;
const MAX_ROW_BYTES:usize=64*1024;
const MAX_BASELINE_BYTES:usize=64*1024*1024;
const MAX_RESIDENT_BYTES:u64=2*1024*1024*1024;
const MAX_DEPTH:usize=32;

#[doc(hidden)] pub struct WpsMediaObservation{
    entries:Entries,baseline_digest:String,
}
impl WpsMediaObservation{
    #[doc(hidden)] pub fn baseline_digest(&self)->&str{&self.baseline_digest}
    #[doc(hidden)] pub fn into_entries(self)->Entries{self.entries}
}

fn ready(db:&Connection)->Result<()>{
    ensure!(db.query_row("PRAGMA query_only",[],|r|r.get::<_,i64>(0))?==1,
        "WPS media baseline must be query-only");
    require_resolved_journals(db).context(WpsMediaHold::Recovery)?;
    ensure!(!remote_original_receipt::has_deleted(db)?,WpsMediaHold::Recovery);
    ensure!(db.query_row("SELECT count(*) FROM wps_upload_revision WHERE confirmed_id IS NULL OR confirmed_ver IS NULL",[],|r|r.get::<_,i64>(0))?==0,
        WpsMediaHold::Recovery);
    Ok(())
}

fn baseline_rows(w:&Workspace,db:&Connection,scope:&std::sync::OnceLock<String>)->Result<(String,Vec<(String,Baseline)>)>{
    // Only the owner creates the schema and binds a local root. A saved
    // display path can change on rename; the physical identity must match.
    ensure!(db.query_row("SELECT count(*) FROM main.sqlite_master WHERE type='table' AND name IN ('wps_meta','wps_base','wps_upload_revision')",[],|r|r.get::<_,i64>(0))?==3,
        WpsMediaHold::Waiting);
    let binding:String=db.query_row("SELECT value FROM main.wps_meta WHERE key='binding' AND typeof(value)='text' AND length(CAST(value AS BLOB))=64",[],|r|r.get(0)).optional()?.context(WpsMediaHold::Waiting)?;
    ensure!(model::valid_hash(&binding),WpsMediaHold::Identity);
    let local:String=db.query_row("SELECT value FROM main.wps_meta WHERE key='local_root_v1' AND typeof(value)='text' AND length(CAST(value AS BLOB)) BETWEEN 1 AND 262144",[],|r|r.get(0)).optional()?.context(WpsMediaHold::Waiting)?;
    let owner:LocalRootBinding=serde_json::from_str(&local).context(WpsMediaHold::Identity)?;
    ensure!(owner.identity==w.root_identity()&&scope.get_or_init(||binding.clone())==&binding,WpsMediaHold::Identity);
    ready(db)?;
    let count:usize=db.query_row("SELECT count(*) FROM wps_base",[],|r|r.get::<_,i64>(0))?.try_into()?;
    ensure!(count<=MAX_MEDIA_ROWS,WpsMediaHold::Limit);
    let mut q=db.prepare("SELECT path,data FROM wps_base WHERE typeof(path)='text' AND length(CAST(path AS BLOB)) BETWEEN 1 AND 2048
        AND typeof(data)='text' AND length(CAST(data AS BLOB)) BETWEEN 1 AND 65536 ORDER BY path LIMIT 8193")?;
    let mut rows=q.query([])?;let mut output=Vec::new();let mut used=0usize;let mut folded=BTreeSet::new();
    let mut seal=blake3::Hasher::new();seal.update(b"CloudSync/Wps/shared-media-observation/v1\0");seal.update(binding.as_bytes());
    while let Some(row)=rows.next()?{
        let path:String=row.get(0)?;let raw:String=row.get(1)?;
        used=used.checked_add(path.len()).and_then(|n|n.checked_add(raw.len())).context("WPS media memory view bytes")?;
        ensure!(raw.len()<=MAX_ROW_BYTES&&used<=MAX_BASELINE_BYTES&&model::valid_path(&path)
            &&path.split('/').count()<=MAX_DEPTH&&folded.insert(path.to_lowercase()),"WPS media baseline bounds/path");
        let base:Baseline=serde_json::from_str(&raw)?;
        ensure!(matches!(base.kind.as_str(),"file"|"dir")&&base.local_entry().valid()&&base.group_id>0&&base.remote_id>0
            &&base.fsha.len()<=512&&base.local_file_key.len()<=128,"WPS media baseline row invalid");
        seal.update(&(path.len() as u64).to_le_bytes());seal.update(path.as_bytes());
        seal.update(&(raw.len() as u64).to_le_bytes());seal.update(raw.as_bytes());
        output.push((path,base));
    }
    ensure!(output.len()==count,"WPS media baseline row type/extent changed");
    Ok((seal.finalize().to_hex().to_string(),output))
}

// Windows no-delete directory/metadata leases. A registered WPS CF root
// is the sole root-level reparse exception; unproven child reparse ancestors
// are never traversed. On Unix this is a current held inode observation,
// not an atomic path guarantee.
pub(super) struct MediaParent{path:PathBuf,id:String,file:File}
#[cfg(windows)]
fn held_identity(file:&File,directory:bool,allow_reparse:bool)->Result<String>{
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle,BY_HANDLE_FILE_INFORMATION};
    let mut info:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
    ensure!(unsafe{GetFileInformationByHandle(file.as_raw_handle() as _,&mut info)}!=0
        &&((info.dwFileAttributes&0x10)!=0)==directory&&(allow_reparse||info.dwFileAttributes&0x400==0)
        &&(directory||info.nNumberOfLinks==1),"WPS media held physical identity unavailable");
    Ok(format!("{:x}:{:x}",info.dwVolumeSerialNumber,((info.nFileIndexHigh as u64)<<32)|info.nFileIndexLow as u64))
}
#[cfg(not(windows))]
fn held_identity(file:&File,directory:bool,_:bool)->Result<String>{
    let m=file.metadata()?;ensure!(m.is_dir()==directory,"WPS media held type changed");
    Ok(model::file_key(Path::new(""),&m))
}
#[cfg(windows)]
fn final_path(file:&File,path:&Path)->Result<()>{
    use std::os::windows::{io::AsRawHandle,ffi::OsStrExt};
    use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
    let expected:Vec<u16>=path.as_os_str().encode_wide().collect();let mut actual=vec![0u16;32768];
    let n=unsafe{GetFinalPathNameByHandleW(file.as_raw_handle() as _,actual.as_mut_ptr(),actual.len() as u32,0)} as usize;
    let fold=|c:u16|if (65..=90).contains(&c){c+32}else{c};
    ensure!(n>0&&n<actual.len()&&n==expected.len()&&actual[..n].iter().copied().map(fold).eq(expected.into_iter().map(fold)),
        "WPS media held final path changed");Ok(())
}
#[cfg(not(windows))]
fn final_path(_: &File,path:&Path)->Result<()>{
    ensure!(path.canonicalize()?==path,"WPS media canonical path changed");Ok(())
}
fn open_metadata(path:&Path,directory:bool)->Result<File>{
    let mut options=fs::OpenOptions::new();options.read(true);
    #[cfg(windows)]{
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES,FILE_LIST_DIRECTORY,FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FLAG_OPEN_REPARSE_POINT,FILE_SHARE_READ,FILE_SHARE_WRITE};
        options.access_mode(FILE_READ_ATTRIBUTES|if directory{FILE_LIST_DIRECTORY}else{0})
            .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|0x00100000|if directory{FILE_FLAG_BACKUP_SEMANTICS}else{0});
    }
    #[cfg(not(windows))]let _=directory;
    Ok(options.open(path)?)
}
fn parent_name(w:&Workspace,p:&Path)->Result<(String,bool)>{
    let m=fs::symlink_metadata(p)?;
    ensure!(m.is_dir()&&!m.file_type().is_symlink(),"WPS media parent not ordinary");
    #[cfg(windows)]
    let allow_reparse={
        use std::os::windows::fs::MetadataExt;
        let is_reparse = m.file_attributes() & 0x400 != 0;
        let allow = is_reparse && cloud::owned_root(&w.root).unwrap_or(false) && (p == w.root || cloud::is_placeholder(p));
        ensure!((allow||!is_reparse)
            &&m.file_attributes()&(0x1000|0x40000|0x400000)==0,"WPS media parent reparse or recall ambiguous");
        allow
    };
    #[cfg(not(windows))]
    let allow_reparse={let _=w;false};
    let id=model::file_key(p,&m);ensure!(!id.is_empty(),"WPS media parent identity unavailable");
    Ok((id,allow_reparse))
}
pub(super) fn ordinary_parents(w:&Workspace,path:&Path)->Result<Vec<MediaParent>>{
    let parent=path.parent().context("WPS media item parent")?;
    ensure!(parent.starts_with(&w.root),"WPS media path escaped root");
    let rel=parent.strip_prefix(&w.root)?;
    let mut ancestors=vec![w.root.clone()];let mut current=w.root.clone();
    for c in rel.components(){
        let std::path::Component::Normal(name)=c else{bail!("WPS media parent component")};
        current.push(name);ancestors.push(current.clone());
    }
    ensure!(ancestors.len()<=MAX_DEPTH,"WPS media parent depth");
    let mut out=Vec::new();
    for p in ancestors{
        let(id,allow_reparse)=parent_name(w,&p)?;let file=open_metadata(&p,true)?;
        ensure!(held_identity(&file,true,allow_reparse)?==id&&parent_name(w,&p)?.0==id,"WPS media parent identity changed");
        final_path(&file,&p)?;out.push(MediaParent{path:p,id,file});
    }
    Ok(out)
}
pub(super) fn verify_parents(w:&Workspace,path:&Path,prior:&[MediaParent])->Result<()>{
    w.verify()?;ensure!(prior.first().is_some_and(|p|p.path==w.root)
        &&prior.last().is_some_and(|p|Some(p.path.as_path())==path.parent()),"WPS media parent scope changed");
    for p in prior{
        let(id,allow_reparse)=parent_name(w,&p.path)?;
        ensure!(id==p.id&&held_identity(&p.file,true,allow_reparse)?==id,"WPS media parent identity changed");
        final_path(&p.file,&p.path)?;
    }
    Ok(())
}

fn observe_item(w:&Workspace,name:&str,base:&Baseline,total:&mut u64)->Result<Entry>{
    let path=w.path(name)?;let parents=ordinary_parents(w,&path)?;
    let named=fs::symlink_metadata(&path)?;
    ensure!(!named.file_type().is_symlink(),"WPS media item link refused");
    let id=model::file_key(&path,&named);ensure!(!id.is_empty(),"WPS media item identity unavailable");
    if base.kind=="dir"{
        ensure!(named.is_dir(),"WPS media directory changed");
        #[cfg(windows)]{
            use std::os::windows::fs::MetadataExt;
            let attrs = named.file_attributes();
            let valid_cf_dir = attrs & 0x400 != 0 && cloud::owned_root(&w.root).unwrap_or(false) && cloud::is_placeholder(&path);
            ensure!((valid_cf_dir || attrs & 0x400 == 0) && attrs & (0x1000 | 0x40000 | 0x400000) == 0,
                "WPS media directory reparse ambiguous");
        }
        verify_parents(w,&path,&parents)?;
        ensure!(model::file_key(&path,&fs::symlink_metadata(&path)?)==id,"WPS media directory changed");
        return Ok(Entry{file_key:id,..Entry::directory()})
    }
    ensure!(named.is_file()&&!base.local_file_key.is_empty()&&id==base.local_file_key&&named.len()==base.size,
        "WPS media current file identity/extent differs from baseline");
    // Metadata only: never open a dirty/unrecognized cloud placeholder for
    // data and never ask the provider to hydrate it as part of this view.
    if cloud::is_placeholder(&path){
        let held=open_metadata(&path,false)?;
        ensure!(held_identity(&held,false,true)?==id,"WPS media held placeholder physical identity differs");
        final_path(&held,&path)?;
        let ph=cloud::wps_placeholder_at(&path,name)?.context("WPS media placeholder is not clean/current")?;
        ensure!(ph.path==name&&ph.group_id==base.group_id&&ph.file_id==base.remote_id&&ph.fver==base.fver
            &&ph.size==base.remote_size&&ph.fsha==base.fsha,"WPS media placeholder exact baseline mismatch");
        let mut e=ph.entry();e.file_key=id.clone();
        ensure!(base.local_matches(&e),"WPS media placeholder content identity mismatch");
        verify_parents(w,&path,&parents)?;
        ensure!(model::file_key(&path,&fs::symlink_metadata(&path)?)==id&&cloud::wps_placeholder_at(&path,name)?.as_ref()==Some(&ph)&&held_identity(&held,false,true)?==id,
            "WPS media metadata-only placeholder changed");
        final_path(&held,&path)?;return Ok(e)
    }
    #[cfg(windows)]{
        use std::os::windows::fs::MetadataExt;
        ensure!(named.file_attributes()&(0x400|0x1000|0x40000|0x400000)==0,"WPS media resident file unavailable or recall-required");
    }
    *total=total.checked_add(base.size).context("WPS media resident byte budget")?;
    ensure!(*total<=MAX_RESIDENT_BYTES,WpsMediaHold::Limit);
    let mut options=fs::OpenOptions::new();options.read(true);
    #[cfg(windows)]{
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_FLAG_OPEN_REPARSE_POINT};
        options.share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|0x00100000);
    }
    let held=options.open(&path)?;let hm=held.metadata()?;
    let mut reader=cloudsync_transfer_io::file::input(&held)?;
    #[cfg(windows)]{
        use std::os::windows::fs::MetadataExt;
        ensure!(hm.file_attributes()&(0x400|0x1000|0x40000|0x400000)==0,"WPS media held file not resident");
        final_path(&held,&path)?;
    }
    ensure!(hm.is_file()&&hm.len()==base.size&&held_identity(&held,false,false)?==id,"WPS media held file identity changed");
    let mut hash=blake3::Hasher::new();let mut left=base.size;let mut buf=[0u8;64*1024];
    while left>0{let n=left.min(buf.len() as u64) as usize;reader.read_exact(&mut buf[..n])?;hash.update(&buf[..n]);left-=n as u64;}
    let after=fs::symlink_metadata(&path)?;
    ensure!(reader.read(&mut buf[..1])?==0&&hash.finalize().to_hex().as_str()==base.hash
        &&held.metadata()?.len()==base.size&&held_identity(&held,false,false)?==id
        &&after.len()==base.size&&model::file_key(&path,&after)==id
        &&hm.modified()?==held.metadata()?.modified()?&&hm.modified()?==after.modified()?,
        "WPS media resident source changed; no stale baseline");
    verify_parents(w,&path,&parents)?;
    final_path(&held,&path)?;
    Ok(base.local_entry())
}

/// Caller supplies a verified physical existing WPS baseline read-only
/// connection. No durable owner DB or workspace changes. Any incomplete
/// row/physical observation holds the whole memory view (never infer deletes).
#[doc(hidden)] pub fn observe_shared_wps_media(w:&Workspace,db:&Connection,scope:&std::sync::OnceLock<String>)->Result<WpsMediaObservation>{
    w.verify()?;
    let tx=db.unchecked_transaction()?;
    let (baseline_digest,rows)=baseline_rows(w,db,scope)?;
    let mut entries=Entries::new();let mut total=0u64;
    for (name,base) in rows{
        let e=observe_item(w,&name,&base,&mut total).map_err(|e|{
            if e.is::<WpsMediaHold>(){e}else{e.context(WpsMediaHold::Changed)}
        })?;
        ensure!(entries.insert(name,e).is_none(),"WPS media duplicate baseline path");
    }
    ready(db)?;w.verify()?;tx.rollback()?;
    Ok(WpsMediaObservation{entries,baseline_digest})
}
/// Recheck journal status and exact committed baseline bytes in a fresh
/// read-only transaction before exposing a previously built in-memory view.
#[doc(hidden)] pub fn current_shared_wps_media_digest(w:&Workspace,db:&Connection,scope:&std::sync::OnceLock<String>)->Result<String>{
    let tx=db.unchecked_transaction()?;
    let (digest,_)=baseline_rows(w,db,scope)?;
    tx.rollback()?;Ok(digest)
}
