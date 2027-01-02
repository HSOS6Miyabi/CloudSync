use cloudsync_engine::index::*;
use cloudsync_base::model::*;
#[cfg(windows)] #[path="server_management_metadata.rs"] mod management_metadata;
use anyhow::{ensure,Context,Result};
use axum::{body::{Body,Bytes},extract::{DefaultBodyLimit,Query,State,WebSocketUpgrade},extract::ws::Message,http::{HeaderMap,StatusCode,Request},middleware::{self,Next},response::{IntoResponse,Response,sse::{Sse,Event,KeepAlive}},routing::{get,post,put,any},Json,Router};
use base64::Engine;
use serde::{Serialize,Deserialize};
use std::{collections::{BTreeMap,HashMap},fs::{self,File,OpenOptions},path::Path, sync::{Arc,Mutex,RwLock},time::Duration};
use subtle::ConstantTimeEq;
use tokio::sync::{watch,Mutex as AsyncMutex};
use tokio_stream::{wrappers::WatchStream,StreamExt};
use dav_server::{DavHandler,davpath::DavPath,ls::DavLockSystem,memls::MemLs};
pub use cloudsync_engine::server::Upload;
use cloudsync_engine::server::{expired_upload_description,server_upload_state,UPLOAD_DESCRIPTION_LIMIT};
pub use crate::wps::sync::media_observation::WpsMediaHold;
#[cfg(any(windows,target_os="linux",target_os="macos"))] use cloudsync_engine::server::server_single_stage;
#[cfg(windows)] use cloudsync_engine::server::server_replacement_stage;
// Restore stage reservation is based on the committed version size. Never
// permit a replaced or growing source to write more than this reservation.
fn copy_restore_stage(source:&mut impl std::io::Read,dest:&mut impl std::io::Write,e:&Entry)->Result<()>{
    ensure!(e.kind=="file"&&e.valid(),"invalid restore version");
    let actual=cloudsync_base::ordinary_file::copy_checked(source,dest,e.size)?;
    ensure!(actual.size==e.size&&actual.digest==e.hash,"restore source content changed");
    Ok(())
}

// Restore preparation may reclaim a failed copy only before closing the same
// CREATE_NEW handle. A missing optional proof preserves the previous behavior.
fn copy_restore_stage_file(w:&Workspace,target:&Path,source:&mut impl std::io::Read,e:&Entry,allow_optional_delete:bool)->Result<()>{
    #[cfg(windows)]
    if allow_optional_delete{
        if let Some((mut file,proof))=cloudsync_base::managed_local_security::try_create_restore_stage(w,target){
            let result=copy_restore_stage(source,&mut file,e).and_then(|_|Ok(file.sync_all()?));
            if result.is_err(){
                if let Some(proof)=proof.as_ref(){let _=proof.clear_failed_copy(w,&file);}
            }
            drop(file);drop(proof);
            return result
        }
    }
    #[cfg(not(windows))]
    let _=(w,allow_optional_delete);
    let mut opts=OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]{
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC);
    }
    let mut file=opts.open(target)?;
    copy_restore_stage(source,&mut file,e)?;file.sync_all()?;Ok(())
}

// Managed owners already serialize authenticated read/finish work. One admitted
// HTTP request per attachment avoids a queue of detached blocking jobs.
pub(crate) struct ManagedThumbnailJob{
    permit:Arc<tokio::sync::OwnedSemaphorePermit>,
}
impl ManagedThumbnailJob{
    fn try_new(pool:&Arc<tokio::sync::Semaphore>)->Option<Self>{
        Some(Self{permit:Arc::new(pool.clone().try_acquire_owned().ok()?)})
    }
    pub(crate) async fn run<T:Send+'static>(&self,work:impl FnOnce()->T+Send+'static)->Result<T,tokio::task::JoinError>{
        let permit=self.permit.clone();
        cloudsync_base::transfer::dispatch::indexed(move||{let _permit=permit;work()}).await
    }
}
#[cfg(test)]
#[tokio::test]
async fn managed_thumbnail_admission_holds_cancelled_read_and_finish_until_natural_end()->Result<()>{
    use std::sync::atomic::{AtomicUsize,Ordering};
    let pool=Arc::new(tokio::sync::Semaphore::new(1));
    let job=ManagedThumbnailJob::try_new(&pool).context("first managed admission")?;
    let finishes=Arc::new(AtomicUsize::new(0));
    let calls=finishes.clone();
    let (started_tx,started)=tokio::sync::oneshot::channel();
    let (release_tx,release)=std::sync::mpsc::channel();
    let task=tokio::spawn(async move{
        job.run(move||{
            started_tx.send(()).unwrap();
            release.recv_timeout(Duration::from_secs(5)).unwrap();
        }).await.unwrap();
        job.run(move||calls.fetch_add(1,Ordering::SeqCst)).await.unwrap();
    });
    tokio::time::timeout(Duration::from_secs(5),started).await??;
    assert!(ManagedThumbnailJob::try_new(&pool).is_none());
    task.abort();assert!(task.await.unwrap_err().is_cancelled());
    assert!(ManagedThumbnailJob::try_new(&pool).is_none());
    assert_eq!(finishes.load(Ordering::SeqCst),0);
    release_tx.send(())?;
    let permit=tokio::time::timeout(Duration::from_secs(5),pool.clone().acquire_owned()).await??;
    drop(permit);
    let recovered=ManagedThumbnailJob::try_new(&pool).context("natural completion freed admission")?;
    let (entered_tx,entered)=tokio::sync::oneshot::channel();
    let (finish_tx,finish)=std::sync::mpsc::channel();
    let task=tokio::spawn(async move{
        assert_eq!(recovered.run(||17).await.unwrap(),17);
        recovered.run(move||{
            entered_tx.send(()).unwrap();
            finish.recv_timeout(Duration::from_secs(5)).unwrap();
        }).await.unwrap();
    });
    tokio::time::timeout(Duration::from_secs(5),entered).await??;
    assert!(ManagedThumbnailJob::try_new(&pool).is_none());
    task.abort();assert!(task.await.unwrap_err().is_cancelled());
    assert!(ManagedThumbnailJob::try_new(&pool).is_none());
    finish_tx.send(())?;
    let permit=tokio::time::timeout(Duration::from_secs(5),pool.clone().acquire_owned()).await??;
    drop(permit);
    let normal=ManagedThumbnailJob::try_new(&pool).context("natural finish freed admission")?;
    assert_eq!(normal.run(||23).await?,23);
    drop(normal);assert_eq!(pool.available_permits(),1);
    assert_eq!(finishes.load(Ordering::SeqCst),0);
    Ok(())
}

// A shared reader retains an existing index identity. Windows denies
// pathname deletion/rename but shares reads/writes with the exclusive owner.
// On Unix the open inode and current named identity are rechecked; no atomic
// hostile filesystem snapshot is claimed.
struct SharedIndexLease{path:std::path::PathBuf,file:File,id:String}
impl SharedIndexLease{
    fn open(path:&Path)->Result<Self>{
        let mut options=OpenOptions::new();options.read(true);
        #[cfg(windows)]{
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_FLAG_OPEN_REPARSE_POINT};
            options.share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|0x00100000);
        }
        #[cfg(unix)]{
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC);
        }
        let named=fs::symlink_metadata(path)?;
        ensure!(named.is_file()&&!named.file_type().is_symlink(),"shared index requires existing ordinary file");
        let file=options.open(path)?;
        #[cfg(windows)] let id=cloudsync_base::managed_local_security::locked_id(&file)?;
        #[cfg(not(windows))] let id=file_key(path,&file.metadata()?);
        let out=Self{path:path.to_owned(),file,id};out.verify()?;Ok(out)
    }
    fn existing_sqlite_sidecars(&self)->Result<Vec<Self>>{
        use std::io::{Read,Seek,SeekFrom};
        self.verify()?;
        let mut file=self.file.try_clone()?;let mut header=[0u8;100];
        file.seek(SeekFrom::Start(0))?;file.read_exact(&mut header)?;
        ensure!(&header[..16]==b"SQLite format 3\0"&&header[18]==header[19]&&matches!(header[18],1|2),
            "shared SQLite header unqualified");
        let mut held=Vec::new();
        for suffix in ["-wal","-shm","-journal"]{
            let mut name=self.path.as_os_str().to_owned();name.push(suffix);
            let p=std::path::PathBuf::from(name);
            let exists=match fs::symlink_metadata(&p){Ok(_)=>true,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>false,
                Err(e)=>return Err(e.into())};
            let expected=header[18]==2&&suffix!="-journal";
            ensure!(exists==expected,cloudsync_engine::index::SharedOwnerPending);
            if exists{held.push(Self::open(&p)?);}
        }
        self.verify()?;Ok(held)
    }
    fn verify(&self)->Result<()>{
        let named=fs::symlink_metadata(&self.path)?;let held=self.file.metadata()?;
        ensure!(named.is_file()&&!named.file_type().is_symlink()&&held.is_file()&&!self.id.is_empty(),"shared index identity unavailable");
        #[cfg(windows)]{
            use std::os::windows::fs::MetadataExt;
            ensure!((named.file_attributes()|held.file_attributes())&(0x400|0x1000|0x40000|0x400000)==0,"shared index not ordinary resident");
            ensure!(cloudsync_base::managed_local_security::locked_id(&self.file)?==self.id
                &&cloudsync_base::managed_local_security::identity(&self.path,false)?==self.id,"shared index physical identity changed");
            cloudsync_base::managed_local_security::locked_path_matches(&self.file,&self.path)?;
        }
        #[cfg(not(windows))]
        ensure!(file_key(&self.path,&named)==self.id&&file_key(&self.path,&held)==self.id,"shared index physical identity changed");
        Ok(())
    }
}

fn retry_wps_snapshot<T>(mut open:impl FnMut()->Result<T>,mut pause:impl FnMut(Duration)->Result<()>)->Result<T>{
    let mut delays=[250,750,2000,5000,10000].into_iter();
    loop{
        let error=match open(){Ok(value)=>return Ok(value),Err(error)=>error};
        let reason=WpsMediaHold::classify(&error);
        if matches!(reason,WpsMediaHold::Waiting|WpsMediaHold::Recovery){
            if let Some(ms)=delays.next(){
                drop(error);
                pause(Duration::from_millis(ms))?;
                continue
            }
        }
        return Err(error.context(reason))
    }
}

// WPS companion view is process-local only. The existing ordinary index,
// when present, remains an independent owner-pending barrier, not a source.
struct WpsMemoryView{
    baseline:SharedIndexLease,ordinary_path:std::path::PathBuf,
    state_id:String,
    scope:std::sync::OnceLock<String>,
    seal:Mutex<String>,valid:std::sync::atomic::AtomicBool,
}
impl WpsMemoryView{
    // Workspace::verify already covers the root and internal state. Also
    // pin an external state directory while waiting for the first WAL.
    fn state_identity(w:&Workspace)->Result<String>{
        let metadata=fs::symlink_metadata(&w.state)?;
        ensure!(metadata.is_dir()&&!metadata.file_type().is_symlink(),WpsMediaHold::Identity);
        #[cfg(windows)]{
            use std::os::windows::fs::MetadataExt;
            ensure!(metadata.file_attributes()&0x400==0,WpsMediaHold::Identity);
        }
        let id=file_key(&w.state,&metadata);
        ensure!(!id.is_empty(),WpsMediaHold::Identity);
        Ok(id)
    }
    fn owner_barrier(&self,w:&Workspace)->Result<()>{
        ensure!(Self::state_identity(w)?==self.state_id,WpsMediaHold::Identity);
        match fs::symlink_metadata(&self.ordinary_path){
            Ok(_)=>{let lease=SharedIndexLease::open(&self.ordinary_path)?;
                let sidecars=lease.existing_sqlite_sidecars()?;
                let db=Index::open_shared_readonly(&self.ordinary_path,w)?;
                db.with_shared_snapshot(w,|_|Ok(()))?;lease.verify()?;for f in &sidecars{f.verify()?;}},
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{
                for suffix in ["-wal","-shm","-journal"]{
                    let p=w.state.join(format!("index.db{suffix}"));
                    ensure!(matches!(fs::symlink_metadata(p),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
                        "ordinary owner index sidecar without main database");
                }
            },
            Err(e)=>return Err(e.into()),
        }Ok(())
    }
    fn baseline_connection(&self)->Result<(rusqlite::Connection,Vec<SharedIndexLease>)>{
        let sidecars=self.baseline.existing_sqlite_sidecars()?;
        let db=rusqlite::Connection::open_with_flags(&self.baseline.path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY|rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        db.busy_timeout(Duration::from_millis(250))?;
        db.execute_batch("PRAGMA query_only=ON; PRAGMA temp_store=MEMORY;")?;
        self.baseline.verify()?;for f in &sidecars{f.verify()?;}Ok((db,sidecars))
    }
    fn observe(&self,w:&Workspace)->Result<crate::wps::sync::media_observation::WpsMediaObservation>{
        self.owner_barrier(w)?;
        let (db,sidecars)=self.baseline_connection()?;
        let observed=crate::wps::sync::media_observation::observe_shared_wps_media(w,&db,&self.scope)?;
        for f in &sidecars{f.verify()?;}self.verify_seal(w,observed.baseline_digest())?;Ok(observed)
    }
    fn verify_seal(&self,w:&Workspace,seal:&str)->Result<()>{
        self.owner_barrier(w)?;
        let (db,sidecars)=self.baseline_connection()?;
        ensure!(crate::wps::sync::media_observation::current_shared_wps_media_digest(w,&db,&self.scope)?==seal,
            WpsMediaHold::Changed);
        self.baseline.verify()?;for f in &sidecars{f.verify()?;}w.verify()?;self.owner_barrier(w)
    }
    fn open(w:&Workspace,retry:bool)->Result<(Index,Arc<Self>)>{
        let state_id=Self::state_identity(w)?;
        let mut pinned=None;
        let mut attempt=||{
            w.verify().context(WpsMediaHold::Identity)?;
            ensure!(Self::state_identity(w)?==state_id,WpsMediaHold::Identity);
            if pinned.is_none(){
                pinned=Some(Arc::new(Self{baseline:SharedIndexLease::open(&w.state.join("wps-sync.db"))?,
                    state_id:state_id.clone(),scope:std::sync::OnceLock::new(),ordinary_path:w.state.join("index.db"),
                    seal:Mutex::new(String::new()),valid:std::sync::atomic::AtomicBool::new(false)}));
            }
            let view=pinned.as_ref().context(WpsMediaHold::Unavailable)?;
            view.baseline.verify().context(WpsMediaHold::Identity)?;
            Self::build(w,view.clone())
        };
        if !retry{return attempt()}
        retry_wps_snapshot(attempt,|delay|{
            let stop=w.state.join("cloud-media.stop.request");
            let mut left=delay;
            while !left.is_zero(){
                ensure!(!stop.try_exists()?,"media server stopping");
                let step=left.min(Duration::from_millis(200));
                cloudsync_transfer_io::sleep(step);
                left-=step;
            }
            ensure!(!stop.try_exists()?,"media server stopping");
            Ok(())
        })
    }
    fn build(w:&Workspace,view:Arc<Self>)->Result<(Index,Arc<Self>)>{
        let obs=view.observe(w)?;let seal=obs.baseline_digest().to_owned();
        let mut db=Index::memory_observation(&w.root)?;
        db.observe_scan(obs.into_entries())?;
        cloudsync_engine::range_tree::server_summary(&db)?; // only process-local derived groups
        db.db.execute_batch("PRAGMA query_only=ON;")?;
        view.verify_seal(w,&seal)?;*view.seal.lock().unwrap()=seal;view.valid.store(true,std::sync::atomic::Ordering::Release);
        Ok((db,view))
    }
}
#[derive(Clone)]
pub struct Server{
    pub w:Workspace,
    // Retain the actual registration admission only; legacy/shared companions
    // must not become management owner observations. No extra startup I/O.
    #[cfg(windows)] management_family:Option<Arc<cloudsync_engine::processor_family_gate::VerifiedProcessorFamily>>,
    /// Opened next to an exclusive workspace owner (desktop WPS cloud-media
    /// server). Stop through `cloud-media.stop.request` or process shutdown.
    shared_workspace:bool,
    shared_index:Option<Arc<SharedIndexLease>>,
    shared_sidecars:Arc<Vec<SharedIndexLease>>,
    wps_memory:Option<Arc<WpsMemoryView>>,
    pub(crate) document_indexer:Option<Arc<crate::document_indexer::DocumentIndexer>>,
    /// Optional WPS native cloud thumbnail / cloud properties service. Absent
    /// means `/v1/thumbnail` stays local-only and `/v1/wps/properties` is 503.
    pub(crate) wps_media:Option<Arc<crate::wps::media::WpsMediaService>>,
    // Explicit already-authorized Managed owner only; never inferred from a
    // request path or installed worker. Legacy construction remains None.
    managed_preview:Option<Arc<dyn cloudsync_engine::thumbnail_source::ManagedThumbnailHttpSource>>,
    managed_thumbnail_budget:Option<Arc<tokio::sync::Semaphore>>,
    pub db:Arc<Mutex<Index>>,
    token:Arc<String>,
    pub notice:watch::Sender<u64>,
    writes:Arc<AsyncMutex<()>>,
    uploads:Arc<Vec<RwLock<()>>>,
    dav:DavHandler,
    dav_locks:Box<MemLs>,
    manifests:Arc<Mutex<HashMap<String,Manifest>>>,
    upload_manifests:Arc<Mutex<HashMap<String,(String,i64,Arc<Upload>)>>>,
    upload_state:Option<Arc<server_upload_state::UploadState>>,
    sketch:Arc<Mutex<Option<cloudsync_engine::sketch::SketchCache>>>,
    storage:Arc<crate::storage::Policy>,
    history_list_plan:crate::storage::HistoryListPlan,
    staging_gate:Arc<Mutex<()>>,
    startup_observer:Arc<Mutex<Option<(cloudsync_base::observer::Observer,tokio::sync::mpsc::Receiver<()>)>>>,
}
 // Both attachment orders are closed. Legacy WPS replacement on an unbound
 // Server keeps its existing behavior.
 #[doc(hidden)] pub fn check_thumbnail_source_attachment(managed:bool,wps:bool,want_managed:bool)->Result<()>{
    ensure!(!managed&&(!want_managed||!wps),"thumbnail source attachment conflicts");
    Ok(())
 }
 type Api<T>=std::result::Result<T,ApiError>;
pub struct ApiError(StatusCode,String);
impl IntoResponse for ApiError{fn into_response(self)->Response{(self.0,self.1).into_response()}}
const DOWNLOAD_MANIFEST_CACHE_ENTRIES:usize=512;
const DOWNLOAD_MANIFEST_CACHE_CHUNKS:usize=262144;
fn remember_file_manifest(cache:&mut HashMap<String,Manifest>,m:&Manifest,max_entries:usize,max_chunks:usize){
    // Retain the old whole-cache eviction policy, but cap aggregate chunk
    // storage as well as entry count. Oversized responses still go to the
    // caller and persisted catalog without evicting unrelated cached files.
    if max_entries==0||m.chunks.len()>max_chunks{cache.remove(&m.hash);return;}
    let retained_entries=cache.len()-usize::from(cache.contains_key(&m.hash));
    let retained_chunks=cache.iter().filter(|(hash,_)|*hash!=&m.hash)
        .fold(0usize,|n,(_,old)|n.saturating_add(old.chunks.len()));
    if retained_entries>=max_entries||retained_chunks.saturating_add(m.chunks.len())>max_chunks{cache.clear();}
    cache.insert(m.hash.clone(),m.clone());
}
#[cfg(test)]
#[test]
fn download_manifest_cache_bounds_aggregate_and_replaces_without_unrelated_eviction(){
    let make=|body:&[u8],parts:&[usize]|{
        let mut at=0usize;let mut chunks=Vec::new();
        for &n in parts{chunks.push(Chunk{offset:at as u64,len:n as u32,hash:digest(&body[at..at+n])});at+=n;}
        assert_eq!(at,body.len());
        let m=Manifest{size:body.len() as u64,hash:digest(body),chunks};assert!(m.valid());m
    };
    let a=make(b"aaaaaaaa",&[2,2,2,2]);let a_small=make(b"aaaaaaaa",&[8]);
    let a_large=make(b"aaaaaaaa",&[1,1,1,1,1,1,1,1]);let b=make(b"bbb",&[3]);
    let oversized=make(b"cccccc",&[1,1,1,1,1,1]);let d=make(b"d",&[1]);
    let mut cache=HashMap::new();
    remember_file_manifest(&mut cache,&a,2,5);remember_file_manifest(&mut cache,&b,2,5);
    assert_eq!(cache.len(),2);assert_eq!(cache.values().map(|m|m.chunks.len()).sum::<usize>(),5);
    remember_file_manifest(&mut cache,&a_small,2,5);
    assert_eq!(cache.get(&a.hash),Some(&a_small));assert_eq!(cache.get(&b.hash),Some(&b));
    remember_file_manifest(&mut cache,&oversized,2,5);assert_eq!(cache.len(),2);
    assert_eq!(cache.get(&b.hash),Some(&b));assert_eq!(cache.get(&a.hash),Some(&a_small));
    remember_file_manifest(&mut cache,&a_large,2,5);assert_eq!(cache.len(),1);
    assert_eq!(cache.get(&b.hash),Some(&b));assert!(!cache.contains_key(&a.hash));
    remember_file_manifest(&mut cache,&a,2,5);assert_eq!(cache.len(),2);
    remember_file_manifest(&mut cache,&d,2,5);assert_eq!(cache.len(),1);
    assert_eq!(cache.get(&d.hash),Some(&d)); // old coarse eviction policy
    remember_file_manifest(&mut cache,&a,5,5);assert_eq!(cache.len(),2);
    remember_file_manifest(&mut cache,&b,5,5);assert_eq!(cache.len(),1);
    assert_eq!(cache.get(&b.hash),Some(&b)); // chunk cap, independently of entries
}
fn bad(e:impl std::fmt::Display)->ApiError{ApiError(StatusCode::CONFLICT,e.to_string())}
fn internal(e:impl std::fmt::Display)->ApiError{ApiError(StatusCode::INTERNAL_SERVER_ERROR,e.to_string())}
async fn blocking<T:Send+'static>(f:impl FnOnce()->Result<T>+Send+'static)->Api<T>{
    cloudsync_base::transfer::dispatch::indexed(f).await.map_err(internal)?.map_err(|e|{
        if e.downcast_ref::<cloudsync_engine::index::SharedIndexUnavailable>().is_some(){ApiError(StatusCode::SERVICE_UNAVAILABLE,cloudsync_engine::index::SharedIndexUnavailable.to_string())}
        else{bad(e)}
    })
}
#[derive(Deserialize)]
struct ChangesQuery{epoch:String,after:u64}
#[derive(Deserialize)]
struct SnapshotQuery{epoch:String,seq:u64,#[serde(default)]after:String,limit:usize}
#[derive(Deserialize)]
struct BucketQuery{epoch:String,seq:u64,bucket:u8}
#[derive(Deserialize)]
struct FileQuery{path:String,hash:String,object_id:Option<String>}
#[derive(Deserialize)]
struct ChunkQuery{path:String,hash:String,offset:u64,len:u32,chunk_hash:String,object_id:Option<String>}
#[derive(Serialize,Deserialize)]
pub struct Missing{pub missing:Vec<usize>,pub committed:Option<Entry>}
#[derive(Deserialize)]
struct PutChunk{id:String,index:usize}

// Never discard a resumable upload's description if its expired data could
// not be removed. Unknown filesystem state is not proof of an absent upload.
fn committed_upload_cleanup(
    present:std::io::Result<bool>,
    remove_data:impl FnOnce()->std::io::Result<()>,
    remove_info:impl FnOnce()->std::io::Result<()>,
)->bool{
    // The receipt is already durable; no age requirement for this exact
    // committed upload. Keep its description if data cleanup is uncertain.
    expired_upload_cleanup(present,||true,remove_data,remove_info)
}
fn committed_stage_presence(w:&Workspace,p:&Path)->std::io::Result<bool>{
    let unavailable=||std::io::Error::new(std::io::ErrorKind::Other,"workspace identity unavailable");
    w.verify().map_err(|_|unavailable())?;
    let state=match fs::symlink_metadata(p){
        Ok(m)=>{
            if !m.is_file()||m.file_type().is_symlink(){return Err(unavailable());}
            #[cfg(windows)] {use std::os::windows::fs::MetadataExt;if m.file_attributes()&0x400!=0{return Err(unavailable());}}
            true
        }
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>false,
        Err(e)=>return Err(e),
    };
    w.verify().map_err(|_|unavailable())?;
    Ok(state)
}

#[cfg(test)]
fn qualify_expired_upload_description(w:&Workspace,path:&Path,id:&str,seconds:u64)->Result<()>{
    use std::io::Read;
    let expected=format!("upload-{id}.json");
    ensure!(path.parent()==Some(w.work.as_path())&&path.file_name().and_then(|n|n.to_str())==Some(expected.as_str()),"upload description path differs");
    ensure!(committed_stage_presence(w,path)?,"upload description unavailable");
    let mut options=OpenOptions::new();options.read(true);
    #[cfg(windows)]{
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_FLAG_OPEN_REPARSE_POINT};
        options.share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;options.custom_flags(libc::O_NOFOLLOW);}
    let mut file=options.open(path)?;
    let before=file.metadata()?;
    ensure!(before.is_file()&&!before.file_type().is_symlink()&&before.len()<=UPLOAD_DESCRIPTION_LIMIT,"upload description is not bounded and ordinary");
    #[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(before.file_attributes()&0x400==0,"upload description reparse");}
    let modified=before.modified()?;
    ensure!(std::time::SystemTime::now().duration_since(modified).is_ok_and(|d|d.as_secs()>=seconds),"upload description not expired");
    let mut raw=Vec::new();(&mut file).take(UPLOAD_DESCRIPTION_LIMIT+1).read_to_end(&mut raw)?;
    let after=file.metadata()?;
    ensure!(after.len()==before.len()&&after.modified()?==modified&&raw.len() as u64==before.len(),"upload description changed while read");
    expired_upload_description(&raw,id)?;
    w.verify()?;
    Ok(())
}
fn expired_upload_cleanup(
    present:std::io::Result<bool>,
    expired:impl FnOnce()->bool,
    remove_data:impl FnOnce()->std::io::Result<()>,
    remove_info:impl FnOnce()->std::io::Result<()>,
)->bool{
    let cleared=match present{
        Ok(false)=>true,
        Ok(true)=>expired()&&remove_data().is_ok(),
        Err(_)=>false,
    };
    cleared&&remove_info().is_ok()
}
#[cfg(test)]
#[test]
fn expired_upload_description_rejects_unqualified_metadata(){
    let manifest=manifest(&b"synthetic upload bytes"[..]).unwrap();
    let id=digest(b"synthetic upload id");
    let u=Upload{mutation:Mutation{id:id.clone(),path:"test.bin".into(),epoch:"synthetic old history".into(),basis:0,entry:manifest.entry()},manifest};
    let good=serde_json::to_vec(&u).unwrap();
    assert!(expired_upload_description(&good,&id).is_ok());
    assert!(expired_upload_description(b"malformed",&id).is_err());
    assert!(expired_upload_description(&good,&digest(b"different id")).is_err());
    let mut different=u.clone();different.mutation.entry.hash=digest(b"other file");
    assert!(expired_upload_description(&serde_json::to_vec(&different).unwrap(),&id).is_err());
    let mut different=u.clone();different.manifest.chunks[0].offset=1;
    assert!(expired_upload_description(&serde_json::to_vec(&different).unwrap(),&id).is_err());
    let mut different=u;different.mutation.path="../outside".into();
    assert!(expired_upload_description(&serde_json::to_vec(&different).unwrap(),&id).is_err());
}
#[cfg(test)]
#[test]
fn expired_upload_cleanup_preserves_descriptions_until_data_is_cleared(){
    use std::{cell::RefCell,io::{Error,ErrorKind,Result}};
    fn decision(present:Result<bool>,expired:bool,data:Result<()>,info:Result<()>)->(bool,Vec<&'static str>){
        let calls=RefCell::new(Vec::new());
        let clear=expired_upload_cleanup(present,
            ||{calls.borrow_mut().push("expiry");expired},
            ||{calls.borrow_mut().push("data");data},
            ||{calls.borrow_mut().push("info");info});
        (clear,calls.into_inner())
    }
    // These are pure ordering/failure decisions, not filesystem operations.
    assert_eq!(decision(Ok(false),false,Err(Error::from(ErrorKind::Other)),Ok(())),
        (true,vec!["info"]));
    assert_eq!(decision(Ok(true),false,Ok(()),Ok(())),(false,vec!["expiry"]));
    assert_eq!(decision(Ok(true),true,Ok(()),Ok(())),(true,vec!["expiry","data","info"]));
    for kind in [ErrorKind::PermissionDenied,ErrorKind::Interrupted,ErrorKind::Other,ErrorKind::NotFound]{
        assert_eq!(decision(Err(Error::from(kind)),true,Ok(()),Ok(())),(false,Vec::<&'static str>::new()));
        assert_eq!(decision(Ok(true),true,Err(Error::from(kind)),Ok(())),(false,vec!["expiry","data"]));
        assert_eq!(decision(Ok(true),true,Ok(()),Err(Error::from(kind))), (false,vec!["expiry","data","info"]));
    }
}
#[cfg(test)]
#[test]
fn shared_wps_media_startup_retries_only_temporary_holds()->Result<()>{
    let mut round=0;
    let mut delays=Vec::new();
    retry_wps_snapshot(||{
        round+=1;
        match round {
            1=>Err(std::io::Error::from(std::io::ErrorKind::NotFound).into()),
            2=>Err(anyhow::Error::new(WpsMediaHold::Recovery).context(SharedIndexUnavailable)),
            _=>Ok(()),
        }
    },|delay|{delays.push(delay.as_millis());Ok(())})?;
    assert_eq!(delays,vec![250,750]);
    delays.clear();
    let result=retry_wps_snapshot::<()>(||Err(SharedOwnerPending.into()),|delay|{delays.push(delay.as_millis());Ok(())});
    assert_eq!(WpsMediaHold::classify(&result.unwrap_err()),WpsMediaHold::Recovery);
    assert_eq!(delays,vec![250,750,2000,5000,10000]);
    for reason in [WpsMediaHold::Identity,WpsMediaHold::Limit,WpsMediaHold::Changed,WpsMediaHold::Unavailable]{
        let error=retry_wps_snapshot::<()>(||Err(reason.into()),|_|panic!("unsafe startup retry")).unwrap_err();
        assert_eq!(WpsMediaHold::classify(&error),reason);
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn shared_wps_memory_existing_baseline_missing_and_pending_never_bootstrap()->Result<()>{
    let t=tempfile::tempdir()?;let root=t.path().join("root");let state=t.path().join("state");
    fs::create_dir(&root)?;let owner=Workspace::open(&root,&state)?;
    let open=||Server::open_with_policy_mode_inner(&root,&state,"owned-wps-memory-fixture".into(),
        crate::storage::Policy::default(),true,true,false);
    let path=owner.state.join("wps-sync.db");let index=owner.state.join("index.db");
    ensure!(open().is_err()&&!path.exists()&&!index.exists(),"missing baseline created an owner DB");
    let bytes=b"owned WPS resident media";
    let file=owner.root.join("media.txt");fs::write(&file,bytes)?;
    let m=fs::metadata(&file)?;
    let modified=m.modified()?.duration_since(std::time::UNIX_EPOCH)?.as_nanos().min(u64::MAX as u128) as u64;
    let key=file_key(&file,&m);
    let wps=rusqlite::Connection::open(&path)?;
    wps.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
        CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
        CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;
        CREATE TABLE wps_upload_revision(id TEXT PRIMARY KEY,confirmed_id INTEGER,confirmed_ver INTEGER);")?;
    let baseline=serde_json::json!({"kind":"file","hash":digest(bytes),"size":bytes.len(),"local_mtime":modified,
        "local_file_key":key,"group_id":1,"remote_id":2,"parent_id":0,"remote_name":"media.txt","fver":1,
        "remote_mtime":0,"remote_size":bytes.len(),"fsha":""}).to_string();
    wps.execute("INSERT INTO wps_meta VALUES('binding',?1)",[digest(b"synthetic WPS baseline")])?;
    let local=serde_json::json!({"identity":owner.root_identity(),"path":"previous-root-name"}).to_string();
    wps.execute("INSERT INTO wps_meta VALUES('local_root_v1',?1)",[&local])?;
    wps.execute("INSERT INTO wps_base VALUES('media.txt',?1)",[&baseline])?;
    let wal=owner.state.join("wps-sync.db-wal");let shm=owner.state.join("wps-sync.db-shm");
    let before=fs::read(&path)?;let before_wal=fs::read(&wal)?;
    ensure!(shm.is_file(),"owned WPS active WAL sidecars unavailable");
    let shared=open()?;
    ensure!(!index.exists()&&shared.read_index(|db|db.entry("media.txt"))?.hash==digest(bytes),
        "WPS committed baseline not available in memory");
    ensure!(shared.db.lock().unwrap().db.execute("INSERT INTO meta VALUES('test-mutation','no')",[]).is_err(),
        "WPS shared memory unexpectedly mutable");
    shared.refresh(true)?;
    ensure!(fs::read(&path)?==before&&fs::read(&wal)?==before_wal&&!index.exists()&&fs::read(&file)?==bytes,"memory read changed owner data");
    wps.execute("INSERT INTO wps_upload_revision VALUES('pending',NULL,NULL)",[])?;
    let pending=fs::read(&path)?;let pending_wal=fs::read(&wal)?;
    ensure!(shared.refresh(true).is_err()&&shared.read_index(|db|db.snapshot()).is_err()&&open().is_err(),
        "unconfirmed WPS upload did not HOLD");
    ensure!(fs::read(&path)?==pending&&fs::read(&wal)?==pending_wal&&!index.exists()&&fs::read(&file)?==bytes,"WPS HOLD changed owner data");
    let mut waits=0;
    let recovered=retry_wps_snapshot(open,|_|{
        waits+=1;
        wps.execute("UPDATE wps_upload_revision SET confirmed_id=2,confirmed_ver=1 WHERE id='pending'",[])?;
        Ok(())
    })?;
    assert_eq!(waits,1);
    assert_eq!(recovered.read_index(|db|db.entry("media.txt"))?.hash,digest(bytes));
    wps.execute("UPDATE wps_meta SET value=?1 WHERE key='binding'",[digest(b"another scope")])?;
    assert_eq!(WpsMediaHold::classify(&recovered.refresh(true).unwrap_err()),WpsMediaHold::Identity);
    assert!(recovered.read_index(|db|db.snapshot()).is_err());
    wps.execute("UPDATE wps_meta SET value=?1 WHERE key='binding'",[digest(b"synthetic WPS baseline")])?;
    wps.execute("UPDATE wps_meta SET value=?1 WHERE key='local_root_v1'",[serde_json::json!({"identity":"other","path":"owned-root"}).to_string()])?;
    assert_eq!(WpsMediaHold::classify(&shared.refresh(true).unwrap_err()),WpsMediaHold::Identity);
    assert!(!index.exists());
    Ok(())
}

#[cfg(test)]
#[test]
fn shared_companion_existing_readonly_snapshot_never_recovers_owner_pending()->Result<()>{
    let t=tempfile::tempdir()?;let root=t.path().join("root");let state=t.path().join("state");
    fs::create_dir(&root)?;fs::write(root.join("owner.txt"),b"owner prior")?;
    let unavailable=Server::open_with_policy_mode(&root,&state,"owned-shared-reader-fixture".into(),crate::storage::Policy::default(),true).err()
        .context("shared missing snapshot unexpectedly initialized")?;
    ensure!(unavailable.downcast_ref::<cloudsync_engine::index::SharedIndexUnavailable>().is_some()
        &&!state.exists()&&!root.join(cloudsync_base::model::WORK).exists(),"shared unavailable changed missing metadata");
    let owner=Server::open(&root,&state,"owned-exclusive-fixture".into())?;
    let shared=Server::open_with_policy_mode(&root,&state,"owned-shared-reader-fixture".into(),crate::storage::Policy::default(),true)?;
    ensure!(shared.shared_workspace&&shared.read_index(|db|db.entry("owner.txt"))?.hash==digest(b"owner prior"),
        "shared committed owner snapshot unavailable");
    let first=shared.read_index(|db|db.seq())?;
    ensure!(shared.db.lock().unwrap().db.execute("INSERT INTO meta VALUES('shared-must-not-write','1')",[]).is_err(),
        "shared SQLite accepted durable mutation");
    let bytes=b"owned staged recovery";
    let stage=format!("download-{}",digest(b"owned shared pending fixture"));
    let staged=owner.w.work.join(&stage);
    let mut f=OpenOptions::new().write(true).create_new(true).open(&staged)?;
    std::io::Write::write_all(&mut f,bytes)?;f.sync_all()?;drop(f);
    let pending=Pending{apply:Apply{path:"recovered.bin".into(),old:Entry::default(),new:manifest(&bytes[..])?.entry(),stage,
        backup:format!("retired-{}",new_id())},mutation:None};
    let raw={
        let db=owner.db.lock().unwrap();db.prepare(&pending)?;
        db.db.query_row("SELECT value FROM meta WHERE key='pending'",[],|r|r.get::<_,String>(0))?
    };
    ensure!(shared.refresh(true).err().is_some_and(|e|e.downcast_ref::<cloudsync_engine::index::SharedIndexUnavailable>().is_some())
        &&shared.read_index(|db|db.snapshot()).err().is_some_and(|e|e.downcast_ref::<cloudsync_engine::index::SharedIndexUnavailable>().is_some()),
        "shared pending must be unavailable, not recovered");
    let second=Server::open_with_policy_mode(&root,&state,"owned-second-shared-fixture".into(),crate::storage::Policy::default(),true)?;
    ensure!(second.refresh(false).is_err()&&!root.join("recovered.bin").exists()&&fs::read(&staged)?==bytes,
        "shared startup or refresh changed owner pending bytes");
    {
        let db=owner.db.lock().unwrap();
        ensure!(db.db.query_row("SELECT value FROM meta WHERE key='pending'",[],|r|r.get::<_,String>(0))?==raw
            &&db.seq()?==first&&fs::read(root.join("owner.txt"))?==b"owner prior","owner pending identity or visible prior changed");
    }
    // The actual exclusive owner (not the companion) may settle its exact
    // prepared operation. The live reader must see a new committed snapshot.
    owner.db.lock().unwrap().recover(&owner.w)?;
    owner.refresh(true)?;
    ensure!(fs::read(root.join("recovered.bin"))?==bytes&&owner.db.lock().unwrap().pending()?.is_none(),"exclusive owner recovery failed");
    shared.refresh(false)?;
    ensure!(shared.read_index(|db|db.entry("recovered.bin"))?.hash==digest(bytes)&&shared.read_index(|db|db.seq())?>first,
        "shared did not observe owner's newly committed snapshot");
    Ok(())
}

#[cfg(test)]
#[test]
fn shared_companion_http_readonly_snapshot_and_portal_pending_hold()->Result<()>{
    use tower::ServiceExt;
    let t=tempfile::tempdir()?;let root=t.path().join("root");let state=t.path().join("state");
    fs::create_dir(&root)?;fs::write(root.join("owner.txt"),b"owner http prior")?;
    let token="owned-http-companion-token";
    let owner=Server::open(&root,&state,token.into())?;
    owner.refresh(true)?;
    let shared=Server::open_with_policy_mode(&root,&state,token.into(),crate::storage::Policy::default(),true)?;
    let app=shared.router();
    let rt=tokio::runtime::Runtime::new()?;
    let call=|method:&str,uri:&str|->StatusCode{
        let req=Request::builder().method(method).uri(uri)
            .header("authorization",format!("Bearer {token}"))
            .body(Body::empty()).unwrap();
        rt.block_on(app.clone().oneshot(req)).unwrap().status()
    };

    // Clean committed snapshot: read endpoints including web portal succeed; writes are 403.
    assert_eq!(call("GET","/v1/snapshot"),StatusCode::OK);
    assert_eq!(call("GET","/v1/ranges"),StatusCode::OK);
    assert_eq!(call("GET","/v1/tree"),StatusCode::OK);
    assert_eq!(call("GET","/v1/thumbnail/version?path=owner.txt"),StatusCode::OK);
    assert_eq!(call("GET","/"),StatusCode::OK);
    assert_eq!(call("POST","/v1/commit"),StatusCode::FORBIDDEN);
    assert_eq!(call("POST","/v1/move"),StatusCode::FORBIDDEN);
    assert_eq!(call("POST","/v1/upload"),StatusCode::FORBIDDEN);
    assert_eq!(call("PUT","/dav/unauthorized.txt"),StatusCode::FORBIDDEN);

    // Owner prepares a durable pending transaction on disk.
    let bytes=b"pending http recovery bytes";
    let stage=format!("download-{}",digest(b"shared-http-pending-stage"));
    let staged=owner.w.work.join(&stage);
    fs::write(&staged,bytes)?;
    let pending=Pending{apply:Apply{path:"settled.bin".into(),old:Entry::default(),new:manifest(&bytes[..])?.entry(),
        stage,backup:format!("retired-{}",new_id())},mutation:None};
    owner.db.lock().unwrap().prepare(&pending)?;

    // Every read endpoint including `/` web portal MUST return 503 while pending exists.
    assert_eq!(call("GET","/v1/snapshot"),StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(call("GET","/v1/ranges"),StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(call("GET","/v1/tree"),StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(call("GET","/v1/thumbnail/version?path=owner.txt"),StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(call("GET","/"),StatusCode::SERVICE_UNAVAILABLE);
    assert!(!root.join("settled.bin").exists());
    assert_eq!(fs::read(&staged)?,bytes);

    // Only exclusive owner settles and summarizes; shared HTTP immediately observes 200 OK.
    owner.db.lock().unwrap().recover(&owner.w)?;
    owner.refresh(true)?;
    shared.refresh(false)?;
    assert_eq!(call("GET","/v1/snapshot"),StatusCode::OK);
    assert_eq!(call("GET","/v1/ranges"),StatusCode::OK);
    assert_eq!(call("GET","/v1/tree"),StatusCode::OK);
    assert_eq!(call("GET","/v1/thumbnail/version?path=settled.bin"),StatusCode::OK);
    assert_eq!(call("GET","/"),StatusCode::OK);
    Ok(())
}

#[cfg(test)]
#[test]
fn shared_wps_memory_http_no_durable_index_no_hydration_and_hold_lifecycle()->Result<()>{
    use tower::ServiceExt;
    let t=tempfile::tempdir()?;let root=t.path().join("root");let state=t.path().join("state");
    fs::create_dir(&root)?;let owner=Workspace::open(&root,&state)?;
    let token="owned-wps-http-memory-token";
    let wps_path=owner.state.join("wps-sync.db");
    let index_path=owner.state.join("index.db");
    let file=owner.root.join("media.txt");
    let v1=b"owned WPS resident v1";
    fs::write(&file,v1)?;
    let write_row=|wps:&rusqlite::Connection,name:&str,path:&Path,bytes:&[u8],fver:i64|->Result<()>{
        let m=fs::metadata(path)?;
        let modified=m.modified()?.duration_since(std::time::UNIX_EPOCH)?.as_nanos().min(u64::MAX as u128) as u64;
        let key=file_key(path,&m);
        let row=serde_json::json!({"kind":"file","hash":digest(bytes),"size":bytes.len(),"local_mtime":modified,
            "local_file_key":key,"group_id":1,"remote_id":2,"parent_id":0,"remote_name":name,"fver":fver,
            "remote_mtime":0,"remote_size":bytes.len(),"fsha":""}).to_string();
        wps.execute("INSERT OR REPLACE INTO wps_base VALUES(?1,?2)",[name,&row])?;
        Ok(())
    };
    let wps=rusqlite::Connection::open(&wps_path)?;
    wps.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
        CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
        CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;
        CREATE TABLE wps_upload_revision(id TEXT PRIMARY KEY,confirmed_id INTEGER,confirmed_ver INTEGER);")?;
    wps.execute("INSERT INTO wps_meta VALUES('binding',?1)",[digest(b"synthetic WPS http baseline")])?;
    let local=serde_json::json!({"identity":owner.root_identity(),"path":"owned-root"}).to_string();
    wps.execute("INSERT INTO wps_meta VALUES('local_root_v1',?1)",[&local])?;
    write_row(&wps,"media.txt",&file,v1,1)?;

    let open=||Server::open_with_policy_mode_inner(&root,&state,token.into(),
        crate::storage::Policy::default(),true,true,false);
    let shared=open()?;
    assert!(!index_path.exists());
    let epoch1=shared.read_index(|db|db.epoch())?;
    let app=shared.router();
    let rt=tokio::runtime::Runtime::new()?;
    let call=|method:&str,uri:&str|->StatusCode{
        let req=Request::builder().method(method).uri(uri)
            .header("authorization",format!("Bearer {token}"))
            .body(Body::empty()).unwrap();
        rt.block_on(app.clone().oneshot(req)).unwrap().status()
    };

    // Committed resident baseline readable in-memory; transfer routes 503; writes 403; never creates index.db.
    assert_eq!(call("GET","/v1/snapshot"),StatusCode::OK);
    assert_eq!(call("GET","/v1/ranges"),StatusCode::OK);
    assert_eq!(call("GET","/v1/tree"),StatusCode::OK);
    assert_eq!(call("GET","/v1/thumbnail/version?path=media.txt"),StatusCode::OK);
    assert_eq!(call("GET","/"),StatusCode::OK);
    assert_eq!(call("GET","/dav/media.txt"),StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(call("GET","/v1/manifest?path=media.txt&hash=0000000000000000000000000000000000000000000000000000000000000000"),StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(call("GET","/v1/chunk?path=media.txt&hash=0000000000000000000000000000000000000000000000000000000000000000&offset=0&len=1&chunk_hash=0000000000000000000000000000000000000000000000000000000000000000"),StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(call("GET","/v1/history/file?id=00000000000000000000000000000000"),StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(call("POST","/v1/commit"),StatusCode::FORBIDDEN);
    assert!(!index_path.exists());

    // Owner advances committed baseline: stale seal immediately yields 503; refresh builds fresh epoch.
    let v2=b"owned WPS resident v2 updated";
    fs::write(&file,v2)?;
    write_row(&wps,"media.txt",&file,v2,2)?;
    assert_eq!(call("GET","/v1/snapshot"),StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(call("GET","/"),StatusCode::SERVICE_UNAVAILABLE);
    shared.refresh(true)?;
    let epoch2=shared.read_index(|db|db.epoch())?;
    assert_ne!(epoch1,epoch2);
    assert_eq!(shared.read_index(|db|db.entry("media.txt"))?.hash,digest(v2));
    assert_eq!(call("GET","/v1/snapshot"),StatusCode::OK);
    assert_eq!(call("GET","/"),StatusCode::OK);
    assert!(!index_path.exists());

    // Unconfirmed WPS upload -> HOLD (503); once confirmed -> resumes 200 OK.
    wps.execute("INSERT INTO wps_upload_revision VALUES('pending-op',NULL,NULL)",[])?;
    assert!(shared.refresh(true).is_err());
    assert_eq!(call("GET","/v1/snapshot"),StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(call("GET","/"),StatusCode::SERVICE_UNAVAILABLE);
    assert!(!index_path.exists());
    wps.execute("UPDATE wps_upload_revision SET confirmed_id=2, confirmed_ver=2 WHERE id='pending-op'",[])?;
    shared.refresh(true)?;
    assert_eq!(call("GET","/v1/snapshot"),StatusCode::OK);
    assert!(!index_path.exists());

    // Windows recall/offline attribute MUST HOLD without opening or hydrating the file.
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{SetFileAttributesW,FILE_ATTRIBUTE_NORMAL,FILE_ATTRIBUTE_OFFLINE};
        let offline=owner.root.join("offline.bin");
        let offline_bytes=b"must-not-hydrate-offline-file";
        fs::write(&offline,offline_bytes)?;
        write_row(&wps,"offline.bin",&offline,offline_bytes,1)?;
        let wide:Vec<u16>=offline.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        ensure!(unsafe{SetFileAttributesW(wide.as_ptr(),FILE_ATTRIBUTE_OFFLINE)}!=0,"failed to mark offline fixture");
        assert!(shared.refresh(true).is_err());
        assert_eq!(call("GET","/v1/snapshot"),StatusCode::SERVICE_UNAVAILABLE);
        assert!(open().is_err());
        assert!(!index_path.exists());
        // Clean up offline attribute and row so subsequent barrier test runs cleanly.
        ensure!(unsafe{SetFileAttributesW(wide.as_ptr(),FILE_ATTRIBUTE_NORMAL)}!=0,"failed to clear offline attribute");
        wps.execute("DELETE FROM wps_base WHERE path='offline.bin'",[])?;
        fs::remove_file(&offline)?;
        shared.refresh(true)?;
        assert_eq!(call("GET","/v1/snapshot"),StatusCode::OK);
    }

    // Orphan ordinary index sidecar without index.db acts as an independent owner barrier -> HOLD.
    let orphan_wal=owner.state.join("index.db-wal");
    fs::write(&orphan_wal,b"orphan")?;
    assert_eq!(call("GET","/v1/snapshot"),StatusCode::SERVICE_UNAVAILABLE);
    assert!(shared.refresh(true).is_err());
    assert!(!index_path.exists());
    fs::remove_file(&orphan_wal)?;
    shared.refresh(true)?;
    assert_eq!(call("GET","/v1/snapshot"),StatusCode::OK);
    assert!(!index_path.exists());
    Ok(())
}

#[cfg(test)]
#[test]
fn shared_full_refresh_does_not_prune_owner_history(){
    #[cfg(windows)]
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    let t=tempfile::tempdir().unwrap();let root=t.path().join("files");let state=t.path().join("state");
    fs::create_dir(&root).unwrap();
    let old=b"ordinary retained owner history";let new=b"ordinary current visible content";
    let adjacent=b"ordinary untouched neighbor";
    #[cfg(windows)]
    cloudsync_base::managed_local_security::fixture_create_owned_server_import(&t,old).unwrap();
    #[cfg(not(windows))]
    fs::write(root.join("item.bin"),old).unwrap();
    fs::write(root.join("neighbor.bin"),adjacent).unwrap();
    let policy=crate::storage::Policy{history_bytes:1,..Default::default()};
    let owner=Server::open_with_policy(&root,&state,"isolated-history-fixture".into(),policy.clone()).unwrap();
    let manifest=manifest(&new[..]).unwrap();
    let change={let db=owner.db.lock().unwrap();Mutation{id:digest(b"fixture owner replacement"),path:"item.bin".into(),epoch:db.epoch().unwrap(),basis:db.entry("item.bin").unwrap().revision,entry:manifest.entry()}};
    let missing=owner.prepare_upload(Upload{mutation:change.clone(),manifest:manifest.clone()}).unwrap();
    assert!(missing.committed.is_none());
    for i in missing.missing{let c=&manifest.chunks[i];owner.accept_chunk(&change.id,i,&new[c.offset as usize..c.offset as usize+c.len as usize],false).unwrap();}
    let committed=owner.commit_mutation(change.clone()).unwrap();
    let history={let db=owner.db.lock().unwrap();
        let v=crate::storage::list(&db,Some("item.bin"),None,16).unwrap();
        assert_eq!(v.len(),1);assert_eq!(v[0].entry.hash,digest(old));assert!(db.pending().unwrap().is_none());v[0].id.clone()
    };
    let archive=owner.w.work.join(format!("retired-{history}"));
    let verify_retained=||{
        assert_eq!(fs::read(&archive).unwrap(),old);
        assert_eq!(fs::read(root.join("item.bin")).unwrap(),new);
        assert_eq!(fs::read(root.join("neighbor.bin")).unwrap(),adjacent);
        let db=owner.db.lock().unwrap();
        let rows=crate::storage::list(&db,Some("item.bin"),None,16).unwrap();
        assert_eq!(rows.len(),1);assert_eq!(rows[0].id,history);assert_eq!(rows[0].entry.hash,digest(old));
        assert_eq!(db.receipt(&change).unwrap(),Some(committed.clone()));assert!(db.pending().unwrap().is_none());
    };
    verify_retained();
    // Real exclusive owner remains open; companion uses ordinary local mode.
    let shared=Server::open_with_policy_mode(&root,&state,"isolated-history-fixture".into(),policy,true).unwrap();
    assert!(shared.shared_workspace);verify_retained();
    shared.refresh(true).unwrap();
    verify_retained();
    drop(shared);
    // Positive control: normal exclusive owner quota pruning still works.
    owner.refresh(true).unwrap();
    assert!(matches!(fs::symlink_metadata(&archive),Err(e) if e.kind()==std::io::ErrorKind::NotFound));
    assert_eq!(fs::read(root.join("item.bin")).unwrap(),new);
    assert_eq!(fs::read(root.join("neighbor.bin")).unwrap(),adjacent);
    let db=owner.db.lock().unwrap();
    assert!(crate::storage::list(&db,Some("item.bin"),None,16).unwrap().is_empty());
    assert_eq!(db.receipt(&change).unwrap(),Some(committed));assert!(db.pending().unwrap().is_none());
}

 // Future test-only companion to the independently reviewed shared GC guard.
 // Insert in crates/server/src/server.rs test scope; no production change in this file.
#[cfg(test)]
#[test]
fn shared_full_refresh_preserves_owner_expired_uploads(){
    #[cfg(windows)]
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    use std::fs::FileTimes;
    use std::time::SystemTime;
    let t=tempfile::tempdir().unwrap();
    let root=t.path().join("files");let state=t.path().join("state");
    fs::create_dir(&root).unwrap();
    let old=b"ordinary visible old";let neighbor=b"ordinary neighbor untouched";
    fs::write(root.join("item.bin"),old).unwrap();
    fs::write(root.join("neighbor.bin"),neighbor).unwrap();
    let policy=crate::storage::Policy{staging_days:1,..Default::default()};
    let owner=Server::open_with_policy(&root,&state,"isolated-upload-expiry-fixture".into(),policy.clone()).unwrap();
    let prepare=|name:&str,bytes:&[u8],label:&[u8]|{
        let manifest=manifest(bytes).unwrap();
        let m={let db=owner.db.lock().unwrap();Mutation{id:digest(label),path:name.into(),
            epoch:db.epoch().unwrap(),basis:db.entry(name).unwrap().revision,entry:manifest.entry()}};
        let u=Upload{mutation:m.clone(),manifest};
        let missing=owner.prepare_upload(u.clone()).unwrap();assert!(missing.committed.is_none());
        for i in missing.missing{let c=&u.manifest.chunks[i];
            owner.accept_chunk(&m.id,i,&bytes[c.offset as usize..c.offset as usize+c.len as usize],false).unwrap();}
        let data=owner.upload_path(&m.id).unwrap();let info=owner.upload_info(&m.id).unwrap();
        verify_manifest(&data,&u.manifest).unwrap();
        (m,data,info)
    };
    let (expired,data,info)=prepare("new-item.bin",b"ordinary uncommitted expired bytes",b"fixture expired upload");
    let (fresh,fresh_data,fresh_info)=prepare("new-neighbor.bin",b"ordinary uncommitted fresh bytes",b"fixture fresh upload");
    let aged=SystemTime::now().checked_sub(Duration::from_secs(2*86400)).unwrap();
    assert!(data.parent()==Some(owner.w.work.as_path()));
    let m=fs::symlink_metadata(&data).unwrap();assert!(m.is_file()&&!m.file_type().is_symlink());
    OpenOptions::new().write(true).open(&data).unwrap().set_times(FileTimes::new().set_modified(aged)).unwrap();
    info.set_modified(aged).unwrap();
    let threshold=policy.staging_days*86400;
    assert!(crate::storage::old_enough(&data,threshold)&&info.old_enough(threshold));
    assert!(!crate::storage::old_enough(&fresh_data,threshold)&&!fresh_info.old_enough(threshold));
    let aged_bytes=(fs::read(&data).unwrap(),info.read().unwrap());
    let fresh_bytes=(fs::read(&fresh_data).unwrap(),fresh_info.read().unwrap());
    let verify_common=||{
        assert_eq!(fs::read(root.join("item.bin")).unwrap(),old);
        assert_eq!(fs::read(root.join("neighbor.bin")).unwrap(),neighbor);
        assert_eq!(fs::read(&fresh_data).unwrap(),fresh_bytes.0);
        assert_eq!(fresh_info.read().unwrap(),fresh_bytes.1);
        let db=owner.db.lock().unwrap();assert!(db.pending().unwrap().is_none());
        assert!(db.receipt(&expired).unwrap().is_none()&&db.receipt(&fresh).unwrap().is_none());
        assert!(crate::storage::list(&db,None,None,16).unwrap().is_empty());
        assert!(owner.upload_manifests.lock().unwrap().contains_key(&fresh.id));
    };
    let verify_expired=||{
        assert_eq!(fs::read(&data).unwrap(),aged_bytes.0);
        assert_eq!(info.read().unwrap(),aged_bytes.1);
        assert!(owner.upload_manifests.lock().unwrap().contains_key(&expired.id));
        verify_common();
    };
    verify_expired();
    let shared=Server::open_with_policy_mode(&root,&state,"isolated-upload-expiry-fixture".into(),policy,true).unwrap();
    assert!(shared.shared_workspace);verify_expired();
    // Only actual refresh entrypoint: do not call the cleanup helper directly.
    shared.refresh(true).unwrap();verify_expired();
    drop(shared);
    owner.refresh(true).unwrap();
    assert!(matches!(fs::symlink_metadata(&data),Err(e) if e.kind()==std::io::ErrorKind::NotFound));
    assert!(!info.exists());
    assert!(!owner.upload_manifests.lock().unwrap().contains_key(&expired.id));
    verify_common();
}

#[cfg(test)]
#[test]
fn expired_upload_cleanup_rechecks_pending_after_upload_lock_before_expiry_removal(){
    let t=tempfile::tempdir().unwrap();
    let root=t.path().join("files");let state=t.path().join("state");
    fs::create_dir(&root).unwrap();
    #[cfg(windows)]
    cloudsync_base::managed_local_security::fixture_create_owned_server_expiry_import(&t,b"ordinary old contents").unwrap();
    #[cfg(not(windows))]
    fs::write(root.join("recover.bin"),b"ordinary old contents").unwrap();
    fs::write(root.join("expire.bin"),b"ordinary adjacent").unwrap();
    let server=Server::open(&root,&state,"isolated-fixture".into()).unwrap();
    let prepare=|name:&str,bytes:&[u8],label:&[u8]|{
        let manifest=manifest(bytes).unwrap();
        let mutation={
            let db=server.db.lock().unwrap();let old=db.entry(name).unwrap();
            Mutation{id:digest(label),path:name.into(),epoch:db.epoch().unwrap(),basis:old.revision,entry:manifest.entry()}
        };
        let upload=Upload{mutation:mutation.clone(),manifest};
        #[cfg(windows)]
        server.seed_legacy_work_upload(&upload,bytes).unwrap();
        #[cfg(not(windows))]
        {
            let missing=server.prepare_upload(upload.clone()).unwrap();
            assert!(missing.committed.is_none());
            for i in missing.missing{
                let chunk=&upload.manifest.chunks[i];
                let start=chunk.offset as usize;let end=start+chunk.len as usize;
                server.accept_chunk(&mutation.id,i,&bytes[start..end],false).unwrap();
            }
        }
        let data=server.upload_path(&mutation.id).unwrap();
        let info=server.upload_info(&mutation.id).unwrap();
        verify_manifest(&data,&upload.manifest).unwrap();
        OpenOptions::new().write(true).open(&data).unwrap().sync_all().unwrap();
        assert!(crate::storage::old_enough(&data,0)&&info.old_enough(0));
        (mutation,data,info)
    };
    let new_bytes=b"ordinary complete replacement from staged upload";
    let (mutation,data,info)=prepare("recover.bin",new_bytes,b"fixture pending upload");
    let (expired,expired_data,expired_info)=prepare("expire.bin",b"ordinary expiry candidate",b"fixture unrelated expired upload");
    // Model the deterministic interleaving: the cleanup loop has observed
    // no pending operation; a commit acquires the same upload write lock,
    // durably prepares, then returns before applying/finishing.
    let stale_snapshot=server.db.lock().unwrap().pending().unwrap();
    assert!(stale_snapshot.is_none());
    {
        let _commit=server.upload_lock(&mutation.id).unwrap().write().unwrap();
        let db=server.db.lock().unwrap();let old=db.entry(&mutation.path).unwrap();
        let pending=Pending{apply:Apply{path:mutation.path.clone(),old,new:mutation.entry.clone(),
            stage:format!("upload-{}",mutation.id),backup:format!("retired-{}",new_id())},mutation:Some(mutation.clone())};
        db.prepare(&pending).unwrap();
    }
    assert_eq!(server.db.lock().unwrap().pending().unwrap().unwrap().mutation.unwrap().id,mutation.id);
    let old_info=info.read().unwrap();
    let old_data=fs::read(&data).unwrap();
    assert!(server.upload_manifests.lock().unwrap().contains_key(&mutation.id));
    // Call the exact normal per-upload cleanup implementation after the
    // stale scan and commit interleaving. Pending data/info/cache must stay.
    server.cleanup_expired_upload(&mutation.id,0).unwrap();
    assert_eq!(info.read().unwrap(),old_info);
    assert_eq!(fs::read(&data).unwrap(),old_data);
    assert!(server.upload_manifests.lock().unwrap().contains_key(&mutation.id));
    assert!(server.db.lock().unwrap().receipt(&mutation).unwrap().is_none());
    // An unrelated genuinely expired fixture remains eligible for the
    // original cleanup behavior; no global retention or lock expansion.
    server.cleanup_expired_upload(&expired.id,0).unwrap();
    assert!(!expired_data.exists()&&!expired_info.exists());
    assert!(!server.upload_manifests.lock().unwrap().contains_key(&expired.id));
    assert!(server.db.lock().unwrap().pending().unwrap().is_some());
    drop(server);
    let reopened=Server::open(&root,&state,"isolated-fixture".into()).unwrap();
    assert_eq!(fs::read(root.join("recover.bin")).unwrap(),new_bytes);
    assert_eq!(fs::read(root.join("expire.bin")).unwrap(),b"ordinary adjacent");
    let db=reopened.db.lock().unwrap();
    assert!(db.pending().unwrap().is_none());
    assert!(db.receipt(&mutation).unwrap().unwrap().same(&mutation.entry));
    assert!(db.receipt(&expired).unwrap().is_none());
}

// Only the unpublished same-parent temporary file belongs to this attempt.
// Never replace or clean an existing final description on error.
#[cfg(test)]
struct UploadInfoFixture{state:Arc<server_upload_state::UploadState>,id:String}
#[cfg(test)]
impl UploadInfoFixture{
    fn exists(&self)->bool{self.state.get(&self.id).expect("fixture metadata lookup").is_some()}
    fn read(&self)->Result<Vec<u8>>{
        Ok(self.state.fixture_connection()?.query_row("SELECT descriptor FROM server_upload_intents WHERE id=?1",[&self.id],|r|r.get(0))?)
    }
    fn create(&self,raw:&[u8])->Result<()>{
        // Tests deliberately inject malformed JSON and wrong IDs as well.
        // Actual application reads must never trust those rows.
        let touched=i64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs())?;
        self.state.fixture_connection()?.execute("INSERT INTO server_upload_intents(id,descriptor,digest,touched) VALUES (?1,?2,?3,?4)",
            (&self.id,raw,digest(raw),touched))?;Ok(())
    }
    fn old_enough(&self,seconds:u64)->bool{
        self.state.get(&self.id).ok().flatten().is_some_and(|meta|
            server_upload_state::UploadState::is_expired(&meta,seconds).unwrap_or(false))
    }
    fn set_modified(&self,time:std::time::SystemTime)->Result<()>{
        let touched=i64::try_from(time.duration_since(std::time::UNIX_EPOCH)?.as_secs())?;
        ensure!(self.state.fixture_connection()?.execute("UPDATE server_upload_intents SET touched=?2 WHERE id=?1",(&self.id,touched))?==1,"fixture metadata disappeared");Ok(())
    }
}
#[cfg(test)]
fn publish_upload_description(_work:&Path,info:&UploadInfoFixture,write:impl FnOnce(&mut Vec<u8>)->Result<()>)->Result<()>{
    let mut raw=Vec::new();write(&mut raw)?;info.create(&raw)
}
impl cloudsync_engine::thumbnail_source::ThumbnailServer for Server{
    fn workspace(&self)->&Workspace{&self.w}
    fn observe(&self,entries:BTreeMap<String,Entry>)->Result<()>{
        self.db.lock().map_err(|_|anyhow::anyhow!("server index lock unavailable"))?.observe_scan(entries).map(|_|())
    }
    /// Only an already constructed, trusted owner may attach, and the caller keeps its
    /// lifecycle for the session. An ordinary server is opened without one.
    fn attach(self,source:Arc<dyn cloudsync_engine::thumbnail_source::ManagedThumbnailHttpSource>)->Result<Self>{self.with_managed_preview_owner(source)}
    fn router(&self)->Router{self.router()}
    fn run(self,options:cloudsync_engine::listener::ListenOptions,interval:Duration)->impl std::future::Future<Output=Result<()>>+Send{self.run(options,interval)}
}
impl Server{
    pub fn open(root:&Path,state:&Path,token:String)->Result<Self>{Self::open_with_policy(root,state,token,crate::storage::Policy::default())}
    pub fn open_with_policy(root:&Path,state:&Path,token:String,storage:crate::storage::Policy)->Result<Self>{
        Self::open_with_policy_mode(root,state,token,storage,false)
    }
    /// Open the server without taking the workspace `instance.lock`s so it can
    /// run alongside the WPS sync agent (which keeps the locks). The desktop
    /// uses this only for its loopback, token-authenticated cloud-media reads.
    pub fn open_with_policy_mode(root:&Path,state:&Path,token:String,storage:crate::storage::Policy,shared_workspace:bool)->Result<Self>{
        let wps=shared_workspace&&std::env::var_os("CLOUDSYNC_WPS_STORAGE").is_some_and(|p|!p.is_empty());
        Self::open_with_policy_mode_inner(root,state,token,storage,shared_workspace,wps,true).map_err(|e|{
            if wps&&e.is::<cloudsync_engine::index::SharedIndexUnavailable>(){
                let reason=WpsMediaHold::classify(&e);
                e.context(reason)
            }else{e}
        })
    }
    fn open_with_policy_mode_inner(root:&Path,state:&Path,token:String,storage:crate::storage::Policy,shared_workspace:bool,wps_memory_mode:bool,retry:bool)->Result<Self>{
        ensure!(!wps_memory_mode||shared_workspace,"WPS memory companion must be shared");
        storage.validate()?;
        ensure!(token.len()>=16,"token must contain at least 16 characters");
        let startup=std::time::Instant::now();
        let w=if shared_workspace{Workspace::open_shared(root,state).context(cloudsync_engine::index::SharedIndexUnavailable)?}else{Workspace::open(root,state)?};
        Self::open_with_owned_workspace(w,token,storage,shared_workspace,wps_memory_mode,retry,startup)
    }
    pub fn open_registered(route:cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute,token:String,storage:crate::storage::Policy)->Result<Self>{
        storage.validate()?;ensure!(token.len()>=16,"token must contain at least 16 characters");
        let startup=std::time::Instant::now();
        let (w,verified)=route.open_native_server()?;
        verified.verify_native_server_workspace(&w)?;
        let server=Self::open_with_owned_workspace(w,token,storage,false,false,true,startup)?;
        #[cfg(windows)]
        let server=Self{management_family:Some(Arc::new(verified)),..server};
        Ok(server)
    }
    /// Existing WPS media companion: the common gate returns read-only
    /// shared Workspace admission, not an exclusive writer/family token.
    pub fn open_shared_registered_wps(route:cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute,storage_config:&Path,config:&cloudsync_store::remote_store::Config,token:String,storage:crate::storage::Policy)->Result<Self>{
        storage.validate()?;ensure!(token.len()>=16&&config.backend=="wps","qualified WPS media companion required");
        let startup=std::time::Instant::now();
        let w=route.open_shared_existing(config).context(cloudsync_engine::index::SharedIndexUnavailable)?;
        Self::open_with_owned_workspace(w,token,storage,true,true,true,startup).and_then(|s|s.with_wps_cloud_media_qualified(storage_config,config)).map_err(|e|{
            if e.is::<cloudsync_engine::index::SharedIndexUnavailable>(){let reason=WpsMediaHold::classify(&e);e.context(reason)}else{e}
        })
    }
    fn open_with_owned_workspace(w:Workspace,token:String,storage:crate::storage::Policy,shared_workspace:bool,wps_memory_mode:bool,retry:bool,startup:std::time::Instant)->Result<Self>{
        ensure!(!wps_memory_mode||shared_workspace,"WPS memory companion must be shared");
        storage.validate()?;ensure!(token.len()>=16,"token must contain at least 16 characters");w.verify()?;
        if !shared_workspace{w.require_exclusive_owner()?;}
        let upload_state=if shared_workspace{None}else{Some(Arc::new(server_upload_state::UploadState::open(&w)?))};
        let path=w.state.join("index.db");
        let (db,shared_index,shared_sidecars,wps_memory,startup_observer)=if wps_memory_mode{
            let (db,view)=WpsMemoryView::open(&w,retry).context(cloudsync_engine::index::SharedIndexUnavailable)?;
            (db,None,Vec::new(),Some(view),None)
        }else if shared_workspace{
            // Another process owns the instance locks and may have a
            // durable pending transaction. Never bootstrap or replay it.
            let lease=Arc::new(SharedIndexLease::open(&path).context(cloudsync_engine::index::SharedIndexUnavailable)?);
            let sidecars=lease.existing_sqlite_sidecars().context(cloudsync_engine::index::SharedIndexUnavailable)?;
            let db=Index::open_shared_readonly(&path,&w)?;
            lease.verify().context(cloudsync_engine::index::SharedIndexUnavailable)?;
            (db,Some(lease),sidecars,None,None)
        }else{
            let mut db=Index::open(&path,&w.root)?;
            w.require_exclusive_owner()?;db.recover(&w)?;
            #[cfg(windows)] server_replacement_stage::reconcile_projections(&w,&db)?;
            // Subscribe before the initial observation so that changes made
            // during startup are retained without immediate rescanning.
            let (tx,rx)=tokio::sync::mpsc::channel(1);
            let observer=match cloudsync_base::observer::Observer::start(&w.root,move||{let _=tx.try_send(());}){
                Ok(observer)=>{let _=observer.take(false);Some((observer,rx))}
                Err(e)=>{eprintln!("Filesystem notifications unavailable: {e:#}");None}
            };
            eprintln!("INDEX STARTUP notifications_ready_ms={}",startup.elapsed().as_millis());
            let (mode,cursor)=cloudsync_engine::journal::plan_server(&w,&db,cloudsync_base::observer::Scan::Full(true),true)?;
            Self::observe_mode(&w,&mut db,mode,upload_state.as_deref().context("server upload authority missing")?)?;
            cloudsync_engine::journal::save(&db,cursor.as_ref())?;
            cloudsync_engine::catalog::prune(&db.db)?;crate::storage::prune_history(&w,&db,&storage)?;
            (db,None,Vec::new(),None,observer)
        };
        eprintln!("INDEX STARTUP ready_ms={}",startup.elapsed().as_millis());
        let history_list_plan=if shared_workspace{crate::storage::HistoryListPlan::Legacy}
            else{crate::storage::exclusive_history_list_plan(&db)};
        let (notice,_)=watch::channel(db.seq()?);
        let dav_locks=MemLs::new();
        let dav=DavHandler::builder().filesystem(Box::new(cloudsync_engine::davfs::WorkspaceFs::new(w.clone()))).locksystem(dav_locks.clone()).strip_prefix("/dav").hide_symlinks(true).build_handler();
        Ok(Self{w,#[cfg(windows)] management_family:None,shared_workspace,shared_index,shared_sidecars:Arc::new(shared_sidecars),wps_memory,document_indexer:None,wps_media:None,managed_preview:None,managed_thumbnail_budget:None,db:Arc::new(Mutex::new(db)),token:Arc::new(token),notice,writes:Arc::new(AsyncMutex::new(())),uploads:Arc::new((0..128).map(|_|RwLock::new(())).collect()),dav,dav_locks,manifests:Default::default(),upload_manifests:Default::default(),upload_state,sketch:Default::default(),storage:Arc::new(storage),history_list_plan,staging_gate:Arc::new(Mutex::new(())),startup_observer:Arc::new(Mutex::new(startup_observer))})
    }
    pub(crate) fn read_index<T>(&self,read:impl FnOnce(&Index)->Result<T>)->Result<T>{
        let db=self.db.lock().unwrap();
        ensure!(self.shared_workspace==(self.shared_index.is_some()||self.wps_memory.is_some())
            &&!(self.shared_index.is_some()&&self.wps_memory.is_some()),"shared index lease binding changed");
        if let Some(view)=&self.wps_memory{
            let seal=view.seal.lock().unwrap();
            ensure!(view.valid.load(std::sync::atomic::Ordering::Acquire),cloudsync_engine::index::SharedIndexUnavailable);
            view.verify_seal(&self.w,&seal).context(cloudsync_engine::index::SharedIndexUnavailable)?;
            let result=db.with_shared_snapshot(&self.w,read);
            view.verify_seal(&self.w,&seal).context(cloudsync_engine::index::SharedIndexUnavailable)?;
            result
        }else if let Some(lease)=&self.shared_index{
            lease.verify().context(cloudsync_engine::index::SharedIndexUnavailable)?;
            for f in self.shared_sidecars.iter(){f.verify().context(cloudsync_engine::index::SharedIndexUnavailable)?;}
            let result=db.with_shared_snapshot(&self.w,read);
            lease.verify().context(cloudsync_engine::index::SharedIndexUnavailable)?;
            for f in self.shared_sidecars.iter(){f.verify().context(cloudsync_engine::index::SharedIndexUnavailable)?;}
            result
        }else{read(&db)}
    }
    pub fn refresh(&self,force:bool)->Result<()>{self.refresh_scan(cloudsync_base::observer::Scan::Full(force),false)}
    pub fn refresh_paths(&self,paths:std::collections::BTreeMap<String,bool>)->Result<()>{
        self.refresh_scan(cloudsync_base::observer::Scan::Paths(paths),true)
    }
    /// A fully committed old independent publication can retain its private
    /// candidate alias and original upload across a crash before cleanup.
    /// The previous durable receipt is the only authority for reading that
    /// current visible exact-two-link alias. This is a read-only admission:
    /// never delete a candidate merely because its name or bytes match.
    fn qualified_committed_publish_alias(w:&Workspace,state:&server_upload_state::UploadState,
        db:&rusqlite::Connection,path:&str,old:&Entry)->Result<Option<(Entry,Manifest)>>{
        if old.kind!="file"||!old.valid()||old.file_key.is_empty()||old.object_id.is_empty(){return Ok(None)}
        let revision=i64::try_from(old.revision)?;
        let mut q=db.prepare_cached("SELECT id,mutation,entry FROM receipts
            WHERE json_extract(mutation,'$.path')=?1 AND json_extract(entry,'$.revision')=?2 LIMIT 2")?;
        let mut rows=q.query(rusqlite::params![path,revision])?;
        let Some(row)=rows.next()? else{return Ok(None)};
        let id:String=row.get(0)?;let raw_mutation:String=row.get(1)?;let raw_entry:String=row.get(2)?;
        ensure!(rows.next()?.is_none(),"ambiguous committed upload alias receipt");
        if !valid_hash(&id){return Ok(None)}
        let m:Mutation=serde_json::from_str(&raw_mutation)?;
        let receipt:Entry=serde_json::from_str(&raw_entry)?;
        let epoch:String=db.query_row("SELECT value FROM meta WHERE key='epoch'",[],|r|r.get(0))?;
        ensure!(serde_json::to_string(&m)?==raw_mutation&&serde_json::to_string(&receipt)?==raw_entry
            &&m.id==id&&m.path==path&&m.epoch==epoch&&m.basis<old.revision
            &&m.entry.same(old)&&receipt==old.wire(),"committed upload receipt not exact current observation");
        let Some(meta)=state.get(&id)? else{return Ok(None)};
        let Some(owner)=meta.owner.as_ref().filter(|_|meta.ready) else{return Ok(None)};
        let raw=state.raw(&id,&meta.digest)?;
        expired_upload_description(&raw,&id)?;
        let u:Upload=serde_json::from_slice(&raw)?;
        ensure!(serde_json::to_string(&u.mutation)?==raw_mutation&&u.manifest.entry().same(old),
            "committed upload descriptor differs from receipt");
        let original=w.work.join(format!("upload-{id}"));
        let candidate=w.work.join(format!("publish-{id}"));
        if !committed_stage_presence(w,&original)?||!committed_stage_presence(w,&candidate)?{return Ok(None)}
        // The original independently protected upload has a durable native
        // file ID+ACL. Only metadata is read from its body; never copy it.
        let source=cloudsync_transfer_io::source::StableSource::open(&original)?;
        ensure!(source.len()==u.manifest.size,"original upload extent differs");
        let f=source.open_reader()?;owner.verify(&f)?;source.verify_unchanged()?;
        let visible=w.path(path)?;
        let candidate_meta=fs::symlink_metadata(&candidate)?;
        let live_meta=fs::symlink_metadata(&visible)?;
        ensure!(file_key(&candidate,&candidate_meta)==old.file_key&&file_key(&visible,&live_meta)==old.file_key,
            "committed alias is not the indexed live generation");
        // Shared helper requires exact two aliases, full native identity,
        // normal/no-reparse handles and actual B3, then rechecks path and EOF.
        let current=w.inspect_committed_publish_alias(path,old,&id)?;
        ensure!(current.same(old)&&current.file_key==old.file_key&&current.modified==old.modified,
            "committed upload alias changed; retain old receipt and evidence");
        source.verify_unchanged()?;owner.verify(&f)?;w.verify()?;
        let latest=state.get(&id)?.context("committed upload descriptor disappeared")?;
        ensure!(latest.digest==meta.digest&&latest.owner==meta.owner&&latest.ready,
            "committed upload descriptor generation changed");
        // Catalog the already authenticated manifest. Actual current whole
        // BLAKE3 coverage above confirms the corresponding logical content.
        Ok(Some((current,u.manifest)))
    }
    /// Returns whether a complete filesystem verification was performed.
    fn observe_mode(w:&Workspace,db:&mut Index,mode:cloudsync_base::observer::Scan,state:&server_upload_state::UploadState)->Result<bool>{
        use cloudsync_base::observer::Scan;
        // Removing a link outside the workspace causes no notification here.
        let held=match &mode{Scan::Full(_)=>Default::default(),_=>db.held_files()?};
        let mode=match mode{
            Scan::Unchanged if !held.is_empty()=>Scan::Paths(held.into_iter().map(|p|(p,false)).collect()),
            Scan::Paths(mut paths)=>{for p in held{paths.entry(p).or_insert(false);}Scan::Paths(paths)}
            mode=>mode,
        };
        let mut owned=|_relative:&str,path:&std::path::Path|->Result<bool>{
            #[cfg(windows)]{server_replacement_stage::observe_owned(w,path)}
            #[cfg(not(windows))]{let _=path;Ok(false)}
        };
        match mode{
            Scan::Full(force)=>{
                db.observe_filesystem_owned_receipt_aliases(w,force,|conn,path,old|Self::qualified_committed_publish_alias(w,state,conn,path,old),&mut owned)?;
                Ok(force)
            }
            Scan::Unchanged=>{w.verify()?;Ok(false)}
            Scan::Paths(paths)=>match db.observe_paths_with_owned(w,paths,&mut owned){
                Ok(_)=>Ok(false),
                Err(e)=>{
                    eprintln!("Incremental observation requires directory verification: {e:#}");
                    db.observe_filesystem_owned_receipt_aliases(w,true,|conn,path,old|Self::qualified_committed_publish_alias(w,state,conn,path,old),&mut owned)?;
                    Ok(true)
                }
            }
        }
    }
    fn refresh_scan(&self,mode:cloudsync_base::observer::Scan,resume:bool)->Result<()>{
        if let Some(view)=&self.wps_memory{
            let mut memory=self.db.lock().unwrap();let mut seal=view.seal.lock().unwrap();
            view.valid.store(false,std::sync::atomic::Ordering::Release);
            let observed=view.observe(&self.w).context(cloudsync_engine::index::SharedIndexUnavailable)?;
            let fresh=observed.baseline_digest().to_owned();
            if fresh!=*seal{
                // A changed baseline gets a fresh process-local epoch, never
                // a fabricated continuation of an owner's durable sync index.
                let mut next=Index::memory_observation(&self.w.root)?;
                next.observe_scan(observed.into_entries())?;
                cloudsync_engine::range_tree::server_summary(&next)?;
                next.db.execute_batch("PRAGMA query_only=ON;")?;
                view.verify_seal(&self.w,&fresh).context(cloudsync_engine::index::SharedIndexUnavailable)?;
                *memory=next;*seal=fresh;
            }else{view.verify_seal(&self.w,&fresh).context(cloudsync_engine::index::SharedIndexUnavailable)?;}
            view.valid.store(true,std::sync::atomic::Ordering::Release);
            self.notice.send_replace(memory.seq()?);return Ok(())
        }
        if self.shared_workspace{
            let seq=self.read_index(|db|db.seq())?;
            if seq!=*self.notice.borrow(){self.notice.send_replace(seq);}
            return Ok(())
        }
        self.w.require_exclusive_owner()?;
        let mut db=self.db.lock().unwrap();db.recover(&self.w)?;
        #[cfg(windows)] server_replacement_stage::reconcile_projections(&self.w,&db)?;
        let (mode,cursor)=cloudsync_engine::journal::plan_server(&self.w,&db,mode,resume)?;
        let scrub=Self::observe_mode(&self.w,&mut db,mode,self.upload_state()?)?;
        cloudsync_engine::journal::save(&db,cursor.as_ref())?;
        if db.seq()?!=*self.notice.borrow(){self.notice.send_replace(db.seq()?);}
        if scrub{
            // GC belongs to the exclusive workspace owner, not its media companion.
            // Preserve existing companion recovery, observation and summary.
            if !self.shared_workspace{cloudsync_engine::catalog::prune(&db.db)?;crate::storage::prune_history(&self.w,&db,&self.storage)?;}
            cloudsync_engine::range_tree::summarize(&db.db,cloudsync_engine::range_tree::SERVER)?;
        }
        drop(db);if scrub&&!self.shared_workspace{self.cleanup_uploads()?;}
        Ok(())
    }
    fn with_managed_preview_owner(mut self,owner:Arc<dyn cloudsync_engine::thumbnail_source::ManagedThumbnailHttpSource>)->Result<Self>{
        ensure!(!self.shared_workspace,"Managed preview owner unavailable");
        check_thumbnail_source_attachment(self.managed_preview.is_some(),self.wps_media.is_some(),true)?;
        owner.check_workspace(&self.w)?;
        self.managed_preview=Some(owner);
        self.managed_thumbnail_budget=Some(Arc::new(tokio::sync::Semaphore::new(1)));Ok(self)
    }
    pub(crate) fn try_managed_thumbnail_job(&self)->Option<ManagedThumbnailJob>{
        ManagedThumbnailJob::try_new(self.managed_thumbnail_budget.as_ref()?)
    }
    #[doc(hidden)] pub fn managed_preview_source(&self)->Option<Arc<dyn cloudsync_engine::thumbnail_source::ManagedThumbnailHttpSource>>{
        self.managed_preview.clone()
    }
    #[cfg(any(test,feature="test-fixtures"))]
    #[doc(hidden)] pub fn with_test_managed_preview_owner(self,owner:Arc<dyn cloudsync_engine::thumbnail_source::ManagedThumbnailHttpSource>)->Result<Self>{
        self.with_managed_preview_owner(owner)
    }
    pub fn router(&self)->Router{
        Router::new()
        .route("/",get(portal)).route("/v1/snapshot",get(snapshot)).route("/v1/snapshot/page",get(snapshot_page)).route("/v1/changes",get(changes))
        .route("/v1/ranges",get(ranges)).route("/v1/bucket",get(bucket))
        .route("/v1/tree",get(tree_summary)).route("/v1/tree/branches",post(tree_branches)).route("/v1/tree/leaves",post(tree_entries))
        .route("/v1/sketch",get(sketch)).route("/v1/sketch/lookup",post(sketch_lookup))
        .route("/v1/manifest",get(file_manifest)).route("/v1/chunk",get(chunk))
        .route("/v1/preview/item",get(native_preview_item))
        .route("/v1/upload",post(prepare)).route("/v1/upload/chunk",put(put_chunk))
        .route("/v1/commit",post(commit)).route("/v1/move",post(move_entry))
        .route("/v1/history",get(history_list)).route("/v1/history/file",get(history_file))
        .route("/v1/history/restore",post(history_restore)).route("/v1/usage",get(storage_usage)).route("/v1/storage/usage",get(remote_storage_usage))
        .route("/v1/index/search",post(crate::document_indexer::search))
        .route("/v1/index/document",get(crate::document_indexer::document))
        .route("/v1/thumbnail",get(crate::document_indexer::thumbnail))
        .route("/v1/thumbnail/version",get(crate::document_indexer::thumbnail_version))
        .route("/v1/wps/properties",get(crate::wps::media::properties))
        .route("/v1/events",get(events)).route("/v1/ws",get(ws))
        .route("/dav",any(dav)).route("/dav/",any(dav)).route("/dav/{*path}",any(dav))
        .layer(DefaultBodyLimit::max(64*1024*1024))
        .layer(middleware::from_fn_with_state(self.clone(),shared_read_only))
        .layer(middleware::from_fn_with_state(self.clone(),authorize))
        .with_state(self.clone())
    }
    pub async fn run(self,options:cloudsync_engine::listener::ListenOptions,interval:Duration)->Result<()>{
        options.validate()?;
        ensure!(!interval.is_zero(),"invalid interval");
        let tcp=if let Some(addr)=&options.tcp{Some(tokio::net::TcpListener::bind(addr).await?)}else{None};
        #[cfg(unix)]
        let unix=if let Some(path)=&options.unix{Some(cloudsync_engine::listener::bind_socket(path,options.unix_mode,&self.w.root)?)}else{None};
        #[cfg(windows)]
        let pipe=if let Some(name)=&options.pipe{Some(cloudsync_engine::listener::bind_pipe(name)?)}else{None};
        let (shutdown,_) = watch::channel(false);
        let mut tasks=tokio::task::JoinSet::new();
        let app=self.router();
        if let Some(listener)=tcp{
            if self.document_indexer.as_ref().is_some_and(|indexer|indexer.uses_pipe()){
                eprintln!("CloudSync listening on {}",listener.local_addr()?);
            }else{println!("CloudSync listening on {}",listener.local_addr()?);}
            let mut stop=shutdown.subscribe();let app=app.clone();
            tasks.spawn(async move{axum::serve(cloudsync_engine::listener::low_latency(listener),app).with_graceful_shutdown(async move{let _=stop.wait_for(|v|*v).await;}).await});
        }
        #[cfg(unix)]
        if let Some((listener,guard))=unix{
            if self.document_indexer.as_ref().is_some_and(|indexer|indexer.uses_pipe()){
                eprintln!("CloudSync listening on unix:{}",options.unix.as_ref().unwrap().display());
            }else{println!("CloudSync listening on unix:{}",options.unix.as_ref().unwrap().display());}
            let mut stop=shutdown.subscribe();let app=app.clone();
            tasks.spawn(async move{let _guard=guard;axum::serve(listener,app).with_graceful_shutdown(async move{let _=stop.wait_for(|v|*v).await;}).await});
        }
        #[cfg(windows)]
        if let Some(listener)=pipe{
            if self.document_indexer.as_ref().is_some_and(|indexer|indexer.uses_pipe()){
                eprintln!("CloudSync listening on pipe:{}",options.pipe.as_ref().unwrap());
            }else{println!("CloudSync listening on pipe:{}",options.pipe.as_ref().unwrap());}
            let mut stop=shutdown.subscribe();let app=app.clone();
            tasks.spawn(async move{axum::serve(listener,app).with_graceful_shutdown(async move{let _=stop.wait_for(|v|*v).await;}).await});
        }
        let s=self.clone();
        let startup=self.startup_observer.lock().unwrap().take();
        let watcher=tokio::spawn(async move{
            let (observer,mut rx)=match startup{
                Some((observer,rx))=>(Some(observer),rx),
                None=>{
                    let (_tx,rx)=tokio::sync::mpsc::channel(1);
                    (None,rx)
                }
            };
            let mut tick=tokio::time::interval_at(tokio::time::Instant::now()+interval,interval);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last=std::time::Instant::now();
            let mut media_failures=0u32;
            let mut media_retry=tokio::time::Instant::now();
            loop{
                tokio::select!{_=tick.tick()=>{},Some(())=rx.recv()=>{tokio::time::sleep(Duration::from_millis(250)).await;let _=rx.try_recv();}}
                if media_failures>0&&tokio::time::Instant::now()<media_retry{continue}
                let guard=s.writes.clone().lock_owned().await;
                let x=s.clone();let force=last.elapsed()>Duration::from_secs(900);
                let mode=observer.as_ref().map(|o|o.take(force)).unwrap_or(cloudsync_base::observer::Scan::Full(force));
                match blocking(move||{let _guard=guard;x.refresh_scan(mode,!force)}).await{
                    Ok(())=>{
                        if force{last=std::time::Instant::now();}
                        if media_failures!=0{media_failures=0;eprintln!("WPS media snapshot resumed");}
                    },
                    Err(_) if s.wps_memory.is_some()=>{
                        if media_failures==0{eprintln!("WPS media snapshot temporarily unavailable");}
                        media_failures=media_failures.saturating_add(1);
                        media_retry=tokio::time::Instant::now()+Duration::from_secs(1u64<<media_failures.min(5));
                    }
                    Err(e)=>{if let Some(o)=&observer{o.invalidate();}eprintln!("observe: {}",e.1);}
                }
            }
        });
        let parent_closed=async{
            if let Some(indexer)=&self.document_indexer{indexer.wait_parent_closed().await;}
            else{std::future::pending::<()>().await;}
        };
        let shared_workspace=self.shared_workspace;
        let shared_stop_path=self.w.state.join("cloud-media.stop.request");
        let shared_stop=async move{
            if !shared_workspace{std::future::pending::<()>().await;}
            loop{
                if shared_stop_path.is_file(){let _=std::fs::remove_file(&shared_stop_path);break;}
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        };
        let result=tokio::select!{
            _=cloudsync_engine::listener::shutdown_signal()=>Ok(()),
            _=parent_closed=>Ok(()),
            _=shared_stop=>Ok(()),
            result=tasks.join_next()=>match result{Some(Ok(v))=>v.map_err(anyhow::Error::from),Some(Err(e))=>Err(e.into()),None=>Ok(())},
        };
        watcher.abort();
        shutdown.send_replace(true);
        let _=watcher.await;
        if tokio::time::timeout(Duration::from_secs(10),async{while tasks.join_next().await.is_some(){}}).await.is_err(){tasks.abort_all();while tasks.join_next().await.is_some(){}}
        result
    }
    fn manifest(&self,path:&str,hash:&str)->Result<Manifest>{
        ensure!(valid_hash(hash),"invalid hash");
        let e=self.read_index(|db|db.entry(path))?;
        ensure!(e.kind=="file"&&e.hash==hash,"version unavailable");
        if let Some(m)=self.manifests.lock().unwrap().get(hash).cloned(){return Ok(m);}
        let persisted=self.read_index(|db|cloudsync_engine::catalog::manifest_for(&db.db,hash))?;
        let m=if let Some(m)=persisted{m}else{
            let physical=self.w.path(path)?;
            let m=match cloudsync_base::links::read_symlink_strm_for_rel(&self.w.root,path)?{
                Some((_,_,entry))=>Manifest::for_link(&entry),
                None=>manifest(cloudsync_transfer_io::file::input(&File::open(physical)?)?)?,
            };
            ensure!(m.hash==hash&&m.size==e.size,"file changed");
            if !self.shared_workspace{cloudsync_engine::catalog::store(&self.db.lock().unwrap().db,std::slice::from_ref(&m))?;}m
        };
        ensure!(m.hash==hash&&m.size==e.size,"file changed");
        let mut cache=self.manifests.lock().unwrap();remember_file_manifest(&mut cache,&m,DOWNLOAD_MANIFEST_CACHE_ENTRIES,DOWNLOAD_MANIFEST_CACHE_CHUNKS);Ok(m)
    }
    fn validate_mutation(&self,m:&Mutation,db:&Index)->Result<Entry>{
        ensure!(valid_hash(&m.id)&&valid_path(&m.path)&&m.entry.valid(),"invalid mutation");
        ensure!(m.epoch==db.epoch()?,"remote history changed");
        let old=db.entry(&m.path)?;
        ensure!(old.revision==m.basis,"stale revision");
        if !old.exists()&&m.entry.exists(){ensure!(!db.has_case_collision(&m.path)?,"case collision in mutation path");}
        let actual=self.w.inspect(&m.path,None,true)?;
        // Equal bytes can belong to a newly replaced file. Reject a stale
        // indexed identity before reserving quota or journaling a restore.
        // The apply-time handle check still covers a later replacement.
        ensure!(actual.same(&old)&&(old.kind!="file"||old.file_key.is_empty()||actual.file_key==old.file_key),
            "local server change not yet indexed");
        Ok(old)
    }
    fn upload_path(&self,id:&str)->Result<std::path::PathBuf>{ensure!(valid_hash(id),"invalid upload ID");Ok(self.w.work.join(format!("upload-{id}")))}
    fn upload_state(&self)->Result<&server_upload_state::UploadState>{
        self.upload_state.as_deref().context("shared server cannot mutate upload authority")
    }
    #[cfg(test)]
    fn upload_info(&self,id:&str)->Result<UploadInfoFixture>{
        ensure!(valid_hash(id),"invalid upload ID");
        Ok(UploadInfoFixture{state:self.upload_state.as_ref().context("fixture upload state absent")?.clone(),id:id.to_owned()})
    }
    fn upload_publish_path(&self,id:&str)->Result<std::path::PathBuf>{
        ensure!(valid_hash(id),"invalid upload ID");Ok(self.w.work.join(format!("publish-{id}")))
    }
    fn require_no_upload_publish_candidate(&self,id:&str)->Result<()>{
        ensure!(!committed_stage_presence(&self.w,&self.upload_publish_path(id)?)?,
            "upload publication candidate retained; resolve before retry");
        Ok(())
    }
    // Caller holds the existing upload write lock and database lock. Reserve
    // a complete independent publish candidate before any live-file mutation.
    // The original verified upload remains immutable during unknown outcomes.
    // Windows publishes the upload stage itself; only its recovery fixtures
    // still use this. Other platforms publish this way until theirs qualifies.
    #[cfg(any(test,not(windows)))]
    fn prepare_independent_upload_publish(&self,u:&Upload)->Result<String>{
        let id=&u.mutation.id;
        let source=self.upload_path(id)?;let candidate=self.upload_publish_path(id)?;
        self.require_no_upload_publish_candidate(id)?;
        let reservation=self.staging_gate.lock().unwrap();
        crate::storage::check_stage(&self.w,&self.storage,0,u.manifest.size)?;
        ensure!(fs2::available_space(&self.w.work)? >= u.manifest.size,
            "insufficient free space for independent upload publication");
        // Existing exact same-held, same-ACL, distinct-identity and no-clobber
        // copy; original upload's wire entry has no filesystem identity.
        #[cfg(windows)] self.w.independent_upload_publish_copy(&source,&candidate,&u.manifest.entry().wire())?;
        #[cfg(not(windows))] self.w.independent_history_copy(&source,&candidate,&u.manifest.entry().wire(),false,false)?;
        drop(reservation);
        Ok(format!("publish-{id}"))
    }
    #[cfg(test)]
    fn seed_legacy_work_upload(&self,u:&Upload,bytes:&[u8])->Result<()>{
        self.w.require_exclusive_owner()?;
        let _upload=self.upload_lock(&u.mutation.id)?.write().unwrap();
        let stage_path=self.upload_path(&u.mutation.id)?;
        let state=self.upload_state()?;
        let meta=state.reserve(u)?;
        let mut stage=ScopedUploadStage::open(&self.w,&stage_path,true,true)?;
        let owner=server_upload_state::StageOwner::from_handle(&stage.file)?;
        state.bind(&u.mutation.id,&meta.digest,&owner)?;
        stage.verify(&self.w)?;
        std::io::Write::write_all(&mut stage.file,bytes)?;
        stage.file.sync_all()?;
        stage.verify(&self.w)?;
        sync_dir(&self.w.work)?;
        owner.verify(&stage.file)?;
        state.ready(&u.mutation.id,&meta.digest,&owner)?;
        self.remember_upload(Arc::new(u.clone()),meta.digest,meta.data_version);
        Ok(())
    }
    fn upload_lock(&self,id:&str)->Result<&RwLock<()>>{
        ensure!(valid_hash(id),"invalid upload ID");
        let n=u8::from_str_radix(&id[..2],16)? as usize;
        Ok(&self.uploads[n%self.uploads.len()])
    }
    fn remember_upload(&self,u:Arc<Upload>,digest:String,data_version:i64){
        let mut cache=self.upload_manifests.lock().unwrap();
        let chunks:usize=cache.values().map(|(_,_,v)|v.manifest.chunks.len()).sum();
        if cache.len()>=128||chunks.saturating_add(u.manifest.chunks.len())>262144{cache.clear();}
        if u.manifest.chunks.len()<=262144{cache.insert(u.mutation.id.clone(),(digest,data_version,u));}
    }
    fn load_upload(&self,id:&str)->Result<(Arc<Upload>,server_upload_state::Metadata)>{
        let state=self.upload_state()?;
        let meta=state.get(id)?.context("upload stage description absent; retain")?;
        ensure!(meta.ready&&meta.owner.is_some(),"upload stage binding not ready; retain");
        if let Some((digest,version,u))=self.upload_manifests.lock().unwrap().get(id).cloned(){
            ensure!(digest==meta.digest,"cached upload generation changed; retain");
            if version==meta.data_version{return Ok((u,meta))}
        }
        let raw=state.raw(id,&meta.digest)?;
        let u:Arc<Upload>=Arc::new(serde_json::from_slice(&raw)?);
        self.remember_upload(u.clone(),meta.digest.clone(),meta.data_version);Ok((u,meta))
    }
    fn cleanup_uploads(&self)->Result<()>{
        let seconds=self.storage.staging_days*86400;
        let state=self.upload_state()?;
        let cutoff=server_upload_state::UploadState::expiry_cutoff(seconds)?;
        let mut after=(i64::MIN,String::new());
        loop{
            let page=state.expired_page(cutoff,&after)?;
            if page.is_empty(){break}
            for (touched,id) in page{
                if valid_hash(&id){self.cleanup_expired_upload(&id,seconds)?;}else{eprintln!("Invalid Server upload metadata ID retained");}
                after=(touched,id);
            }
        }
        Ok(())
    }
    fn cleanup_expired_upload(&self,id:&str,seconds:u64)->Result<()>{
        let _upload=self.upload_lock(id)?.write().unwrap();
        let state=self.upload_state()?;
        let Some(meta)=state.get(id)? else{return Ok(())};
        if !server_upload_state::UploadState::is_expired(&meta,seconds)?{return Ok(())}
        // Malformed/foreign DB evidence never gives deletion authority.
        if state.raw(id,&meta.digest).is_err(){return Ok(())}
        let data=self.upload_path(id)?;
        #[cfg(windows)] let any_receipt;
        {
            let db=self.db.lock().unwrap();
            if db.pending()?.as_ref().is_some_and(|p|p.mutation.as_ref().is_some_and(|m|m.id==id)){return Ok(())}
            #[cfg(windows)]{
                any_receipt=db.db.query_row("SELECT EXISTS(SELECT 1 FROM receipts WHERE id=?1)",[id],|r|r.get::<_,bool>(0))?;
            }
            #[cfg(any(windows,target_os="linux",target_os="macos"))]
            if db.server_create_receipt(id)?{
                // Native move consumed the exact stage. Never unlink a
                // subsequent generation, even if its contents match.
                if committed_stage_presence(&self.w,&data).is_ok_and(|exists|!exists){state.clear(id,&meta.digest)?;}
                return Ok(())
            }
        }
        #[cfg(windows)]
        {
            let raw=state.raw(id,&meta.digest)?;
            let upload:Upload=serde_json::from_slice(&raw)?;
            if let Some(phase)=server_replacement_stage::operation_phase(&self.w,id,&upload.mutation.path)?{
                if phase==-1&&!any_receipt{
                    // Lock and earlier Index proof exclude a publication
                    // attempt for this upload. Only the common exact
                    // CandidateBound disposal can release this reservation.
                    if let Some(owner)=meta.owner.as_ref(){
                        match server_replacement_stage::discard_expired(&self.w,&upload,&meta.digest,owner){
                            Ok(())=>{
                                state.clear(id,&meta.digest)?;
                                self.upload_manifests.lock().unwrap().remove(id);
                            }
                            Err(_)=>eprintln!("Expired native replacement candidate unqualified; retained"),
                        }
                    }
                }else if phase==8&&any_receipt||phase==-3&&!any_receipt{
                    // Positively projected/abandoned native operation.
                    // Never unlink any later name or another generation.
                    state.clear(id,&meta.digest)?;
                    self.upload_manifests.lock().unwrap().remove(id);
                }
                // Prepared/advanced/unknown operations keep evidence.
                return Ok(())
            }
        }
        if self.require_no_upload_publish_candidate(id).is_err(){return Ok(())}
        let clear=match committed_stage_presence(&self.w,&data){
            Ok(false)=>server_upload_state::removal_finished(&self.w,&data,meta.owner.as_ref()),
            Ok(true) if crate::storage::old_enough(&data,seconds)=>{
                match &meta.owner{
                    Some(owner)=>server_upload_state::remove_owned_stage(&self.w,&data,owner).is_ok()
                        &&committed_stage_presence(&self.w,&data).is_ok_and(|exists|!exists),
                    None=>false,
                }
            },
            _=>false,
        };
        if clear{state.clear(id,&meta.digest)?;self.upload_manifests.lock().unwrap().remove(id);}
        Ok(())
    }
    // A competing commit can complete after validate_mutation releases db.
    // Only a confirmed changed history/revision at the same indexed path may
    // replace the original basis-read error. An unknown reread is not stale.
    fn upload_basis_error(&self,m:&Mutation,original:anyhow::Error)->anyhow::Error{
        let db=self.db.lock().unwrap();
        match db.epoch(){
            Ok(epoch) if epoch!=m.epoch=>anyhow::anyhow!("remote history changed"),
            Ok(_)=>match db.entry(&m.path){
                Ok(current) if current.revision!=m.basis=>anyhow::anyhow!("stale revision"),
                _=>original,
            },
            Err(_)=>original,
        }
    }
    pub(crate) fn prepare_upload(&self,u:Upload)->Result<Missing>{
        self.prepare_upload_with_basis_hook(u,||Ok(()))
    }
    #[cfg(windows)]
    fn prepare_replacement_upload(&self,u:Upload,old:Entry,before_basis:impl FnOnce()->Result<()>)->Result<Missing>{
        let reservation=self.staging_gate.lock().unwrap();
        let state=self.upload_state()?;let id=&u.mutation.id;
        let prior=state.get(id)?;
        ensure!(!committed_stage_presence(&self.w,&self.upload_path(id)?)?,"legacy replacement upload retained; no duplicate stage");
        let phase=server_replacement_stage::operation_phase(&self.w,id,&u.mutation.path)?;
        let fresh=prior.is_none();
        ensure!(fresh==phase.is_none(),"replacement upload descriptor/journal generation incomplete; retain");
        if phase==Some(0){
            let prior=prior.context("prepared replacement descriptor absent")?;
            ensure!(prior.ready,"prepared replacement upload not ready");
            server_replacement_stage::prepared_intent(&self.w,&u,&prior.digest,prior.owner.as_ref().context("prepared replacement upload owner absent")?)?;
            return Ok(Missing{missing:vec![],committed:None});
        }
        ensure!(phase.is_none()||phase==Some(-1),"replacement upload not in a writable phase");
        crate::storage::check_stage(&self.w,&self.storage,if fresh{0}else{u.manifest.size},u.manifest.size)?;
        let meta=state.reserve(&u)?;
        let stage=server_replacement_stage::BoundStage::open(&self.w,&u,&meta.digest,&old,fresh)?;
        let owner=stage.owner()?;
        if meta.owner.is_none(){state.bind(id,&meta.digest,&owner)?;}
        else{ensure!(meta.owner.as_ref()==Some(&owner),"replacement upload stage owner differs");}
        stage.resize(&self.w,u.manifest.size)?;
        drop(reservation);
        let mut reused=HashMap::new();
        before_basis()?;
        let file=self.w.path(&u.mutation.path)?;
        let basis_manifest=self.manifest(&u.mutation.path,&old.hash)
            .map_err(|e|self.upload_basis_error(&u.mutation,e))?;
        let mut basis=if basis_manifest.hash==old.hash{
            for c in basis_manifest.chunks{reused.insert(c.hash.clone(),c);}
            Some(File::open(file).map_err(|e|self.upload_basis_error(&u.mutation,e.into()))?)
        }else{None};
        let mut missing=vec![];
        for (i,c) in u.manifest.chunks.iter().enumerate(){
            if stage.chunk(c).is_ok(){continue}
            if let (Some(source),Some(src))=(&mut basis,reused.get(&c.hash)){
                if let Ok(data)=read_verified_chunk(source,src){stage.write_verified_chunk(&self.w,c,&data)?;continue}
            }
            let sources=cloudsync_engine::catalog::candidates(&self.db.lock().unwrap().db,c)?;
            if let Some(data)=cloudsync_engine::catalog::reuse_verified(&self.w,c,sources){stage.write_verified_chunk(&self.w,c,&data)?;continue}
            missing.push(i);
        }
        stage.sync(&self.w)?;
        ensure!(stage.owner()?==owner&&stage.size()?==u.manifest.size,"replacement stage changed");
        state.ready(id,&meta.digest,&owner)?;
        drop(stage);
        self.remember_upload(Arc::new(u),meta.digest,meta.data_version);
        Ok(Missing{missing,committed:None})
    }
    fn prepare_upload_with_basis_hook(&self,u:Upload,before_basis:impl FnOnce()->Result<()>)->Result<Missing>{
        self.w.require_exclusive_owner()?;
        let _upload=self.upload_lock(&u.mutation.id)?.write().unwrap();
        ensure!(u.manifest.valid()&&u.manifest.entry().same(&u.mutation.entry),"invalid manifest");
        let db=self.db.lock().unwrap();
        if let Some(e)=db.receipt(&u.mutation)?{
            #[cfg(windows)] db.settle_server_replacement_projection(&self.w,&u.mutation)?;
            return Ok(Missing{missing:vec![],committed:Some(e)});
        }
        ensure!(!db.pending()?.is_some_and(|p|p.mutation.is_some_and(|m|m.id==u.mutation.id)),"upload is being committed");
        self.require_no_upload_publish_candidate(&u.mutation.id)?;
        let old=self.validate_mutation(&u.mutation,&db)?;
        crate::storage::check_live(&db,&self.storage,old.size,u.manifest.size)?;drop(db);
        if old.kind=="file"&&old.same(&u.mutation.entry){
            // No source body, stage, history or duplicate payload.
            let source=cloudsync_base::upload_source::StableUploadSource::open(&self.w.path(&u.mutation.path)?)?;
            ensure!(source.legacy_file_key()==old.file_key,"same-content upload identity differs");
            source.verify_expected_entry(&old)?;
            return Ok(Missing{missing:vec![],committed:None});
        }
        #[cfg(windows)]
        if old.kind=="file"{
            return self.prepare_replacement_upload(u,old,before_basis)
        }
        let reservation=self.staging_gate.lock().unwrap();
        #[cfg(windows)]
        ensure!(!old.exists(),"Native Server file/type replacement not yet qualified");
        let stage=self.upload_path(&u.mutation.id)?;
        let state=self.upload_state()?;
        let prior=state.get(&u.mutation.id)?;
        let present=committed_stage_presence(&self.w,&stage)?;
        // An unbound stage is not owned simply because a matching name or
        // previous descriptor exists. Preserve it after crash before bind.
        ensure!(present==prior.as_ref().is_some_and(|m|m.owner.is_some()),
            "upload stage absent or lacks durable binding; retained");
        let existing=if present{Some(ScopedUploadStage::open(&self.w,&stage,true,false)?)}else{None};
        if let Some(f)=&existing{prior.as_ref().and_then(|m|m.owner.as_ref()).context("missing stage binding")?.verify(&f.file)?;}
        let previous=match &existing{Some(f)=>f.file.metadata()?.len(),None=>0};
        crate::storage::check_stage(&self.w,&self.storage,previous,u.manifest.size)?;
        let meta=state.reserve(&u)?;
        let mut stage=match existing{Some(f)=>f,None=>ScopedUploadStage::open(&self.w,&stage,true,true)?};
        let owner=server_upload_state::StageOwner::from_handle(&stage.file)?;
        if meta.owner.is_none(){state.bind(&u.mutation.id,&meta.digest,&owner)?;}
        else{ensure!(meta.owner.as_ref()==Some(&owner),"upload stage generation changed; retain");}
        stage.verify(&self.w)?;stage.file.set_len(u.manifest.size)?;drop(reservation);
        let f=&mut stage.file;
        let mut reused=HashMap::new();
        let mut basis=if old.kind=="file"{
            before_basis()?;
            let file=self.w.path(&u.mutation.path)?;
            let m=self.manifest(&u.mutation.path,&old.hash)
                .map_err(|e|self.upload_basis_error(&u.mutation,e))?;
            if m.hash==old.hash{
                for c in m.chunks{reused.insert(c.hash.clone(),c);}
                Some(File::open(file).map_err(|e|self.upload_basis_error(&u.mutation,e.into()))?)
            }else{None}
        }else{None};
        let mut missing=vec![];
        for (i,c) in u.manifest.chunks.iter().enumerate(){
            if read_chunk(f,c).is_ok(){continue;}
            if let (Some(b),Some(src))=(&mut basis,reused.get(&c.hash)){
                if let Ok(data)=read_verified_chunk(b,src){write_verified_chunk(f,c,&data)?;continue;}
            }
            let sources=cloudsync_engine::catalog::candidates(&self.db.lock().unwrap().db,c)?;
            if let Some(data)=cloudsync_engine::catalog::reuse_verified(&self.w,c,sources){write_verified_chunk(f,c,&data)?;continue;}
            missing.push(i);
        }
        f.set_len(u.manifest.size)?;f.sync_all()?;stage.verify(&self.w)?;sync_dir(&self.w.work)?;
        owner.verify(&stage.file)?;
        state.ready(&u.mutation.id,&meta.digest,&owner)?;
        self.remember_upload(Arc::new(u),meta.digest,meta.data_version);
        Ok(Missing{missing,committed:None})
    }
    pub(crate) fn accept_chunk(&self,id:&str,index:usize,body:&[u8],compressed:bool)->Result<()>{
        self.w.require_exclusive_owner()?;
        let _upload=self.upload_lock(id)?.read().unwrap();
        let (u,meta)=self.load_upload(id)?;
        {
            let db=self.db.lock().unwrap();
            let pending=db.pending()?.is_some_and(|p|p.mutation.is_some_and(|m|m.id==id));
            let committed=db.receipt(&u.mutation)?.is_some();
            ensure_upload_stage_writable(&db.epoch()?,&u.mutation.epoch,pending,committed)?;
            self.require_no_upload_publish_candidate(id)?;
        }
        let c=u.manifest.chunks.get(index).ok_or_else(||anyhow::anyhow!("invalid chunk index"))?;
        let data:std::borrow::Cow<'_,[u8]>=if compressed{std::borrow::Cow::Owned(zstd::bulk::decompress(body,c.len as usize)?)}else{std::borrow::Cow::Borrowed(body)};
        #[cfg(windows)]
        if let Some(phase)=server_replacement_stage::operation_phase(&self.w,id,&u.mutation.path)?{
            ensure!(phase==-1,"replacement upload is not writable");
            let old={let db=self.db.lock().unwrap();let old=db.entry(&u.mutation.path)?;
                ensure!(old.kind=="file"&&old.revision==u.mutation.basis,"replacement upload basis changed");old};
            let stage=server_replacement_stage::BoundStage::open(&self.w,&u,&meta.digest,&old,false)?;
            ensure!(meta.owner.as_ref()==Some(&stage.owner()?)&&stage.size()?==u.manifest.size,"replacement upload stage binding differs");
            stage.write_chunk(&self.w,c,&data)?;
            self.upload_state()?.touch(id,&meta.digest)?;
            return Ok(())
        }
        #[cfg(windows)]
        {
            let db=self.db.lock().unwrap();
            ensure!(!db.entry(&u.mutation.path)?.exists(),"legacy replacement upload retained; no new payload write");
        }
        let mut stage=ScopedUploadStage::open(&self.w,&self.upload_path(id)?,false,false)?;
        ensure!(stage.file.metadata()?.len()==u.manifest.size,"upload stage length changed; retain");
        stage.verify(&self.w)?;
        let owner=meta.owner.as_ref().context("upload stage binding missing")?;
        owner.verify(&stage.file)?;
        write_chunk(&mut stage.file,c,&data)?;
        ensure!(stage.file.metadata()?.len()==u.manifest.size,"upload stage length changed; retain");
        stage.verify(&self.w)?;owner.verify(&stage.file)?;
        self.upload_state()?.touch(id,&meta.digest)
    }
    pub(crate) fn restore_target(&self,q:&RestoreQuery)->Result<String>{
        self.w.verify()?;
        let db=self.db.lock().unwrap();
        q.validate(&db.epoch()?)?;
        if let Some((name,_))=db.restore_receipt(q)?{return Ok(name);}
        if let Some(name)=&q.path{return Ok(name.clone());}
        Ok(crate::storage::version(&db,&q.id)?.path)
    }
    pub(crate) fn restore_version(&self,q:RestoreQuery,name:String)->Result<Entry>{
        self.w.require_exclusive_owner()?;
        self.w.verify()?;
        let mut db=self.db.lock().unwrap();
        q.validate(&db.epoch()?)?;
        db.recover(&self.w)?;
        q.validate(&db.epoch()?)?;
        if let Some((target,e))=db.restore_receipt(&q)?{
            ensure!(target==name,"restore acknowledgement target changed during lock check");
            #[cfg(windows)]
            if server_replacement_stage::operation_phase(&self.w,&q.operation,&target)?.is_some(){
                db.settle_server_replacement_projection_by_id(&self.w,&q.operation,&target)?;
            }
            return Ok(e);
        }
        let version=crate::storage::version(&db,&q.id)?;
        ensure!(q.path.as_deref().unwrap_or(version.path.as_str())==name,
            "restore target changed during lock check");
        let m=Mutation{id:q.operation.clone(),path:name.clone(),epoch:q.epoch.clone(),basis:q.basis,entry:version.entry.clone()};
        let old=self.validate_mutation(&m,&db)?;
        ensure!(old.kind!="dir","restore target is a directory");
        crate::storage::check_live(&db,&self.storage,old.size,version.entry.size)?;
        #[cfg(windows)]
        if old.kind=="file"&&!old.same(&version.entry){
            let reservation=self.staging_gate.lock().unwrap();
            crate::storage::check_stage(&self.w,&self.storage,0,version.entry.size)?;
            let mut source=crate::storage::download_file(&self.w,&version)?;
            let stage=server_replacement_stage::BoundRestoreStage::create(&self.w,&q,&version,&old)?;
            if let Err(err)=stage.write_from_source(&self.w,&mut source,&version.entry){
                let _=stage.abandon(&self.w);
                return Err(err);
            }
            drop(reservation);
            let intent=stage.seal(&self.w,&version.entry)?;
            let p=Pending{
                apply:Apply{
                    path:name.clone(),
                    old,
                    new:version.entry,
                    stage:format!("native-restore-v2-{}",q.operation),
                    backup:intent.history_leaf_for_projection().into(),
                },
                mutation:Some(m),
            };
            db.prepare_server_restore_replacement(&p,&q,&intent)?;
            server_replacement_stage::settle(&self.w,&q.operation,&name,&intent)?;
            let e=db.finish_server_restore_replacement(&p,&self.w,&q)?;
            db.settle_server_replacement_projection_by_id(&self.w,&q.operation,&name)?;
            self.notice.send_replace(db.seq()?);
            return Ok(e.wire());
        }
        #[cfg(not(windows))]
        if old.kind=="file"&&!old.same(&version.entry)&&std::env::var_os("CLOUDSYNC_SERVER_REQUIRE_SINGLE_STAGE_V2").is_some(){
            #[cfg(any(target_os="linux",target_os="macos"))]
            {
                use cloudsync_base::model::unix_native_retirement::{
                    qualify_unix_in_place_retirement,UnixOverwriteHoldError,UnixOverwriteQualification,UnixTargetIsolation,
                };
                if let UnixOverwriteQualification::Hold(reason)=qualify_unix_in_place_retirement(
                    &self.w,&name,&old,UnixTargetIsolation::OrdinarySharedUid)?{
                    return Err(UnixOverwriteHoldError(reason).into());
                }
            }
            anyhow::bail!("Server single-stage restore on this platform not yet qualified; preserve previous version and original archive");
        }
        let reservation=self.staging_gate.lock().unwrap();
        crate::storage::check_stage(&self.w,&self.storage,0,version.entry.size)?;
        let stage=format!("restore-{}",new_id());let target=self.w.work.join(&stage);
        let mut source=crate::storage::download_file(&self.w,&version)?; // same verified source handle
        copy_restore_stage_file(&self.w,&target,&mut source,&version.entry,true)?;drop(reservation);
        verify_file(&target,&version.entry)?;sync_dir(&self.w.work)?;
        let p=Pending{apply:Apply{path:name.clone(),old,new:version.entry,stage:stage.clone(),backup:format!("retired-{}",new_id())},mutation:Some(m)};
        db.prepare_and_apply_restore(&p,&q,&self.w)?;
        let e=db.finish_restore(&p,self.w.inspect(&name,None,true)?,&self.w,&q)?;
        let _=fs::remove_file(target);self.notice.send_replace(db.seq()?);Ok(e.wire())
    }
    pub(crate) fn commit_mutation(&self,m:Mutation)->Result<Entry>{
        self.w.require_exclusive_owner()?;
        let _upload=self.upload_lock(&m.id)?.write().unwrap();
        let mut db=self.db.lock().unwrap();db.recover(&self.w)?;
        if let Some(e)=db.receipt(&m)?{
            #[cfg(windows)] db.settle_server_replacement_projection(&self.w,&m)?;
            return Ok(e);
        }
        let old=self.validate_mutation(&m,&db)?;
        crate::storage::check_live(&db,&self.storage,old.size,m.entry.size)?;
        if m.entry.kind=="file"&&old.same(&m.entry){
            let p=Pending{apply:Apply{path:m.path.clone(),old:old.clone(),new:m.entry.clone(),stage:String::new(),backup:String::new()},mutation:Some(m.clone())};
            db.prepare(&p)?;
            self.w.apply(&p.apply)?;
            let entry=db.finish(&p,self.w.inspect(&m.path,None,true)?,&self.w)?;
            self.notice.send_replace(db.seq()?);return Ok(entry.wire())
        }
        #[cfg(windows)]
        if m.entry.kind=="file"&&old.kind=="file"{
            let (u,meta)=self.load_upload(&m.id)?;
            ensure!(serde_json::to_vec(&m)?==serde_json::to_vec(&u.mutation)?,"upload differs from mutation");
            self.require_no_upload_publish_candidate(&m.id)?;
            ensure!(!committed_stage_presence(&self.w,&self.upload_path(&m.id)?)?,"legacy replacement upload retained; no duplicate candidate");
            let intent=match server_replacement_stage::operation_phase(&self.w,&m.id,&m.path)?{
                Some(-1)=>{
                    let stage=server_replacement_stage::BoundStage::open(&self.w,&u,&meta.digest,&old,false)?;
                    ensure!(meta.owner.as_ref()==Some(&stage.owner()?)&&stage.size()?==u.manifest.size,"replacement upload stage binding differs");
                    stage.seal(&self.w,&u.manifest)?
                }
                Some(0)=>server_replacement_stage::prepared_intent(&self.w,&u,&meta.digest,meta.owner.as_ref().context("prepared replacement upload owner absent")?)?,
                _=>anyhow::bail!("Server replacement native candidate not qualified; retain previous data")
            };
            let p=Pending{apply:Apply{path:m.path.clone(),old:old.clone(),new:m.entry.clone(),
                stage:format!("native-replacement-v3-{}",m.id),backup:intent.history_leaf_for_projection().into()},mutation:Some(m.clone())};
            cloudsync_engine::catalog::store(&db.db,std::slice::from_ref(&u.manifest))?;
            db.prepare_server_replacement(&p,&intent)?;
            server_replacement_stage::settle(&self.w,&m.id,&m.path,&intent)?;
            let entry=db.finish_server_replacement(&p,&self.w)?;
            // Only a positively projected exact receipt may release the
            // metadata. The journal owns native identity; never unlink by name.
            db.settle_server_replacement_projection(&self.w,&m)?;
            self.upload_state()?.clear(&m.id,&meta.digest)?;
            self.upload_manifests.lock().unwrap().remove(&m.id);
            self.notice.send_replace(db.seq()?);
            return Ok(entry.wire())
        }
        #[cfg(any(windows,target_os="linux",target_os="macos"))]
        if m.entry.kind=="file"&&!old.exists(){
            let (u,meta)=self.load_upload(&m.id)?;
            ensure!(serde_json::to_vec(&m)?==serde_json::to_vec(&u.mutation)?,"upload differs from mutation");
            self.require_no_upload_publish_candidate(&m.id)?;
            let source=self.upload_path(&m.id)?;
            let stage=ScopedUploadStage::open(&self.w,&source,true,false)?;
            meta.owner.as_ref().context("upload stage binding missing")?.verify(&stage.file)?;
            stage.file.sync_all()?;stage.verify(&self.w)?;drop(stage);
            let p=Pending{apply:Apply{path:m.path.clone(),old:old.clone(),new:m.entry.clone(),
                stage:format!("single-stage-v2-{}",m.id),backup:String::new()},mutation:Some(m.clone())};
            let intent=server_single_stage::prepare_new_create(&self.w,&p,&u.manifest,meta.owner.as_ref())?;
            cloudsync_engine::catalog::store(&db.db,std::slice::from_ref(&u.manifest))?;
            db.prepare_server_create(&p,&intent)?;
            server_single_stage::apply_new_create(&self.w,&p,&intent)?;
            let entry=db.finish(&p,self.w.inspect(&m.path,None,true)?,&self.w)?;
            // The single stage inode was consumed. Never unlink a pathname
            // which a different process may have subsequently recreated.
            if committed_stage_presence(&self.w,&source).is_ok_and(|exists|!exists){
                let _=self.upload_state()?.clear(&m.id,&meta.digest);
            }
            self.upload_manifests.lock().unwrap().remove(&m.id);
            self.notice.send_replace(db.seq()?);
            return Ok(entry.wire())
        }
        #[cfg(windows)]
        ensure!(m.entry.kind!="file","Native Server same-stage publication not qualified; preserve original upload and live data");
        #[cfg(windows)]
        let stage=String::new();
        #[cfg(not(windows))]
        if (m.entry.kind=="file"||(m.entry.kind.is_empty()&&old.kind=="file"))&&std::env::var_os("CLOUDSYNC_SERVER_REQUIRE_SINGLE_STAGE_V2").is_some(){
            #[cfg(any(target_os="linux",target_os="macos"))]
            if old.kind=="file"{
                use cloudsync_base::model::unix_native_retirement::{
                    qualify_unix_in_place_retirement,UnixOverwriteHoldError,UnixOverwriteQualification,UnixTargetIsolation,
                };
                if let UnixOverwriteQualification::Hold(reason)=qualify_unix_in_place_retirement(
                    &self.w,&m.path,&old,UnixTargetIsolation::OrdinarySharedUid)?{
                    return Err(UnixOverwriteHoldError(reason).into());
                }
            }
            anyhow::bail!("Server single-stage publication on this platform not yet qualified; preserve previous version and original upload");
        }
        #[cfg(not(windows))]
        let stage=if m.entry.kind=="file"{
            let (u,meta)=self.load_upload(&m.id)?;
            ensure!(serde_json::to_vec(&m)?==serde_json::to_vec(&u.mutation)?,"upload differs from mutation");
            let path=self.upload_path(&m.id)?;
            let held=ScopedUploadStage::open(&self.w,&path,true,false)?;
            meta.owner.as_ref().context("upload stage binding missing")?.verify(&held.file)?;
            held.file.sync_all()?;
            held.verify(&self.w)?;drop(held);
            verify_manifest(&path,&u.manifest)?;
            cloudsync_engine::catalog::store(&db.db,std::slice::from_ref(&u.manifest))?;
            self.prepare_independent_upload_publish(&u)?
        }else{String::new()};
        let p=Pending{apply:Apply{path:m.path.clone(),old,new:m.entry.clone(),stage:stage.clone(),backup:format!("retired-{}",new_id())},mutation:Some(m.clone())};
        db.prepare(&p)?;
        #[cfg(windows)]
        if p.apply.old.kind=="file"&&p.apply.new.kind.is_empty(){
            self.w.apply_fresh_server_tombstone(&p.apply,&m.id)?;
        }else{self.w.apply(&p.apply)?;}
        #[cfg(not(windows))]
        self.w.apply(&p.apply)?;
        let e=db.finish(&p,self.w.inspect_apply_destination(&p.apply)?,&self.w)?;
        #[cfg(not(windows))]
        if !stage.is_empty(){
            let candidate=self.w.work.join(&stage);
            // A lost cleanup leaves the candidate and original descriptor
            // intact; expiry must not discard the original recovery bytes.
            let candidate_cleared=match committed_stage_presence(&self.w,&candidate){
                Ok(false)=>true,Ok(true)=>fs::remove_file(&candidate).is_ok(),Err(_)=>false,
            };
            let data=self.upload_path(&m.id)?;
            // Data cleanup cannot infer durable ownership from a pathname.
            if candidate_cleared{
                if let Ok(Some(meta))=self.upload_state()?.get(&m.id){
                    let cleared=match committed_stage_presence(&self.w,&data){
                        Ok(false)=>server_upload_state::removal_finished(&self.w,&data,meta.owner.as_ref()),
                        Ok(true)=>meta.owner.as_ref().is_some_and(|owner|
                            server_upload_state::remove_owned_stage(&self.w,&data,owner).is_ok())
                            &&committed_stage_presence(&self.w,&data).is_ok_and(|exists|!exists),
                        Err(_)=>false,
                    };
                    if cleared{let _=self.upload_state()?.clear(&m.id,&meta.digest);}
                }
            }
            self.upload_manifests.lock().unwrap().remove(&m.id);
        }
        self.notice.send_replace(db.seq()?);Ok(e.wire())
    }
}
async fn authorize(State(s):State<Server>,req:Request<Body>,next:Next)->Response{
    let auth=req.headers().get("authorization").and_then(|v|v.to_str().ok()).unwrap_or("");
    let basic=auth.strip_prefix("Basic ").and_then(|v|base64::engine::general_purpose::STANDARD.decode(v).ok()).and_then(|b|String::from_utf8(b).ok());
    let token=auth.strip_prefix("Bearer ").or_else(||basic.as_deref().and_then(|x|x.strip_prefix("cloudsync:"))).unwrap_or("");
    if !bool::from(token.as_bytes().ct_eq(s.token.as_bytes())){
        return (StatusCode::UNAUTHORIZED,[("www-authenticate","Basic realm=\"CloudSync\"")],"Unauthorized").into_response();
    }
    if let Some(header)=req.headers().get("x-cloudsync-history"){
        let Ok(value)=header.to_str()else{return bad("invalid history anchor").into_response();};
        let parts:Vec<_>=value.split(':').collect();
        if parts.len()!=3||!valid_hash(parts[2]){return bad("invalid history anchor").into_response();}
        let Ok(seq)=parts[1].parse::<u64>()else{return bad("invalid history sequence").into_response();};
        let epoch=parts[0].to_owned();let hash=parts[2].to_owned();
        if let Err(error)=blocking(move||{
            s.read_index(|db|{
                ensure!(db.epoch()?==epoch&&db.history_checkpoint(seq)?.as_deref()==Some(hash.as_str()),"remote history changed");
                Ok(())
            })
        }).await{return error.into_response();}
    }
    next.run(req).await
}

/// In `--shared-workspace` mode the sync agent owns the exclusive workspace
/// locks. Keep the companion HTTP server read-only so token holders cannot
/// race the agent's writes or DAV mutations; only read endpoints and the
/// explicitly read-side POST queries are allowed. Stop still uses the
/// filesystem marker handled by `run`.
async fn shared_read_only(State(s):State<Server>,req:Request<Body>,next:Next)->Response{
    if s.shared_workspace{
        let method=req.method().as_str();
        let path=req.uri().path();
        if s.wps_memory.is_some()&&(path.starts_with("/dav")||matches!(path,"/v1/chunk"|"/v1/manifest"|"/v1/history/file")){
            return (StatusCode::SERVICE_UNAVAILABLE,"WPS media-only observation has no local file transfer authority").into_response();
        }
        let read_post=matches!(path,"/v1/tree/branches"|"/v1/tree/leaves"|"/v1/sketch/lookup"|"/v1/index/search");
        let read_dav=path.starts_with("/dav")&&matches!(method,"PROPFIND"|"REPORT");
        if !(matches!(method,"GET"|"HEAD"|"OPTIONS")||read_post||read_dav){
            return (StatusCode::FORBIDDEN,"shared workspace server is read-only").into_response();
        }
        let reader=s.clone();
        if blocking(move||reader.read_index(|db|db.seq())).await.is_err(){
            return (StatusCode::SERVICE_UNAVAILABLE,cloudsync_engine::index::SharedIndexUnavailable.to_string()).into_response();
        }
    }
    next.run(req).await
}
async fn native_preview_item(State(s):State<Server>,Query(q):Query<NativePreviewQuery>)->Api<Json<NativeIndexedPreview>>{
    // Shared media companions are not qualified Native owner observations.
    // The router's existing ordinary authentication and read-only middleware
    // cover this route; no new key, provider URL or original data endpoint.
    blocking(move||{
        ensure!(!s.shared_workspace,"Native preview owner unavailable");
        s.w.verify()?;let db=s.db.lock().unwrap();
        let v=db.native_indexed_preview(&q)?;s.w.verify()?;Ok(v)
    }).await.map(Json)
}
async fn snapshot(State(s):State<Server>)->Api<Json<Snapshot>>{blocking(move||s.read_index(|db|db.snapshot())).await.map(Json)}
async fn snapshot_page(State(s):State<Server>,Query(q):Query<SnapshotQuery>)->Api<Json<SnapshotPage>>{blocking(move||s.read_index(|db|db.snapshot_page(&q.epoch,q.seq,&q.after,q.limit))).await.map(Json)}
async fn changes(State(s):State<Server>,Query(q):Query<ChangesQuery>)->Api<Json<Page>>{blocking(move||s.read_index(|db|db.page(&q.epoch,q.after))).await.map(Json)}
async fn ranges(State(s):State<Server>)->Api<Json<Ranges>>{blocking(move||s.read_index(|db|if s.shared_workspace{db.shared_ranges_readonly()}else{db.ranges()})).await.map(Json)}
async fn bucket(State(s):State<Server>,Query(q):Query<BucketQuery>)->Api<Json<Entries>>{blocking(move||s.read_index(|db|db.bucket(&q.epoch,q.seq,q.bucket))).await.map(Json)}
async fn tree_summary(State(s):State<Server>)->Api<Json<cloudsync_engine::range_tree::TreeSummary>>{
    blocking(move||s.read_index(|db|if s.shared_workspace{cloudsync_engine::range_tree::server_summary_shared_readonly(db)}else{cloudsync_engine::range_tree::server_summary(db)})).await.map(Json)
}
async fn tree_branches(State(s):State<Server>,Json(q):Json<cloudsync_engine::range_tree::BranchRequest>)->Api<Json<BTreeMap<u16,String>>>{
    blocking(move||s.read_index(|db|if s.shared_workspace{cloudsync_engine::range_tree::server_branches_shared_readonly(db,&q)}else{cloudsync_engine::range_tree::server_branches(db,&q)})).await.map(Json)
}
async fn tree_entries(State(s):State<Server>,Json(q):Json<cloudsync_engine::range_tree::LeafRequest>)->Api<Json<Entries>>{
    blocking(move||s.read_index(|db|cloudsync_engine::range_tree::server_entries(db,&q))).await.map(Json)
}
async fn sketch(State(s):State<Server>,Query(q):Query<cloudsync_engine::sketch::SketchQuery>)->Api<Response>{
    let b=blocking(move||{
        ensure!(q.count>0&&q.start.checked_add(q.count).is_some_and(|n|n<=cloudsync_engine::sketch::MAX_CELLS),"invalid sketch range");
        let mut cache=s.sketch.lock().unwrap();
        s.read_index(|db|{
            ensure!(q.epoch==db.epoch()?&&q.seq==db.seq()?,"snapshot changed");
            if !cache.as_ref().is_some_and(|c|c.matches(&q)){*cache=Some(cloudsync_engine::sketch::SketchCache::new(db)?);}
            cache.as_mut().unwrap().get(&q)
        })
    }).await?;
    Ok(([("content-type","application/octet-stream"),("cache-control","no-store")],b).into_response())
}
async fn sketch_lookup(State(s):State<Server>,Json(q):Json<cloudsync_engine::sketch::Lookup>)->Api<Json<Entries>>{
    blocking(move||s.read_index(|db|cloudsync_engine::sketch::lookup(db,q))).await.map(Json)
}
async fn file_manifest(State(s):State<Server>,Query(q):Query<FileQuery>)->Api<Json<Manifest>>{
    blocking(move||{
        let (path,_)=s.read_index(|db|db.resolve_file(&q.path,&q.hash,q.object_id.as_deref()))?;
        s.manifest(&path,&q.hash)
    }).await.map(Json)
}
async fn chunk(State(s):State<Server>,Query(q):Query<ChunkQuery>,headers:HeaderMap)->Api<Response>{
    let compress=headers.get("x-cloudsync-accept-encoding").is_some_and(|v|v=="zstd");
    let (b,compressed)=blocking(move||{
        ensure!(q.len>0&&q.len as usize<=MAX_CHUNK&&valid_hash(&q.chunk_hash),"invalid chunk range");
        let (path,e)=s.read_index(|db|db.resolve_file(&q.path,&q.hash,q.object_id.as_deref()))?;
        ensure!(q.offset.checked_add(q.len as u64).is_some_and(|n|n<=e.size),"version unavailable");
        let physical=s.w.path(&path)?;
        let b=match cloudsync_base::links::read_symlink_strm_for_rel(&s.w.root,&path)?{
            Some((_,text,entry))=>{
                ensure!(entry.same(&e)&&q.offset==0&&q.len as u64==entry.size&&entry.hash==q.chunk_hash,"link changed or invalid chunk");
                text
            }
            None=>read_chunk(&mut File::open(physical)?,&Chunk{offset:q.offset,len:q.len,hash:q.chunk_hash})?,
        };
        if compress&&b.len()>=1024{
            let z=zstd::bulk::compress(&b,1)?;
            if z.len()+64<b.len(){return Ok((z,true));}
        }
        Ok((b,false))
    }).await?;
    Ok(([("content-type","application/octet-stream"),("cache-control","no-store"),("x-cloudsync-encoding",if compressed{"zstd"}else{"identity"})],b).into_response())
}
async fn prepare(State(s):State<Server>,Json(u):Json<Upload>)->Api<Json<Missing>>{
    blocking(move||s.prepare_upload(u)).await.map(Json)
}
async fn put_chunk(State(s):State<Server>,Query(q):Query<PutChunk>,headers:HeaderMap,body:Bytes)->Api<StatusCode>{
    if body.len()>MAX_CHUNK{return Err(bad("chunk too large"));}
    let compressed=headers.get("x-cloudsync-encoding").is_some_and(|v|v=="zstd");
    blocking(move||s.accept_chunk(&q.id,q.index,&body,compressed)).await?;Ok(StatusCode::NO_CONTENT)
}
async fn commit(State(s):State<Server>,Json(m):Json<Mutation>)->Api<Json<Entry>>{
    let guard=s.writes.clone().lock_owned().await;
    if !valid_path(&m.path){return Err(bad("invalid mutation path"));}
    let p=format!("/{}",m.path.split('/').map(url_component).collect::<Vec<_>>().join("/"));
    let p=DavPath::new(&p).map_err(|_|bad("invalid mutation path"))?;
    // A native client has no WebDAV lock token. Honor a WebDAV client's
    // exclusive or shared locks until the DAV client unlocks the resource.
    if s.dav_locks.check(&p,None,true,!m.entry.exists(),vec![]).await.is_err(){
        return Err(ApiError(StatusCode::LOCKED,"resource locked by WebDAV".into()));
    }
    blocking(move||{let _guard=guard;s.commit_mutation(m)}).await.map(Json)
}
async fn move_entry(State(s):State<Server>,Json(m):Json<cloudsync_engine::moves::MoveRequest>)->Api<Json<cloudsync_engine::moves::MoveReceipt>>{
    let guard=s.writes.clone().lock_owned().await;
    cloudsync_engine::moves::validate_paths(&m.source,&m.destination).map_err(bad)?;
    for name in [&m.source,&m.destination]{
        let p=format!("/{}",name.split('/').map(url_component).collect::<Vec<_>>().join("/"));
        let p=DavPath::new(&p).map_err(|_|bad("invalid move path"))?;
        if s.dav_locks.check(&p,None,true,true,vec![]).await.is_err(){return Err(ApiError(StatusCode::LOCKED,"resource locked by WebDAV".into()));}
    }
    blocking(move||{
        let _guard=guard;let mut db=s.db.lock().unwrap();db.recover(&s.w)?;
        let r=cloudsync_engine::moves::execute(&s.w,&mut db,m)?;
        s.notice.send_replace(db.seq()?);Ok(r)
    }).await.map(Json)
}
#[derive(Deserialize)]
struct HistoryQuery{path:Option<String>,before:Option<String>,#[serde(default="history_limit")]limit:usize}
fn history_limit()->usize{100}
#[derive(Deserialize)]
struct HistoryFileQuery{id:String}
#[derive(Deserialize)]
struct RestoreInput{id:String,operation:String,epoch:String,basis:u64,path:Option<String>}
async fn history_list(State(s):State<Server>,Query(q):Query<HistoryQuery>)->Api<Json<Vec<crate::storage::Version>>>{
    blocking(move||s.read_index(|db|crate::storage::list_with_plan(db,q.path.as_deref(),q.before.as_deref(),q.limit,s.history_list_plan))).await.map(Json)
}
async fn storage_usage(State(s):State<Server>)->Api<Json<crate::storage::Usage>>{
    blocking(move||s.read_index(|db|crate::storage::usage(&s.w,db))).await.map(Json)
}
async fn remote_storage_usage(State(s):State<Server>)->Api<Json<cloudsync_engine::usage_report::UsageReport>>{
    blocking(move||{
        s.w.verify()?;
        let workspace_bytes={
            let db=s.db.lock().unwrap();
            crate::storage::live(&db).ok()
        };
        Ok(cloudsync_engine::usage_report::report_server_volume(&s.w.root,workspace_bytes))
    }).await.map(Json)
}
async fn history_file(State(s):State<Server>,Query(q):Query<HistoryFileQuery>)->Api<Response>{
    let (file,size)=blocking(move||{
        s.read_index(|db|{
            let v=crate::storage::version(db,&q.id)?;
            Ok((crate::storage::download_file(&s.w,&v)?,v.entry.size))
        })
    }).await?;
    let stream=cloudsync_transfer_io::file::Source::file(file,0).map_err(internal)?.stream(size,|_,_|Ok(()));
    Ok(([("content-type","application/octet-stream".to_string()),("content-length",size.to_string()),("cache-control","no-store".into()),("content-disposition","attachment".into())],Body::from_stream(stream)).into_response())
}
async fn history_restore(State(s):State<Server>,Json(input):Json<RestoreInput>)->Api<Json<Entry>>{
    let q=RestoreQuery{id:input.id,operation:input.operation,epoch:input.epoch,basis:input.basis,path:input.path};
    let guard=s.writes.clone().lock_owned().await;
    let original=q.clone();let v=s.clone();
    // The exact persisted request can recover the resolved path without
    // opening its retired source. Apply the same path and WebDAV lock checks.
    let name=blocking(move||v.restore_target(&original)).await?;
    if !valid_path(&name){return Err(bad("invalid restore path"));}
    let path=format!("/{}",name.split('/').map(url_component).collect::<Vec<_>>().join("/"));
    let path=DavPath::new(&path).map_err(|_|bad("invalid restore path"))?;
    if s.dav_locks.check(&path,None,true,false,vec![]).await.is_err(){return Err(ApiError(StatusCode::LOCKED,"resource locked by WebDAV".into()));}
    blocking(move||{let _guard=guard;s.restore_version(q,name)}).await.map(Json)
}
async fn events(State(s):State<Server>)->impl IntoResponse{
    let stream=WatchStream::new(s.notice.subscribe()).map(|seq|Ok::<_,std::convert::Infallible>(Event::default().event("change").id(seq.to_string()).data(seq.to_string())));
    ([("x-accel-buffering","no"),("cache-control","no-cache")],Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)).text("keepalive")))
}
async fn ws(State(s):State<Server>,upgrade:WebSocketUpgrade)->Response{
    upgrade.on_upgrade(move|mut socket|async move{
        let mut rx=s.notice.subscribe();let mut tick=tokio::time::interval(Duration::from_secs(15));
        loop{
            let seq=*rx.borrow_and_update();if socket.send(Message::Text(seq.to_string().into())).await.is_err(){break}
            tokio::select!{
                r=rx.changed()=>{if r.is_err(){break;}},
                _=tick.tick()=>{if socket.send(Message::Ping(Bytes::new())).await.is_err(){break;}},
                msg=socket.recv()=>{if !matches!(msg,Some(Ok(ref m)) if !matches!(m,Message::Close(_))){break;}}
            }
        }
    })
}
fn dav_path(s:&Server,p:&str)->Result<String>{
    let p=percent_encoding::percent_decode_str(p).decode_utf8()?;
    let name=if p=="/dav"||p=="/dav/"{""}else{p.strip_prefix("/dav/").ok_or_else(||anyhow::anyhow!("invalid WebDAV path"))?.trim_end_matches('/')};
    if name.is_empty(){s.w.verify()?;}else{s.w.path(name)?;}
    Ok(name.to_string())
}

/// Explicit CS-only DAV extension. Never translate it into recursive DELETE;
/// the operating system's single empty-directory removal is the final guard.
async fn dav_remove_empty_collection(s:Server,name:String)->Response{
    if name.is_empty(){return (StatusCode::FORBIDDEN,"workspace root cannot be removed").into_response();}
    if s.shared_workspace{return (StatusCode::FORBIDDEN,"shared workspace is read-only").into_response();}
    let lock_path=format!("/{}",name.split('/').map(url_component).collect::<Vec<_>>().join("/"));
    let lock_path=match DavPath::new(&lock_path){Ok(p)=>p,Err(_)=>return bad("invalid collection path").into_response()};
    let guard=s.writes.clone().lock_owned().await;
    if s.dav_locks.check(&lock_path,None,true,true,vec![]).await.is_err(){
        return (StatusCode::LOCKED,"resource locked by WebDAV").into_response();
    }
    let work=s.clone();
    let result=blocking(move||{
        let _guard=guard;
        let dest=work.w.path(&name)?;
        // Refuse any symlink/reparse component, including Windows junctions.
        let mut candidate=work.w.root.clone();
        for component in name.split('/') {
            candidate.push(component);
            match fs::symlink_metadata(&candidate){
                Ok(m)=>{
                    ensure!(m.is_dir()&&!m.file_type().is_symlink(),"collection must be an ordinary directory");
                    #[cfg(windows)] { use std::os::windows::fs::MetadataExt; ensure!(m.file_attributes()&0x400==0,"reparse collection path"); }
                }
                Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(StatusCode::NO_CONTENT),
                Err(e)=>return Err(e.into()),
            }
        }
        ensure!(dest.canonicalize()?.starts_with(work.w.root.canonicalize()?),"collection outside workspace");
        // Do not list-and-delete recursively: a file inserted even at this
        // exact point makes remove_dir fail; both old and new data stay intact.
        match fs::remove_dir(&dest){
            Ok(())=>{
                work.refresh_scan(cloudsync_base::observer::Scan::Paths(BTreeMap::from([(name,true)])),true)?;
                Ok(StatusCode::NO_CONTENT)
            },
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(StatusCode::NO_CONTENT),
            Err(e) if e.kind()==std::io::ErrorKind::DirectoryNotEmpty=>Ok(StatusCode::CONFLICT),
            Err(e)=>Err(e.into()),
        }
    }).await;
    match result{
        Ok(code)=>{let mut response=code.into_response();response.headers_mut().insert("x-cloudsync-empty-collection",axum::http::HeaderValue::from_static("1"));response}
        Err(e)=>e.into_response(),
    }
}
async fn dav(State(s):State<Server>,req:Request<Body>)->Response{
    let name=match dav_path(&s,req.uri().path()){Ok(p)=>p,Err(e)=>return bad(e).into_response()};
    let method=req.method().as_str();
    if method=="CLOUDSYNC-REMOVE-EMPTY-COLLECTION"{
        if req.headers().contains_key("destination"){return bad("unexpected destination").into_response();}
        return dav_remove_empty_collection(s,name).await;
    }
    let advertise=method=="OPTIONS"&&!s.shared_workspace;
    let writable=!matches!(method,"GET"|"HEAD"|"OPTIONS"|"PROPFIND");
    if name.is_empty()&&writable&&!matches!(method,"LOCK"|"UNLOCK"){return (StatusCode::FORBIDDEN,"workspace root cannot be replaced or removed").into_response();}
    let mut paths=BTreeMap::new();
    let source=name.clone();let mut target=None;
    if !name.is_empty(){paths.insert(name,true);}
    if let Some(dest)=req.headers().get("destination"){
        let p=dest.to_str().ok().and_then(|p|p.parse::<axum::http::Uri>().ok()).and_then(|u|dav_path(&s,u.path()).ok());
        match p{Some(p) if !p.is_empty()=>{target=Some(p.clone());paths.insert(p,true);},_=>return bad("invalid WebDAV destination").into_response()}
    }
    // Keep mutation serialization until the DAV operation and observation
    // have completed, even when the HTTP caller disconnects.
    let guard=s.writes.clone().lock_owned().await;
    let task=tokio::spawn(async move{
        let quota=writable&&s.storage.workspace_bytes!=0;
        // Refresh quota-enabled writes before checking names, but keep name
        // conflicts out of the quota error (507) path.
        if quota{
            let v=s.clone();
            if let Err(e)=blocking(move||v.refresh(false)).await{return (StatusCode::INSUFFICIENT_STORAGE,e.1).into_response();}
        }
        let create=match req.method().as_str(){
            "MKCOL"|"LOCK"=>Some(source.clone()), // LOCK can create a missing resource.
            "PUT" if quota=>Some(source.clone()), // Otherwise checked in PUT preflight.
            "COPY"|"MOVE"=>target.clone(),
            _=>None,
        };
        if let Some(path)=create{
            let v=s.clone();
            if let Err(e)=blocking(move||{
                let db=v.db.lock().unwrap();
                if !db.entry(&path)?.exists(){ensure!(!db.has_case_collision(&path)?,"case collision in WebDAV destination");}
                Ok(())
            }).await{return e.into_response();}
        }
        if req.method()==axum::http::Method::PUT{
            return dav_put_stage::handle_dav_put(s,source,req,guard).await;
        }
        if quota{
            let v=s.clone();let method=req.method().as_str().to_string();
            let dest=req.headers().get("destination").and_then(|v|v.to_str().ok()).and_then(|v|v.parse::<axum::http::Uri>().ok()).and_then(|u|dav_path(&s,u.path()).ok());
            let len=req.headers().get("content-length").and_then(|v|v.to_str().ok()).and_then(|v|v.parse::<u64>().ok());
            let source_name=dav_path(&s,req.uri().path()).ok();
            let checked=blocking(move||{
                let db=v.db.lock().unwrap();
                match method.as_str(){
                    "PUT"=>{
                        let name=source_name.context("invalid PUT path")?;
                        let n=len.context("Content-Length required when storage quota is enabled")?;
                        crate::storage::check_live(&db,&v.storage,db.entry(&name)?.size,n)?;
                    }
                    "COPY"=>{
                        let source=source_name.context("invalid COPY source")?;
                        let dest=dest.context("invalid COPY destination")?;
                        let added=db.subtree_entries(&source)?.values().map(|e|e.size).sum::<u64>();
                        let removed=db.subtree_entries(&dest)?.values().map(|e|e.size).sum::<u64>();
                        crate::storage::check_live(&db,&v.storage,removed,added)?;
                    }
                    "DELETE"|"MOVE"|"MKCOL"|"LOCK"|"UNLOCK"|"PROPPATCH"=>{},
                    _=>anyhow::bail!("method unavailable with workspace storage quota"),
                }
                Ok(())
            }).await;
            if let Err(e)=checked{return (StatusCode::INSUFFICIENT_STORAGE,e.1).into_response();}
        }
        let capture=match req.method().as_str(){
            "PUT"|"DELETE"|"PATCH"=>Some(source),
            "COPY"|"MOVE"=>target,
            _=>None,
        };
        if let Some(path)=capture{
            let v=s.clone();
            if let Err(e)=blocking(move||{
                crate::storage::capture_tree(&v.w,&v.db.lock().unwrap(),&path)
            }).await{return e.into_response();}
        }
        let mut res=s.dav.handle(req).await.map(Body::new);
        if advertise{res.headers_mut().insert("x-cloudsync-empty-collection",axum::http::HeaderValue::from_static("1"));}
        if writable{
            let v=s.clone();
            if let Err(e)=blocking(move||{let _guard=guard;v.refresh_scan(cloudsync_base::observer::Scan::Paths(paths),true)}).await{eprintln!("WebDAV observation: {}",e.1);}
        }
        res
    });
    match task.await{Ok(r)=>r,Err(e)=>internal(e).into_response()}
}

#[path="server_dav_put_stage.rs"]
mod dav_put_stage;

#[path="web_portal.rs"]
mod web_portal;
use web_portal::{portal,component as url_component};

#[cfg(test)]
mod startup_tests{
    use super::*;
    #[test]
    fn initial_index_and_subsequent_notifications(){
        let t=tempfile::tempdir().unwrap();
        let root=t.path().join("root");let state=t.path().join("state");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("before.txt"),b"before").unwrap();
        let server=Server::open(&root,&state,"startup-test-token".into()).unwrap();
        assert!(server.db.lock().unwrap().entry("before.txt").unwrap().exists());
        let (observer,mut events)=server.startup_observer.lock().unwrap().take().expect("filesystem watcher available");
        let _=observer.take(false);
        fs::write(root.join("after.txt"),b"after").unwrap();
        let until=std::time::Instant::now()+Duration::from_secs(10);
        loop{
            while events.try_recv().is_ok(){}
            let scan=observer.take(false);
            if !matches!(scan,cloudsync_base::observer::Scan::Unchanged){
                server.refresh_scan(scan,false).unwrap();
                if server.db.lock().unwrap().entry("after.txt").unwrap().exists(){break}
            }
            assert!(std::time::Instant::now()<until,"startup filesystem notification not observed");
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

#[cfg(test)]
#[test]
fn ordinary_index_pragmas_and_reopen_preserve_committed_receipt_history(){
    #[cfg(windows)]
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    let t=tempfile::tempdir().unwrap();
    let root=t.path().join("files");
    let state=t.path().join("state");
    fs::create_dir(&root).unwrap();
    let old=b"ordinary prior index fixture";
    let new=b"ordinary current index fixture";
    let neighbor=b"ordinary unchanged neighbor";
    #[cfg(windows)]
    cloudsync_base::managed_local_security::fixture_create_owned_server_import(&t,old).unwrap();
    #[cfg(not(windows))]
    fs::write(root.join("item.bin"),old).unwrap();
    fs::write(root.join("neighbor.bin"),neighbor).unwrap();
    let owner=Server::open(&root,&state,"isolated-index-fixture".into()).unwrap();
    let verify_pragmas=|db:&Index|{
        let journal:String=db.db.query_row("PRAGMA journal_mode",[],|r|r.get(0)).unwrap();
        let synch:i64=db.db.query_row("PRAGMA synchronous",[],|r|r.get(0)).unwrap();
        let temp:i64=db.db.query_row("PRAGMA temp_store",[],|r|r.get(0)).unwrap();
        let fk:i64=db.db.query_row("PRAGMA foreign_keys",[],|r|r.get(0)).unwrap();
        assert_eq!(journal,"wal");assert_eq!(synch,2);assert_eq!(temp,1);
        // Characterize the actual connection; the current schema is not a
        // declared FK-based consistency model. Do not enable/change settings.
        assert!(matches!(fk,0|1));
        let mut s=db.db.prepare("PRAGMA quick_check").unwrap();
        let rows=s.query_map([],|r|r.get::<_,String>(0)).unwrap()
            .collect::<rusqlite::Result<Vec<_>>>().unwrap();
        assert_eq!(rows,vec!["ok".to_owned()]);
        fk
    };
    let (epoch,base,seq0,foreign_keys)={
        let db=owner.db.lock().unwrap();
        let e=db.entry("item.bin").unwrap();
        assert_eq!(e.hash,digest(old));assert!(db.pending().unwrap().is_none());
        (db.epoch().unwrap(),e,db.seq().unwrap(),verify_pragmas(&db))
    };
    let m=manifest(&new[..]).unwrap();
    let change=Mutation{id:digest(b"fixture durable index change"),path:"item.bin".into(),
        epoch:epoch.clone(),basis:base.revision,entry:m.entry()};
    let missing=owner.prepare_upload(Upload{mutation:change.clone(),manifest:m.clone()}).unwrap();
    assert!(missing.committed.is_none());
    for i in missing.missing{
        let c=&m.chunks[i];
        owner.accept_chunk(&change.id,i,&new[c.offset as usize..c.offset as usize+c.len as usize],false).unwrap();
    }
    let committed=owner.commit_mutation(change.clone()).unwrap();
    let (history,seq1)={
        let db=owner.db.lock().unwrap();
        assert_eq!(db.epoch().unwrap(),epoch);
        assert_eq!(db.seq().unwrap(),seq0+1);
        assert!(db.entry("item.bin").unwrap().same(&committed));
        assert_eq!(db.receipt(&change).unwrap(),Some(committed.clone()));
        assert!(db.pending().unwrap().is_none());
        let h=crate::storage::list(&db,Some("item.bin"),None,16).unwrap();
        assert_eq!(h.len(),1);assert_eq!(h[0].entry.hash,digest(old));
        assert_eq!(verify_pragmas(&db),foreign_keys);
        (h[0].id.clone(),db.seq().unwrap())
    };
    assert_eq!(fs::read(root.join("item.bin")).unwrap(),new);
    assert_eq!(fs::read(root.join("neighbor.bin")).unwrap(),neighbor);
    assert_eq!(fs::read(owner.w.work.join(format!("retired-{history}"))).unwrap(),old);
    drop(owner);
    let owner=Server::open(&root,&state,"isolated-index-fixture".into()).unwrap();
    {
        let db=owner.db.lock().unwrap();
        assert_eq!(verify_pragmas(&db),foreign_keys);
        assert_eq!(db.epoch().unwrap(),epoch);assert_eq!(db.seq().unwrap(),seq1);
        assert!(db.entry("item.bin").unwrap().same(&committed));
        assert_eq!(db.receipt(&change).unwrap(),Some(committed.clone()));
        assert!(db.pending().unwrap().is_none());
        let h=crate::storage::list(&db,Some("item.bin"),None,16).unwrap();
        assert_eq!(h.len(),1);assert_eq!(h[0].id,history);assert_eq!(h[0].entry.hash,digest(old));
    }
    assert_eq!(fs::read(root.join("item.bin")).unwrap(),new);
    assert_eq!(fs::read(root.join("neighbor.bin")).unwrap(),neighbor);
    assert_eq!(fs::read(owner.w.work.join(format!("retired-{history}"))).unwrap(),old);
    // Normal close/reopen only. This does not test power loss, fs/SQL
    // atomicity or a real storage failure.
}

#[cfg(test)]
#[test]
fn upload_description_private_write_failure_preserves_owned_resume_and_existing_final(){
    use std::io::{Error,ErrorKind,Write};
    #[cfg(windows)]
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    let t=tempfile::tempdir().unwrap();
    let root=t.path().join("files");let state=t.path().join("state");
    fs::create_dir(&root).unwrap();
    let old=b"ordinary old descriptor fixture";let new=b"ordinary new descriptor fixture";
    #[cfg(windows)]
    cloudsync_base::managed_local_security::fixture_create_owned_server_import(&t,old).unwrap();
    #[cfg(not(windows))]
    fs::write(root.join("item.bin"),old).unwrap();
    let owner=Server::open(&root,&state,"isolated-upload-description-fixture".into()).unwrap();
    let manifest=manifest(&new[..]).unwrap();
    let change={let db=owner.db.lock().unwrap();
        Mutation{id:digest(b"ordinary descriptor fixture"),path:"item.bin".into(),
            epoch:db.epoch().unwrap(),basis:db.entry("item.bin").unwrap().revision,entry:manifest.entry()}};
    let u=Upload{mutation:change.clone(),manifest:manifest.clone()};
    let info=owner.upload_info(&change.id).unwrap();
    let seq=owner.db.lock().unwrap().seq().unwrap();
    let private_temp_count=||fs::read_dir(&owner.w.work).unwrap().filter(|entry|
        entry.as_ref().unwrap().file_name().to_string_lossy().starts_with("meta-")).count();
    let prior=private_temp_count();
    let error=publish_upload_description(&owner.w.work,&info,|f|{
        f.write_all(b"ordinary partial metadata fixture")?;
        Err(Error::new(ErrorKind::Interrupted,"synthetic metadata write failure").into())
    }).unwrap_err();
    assert_eq!(error.downcast_ref::<Error>().unwrap().kind(),ErrorKind::Interrupted);
    assert!(!info.exists());
    assert_eq!(private_temp_count(),prior);
    assert_eq!(fs::read(root.join("item.bin")).unwrap(),old);
    assert!(!owner.upload_path(&change.id).unwrap().exists());
    {let db=owner.db.lock().unwrap();assert_eq!(db.seq().unwrap(),seq);
        assert!(db.pending().unwrap().is_none());assert!(db.receipt(&change).unwrap().is_none());}
    let first=owner.prepare_upload(u.clone()).unwrap();
    assert!(first.committed.is_none());
    let saved=info.read().unwrap();assert_eq!(saved,serde_json::to_vec(&u).unwrap());
    // Even direct helper use cannot overwrite this actual existing descriptor.
    assert!(publish_upload_description(&owner.w.work,&info,|f|{
        f.write_all(b"ordinary different fixture")?;Ok(())
    }).is_err());
    assert_eq!(info.read().unwrap(),saved);assert_eq!(private_temp_count(),prior);
    let again=owner.prepare_upload(u.clone()).unwrap();
    assert!(again.committed.is_none());assert_eq!(again.missing,first.missing);
    assert_eq!(info.read().unwrap(),saved);
    for i in again.missing{
        let c=&manifest.chunks[i];owner.accept_chunk(&change.id,i,&new[c.offset as usize..c.offset as usize+c.len as usize],false).unwrap();
    }
    let committed=owner.commit_mutation(change.clone()).unwrap();
    assert_eq!(fs::read(root.join("item.bin")).unwrap(),new);
    assert_eq!(private_temp_count(),prior);
    let db=owner.db.lock().unwrap();assert!(db.pending().unwrap().is_none());
    assert_eq!(db.receipt(&change).unwrap(),Some(committed));assert_eq!(db.seq().unwrap(),seq+1);
}

#[cfg(test)]
#[test]
fn independent_upload_publish_fault_windows_retain_original_and_refuse_replay(){
    for mode in [0u8,1,2]{
        let quota_only=mode==0;
        let t=tempfile::tempdir().unwrap();let root=t.path().join("root");let state=t.path().join("state");
        fs::create_dir(&root).unwrap();
        #[cfg(windows)]
        cloudsync_base::managed_local_security::fixture_create_owned_server_publish_import(&t,b"before").unwrap();
        #[cfg(not(windows))]
        fs::write(root.join("item.bin"),b"before").unwrap();
        fs::write(root.join("neighbor.bin"),b"neighbor").unwrap();
        let desired=b"wanted";let manifest=manifest(&desired[..]).unwrap();
        let policy=crate::storage::Policy{staging_bytes:if quota_only{desired.len() as u64}else{0},..Default::default()};
        let server=Server::open_with_policy(&root,&state,"owned-publish-fixture".into(),policy).unwrap();
        let (old,seq,epoch)={let db=server.db.lock().unwrap();(db.entry("item.bin").unwrap(),db.seq().unwrap(),db.epoch().unwrap())};
        let m=Mutation{id:digest(b"independent ordinary upload fault"),path:"item.bin".into(),epoch,basis:old.revision,entry:manifest.entry()};
        let u=Upload{mutation:m.clone(),manifest};
        let old_live_id=file_key(&root.join("item.bin"),&fs::metadata(root.join("item.bin")).unwrap());assert!(!old_live_id.is_empty());
        let original=server.upload_path(&m.id).unwrap();let candidate=server.upload_publish_path(&m.id).unwrap();
        let description=server.upload_info(&m.id).unwrap();
        if mode==2{
            let missing=server.prepare_upload(u.clone()).unwrap();
            for i in missing.missing{let c=&u.manifest.chunks[i];server.accept_chunk(&m.id,i,&desired[c.offset as usize..c.offset as usize+c.len as usize],false).unwrap();}
            let committed=server.commit_mutation(m.clone()).unwrap();
            let db=server.db.lock().unwrap();assert_eq!(db.receipt(&m).unwrap(),Some(committed));
            assert!(db.pending().unwrap().is_none());assert_eq!(db.seq().unwrap(),seq+1);
            assert_eq!(fs::read(root.join("item.bin")).unwrap(),desired);
            assert_ne!(file_key(&root.join("item.bin"),&fs::metadata(root.join("item.bin")).unwrap()),old_live_id);
            assert_eq!(fs::read(root.join("neighbor.bin")).unwrap(),b"neighbor");
            assert!(!original.exists()&&!candidate.exists()&&!description.exists());
            let history=crate::storage::list(&db,Some("item.bin"),None,16).unwrap();
            assert_eq!(history.len(),1);assert_eq!(history[0].entry.hash,old.hash);
            continue
        }
        #[cfg(windows)]
        server.seed_legacy_work_upload(&u,desired).unwrap();
        #[cfg(not(windows))]
        {
            let missing=server.prepare_upload(u.clone()).unwrap();
            for i in missing.missing{let c=&u.manifest.chunks[i];server.accept_chunk(&m.id,i,&desired[c.offset as usize..c.offset as usize+c.len as usize],false).unwrap();}
        }
        let info=description.read().unwrap();
        let original_id=file_key(&original,&fs::metadata(&original).unwrap());assert!(!original_id.is_empty());
        if quota_only{
            #[cfg(windows)]
            assert!(server.prepare_independent_upload_publish(&u).is_err());
            #[cfg(not(windows))]
            assert!(server.commit_mutation(m.clone()).is_err());
            assert!(!candidate.exists());assert_eq!(fs::read(&original).unwrap(),desired);
            assert_eq!(fs::read(root.join("item.bin")).unwrap(),b"before");
            let db=server.db.lock().unwrap();assert_eq!(db.seq().unwrap(),seq);assert!(db.pending().unwrap().is_none());assert!(db.receipt(&m).unwrap().is_none());
            continue
        }
        let pending={
            let _upload=server.upload_lock(&m.id).unwrap().write().unwrap();
            let db=server.db.lock().unwrap();
            let stage=server.prepare_independent_upload_publish(&u).unwrap();
            // Fault window 1: before journal or live mutation: independent
            // candidate stays, a repeated attempt must not overwrite/adopt it.
            assert!(server.prepare_independent_upload_publish(&u).is_err());
            assert_eq!(fs::read(&original).unwrap(),desired);assert_eq!(fs::read(&candidate).unwrap(),desired);
            assert_ne!(file_key(&candidate,&fs::metadata(&candidate).unwrap()),original_id);
            assert_eq!(fs::read(root.join("item.bin")).unwrap(),b"before");assert!(db.pending().unwrap().is_none());
            let p=Pending{apply:Apply{path:m.path.clone(),old:old.clone(),new:m.entry.clone(),stage,backup:format!("retired-{}",new_id())},mutation:Some(m.clone())};
            db.prepare(&p).unwrap();server.w.apply(&p.apply).unwrap();p
        };
        // Fault window 2: a real competing live edit before acknowledgement.
        fs::write(root.join("item.bin"),b"edited").unwrap();
        assert_eq!(fs::read(&candidate).unwrap(),b"edited");assert_eq!(fs::read(&original).unwrap(),desired);
        assert_eq!(file_key(&original,&fs::metadata(&original).unwrap()),original_id);
        {
            let mut db=server.db.lock().unwrap();let observed=server.w.inspect("item.bin",None,true).unwrap();
            assert!(db.finish(&pending,observed,&server.w).is_err());assert!(db.receipt(&m).unwrap().is_none());
            db.recover(&server.w).unwrap();assert!(db.pending().unwrap().is_none());assert!(db.receipt(&m).unwrap().is_none());
        }
        assert!(server.prepare_upload(u.clone()).is_err());assert!(server.accept_chunk(&m.id,0,desired,false).is_err());
        server.cleanup_expired_upload(&m.id,0).unwrap();
        assert_eq!(fs::read(&original).unwrap(),desired);assert_eq!(description.read().unwrap(),info);
        assert_eq!(fs::read(&candidate).unwrap(),b"edited");assert_eq!(fs::read(root.join("neighbor.bin")).unwrap(),b"neighbor");
        assert_eq!(file_key(&original,&fs::metadata(&original).unwrap()),original_id);
    }
}
#[cfg(test)]
#[test]
fn committed_upload_cleanup_keeps_description_until_data_is_cleared(){
    use std::{cell::RefCell,io::{Error,ErrorKind,Result}};
    fn decision(present:Result<bool>,data:Result<()>,info:Result<()>)->(bool,Vec<&'static str>){
        let order=RefCell::new(Vec::new());
        let ok=committed_upload_cleanup(present,||{order.borrow_mut().push("data");data},
            ||{order.borrow_mut().push("info");info});
        (ok,order.into_inner())
    }
    assert_eq!(decision(Ok(false),Err(Error::from(ErrorKind::Other)),Ok(())),(true,vec!["info"]));
    assert_eq!(decision(Ok(true),Ok(()),Ok(())),(true,vec!["data","info"]));
    for kind in [ErrorKind::PermissionDenied,ErrorKind::Interrupted,ErrorKind::Other,ErrorKind::NotFound]{
        assert_eq!(decision(Err(Error::from(kind)),Ok(()),Ok(())),(false,vec![]));
        assert_eq!(decision(Ok(true),Err(Error::from(kind)),Ok(())),(false,vec!["data"]));
    }
    assert_eq!(decision(Ok(true),Ok(()),Err(Error::from(ErrorKind::PermissionDenied))),(false,vec!["data","info"]));
    // The above is a synthetic result-order contract, not an OS failure.
    // Verify ordinary actual commit and receipt replay in a fresh own root.
    #[cfg(windows)]
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    let t=tempfile::tempdir().unwrap();
    let root=t.path().join("files");let state=t.path().join("state");
    fs::create_dir(&root).unwrap();
    let old=b"ordinary committed old";let new=b"ordinary committed new fixture";
    #[cfg(windows)]
    cloudsync_base::managed_local_security::fixture_create_owned_server_import(&t,old).unwrap();
    #[cfg(not(windows))]
    fs::write(root.join("item.bin"),old).unwrap();
    let owner=Server::open(&root,&state,"isolated-committed-cleanup-fixture".into()).unwrap();
    let manifest=manifest(&new[..]).unwrap();
    let change={let db=owner.db.lock().unwrap();Mutation{id:digest(b"ordinary committed cleanup"),
        path:"item.bin".into(),epoch:db.epoch().unwrap(),basis:db.entry("item.bin").unwrap().revision,entry:manifest.entry()}};
    let seq0=owner.db.lock().unwrap().seq().unwrap();
    let missing=owner.prepare_upload(Upload{mutation:change.clone(),manifest:manifest.clone()}).unwrap();
    assert!(missing.committed.is_none());
    for i in missing.missing{let c=&manifest.chunks[i];owner.accept_chunk(&change.id,i,&new[c.offset as usize..c.offset as usize+c.len as usize],false).unwrap();}
    let result=owner.commit_mutation(change.clone()).unwrap();
    let data=owner.upload_path(&change.id).unwrap();let info=owner.upload_info(&change.id).unwrap();
    assert!(matches!(fs::symlink_metadata(&data),Err(e) if e.kind()==ErrorKind::NotFound));
    assert!(!info.exists());
    assert_eq!(owner.commit_mutation(change.clone()).unwrap(),result);
    assert_eq!(fs::read(root.join("item.bin")).unwrap(),new);
    let db=owner.db.lock().unwrap();assert_eq!(db.seq().unwrap(),seq0+1);assert!(db.pending().unwrap().is_none());
    assert_eq!(db.receipt(&change).unwrap(),Some(result));
    let h=crate::storage::list(&db,Some("item.bin"),None,16).unwrap();assert_eq!(h.len(),1);
    assert_eq!(fs::read(owner.w.work.join(format!("retired-{}",h[0].id))).unwrap(),old);
}

fn ensure_upload_stage_writable(current_epoch:&str,upload_epoch:&str,pending:bool,committed:bool)->Result<()>{
    ensure!(!pending,"upload is being committed");
    ensure!(current_epoch==upload_epoch,"remote history changed");
    ensure!(!committed,"upload already committed");
    Ok(())
}

#[cfg(test)]
#[test]
fn upload_stage_write_admission_requires_current_uncommitted_state(){
    for current in [false,true]{
        for pending in [false,true]{
            for committed in [false,true]{
                let epoch=if current{"epoch-current"}else{"epoch-retired"};
                let admitted=ensure_upload_stage_writable("epoch-current",epoch,pending,committed);
                assert_eq!(admitted.is_ok(),current&&!pending&&!committed);
            }
        }
    }
}

#[cfg(test)]
mod native_restore_bounded_stage_tests{
    use super::*;
    use std::io::{self,Read};
    struct Chunked<'a>{body:&'a [u8],offset:usize,chunk:usize}
    impl Read for Chunked<'_>{
        fn read(&mut self,out:&mut [u8])->io::Result<usize>{
            let n=out.len().min(self.chunk).min(self.body.len()-self.offset);
            out[..n].copy_from_slice(&self.body[self.offset..self.offset+n]);self.offset+=n;Ok(n)
        }
    }
    fn expected(body:&[u8])->Entry{Entry{kind:"file".into(),hash:digest(body),size:body.len() as u64,..Default::default()}}
    #[test]
    fn native_restore_stage_caps_growth_and_rejects_changed_content()->Result<()>{
        let wanted=b"abc";let e=expected(wanted);let mut out=Vec::new();
        let mut oversized=Chunked{body:b"abcdefghi",offset:0,chunk:2};
        assert!(copy_restore_stage(&mut oversized,&mut out,&e).is_err());
        assert!(out.len()<=wanted.len());assert_eq!(out.as_slice(),b"ab");
        for body in [b"ab".as_slice(),b"abd".as_slice()]{
            let mut input=io::Cursor::new(body);let mut staged=Vec::new();
            assert!(copy_restore_stage(&mut input,&mut staged,&e).is_err());
            assert!(staged.len()<=wanted.len());
        }
        let mut input=io::Cursor::new(wanted);let mut staged=Vec::new();
        copy_restore_stage(&mut input,&mut staged,&e)?;assert_eq!(staged.as_slice(),wanted);
        let mut empty=io::Cursor::new(b"".as_slice());let mut staged=Vec::new();
        copy_restore_stage(&mut empty,&mut staged,&expected(b""))?;assert!(staged.is_empty());
        Ok(())
    }
}
// Test-only qualification: an in-process, known pre-journal failure may
// dispose of the exact object it just created only when DELETE access and
// a no-share handle were already obtained. This is not wired into ordinary
// restore: do not add DELETE as a requirement for existing successful saves,
// and never infer authority over an unknown crash orphan from its filename.
#[cfg(all(test,windows))]
mod restore_stage_owned_cleanup_candidate_tests {
    use super::*;
    use cloudsync_base::managed_local_security as security;
    use std::io::{self,Cursor};
    #[derive(Debug,PartialEq,Eq)]
    enum Qualification { Prepared,FailedCleared,FailedRetained }
    fn qualified_prejournal_attempt(w:&Workspace,leaf:&str,body:&[u8],expected:&Entry,
        allow_disposition:bool,fail_before_journal:impl FnOnce()->io::Result<()>)->Result<Qualification>{
        w.verify()?;
        ensure!(leaf.strip_prefix("restore-").is_some_and(|id|id.len()==32&&id.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())),"invalid synthetic stage leaf");
        let path=w.work.join(leaf);
        let _parent=cloudsync_base::model::ordinary_directory_lease(&w.work)?;
        let mut stage=security::open_move_locked(&path,true)?; // CREATE_NEW; no share, exact owned DELETE access
        let identity=security::locked_id(&stage)?;
        let prepared=(||->Result<()>{
            copy_restore_stage(&mut Cursor::new(body),&mut stage,expected)?;
            stage.sync_all()?;
            fail_before_journal()?;
            ensure!(security::locked_id(&stage)?==identity,"synthetic stage identity changed");
            w.verify()?;Ok(())
        })();
        if prepared.is_ok(){return Ok(Qualification::Prepared)}
        // This branch deliberately never invokes path-based remove_file.
        // Unknown ownership or unavailable disposition must retain evidence.
        let qualified=allow_disposition&&w.verify().is_ok()&&security::locked_id(&stage).is_ok_and(|id|id==identity);
        if qualified&&security::delete_locked(&stage).is_ok(){
            drop(stage);
            if matches!(fs::symlink_metadata(&path),Err(e) if e.kind()==io::ErrorKind::NotFound){return Ok(Qualification::FailedCleared)}
        }
        Ok(Qualification::FailedRetained)
    }
    #[test]
    fn restore_prejournal_owned_failure_cleanup_preserves_unqualified_stages_and_quota()->Result<()>{
        let t=tempfile::tempdir()?;let root=t.path().join("root");let state=t.path().join("state");
        fs::create_dir(&root)?;let w=Workspace::open(&root,&state)?;
        let expected=manifest(&b"abc"[..])?.entry();
        let neighbor=root.join("neighbor");fs::write(&neighbor,b"keep")?;
        let orphan=format!("restore-{}","1".repeat(32));fs::write(w.work.join(&orphan),b"old")?;
        assert_eq!(crate::storage::staging(&w)?,3);
        for (i,body) in [b"ab".as_slice(),b"abcd".as_slice(),b"abd".as_slice()].into_iter().enumerate(){
            let leaf=format!("restore-{:032x}",i+2);
            assert_eq!(qualified_prejournal_attempt(&w,&leaf,body,&expected,true,||Ok(()))?,Qualification::FailedCleared);
            assert!(matches!(fs::symlink_metadata(w.work.join(&leaf)),Err(e) if e.kind()==io::ErrorKind::NotFound));
            assert_eq!(crate::storage::staging(&w)?,3);
        }
        let clear=format!("restore-{}","5".repeat(32));
        assert_eq!(qualified_prejournal_attempt(&w,&clear,b"abc",&expected,true,||Err(io::Error::other("synthetic pre-journal failure")))?,Qualification::FailedCleared);
        let retained=format!("restore-{}","6".repeat(32));
        assert_eq!(qualified_prejournal_attempt(&w,&retained,b"abd",&expected,false,||Ok(()))?,Qualification::FailedRetained);
        assert_eq!(fs::read(w.work.join(&retained))?,b"abd");
        assert_eq!(crate::storage::staging(&w)?,6);
        assert!(qualified_prejournal_attempt(&w,&orphan,b"abc",&expected,true,||Ok(())).is_err());
        assert_eq!(fs::read(w.work.join(&orphan))?,b"old");
        let ready=format!("restore-{}","7".repeat(32));
        assert_eq!(qualified_prejournal_attempt(&w,&ready,b"abc",&expected,true,||Ok(()))?,Qualification::Prepared);
        assert_eq!(fs::read(w.work.join(&ready))?,b"abc");
        assert_eq!(crate::storage::staging(&w)?,9);
        let mut quota=crate::storage::Policy::default();quota.staging_bytes=9;
        assert!(crate::storage::check_stage(&w,&quota,0,1).is_err());
        assert_eq!(fs::read(&neighbor)?,b"keep");
        Ok(())
    }
}

#[cfg(all(test,windows))]
#[test]
fn restore_prejournal_production_copy_uses_optional_exact_disposition()->Result<()>{
    use std::io::Cursor;
    let t=tempfile::tempdir()?;let root=t.path().join("root");let state=t.path().join("state");
    fs::create_dir(&root)?;let w=Workspace::open(&root,&state)?;
    let expected=manifest(&b"abc"[..])?.entry();
    let neighbor=root.join("neighbor");fs::write(&neighbor,b"keep")?;
    let old=w.work.join(format!("restore-{:032x}",1));fs::write(&old,b"old")?;
    // Probe the exact qualified capability on an independent new owned leaf.
    // This test is not a claim that every supported filesystem grants DELETE.
    let probe=w.work.join(format!("restore-{:032x}",2));
    let (file,proof)=cloudsync_base::managed_local_security::try_create_restore_stage(&w,&probe).context("owned NTFS test capability")?;
    let proof=proof.context("owned NTFS stage identity")?;
    proof.clear_failed_copy(&w,&file)?;drop(file);drop(proof);
    assert!(!probe.exists());
    for (i,body) in [b"ab".as_slice(),b"abcd".as_slice(),b"abd".as_slice()].into_iter().enumerate(){
        let path=w.work.join(format!("restore-{:032x}",i+3));
        assert!(copy_restore_stage_file(&w,&path,&mut Cursor::new(body),&expected,true).is_err());
        assert!(!path.exists(),"known copy failure exact owned stage retained unexpectedly");
        assert_eq!(crate::storage::staging(&w)?,3);
    }
    // Explicit ordinary write-only branch: no qualified DELETE access.
    let retained=w.work.join(format!("restore-{:032x}",6));
    assert!(copy_restore_stage_file(&w,&retained,&mut Cursor::new(b"abd"),&expected,false).is_err());
    assert_eq!(fs::read(&retained)?,b"abd");
    let good_no_delete=w.work.join(format!("restore-{:032x}",7));
    copy_restore_stage_file(&w,&good_no_delete,&mut Cursor::new(b"abc"),&expected,false)?;
    assert_eq!(fs::read(&good_no_delete)?,b"abc");
    let good=w.work.join(format!("restore-{:032x}",8));
    copy_restore_stage_file(&w,&good,&mut Cursor::new(b"abc"),&expected,true)?;
    assert_eq!(fs::read(&good)?,b"abc");
    assert!(copy_restore_stage_file(&w,&old,&mut Cursor::new(b"abc"),&expected,true).is_err());
    assert_eq!(fs::read(&old)?,b"old");
    let failed=w.work.join("missing-parent").join(format!("restore-{:032x}",9));
    assert!(copy_restore_stage_file(&w,&failed,&mut Cursor::new(b"abc"),&expected,true).is_err());
    assert!(!failed.exists()&&!failed.parent().unwrap().exists());
    assert_eq!(crate::storage::staging(&w)?,12);
    assert_eq!(fs::read(&neighbor)?,b"keep");
    Ok(())
}

#[cfg(test)]
#[test]
fn ordinary_upload_stage_same_handle_parallel_resume_and_orphan_hold()->Result<()>{
    #[cfg(windows)]
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    let mut t=tempfile::tempdir()?;t.disable_cleanup(true);
    let root=t.path().join("root");let state=t.path().join("state");fs::create_dir(&root)?;
    let server=Server::open(&root,&state,"owned-upload-stage-fixture".into())?;
    let a=b"first owned chunk";let b=b"second owned chunk";
    let data=[a.as_slice(),b.as_slice()].concat();
    let manifest=Manifest{size:data.len() as u64,hash:digest(&data),chunks:vec![
        Chunk{offset:0,len:a.len() as u32,hash:digest(a)},
        Chunk{offset:a.len() as u64,len:b.len() as u32,hash:digest(b)}
    ]};
    let new_upload=|server:&Server,name:&str,label:&[u8]|->Result<Upload>{
        let db=server.db.lock().unwrap();
        Ok(Upload{mutation:Mutation{id:digest(label),path:name.into(),epoch:db.epoch()?,basis:db.entry(name)?.revision,entry:manifest.entry()},manifest:manifest.clone()})
    };
    let u=new_upload(&server,"sample.txt",b"owned stage exact")?;
    let id=u.mutation.id.clone();
    let first=server.prepare_upload(u.clone())?;
    assert_eq!(first.missing,vec![0,1]);assert!(first.committed.is_none());
    let path=server.upload_path(&id)?;
    let before=file_key(&path,&fs::metadata(&path)?);
    assert!(!before.is_empty());
    // Simultaneous distinct held chunk handles must remain compatible.
    let one=ScopedUploadStage::open(&server.w,&path,false,false)?;
    let two=ScopedUploadStage::open(&server.w,&path,false,false)?;
    one.verify(&server.w)?;two.verify(&server.w)?;drop(one);drop(two);
    std::thread::scope(|scope|->Result<()>{
        let x=scope.spawn(||server.accept_chunk(&id,0,a,false));
        let y=scope.spawn(||server.accept_chunk(&id,1,b,false));
        x.join().map_err(|_|anyhow::anyhow!("fixture chunk panic"))??;
        y.join().map_err(|_|anyhow::anyhow!("fixture chunk panic"))??;
        Ok(())
    })?;
    drop(server);
    let server=Server::open(&root,&state,"owned-upload-stage-fixture".into())?;
    let resumed=server.prepare_upload(u.clone())?;
    assert!(resumed.missing.is_empty()&&resumed.committed.is_none());
    assert_eq!(file_key(&path,&fs::metadata(&path)?),before);
    assert_eq!(fs::read(&path)?,data);
    // No-clobber create for an already existing, known owned stage.
    assert!(ScopedUploadStage::open(&server.w,&path,true,true).is_err());
    assert_eq!(fs::read(&path)?,data);
    let committed=server.commit_mutation(u.mutation.clone())?;
    assert_eq!(committed.hash,manifest.hash);
    assert_eq!(fs::read(root.join("sample.txt"))?,data);
    // A pre-existing ordinary stage without its qualifying description must
    // not be adopted, resized or cleaned by the next prepare.
    let orphan=new_upload(&server,"another.txt",b"owned orphan fixture")?;
    let orphan_path=server.upload_path(&orphan.mutation.id)?;
    let orphan_info=server.upload_info(&orphan.mutation.id)?;
    fs::write(&orphan_path,b"unqualified retained stage")?;
    let orphan_id=file_key(&orphan_path,&fs::metadata(&orphan_path)?);
    assert!(server.prepare_upload(orphan).is_err());
    assert_eq!(fs::read(&orphan_path)?,b"unqualified retained stage");
    assert_eq!(file_key(&orphan_path,&fs::metadata(&orphan_path)?),orphan_id);
    assert!(!orphan_info.exists());
    drop(server);t.disable_cleanup(false);
    Ok(())
}

#[cfg(test)]
#[test]
fn ordinary_upload_stage_interrupted_size_resumes_without_bad_chunk_write()->Result<()>{
    #[cfg(windows)]
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    let mut t=tempfile::tempdir()?;t.disable_cleanup(true);
    let root=t.path().join("root");let state=t.path().join("state");fs::create_dir(&root)?;
    let server=Server::open(&root,&state,"owned-upload-interrupted-size-fixture".into())?;
    let a=b"first exact owned bytes";let b=b"second exact owned bytes";
    let data=[a.as_slice(),b.as_slice()].concat();
    let manifest=Manifest{size:data.len() as u64,hash:digest(&data),chunks:vec![
        Chunk{offset:0,len:a.len() as u32,hash:digest(a)},
        Chunk{offset:a.len() as u64,len:b.len() as u32,hash:digest(b)}
    ]};
    let u={
        let db=server.db.lock().unwrap();
        Upload{mutation:Mutation{id:digest(b"owned interrupted staging fixture"),path:"sample.txt".into(),
            epoch:db.epoch()?,basis:db.entry("sample.txt")?.revision,entry:manifest.entry()},manifest}
    };
    let id=&u.mutation.id;
    let stage=server.upload_path(id)?;
    let info=server.upload_info(id)?;
    // Model an ordinary interruption after the description was durably
    // published but before the first stage file was created. No foreign path.
    publish_upload_description(&server.w.work,&info,|f|{serde_json::to_writer(f,&u)?;Ok(())})?;
    let description=info.read()?;
    assert!(!stage.exists());
    let initial=server.prepare_upload(u.clone())?;
    assert_eq!(initial.missing,vec![0,1]);assert!(initial.committed.is_none());
    assert_eq!(info.read()?,description);
    let identity=file_key(&stage,&fs::metadata(&stage)?);
    assert!(!identity.is_empty());
    server.accept_chunk(id,0,a,false)?;
    // Model the exact owned stage left short across an interrupted sizing
    // step. The valid first chunk is still present.
    {
        let short=OpenOptions::new().write(true).open(&stage)?;
        short.set_len(a.len() as u64)?;short.sync_all()?;
    }
    let prior=fs::read(&stage)?;
    assert_eq!(prior,a);
    assert!(server.accept_chunk(id,1,b,false).is_err());
    assert_eq!(fs::read(&stage)?,prior);
    assert_eq!(file_key(&stage,&fs::metadata(&stage)?),identity);
    assert_eq!(info.read()?,description);
    let resumed=server.prepare_upload(u.clone())?;
    assert_eq!(resumed.missing,vec![1]);assert!(resumed.committed.is_none());
    let resized=fs::read(&stage)?;
    assert_eq!(&resized[..a.len()],a);
    assert_eq!(resized.len(),data.len());
    // Same length with wrong digest must be refused before any payload write.
    let wrong=vec![0u8;b.len()];
    assert!(server.accept_chunk(id,1,&wrong,false).is_err());
    assert_eq!(fs::read(&stage)?,resized);
    assert_eq!(file_key(&stage,&fs::metadata(&stage)?),identity);
    assert_eq!(info.read()?,description);
    server.accept_chunk(id,1,b,false)?;
    assert_eq!(fs::read(&stage)?,data);
    assert!(server.prepare_upload(u.clone())?.missing.is_empty());
    let expected=u.manifest.hash.clone();
    let committed=server.commit_mutation(u.mutation)?;
    assert_eq!(committed.hash,expected);
    assert_eq!(fs::read(root.join("sample.txt"))?,data);
    drop(server);t.disable_cleanup(false);
    Ok(())
}

// Exact own synthetic recovery fault. A fully staged ordinary upload must
// remain pending if the old file is still visible and apply was refused
// before replacing it. Legacy uploads and current independent publications
// both use the durable pending record; no permission/ACL exception is needed.
#[cfg(test)]
#[test]
fn ordinary_upload_recovery_preapply_failure_retains_unchanged_old_pending_and_expiry()->Result<()> {
    #[cfg(windows)]
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    for independent in [false,true] {
        let mut t=tempfile::tempdir()?;t.disable_cleanup(true);
        let root=t.path().join("root");let state=t.path().join("state");fs::create_dir(&root)?;
        let live=root.join("file.bin");let neighbor=root.join("neighbor.bin");
        fs::write(&live,b"exact prior ordinary bytes")?;fs::write(&neighbor,b"neighbor preserved")?;
        let server=Server::open(&root,&state,"owned-recovery-fixture".into())?;
        let desired=b"verified staged replacement";
        let manifest=manifest(&desired[..])?;
        let (old,epoch,seq)={
            let db=server.db.lock().unwrap();
            (db.entry("file.bin")?,db.epoch()?,db.seq()?)
        };
        let mutation=Mutation{id:digest(b"owned preapply failure"),path:"file.bin".into(),epoch,basis:old.revision,entry:manifest.entry()};
        let u=Upload{mutation:mutation.clone(),manifest};
        #[cfg(windows)]
        server.seed_legacy_work_upload(&u,desired)?;
        #[cfg(not(windows))]
        {
            let missing=server.prepare_upload(u.clone())?;
            for i in missing.missing{
                let c=&u.manifest.chunks[i];
                server.accept_chunk(&mutation.id,i,&desired[c.offset as usize..c.offset as usize+c.len as usize],false)?;
            }
        }
        let original=server.upload_path(&mutation.id)?;let info=server.upload_info(&mutation.id)?;
        verify_manifest(&original,&u.manifest)?;
        let info_raw=info.read()?;
        let original_id=file_key(&original,&fs::metadata(&original)?);
        assert!(!original_id.is_empty());
        let stage_name=if independent{
            let path=server.upload_publish_path(&mutation.id)?;
            let mut file=OpenOptions::new().create_new(true).write(true).open(&path)?;
            std::io::Write::write_all(&mut file,desired)?;file.sync_all()?;drop(file);
            format!("publish-{}",mutation.id)
        }else{format!("upload-{}",mutation.id)};
        let backup_name=format!("retired-{}",new_id());
        let backup=server.w.work.join(&backup_name);
        let mut blocker=OpenOptions::new().create_new(true).write(true).open(&backup)?;
        std::io::Write::write_all(&mut blocker,b"unqualified occupied backup fixture")?;
        blocker.sync_all()?;drop(blocker);
        let p=Pending{apply:Apply{path:mutation.path.clone(),old:old.clone(),new:mutation.entry.clone(),stage:stage_name.clone(),backup:backup_name},mutation:Some(mutation.clone())};
        let pending_raw=serde_json::to_vec(&p)?;
        let stage=server.w.work.join(&stage_name);
        let check_files=||->Result<()> {
            assert_eq!(fs::read(&live)?,b"exact prior ordinary bytes");
            assert_eq!(fs::read(&neighbor)?,b"neighbor preserved");
            assert_eq!(fs::read(&original)?,desired);
            assert_eq!(file_key(&original,&fs::metadata(&original)?),original_id);
            assert_eq!(fs::read(&stage)?,desired);
            assert_eq!(info.read()?,info_raw);
            assert_eq!(fs::read(&backup)?,b"unqualified occupied backup fixture");
            Ok(())
        };
        {
            let mut db=server.db.lock().unwrap();
            db.prepare(&p)?;
            let err=db.recover(&server.w).unwrap_err();
            assert!(format!("{err:#}").contains("retired version already exists"));
            assert!(format!("{err:#}").contains("ordinary upload recovery retained unchanged prior file"));
            assert_eq!(serde_json::to_vec(&db.pending()?.unwrap())?,pending_raw);
            assert_eq!(db.entry("file.bin")?,old);
            assert_eq!(db.seq()?,seq);assert!(db.receipt(&mutation)?.is_none());
        }
        check_files()?;
        server.cleanup_expired_upload(&mutation.id,0)?;
        check_files()?;
        drop(server);
        let err=match Server::open(&root,&state,"owned-recovery-fixture".into()){
            Ok(_)=>panic!("unresolved upload must not reopen as successful"),
            Err(e)=>e
        };
        assert!(format!("{err:#}").contains("ordinary upload recovery retained unchanged prior file"));
        check_files()?;
        let w=Workspace::open(&root,&state)?;
        let db=Index::open(&w.state.join("index.db"),&w.root)?;
        assert_eq!(serde_json::to_vec(&db.pending()?.unwrap())?,pending_raw);
        assert_eq!(db.entry("file.bin")?,old);assert_eq!(db.seq()?,seq);assert!(db.receipt(&mutation)?.is_none());
        drop(db);drop(w);t.disable_cleanup(false);
    }
    Ok(())
}
// An expired description cannot establish absence through a link or an
// unsupported namespace object. Ordinary present/missing cleanup stays the
// same. This is not an atomic unlink or durable physical-identity proof.
#[cfg(test)]
#[test]
fn expired_upload_cleanup_retains_malformed_or_foreign_ordinary_description()->Result<()>{
    #[cfg(windows)]
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    let t=tempfile::tempdir()?;
    let root=t.path().join("root");let state=t.path().join("state");fs::create_dir(&root)?;
    let server=Server::open(&root,&state,"owned-description-fixture".into())?;
    let manifest=manifest(&b"owned unpublished bytes"[..])?;
    let epoch=server.db.lock().unwrap().epoch()?;
    for (name,malformed) in [("malformed",true),("foreign",false)]{
        let id=digest(name.as_bytes());
        let stage=server.upload_path(&id)?;let info=server.upload_info(&id)?;
        let raw=if malformed{b"{broken ordinary description".to_vec()}else{
            serde_json::to_vec(&Upload{mutation:Mutation{id:digest(b"other operation"),path:"file.bin".into(),epoch:epoch.clone(),basis:0,entry:manifest.entry()},manifest:manifest.clone()})?
        };
        info.create(&raw)?;fs::write(&stage,b"owned unpublished bytes")?;
        server.cleanup_expired_upload(&id,0)?;
        assert_eq!(info.read()?,raw);assert_eq!(fs::read(&stage)?,b"owned unpublished bytes");
        assert!(server.db.lock().unwrap().pending()?.is_none());
    }
    drop(server);
    Ok(())
}
#[cfg(test)]
#[test]
fn expired_upload_cleanup_qualifies_ordinary_stage_presence_before_expiry()->Result<()>{
    #[cfg(windows)]
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    let mut t=tempfile::tempdir()?;t.disable_cleanup(true);
    let root=t.path().join("root");let state=t.path().join("state");fs::create_dir(&root)?;
    fs::write(root.join("neighbor.bin"),b"owned unrelated content")?;
    let server=Server::open(&root,&state,"owned-expiry-qualification-fixture".into())?;
    let make=|name:&str|->Result<Upload>{
        let manifest=manifest(&b"owned upload bytes"[..])?;
        let db=server.db.lock().unwrap();
        Ok(Upload{mutation:Mutation{id:digest(name.as_bytes()),path:format!("{name}.bin"),
            epoch:db.epoch()?,basis:0,entry:manifest.entry()},manifest})
    };
    // Ordinary actual stage + descriptor are eligible, as before.
    let u=make("normal")?;
    let missing=server.prepare_upload(u.clone())?;
    assert_eq!(missing.missing,vec![0]);
    server.accept_chunk(&u.mutation.id,0,b"owned upload bytes",false)?;
    let stage=server.upload_path(&u.mutation.id)?;let info=server.upload_info(&u.mutation.id)?;
    assert!(crate::storage::old_enough(&stage,0)&&info.old_enough(0));
    server.cleanup_expired_upload(&u.mutation.id,0)?;
    assert!(matches!(fs::symlink_metadata(&stage),Err(e) if e.kind()==std::io::ErrorKind::NotFound));
    assert!(!info.exists());
    // A positively missing stage is still eligible to clear its descriptor.
    let u=make("absent")?;
    let stage=server.upload_path(&u.mutation.id)?;let info=server.upload_info(&u.mutation.id)?;
    publish_upload_description(&server.w.work,&info,|f|{serde_json::to_writer(f,&u)?;Ok(())})?;
    assert!(info.old_enough(0));
    assert!(matches!(committed_stage_presence(&server.w,&stage),Ok(false)));
    server.cleanup_expired_upload(&u.mutation.id,0)?;
    assert!(!info.exists());
    // An unsupported object at the stage name must preserve its descriptor.
    let u=make("unknown-stage")?;
    let stage=server.upload_path(&u.mutation.id)?;let info=server.upload_info(&u.mutation.id)?;
    publish_upload_description(&server.w.work,&info,|f|{serde_json::to_writer(f,&u)?;Ok(())})?;
    fs::create_dir(&stage)?;fs::write(stage.join("sentinel"),b"owned unknown stage entry")?;
    let info_raw=info.read()?;
    assert!(info.old_enough(0)&&committed_stage_presence(&server.w,&stage).is_err());
    server.cleanup_expired_upload(&u.mutation.id,0)?;
    assert_eq!(info.read()?,info_raw);
    assert_eq!(fs::read(stage.join("sentinel"))?,b"owned unknown stage entry");
    // An unsupported description object must not authorize data deletion.
    let u=make("unknown-info")?;
    let stage=server.upload_path(&u.mutation.id)?;let info=server.upload_info(&u.mutation.id)?;
    // Foreign legacy sidecar names no longer authorize or block any
    // metadata transaction; neither they nor their unknown data are removed.
    let legacy=server.w.work.join(format!("upload-{}.json",u.mutation.id));
    fs::create_dir(&legacy)?;fs::write(legacy.join("sentinel"),b"owned unknown description entry")?;
    fs::write(&stage,b"owned unrelated stage bytes")?;
    assert!(!info.exists());
    server.cleanup_expired_upload(&u.mutation.id,0)?;
    assert_eq!(fs::read(&stage)?,b"owned unrelated stage bytes");
    assert_eq!(fs::read(legacy.join("sentinel"))?,b"owned unknown description entry");
    #[cfg(unix)] {
        // A normal private dangling symlink fixture never names any external
        // path or existing file. Its name exists but referent does not.
        let u=make("dangling")?;
        let stage=server.upload_path(&u.mutation.id)?;let info=server.upload_info(&u.mutation.id)?;
        publish_upload_description(&server.w.work,&info,|f|{serde_json::to_writer(f,&u)?;Ok(())})?;
        let missing=t.path().join("never-created-owned-target");
        assert!(matches!(fs::symlink_metadata(&missing),Err(e) if e.kind()==std::io::ErrorKind::NotFound));
        std::os::unix::fs::symlink(&missing,&stage)?;
        let info_raw=info.read()?;
        assert!(info.old_enough(0));
        assert!(committed_stage_presence(&server.w,&stage).is_err());
        server.cleanup_expired_upload(&u.mutation.id,0)?;
        assert!(fs::symlink_metadata(&stage)?.file_type().is_symlink());
        assert_eq!(fs::read_link(&stage)?,missing);
        assert_eq!(info.read()?,info_raw);
    }
    assert_eq!(fs::read(root.join("neighbor.bin"))?,b"owned unrelated content");
    assert!(server.db.lock().unwrap().pending()?.is_none());
    drop(server);t.disable_cleanup(false);
    Ok(())
}
// Exact owned crash boundary after the receipt transaction and before the
// post-commit filesystem cleanup. Retained candidates are evidence, not
// permission to reclaim or replay them after reopening.
#[cfg(test)]
#[test]
fn committed_upload_receipt_reopen_retains_uncleared_stage_and_refuses_late_chunk()->Result<()>{
    #[cfg(windows)]
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    let mut t=tempfile::tempdir()?;t.disable_cleanup(true);
    let root=t.path().join("root");let state=t.path().join("state");fs::create_dir(&root)?;
    let live=root.join("new.bin");let neighbor=root.join("neighbor.bin");
    fs::write(&neighbor,b"unrelated neighbor")?;
    let server=Server::open(&root,&state,"owned-receipt-window-fixture".into())?;
    let data=b"exact committed original upload";
    let manifest=manifest(&data[..])?;
    let (old,epoch,seq)={
        let db=server.db.lock().unwrap();
        (db.entry("new.bin")?,db.epoch()?,db.seq()?)
    };
    assert!(!old.exists());
    let mutation=Mutation{id:digest(b"owned receipt cleanup window"),path:"new.bin".into(),epoch,basis:old.revision,entry:manifest.entry()};
    let u=Upload{mutation:mutation.clone(),manifest};
    let missing=server.prepare_upload(u.clone())?;
    for i in missing.missing{
        let c=&u.manifest.chunks[i];
        server.accept_chunk(&mutation.id,i,&data[c.offset as usize..c.offset as usize+c.len as usize],false)?;
    }
    let original=server.upload_path(&mutation.id)?;let info=server.upload_info(&mutation.id)?;
    let candidate=server.upload_publish_path(&mutation.id)?;
    let info_raw=info.read()?;
    let original_id=file_key(&original,&fs::metadata(&original)?);
    assert!(!original_id.is_empty());
    let ack={
        let _upload=server.upload_lock(&mutation.id)?.write().unwrap();
        let mut db=server.db.lock().unwrap();
        // Use the exact production independent publication, prepare, apply
        // and finish methods. Stop deliberately before commit's cleanup.
        let stage=server.prepare_independent_upload_publish(&u)?;
        let p=Pending{apply:Apply{path:mutation.path.clone(),old,new:mutation.entry.clone(),
            stage,backup:format!("retired-{}",new_id())},mutation:Some(mutation.clone())};
        db.prepare(&p)?;server.w.apply(&p.apply)?;
        db.finish(&p,server.w.inspect_apply_destination(&p.apply)?,&server.w)?;
        assert!(db.pending()?.is_none());assert_eq!(db.seq()?,seq+1);
        db.receipt(&mutation)?.context("owned receipt not committed")?
    };
    let candidate_id=file_key(&candidate,&fs::metadata(&candidate)?);
    assert!(!candidate_id.is_empty()&&candidate_id!=original_id);
    let check_files=||->Result<()> {
        assert_eq!(fs::read(&live)?,data);assert_eq!(fs::read(&original)?,data);
        assert_eq!(fs::read(&candidate)?,data);assert_eq!(info.read()?,info_raw);
        assert_eq!(file_key(&original,&fs::metadata(&original)?),original_id);
        assert_eq!(file_key(&candidate,&fs::metadata(&candidate)?),candidate_id);
        assert_eq!(file_key(&live,&fs::metadata(&live)?),candidate_id);
        assert_eq!(fs::read(&neighbor)?,b"unrelated neighbor");
        Ok(())
    };
    check_files()?;
    drop(server);
    let server=Server::open(&root,&state,"owned-receipt-window-fixture".into())?;
    check_files()?;
    assert_eq!(server.prepare_upload(u.clone())?.committed,Some(ack.clone()));
    assert_eq!(server.commit_mutation(mutation.clone())?,ack);
    assert!(server.accept_chunk(&mutation.id,0,data,false).is_err());
    server.cleanup_expired_upload(&mutation.id,0)?;
    check_files()?;
    {
        let db=server.db.lock().unwrap();
        assert!(db.pending()?.is_none());
        assert_eq!(db.receipt(&mutation)?,Some(ack));
        assert_eq!(db.seq()?,seq+1);
        assert!(crate::storage::list(&db,None,None,16)?.is_empty());
    }
    drop(server);t.disable_cleanup(false);
    Ok(())
}

#[cfg(test)]
#[test]
fn ordinary_pending_history_metadata_collision_prevents_acknowledgement()->Result<()>{
    #[cfg(windows)]
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    for wrong in 0..4{
        let mut t=tempfile::tempdir()?;t.disable_cleanup(true);
        let root=t.path().join("files");let state=t.path().join("state");fs::create_dir(&root)?;
        let before=b"owned prior history metadata";let desired=b"owned new history metadata";
        #[cfg(windows)]
        cloudsync_base::managed_local_security::fixture_create_owned_server_import(&t,before)?;
        #[cfg(not(windows))]
        fs::write(root.join("item.bin"),before)?;
        let live=root.join("item.bin");let neighbor=root.join("neighbor.bin");
        fs::write(&neighbor,b"owned neighbor")?;
        let server=Server::open(&root,&state,"owned-server-history-metadata-fixture".into())?;
        let (old,epoch,seq)={let db=server.db.lock().unwrap();(db.entry("item.bin")?,db.epoch()?,db.seq()?)};
        let manifest=manifest(&desired[..])?;
        let m=Mutation{id:digest(b"owned history metadata fixture"),path:"item.bin".into(),epoch,basis:old.revision,entry:manifest.entry()};
        let u=Upload{mutation:m.clone(),manifest};
        #[cfg(windows)]
        server.seed_legacy_work_upload(&u,desired)?;
        #[cfg(not(windows))]
        {
            let missing=server.prepare_upload(u.clone())?;
            for i in missing.missing{let c=&u.manifest.chunks[i];server.accept_chunk(&m.id,i,&desired[c.offset as usize..c.offset as usize+c.len as usize],false)?;}
        }
        let original=server.upload_path(&m.id)?;let info=server.upload_info(&m.id)?;let info_raw=info.read()?;
        let _upload=server.upload_lock(&m.id)?.write().unwrap();
        let mut db=server.db.lock().unwrap();
        let stage=server.prepare_independent_upload_publish(&u)?;
        let candidate=server.w.work.join(&stage);
        let backup=format!("retired-{}",new_id());
        let id=crate::storage::independent_history_id(&backup).context("fixture history id")?;
        let archive=server.w.work.join(format!("retired-{id}"));
        let p=Pending{apply:Apply{path:m.path.clone(),old:old.clone(),new:m.entry.clone(),stage,backup},mutation:Some(m.clone())};
        db.prepare(&p)?;let pending_raw=serde_json::to_vec(&p)?;
        #[cfg(windows)]
        server.w.apply_fresh_server_upload(&p.apply,&m.id)?;
        #[cfg(not(windows))]
        server.w.apply(&p.apply)?;
        ensure!(fs::read(&live)?==desired&&fs::read(&archive)?==before,"fixture publication or archive differs");
        let live_key=file_key(&live,&fs::symlink_metadata(&live)?);let history_key=file_key(&archive,&fs::symlink_metadata(&archive)?);
        ensure!(!live_key.is_empty()&&!history_key.is_empty()&&live_key!=history_key,"fixture publication identity unavailable");
        let mut foreign=old.wire();if wrong==2{foreign.revision+=1;}
        let path=if wrong==1{"other.bin"}else{"item.bin"};
        let size=old.size as i64+i64::from(wrong==3);
        let raw=serde_json::to_string(&foreign)?;
        db.db.execute("INSERT INTO history VALUES(?1,?2,?3,19,?4)",rusqlite::params![&id,path,&raw,size])?;
        let result=db.finish(&p,server.w.inspect("item.bin",None,true)?,&server.w);
        if wrong==0{
            let committed=result?;
            ensure!(committed.file_key==live_key&&db.pending()?.is_none()&&db.seq()?==seq+1&&db.receipt(&m)?==Some(committed.wire()),"exact duplicate did not settle");
        }else{
            let err=result.err().context("mismatched history metadata acknowledged")?;
            ensure!(err.to_string()=="pending history version metadata differs","fixture did not reach metadata guard");
            ensure!(serde_json::to_vec(&db.pending()?.context("pending history missing")?)?==pending_raw&&db.entry("item.bin")?==old&&db.seq()?==seq&&db.receipt(&m)?.is_none(),"mismatched history changed pending receipt or baseline");
        }
        let actual:(String,String,i64,i64)=db.db.query_row("SELECT path,entry,created,size FROM history WHERE id=?1",[&id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
        ensure!(actual==(path.to_owned(),raw,19,size),"existing history metadata changed");
        ensure!(fs::read(&live)?==desired&&fs::read(&archive)?==before&&file_key(&live,&fs::symlink_metadata(&live)?)==live_key&&file_key(&archive,&fs::symlink_metadata(&archive)?)==history_key&&fs::read(&neighbor)?==b"owned neighbor","history record changed live/archive or neighbor");
        ensure!(fs::read(&candidate)?==desired&&fs::read(&original)?==desired&&info.read()?==info_raw,"history record changed original or candidate stage");
        drop(db);drop(_upload);drop(server);t.disable_cleanup(false);
    }
    Ok(())
}

#[cfg(all(test,windows))]
#[test]
fn ordinary_server_fresh_tombstone_preserves_owned_history_and_collision()->Result<()>{
    use cloudsync_base::managed_local_security as security;
    use std::io::Write;
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    for collision in [false,true]{
        let mut t=tempfile::tempdir()?;t.disable_cleanup(true);
        let root=t.path().join("files");let state=t.path().join("state");fs::create_dir(&root)?;
        let before=b"qualified owned original tombstone file";
        security::fixture_create_owned_server_import(&t,before)?;
        let live=root.join("item.bin");let neighbor=root.join("neighbor.bin");
        fs::write(&neighbor,b"owned unrelated neighbor")?;
        let old_id=security::identity(&live,false)?;
        let old_key=file_key(&live,&fs::symlink_metadata(&live)?);
        let old_acl=security::acl_fingerprint(&live)?;
        let server=Server::open(&root,&state,"owned-server-fresh-tombstone-fixture".into())?;
        let (old,epoch,seq)={let db=server.db.lock().unwrap();(db.entry("item.bin")?,db.epoch()?,db.seq()?)};
        ensure!(!old_key.is_empty()&&old.file_key==old_key&&old.hash==digest(before),"fixture original identity or digest changed");
        let m=Mutation{id:digest(b"owned fresh tombstone fixture"),path:"item.bin".into(),epoch,basis:old.revision,entry:Entry::default()};
        if !collision{
            let committed=server.commit_mutation(m.clone())?;
            ensure!(!committed.exists()&&committed.revision==seq+1&&fs::symlink_metadata(&live).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"fresh tombstone did not settle");
            ensure!(server.commit_mutation(m.clone())?==committed,"tombstone receipt replay changed");
            let db=server.db.lock().unwrap();
            let history=crate::storage::list(&db,Some("item.bin"),None,16)?;
            ensure!(history.len()==1&&history[0].entry.hash==digest(before)&&history[0].entry.size==before.len() as u64&&db.seq()?==seq+1&&db.pending()?.is_none()&&db.receipt(&m)?==Some(committed)&&!db.entry("item.bin")?.exists(),"committed tombstone history receipt differs");
            let archive=server.w.work.join(format!("retired-{}",history[0].id));
            ensure!(fs::read(&archive)?==before&&security::identity(&archive,false)?!=old_id,"tombstone history bytes or identity differs");
            security::private_file(&archive)?;
        }else{
            let _upload=server.upload_lock(&m.id)?.write().unwrap();
            let mut db=server.db.lock().unwrap();
            // Exact pending delete, same validator and empty stage as the
            // ordinary commit path. Occupied deterministic archive must not
            // be replaced or trigger removal of the unchanged original.
            ensure!(server.validate_mutation(&m,&db)?==old,"fixture tombstone authorization changed");
            let backup=format!("retired-{}",new_id());
            let archive=server.w.work.join(format!("retired-{}",crate::storage::independent_history_id(&backup).context("fixture history id")?));
            let mut f=OpenOptions::new().write(true).create_new(true).open(&archive)?;f.write_all(b"owned occupied tombstone history")?;f.sync_all()?;drop(f);
            let archive_id=security::identity(&archive,false)?;
            let p=Pending{apply:Apply{path:m.path.clone(),old:old.clone(),new:m.entry.clone(),stage:String::new(),backup:backup.clone()},mutation:Some(m.clone())};
            db.prepare(&p)?;let pending_raw=serde_json::to_vec(&p)?;
            let mut invalid=p.apply.clone();invalid.new=Entry::directory();
            ensure!(server.w.apply_fresh_server_tombstone(&invalid,&m.id).is_err(),"directory change admitted by tombstone route");
            invalid=p.apply.clone();invalid.stage="unexpected-stage".into();
            ensure!(server.w.apply_fresh_server_tombstone(&invalid,&m.id).is_err(),"nonempty upload stage admitted by tombstone route");
            ensure!(server.w.apply_fresh_server_tombstone(&p.apply,&m.id).is_err(),"occupied tombstone history accepted");
            ensure!(fs::read(&live)?==before&&security::identity(&live,false)?==old_id&&security::acl_fingerprint(&live)?==old_acl,"failed tombstone changed old live object");
            ensure!(fs::read(&archive)?==b"owned occupied tombstone history"&&security::identity(&archive,false)?==archive_id&&fs::symlink_metadata(server.w.work.join(&backup)).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"failed tombstone changed occupied archive or moved old object");
            ensure!(serde_json::to_vec(&db.pending()?.context("pending tombstone missing")?)?==pending_raw&&db.seq()?==seq&&db.entry("item.bin")?==old&&db.receipt(&m)?.is_none(),"failed tombstone changed pending baseline");
        }
        ensure!(fs::read(&neighbor)?==b"owned unrelated neighbor","tombstone changed neighbor");
        drop(server);t.disable_cleanup(false);
    }
    Ok(())
}

#[cfg(all(test,windows))]
#[test]
fn ordinary_server_fresh_private_history_preserves_owned_old_and_collision()->Result<()>{
    use cloudsync_base::managed_local_security as security;
    use std::io::{Read,Write};
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    // Test the dedicated new-file wrapper with a genuinely private same
    // parent: compare non-owner descriptor inheritance, no-clobber and bytes.
    {
        let t=tempfile::tempdir()?;
        let parent=t.path().canonicalize()?.join(format!("history-copy-{}",new_id()));
        security::create_private(&parent)?;
        let reference=tempfile::Builder::new().prefix("ordinary-reference-").tempfile_in(&parent)?;
        let expected=security::fixture_server_group_dacl(reference.as_file())?;
        let leaf=parent.join("history-copy-fixture");
        let mut f=security::create_server_private_history_child(&leaf)?;
        security::private_file_locked(&f)?;
        let id=security::locked_id(&f)?;let acl=security::acl_fingerprint_handle(&f)?;
        ensure!(f.metadata()?.len()==0&&security::fixture_server_group_dacl(&f)?==expected,"fresh history stage group or DACL changed");
        f.write_all(b"owned archive stage")?;f.sync_all()?;drop(f);
        let refusal=security::create_server_private_history_child(&leaf).err().context("existing history stage accepted")?;
        ensure!(refusal.kind()==std::io::ErrorKind::AlreadyExists,"history stage collision did not preserve CREATE_NEW");
        let mut f=OpenOptions::new().read(true).open(&leaf)?;let mut bytes=Vec::new();f.read_to_end(&mut bytes)?;
        ensure!(bytes.as_slice()==b"owned archive stage"&&security::locked_id(&f)?==id&&security::acl_fingerprint_handle(&f)?==acl&&security::fixture_server_group_dacl(&f)?==expected,"existing history stage changed");
        drop(f);reference.close()?;
    }
    for collision in [false,true]{
        let mut t=tempfile::tempdir()?;t.disable_cleanup(true);
        let root=t.path().join("files");let state=t.path().join("state");fs::create_dir(&root)?;
        let before=b"qualified owned old history source";let desired=b"qualified owned new visible version";
        security::fixture_create_owned_server_import(&t,before)?;
        let live=root.join("item.bin");let neighbor=root.join("neighbor.bin");
        fs::write(&neighbor,b"owned unrelated neighbor")?;
        let old_id=security::identity(&live,false)?;let old_key=file_key(&live,&fs::symlink_metadata(&live)?);let old_acl=security::acl_fingerprint(&live)?;
        let server=Server::open(&root,&state,"owned-server-fresh-history-fixture".into())?;
        let (old,epoch,seq)={let db=server.db.lock().unwrap();(db.entry("item.bin")?,db.epoch()?,db.seq()?)};
        ensure!(!old_key.is_empty()&&old.file_key==old_key&&old.hash==digest(before),"fixture original identity or digest changed");
        let manifest=manifest(&desired[..])?;
        let m=Mutation{id:digest(b"fresh private history fixture"),path:"item.bin".into(),epoch,basis:old.revision,entry:manifest.entry()};
        let u=Upload{mutation:m.clone(),manifest};
        if !collision{
            let missing=server.prepare_upload(u.clone())?;
            for i in missing.missing{let c=&u.manifest.chunks[i];server.accept_chunk(&m.id,i,&desired[c.offset as usize..c.offset as usize+c.len as usize],false)?;}
            // Single-stage native replacement moves the original inode into
            // private history and restores the original ACL on live.
            let committed=server.commit_mutation(m.clone())?;
            let db=server.db.lock().unwrap();
            let history=crate::storage::list(&db,Some("item.bin"),None,16)?;
            ensure!(history.len()==1&&history[0].entry.hash==digest(before)&&db.seq()?==seq+1&&db.pending()?.is_none()&&db.receipt(&m)?==Some(committed),"fresh committed history receipt differs");
            let archive=server.w.work.join(format!("retired-{}",history[0].id));
            ensure!(fs::read(&archive)?==before&&security::identity(&archive,false)?==old_id&&fs::read(&live)?==desired,"fresh history or visible bytes differ");
            security::private_file(&archive)?;
            ensure!(security::acl_fingerprint(&live)?==old_acl,"ordinary visible upload ACL differs");
        }else{
            server.seed_legacy_work_upload(&u,desired)?;
            // An exact deterministic history name is already occupied.
            // Original live object, pending and staged candidate must remain.
            let _upload=server.upload_lock(&m.id)?.write().unwrap();
            let mut db=server.db.lock().unwrap();
            let stage_name=server.prepare_independent_upload_publish(&u)?;
            let backup=format!("retired-{}",new_id());
            let archive=server.w.work.join(format!("retired-{}",crate::storage::independent_history_id(&backup).context("fixture history id")?));
            let mut f=OpenOptions::new().write(true).create_new(true).open(&archive)?;f.write_all(b"owned occupied history sentinel")?;f.sync_all()?;drop(f);
            let archive_id=security::identity(&archive,false)?;
            let stage=server.w.work.join(&stage_name);let stage_id=security::identity(&stage,false)?;
            let original=server.upload_path(&m.id)?;let upload_id=security::identity(&original,false)?;
            let info=server.upload_info(&m.id)?;let info_raw=info.read()?;
            let p=Pending{apply:Apply{path:m.path.clone(),old:old.clone(),new:m.entry.clone(),stage:stage_name,backup:backup.clone()},mutation:Some(m.clone())};
            db.prepare(&p)?;let pending_raw=serde_json::to_vec(&p)?;
            ensure!(server.w.apply_fresh_server_upload(&p.apply,&m.id).is_err(),"occupied history accepted");
            ensure!(fs::read(&live)?==before&&security::identity(&live,false)?==old_id&&security::acl_fingerprint(&live)?==old_acl,"failed history changed old live object");
            ensure!(fs::read(&archive)?==b"owned occupied history sentinel"&&security::identity(&archive,false)?==archive_id&&fs::symlink_metadata(server.w.work.join(&backup)).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"failed history changed occupied archive or moved old object");
            ensure!(fs::read(&stage)?==desired&&security::identity(&stage,false)?==stage_id&&fs::read(&original)?==desired&&security::identity(&original,false)?==upload_id&&info.read()?==info_raw,"failed history changed upload candidates");
            ensure!(serde_json::to_vec(&db.pending()?.context("pending history missing")?)?==pending_raw&&db.seq()?==seq&&db.entry("item.bin")?==old&&db.receipt(&m)?.is_none(),"failed history changed pending baseline");
        }
        ensure!(fs::read(&neighbor)?==b"owned unrelated neighbor","history changed neighbor");
        drop(server);t.disable_cleanup(false);
    }
    Ok(())
}

#[cfg(all(test,windows))]
#[test]
fn ordinary_server_fresh_restore_private_history_owner_and_receipt()->Result<()>{
    use cloudsync_base::managed_local_security as security;
    use std::io::Read;
    let usn_off=std::env::var("CLOUDSYNC_USN_ACCESS").as_deref()==Ok("off");
    let mut t=tempfile::tempdir()?;t.disable_cleanup(true);
    let root=t.path().join("files");let state=t.path().join("state");fs::create_dir(&root)?;
    let prior=b"owned restore source bytes";let current=b"owned pre-restore visible bytes";
    let live=root.join("item.bin");let neighbor=root.join("neighbor.bin");fs::write(&neighbor,b"owned neighbor")?;
    if usn_off{
        // When USN access is unavailable, fresh overwrite restore MUST HOLD
        // without mutation and never fall back to full-copy apply_fresh_server_restore.
        fs::write(&live,current)?;
        let server=Server::open(&root,&state,"owned-fresh-restore-usn-hold-fixture".into())?;
        let history_id=new_id();
        let original_path=server.w.work.join(format!("retired-{history_id}"));
        {
            let f=security::create_private_final_stage_io(&original_path)?;
            std::io::Write::write_all(&mut f.writer_at(0),prior)?;
            f.sync_all()?;
        }
        let prior_entry=manifest(&prior[..])?.entry();
        let (head,seq,epoch)={
            let db=server.db.lock().unwrap();
            crate::storage::record_version(&db.db,&history_id,"item.bin",&prior_entry)?;
            (db.entry("item.bin")?,db.seq()?,db.epoch()?)
        };
        let original_id=security::identity(&original_path,false)?;
        let current_id=security::identity(&live,false)?;
        let q=RestoreQuery{id:history_id.clone(),operation:digest(b"owned fresh restore usn hold op"),epoch,basis:head.revision,path:Some("item.bin".into())};
        let target=server.restore_target(&q)?;
        assert!(server.restore_version(q.clone(),target).is_err(),"restore overwrite must HOLD when USN is unavailable");
        ensure!(fs::read(&live)?==current&&security::identity(&live,false)?==current_id,"USN HOLD mutated live file");
        ensure!(fs::read(&original_path)?==prior&&security::identity(&original_path,false)?==original_id,"USN HOLD mutated source archive");
        {
            let db=server.db.lock().unwrap();
            ensure!(db.seq()?==seq&&db.pending()?.is_none()&&db.restore_receipt(&q)?.is_none(),"USN HOLD mutated index state");
        }
        ensure!(crate::storage::staging(&server.w)?==0,"USN HOLD leaked staging bytes");
        drop(server);t.disable_cleanup(false);return Ok(());
    }
    security::fixture_create_owned_server_import(&t,prior)?;
    let server=Server::open(&root,&state,"owned-fresh-restore-history-fixture".into())?;
    let (initial,epoch)={let db=server.db.lock().unwrap();(db.entry("item.bin")?,db.epoch()?)};
    let data=manifest(&current[..])?;
    let m=Mutation{id:digest(b"owned restore seed replacement"),path:"item.bin".into(),epoch:epoch.clone(),basis:initial.revision,entry:data.entry()};
    let u=Upload{mutation:m.clone(),manifest:data};
    let missing=server.prepare_upload(u.clone())?;
    for i in missing.missing{let c=&u.manifest.chunks[i];server.accept_chunk(&m.id,i,&current[c.offset as usize..c.offset as usize+c.len as usize],false)?;}
    server.commit_mutation(m)?;
    let (head,seq,original)={
        let db=server.db.lock().unwrap();let versions=crate::storage::list(&db,Some("item.bin"),None,16)?;
        ensure!(versions.len()==1&&versions[0].entry.hash==digest(prior),"restore fixture original archive unavailable");
        (db.entry("item.bin")?,db.seq()?,versions.into_iter().next().context("missing original archive")?)
    };
    let original_path=server.w.work.join(format!("retired-{}",original.id));
    let original_id=security::full_file_identity_handle(&File::open(&original_path)?)?;
    let original_acl=security::acl_fingerprint(&original_path)?;
    let current_id=security::full_file_identity_handle(&File::open(&live)?)?;
    let current_acl=security::acl_fingerprint(&live)?;
    ensure!(fs::read(&live)?==current&&fs::read(&original_path)?==prior,"restore fixture bytes differ");
    let q=RestoreQuery{id:original.id.clone(),operation:digest(b"owned fresh restore operation"),epoch,basis:head.revision,path:Some("item.bin".into())};
    let target=server.restore_target(&q)?;
    let restored=server.restore_version(q.clone(),target.clone())?;
    let stage_id=server_replacement_stage::bound_stage_physical(&server.w,&q.operation,&target)?
        .context("missing native restore replacement bound stage identity")?;
    let restored_id=security::full_file_identity_handle(&File::open(&live)?)?;
    ensure!(restored.hash==digest(prior)&&fs::read(&live)?==prior
        &&restored_id==stage_id&&restored_id!=original_id&&restored_id!=current_id
        &&security::acl_fingerprint(&live)?==current_acl,
        "fresh restored content, stage identity, or ACL differs");
    let archive={
        let db=server.db.lock().unwrap();let versions=crate::storage::list(&db,Some("item.bin"),None,16)?;
        ensure!(db.seq()?==seq+1&&db.pending()?.is_none()&&db.restore_receipt(&q)?==Some((target.clone(),restored.clone()))&&versions.len()==2,"fresh restore receipt differs");
        let previous=versions.into_iter().find(|v|v.id!=original.id&&v.entry.hash==digest(current)).context("missing new private history")?;
        server.w.work.join(format!("retired-{}",previous.id))
    };
    let mut archived=security::private_archive_locked(&archive)?;
    let archive_id=security::full_file_identity_handle(&archived)?;
    let archive_acl=security::acl_fingerprint_handle(&archived)?;
    let mut bytes=Vec::new();archived.read_to_end(&mut bytes)?;
    ensure!(security::fixture_server_owner_matches_user(&archived)==Some(true)
        &&archive_id==current_id&&archive_id!=original_id&&archive_id!=restored_id&&bytes.as_slice()==current,
        "new restore history owner, in-place identity, or bytes differ");
    drop(archived);
    ensure!(crate::storage::staging(&server.w)?==0,"restore leaked staging bytes");
    let replay=server.restore_version(q.clone(),server.restore_target(&q)?)?;
    ensure!(replay==restored&&security::full_file_identity_handle(&File::open(&live)?)?==restored_id
        &&security::full_file_identity_handle(&File::open(&archive)?)?==archive_id
        &&security::acl_fingerprint(&archive)?==archive_acl
        &&security::full_file_identity_handle(&File::open(&original_path)?)?==original_id
        &&security::acl_fingerprint(&original_path)?==original_acl
        &&fs::read(&original_path)?==prior&&fs::read(&neighbor)?==b"owned neighbor",
        "restore replay changed owned history or neighboring content");
    {
        let db=server.db.lock().unwrap();
        ensure!(db.seq()?==seq+1&&db.pending()?.is_none()&&crate::storage::list(&db,Some("item.bin"),None,16)?.len()==2,"restore replay changed journal/history");
    }
    drop(server);t.disable_cleanup(false);Ok(())
}
#[cfg(all(test,windows))]
#[test]
fn ordinary_server_tagged_restore_corrupt_stage_retains_pending_and_original()->Result<()>{
    use cloudsync_base::managed_local_security as security;
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    let mut t=tempfile::tempdir()?;t.disable_cleanup(true);
    let root=t.path().join("files");let state=t.path().join("state");fs::create_dir(&root)?;
    let prior=b"owned tagged corrupt stage source";let current=b"owned tagged corrupt stage old visible";
    security::fixture_create_owned_server_import(&t,prior)?;
    let live=root.join("item.bin");let neighbor=root.join("neighbor.bin");fs::write(&neighbor,b"owned neighbor")?;
    let neighbor_id=security::identity(&neighbor,false)?;
    let server=Server::open(&root,&state,"owned-tagged-corrupt-stage-fixture".into())?;
    let (initial,epoch)={let db=server.db.lock().unwrap();(db.entry("item.bin")?,db.epoch()?)};
    let data=manifest(&current[..])?;
    let m=Mutation{id:digest(b"owned tagged corrupt stage seed"),path:"item.bin".into(),epoch:epoch.clone(),basis:initial.revision,entry:data.entry()};
    let u=Upload{mutation:m.clone(),manifest:data};
    let missing=server.prepare_upload(u.clone())?;
    for i in missing.missing{let c=&u.manifest.chunks[i];server.accept_chunk(&m.id,i,&current[c.offset as usize..c.offset as usize+c.len as usize],false)?;}
    server.commit_mutation(m)?;
    let current_id=security::identity(&live,false)?;let current_acl=security::acl_fingerprint(&live)?;
    let absent=|p:&Path|fs::symlink_metadata(p).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound);
    // The production preparation sequence, cut only between the existing
    // durable tagged prepare() and apply(). No forged DB row or injected hook.
    let (q,p,seq,original_path,original_id,original_acl,stage,stage_id,backup,archive)={
        let mut db=server.db.lock().unwrap();
        db.recover(&server.w)?;
        let head=db.entry("item.bin")?;let seq=db.seq()?;
        let versions=crate::storage::list(&db,Some("item.bin"),None,16)?;
        ensure!(versions.len()==1&&versions[0].entry.hash==digest(prior),"tagged restart seed history differs");
        let original=&versions[0];
        let original_path=server.w.work.join(format!("retired-{}",original.id));
        let original_id=security::identity(&original_path,false)?;
        let original_acl=security::acl_fingerprint(&original_path)?;
        let q=RestoreQuery{id:original.id.clone(),operation:digest(b"owned tagged corrupt stage operation"),epoch:db.epoch()?,basis:head.revision,path:Some("item.bin".into())};
        q.validate(&db.epoch()?)?;
        ensure!(db.restore_receipt(&q)?.is_none(),"tagged restart receipt already exists");
        let version=crate::storage::version(&db,&q.id)?;
        ensure!(q.path.as_deref().unwrap_or(version.path.as_str())=="item.bin","tagged restart target differs");
        let m=Mutation{id:q.operation.clone(),path:"item.bin".into(),epoch:q.epoch.clone(),basis:q.basis,entry:version.entry.clone()};
        // The cached model key is unpadded hexadecimal; the independently
        // inspected native identity is fixed-width. Compare numeric volume
        // and FileID only in this test, without changing either contract.
        let parts=|id:&str|->Option<(u32,u64)>{
            let (volume,file)=id.split_once(':')?;
            let hex=|s:&str,max:usize|!s.is_empty()&&s.len()<=max&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'));
            if !hex(volume,8)||!hex(file,16){return None;}
            Some((u32::from_str_radix(volume,16).ok()?,u64::from_str_radix(file,16).ok()?))
        };
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_FLAG_OPEN_REPARSE_POINT};
        // Hold the same ordinary file read-share-only while validating the
        // indexed model entry. Native identity before/after must remain exact.
        let held=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&live)?;
        let held_id=security::locked_id(&held)?;
        ensure!(held_id==current_id,"tagged restart held previous identity differs");
        let old=server.validate_mutation(&m,&db)?;
        ensure!(old.kind=="file"&&parts(&old.file_key).is_some_and(|x|Some(x)==parts(&held_id))&&!old.same(&version.entry),"tagged restart previous model identity differs");
        ensure!(security::locked_id(&held)?==held_id,"tagged restart held previous identity changed");
        drop(held);
        ensure!(security::identity(&live,false)?==current_id,"tagged restart visible previous identity changed");
        crate::storage::check_live(&db,&server.storage,old.size,version.entry.size)?;
        let reservation=server.staging_gate.lock().unwrap();
        crate::storage::check_stage(&server.w,&server.storage,0,version.entry.size)?;
        let stage_name=format!("restore-{}",new_id());let stage=server.w.work.join(&stage_name);
        let mut source=crate::storage::download_file(&server.w,&version)?;
        copy_restore_stage_file(&server.w,&stage,&mut source,&version.entry,true)?;drop(reservation);
        verify_file(&stage,&version.entry)?;sync_dir(&server.w.work)?;drop(source);
        let p=Pending{apply:Apply{path:"item.bin".into(),old,new:version.entry,stage:stage_name,backup:format!("retired-{}",new_id())},mutation:Some(m)};
        let backup=server.w.work.join(&p.apply.backup);
        let history_id=crate::storage::independent_history_id(&p.apply.backup).context("tagged restart archive identity unavailable")?;
        let archive=server.w.work.join(format!("retired-{history_id}"));
        let stage_id=security::identity(&stage,false)?;
        ensure!(absent(&backup)&&absent(&archive)&&stage_id!=current_id&&stage_id!=original_id&&fs::read(&stage)?==prior,"tagged restart cut point differs");
        db.prepare_restore(&p,&q)?;
        let saved=db.pending()?.context("tagged restart prepared journal absent")?;
        ensure!(serde_json::to_vec(&saved)?==serde_json::to_vec(&p)?&&db.restore_receipt(&q)?.is_none()&&db.seq()?==seq,"tagged restart durable preparation differs");
        (q,p,seq,original_path,original_id,original_acl,stage,stage_id,backup,archive)
    };
    ensure!(security::identity(&live,false)?==current_id&&security::acl_fingerprint(&live)?==current_acl&&fs::read(&live)?==current&&absent(&backup)&&absent(&archive),"tagged restart cut point mutated visible or history");
    // Prepare was real and the stage had verified target content. Emulate
    // offline corruption of exactly this newly created fixture leaf, without
    // replacing its identity or modifying any real workspace.
    let stage_acl=security::acl_fingerprint(&stage)?;
    drop(server);
    let mut corrupt=prior.to_vec();
    corrupt[0]^=1;
    {
        use std::io::Write;
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        let mut held=OpenOptions::new().read(true).write(true).share_mode(0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&stage)?;
        ensure!(security::locked_id(&held)?==stage_id,"tagged corrupt stage original identity differs");
        held.write_all(&corrupt)?;held.sync_all()?;
        ensure!(security::locked_id(&held)?==stage_id,"tagged corrupt stage identity changed");
    }
    ensure!(security::identity(&stage,false)?==stage_id&&security::acl_fingerprint(&stage)?==stage_acl&&fs::read(&stage)?==corrupt&&verify_file(&stage,&p.apply.new).is_err(),"tagged corrupt stage failure precondition differs");
    let w=Workspace::open(&root,&state)?;
    let mut db=Index::open(&w.state.join("index.db"),&w.root)?;
    let saved=db.pending()?.context("tagged corrupt stage reopened journal absent")?;
    ensure!(serde_json::to_vec(&saved)?==serde_json::to_vec(&p)?&&db.restore_receipt(&q)?.is_none()&&db.seq()?==seq,"tagged corrupt stage durable preparation differs");
    let err=db.recover(&w).expect_err("corrupt staged restore must not return success");
    ensure!(format!("{err:#}").contains("tagged restore recovery retained unchanged prior file and pending stage"),"tagged corrupt stage recovery did not retain pending");
    let saved=db.pending()?.context("tagged corrupt stage pending lost")?;
    ensure!(serde_json::to_vec(&saved)?==serde_json::to_vec(&p)?&&db.restore_receipt(&q)?.is_none()&&db.seq()?==seq&&crate::storage::list(&db,Some("item.bin"),None,16)?.len()==1,"tagged corrupt stage changed journal or history");
    ensure!(security::identity(&live,false)?==current_id&&security::acl_fingerprint(&live)?==current_acl&&fs::read(&live)?==current,"tagged corrupt stage changed prior visible file");
    ensure!(security::identity(&stage,false)?==stage_id&&security::acl_fingerprint(&stage)?==stage_acl&&fs::read(&stage)?==corrupt&&absent(&backup)&&absent(&archive),"tagged corrupt stage bytes, identity or archive changed");
    ensure!(security::identity(&original_path,false)?==original_id&&security::acl_fingerprint(&original_path)?==original_acl&&fs::read(&original_path)?==prior&&security::identity(&neighbor,false)?==neighbor_id&&fs::read(&neighbor)?==b"owned neighbor","tagged corrupt stage changed history or neighbor");
    drop(db);drop(w);t.disable_cleanup(false);Ok(())
}
#[cfg(all(test,windows))]
#[test]
fn ordinary_server_tagged_restore_restart_before_private_history()->Result<()>{
    use cloudsync_base::managed_local_security as security;
    use std::io::Read;
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    let mut t=tempfile::tempdir()?;t.disable_cleanup(true);
    let root=t.path().join("files");let state=t.path().join("state");fs::create_dir(&root)?;
    let prior=b"owned tagged restart source";let current=b"owned tagged restart old visible";
    security::fixture_create_owned_server_import(&t,prior)?;
    let live=root.join("item.bin");let neighbor=root.join("neighbor.bin");fs::write(&neighbor,b"owned neighbor")?;
    let neighbor_id=security::identity(&neighbor,false)?;
    let server=Server::open(&root,&state,"owned-tagged-restart-fixture".into())?;
    let (initial,epoch)={let db=server.db.lock().unwrap();(db.entry("item.bin")?,db.epoch()?)};
    let data=manifest(&current[..])?;
    let m=Mutation{id:digest(b"owned tagged restart seed"),path:"item.bin".into(),epoch:epoch.clone(),basis:initial.revision,entry:data.entry()};
    let u=Upload{mutation:m.clone(),manifest:data};
    let missing=server.prepare_upload(u.clone())?;
    for i in missing.missing{let c=&u.manifest.chunks[i];server.accept_chunk(&m.id,i,&current[c.offset as usize..c.offset as usize+c.len as usize],false)?;}
    server.commit_mutation(m)?;
    let current_id=security::identity(&live,false)?;let current_acl=security::acl_fingerprint(&live)?;
    let absent=|p:&Path|fs::symlink_metadata(p).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound);
    // The production preparation sequence, cut only between the existing
    // durable tagged prepare() and apply(). No forged DB row or injected hook.
    let (q,p,seq,original_path,original_id,original_acl,stage,stage_id,backup,archive)={
        let mut db=server.db.lock().unwrap();
        db.recover(&server.w)?;
        let head=db.entry("item.bin")?;let seq=db.seq()?;
        let versions=crate::storage::list(&db,Some("item.bin"),None,16)?;
        ensure!(versions.len()==1&&versions[0].entry.hash==digest(prior),"tagged restart seed history differs");
        let original=&versions[0];
        let original_path=server.w.work.join(format!("retired-{}",original.id));
        let original_id=security::identity(&original_path,false)?;
        let original_acl=security::acl_fingerprint(&original_path)?;
        let q=RestoreQuery{id:original.id.clone(),operation:digest(b"owned tagged restart operation"),epoch:db.epoch()?,basis:head.revision,path:Some("item.bin".into())};
        q.validate(&db.epoch()?)?;
        ensure!(db.restore_receipt(&q)?.is_none(),"tagged restart receipt already exists");
        let version=crate::storage::version(&db,&q.id)?;
        ensure!(q.path.as_deref().unwrap_or(version.path.as_str())=="item.bin","tagged restart target differs");
        let m=Mutation{id:q.operation.clone(),path:"item.bin".into(),epoch:q.epoch.clone(),basis:q.basis,entry:version.entry.clone()};
        // The cached model key is unpadded hexadecimal; the independently
        // inspected native identity is fixed-width. Compare numeric volume
        // and FileID only in this test, without changing either contract.
        let parts=|id:&str|->Option<(u32,u64)>{
            let (volume,file)=id.split_once(':')?;
            let hex=|s:&str,max:usize|!s.is_empty()&&s.len()<=max&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'));
            if !hex(volume,8)||!hex(file,16){return None;}
            Some((u32::from_str_radix(volume,16).ok()?,u64::from_str_radix(file,16).ok()?))
        };
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_FLAG_OPEN_REPARSE_POINT};
        // Hold the same ordinary file read-share-only while validating the
        // indexed model entry. Native identity before/after must remain exact.
        let held=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&live)?;
        let held_id=security::locked_id(&held)?;
        ensure!(held_id==current_id,"tagged restart held previous identity differs");
        let old=server.validate_mutation(&m,&db)?;
        ensure!(old.kind=="file"&&parts(&old.file_key).is_some_and(|x|Some(x)==parts(&held_id))&&!old.same(&version.entry),"tagged restart previous model identity differs");
        ensure!(security::locked_id(&held)?==held_id,"tagged restart held previous identity changed");
        drop(held);
        ensure!(security::identity(&live,false)?==current_id,"tagged restart visible previous identity changed");
        crate::storage::check_live(&db,&server.storage,old.size,version.entry.size)?;
        let reservation=server.staging_gate.lock().unwrap();
        crate::storage::check_stage(&server.w,&server.storage,0,version.entry.size)?;
        let stage_name=format!("restore-{}",new_id());let stage=server.w.work.join(&stage_name);
        let mut source=crate::storage::download_file(&server.w,&version)?;
        copy_restore_stage_file(&server.w,&stage,&mut source,&version.entry,true)?;drop(reservation);
        verify_file(&stage,&version.entry)?;sync_dir(&server.w.work)?;drop(source);
        let p=Pending{apply:Apply{path:"item.bin".into(),old,new:version.entry,stage:stage_name,backup:format!("retired-{}",new_id())},mutation:Some(m)};
        let backup=server.w.work.join(&p.apply.backup);
        let history_id=crate::storage::independent_history_id(&p.apply.backup).context("tagged restart archive identity unavailable")?;
        let archive=server.w.work.join(format!("retired-{history_id}"));
        let stage_id=security::identity(&stage,false)?;
        ensure!(absent(&backup)&&absent(&archive)&&stage_id!=current_id&&stage_id!=original_id&&fs::read(&stage)?==prior,"tagged restart cut point differs");
        db.prepare_restore(&p,&q)?;
        let saved=db.pending()?.context("tagged restart prepared journal absent")?;
        ensure!(serde_json::to_vec(&saved)?==serde_json::to_vec(&p)?&&db.restore_receipt(&q)?.is_none()&&db.seq()?==seq,"tagged restart durable preparation differs");
        (q,p,seq,original_path,original_id,original_acl,stage,stage_id,backup,archive)
    };
    ensure!(security::identity(&live,false)?==current_id&&security::acl_fingerprint(&live)?==current_acl&&fs::read(&live)?==current&&absent(&backup)&&absent(&archive),"tagged restart cut point mutated visible or history");
    drop(server);
    let w=Workspace::open(&root,&state)?;
    let mut db=Index::open(&w.state.join("index.db"),&w.root)?;
    let saved=db.pending()?.context("tagged restart reopened journal absent")?;
    ensure!(serde_json::to_vec(&saved)?==serde_json::to_vec(&p)?&&db.restore_receipt(&q)?.is_none()&&db.seq()?==seq,"tagged restart journal did not survive reopen");
    let recovered=db.recover(&w);
    let receipt=db.restore_receipt(&q)?;
    ensure!(security::identity(&original_path,false)?==original_id&&security::acl_fingerprint(&original_path)?==original_acl&&fs::read(&original_path)?==prior&&security::identity(&neighbor,false)?==neighbor_id&&fs::read(&neighbor)?==b"owned neighbor","tagged restart damaged original archive or neighbor");
    if let Some((target,entry))=receipt{
        ensure!(recovered.is_ok()&&target=="item.bin"&&entry.same(&p.apply.new)&&db.seq()?==seq+1&&db.pending()?.is_none()&&db.entry("item.bin")?.same(&entry)&&crate::storage::list(&db,Some("item.bin"),None,16)?.len()==2,"tagged restart invalid receipt or history");
        ensure!(security::identity(&live,false)?==stage_id&&fs::read(&live)?==prior&&absent(&stage),"tagged restart published file or stage cleanup differs");
        ensure!(security::identity(&backup,false)?==current_id&&security::acl_fingerprint(&backup)?==current_acl&&fs::read(&backup)?==current,"tagged restart old original rollback differs");
        let mut held=security::private_archive_locked(&archive)?;let archive_id=security::locked_id(&held)?;
        let mut bytes=Vec::new();held.read_to_end(&mut bytes)?;
        ensure!(security::fixture_server_owner_matches_user(&held)==Some(true)&&archive_id!=current_id&&archive_id!=stage_id&&archive_id!=original_id&&bytes.as_slice()==current,"tagged restart independent archive differs");
        drop(held);drop(db);drop(w);t.disable_cleanup(false);return Ok(())
    }
    // A safe refusal/unresolved outcome is explicitly RED, not a receipt or
    // successful restart. Always preserve the only prepared source and old ID.
    ensure!(security::identity(&stage,false)?==stage_id&&fs::read(&stage)?==prior&&db.seq()?==seq&&crate::storage::list(&db,Some("item.bin"),None,16)?.len()==1,"tagged restart lost staged source or changed committed history without receipt");
    let old_live=!absent(&live)&&security::identity(&live,false)?==current_id;
    let old_backup=!absent(&backup)&&security::identity(&backup,false)?==current_id;
    ensure!(old_live!=old_backup&&(absent(&backup)||old_backup),"tagged restart original file identity or rollback differs without receipt");
    let retained=if old_live{&live}else{&backup};
    ensure!(security::acl_fingerprint(retained)?==current_acl&&fs::read(retained)?==current,"tagged restart original bytes or ACL differ without receipt");
    if !absent(&archive){
        let mut held=security::private_archive_locked(&archive)?;let id=security::locked_id(&held)?;
        let mut bytes=Vec::new();held.read_to_end(&mut bytes)?;
        ensure!(id!=current_id&&id!=stage_id&&id!=original_id&&bytes.as_slice()==current,"tagged restart retained independent archive differs");
    }
    if recovered.is_ok()&&db.pending()?.is_none()&&old_live&&absent(&backup){
        anyhow::bail!("TAGGED_RESTORE_RESTART_REFUSED_NO_RECEIPT")
    }
    let saved=db.pending()?.context("tagged restart lost pending without qualified refusal")?;
    ensure!(recovered.is_err()&&serde_json::to_vec(&saved)?==serde_json::to_vec(&p)?,"tagged restart unresolved journal differs");
    anyhow::bail!("TAGGED_RESTORE_RESTART_UNRESOLVED_NO_RECEIPT")
}
#[cfg(all(test,windows))]
#[test]
fn ordinary_upload_fresh_owner_preserves_inherited_acl_and_existing_stage()->Result<()>{
    use cloudsync_base::managed_local_security as secure;
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    let mut t=tempfile::tempdir()?;t.disable_cleanup(true);
    let root=t.path().join("root");let state=t.path().join("state");fs::create_dir(&root)?;
    let server=Server::open(&root,&state,"owned-ordinary-stage-owner-fixture".into())?;
    let reference=server.w.work.join("owned-inheritance-reference");
    let ordinary=OpenOptions::new().read(true).write(true).create_new(true).open(&reference)?;
    let expected=secure::fixture_server_group_dacl(&ordinary)?;
    let ordinary_qualified=secure::acl_fingerprint_handle(&ordinary).is_ok();
    let ordinary_owner_matches_user=secure::fixture_server_owner_matches_user(&ordinary);
    ensure!(!ordinary_qualified||ordinary_owner_matches_user!=Some(false),"ordinary reference qualification inconsistent");
    drop(ordinary);
    let payload=b"owned native upload owner fixture";
    let manifest=manifest(&payload[..])?;
    let (epoch,seq)={let db=server.db.lock().unwrap();(db.epoch()?,db.seq()?)};
    let m=Mutation{id:digest(b"owned fresh upload owner"),path:"sample.bin".into(),epoch,basis:0,entry:manifest.entry()};
    let u=Upload{mutation:m.clone(),manifest};
    let missing=server.prepare_upload(u.clone())?;
    for i in missing.missing{let c=&u.manifest.chunks[i];server.accept_chunk(&m.id,i,&payload[c.offset as usize..c.offset as usize+c.len as usize],false)?;}
    let original=server.upload_path(&m.id)?;let candidate=server.upload_publish_path(&m.id)?;
    let info=server.upload_info(&m.id)?;let info_raw=info.read()?;
    let original_id=file_key(&original,&fs::symlink_metadata(&original)?);
    let held=ScopedUploadStage::open(&server.w,&original,true,false)?;
    let fingerprint=secure::acl_fingerprint_handle(&held.file)?;
    ensure!(secure::fixture_server_group_dacl(&held.file)?==expected,"fresh upload changed inherited group or DACL");
    ensure!(ScopedUploadStage::open(&server.w,&original,true,true).is_err(),"fresh upload overwrote existing stage");
    let parallel=ScopedUploadStage::open(&server.w,&original,true,false)?;parallel.verify(&server.w)?;drop(parallel);drop(held);
    let resumed=server.prepare_upload(u.clone())?;ensure!(resumed.missing.is_empty(),"fresh upload did not resume");
    ensure!(file_key(&original,&fs::symlink_metadata(&original)?)==original_id&&fs::read(&original)?==payload&&info.read()?==info_raw,"existing stage changed");
    {
        let _upload=server.upload_lock(&m.id)?.write().unwrap();let db=server.db.lock().unwrap();
        server.prepare_independent_upload_publish(&u)?;
        ensure!(db.seq()?==seq&&db.pending()?.is_none()&&db.receipt(&m)?.is_none(),"fixture reached publication journal");
    }
    let fresh=OpenOptions::new().read(true).open(&candidate)?;
    ensure!(secure::acl_fingerprint_handle(&fresh)?==fingerprint&&secure::fixture_server_group_dacl(&fresh)?==expected,"fresh candidate changed source ACL");
    ensure!(file_key(&candidate,&fs::symlink_metadata(&candidate)?)!=original_id&&fs::read(&candidate)?==payload&&fs::read(&original)?==payload,"fresh candidate identity or bytes changed");
    drop(fresh);
    // The existing stage guard still refuses an independently created
    // original, if that native ACL qualification failure exists.
    let mut legacy_refusal_exercised=false;
    if !ordinary_qualified{
        let manifest=cloudsync_base::model::manifest(&payload[..])?;
        let m=Mutation{id:digest(b"owned legacy stage refusal"),path:"legacy.bin".into(),epoch:u.mutation.epoch.clone(),basis:0,entry:manifest.entry()};
        let legacy=Upload{mutation:m.clone(),manifest};
        let stage=server.upload_path(&m.id)?;let dest=server.upload_publish_path(&m.id)?;
        let mut leaf=OpenOptions::new().write(true).create_new(true).open(&stage)?;
        std::io::Write::write_all(&mut leaf,payload)?;leaf.sync_all()?;drop(leaf);
        let old_id=file_key(&stage,&fs::symlink_metadata(&stage)?);
        let observed=OpenOptions::new().read(true).open(&stage)?;
        let legacy_owner=secure::fixture_server_owner_matches_user(&observed);
        let held_rejection=secure::acl_fingerprint_handle(&observed).err().context("legacy stage unexpectedly qualified")?;
        ensure!(ordinary_owner_matches_user!=Some(false)||legacy_owner==Some(false),"legacy owner mismatch not reproduced");
        drop(observed);
        let _upload=server.upload_lock(&m.id)?.write().unwrap();let _db=server.db.lock().unwrap();
        let refusal=server.prepare_independent_upload_publish(&legacy).err().context("existing unqualified upload owner accepted")?;
        ensure!(refusal.to_string()==held_rejection.to_string(),"legacy refusal did not reproduce held ACL qualification failure");
        ensure!(fs::symlink_metadata(&dest).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound)&&fs::read(&stage)?==payload&&file_key(&stage,&fs::symlink_metadata(&stage)?)==old_id,"unqualified existing stage changed");
        legacy_refusal_exercised=true;
    }
    ensure!(fs::symlink_metadata(root.join("sample.bin")).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"fixture published live file");
    ensure!(legacy_refusal_exercised!=ordinary_qualified,"legacy refusal branch not qualified");
    let owner=match ordinary_owner_matches_user{Some(true)=>"true",Some(false)=>"false",None=>"unknown"};
    println!("OWN_SERVER_FRESH_OWNER reference_owner_matches_user={} reference_acl_qualified={} legacy_refusal_exercised={}",owner,ordinary_qualified,legacy_refusal_exercised);
    drop(server);t.disable_cleanup(false);Ok(())
}


#[cfg(test)]
#[test]
fn recovered_native_publish_receipt_retains_unqualified_candidate_and_original()->Result<()>{
    #[cfg(windows)]
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    // Two fresh, disposable, entirely owned synthetic scopes. The second
    // models an unknown stage name observed after restart, not another root.
    for replaced in [false,true]{
        let mut t=tempfile::tempdir()?;t.disable_cleanup(true);
        let root=t.path().join("root");let state=t.path().join("state");fs::create_dir(&root)?;
        let live=root.join("new.bin");let neighbor=root.join("neighbor.bin");
        fs::write(&neighbor,b"owned neighboring fixture")?;
        let server=Server::open(&root,&state,"owned-recovered-publish-cleanup-fixture".into())?;
        let payload=b"owned native recovery payload";let manifest=manifest(&payload[..])?;
        let (old,epoch,seq)={let db=server.db.lock().unwrap();(db.entry("new.bin")?,db.epoch()?,db.seq()?)};
        assert!(!old.exists());
        let m=Mutation{id:digest(b"owned native recovered publish"),path:"new.bin".into(),epoch,basis:old.revision,entry:manifest.entry()};
        let u=Upload{mutation:m.clone(),manifest};
        let missing=server.prepare_upload(u.clone())?;
        for i in missing.missing{let c=&u.manifest.chunks[i];server.accept_chunk(&m.id,i,&payload[c.offset as usize..c.offset as usize+c.len as usize],false)?;}
        let original=server.upload_path(&m.id)?;let candidate=server.upload_publish_path(&m.id)?;
        let description=server.upload_info(&m.id)?;let info=description.read()?;
        let original_id=file_key(&original,&fs::symlink_metadata(&original)?);
        let retained_alias=server.w.work.join(format!("publish-{}",digest(b"owned retained candidate fixture")));
        {
            let _upload=server.upload_lock(&m.id)?.write().unwrap();let db=server.db.lock().unwrap();
            let stage=server.prepare_independent_upload_publish(&u)?;
            let p=Pending{apply:Apply{path:m.path.clone(),old,new:m.entry.clone(),stage,backup:format!("retired-{}",new_id())},mutation:Some(m.clone())};
            db.prepare(&p)?;server.w.apply(&p.apply)?;
            assert!(db.pending()?.is_some()&&db.receipt(&m)?.is_none());
            assert_eq!(db.seq()?,seq);
        }
        let live_id=file_key(&live,&fs::symlink_metadata(&live)?);
        assert!(!live_id.is_empty()&&!original_id.is_empty()&&live_id!=original_id);
        assert_eq!(file_key(&candidate,&fs::symlink_metadata(&candidate)?),live_id);
        assert_eq!(fs::read(&live)?,payload);
        drop(server);
        // Only our own known fixture alias is moved and a new owned
        // create-new sentinel placed in this fixture at the old stage name.
        // Recover must not infer its ownership from the journal's name.
        let sentinel=b"unqualified stage name fixture";
        let candidate_bytes:&[u8]=if replaced{
            assert!(fs::symlink_metadata(&retained_alias).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound));
            fs::rename(&candidate,&retained_alias)?;
            let mut other=OpenOptions::new().write(true).create_new(true).open(&candidate)?;
            std::io::Write::write_all(&mut other,sentinel)?;other.sync_all()?;drop(other);
            assert_eq!(file_key(&retained_alias,&fs::symlink_metadata(&retained_alias)?),live_id);
            sentinel
        }else{payload};
        let observed_stage_id=file_key(&candidate,&fs::symlink_metadata(&candidate)?);
        assert!(!observed_stage_id.is_empty());
        if replaced{assert_ne!(observed_stage_id,live_id);}
        let server=Server::open(&root,&state,"owned-recovered-publish-cleanup-fixture".into())?;
        let ack={
            let db=server.db.lock().unwrap();
            assert!(db.pending()?.is_none());assert_eq!(db.seq()?,seq+1);
            db.receipt(&m)?.context("recovered exact ordinary receipt missing")?
        };
        assert!(ack.same(&m.entry));
        assert_eq!(server.prepare_upload(u.clone())?.committed,Some(ack.clone()));
        assert_eq!(server.commit_mutation(m.clone())?,ack);
        assert!(server.accept_chunk(&m.id,0,payload,false).is_err());
        server.cleanup_expired_upload(&m.id,0)?;
        assert_eq!(fs::read(&candidate)?,candidate_bytes);
        assert_eq!(file_key(&candidate,&fs::symlink_metadata(&candidate)?),observed_stage_id);
        assert_eq!(fs::read(&original)?,payload);
        assert_eq!(file_key(&original,&fs::symlink_metadata(&original)?),original_id);
        assert_eq!(description.read()?,info);
        assert_eq!(fs::read(&live)?,payload);
        assert_eq!(file_key(&live,&fs::symlink_metadata(&live)?),live_id);
        assert_eq!(fs::read(&neighbor)?,b"owned neighboring fixture");
        if replaced{assert_eq!(fs::read(&retained_alias)?,payload);}
        {
            let db=server.db.lock().unwrap();
            assert!(db.pending()?.is_none());assert_eq!(db.seq()?,seq+1);
            assert_eq!(db.receipt(&m)?,Some(ack));
        }
        drop(server);t.disable_cleanup(false);
    }
    Ok(())
}
#[cfg(test)]
#[test]
fn ordinary_upload_basis_read_race_classifies_only_confirmed_revision_change()->Result<()>{
    #[cfg(windows)]
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    let mut t=tempfile::tempdir()?;t.disable_cleanup(true);
    let root=t.path().join("root");let state=t.path().join("state");fs::create_dir(&root)?;
    let live=root.join("file.bin");let neighbor=root.join("neighbor.bin");
    fs::write(&neighbor,b"neighbor retained")?;
    let server=Server::open(&root,&state,"owned-basis-race-fixture".into())?;
    let make_upload=|label:&[u8],payload:&[u8]|->Result<Upload>{
        let manifest=manifest(payload)?;
        let db=server.db.lock().unwrap();
        Ok(Upload{mutation:Mutation{id:digest(label),path:"file.bin".into(),epoch:db.epoch()?,basis:db.entry("file.bin")?.revision,entry:manifest.entry()},manifest})
    };
    let fill=|u:&Upload,payload:&[u8]|->Result<()>{
        let missing=server.prepare_upload(u.clone())?;
        assert!(missing.committed.is_none());
        for i in missing.missing{let c=&u.manifest.chunks[i];server.accept_chunk(&u.mutation.id,i,&payload[c.offset as usize..c.offset as usize+c.len as usize],false)?;}
        Ok(())
    };
    let initial=b"owned initial exact bytes";
    let seed=make_upload(b"basis race seed",initial)?;
    fill(&seed,initial)?;
    server.commit_mutation(seed.mutation.clone())?;
    let winner_bytes=b"owned winning replacement";
    let loser=make_upload(b"basis race loser",b"owned losing candidate")?;
    let (epoch,seq)={let db=server.db.lock().unwrap();(db.epoch()?,db.seq()?)};
    let info=server.upload_info(&loser.mutation.id)?;
    #[cfg(windows)]
    {
        // On Windows, native_replacement_intent enforces a single active
        // replacement reservation per target. Exercise a competing delete
        // commit in the basis-read window, verify stale-revision classification
        // and loser stage retention, then expire loser and seed winner_bytes.
        let delete_winner=Mutation{id:digest(b"basis race delete winner"),path:"file.bin".into(),epoch:epoch.clone(),basis:loser.mutation.basis,entry:Entry::default()};
        let mut info_witness=None;
        let err=server.prepare_upload_with_basis_hook(loser.clone(),||{
            info_witness=Some(info.read()?);
            server.commit_mutation(delete_winner.clone())?;
            Ok(())
        }).err().context("stale basis unexpectedly prepared")?;
        assert_eq!(err.to_string(),"stale revision");
        let info_bytes=info_witness.context("race hook not reached")?;
        assert_eq!(info.read()?,info_bytes);
        assert_eq!(server_replacement_stage::operation_phase(&server.w,&loser.mutation.id,"file.bin")?,Some(-1));
        assert!(fs::symlink_metadata(&live).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound));
        {
            let db=server.db.lock().unwrap();
            assert_eq!(db.epoch()?,epoch);assert_eq!(db.seq()?,seq+1);
            assert!(db.pending()?.is_none()&&db.receipt(&loser.mutation)?.is_none());
            assert!(db.receipt(&delete_winner)?.is_some());
        }
        server.cleanup_expired_upload(&loser.mutation.id,0)?;
        let winner=make_upload(b"basis race winner",winner_bytes)?;
        fill(&winner,winner_bytes)?;
        server.commit_mutation(winner.mutation.clone())?;
    }
    #[cfg(not(windows))]
    {
        let winner=make_upload(b"basis race winner",winner_bytes)?;
        fill(&winner,winner_bytes)?;
        assert_eq!(winner.mutation.basis,loser.mutation.basis);
        let stage=server.upload_path(&loser.mutation.id)?;
        let mut witness=None;
        let err=server.prepare_upload_with_basis_hook(loser.clone(),||{
            witness=Some((file_key(&stage,&fs::symlink_metadata(&stage)?),fs::read(&stage)?,info.read()?));
            server.commit_mutation(winner.mutation.clone())?;
            Ok(())
        }).err().context("stale basis unexpectedly prepared")?;
        assert_eq!(err.to_string(),"stale revision");
        let (stage_id,stage_bytes,info_bytes)=witness.context("race hook not reached")?;
        assert!(!stage_id.is_empty());
        assert_eq!(file_key(&stage,&fs::symlink_metadata(&stage)?),stage_id);
        assert_eq!(fs::read(&stage)?,stage_bytes);assert_eq!(info.read()?,info_bytes);
        assert_eq!(fs::read(&live)?,winner_bytes);
        {
            let db=server.db.lock().unwrap();
            assert_eq!(db.epoch()?,epoch);assert_eq!(db.seq()?,seq+1);
            assert!(db.pending()?.is_none()&&db.receipt(&loser.mutation)?.is_none());
            assert!(db.receipt(&winner.mutation)?.is_some());
        }
    }
    // A same-revision ordinary open error must remain the original I/O
    // error, not an invented competing-client conflict. No external root.
    let same=make_upload(b"basis same revision",b"owned same revision candidate")?;
    let current={let db=server.db.lock().unwrap();db.entry("file.bin")?};
    server.manifest("file.bin",&current.hash)?;
    let saved=root.join("owned-saved-fixture.bin");
    let err=server.prepare_upload_with_basis_hook(same.clone(),||{fs::rename(&live,&saved)?;Ok(())})
        .err().context("missing basis unexpectedly prepared")?;
    assert_eq!(err.downcast_ref::<std::io::Error>().map(|e|e.kind()),Some(std::io::ErrorKind::NotFound));
    fs::rename(&saved,&live)?;
    let db=server.db.lock().unwrap();
    #[cfg(windows)] let expected_seq=seq+2;
    #[cfg(not(windows))] let expected_seq=seq+1;
    assert_eq!(db.epoch()?,epoch);assert_eq!(db.seq()?,expected_seq);
    assert_eq!(db.entry("file.bin")?,current);
    assert!(db.pending()?.is_none()&&db.receipt(&same.mutation)?.is_none());
    assert_eq!(fs::read(&live)?,winner_bytes);assert_eq!(fs::read(&neighbor)?,b"neighbor retained");
    drop(db);
    let mut prior_history=same.mutation.clone();prior_history.epoch="different-owned-fixture-epoch".into();
    assert_eq!(server.upload_basis_error(&prior_history,anyhow::anyhow!("original fixture error")).to_string(),"remote history changed");
    drop(server);t.disable_cleanup(false);
    Ok(())
}
#[cfg(test)]
#[test]
fn ordinary_quota_accounting_mismatch_rejects_before_reservation()->Result<()>{
    #[cfg(windows)]
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    let t=tempfile::tempdir()?;let root=t.path().join("files");let state=t.path().join("state");
    fs::create_dir(&root)?;
    let old=b"existing ordinary version";
    #[cfg(windows)]
    cloudsync_base::managed_local_security::fixture_create_owned_server_import(&t,old)?;
    #[cfg(not(windows))]
    fs::write(root.join("item.bin"),old)?;
    let neighbor=root.join("neighbor.bin");fs::write(&neighbor,b"keep")?;
    let policy=crate::storage::Policy{workspace_bytes:16,staging_bytes:5,..Default::default()};
    let owner=Server::open_with_policy(&root,&state,"ordinary-quota-mismatch".into(),policy.clone())?;
    let (epoch,base,seq,actual_used)={
        let db=owner.db.lock().unwrap();let e=db.entry("item.bin")?;
        ensure!(e.size==old.len() as u64,"wrong fixture indexed size");
        let used=crate::storage::live(&db)?;
        ensure!(used>policy.workspace_bytes,"expected existing over-quota workspace");
        crate::storage::check_live(&db,&policy,e.size,1)?;
        ensure!(crate::storage::check_live(&db,&policy,0,1).is_err(),"over-quota growth allowed");
        db.db.execute("UPDATE usage SET bytes=1 WHERE id=1",[])?;
        (db.epoch()?,e,db.seq()?,used)
    };
    let manifest=manifest(&b"new"[..])?;
    let mutation=Mutation{id:digest(b"quota mismatch operation"),path:"item.bin".into(),epoch,basis:base.revision,entry:manifest.entry()};
    let error=owner.prepare_upload(Upload{mutation:mutation.clone(),manifest}).err().context("mismatched quota accepted")?;
    ensure!(error.to_string()=="workspace usage accounting differs; retain existing data","quota guard did not stop before reservation: {error}");
    ensure!(!owner.upload_path(&mutation.id)?.exists()&&!owner.upload_info(&mutation.id)?.exists(),"reservation artifacts created");
    {
        let db=owner.db.lock().unwrap();
        ensure!(db.entry("item.bin")?==base&&db.seq()?==seq&&db.pending()?.is_none()&&db.receipt(&mutation)?.is_none(),"indexed baseline or receipt changed");
        ensure!(crate::storage::live(&db)?==1,"inconsistent usage silently repaired");
        db.db.execute("UPDATE usage SET bytes=?1 WHERE id=1",[actual_used as i64])?;
    }
    let stage=owner.w.work.join(format!("restore-{}","a".repeat(32)));
    fs::write(&stage,b"12345678")?;
    ensure!(crate::storage::staging(&owner.w)?==8,"unexpected staging fixture usage");
    crate::storage::check_stage(&owner.w,&policy,8,7)?;
    ensure!(crate::storage::check_stage(&owner.w,&policy,8,9).is_err(),"over-quota stage growth allowed");
    let err=crate::storage::check_stage(&owner.w,&policy,9,3).err().context("inconsistent stage usage admitted")?;
    ensure!(err.to_string()=="staging usage accounting differs; retain existing data","wrong stage guard error");
    ensure!(fs::read(&stage)?==b"12345678"&&fs::read(root.join("item.bin"))?==old&&fs::read(&neighbor)?==b"keep","fixture data changed");
    Ok(())
}

#[cfg(all(windows,test))]
#[test]
fn server_v2_absent_create_commit_and_fault_recovery_never_copy_or_adopt()->Result<()>{
    for mode in 0..4{
        let t=tempfile::tempdir()?;
        let root=t.path().join("root");let state=t.path().join("state");
        fs::create_dir(&root)?;
        let desired=b"owned v2 synthetic upload bytes";
        let manifest=manifest(&desired[..])?;
        // A whole second data candidate would exceed this exact quota.
        let policy=crate::storage::Policy{staging_bytes:desired.len() as u64,..Default::default()};
        let server=Server::open_with_policy(&root,&state,"single-stage-v2-fixture".into(),policy.clone())?;
        let (old,seq,epoch)={let db=server.db.lock().unwrap();(db.entry("new.bin")?,db.seq()?,db.epoch()?)};
        assert!(!old.exists());
        let m=Mutation{id:digest(format!("owned v2 native upload {mode}").as_bytes()),path:"new.bin".into(),epoch,basis:old.revision,entry:manifest.entry()};
        let u=Upload{mutation:m.clone(),manifest};
        let missing=server.prepare_upload(u.clone())?;
        for i in missing.missing{
            let part=&u.manifest.chunks[i];server.accept_chunk(&m.id,i,&desired[part.offset as usize..part.offset as usize+part.len as usize],false)?;
        }
        let original=server.upload_path(&m.id)?;
        let candidate=server.upload_publish_path(&m.id)?;
        let target=root.join("new.bin");
        let physical=cloudsync_base::managed_local_security::identity(&original,false)?;
        let acl=cloudsync_base::managed_local_security::acl_fingerprint(&original)?;
        if mode==0{
            let committed=server.commit_mutation(m.clone())?;
            let db=server.db.lock().unwrap();
            assert_eq!(db.receipt(&m)?,Some(committed));assert!(db.server_create_receipt(&m.id)?);
            assert!(db.pending()?.is_none());assert_eq!(db.seq()?,seq+1);
            assert!(!original.exists()&&!candidate.exists());
            assert_eq!(cloudsync_base::managed_local_security::identity(&target,false)?,physical);
            assert_eq!(cloudsync_base::managed_local_security::acl_fingerprint(&target)?,acl);
            assert_eq!(fs::read(&target)?,desired);
            continue
        }
        let p=Pending{apply:Apply{path:m.path.clone(),old,new:m.entry.clone(),stage:format!("single-stage-v2-{}",m.id),backup:String::new()},mutation:Some(m.clone())};
        let owner=server.upload_state()?.get(&u.mutation.id)?.context("fixture stage binding missing")?;
        let intent=server_single_stage::prepare_new_create(&server.w,&p,&u.manifest,owner.owner.as_ref())?;
        {
            let db=server.db.lock().unwrap();
            db.prepare_server_create(&p,&intent)?;
            assert!(db.pending()?.is_some());assert!(db.receipt(&m)?.is_none());
        }
        assert!(original.exists()&&!candidate.exists());
        if mode==2{
            server_single_stage::apply_new_create(&server.w,&p,&intent)?;
            assert!(!original.exists()&&!candidate.exists());
            assert_eq!(cloudsync_base::managed_local_security::identity(&target,false)?,physical);
        }
        if mode==3{
            // Same bytes at a different physical generation cannot authorize
            // a receipt or overwrite. The original upload stays present.
            cloudsync_base::managed_local_security::fixture_write_owned_file(&target,desired)?;
            let foreign=cloudsync_base::managed_local_security::identity(&target,false)?;
            assert_ne!(foreign,physical);
            let mut db=server.db.lock().unwrap();
            assert!(db.recover(&server.w).is_err());
            assert!(db.pending()?.is_some());assert!(db.receipt(&m)?.is_none());
            assert_eq!(cloudsync_base::managed_local_security::identity(&target,false)?,foreign);
            assert_eq!(cloudsync_base::managed_local_security::identity(&original,false)?,physical);
            assert_eq!(fs::read(&original)?,desired);assert!(!candidate.exists());
            continue
        }
        // Real restart from the tagged intent before move, or after
        // the move but before receipt/index commit.
        drop(server);
        let reopened=Server::open_with_policy(&root,&state,"single-stage-v2-fixture".into(),policy)?;
        let db=reopened.db.lock().unwrap();
        assert!(db.pending()?.is_none());assert!(db.receipt(&m)?.is_some());assert!(db.server_create_receipt(&m.id)?);
        assert_eq!(db.seq()?,seq+1);assert!(!original.exists()&&!candidate.exists());
        assert_eq!(cloudsync_base::managed_local_security::identity(&target,false)?,physical);
        assert_eq!(cloudsync_base::managed_local_security::acl_fingerprint(&target)?,acl);
        assert_eq!(fs::read(&target)?,desired);
    }
    Ok(())
}

#[cfg(all(windows,test))]
#[test]
fn server_v2_fresh_create_64mib_exact_quota_same_inode()->Result<()>{
    let t=tempfile::tempdir()?;let root=t.path().join("root");let state=t.path().join("state");
    fs::create_dir(&root)?;
    let client_source=t.path().join("synthetic-client.bin");
    let mut file=File::create(&client_source)?;
    let mut block=vec![0u8;1024*1024];let mut seed=0x8c44d961u32;
    for _ in 0..64{
        for chunk in block.chunks_exact_mut(4){
            seed^=seed<<13;seed^=seed>>17;seed^=seed<<5;chunk.copy_from_slice(&seed.to_le_bytes());
        }
        std::io::Write::write_all(&mut file,&block)?;
    }
    file.sync_all()?;drop(file);
    let manifest=manifest(cloudsync_transfer_io::file::input(&File::open(&client_source)?)?)?;
    assert_eq!(manifest.size,64*1024*1024);
    let server=Server::open_with_policy(&root,&state,"v2-real-size-fixture".into(),
        crate::storage::Policy{staging_bytes:manifest.size,..Default::default()})?;
    let (old,epoch)={let db=server.db.lock().unwrap();(db.entry("new.bin")?,db.epoch()?)};
    let m=Mutation{id:digest(b"v2 production-sized synthetic upload"),path:"new.bin".into(),epoch,basis:old.revision,entry:manifest.entry()};
    let u=Upload{mutation:m.clone(),manifest};
    let missing=server.prepare_upload(u.clone())?;
    let mut client=File::open(&client_source)?;
    for i in missing.missing{
        let bytes=read_chunk(&mut client,&u.manifest.chunks[i])?;
        server.accept_chunk(&m.id,i,&bytes,false)?;
    }
    drop(client);
    let stage=server.upload_path(&m.id)?;let candidate=server.upload_publish_path(&m.id)?;
    let id=cloudsync_base::managed_local_security::identity(&stage,false)?;
    let acl=cloudsync_base::managed_local_security::acl_fingerprint(&stage)?;
    let ack=server.commit_mutation(m.clone())?;
    assert_eq!(ack.hash,u.manifest.hash);
    let target=root.join("new.bin");
    assert_eq!(cloudsync_base::managed_local_security::identity(&target,false)?,id);
    assert_eq!(cloudsync_base::managed_local_security::acl_fingerprint(&target)?,acl);
    verify_manifest(&target,&u.manifest)?;
    assert!(!stage.exists()&&!candidate.exists());
    let db=server.db.lock().unwrap();
    assert!(db.server_create_receipt(&m.id)?&&db.pending()?.is_none());
    Ok(())
}

#[cfg(all(test,windows))]
#[test]
fn server_upload_state_db_reservation_and_foreign_generation_hold()->Result<()>{
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    let t=tempfile::tempdir()?;let root=t.path().join("root");let state=t.path().join("state");
    fs::create_dir(&root)?;
    let open=||Server::open(&root,&state,"server-state-db-generation-fixture".into());
    let server=open()?;
    let bytes=b"exact same body cannot authorize a foreign stage";
    let manifest=manifest(&bytes[..])?;
    let mutation=Mutation{id:digest(b"state-db-owned-generation"),path:"file.bin".into(),
        epoch:server.db.lock().unwrap().epoch()?,basis:0,entry:manifest.entry()};
    let upload=Upload{mutation:mutation.clone(),manifest};
    // Crash before physical CREATE_NEW. Resume exact reservation after reopen.
    let meta=server.upload_state()?.reserve(&upload)?;
    assert!(!meta.ready&&meta.owner.is_none());
    let stage=server.upload_path(&mutation.id)?;
    assert!(!stage.exists());
    assert!(state.join("state.db").exists()||server.w.state.join("state.db").exists());
    assert!(!server.w.work.join(format!("upload-{}.json",mutation.id)).exists());
    drop(server);
    let server=open()?;
    // Crash after creation but before binding: same bytes do not authorize.
    fs::write(&stage,bytes)?;
    let foreign=server_upload_state::StageOwner::from_handle(&File::open(&stage)?)?;
    assert!(server.prepare_upload(upload.clone()).is_err());
    server.cleanup_expired_upload(&mutation.id,0)?;
    foreign.verify(&File::open(&stage)?)?;
    assert!(server.upload_state()?.get(&mutation.id)?.is_some());
    // Remove only this fixture-created foreign leaf, then resume reservation.
    fs::remove_file(&stage)?;
    let missing=server.prepare_upload(upload.clone())?;
    for i in missing.missing{
        let c=&upload.manifest.chunks[i];
        server.accept_chunk(&mutation.id,i,&bytes[c.offset as usize..c.offset as usize+c.len as usize],false)?;
    }
    let owner=server.upload_state()?.get(&mutation.id)?.context("missing DB binding")?.owner.context("unbound DB stage")?;
    owner.verify(&File::open(&stage)?)?;
    let old=server.w.work.join("owned-generation-fixture-previous");
    fs::rename(&stage,&old)?;fs::write(&stage,bytes)?;
    let replacement=server_upload_state::StageOwner::from_handle(&File::open(&stage)?)?;
    assert_ne!(owner,replacement);
    assert!(server.prepare_upload(upload.clone()).is_err());
    assert!(server.accept_chunk(&mutation.id,0,bytes,false).is_err());
    assert!(server.commit_mutation(mutation.clone()).is_err());
    server.cleanup_expired_upload(&mutation.id,0)?;
    replacement.verify(&File::open(&stage)?)?;
    owner.verify(&File::open(&old)?)?;
    assert!(!root.join("file.bin").exists());
    assert!(server.db.lock().unwrap().receipt(&mutation)?.is_none());
    assert!(server.upload_state()?.get(&mutation.id)?.is_some());
    Ok(())
}


#[cfg(all(test,windows))]
#[test]
#[ignore="real native 512 MiB same-stage replacement acceptance"]
fn server_v3_live_prepare_chunk_commit_512mib_keeps_exact_native_inodes()->Result<()>{
    use std::io::Write as _;
    let t=tempfile::tempdir()?;let root=t.path().join("root");let state=t.path().join("state");
    fs::create_dir(&root)?;
    let active=root.join("item.bin");
    let mut old_writer=File::create(&active)?;
    let old_block=vec![0x29;MAX_CHUNK];
    for _ in 0..512{old_writer.write_all(&old_block)?;}
    old_writer.sync_all()?;drop(old_writer);
    let prior=cloudsync_base::managed_local_security::full_file_identity_handle(&File::open(&active)?)?;
    let policy=crate::storage::Policy{staging_bytes:(512*MAX_CHUNK) as u64,..Default::default()};
    let server=Server::open_with_policy(&root,&state,"owned-server-v3-live-fixture".into(),policy)?;
    let(epoch,old)={let db=server.db.lock().unwrap();(db.epoch()?,db.entry("item.bin")?)};
    let block=vec![0x7b;MAX_CHUNK];let hash=digest(&block);
    let mut whole=blake3::Hasher::new();let mut chunks=Vec::new();
    for n in 0..512u64{whole.update(&block);chunks.push(Chunk{offset:n*MAX_CHUNK as u64,len:MAX_CHUNK as u32,hash:hash.clone()});}
    let manifest=Manifest{size:(512*MAX_CHUNK) as u64,hash:whole.finalize().to_hex().to_string(),chunks};
    let mutation=Mutation{id:digest(b"native-v3-live-owned-fixture-op"),path:"item.bin".into(),epoch,basis:old.revision,entry:manifest.entry()};
    let upload=Upload{mutation:mutation.clone(),manifest:manifest.clone()};
    let missing=server.prepare_upload(upload.clone())?;
    assert_eq!(missing.missing.len(),512);
    let stage=root.join(format!(".cloudsync-localapply-stage-{}.tmp",mutation.id));
    let native=cloudsync_base::managed_local_security::full_file_identity_handle(&File::open(&stage)?)?;
    assert_ne!(native,prior);
    assert!(!server.upload_path(&mutation.id)?.exists());assert!(!server.upload_publish_path(&mutation.id)?.exists());
    assert_eq!(crate::storage::staging(&server.w)?,manifest.size);
    for i in &missing.missing[..3]{server.accept_chunk(&mutation.id,*i,&block,false)?;}
    let missing=server.prepare_upload(upload)?;
    assert_eq!(missing.missing.len(),509);
    assert_eq!(cloudsync_base::managed_local_security::full_file_identity_handle(&File::open(&stage)?)?,native);
    for i in missing.missing{server.accept_chunk(&mutation.id,i,&block,false)?;}
    let result=server.commit_mutation(mutation.clone())?;
    assert_eq!(result.hash,manifest.hash);
    assert_eq!(cloudsync_base::managed_local_security::full_file_identity_handle(&File::open(&active)?)?,native);
    let history=crate::storage::list(&server.db.lock().unwrap(),Some("item.bin"),None,10)?;
    assert_eq!(history.len(),1);
    assert_eq!(cloudsync_base::managed_local_security::full_file_identity_handle(&File::open(server.w.work.join(format!("retired-{}",history[0].id)))?)?,prior);
    assert!(!stage.exists());assert!(!server.upload_path(&mutation.id)?.exists());assert!(!server.upload_publish_path(&mutation.id)?.exists());
    assert_eq!(crate::storage::staging(&server.w)?,0);
    assert_eq!(server.commit_mutation(mutation)?.hash,manifest.hash);
    Ok(())
}

// Publication outside Windows, stopped by a crash or a folder in the way.
#[cfg(all(test,not(windows)))]
fn send_fixture_upload(server:&Server,path:&str,data:&[u8])->Result<Upload>{
    let (old,epoch)={let db=server.db.lock().unwrap();(db.entry(path)?,db.epoch()?)};
    let manifest=manifest(data)?;
    let u=Upload{mutation:Mutation{id:digest(new_id().as_bytes()),path:path.into(),epoch,basis:old.revision,entry:manifest.entry()},manifest};
    for i in server.prepare_upload(u.clone())?.missing{
        let c=&u.manifest.chunks[i];
        server.accept_chunk(&u.mutation.id,i,&data[c.offset as usize..][..c.len as usize],false)?;
    }
    Ok(u)
}
#[cfg(all(test,not(windows)))]
#[test]
fn a_crash_while_publishing_an_upload_leaves_one_version_after_a_restart()->Result<()>{
    for journaled in [false,true]{
        let t=tempfile::tempdir()?;let root=t.path().join("root");let state=t.path().join("state");
        fs::create_dir(&root)?;let live=root.join("item.bin");fs::write(&live,b"before")?;
        let server=Server::open(&root,&state,"owned-publish-crash-fixture".into())?;
        let u=send_fixture_upload(&server,"item.bin",b"wanted")?;
        {
            let db=server.db.lock().unwrap();let old=db.entry("item.bin")?;
            let stage=server.prepare_independent_upload_publish(&u)?;
            if journaled{db.prepare(&Pending{apply:Apply{path:"item.bin".into(),old,new:u.mutation.entry.clone(),
                stage,backup:format!("retired-{}",new_id())},mutation:Some(u.mutation.clone())})?;}
        }
        assert_eq!(fs::read(&live)?,b"before");
        drop(server);
        let server=Server::open(&root,&state,"owned-publish-crash-fixture".into())?;
        let history=||crate::storage::list(&server.db.lock().unwrap(),Some("item.bin"),None,10);
        assert!(server.db.lock().unwrap().pending()?.is_none());
        if journaled{
            // The restart finished it; a repeated request gets the same answer.
            assert_eq!(fs::read(&live)?,b"wanted");assert_eq!(history()?.len(),1);
            let receipt=server.db.lock().unwrap().receipt(&u.mutation)?;assert!(receipt.is_some());
            assert_eq!(server.prepare_upload(u.clone())?.committed,receipt);
            assert_eq!(Some(server.commit_mutation(u.mutation.clone())?),receipt);
            assert_eq!(history()?.len(),1);
        }else{
            // Nothing was decided: the old version stays and this request is held.
            assert_eq!(fs::read(&live)?,b"before");assert!(history()?.is_empty());
            let error=server.prepare_upload(u.clone()).err().context("unowned candidate adopted")?;
            assert!(format!("{error:#}").contains("upload publication candidate retained"),"{error:#}");
        }
        let next=send_fixture_upload(&server,"item.bin",b"later")?;
        server.commit_mutation(next.mutation)?;assert_eq!(fs::read(&live)?,b"later");
    }
    Ok(())
}
#[cfg(all(test,not(windows)))]
#[test]
fn an_uploaded_file_replaces_only_an_empty_folder()->Result<()>{
    for child in [false,true]{
        let t=tempfile::tempdir()?;let root=t.path().join("root");fs::create_dir_all(root.join("item"))?;
        #[cfg(unix)] fs::set_permissions(&root,<fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o755))?;
        if child{fs::write(root.join("item/child"),b"child")?;}
        let server=Server::open(&root,&t.path().join("state"),"owned-folder-fixture".into())?;
        let u=send_fixture_upload(&server,"item",b"file")?;
        let result=server.commit_mutation(u.mutation.clone());
        if child{
            let error=result.err().context("folder with content was replaced")?;
            assert_eq!(error.downcast_ref::<std::io::Error>().map(std::io::Error::kind),Some(std::io::ErrorKind::DirectoryNotEmpty),"{error:#}");
        }else{result?;assert_eq!(fs::read(root.join("item"))?,b"file");}
        // The refused one does not block the next upload.
        let next=send_fixture_upload(&server,"other",b"x")?;server.commit_mutation(next.mutation)?;
        assert!(server.db.lock().unwrap().pending()?.is_none());
        if child{assert_eq!(fs::read(root.join("item/child"))?,b"child");assert!(server.db.lock().unwrap().receipt(&u.mutation)?.is_none());}
    }
    Ok(())
}

#[cfg(all(test,any(target_os="linux",target_os="macos")))]
#[test]
#[ignore="real Unix 512 MiB single-stage absent-create acceptance"]
fn server_unix_single_stage_real_512mib_new_inode_without_publish_copy()->Result<()>{
    use std::os::unix::fs::{MetadataExt,PermissionsExt};
    let t=tempfile::tempdir()?;let root=t.path().join("root");let state=t.path().join("state");
    fs::create_dir(&root)?;
    fs::set_permissions(&root,fs::Permissions::from_mode(0o755))?;
    let policy=crate::storage::Policy{staging_bytes:(512*MAX_CHUNK)as u64,..Default::default()};
    let server=Server::open_with_policy(&root,&state,"owned-server-unix-single-stage-fixture".into(),policy)?;
    let mut blocks=Vec::with_capacity(512);
    let mut whole=blake3::Hasher::new();let mut chunks=Vec::new();
    let mut seed=0x8c44d961u32;
    for n in 0..512u64{
        let mut block=vec![0u8;MAX_CHUNK];
        for chunk in block.chunks_exact_mut(4){
            seed^=seed<<13;seed^=seed>>17;seed^=seed<<5;
            chunk.copy_from_slice(&seed.to_le_bytes());
        }
        let hash=digest(&block);
        whole.update(&block);
        chunks.push(Chunk{offset:n*MAX_CHUNK as u64,len:MAX_CHUNK as u32,hash});
        blocks.push(block);
    }
    let manifest=Manifest{size:(512*MAX_CHUNK)as u64,hash:whole.finalize().to_hex().to_string(),chunks};
    let (epoch,old)={let db=server.db.lock().unwrap();(db.epoch()?,db.entry("item.bin")?)};
    assert!(!old.exists());
    let m=Mutation{id:digest(b"unix-single-stage-512mib-op"),path:"item.bin".into(),epoch,basis:old.revision,entry:manifest.entry()};
    let u=Upload{mutation:m.clone(),manifest:manifest.clone()};
    let missing=server.prepare_upload(u.clone())?;assert_eq!(missing.missing.len(),512);
    let stage=server.upload_path(&m.id)?;
    let native=fs::metadata(&stage)?;
    assert_eq!(native.len(),manifest.size);assert_eq!(native.nlink(),1);
    for i in missing.missing{server.accept_chunk(&m.id,i,&blocks[i],false)?;}
    drop(blocks);
    assert_eq!(crate::storage::staging(&server.w)?,manifest.size);
    assert!(!server.upload_publish_path(&m.id)?.exists());
    let got=server.commit_mutation(m.clone())?;
    assert_eq!(got.hash,manifest.hash);
    let visible=fs::metadata(root.join("item.bin"))?;
    assert_eq!((native.dev(),native.ino(),visible.len(),visible.nlink()),(visible.dev(),visible.ino(),manifest.size,1));
    verify_manifest(&root.join("item.bin"),&manifest)?;
    assert!(!stage.exists()&&!server.upload_publish_path(&m.id)?.exists());
    assert_eq!(crate::storage::staging(&server.w)?,0);
    let db=server.db.lock().unwrap();assert!(db.server_create_receipt(&m.id)?&&db.pending()?.is_none());
    assert_eq!(db.receipt(&m)?,Some(got));drop(db);
    assert_eq!(server.commit_mutation(m)?.hash,manifest.hash);
    Ok(())
}

#[cfg(all(test,any(target_os="linux",target_os="macos")))]
#[test]
fn server_unix_single_stage_real_restart_before_and_after_rename_and_foreign_hold()->Result<()>{
    use std::os::unix::fs::{MetadataExt,PermissionsExt};
    use server_single_stage::{arm_test_unix_create_cut,TestUnixCreateCut};
    for mode in [0,1,2,3,4,5]{
        let t=tempfile::tempdir()?;let root=t.path().join("root");let state=t.path().join("state");
        fs::create_dir(&root)?;
        fs::set_permissions(&root,fs::Permissions::from_mode(0o755))?;
        let server=Server::open(&root,&state,"owned-unix-single-stage-restart".into())?;
        let u=send_fixture_upload(&server,"item.bin",b"owned bytes")?;
        let stage=server.upload_path(&u.mutation.id)?;let native=fs::metadata(&stage)?;
        let target=root.join("item.bin");
        {
            let db=server.db.lock().unwrap();let old=db.entry("item.bin")?;
            let metadata=server.upload_state()?.get(&u.mutation.id)?.context("owned upload metadata absent")?;
            let p=Pending{apply:Apply{path:"item.bin".into(),old,new:u.mutation.entry.clone(),
                stage:format!("single-stage-v2-{}",u.mutation.id),backup:String::new()},mutation:Some(u.mutation.clone())};
            let intent=server_single_stage::prepare_new_create(&server.w,&p,&u.manifest,metadata.owner.as_ref())?;
            cloudsync_engine::catalog::store(&db.db,std::slice::from_ref(&u.manifest))?;
            db.prepare_server_create(&p,&intent)?;
            if mode==1{server_single_stage::apply_new_create(&server.w,&p,&intent)?;}
            if mode>=3{
                // Dispatch the real same-volume rename then stop before either
                // parent fsync. Not a power-loss simulation or durability claim.
                arm_test_unix_create_cut(TestUnixCreateCut::AfterRename);
                let error=server_single_stage::apply_new_create(&server.w,&p,&intent).unwrap_err();
                assert!(format!("{error:#}").contains("fixture simulated interruption"));
                assert!(!stage.exists()&&fs::metadata(&target)?.ino()==native.ino());
                assert!(db.receipt(&u.mutation)?.is_none()&&db.pending()?.is_some());
                if mode==4{fs::write(&target,b"other bytes")?;}
                if mode==5{
                    fs::rename(&target,root.join("kept-original"))?;
                    fs::write(&target,b"owned bytes")?;
                }
            }
            if mode==2{
                fs::write(&target,b"owned bytes")?;
                assert!(server_single_stage::apply_new_create(&server.w,&p,&intent).is_err());
                assert_eq!(fs::metadata(&stage)?.ino(),native.ino());
                assert_ne!(fs::metadata(&target)?.ino(),native.ino());
                assert!(db.receipt(&u.mutation)?.is_none()&&db.pending()?.is_some());
            }
        }
        drop(server);
        if mode>=3{
            if mode==3{
                arm_test_unix_create_cut(TestUnixCreateCut::BeforeRecoveryTargetSync);
                let error=Server::open(&root,&state,"owned-unix-single-stage-restart".into()).err().context("recovery unexpectedly acknowledged unsynced target")?;
                assert!(format!("{error:#}").contains("fixture simulated interruption"));
            }else{
                assert!(Server::open(&root,&state,"owned-unix-single-stage-restart".into()).is_err());
            }
            // Read only actual durable index state after failed reopen. No
            // receipt may authorize a later mutation or clean retained names.
            let db=rusqlite::Connection::open_with_flags(state.join("index.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            assert!(!db.query_row("SELECT EXISTS(SELECT 1 FROM receipts WHERE id=?1)",[&u.mutation.id],|r|r.get::<_,bool>(0))?);
            assert!(db.query_row("SELECT EXISTS(SELECT 1 FROM meta WHERE key='pending')",[],|r|r.get::<_,bool>(0))?);
            drop(db);
            assert!(!stage.exists());
            if mode==4{assert_eq!(fs::read(&target)?,b"other bytes");assert_eq!(fs::metadata(&target)?.ino(),native.ino());continue;}
            if mode==5{
                assert_eq!(fs::read(&target)?,b"owned bytes");assert_ne!(fs::metadata(&target)?.ino(),native.ino());
                assert_eq!(fs::metadata(root.join("kept-original"))?.ino(),native.ino());continue;
            }
            // Mode 3 now retries normally: both real held directory syncs
            // and actual final B3/identity must precede a durable receipt.
        }
        if mode==2{
            assert!(Server::open(&root,&state,"owned-unix-single-stage-restart".into()).is_err());
            assert_eq!(fs::read(&stage)?,b"owned bytes");assert_eq!(fs::read(&target)?,b"owned bytes");
            assert_eq!(fs::metadata(&stage)?.ino(),native.ino());assert_ne!(fs::metadata(&target)?.ino(),native.ino());
        }else{
            let server=Server::open(&root,&state,"owned-unix-single-stage-restart".into())?;
            assert_eq!(fs::read(&target)?,b"owned bytes");assert!(!stage.exists());
            assert_eq!(fs::metadata(&target)?.ino(),native.ino());
            let db=server.db.lock().unwrap();
            assert!(db.server_create_receipt(&u.mutation.id)?&&db.pending()?.is_none());
            assert!(db.receipt(&u.mutation)?.is_some());
        }
    }
    Ok(())
}

#[cfg(all(test,any(target_os="linux",target_os="macos")))]
#[test]
fn server_unix_single_stage_concurrent_create_symlink_dir_and_unknown_commit_hold()->Result<()>{
    use std::os::unix::fs::{MetadataExt,PermissionsExt};
    // 1. Concurrent create at destination before apply_new_create: no-clobber preserves both.
    {
        let t=tempfile::tempdir()?;let root=t.path().join("root");let state=t.path().join("state");
        fs::create_dir(&root)?;fs::set_permissions(&root,fs::Permissions::from_mode(0o755))?;
        let server=Server::open(&root,&state,"unix-concurrent-create".into())?;
        let u=send_fixture_upload(&server,"race.bin",b"uploaded")?;
        let stage=server.upload_path(&u.mutation.id)?;let stage_ino=fs::metadata(&stage)?.ino();
        let target=root.join("race.bin");
        let db=server.db.lock().unwrap();let old=db.entry("race.bin")?;
        let meta=server.upload_state()?.get(&u.mutation.id)?.context("upload meta absent")?;
        let p=Pending{apply:Apply{path:"race.bin".into(),old,new:u.mutation.entry.clone(),
            stage:format!("single-stage-v2-{}",u.mutation.id),backup:String::new()},mutation:Some(u.mutation.clone())};
        let intent=server_single_stage::prepare_new_create(&server.w,&p,&u.manifest,meta.owner.as_ref())?;
        fs::write(&target,b"concurrent")?;
        assert!(server_single_stage::apply_new_create(&server.w,&p,&intent).is_err());
        assert_eq!(fs::read(&target)?,b"concurrent");
        assert_eq!(fs::metadata(&stage)?.ino(),stage_ino);
    }
    // 2. Directory or symlink at destination before apply_new_create: refused, untouched.
    for is_symlink in [false,true]{
        let t=tempfile::tempdir()?;let root=t.path().join("root");let state=t.path().join("state");
        fs::create_dir(&root)?;fs::set_permissions(&root,fs::Permissions::from_mode(0o755))?;
        let server=Server::open(&root,&state,"unix-dir-symlink-hold".into())?;
        let u=send_fixture_upload(&server,"slot",b"uploaded")?;
        let target=root.join("slot");
        let db=server.db.lock().unwrap();let old=db.entry("slot")?;
        let meta=server.upload_state()?.get(&u.mutation.id)?.context("upload meta absent")?;
        let p=Pending{apply:Apply{path:"slot".into(),old,new:u.mutation.entry.clone(),
            stage:format!("single-stage-v2-{}",u.mutation.id),backup:String::new()},mutation:Some(u.mutation.clone())};
        let intent=server_single_stage::prepare_new_create(&server.w,&p,&u.manifest,meta.owner.as_ref())?;
        if is_symlink{
            let outside=t.path().join("outside");fs::write(&outside,b"outside")?;
            std::os::unix::fs::symlink(&outside,&target)?;
        }else{
            fs::create_dir(&target)?;fs::write(target.join("keep"),b"keep")?;
        }
        assert!(server_single_stage::apply_new_create(&server.w,&p,&intent).is_err());
        if is_symlink{assert!(fs::symlink_metadata(&target)?.file_type().is_symlink());}
        else{assert_eq!(fs::read(target.join("keep"))?,b"keep");}
    }
    // 3. Unknown commit: stage name recreated after rename holds and is never unlinked.
    {
        let t=tempfile::tempdir()?;let root=t.path().join("root");let state=t.path().join("state");
        fs::create_dir(&root)?;fs::set_permissions(&root,fs::Permissions::from_mode(0o755))?;
        let server=Server::open(&root,&state,"unix-unknown-commit-hold".into())?;
        let u=send_fixture_upload(&server,"doc.bin",b"payload")?;
        let stage=server.upload_path(&u.mutation.id)?;let native_ino=fs::metadata(&stage)?.ino();
        let target=root.join("doc.bin");
        {
            let db=server.db.lock().unwrap();let old=db.entry("doc.bin")?;
            let meta=server.upload_state()?.get(&u.mutation.id)?.context("upload meta absent")?;
            let p=Pending{apply:Apply{path:"doc.bin".into(),old,new:u.mutation.entry.clone(),
                stage:format!("single-stage-v2-{}",u.mutation.id),backup:String::new()},mutation:Some(u.mutation.clone())};
            let intent=server_single_stage::prepare_new_create(&server.w,&p,&u.manifest,meta.owner.as_ref())?;
            db.prepare_server_create(&p,&intent)?;
            server_single_stage::apply_new_create(&server.w,&p,&intent)?;
            // Foreign file recreates the old upload stage name before finish_pending.
            fs::write(&stage,b"payload")?;
            assert_ne!(fs::metadata(&stage)?.ino(),native_ino);
            assert!(server_single_stage::verify_new_create(&server.w,&p,&intent,&server.w.inspect("doc.bin",None,true)?).is_err());
        }
        drop(server);
        assert!(Server::open(&root,&state,"unix-unknown-commit-hold".into()).is_err());
        assert_eq!(fs::metadata(&target)?.ino(),native_ino);
        assert!(stage.exists());
    }
    // 4. Group-writable parent directory refuses publication and retains stage.
    {
        let t=tempfile::tempdir()?;let root=t.path().join("root");let state=t.path().join("state");
        fs::create_dir(&root)?;fs::set_permissions(&root,fs::Permissions::from_mode(0o755))?;
        fs::create_dir(root.join("shared"))?;
        fs::set_permissions(root.join("shared"),fs::Permissions::from_mode(0o775))?;
        let server=Server::open(&root,&state,"unix-gw-parent-hold".into())?;
        let u=send_fixture_upload(&server,"shared/item.bin",b"data")?;
        assert!(server.commit_mutation(u.mutation.clone()).is_err());
        assert!(!root.join("shared/item.bin").exists());
        assert!(server.upload_path(&u.mutation.id)?.exists());
    }
    // 5. Ordinary Unix workspace existing-target overwrite MUST HOLD at qualification gate.
    {
        use cloudsync_base::model::unix_native_retirement::{
            qualify_unix_in_place_retirement,UnixOverwriteHoldReason,UnixOverwriteQualification,UnixTargetIsolation,
        };
        let t=tempfile::tempdir()?;let root=t.path().join("root");let state=t.path().join("state");
        fs::create_dir(&root)?;fs::set_permissions(&root,fs::Permissions::from_mode(0o755))?;
        fs::write(root.join("existing.bin"),b"v1")?;
        let server=Server::open(&root,&state,"unix-overwrite-gate-hold".into())?;
        let old=server.db.lock().unwrap().entry("existing.bin")?;
        assert_eq!(
            qualify_unix_in_place_retirement(&server.w,"existing.bin",&old,UnixTargetIsolation::OrdinarySharedUid)?,
            UnixOverwriteQualification::Hold(UnixOverwriteHoldReason::NoAtomicTargetIdentityCas)
        );
    }
    Ok(())
}
