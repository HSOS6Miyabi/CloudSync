use cloudsync_engine::{cloud::Provider,index::*};
use cloudsync_base::{model::*,observer::{Observer,Scan},transfer};
use crate::server::{Missing,Upload};
use anyhow::{ensure,Context,Result};
use cloudsync_base::transfer::explorer::{display as display_transfer, DisplayPhase};
use reqwest::Client as Http;
use cloudsync_transfer_io::http::{Response, RequestIo};
use cloudsync_transfer_io::http_security::{reqwest12_builder,send_read12};
use cloudsync_base::storage_config::ConnectionSecurity;

pub use cloudsync_engine::pause_hydration::pause_active;
use cloudsync_engine::pause_hydration::unix_seconds;
use cloudsync_base::transfer::{bounded_chunk,native_http_read,native_terminal_response};
#[cfg(test)] use cloudsync_engine::pause_hydration::pause_value_active_at;
fn native_http_once(request:reqwest::RequestBuilder)->Result<Response>{
    native_terminal_response(request.send_io()?)
}

#[cfg(test)]
#[test]
fn native_http_policy_preserves_anonymous_reads_and_never_replays_mutations()->Result<()>{
    use std::{io::{Read,Write},net::TcpListener,thread,time::Instant};
    fn fixture(responses:Vec<String>)->Result<(String,thread::JoinHandle<Vec<String>>)>{
        let listener=TcpListener::bind(("127.0.0.1",0))?;
        listener.set_nonblocking(true)?;
        let url=format!("http://{}",listener.local_addr()?);
        let join=thread::spawn(move||{
            let mut captured=Vec::new();
            for response in responses{
                let deadline=Instant::now()+Duration::from_secs(5);
                let mut socket=loop{
                    match listener.accept(){
                        Ok((s,_))=>break s,
                        Err(e) if e.kind()==std::io::ErrorKind::WouldBlock&&Instant::now()<deadline=>thread::sleep(Duration::from_millis(5)),
                        Err(e)=>panic!("owned Native fixture accept: {e}"),
                    }
                };
                socket.set_nonblocking(false).unwrap();
                socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut buf=Vec::new();
                let mut byte=[0;1];
                while !buf.ends_with(b"\r\n\r\n"){
                    socket.read_exact(&mut byte).unwrap();
                    buf.push(byte[0]);assert!(buf.len()<16384);
                }
                let header=String::from_utf8(buf).unwrap();
                let len=header.lines().filter_map(|line|line.split_once(':')).find_map(|(k,v)|
                    k.eq_ignore_ascii_case("content-length").then(||v.trim().parse::<usize>().unwrap())).unwrap_or(0);
                assert!(len<=4096);
                socket.read_exact(&mut vec![0;len]).unwrap();
                captured.push(header);
                socket.write_all(response.as_bytes()).unwrap();
            }
            captured
        });
        Ok((url,join))
    }
    fn redirect(location:&str)->String{format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")}
    fn okay()->String{"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".into()}
    fn auth(header:&str)->bool{header.lines().any(|line|line.split_once(':').is_some_and(|(k,v)|k.eq_ignore_ascii_case("authorization")&&v.trim()=="Bearer dummy-native-token"))}
    let default=ConnectionSecurity::default();
    for forward in [false,true]{
        let policy=ConnectionSecurity{allow_credential_forwarding:forward,..default};
        let client=reqwest12_builder(policy).no_proxy().timeout(Duration::from_secs(5)).build()?;
        let (url,join)=fixture(vec![redirect("/next"),okay()])?;
        let response=native_http_read(&client,client.get(format!("{url}/snapshot")).bearer_auth("dummy-native-token"),policy)?;
        assert_eq!(response.status(),reqwest::StatusCode::OK);
        let logs=join.join().unwrap();
        assert!(auth(&logs[0]));assert_eq!(auth(&logs[1]),forward);
    }
    let disabled=ConnectionSecurity{follow_redirects:false,..default};
    let client=reqwest12_builder(disabled).no_proxy().timeout(Duration::from_secs(5)).build()?;
    let (url,join)=fixture(vec![redirect("/not-followed")])?;
    assert!(native_http_read(&client,client.get(format!("{url}/snapshot")).bearer_auth("dummy-native-token"),disabled).is_err());
    assert_eq!(join.join().unwrap().len(),1);

    let not_admitted=TcpListener::bind(("127.0.0.1",0))?;
    not_admitted.set_nonblocking(true)?;
    let (url,join)=fixture(vec![redirect(&format!("http://{}/external",not_admitted.local_addr()?))])?;
    let client=reqwest12_builder(default).no_proxy().timeout(Duration::from_secs(5)).build()?;
    assert!(native_http_read(&client,client.get(format!("{url}/snapshot")).bearer_auth("dummy-native-token"),default).is_err());
    assert_eq!(join.join().unwrap().len(),1);
    assert!(not_admitted.accept().is_err());
    let (target,target_join)=fixture(vec![okay()])?;
    let (url,join)=fixture(vec![redirect(&format!("{target}/external"))])?;
    let allowed=ConnectionSecurity{allow_cross_domain_redirects:true,..default};
    let client=reqwest12_builder(allowed).no_proxy().timeout(Duration::from_secs(5)).build()?;
    assert!(native_http_read(&client,client.get(format!("{url}/snapshot")).bearer_auth("dummy-native-token"),allowed)?.status().is_success());
    assert!(auth(&join.join().unwrap()[0]));
    assert!(!auth(&target_join.join().unwrap()[0]));

    let all=ConnectionSecurity{ignore_tls_certificate_errors:true,follow_redirects:true,allow_cross_domain_redirects:true,allow_credential_forwarding:true};
    let client=reqwest12_builder(all).no_proxy().timeout(Duration::from_secs(5)).build()?;
    let (url,join)=fixture(vec![redirect("/must-not-replay")])?;
    assert!(native_http_once(client.post(format!("{url}/commit")).bearer_auth("dummy-native-token").body("dummy-commit")).is_err());
    let logs=join.join().unwrap();
    assert_eq!(logs.len(),1);assert!(logs[0].starts_with("POST /commit "));
    Ok(())
}
use serde::de::DeserializeOwned;
use std::{collections::{BTreeSet,HashMap},fs::{self,File,OpenOptions},path::{Path,PathBuf},time::Duration};

// Private transfer advisory accounting and CSAP V2 transport model.
#[allow(dead_code)]
#[path="transfer_advisory_v2_model.rs"] mod transfer_advisory_v2_model;
#[allow(dead_code)]
#[path="client_native_progress.rs"] mod client_native_progress;
#[path="client_transfers.rs"] mod client_transfers;
#[path="native_websocket_security.rs"] mod native_websocket_security;
#[cfg(windows)]
#[path="client_conflict_repin.rs"] mod conflict_repin;

#[derive(Debug)]
struct WatchInterrupted;
impl std::fmt::Display for WatchInterrupted{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("watch pass interrupted")}
}
impl std::error::Error for WatchInterrupted{}
fn check_watch_interrupt(interrupt:Option<&(dyn Fn()->bool+Sync)>)->Result<()>{
    if interrupt.is_some_and(|f|f()){return Err(WatchInterrupted.into())}
    Ok(())
}
#[cfg(not(windows))]
fn open_download_stage(path:&Path)->Result<File>{
    let mut opts=OpenOptions::new();opts.read(true).write(true);
    #[cfg(unix)]{
        use std::os::unix::fs::{MetadataExt,OpenOptionsExt};
        let file=opts.custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK).create(true).truncate(false).open(path)?;
        let m=file.metadata()?;
        ensure!(m.nlink()!=0,"download stage unlinked");
        if m.is_file()&&m.nlink()==1{return Ok(file);}
        // A crash after hard-link publication can leave this name attached
        // to a user file. Drop only the stage name, never truncate the inode.
        fs::remove_file(path)?;
    }
    Ok(opts.create_new(true).open(path)?)
}
// A local reuse pass can be expensive even when no network chunk is missing.
// Stop before the next admitted chunk, preserving the stage for normal
// digest validation on resume. An already running read/write finishes naturally.
fn visit_download_chunks_until<T>(chunks:&[T],interrupt:Option<&(dyn Fn()->bool+Sync)>,mut visit:impl FnMut(usize,&T)->Result<()>)->Result<()>{
    for (i,chunk) in chunks.iter().enumerate(){
        check_watch_interrupt(interrupt)?;
        visit(i,chunk)?;
    }
    check_watch_interrupt(interrupt)
}
#[cfg(test)]
#[test]
fn native_download_reuse_observes_stop_before_next_chunk_and_phase()->Result<()>{
    use std::sync::atomic::{AtomicBool,Ordering};
    let stopped=AtomicBool::new(false);let stop=||stopped.load(Ordering::Acquire);
    let chunks=[11,22,33];let mut visited=Vec::new();
    let result=visit_download_chunks_until(&chunks,Some(&stop),|i,c|{
        visited.push((i,*c));stopped.store(true,Ordering::Release);Ok(())
    });
    assert!(result.as_ref().is_err_and(is_watch_interrupted));
    assert_eq!(visited,vec![(0,11)]);
    let mut next_phase=false;
    let result=visit_download_chunks_until(&chunks,Some(&stop),|_,_|panic!("stopped pass visited a chunk"))
        .map(|_|next_phase=true);
    assert!(result.as_ref().is_err_and(is_watch_interrupted)&&!next_phase);
    stopped.store(false,Ordering::Release);
    let result=visit_download_chunks_until(&chunks[..1],Some(&stop),|_,_|{
        stopped.store(true,Ordering::Release);Ok(())
    });
    assert!(result.as_ref().is_err_and(is_watch_interrupted),"last chunk stop must block next phase");
    let mut resumed=Vec::new();visit_download_chunks_until(&chunks,None,|i,c|{resumed.push((i,*c));Ok(())})?;
    assert_eq!(resumed,vec![(0,11),(1,22),(2,33)]);
    Ok(())
}
fn is_watch_interrupted(error:&anyhow::Error)->bool{
    error.downcast_ref::<WatchInterrupted>().is_some()
}

#[doc(hidden)]
pub struct DesktopAdvisoryPipe{
    generation:transfer_advisory_v2_model::Generation,
    file:File,
    overlapped:bool,
}
impl DesktopAdvisoryPipe {
    #[doc(hidden)]
    pub fn overlapped(&self)->bool{self.overlapped}
}

#[cfg(windows)]
mod advisory_endpoint {
    use super::*;
    use std::{io,os::windows::io::{AsRawHandle,IntoRawHandle},pin::Pin,task::{Context as PollContext,Poll},future::Future};
    use tokio::{io::AsyncWrite,net::windows::named_pipe::NamedPipeClient};
    use windows_sys::Win32::{
        Storage::FileSystem::WriteFile,
        System::{IO::CancelIoEx, Pipes::{PIPE_NOWAIT, SetNamedPipeHandleState}},
    };

    pub(super) enum Sink {
        Iocp(NamedPipeClient),
        // Old parent only. Never write until the kernel has accepted NOWAIT.
        Legacy(File,Option<Pin<Box<tokio::time::Sleep>>>),
    }
    impl Sink {
        pub(super) fn open(pipe:DesktopAdvisoryPipe)->io::Result<Self>{
            if pipe.overlapped {
                let _entered=cloudsync_transfer_io::runtime()?.enter();
                // The prequalified inherited client is uniquely owned, opened
                // overlapped by the paired parent and not registered elsewhere.
                let stream=unsafe{NamedPipeClient::from_raw_handle(pipe.file.into_raw_handle())}?;
                Ok(Self::Iocp(stream))
            }else{
                let mode=PIPE_NOWAIT;
                if unsafe{SetNamedPipeHandleState(pipe.file.as_raw_handle(),&mode,std::ptr::null(),std::ptr::null())}==0{
                    return Err(io::Error::last_os_error())
                }
                Ok(Self::Legacy(pipe.file,None))
            }
        }
    }
    impl Drop for Sink {
        fn drop(&mut self){
            // Mio normally drains pending writes even on drop. The client is
            // exclusive, and Mio owns its buffer through the IOCP completion.
            if let Self::Iocp(client)=self{
                unsafe{CancelIoEx(client.as_raw_handle(),std::ptr::null());}
            }
        }
    }
    impl AsyncWrite for Sink{
        fn poll_write(self:Pin<&mut Self>,cx:&mut PollContext<'_>,bytes:&[u8])->Poll<io::Result<usize>>{
            match self.get_mut(){
                Self::Iocp(client)=>Pin::new(client).poll_write(cx,bytes),
                Self::Legacy(file,delay)=>{
                    if let Some(timer)=delay.as_mut(){
                        std::task::ready!(timer.as_mut().poll(cx));
                        *delay=None;
                    }
                    if bytes.is_empty(){return Poll::Ready(Ok(0))}
                    let mut count=0;
                    // Byte-mode NOWAIT allows partial writes. write_all resumes
                    // at that exact offset. A full pipe yields to a Tokio timer.
                    let ok=unsafe{WriteFile(file.as_raw_handle(),bytes.as_ptr(),bytes.len().min(u32::MAX as usize) as u32,&mut count,std::ptr::null_mut())};
                    if ok==0{return Poll::Ready(Err(io::Error::last_os_error()))}
                    if count!=0{return Poll::Ready(Ok(count as usize))}
                    let mut timer=Box::pin(tokio::time::sleep(Duration::from_millis(10)));
                    if timer.as_mut().poll(cx).is_ready(){cx.waker().wake_by_ref();}
                    *delay=Some(timer);
                    Poll::Pending
                }
            }
        }
        fn poll_flush(self:Pin<&mut Self>,cx:&mut PollContext<'_>)->Poll<io::Result<()>>{
            match self.get_mut(){
                Self::Iocp(client)=>Pin::new(client).poll_flush(cx),
                Self::Legacy(..)=>Poll::Ready(Ok(())),
            }
        }
        fn poll_shutdown(self:Pin<&mut Self>,cx:&mut PollContext<'_>)->Poll<io::Result<()>>{
            self.poll_flush(cx)
        }
    }
}

#[doc(hidden)]
pub fn qualify_desktop_advisory_v2(raw:usize,generation_hex:&str)->Result<DesktopAdvisoryPipe>{
    let generation=transfer_advisory_v2_model::parse_generation_hex(generation_hex)
        .context("invalid native desktop advisory generation")?;
    #[cfg(windows)]
    {
        use std::os::windows::io::{AsRawHandle,FromRawHandle};
        use windows_sys::Win32::Foundation::{
            GetHandleInformation,SetHandleInformation,HANDLE,HANDLE_FLAG_INHERIT,INVALID_HANDLE_VALUE,
        };
        ensure!(raw!=0&&raw!=usize::MAX,"invalid native desktop advisory pipe handle");
        let handle=raw as HANDLE;
        ensure!(handle!=INVALID_HANDLE_VALUE,"invalid native desktop advisory pipe handle");
        for std_handle in [
            std::io::stdin().as_raw_handle() as HANDLE,
            std::io::stdout().as_raw_handle() as HANDLE,
            std::io::stderr().as_raw_handle() as HANDLE,
        ]{
            ensure!(handle!=std_handle,"native desktop advisory pipe cannot alias stdio");
        }
        let mut flags=0u32;
        ensure!(unsafe{GetHandleInformation(handle,&mut flags)}!=0&&flags&HANDLE_FLAG_INHERIT!=0,
            "native desktop advisory channel is not an inherited pipe");
        // SAFETY: GetHandleInformation above proved it open, and only this function uses it.
        let endpoint=unsafe{std::os::windows::io::BorrowedHandle::borrow_raw(handle)};
        let overlapped=cloudsync_base::windows_pipe::is_overlapped(endpoint,true)?;
        ensure!(unsafe{SetHandleInformation(handle,HANDLE_FLAG_INHERIT,0)}!=0,"cannot disarm advisory inheritance");
        let file=unsafe{File::from_raw_handle(handle as std::os::windows::io::RawHandle)};
        Ok(DesktopAdvisoryPipe{generation,file,overlapped})
    }
    #[cfg(not(windows))]
    {
        let _=(raw,generation);
        anyhow::bail!("native desktop advisory pipe requires Windows")
    }
}

/// Failures from the bounded indexed reconcile pass, in original reporting order.
/// Keep the exact prior display text while preserving each real error for callers.
pub struct SyncFailures{failures:Vec<(String,anyhow::Error)>}
impl SyncFailures{
    pub fn errors(&self)->impl Iterator<Item=(&str,&anyhow::Error)>{
        self.failures.iter().map(|(path,cause)|(path.as_str(),cause))
    }
}
impl std::fmt::Display for SyncFailures{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        for (i,(path,cause)) in self.failures.iter().enumerate(){
            if i!=0{f.write_str("\n")?;}
            write!(f,"{path}: {cause}")?;
        }
        Ok(())
    }
}
impl std::fmt::Debug for SyncFailures{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{std::fmt::Display::fmt(self,f)}
}
// Do not expose a single selected source as the cause of a multi-path batch;
// alternate anyhow Display must remain the original path-prefixed aggregate.
impl std::error::Error for SyncFailures{}

#[cfg(test)]
#[test]
fn sync_failures_preserve_typed_causes_and_legacy_display(){
    #[derive(Debug)]
    struct FixtureCause;
    impl std::fmt::Display for FixtureCause{
        fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("ordinary synthetic failure")}
    }
    impl std::error::Error for FixtureCause{}
    let first=anyhow::Error::new(FixtureCause).context("ordinary synthetic context");
    let second=anyhow::Error::new(std::io::Error::new(std::io::ErrorKind::Other,"ordinary second failure"));
    let expected=format!("one.bin: {first}\ntwo.bin: {second}");
    let wrapped=anyhow::Error::new(SyncFailures{failures:vec![("one.bin".into(),first),("two.bin".into(),second)]});
    assert_eq!(format!("{wrapped}"),expected);
    assert_eq!(format!("{wrapped:#}"),expected);
    let mut causes=wrapped.downcast_ref::<SyncFailures>().unwrap().errors();
    let (path,cause)=causes.next().unwrap();assert_eq!(path,"one.bin");assert!(cause.downcast_ref::<FixtureCause>().is_some());
    let (path,cause)=causes.next().unwrap();assert_eq!(path,"two.bin");assert_eq!(cause.downcast_ref::<std::io::Error>().unwrap().kind(),std::io::ErrorKind::Other);
    assert!(causes.next().is_none());
}

#[cfg(test)]
#[test]
fn native_connection_preflight_keeps_existing_error_contract(){
    let token="synthetic-test-token";
    assert_eq!(Client::validate_connection_options("http://127.0.0.1:1","tiny").unwrap_err().to_string(),"token must contain at least 16 characters");
    for endpoint in [
        "ftp://example.invalid",
        "https://user@example.invalid",
        "https://:secret@example.invalid",
        "https://example.invalid/?q=x",
        "https://example.invalid/#fragment",
    ] {
        assert_eq!(Client::validate_connection_options(endpoint,token).unwrap_err().to_string(),"invalid endpoint");
    }
    assert!(Client::validate_connection_options("not a URL",token).is_err());
    assert!(Client::validate_connection_options("https://example.invalid/base/",token).is_ok());
    assert!(Client::validate_connection_options("http://127.0.0.1:1",token).is_ok());
}

// One path (max 4096 bytes) and three bounded Entry metadata rows, not content.
// Keep a hard independent read cap even if a server advertises a shorter body.
const NATIVE_PREVIEW_METADATA_MAX:u64=64*1024;
fn read_native_preview_metadata(reader:impl std::io::Read)->Result<NativeIndexedPreview>{
    use std::io::Read;
    let mut body=Vec::new();
    reader.take(NATIVE_PREVIEW_METADATA_MAX+1).read_to_end(&mut body)?;
    ensure!(body.len() as u64<=NATIVE_PREVIEW_METADATA_MAX,"Native preview metadata response exceeds limit");
    let text=std::str::from_utf8(&body).context("Native preview metadata response is not UTF-8")?;
    Ok(serde_json::from_str(text)?)
}

#[derive(Clone,Debug)]
enum JointDiagKind{Conflict(String),Failure(String),WaitingUpload,ResolvedWaitingUpload}

#[derive(Clone,Debug)]
struct JointDiagnostic{kind:JointDiagKind,physical:Option<String>}

const MAX_JOINT_DIAGNOSTICS:usize=4096;

/// Insert into the in-memory joint diagnostics map with bounded capacity so
/// long-running daemons do not leak memory across deleted/renamed paths.
/// Stale entries (whose current file identity no longer matches) are pruned
/// first; if the map is still at capacity, entries are trimmed to cap.
fn insert_joint_diagnostic_bounded(
    map:&mut HashMap<String,JointDiagnostic>,
    path:String,
    diag:JointDiagnostic,
    max_entries:usize,
    mut current_id:impl FnMut(&str)->Option<String>,
){
    if max_entries==0{return;}
    if !map.contains_key(&path)&&map.len()>=max_entries{
        map.retain(|k,v|v.matches_id(current_id(k).as_deref()));
        while map.len()>=max_entries{
            let Some(victim)=map.keys().next().cloned() else{break};
            map.remove(&victim);
        }
    }
    map.insert(path,diag);
}

// The event must belong to the item observed by the actual sync operation.
// A later lookup alone may name a replacement. Retain an unknown event rather
// than inventing absence (or carrying the old cause onto a new physical item).
fn joint_diagnostic_identity(observed:&str,current:Option<String>)->Option<String>{
    current.filter(|id|id==observed&&id.split_once(':').is_some_and(|(volume,file)|{
        u64::from_str_radix(volume,16).is_ok_and(|v|v!=0)&&u64::from_str_radix(file,16).is_ok_and(|v|v!=0)
    }))
}

#[cfg(windows)]
fn current_joint_file_id(w:&Workspace,p:&str)->Option<String>{
    cloudsync_engine::cloud::file_id(&w.path(p).ok()?).ok()
}
#[cfg(not(windows))]
fn current_joint_file_id(_:&Workspace,_:&str)->Option<String>{None}

impl JointDiagnostic{
    fn at_event(kind:JointDiagKind,observed:&str,current:Option<String>)->Self{
        Self{kind,physical:joint_diagnostic_identity(observed,current)}
    }
    fn matches_id(&self,current:Option<&str>)->bool{
        self.physical.as_deref().is_some_and(|id|current==Some(id))
    }
}

#[cfg(windows)]
fn joint_badge_for_observation(record:Option<&JointDiagnostic>,current:Option<&str>)->Option<cloudsync_engine::cloud::JointBadgeEvidence>{
    use cloudsync_engine::cloud::JointBadgeEvidence as Badge;
    match record{
        None=>Some(Badge::KnownAbsent),
        Some(record) if record.matches_id(current)=>Some(match &record.kind{
            JointDiagKind::Failure(c)=>Badge::Failure(c.clone()),
            JointDiagKind::Conflict(c)=>Badge::Conflict(c.clone()),
            JointDiagKind::WaitingUpload=>Badge::WaitingUpload,
            JointDiagKind::ResolvedWaitingUpload=>Badge::ResolvedWaitingUpload,
        }),
        Some(_)=>None,
    }
}


// A failed diagnostic observation is unknown, never a healthy empty map.
#[cfg(windows)]
fn joint_diagnostic_snapshot(locked:std::sync::LockResult<std::sync::MutexGuard<'_,HashMap<String,JointDiagnostic>>>)
    ->Option<HashMap<String,JointDiagnostic>>{
    locked.ok().map(|m|m.clone())
}

// Explicit selection exclusion is a positive rule observation. Otherwise
// a failed metadata query is unknown, not an included placeholder.
#[cfg(windows)]
fn joint_scope_observation<E>(manual_excluded:bool,query:impl FnOnce()->std::result::Result<Option<bool>,E>)->Option<bool>{
    if manual_excluded{return Some(true);}
    query().ok().map(|pin|pin.unwrap_or(false))
}

// Preserve the existing observed missing-entry fallback, but never turn a
// failed SQLite query or decode into a fabricated filesystem source tag.
#[cfg(windows)]
fn joint_index_source<E>(entry:std::result::Result<Entry,E>,is_dir:bool,size:u64)->Option<String>{
    let entry=entry.ok()?;
    Some(if entry.exists(){format!("{}:{}:{}",entry.kind,entry.size,entry.hash)}
        else{format!("fs:{}:{}",if is_dir{"dir"}else{"file"},size)})
}

#[cfg(all(test,windows))]
#[test]
fn joint_scope_query_unknown_does_not_become_included(){
    assert_eq!(joint_scope_observation(true,||->std::result::Result<Option<bool>,()>{panic!("manual rule is sufficient")}),Some(true));
    assert_eq!(joint_scope_observation(false,||Ok::<_,()>(Some(true))),Some(true));
    assert_eq!(joint_scope_observation(false,||Ok::<_,()>(Some(false))),Some(false));
    assert_eq!(joint_scope_observation(false,||Ok::<_,()>(None)),Some(false));
    assert_eq!(joint_scope_observation(false,||Err(())),None);
}

#[cfg(all(test,windows))]
#[test]
fn joint_index_query_unknown_does_not_become_filesystem_source(){
    let db=rusqlite::Connection::open_in_memory().unwrap();
    assert_eq!(joint_index_source(cloudsync_engine::clientdb::entry(&db,0,"a"),false,10),None);
    db.execute_batch("CREATE TABLE client_entries(scope INTEGER,path TEXT,entry TEXT);").unwrap();
    assert_eq!(joint_index_source(cloudsync_engine::clientdb::entry(&db,0,"a"),false,10).as_deref(),Some("fs:file:10"));
    assert_eq!(joint_index_source(cloudsync_engine::clientdb::entry(&db,0,"a"),true,0).as_deref(),Some("fs:dir:0"));
    db.execute("INSERT INTO client_entries VALUES(0,'a','invalid JSON')",[]).unwrap();
    assert_eq!(joint_index_source(cloudsync_engine::clientdb::entry(&db,0,"a"),false,10),None);
    let entry=Entry{kind:"file".into(),hash:digest(b"abc"),size:3,..Entry::default()};
    db.execute("UPDATE client_entries SET entry=?1",[serde_json::to_string(&entry).unwrap()]).unwrap();
    assert_eq!(joint_index_source(cloudsync_engine::clientdb::entry(&db,0,"a"),false,10),Some(format!("file:3:{}",entry.hash)));
}
// Independent positive item updates are advisory. An unreadable walk entry
// does not prove absence, and it cannot suppress an unrelated later entry.
#[cfg(windows)]
fn next_joint_walk_entry<T,E>(it:&mut impl Iterator<Item=std::result::Result<T,E>>,incomplete:&mut bool)->Option<T>{
    for entry in it{
        match entry{Ok(e)=>return Some(e),Err(_)=>*incomplete=true}
    }
    None
}

#[cfg(all(test,windows))]
#[test]
fn joint_diagnostic_bounded_evicts_stale_and_caps_memory(){
    let mut map=HashMap::new();
    let active_diag=|id:&str|JointDiagnostic::at_event(JointDiagKind::Conflict("c".into()),id,Some(id.into()));
    insert_joint_diagnostic_bounded(&mut map,"stale-1".into(),active_diag("1:1"),2,|_|None);
    insert_joint_diagnostic_bounded(&mut map,"live-1".into(),active_diag("1:2"),2,|k|(k=="live-1").then(||"1:2".into()));
    assert_eq!(map.len(),2);
    // Inserting a 3rd item prunes stale-1 (missing on disk) while keeping live-1.
    insert_joint_diagnostic_bounded(&mut map,"live-2".into(),active_diag("1:3"),2,|k|match k{"live-1"=>Some("1:2".into()),"live-2"=>Some("1:3".into()),_=>None});
    assert_eq!(map.len(),2);
    assert!(!map.contains_key("stale-1"));
    assert!(map.contains_key("live-1")&&map.contains_key("live-2"));
    // When all entries are live, capacity cap is still strictly enforced.
    insert_joint_diagnostic_bounded(&mut map,"live-3".into(),active_diag("1:4"),2,|k|match k{"live-1"=>Some("1:2".into()),"live-2"=>Some("1:3".into()),"live-3"=>Some("1:4".into()),_=>None});
    assert_eq!(map.len(),2);
    assert!(map.contains_key("live-3"));
}

#[cfg(all(test,windows))]
#[test]
fn joint_diagnostic_snapshot_never_defaults_poisoned_map_to_absence(){
    let lock=std::sync::Mutex::new(HashMap::from([
        ("failed".to_string(),JointDiagnostic::at_event(JointDiagKind::Failure("fixture".into()),"1:2",Some("1:2".into()))),
        ("conflicted".to_string(),JointDiagnostic::at_event(JointDiagKind::Conflict("fixture".into()),"1:3",Some("1:3".into()))),
    ]));
    let healthy=joint_diagnostic_snapshot(lock.lock()).unwrap();
    assert!(matches!(healthy.get("failed").map(|v|&v.kind),Some(JointDiagKind::Failure(_))));
    assert!(matches!(healthy.get("conflicted").map(|v|&v.kind),Some(JointDiagKind::Conflict(_))));
    assert!(!healthy.contains_key("normal"));
    // Model the exact lock error without a panicking worker or live workspace.
    let unknown=joint_diagnostic_snapshot(Err(std::sync::PoisonError::new(lock.lock().unwrap())));
    assert!(unknown.is_none());
    assert_eq!(joint_diagnostic_snapshot(lock.lock()).unwrap().len(),2);
}
#[cfg(all(test,windows))]
#[test]
fn joint_diagnostic_cause_never_follows_a_same_path_replacement(){
    use cloudsync_engine::cloud::JointBadgeEvidence as Badge;
    let observed=JointDiagnostic::at_event(JointDiagKind::Failure("failure".into()),"1:2",Some("1:2".into()));
    let conflict=JointDiagnostic::at_event(JointDiagKind::Conflict("conflict".into()),"1:3",Some("1:3".into()));
    let unknown=JointDiagnostic::at_event(JointDiagKind::Failure("uncertain".into()),"1:4",None);
    let replaced_at_event=JointDiagnostic::at_event(JointDiagKind::Conflict("conflict".into()),"1:5",Some("1:6".into()));
    assert_eq!(joint_badge_for_observation(Some(&observed),Some("1:2")),Some(Badge::Failure("failure".into())));
    assert_eq!(joint_badge_for_observation(Some(&observed),Some("1:9")),None);
    assert_eq!(joint_badge_for_observation(Some(&observed),None),None);
    assert_eq!(joint_badge_for_observation(Some(&unknown),Some("1:4")),None);
    assert_eq!(joint_badge_for_observation(Some(&replaced_at_event),Some("1:6")),None);
    assert_eq!(joint_badge_for_observation(Some(&conflict),Some("1:3")),Some(Badge::Conflict("conflict".into())));
    assert_eq!(joint_badge_for_observation(None,None),Some(Badge::KnownAbsent));
    assert!(observed.matches_id(Some("1:2")));
    assert!(!observed.matches_id(Some("1:9"))&&!unknown.matches_id(None));
    assert!(joint_diagnostic_identity("0:2",Some("0:2".into())).is_none());
    assert!(joint_diagnostic_identity("invalid",Some("invalid".into())).is_none());
}
#[cfg(all(test,windows))]
#[test]
fn joint_conflict_binds_post_pull_resident_identity_and_still_rejects_later_replacement(){
    use cloudsync_engine::cloud::JointBadgeEvidence as Badge;
    // Before pull: pre_pull_id ("50a529f8:0001"). After native single-inode replacement: post_pull_id ("50a529f8:000a").
    let post_pull_id="50a529f8:000a0000004d556e";
    let diag=JointDiagnostic::at_event(JointDiagKind::Conflict("a.txt.conflict-1".into()),post_pull_id,Some(post_pull_id.into()));
    assert_eq!(joint_badge_for_observation(Some(&diag),Some(post_pull_id)),Some(Badge::Conflict("a.txt.conflict-1".into())));
    assert_eq!(joint_badge_for_observation(Some(&diag),Some("50a529f8:000b0000004d5599")),None);
}
#[cfg(all(test,windows))]
#[test]
fn joint_walk_retains_independent_items_after_error_and_reports_incomplete(){
    let mut it=[Ok("before"),Err(()),Ok("after"),Err(())].into_iter();
    let mut incomplete=false;
    assert_eq!(next_joint_walk_entry(&mut it,&mut incomplete),Some("before"));
    assert!(!incomplete);
    assert_eq!(next_joint_walk_entry(&mut it,&mut incomplete),Some("after"));
    assert!(incomplete);
    assert_eq!(next_joint_walk_entry(&mut it,&mut incomplete),None);
    assert!(incomplete);
    let mut complete=[Ok::<_,()>("only")].into_iter();
    let mut incomplete=false;
    assert_eq!(next_joint_walk_entry(&mut complete,&mut incomplete),Some("only"));
    assert_eq!(next_joint_walk_entry(&mut complete,&mut incomplete),None);
    assert!(!incomplete);
}

struct CloudFolderProgress{
    done:std::sync::atomic::AtomicU64,
    total:u64,
    remaining_files:std::sync::atomic::AtomicUsize,
    active:std::sync::atomic::AtomicBool,
}
struct CloudFileProgress{
    done:std::sync::atomic::AtomicU64,
    total:u64,
    ancestors:Vec<PathBuf>,
    active:std::sync::atomic::AtomicBool,
}
struct CloudTransferBatch{
    files:HashMap<PathBuf,CloudFileProgress>,
    folders:HashMap<PathBuf,CloudFolderProgress>,
}
impl CloudTransferBatch{
    fn plan(root:&Path,planned:&[(PathBuf,u64)])->Option<std::sync::Arc<Self>>{
        let mut files=HashMap::new();
        let mut folder_totals:HashMap<PathBuf,(u64,usize)>=HashMap::new();
        for (fp,size) in planned{
            if *size==0||files.contains_key(fp){continue;}
            let mut ancestors=Vec::new();
            let mut cur=fp.parent();
            while let Some(dir)=cur{
                if !dir.starts_with(root){break;}
                ancestors.push(dir.to_path_buf());
                let entry=folder_totals.entry(dir.to_path_buf()).or_insert((0,0));
                entry.0=entry.0.saturating_add(*size);
                entry.1=entry.1.saturating_add(1);
                if dir==root{break;}
                cur=dir.parent();
            }
            files.insert(fp.clone(),CloudFileProgress{
                done:std::sync::atomic::AtomicU64::new(0),
                total:*size,
                ancestors,
                active:std::sync::atomic::AtomicBool::new(false),
            });
        }
        if files.is_empty(){return None;}
        let folders=folder_totals.into_iter().map(|(k,(tot,cnt))|(k,CloudFolderProgress{
            done:std::sync::atomic::AtomicU64::new(0),
            total:tot,
            remaining_files:std::sync::atomic::AtomicUsize::new(cnt),
            active:std::sync::atomic::AtomicBool::new(false),
        })).collect();
        Some(std::sync::Arc::new(Self{files,folders}))
    }
    fn begin_file(&self,fp:&Path,reused:u64,upload:bool){
        use std::sync::atomic::Ordering::SeqCst;
        let Some(f)=self.files.get(fp) else{return};
        if f.total==0{return;}
        let bounded=reused.min(f.total);
        let prev=f.done.swap(bounded,SeqCst);
        let delta=bounded.saturating_sub(prev);
        f.active.store(true,SeqCst);
        display_transfer(fp,bounded,f.total,DisplayPhase::for_file(upload));
        for dir in &f.ancestors{
            if let Some(fd)=self.folders.get(dir){
                let fdone=if delta>0{fd.done.fetch_add(delta,SeqCst).saturating_add(delta)}else{fd.done.load(SeqCst)};
                fd.active.store(true,SeqCst);
                display_transfer(dir,fdone.min(fd.total),fd.total,DisplayPhase::Transfer);
            }
        }
    }
    fn advance_file(&self,fp:&Path,chunk_bytes:u64,upload:bool){
        use std::sync::atomic::Ordering::SeqCst;
        if chunk_bytes==0{return;}
        let Some(f)=self.files.get(fp) else{return};
        let fdone=f.done.fetch_add(chunk_bytes,SeqCst).saturating_add(chunk_bytes).min(f.total);
        display_transfer(fp,fdone,f.total,DisplayPhase::for_file(upload));
        for dir in &f.ancestors{
            if let Some(fd)=self.folders.get(dir){
                let ddone=fd.done.fetch_add(chunk_bytes,SeqCst).saturating_add(chunk_bytes).min(fd.total);
                display_transfer(dir,ddone,fd.total,DisplayPhase::Transfer);
            }
        }
    }
    fn finish_file(&self,fp:&Path){
        use std::sync::atomic::Ordering::SeqCst;
        let Some(f)=self.files.get(fp) else{return};
        if f.active.swap(false,SeqCst){
            display_transfer(fp,f.total,f.total,DisplayPhase::Clear);
            for dir in &f.ancestors{
                if let Some(fd)=self.folders.get(dir){
                    let prev=fd.remaining_files.fetch_sub(1,SeqCst);
                    if prev<=1&&fd.active.swap(false,SeqCst){
                        display_transfer(dir,fd.total,fd.total,DisplayPhase::Clear);
                    }
                }
            }
        }
    }
    fn clear_all(&self){
        use std::sync::atomic::Ordering::SeqCst;
        for (fp,f) in &self.files{
            if f.active.swap(false,SeqCst){display_transfer(fp,f.total,f.total,DisplayPhase::Clear);}
        }
        for (dp,fd) in &self.folders{
            if fd.active.swap(false,SeqCst){display_transfer(dp,fd.total,fd.total,DisplayPhase::Clear);}
        }
    }
}

fn is_permanent_sync_error(err:&anyhow::Error)->bool{
    for cause in err.chain(){
        if let Some(ioe)=cause.downcast_ref::<std::io::Error>(){
            if ioe.kind()==std::io::ErrorKind::PermissionDenied{return true;}
        }
        if let Some(re)=cause.downcast_ref::<reqwest::Error>(){
            if let Some(st)=re.status(){
                if matches!(st,reqwest::StatusCode::FORBIDDEN|reqwest::StatusCode::UNPROCESSABLE_ENTITY|reqwest::StatusCode::PAYLOAD_TOO_LARGE){
                    return true;
                }
            }
        }
    }
    false
}
fn is_upload_source_busy(err:&anyhow::Error)->bool{
    err.chain().any(|cause|matches!(cause.downcast_ref::<cloudsync_base::upload_source::UploadSourceError>(),Some(cloudsync_base::upload_source::UploadSourceError::Busy)))
}
fn only_source_deferred(err:&anyhow::Error)->bool{
    if let Some(batch)=err.downcast_ref::<SyncFailures>(){
        !batch.failures.is_empty()&&batch.errors().all(|(_,cause)|cloudsync_base::upload_source::is_deferred(cause.as_ref()))
    }else{cloudsync_base::upload_source::is_deferred(err.as_ref())}
}
#[cfg(test)]
#[test]
fn source_deferred_batch_does_not_hide_real_failure(){
    use cloudsync_base::upload_source::UploadSourceError;
    let busy=anyhow::Error::new(UploadSourceError::Busy);
    assert!(only_source_deferred(&busy));
    let deferred=anyhow::Error::new(SyncFailures{failures:vec![("a".into(),busy),("b".into(),UploadSourceError::Changed.into())]});
    assert!(only_source_deferred(&deferred));
    let mixed=anyhow::Error::new(SyncFailures{failures:vec![("a".into(),UploadSourceError::Busy.into()),("b".into(),anyhow::anyhow!("remote commit unknown"))]});
    assert!(!only_source_deferred(&mixed));
}

pub struct Client{
    review:cloudsync_base::sync_decision::Review,
    pub w:Workspace,
    registered_family:Option<cloudsync_engine::processor_family_gate::VerifiedProcessorFamily>,
    pub db:Index,
    http:Http,
    security:ConnectionSecurity,
    endpoint:String,
    token:String,
    id:String,
    cloud:Option<Provider>,
    parallelism:usize,
    idle:Option<(String,u64,u64,u64)>,
    exclusions:cloudsync_base::exclusions::Rules,
    pause_hydration:cloudsync_engine::pause_hydration::Policy,
    advisory:Option<client_native_progress::Session>,
    cloud_progress:std::sync::Arc<std::sync::Mutex<Option<std::sync::Arc<CloudTransferBatch>>>>,
    joint_diagnostics:std::sync::Mutex<HashMap<String,JointDiagnostic>>,
    empty_file_guard:cloudsync_base::empty_file_policy::EmptyFileUploadGuard,
    #[cfg(windows)]
    joint:Option<cloudsync_engine::cloud::JointWorkspacePublisher>,
}
impl cloudsync_engine::thumbnail_source::NativePreviewClient for Client{
    fn workspace(&self)->&Workspace{&self.w}
    fn native_preview_indexed_observation(&self,path:&str)->Result<NativeIndexedPreview>{self.native_preview_indexed_observation(path)}
}
impl cloudsync_base::storage_capability::DirectoryUploadLimit for Client{}
impl Client{
    pub fn open(root:&Path,state:&Path,endpoint:String,token:String,cloud:bool)->Result<Self>{
        Self::open_with_pause_hydration(root,state,endpoint,token,cloud,cloudsync_engine::pause_hydration::Policy::Allow)
    }
    /// Read-only validation shared by the desktop CLI and the actual client.
    /// Reject malformed startup values before publishing a workspace record.
    /// This does not contact the endpoint or register a Cloud Files root.
    #[doc(hidden)]
    pub fn validate_connection_options(endpoint:&str,token:&str)->Result<()>{
        ensure!(token.len()>=16,"token must contain at least 16 characters");
        let u=reqwest::Url::parse(endpoint)?;
        ensure!(matches!(u.scheme(),"http"|"https")&&u.host().is_some()&&u.username().is_empty()&&u.password().is_none()&&u.query().is_none()&&u.fragment().is_none(),"invalid endpoint");
        Ok(())
    }
    /// Read-only workspace/index layout preflight before desktop profile lease
    /// acquisition or external state directory creation.
    #[doc(hidden)]
    pub fn validate_startup_layout(root:&Path,state:&Path)->Result<()>{
        let root_meta=std::fs::symlink_metadata(root).context("open workspace")?;
        ensure!(root_meta.is_dir()&&!root_meta.file_type().is_symlink(),"workspace must be a directory");
        let root=root.canonicalize().context("open workspace")?;
        let state_abs=std::path::absolute(state)?;
        let intended_internal=state_abs.file_name().is_some_and(|n|n.to_string_lossy().eq_ignore_ascii_case(cloudsync_base::model::INTERNAL_INDEX))
            &&state_abs.parent().and_then(Path::file_name).is_some_and(|n|n.to_string_lossy().eq_ignore_ascii_case(cloudsync_base::model::WORK))
            &&state_abs.parent().and_then(Path::parent).and_then(|p|p.canonicalize().ok()).is_some_and(|p|p==root);
        if let Ok(state_meta)=std::fs::symlink_metadata(&state_abs){
            ensure!(state_meta.is_dir()&&!state_meta.file_type().is_symlink(),"state must be a directory");
        }
        if !intended_internal{
            let proposed=cloudsync_base::model::proposed_path(&state_abs)?;
            let overlaps=|a:&Path,b:&Path|->bool{
                #[cfg(windows)]
                {let a=a.to_string_lossy().to_lowercase();let b=b.to_string_lossy().to_lowercase();let a=Path::new(&a);let b=Path::new(&b);a.starts_with(b)||b.starts_with(a)}
                #[cfg(not(windows))]
                {a.starts_with(b)||b.starts_with(a)}
            };
            ensure!(!overlaps(&root,&proposed),"workspace and index must be disjoint except reserved .cloudsync-work/index");
            if let Ok(canon_state)=state_abs.canonicalize(){
                ensure!(!overlaps(&root,&canon_state),"workspace and index must be disjoint except reserved .cloudsync-work/index");
            }
        }
        Ok(())
    }
    pub fn open_with_pause_hydration(root:&Path,state:&Path,endpoint:String,token:String,cloud:bool,pause_hydration:cloudsync_engine::pause_hydration::Policy)->Result<Self>{
        Self::open_with_pause_hydration_and_security(root,state,endpoint,token,cloud,pause_hydration,ConnectionSecurity::default())
    }
    pub fn open_with_pause_hydration_and_security(root:&Path,state:&Path,endpoint:String,token:String,cloud:bool,pause_hydration:cloudsync_engine::pause_hydration::Policy,security:ConnectionSecurity)->Result<Self>{
        Self::validate_connection_options(&endpoint,&token)?;
        Self::open_with_owned_workspace(Workspace::open(root,state)?,endpoint,token,cloud,pause_hydration,security)
    }
    /// Qualified production startup retains the actual family owner and exact
    /// canonical transport route. The bearer token is never part of its seal.
    pub fn open_registered(route:cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute,endpoint:String,token:String,cloud:bool,pause_hydration:cloudsync_engine::pause_hydration::Policy)->Result<Self>{
        Self::open_registered_with_security(route,endpoint,token,cloud,pause_hydration,ConnectionSecurity::default())
    }
    pub fn open_registered_with_security(route:cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute,endpoint:String,token:String,cloud:bool,pause_hydration:cloudsync_engine::pause_hydration::Policy,security:ConnectionSecurity)->Result<Self>{
        Self::validate_connection_options(&endpoint,&token)?;
        let (w,verified)=route.open_native_client(&endpoint)?;
        verified.verify_native_client_workspace(&w,&endpoint)?;
        // The protocol/index endpoint must be the same canonical address
        // verified by the family route. Preserve the server's base subpath.
        let endpoint=reqwest::Url::parse(&endpoint)?.as_str().trim_end_matches('/').to_string();
        let mut c=Self::open_with_owned_workspace(w,endpoint,token,cloud,pause_hydration,security)?;
        c.registered_family=Some(verified);Ok(c)
    }
    /// Explicit existing Native online-only mode change, never an automatic
    /// reconnect. Keep the exact exclusive owner through provider transition,
    /// final physical readback and the registry CAS.
    pub fn open_registered_cloud_mode_transition(route:cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute,endpoint:String,token:String,target_cloud:bool,pause_hydration:cloudsync_engine::pause_hydration::Policy)->Result<Self>{
        Self::open_registered_cloud_mode_transition_with_security(route,endpoint,token,target_cloud,pause_hydration,ConnectionSecurity::default())
    }
    pub fn open_registered_cloud_mode_transition_with_security(route:cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute,endpoint:String,token:String,target_cloud:bool,pause_hydration:cloudsync_engine::pause_hydration::Policy,security:ConnectionSecurity)->Result<Self>{
        Self::validate_connection_options(&endpoint,&token)?;
        let endpoint=reqwest::Url::parse(&endpoint)?.as_str().trim_end_matches('/').to_string();
        let (w,verified,transition)=route.open_native_client_for_runtime_transition(&endpoint,target_cloud)?;
        verified.verify_native_client_workspace(&w,&endpoint)?;
        if target_cloud{
            let mut client=Self::open_with_owned_workspace(w,endpoint.clone(),token,true,pause_hydration,security)?;
            ensure!(client.cloud.is_some(),"Native cloud provider attachment unavailable");
            transition.commit_native_client(&client.w,&verified,&endpoint)?;
            client.registered_family=Some(verified);Ok(client)
        }else{
            // Hydration/reversion remains under the same held Workspace.
            // The existing cloud operation refuses dehydrated data if it
            // cannot actually fetch it. CAS only after positive plain readback.
            cloudsync_engine::cloud::detach_with_security(&w.root,Some(endpoint.clone()),Some(token.clone()),security)?;
            transition.commit_native_client(&w,&verified,&endpoint)?;
            let mut c=Self::open_with_owned_workspace(w,endpoint,token,false,pause_hydration,security)?;
            c.registered_family=Some(verified);Ok(c)
        }
    }
    /// Explicit detach command, authenticated endpoint identity supplied even
    /// for local-only reversion. Existing plain mode is idempotent; cloud
    /// mode requires same-owner transition and real absence before CAS.
    pub fn detach_registered(route:cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute,endpoint:String,token:Option<String>,transition_needed:bool)->Result<()>{
        Self::detach_registered_with_security(route,endpoint,token,transition_needed,ConnectionSecurity::default())
    }
    pub fn detach_registered_with_security(route:cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute,endpoint:String,token:Option<String>,transition_needed:bool,security:ConnectionSecurity)->Result<()>{
        let endpoint=reqwest::Url::parse(&endpoint)?.as_str().trim_end_matches('/').to_string();
        if let Some(token)=token.as_deref(){Self::validate_connection_options(&endpoint,token)?;}
        if transition_needed{
            let (w,verified,transition)=route.open_native_client_for_runtime_transition(&endpoint,false)?;
            verified.verify_native_client_workspace(&w,&endpoint)?;
            cloudsync_engine::cloud::detach_with_security(&w.root,token.as_ref().map(|_|endpoint.clone()),token,security)?;
            transition.commit_native_client(&w,&verified,&endpoint)?;
        }else{
            let (w,verified)=route.open_native_client(&endpoint)?;
            verified.verify_native_client_workspace(&w,&endpoint)?;
            #[cfg(windows)] cloudsync_engine::cloud::ensure_retirement_unregistered_root(&w.root)?;
            cloudsync_engine::cloud::detach(&w.root,None,None)?;
        }
        Ok(())
    }
    fn open_with_owned_workspace(w:Workspace,endpoint:String,token:String,cloud:bool,pause_hydration:cloudsync_engine::pause_hydration::Policy,security:ConnectionSecurity)->Result<Self>{
        w.require_exclusive_owner()?;w.verify()?;
        Self::validate_connection_options(&endpoint,&token)?;
        let endpoint=endpoint.trim_end_matches('/').to_string();
        let mut db=Index::open(&w.state.join("index.db"),&w.root)?;
        let old:Option<String>=db.db.query_row("SELECT value FROM meta WHERE key='endpoint'",[],|r|r.get(0)).optional_value()?;
        if let Some(v)=old{ensure!(v==endpoint,"state belongs to another server");}else{db.db.execute("INSERT INTO meta VALUES ('endpoint',?1)",[&endpoint])?;}
        let id=db.epoch()?;
        #[cfg(windows)]
        let want_joint=cloud&&cloudsync_engine::workspace_policy_binding::load_workspace_policy_for_bound_owner(&w.root,&w.state)?.is_some();
        #[cfg(not(windows))]
        let want_joint=false;
        let provider=if cloud{
            let initial=cloudsync_engine::pause_hydration::Controller::initial(pause_hydration,&w.state)?;
            Some(Provider::start_with_connection_security(&w.root,endpoint.clone(),token.clone(),initial,want_joint,security)?)
        }else{None};
        #[cfg(windows)]
        let joint=if want_joint{
            cloudsync_engine::cloud::JointWorkspacePublisher::open_fresh_if_configured(&w.root,&w.state).ok().flatten()
        }else{None};
        #[cfg(windows)]
        let tagged=conflict_repin::read(&db)?.is_some();
        #[cfg(not(windows))]
        let tagged=false;
        if !tagged {db.recover(&w)?;}
        let http=reqwest12_builder(security).pool_max_idle_per_host(32).connect_timeout(Duration::from_secs(10)).timeout(Duration::from_secs(120)).build()?;
        #[allow(unused_mut)]
        let mut client=Self{
            review:Default::default(),
            w,registered_family:None,db,http,security,endpoint,token,id,cloud:provider,parallelism:transfer::DEFAULT_PARALLELISM,
            idle:None,exclusions:cloudsync_base::exclusions::Rules::default(),pause_hydration,advisory:None,
            cloud_progress:std::sync::Arc::new(std::sync::Mutex::new(None)),
            joint_diagnostics:std::sync::Mutex::new(HashMap::new()),
            empty_file_guard:cloudsync_base::empty_file_policy::EmptyFileUploadGuard::new(),
            #[cfg(windows)]
            joint,
        };
        #[cfg(windows)]
        {
            if tagged {client.recover_conflict_repin()?;}
            crate::client_replacement::reconcile_projections(&client.w,&client.db)?;
            client.reconcile_client_replacement_projections()?;
        }
        Ok(client)
    }
    pub fn set_parallelism(&mut self,n:usize)->Result<()>{ensure!((1..=transfer::MAX_PARALLELISM).contains(&n),"parallelism must be 1 to 32");self.parallelism=n;Ok(())}
    #[doc(hidden)]
    pub fn install_desktop_advisory_v2(&mut self,pipe:DesktopAdvisoryPipe)->bool{
        #[cfg(windows)]
        {
            let generation=pipe.generation;
            let overlapped=pipe.overlapped;
            let sink=match advisory_endpoint::Sink::open(pipe){
                Ok(sink)=>sink,
                Err(error)=>{eprintln!("Cannot start CSAP v2 writer: {error}");return false}
            };
            let started=self.inject_native_advisory(generation,sink);
            if started&&overlapped{
                self.advisory.as_mut().unwrap().use_event_anchor();
            }
            started
        }
        #[cfg(not(windows))]
        {let _=pipe;false}
    }
    #[doc(hidden)]
    pub fn inject_native_advisory<W:tokio::io::AsyncWrite+Unpin+Send+'static>(&mut self,generation:[u8;16],sink:W)->bool{
        if self.advisory.is_some(){return false}
        let session=client_native_progress::Session::new(generation,sink);
        let started=session.writer_started();
        if started{self.advisory=Some(session);}
        started
    }
    fn req(&self,method:reqwest::Method,route:&str)->reqwest::RequestBuilder{self.http.request(method,format!("{}{route}",self.endpoint)).bearer_auth(&self.token)}
    fn read_request(&self,request:reqwest::RequestBuilder)->Result<Response>{native_http_read(&self.http,request,self.security)}
    fn get<T:DeserializeOwned>(&self,route:&str,q:&[(&str,String)])->Result<T>{Ok(self.read_request(self.req(reqwest::Method::GET,route).query(q))?.error_for_status()?.json()?)}
    // Owner-only Native indexed metadata observation. Bind to the already
    // verified client cursor; no full snapshot, original read, or hydration.
    pub(crate) fn native_preview_indexed_observation(&self,path:&str)->Result<NativeIndexedPreview>{
        use cloudsync_engine::clientdb as d;
        self.w.verify()?;
        ensure!(cloudsync_formats::desktop_preview::valid_path(path)&&!self.exclusions.excludes(path),"preview path unavailable");
        ensure!(!d::recovery_scan_pending(&self.db)?&&!d::has_pending(&self.db)?&&
            self.db.pending()?.is_none()&&self.db.pending_move()?.is_none(),"Native preview owner work unresolved");
        let (dir,_)=path.rsplit_once('/').context("explicit preview directory unavailable")?;
        let (parent,_)=dir.rsplit_once('/').context("explicit preview parent unavailable")?;
        ensure!(!self.exclusions.excludes(dir)&&!self.exclusions.excludes(parent),"preview directory excluded");
        let (epoch,seq)=d::cursor(&self.db)?;let checkpoint=d::checkpoint(&self.db)?.context("Native preview checkpoint unavailable")?;
        let item=d::entry(&self.db.db,1,path)?.wire();let directory=d::entry(&self.db.db,1,dir)?.wire();let parent_entry=d::entry(&self.db.db,1,parent)?.wire();
        let q=NativePreviewQuery{epoch,seq,checkpoint,path:path.to_owned(),object_id:item.object_id.clone(),
            directory_id:directory.object_id.clone(),parent_id:parent_entry.object_id.clone(),revision:item.revision,hash:item.hash.clone(),size:item.size,modified:item.modified};
        let expected=NativeIndexedPreview{query:q.clone(),item,directory,parent:parent_entry};expected.check(&q)?;
        let response=self.read_request(self.req(reqwest::Method::GET,"/v1/preview/item").query(&q))?.error_for_status()?;
        // An advertised length can reject early but cannot authorize more reads.
        ensure!(response.content_length().is_none_or(|n|n<=NATIVE_PREVIEW_METADATA_MAX),"Native preview metadata response exceeds advertised limit");
        let response=read_native_preview_metadata(response)?;
        response.check(&q)?;
        ensure!(response==expected,"Native preview observation differs from verified client snapshot");
        self.w.verify()?;
        ensure!(d::cursor(&self.db)?==(q.epoch.clone(),q.seq)&&d::checkpoint(&self.db)?.as_deref()==Some(q.checkpoint.as_str())&&
            !d::recovery_scan_pending(&self.db)?&&!d::has_pending(&self.db)?&&self.db.pending()?.is_none()&&self.db.pending_move()?.is_none(),
            "Native preview owner observation changed");
        Ok(response)
    }
    fn mutation_request(&self,request:reqwest::RequestBuilder)->Result<reqwest::RequestBuilder>{
        if let Some(checkpoint)=cloudsync_engine::clientdb::checkpoint(&self.db)?{
            let (epoch,seq)=cloudsync_engine::clientdb::cursor(&self.db)?;
            return Ok(request.header("x-cloudsync-history",format!("{epoch}:{seq}:{checkpoint}")));
        }
        Ok(request)
    }
    fn post<T:DeserializeOwned>(&self,route:&str,b:&impl serde::Serialize)->Result<T>{
        let request=self.req(reqwest::Method::POST,route).json(b);
        let request=if matches!(route,"/v1/upload"|"/v1/commit"|"/v1/move"){self.mutation_request(request)?}else{request};
        Ok(native_http_once(request)?.error_for_status()?.json()?)
    }
    pub fn fetch(&self,s:&mut ClientState)->Result<()>{
        ensure!(cloudsync_engine::clientdb::cursor(&self.db)?==(s.epoch.clone(),s.seq),"remote cursor changed");
        self.fetch_index()?;*s=self.db.client_state()?;Ok(())
    }
    fn verify_history(&self,epoch:&str,seq:u64,expected:Option<&str>)->Result<()>{
        if let Some(expected)=expected{
            let page:Page=self.get("/v1/changes",&[("epoch",epoch.into()),("after",seq.to_string())])?;
            ensure!(page.epoch==epoch&&page.seq>=seq&&page.anchor.as_deref()==Some(expected),"remote history changed during reconciliation");
        }
        Ok(())
    }
    fn verify_current_history(&self)->Result<()>{
        let (epoch,seq)=cloudsync_engine::clientdb::cursor(&self.db)?;
        self.verify_history(&epoch,seq,cloudsync_engine::clientdb::checkpoint(&self.db)?.as_deref())
    }
    fn stream_snapshot(&self,epoch:&str,seq:u64,visit:&mut dyn FnMut(String,Entry)->Result<()>)->Result<()>{
        let mut after=String::new();
        loop{
            let response=self.read_request(self.req(reqwest::Method::GET,"/v1/snapshot/page").query(&[("epoch",epoch.into()),("seq",seq.to_string()),("after",after.clone()),("limit","1024".into())]))?;
            if after.is_empty()&&response.status()==reqwest::StatusCode::NOT_FOUND{
                let v:Snapshot=self.get("/v1/snapshot",&[])?;
                ensure!(v.epoch==epoch&&v.seq==seq,"snapshot changed");
                for(p,e)in v.entries{visit(p,e)?;}return Ok(());
            }
            let page:SnapshotPage=response.error_for_status()?.json()?;
            ensure!(page.epoch==epoch&&page.seq==seq&&page.entries.len()<=1024,"invalid snapshot page");
            let mut last=after.clone();
            for(p,e)in page.entries{
                ensure!(p>last&&valid_path(&p)&&e.valid()&&e.exists(),"invalid snapshot entry");
                last=p.clone();visit(p,e)?;
            }
            match page.next{
                None=>return Ok(()),
                Some(next)=>{ensure!(next==last&&next>after,"invalid snapshot continuation");after=next;}
            }
        }
    }
    fn fetch_index(&self)->Result<(String,u64)>{
        use cloudsync_engine::clientdb as d;
        let (mut epoch,mut seq)=d::cursor(&self.db)?;
        loop{
            let p:Page=self.get("/v1/changes",&[("epoch",epoch.clone()),("after",seq.to_string())])?;
            let previous=d::checkpoint(&self.db)?;
            let divergent=!epoch.is_empty()&&(p.epoch!=epoch||p.seq<seq||previous.as_ref().is_some_and(|hash|p.anchor.as_ref()!=Some(hash)));
            if divergent||epoch.is_empty(){
                ensure!(!p.epoch.is_empty(),"invalid remote history");
                d::replace_remote_checked(&self.db,&p.epoch,p.seq,None,p.head_checkpoint.as_deref(),divergent,|visit|{
                    self.stream_snapshot(&p.epoch,p.seq,visit)?;
                    self.verify_history(&p.epoch,p.seq,p.head_checkpoint.as_deref())
                })?;
                if divergent{eprintln!("Remote history changed; recovering the union of local and server files");}
                return Ok((p.epoch,p.seq));
            }
            if p.reset{
                match self.try_range_recovery(&epoch,seq){
                    Ok(Some(result))=>return Ok(result),
                    Ok(None)=>{},
                    Err(error)=>eprintln!("Range reconciliation will use the compatibility protocol: {error:#}"),
                }
                let r:Ranges=self.get("/v1/ranges",&[])?;
                ensure!(r.epoch==epoch&&r.seq>=seq,"history changed");
                let own=d::remote_summaries(&self.db)?;
                let diff:BTreeSet<u8>=own.keys().chain(r.groups.keys()).copied().filter(|k|own.get(k)!=r.groups.get(k)).collect();
                if !diff.is_empty()&&d::count(&self.db,1)? >=1024{
                    match self.sketch_recover_index(&r){
                        Ok(())=>return Ok((r.epoch,r.seq)),
                        Err(e)=>eprintln!("Sketch recovery will use partition summaries: {e:#}"),
                    }
                }
                if diff.is_empty(){
                    self.verify_current_history()?;self.verify_history(&r.epoch,r.seq,r.checkpoint.as_deref())?;
                    d::apply_sketch_checked(&self.db,&r.epoch,r.seq,&[],&Entries::new(),&r.groups,r.checkpoint.as_deref())?;
                }else if diff.len()>128{
                    d::replace_remote_checked(&self.db,&r.epoch,r.seq,Some(&r.groups),r.checkpoint.as_deref(),false,|visit|{
                        self.stream_snapshot(&r.epoch,r.seq,visit)?;
                        self.verify_current_history()?;self.verify_history(&r.epoch,r.seq,r.checkpoint.as_deref())
                    })?;
                }else{
                    d::replace_remote_checked(&self.db,&r.epoch,r.seq,Some(&r.groups),r.checkpoint.as_deref(),false,|visit|{
                        d::for_remote(&self.db,|p,e|{if !diff.contains(&prefix(&p)){visit(p,e)?;}Ok(())})?;
                        for k in &diff{
                            let part:Entries=self.get("/v1/bucket",&[("epoch",r.epoch.clone()),("seq",r.seq.to_string()),("bucket",k.to_string())])?;
                            for(p,e)in part{ensure!(prefix(&p)==*k,"invalid range");visit(p,e)?;}
                        }
                        self.verify_current_history()?;self.verify_history(&r.epoch,r.seq,r.checkpoint.as_deref())
                    })?;
                }
                return Ok((r.epoch,r.seq));
            }
            ensure!(p.epoch==epoch,"history changed");
            let mut next=seq;
            for ch in &p.changes{
                ensure!(ch.seq==next.checked_add(1).context("journal sequence overflow")?&&ch.seq<=p.seq&&valid_path(&ch.path)&&ch.entry.valid(),"invalid change");
                next=ch.seq;
            }
            ensure!(next>seq||next==p.seq,"journal page did not advance");
            if !p.changes.is_empty()||previous!=p.checkpoint{
                self.db.apply_remote_page_checked(&epoch,seq,&p.changes,p.checkpoint.as_deref())?;
            }
            seq=next;epoch=p.epoch;
            if seq==p.seq{return Ok((epoch,seq));}
        }
    }
    fn try_range_recovery(&self,epoch:&str,seq:u64)->Result<Option<(String,u64)>>{
        use cloudsync_engine::range_tree as tree;
        let response=self.read_request(self.req(reqwest::Method::GET,"/v1/tree"))?;
        if response.status()==reqwest::StatusCode::NOT_FOUND{return Ok(None);}
        let summary:tree::TreeSummary=response.error_for_status()?.json()?;
        ensure!(summary.epoch==epoch&&summary.seq>=seq&&summary.branches.values().all(|h|valid_hash(h)),"invalid range summary");
        let own=tree::summarize(&self.db.db,tree::REMOTE)?;
        let diff:BTreeSet<u8>=own.keys().chain(summary.branches.keys()).copied().filter(|k|own.get(k)!=summary.branches.get(k)).collect();
        if diff.len()>tree::MAX_BRANCHES{return Ok(None);}
        let branches:Vec<u8>=diff.iter().copied().collect();
        let local=tree::leaves(&self.db.db,tree::REMOTE,&branches)?;
        let remote:std::collections::BTreeMap<u16,String>=if branches.is_empty(){Default::default()}else{
            self.post("/v1/tree/branches",&tree::BranchRequest{epoch:summary.epoch.clone(),seq:summary.seq,branches})?
        };
        ensure!(remote.keys().all(|k|diff.contains(&tree::branch(*k))),"unexpected range branch");
        let expected:std::collections::BTreeMap<u8,String>=summary.branches.iter().filter(|(k,_)|diff.contains(*k)).map(|(k,v)|(*k,v.clone())).collect();
        ensure!(tree::branch_hashes(&remote)?==expected,"range branch verification failed");
        let selected:BTreeSet<u16>=local.keys().chain(remote.keys()).copied().filter(|k|local.get(k)!=remote.get(k)).collect();
        if selected.len()>tree::MAX_LEAVES{return Ok(None);}
        let entries:Entries=if selected.is_empty(){Entries::new()}else{
            self.post("/v1/tree/leaves",&tree::LeafRequest{epoch:summary.epoch.clone(),seq:summary.seq,leaves:selected.iter().copied().collect()})?
        };
        self.verify_current_history()?;self.verify_history(&summary.epoch,summary.seq,summary.checkpoint.as_deref())?;
        cloudsync_engine::clientdb::replace_range_leaves(&self.db,&summary,&selected,entries)?;
        Ok(Some((summary.epoch,summary.seq)))
    }
    fn sketch_recover_index(&self,summary:&Ranges)->Result<()>{
        use std::io::Read;
        use cloudsync_engine::sketch::{DiskRecovery,Lookup,CELL_BYTES,MAX_CELLS};
        let mut dec=DiskRecovery::new(&self.db)?;
        let mut start=0usize;let mut count=64usize;
        while start<MAX_CELLS{
            count=count.min(MAX_CELLS-start);
            let r=self.read_request(self.req(reqwest::Method::GET,"/v1/sketch").query(&[("epoch",summary.epoch.clone()),("seq",summary.seq.to_string()),("start",start.to_string()),("count",count.to_string())]))?.error_for_status()?;
            let mut bytes=Vec::with_capacity(count*CELL_BYTES);
            r.take((count*CELL_BYTES+1) as u64).read_to_end(&mut bytes)?;
            start+=count;
            if dec.add(&bytes,count)?{
                let (removed,ids)=dec.finish(&self.db)?;
                let received=if ids.is_empty(){Entries::new()}else{self.post("/v1/sketch/lookup",&Lookup{epoch:summary.epoch.clone(),seq:summary.seq,tokens:ids.clone()})?};
                cloudsync_engine::sketch::verify_lookup(&ids,&received)?;
                self.verify_current_history()?;self.verify_history(&summary.epoch,summary.seq,summary.checkpoint.as_deref())?;
                return cloudsync_engine::clientdb::apply_sketch_checked(&self.db,&summary.epoch,summary.seq,&removed,&received,&summary.groups,summary.checkpoint.as_deref());
            }
            count*=2;
        }
        anyhow::bail!("snapshot difference exceeded sketch budget")
    }
    pub fn manifest(&self,p:&str,e:&Entry)->Result<Manifest>{
        let m:Manifest=self.get("/v1/manifest",&[("path",p.into()),("hash",e.hash.clone())])?;
        ensure!(m.valid()&&m.entry().same(e),"invalid manifest");Ok(m)
    }
    fn pull(&mut self,p:&str,e:&Entry,l:&Entry,progress:Option<&client_native_progress::Attempt<'_>>,interrupt:Option<&(dyn Fn()->bool+Sync)>)->Result<&'static str>{
        ensure!(!self.exclusions.excludes(p),"excluded path");
        ensure!(self.w.inspect(p,None,true)?.same(l),"local file changed");
        if l.same(e){return Ok("");}
        let action=if e.exists(){"downloaded"}else{"removed"};
        if let Some(c)=&self.cloud{
            if l.kind=="file"&&e.kind=="dir"&&c.install(&self.w.root,p,l,&Entry::default())?{
                fs::create_dir(self.w.path(p)?)?;return Ok(action);
            }
            if l.kind=="dir"&&e.kind=="file"{
                fs::remove_dir(self.w.path(p)?)?;
                ensure!(c.install(&self.w.root,p,&Entry::default(),e)?,"could not create placeholder");
                return Ok(cloudsync_base::sync_protocol::CLOUD_ENTRY_SYNCED);
            }
            if c.install(&self.w.root,p,l,e)?{
                return Ok(if e.kind=="file"{cloudsync_base::sync_protocol::CLOUD_ENTRY_SYNCED}else{action});
            }
        }
        let stage=if e.kind=="file"{self.download(p,e,l,progress,interrupt)?}else{String::new()};
        self.apply_download(p,e,l,stage,interrupt)?;
        Ok(action)
    }
    fn preserve_tree_indexed(&self,epoch:&str,root:&str)->Result<()>{
        use cloudsync_engine::clientdb as d;
        let mut h=blake3::Hasher::new();h.update(self.id.as_bytes());h.update(root.as_bytes());
        let mut after=String::new();let mut found=false;
        loop{
            let rows=d::changed_local(&self.db,root,&after)?;
            if rows.is_empty(){break;}
            for(p,e)in rows{
                found=true;h.update(&(p.len() as u64).to_le_bytes());h.update(p.as_bytes());h.update(e.kind.as_bytes());h.update(e.hash.as_bytes());after=p;
            }
        }
        if !found{return Ok(());}
        let cp=format!("CloudSync-conflict-{}-{}",&self.id.chars().take(8).collect::<String>(),&h.finalize().to_hex().as_str()[..20]);
        let state=ClientState{epoch:epoch.into(),..ClientState::default()};
        let ensure_dir=|name:&str|->Result<()>{
            ensure!(valid_path(name),"conflict directory exceeds supported path length");
            if d::remember_conflict_dir(&self.db,name)?{
                let e=d::entry(&self.db.db,1,name)?;
                ensure!(!e.exists()||e.kind=="dir","conflict destination occupied: {name}");
                if !e.exists(){self.push(&state,name,"",&Entry::directory(),&e,None,None)?;}
            }
            Ok(())
        };
        ensure_dir(&cp)?;
        after.clear();
        loop{
            let rows=d::changed_local(&self.db,root,&after)?;
            if rows.is_empty(){break;}
            for(p,e)in rows{
                let dest=format!("{cp}/{p}");ensure!(valid_path(&dest),"conflict destination exceeds supported path length");
                for(i,_)in dest.match_indices('/'){ensure_dir(&dest[..i])?;}
                if e.kind=="dir"{ensure_dir(&dest)?;}
                else{
                    let remote=d::entry(&self.db.db,1,&dest)?;
                    ensure!(!remote.exists()||remote.same(&e),"conflict destination occupied: {dest}");
                    if !remote.same(&e){
                        self.push(&state,&dest,&p,&e,&remote,None,None)?;
                        self.activity(&dest,"conflict",cloudsync_base::sync_protocol::ItemKind::File,e.size);
                        if self.cloud.is_some(){
                            if let Ok(mut map)=self.joint_diagnostics.lock(){
                                insert_joint_diagnostic_bounded(&mut map,p.clone(),JointDiagnostic::at_event(JointDiagKind::Conflict(dest.clone()),&e.file_key,current_joint_file_id(&self.w,&p)),MAX_JOINT_DIAGNOSTICS,|k|current_joint_file_id(&self.w,k));
                            }
                            if let Ok(fp)=self.w.path(&p){
                                if fp.exists(){
                                    cloudsync_base::platform::publish_file_feedback(&fp,cloudsync_base::platform::FileFeedback::Conflict);
                                    cloudsync_base::platform::refresh_file(&fp);
                                }
                            }
                        }
                    }
                }
                after=p;
            }
        }
        eprintln!("Preserved concurrent directory changes: {cp}");Ok(())
    }
    fn finish_reconcile(&self,s:&mut ClientState,p:&str,l:&Entry,b:&Entry,result:Entry,action:&str)->Result<()>{
        let actual=self.w.inspect_by_time(p,&result)?;
        self.db.save_reconciled(p,&result,Some(&actual))?;
        if actual.exists(){s.observed.insert(p.into(),actual);}else{s.observed.remove(p);}
        if !action.is_empty(){
            if result.kind=="file"{
                self.activity(p,action,cloudsync_base::sync_protocol::ItemKind::File,result.size);
            }else if result.kind=="dir"{
                self.activity(p,action,cloudsync_base::sync_protocol::ItemKind::Dir,0);
            }else if l.kind=="file"||b.kind=="file"{
                self.activity(p,action,cloudsync_base::sync_protocol::ItemKind::File,l.size.max(b.size));
            }else if l.kind=="dir"||b.kind=="dir"{
                self.activity(p,action,cloudsync_base::sync_protocol::ItemKind::Dir,0);
            }
        }
        if result.exists(){s.base.insert(p.into(),result);}else{s.base.remove(p);}Ok(())
    }
    fn reconcile_forced(&mut self,s:&mut ClientState,p:&str,l:Entry,side:cloudsync_base::reconcile::Side,advisory_pass:Option<&client_native_progress::PassGuard>,interrupt:Option<&(dyn Fn()->bool+Sync)>)->Result<bool>{
        let b=s.base.get(p).cloned().unwrap_or_default();
        let r=s.remote.get(p).cloned().unwrap_or_default();
        use cloudsync_base::reconcile::Side;
        if !l.same(&r)&&((side==Side::Remote&&r.kind=="file"&&l.kind!="dir"&&l.same(&b))
            ||(side==Side::Local&&l.kind=="file"&&r.kind!="dir"&&r.same(&b))){
            return self.reconcile(s,p,l,advisory_pass,interrupt)
        }
        let mut pushed=false;
        let (result,action)=if l.same(&r){
            if let Some(c)=&self.cloud{if r.kind=="file"{c.mark(&self.w.root,p,&r)?;}}
            (r,"")
        }
        else if side==Side::Remote{
            #[cfg(windows)]
            let repin=if let Some(provider)=self.cloud.as_ref().filter(|_|self.review.active()&&l.kind=="file"
                &&r.kind=="file"&&!l.same(&b)&&!r.same(&b)){
                ensure!(self.w.inspect(p,None,true)?==l,"reviewed file changed before replacement");
                provider.prepare_preserved_conflict(&self.w.root,p,&l,false)?
            }else{false};
            let action=self.pull(p,&r,&l,None,interrupt)?;
            #[cfg(windows)]
            if repin{cloudsync_engine::cloud::keep_local(&self.w.path(p)?)?;}
            (r,action)
        }else{
            let e=self.push(s,p,p,&l,&r,None,interrupt)?;
            pushed=true;
            if let Some(c)=&self.cloud{if e.kind=="file"{c.mark(&self.w.root,p,&e)?;}}
            let action=if l.exists(){"uploaded"}else{"removed"};(e,action)
        };
        self.finish_reconcile(s,p,&l,&b,result,action)?;
        if self.review.active()&&self.cloud.is_some()&&l.kind=="file"&&b.kind!="dir"{
            let fp=self.w.path(p)?;
            cloudsync_base::platform::publish_file_feedback(&fp,cloudsync_base::platform::FileFeedback::ResolvedWarning);
            cloudsync_base::platform::refresh_file(&fp);
        }
        Ok(pushed)
    }
    fn explorer_shell_sink(&self,target:&Path,upload:bool)->Option<client_native_progress::ShellCallback>{
        #[cfg(windows)]
        {
            if self.cloud.is_none()||!cloudsync_engine::cloud::explorer_registered(&self.w.root).unwrap_or(false){return None}
            let root=self.w.root.clone();
            let root_id=cloudsync_engine::cloud::file_id(&root).ok().filter(|s|!s.is_empty())?;
            let target_path=target.to_path_buf();
            let target_id=cloudsync_engine::cloud::file_id(&target_path).ok().filter(|s|!s.is_empty())?;
            let invalidated=std::sync::atomic::AtomicBool::new(false);
            Some(Box::new(move|done,total,active|{
                if invalidated.load(std::sync::atomic::Ordering::Acquire){return;}
                let ok=cloudsync_engine::cloud::file_id(&root).ok().as_deref()==Some(root_id.as_str())
                    &&cloudsync_engine::cloud::file_id(&target_path).ok().as_deref()==Some(target_id.as_str());
                if !ok{
                    invalidated.store(true,std::sync::atomic::Ordering::Release);
                    return;
                }
                display_transfer(&target_path,done,total,if active{DisplayPhase::for_file(upload)}else{DisplayPhase::Clear});
            }))
        }
        #[cfg(not(windows))]
        {
            let _=(target,upload);
            None
        }
    }
    fn ordinary_progress<'p>(&self,p:&'p str,l:&Entry,direction:client_native_progress::Direction,advisory_pass:Option<&client_native_progress::PassGuard>)->Option<client_native_progress::Attempt<'p>>{
        if !valid_path(p){return None}
        if !l.exists()&&direction==client_native_progress::Direction::Download{
            return Some(client_native_progress::Attempt::new_with(p,direction,advisory_pass,None))
        }
        if l.kind!="file"||l.file_key.is_empty(){return None}
        let path=self.w.path(p).ok()?;let meta=fs::symlink_metadata(&path).ok()?;
        if !meta.is_file()||meta.file_type().is_symlink(){return None}
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if meta.file_attributes()&0x400!=0{
                if self.cloud.is_none()||!cloudsync_engine::cloud::is_placeholder(&path)||!cloudsync_engine::cloud::local_thumbnail_available(&path).unwrap_or(false){
                    return None
                }
            }
        }
        if file_key(&path,&meta)!=l.file_key{return None}
        let shell=self.explorer_shell_sink(&path,direction==client_native_progress::Direction::Upload);
        Some(client_native_progress::Attempt::new_with(p,direction,advisory_pass,shell))
    }
    fn reconcile(&mut self,s:&mut ClientState,p:&str,l:Entry,advisory_pass:Option<&client_native_progress::PassGuard>,interrupt:Option<&(dyn Fn()->bool+Sync)>)->Result<bool>{
        let b=s.base.get(p).cloned().unwrap_or_default();let r=s.remote.get(p).cloned().unwrap_or_default();
        let mut action="";let mut progress=None;let mut pushed=false;
        let result=if l.same(&r){
            if let Some(c)=&self.cloud{if r.kind=="file"{c.mark(&self.w.root,p,&r)?;}}
            r
        }else if l.same(&b){
            if r.kind=="file"{progress=self.ordinary_progress(p,&l,client_native_progress::Direction::Download,advisory_pass);}
            action=self.pull(p,&r,&l,progress.as_ref(),interrupt)?;r}
        else if r.same(&b){
            if l.kind=="file" && l.size==0 {
                if let Ok(fp)=self.w.path(p) {
                    if self.empty_file_guard.should_skip_zero_byte_upload(
                        p,
                        &fp,
                        &l.file_key,
                        0,
                        cloudsync_base::empty_file_policy::EmptyFileUploadSupport::Supported,
                    ) {
                        return Ok(false);
                    }
                }
            }
            action=if l.exists(){"uploaded"}else{"removed"};
            if r.kind!="dir"{progress=self.ordinary_progress(p,&l,client_native_progress::Direction::Upload,advisory_pass);}
            let e=self.push(s,p,p,&l,&r,progress.as_ref(),interrupt)?;
            pushed=true;
            if let Some(c)=&self.cloud{if e.kind=="file"{c.mark(&self.w.root,p,&e)?;}}
            e
        }else{
            ensure!(l.kind!="dir"&&r.kind!="dir"&&b.kind!="dir","directory conflict");
            let mut preserved_conflict=None;
            #[cfg(windows)]
            let mut conflict_commit=None;
            if l.kind=="file"{
                let (parent,name)=p.rsplit_once('/').map_or(("",p),|(a,b)|(a,b));
                let cp=format!("{}{}.conflict-{}-{}",if parent.is_empty(){String::new()}else{format!("{parent}/")},if name.len()<80{name.to_string()}else{digest(name.as_bytes())[..16].to_string()},&self.id.chars().take(8).collect::<String>(),&l.hash.chars().take(12).collect::<String>());
                let prior=cloudsync_engine::clientdb::entry(&self.db.db,1,&cp)?;
                ensure!(!prior.exists()||prior.same(&l),"conflict destination occupied");
                let committed=if !prior.same(&l){self.push(s,&cp,p,&l,&prior,None,interrupt)?}else{prior};
                #[cfg(windows)]
                {conflict_commit=Some((cp.clone(),committed));}
                #[cfg(not(windows))]
                let _=committed;
                self.activity(&cp,"conflict",cloudsync_base::sync_protocol::ItemKind::File,l.size);
                eprintln!("Preserved concurrent version: {cp}");
                preserved_conflict=Some(cp);
            }
            // The local version is now preserved. History accepts ordinary
            // files only, so detach the resident CF identity before pulling.
            #[cfg(windows)]
            let repaired=if let Some((cp,committed))=conflict_commit.as_ref().filter(|_|r.kind=="file"){
                self.apply_pinned_conflict(p,&l,&r,cp,committed,interrupt)?
            }else{false};
            #[cfg(not(windows))]
            let repaired=false;
            if repaired {
                action="downloaded";
            }else{
                #[cfg(windows)]
                let repin=if let Some(provider)=self.cloud.as_ref().filter(|_|l.kind=="file"){
                    provider.prepare_preserved_conflict(&self.w.root,p,&l,r.kind=="file")?
                }else{false};
                action=self.pull(p,&r,&l,None,interrupt)?;
                #[cfg(windows)]
                if repin&&r.kind=="file"{cloudsync_engine::cloud::keep_local(&self.w.path(p)?)?;}
            }
            if self.cloud.is_some()&&l.kind=="file"{
                if let Ok(fp)=self.w.path(p){
                    if fp.exists(){
                        if let Some(cp)=preserved_conflict{
                            let post_key=fs::symlink_metadata(&fp).ok().map(|m|file_key(&fp,&m)).unwrap_or_default();
                            if let Ok(mut map)=self.joint_diagnostics.lock(){
                                insert_joint_diagnostic_bounded(&mut map,p.to_string(),JointDiagnostic::at_event(JointDiagKind::Conflict(cp),&post_key,current_joint_file_id(&self.w,p)),MAX_JOINT_DIAGNOSTICS,|k|current_joint_file_id(&self.w,k));
                            }
                        }
                        cloudsync_base::platform::publish_file_feedback(&fp,cloudsync_base::platform::FileFeedback::Conflict);
                        cloudsync_base::platform::refresh_file(&fp);
                    }
                }
            }
            r
        };
        self.finish_reconcile(s,p,&l,&b,result,action)?;
        if let Some(attempt)=progress.as_ref(){
            let verified=s.base.get(p).zip(s.observed.get(p)).is_some_and(|(base,actual)|base.same(actual));
            attempt.finish(verified);
            #[cfg(windows)]
            if verified&&matches!(action,"downloaded"|cloudsync_base::sync_protocol::CLOUD_ENTRY_SYNCED)&&self.cloud.is_some()&&cloudsync_engine::cloud::explorer_registered(&self.w.root).unwrap_or(false){
                if let Ok(tp)=self.w.path(p){display_transfer(&tp,0,0,DisplayPhase::Clear);}
            }
        }
        Ok(pushed)
    }
    #[cfg(windows)]
    fn pending_directory_feedback(&self)->Result<BTreeSet<String>>{
        // Capture changed directories and the parents of changed/deleted
        // children before settle removes their rows. Sparse watches must
        // not walk the whole local tree to deliver Explorer feedback.
        let mut folders=BTreeSet::new();
        let mut q=self.db.db.prepare_cached("SELECT p.path,COALESCE(json_extract(l.entry,'$.kind')='dir',0)
            FROM client_pending p LEFT JOIN client_entries l ON l.scope=2 AND l.path=p.path")?;
        let mut rows=q.query([])?;
        while let Some(row)=rows.next()?{
            let path:String=row.get(0)?;
            if row.get::<_,bool>(1)?{folders.insert(path.clone());}
            let mut current=path.as_str();
            while let Some((parent,_))=current.rsplit_once('/'){
                if !folders.insert(parent.to_owned()){break;}
                current=parent;
            }
        }
        Ok(folders)
    }
    #[cfg(windows)]
    fn pending_only_just_pushed(&self,pushed:&BTreeSet<String>)->Result<bool>{
        if pushed.is_empty(){return Ok(false);}
        let mut q=self.db.db.prepare_cached("SELECT c.path,c.lb,EXISTS(SELECT 1 FROM client_cloud_remark r WHERE r.path=c.path) FROM client_comparison c")?;
        let mut rows=q.query([])?;
        while let Some(row)=rows.next()?{
            let path:String=row.get(0)?;
            let lb:bool=row.get(1)?;
            let remark:bool=row.get(2)?;
            if !lb||remark||!pushed.contains(&path){return Ok(false);}
        }
        Ok(true)
    }
    #[cfg(windows)]
    fn settle_directory_feedback(&self,changed:Option<BTreeSet<String>>,just_pushed:Option<&BTreeSet<String>>)->Result<()>{
        if self.cloud.is_none() || !cloudsync_engine::cloud::owned_root(&self.w.root)?{return Ok(());}
        self.w.verify()?;
        let mark=|name:&str|->Result<()>{
            if !valid_path(name)||self.exclusions.excludes(name)||cloudsync_engine::clientdb::source_deferral_related(&self.db,name)?{return Ok(());}
            let local=cloudsync_engine::clientdb::entry(&self.db.db,2,name)?;
            if local.kind!="dir"||local.file_key.is_empty(){return Ok(());}
            let base=cloudsync_engine::clientdb::entry(&self.db.db,0,name)?;
            if !local.same(&base){return Ok(());}
            let pushed_here=just_pushed.is_some_and(|s|s.contains(name));
            if !pushed_here{
                let remote=cloudsync_engine::clientdb::entry(&self.db.db,1,name)?;
                if !base.same(&remote)||base.revision!=remote.revision||base.object_id!=remote.object_id{return Ok(());}
            }else if base.revision==0{
                return Ok(());
            }
            let path=self.w.path(name)?;
            // The native helper checks the indexed NTFS ID on its open
            // handle, including after renames or replacement by another item.
            self.cloud.as_ref().context("missing directory provider")?.directories.settle(name,&path,&local.file_key)
        };
        if let Some(names)=changed{
            for name in names.iter().rev(){let _=mark(name);}
        }else{
            let mut q=self.db.db.prepare_cached("SELECT path FROM client_entries WHERE scope=2 AND json_extract(entry,'$.kind')='dir' ORDER BY path DESC")?;
            let mut rows=q.query([])?;
            while let Some(row)=rows.next()?{let _=mark(&row.get::<_,String>(0)?);}
        }
        Ok(())
    }
    #[cfg(windows)]
    fn recover_joint_readbacks_on_idle(&mut self,epoch:&str){
        let Some(joint)=self.joint.as_mut() else{return};
        let paths=joint.idle_readback_paths();
        if paths.is_empty(){return;}
        let owner_epoch=if epoch.is_empty(){self.id.as_str()}else{epoch};
        let Some(diag_snapshot)=joint_diagnostic_snapshot(self.joint_diagnostics.lock()) else{
            for rel in paths{joint.discard_idle_readback(&rel);}
            return;
        };
        for rel in paths{
            // Reuse the verified workspace path and exactly the same source,
            // scope, badge and physical-ID observation as the full pass.
            // Unknown observations retire this volatile witness, not the
            // durable pending row, and never synthesize a healthy badge.
            let observed=(||{
                let path=self.w.path(&rel).ok()?;
                let meta=fs::symlink_metadata(&path).ok()?;
                if meta.file_type().is_symlink(){return None;}
                let excluded=joint_scope_observation(self.exclusions.excludes(&rel),
                    ||cloudsync_engine::cloud::joint_scope_pin_observation(&path))?;
                let current_id=cloudsync_engine::cloud::file_id(&path).ok()?;
                let badge=joint_badge_for_observation(diag_snapshot.get(&rel),Some(&current_id))?;
                let source_tag=joint_index_source(cloudsync_engine::clientdb::entry(&self.db.db,0,&rel),
                    meta.is_dir(),meta.len())?;
                Some((excluded,current_id,badge,source_tag))
            })();
            let Some((excluded,id,badge,source_tag))=observed else{
                joint.discard_idle_readback(&rel);continue;
            };
            if joint.recover_idle_item_for_observed_id(&self.w.root,&self.w.state,owner_epoch,
                &rel,&source_tag,excluded,&badge,&id).is_err(){
                eprintln!("Explorer idle readback recovery held; original durable attempt retained");
            }
        }
    }
    #[cfg(windows)]
    fn publish_joint_workspace_items(&mut self,epoch:&str){
        let Some(joint)=self.joint.as_mut() else{return};
        let owner_epoch=if epoch.is_empty(){self.id.as_str()}else{epoch};
        let Some(diag_snapshot)=joint_diagnostic_snapshot(self.joint_diagnostics.lock()) else{
            eprintln!("Explorer joint diagnostic observation unavailable; retaining prior status");
            return
        };
        let mut it=walkdir::WalkDir::new(&self.w.root).min_depth(1).into_iter();
        let mut incomplete=false;
        while let Some(entry)=next_joint_walk_entry(&mut it,&mut incomplete){
            if entry.file_name().to_string_lossy().eq_ignore_ascii_case(cloudsync_base::model::WORK){
                if entry.file_type().is_dir(){it.skip_current_dir();}
                continue;
            }
            let path=entry.path();
            let Ok(rel_os)=path.strip_prefix(&self.w.root) else{continue};
            let Some(rel_raw)=rel_os.to_str() else{continue};
            let rel=rel_raw.replace('\\',"/");
            if !valid_path(&rel){continue;}
            let Ok(meta)=fs::symlink_metadata(path) else{incomplete=true;continue};
            if meta.file_type().is_symlink(){continue;}
            let Some(excluded)=joint_scope_observation(self.exclusions.excludes(&rel),||cloudsync_engine::cloud::joint_scope_pin_observation(path)) else{
                incomplete=true;continue;
            };
            let record=diag_snapshot.get(&rel);
            let current_id=cloudsync_engine::cloud::file_id(path).ok();
            let Some(badge)=joint_badge_for_observation(record,current_id.as_deref()) else{
                incomplete=true;continue;
            };
            let Some(source_tag)=joint_index_source(cloudsync_engine::clientdb::entry(&self.db.db,0,&rel),meta.is_dir(),meta.len()) else{
                incomplete=true;continue;
            };
            if joint.publish_item_for_observed_id(&self.w.root,&self.w.state,owner_epoch,&rel,&source_tag,excluded,&badge,current_id.as_deref()).is_err(){
                incomplete=true;
            }
        }
        // This pass has no global census/retirement/clear authority. It only
        // attempts individual qualified positive updates. Never infer absence
        // or complete visual acceptance from an incomplete walk.
        if incomplete{
            eprintln!("Explorer joint item observation incomplete; unobserved status retained");
        }
    }
    fn activity(&self,p:&str,action:&str,kind:cloudsync_base::sync_protocol::ItemKind,size:u64){
        let time=unix_seconds();
        let kind_str=match kind{
            cloudsync_base::sync_protocol::ItemKind::File=>"file",
            cloudsync_base::sync_protocol::ItemKind::Dir=>"dir",
        };
        let a=Activity{path:p.into(),action:action.into(),kind:Some(kind_str.into()),size,time};
        if let Err(e)=self.db.record_activity(&a){eprintln!("Activity history: {e:#}");}
        cloudsync_base::sync_protocol::emit_activity(&a.path,&a.action,kind,a.size,a.time);
    }
    pub fn sync_once(&mut self,force:bool)->Result<()>{self.sync_scan(Scan::Full(force),None,false)}
    /// Process an explicit batch of filesystem notifications and remote changes.
    pub fn sync_paths(&mut self,paths:std::collections::BTreeMap<String,bool>)->Result<()>{
        self.sync_scan(if paths.is_empty(){Scan::Unchanged}else{Scan::Paths(paths)},None,true)
    }
    /// Refresh the persisted remote index without changing local files.
    pub fn fetch_persisted(&self)->Result<(String,u64)>{self.fetch_index()}
    fn reconcile_moves_indexed(&self,mut epoch:String,mut seq:u64)->Result<(String,u64)>{
        use cloudsync_engine::clientdb as d;
        use cloudsync_engine::moves::{MoveRequest,MoveReceipt};
        let mut pushed=false;
        let mut after=String::new();
        d::begin_moves(&self.db)?;
        loop{
            let rows=d::move_candidates(&self.db,true,&after)?;
            if rows.is_empty(){break;}
            for(from,to)in rows{
                after=from.clone();
                if d::move_handled(&self.db,&from)?{continue;}
                if self.exclusions.intersects(&from)||self.exclusions.intersects(&to)||d::move_intersects_rules(&self.db,&from,&to)?{continue;}
                if !d::clean_move(&self.db,1,2,&from,&to)?{continue;}
                let basis=d::tree_digest(&self.db,1,&from,true)?;
                if d::tree_digest(&self.db,0,&from,true)?!=basis{continue;}
                if let Some((p,_))=to.rsplit_once('/'){if d::entry(&self.db.db,1,p)?.kind!="dir"{continue;}}
                if !d::verify_tree(&self.w,&self.db,&to)?{continue;}
                let id=digest(&serde_json::to_vec(&(&self.id,&epoch,&from,&to,&basis.1))?);
                let request=MoveRequest{id,epoch:epoch.clone(),source:from.clone(),destination:to,basis:basis.1};
                let response=native_http_once(self.mutation_request(self.req(reqwest::Method::POST,"/v1/move").json(&request))?)?;
                if matches!(response.status(),reqwest::StatusCode::NOT_FOUND|reqwest::StatusCode::NOT_IMPLEMENTED){return Ok((epoch,seq));}
                let _:MoveReceipt=response.error_for_status()?.json()?;
                pushed=true;d::mark_move_handled(&self.db,&from)?;
            }
        }
        if pushed{(epoch,seq)=self.fetch_index()?;}
        after.clear();d::begin_moves(&self.db)?;
        loop{
            let rows=d::move_candidates(&self.db,false,&after)?;
            if rows.is_empty(){break;}
            for(from,to)in rows{
                after=from.clone();
                if d::move_handled(&self.db,&from)?{continue;}
                if self.exclusions.intersects(&from)||self.exclusions.intersects(&to)||d::move_intersects_rules(&self.db,&from,&to)?{continue;}
                if !d::clean_move(&self.db,2,1,&from,&to)?{continue;}
                if let Some((p,_))=to.rsplit_once('/'){if d::entry(&self.db.db,2,p)?.kind!="dir"{continue;}}
                if !d::verify_tree(&self.w,&self.db,&from)?{continue;}
                cloudsync_engine::moves::rename_no_replace(&self.w.path(&from)?,&self.w.path(&to)?)?;
                d::observe_filtered(&self.w,&self.db,Scan::Paths(std::collections::BTreeMap::from([(from.clone(),true),(to,true)])),&self.exclusions)?;
                d::mark_move_handled(&self.db,&from)?;
            }
        }
        Ok((epoch,seq))
    }
    /// Change only the temporary execution plan. An unanswered row stays in
    /// client_pending and retains its common baseline across watcher restarts.
    fn review_native_plan(&mut self,epoch:&str)->Result<()> {
        use cloudsync_engine::clientdb as d;
        use cloudsync_base::sync_decision::{Choice,Item,MissingChoice};
        let rows={
            let mut q=self.db.db.prepare("SELECT path,lk='' FROM sync_plan WHERE
                (lk='' AND bk<>'' AND rk<>'') OR
                (side=0 AND lk='file' AND rk='file' AND bk<>'dir' AND NOT lr AND NOT lb AND NOT rb)
                ORDER BY path")?;
            let rows=q.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,bool>(1)?)))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        for (path,missing) in rows {
            if self.review.ancestor(&path).is_some(){continue;}
            let b=d::entry(&self.db.db,0,&path)?;
            let r=d::entry(&self.db.db,1,&path)?;
            if missing {
                let tree=d::tree_digest(&self.db,1,&path,true)?;
                let children=usize::try_from(tree.0.saturating_sub(1))?;
                let blocked=if b.kind!=r.kind||d::tree_digest(&self.db,0,&path,true)?!=tree {"changed"}
                    else if children!=0 {"nonempty"} else {""};
                let decision=self.review.missing(&path,&(epoch,&b,&r,tree),r.kind=="file",children,blocked,true)?;
                let sub=rusqlite::params![path,format!("{path}/"),format!("{path}0")];
                self.db.db.execute("DELETE FROM sync_dirs WHERE path=?1 OR (path>=?2 AND path<?3)",sub)?;
                match decision {
                    MissingChoice::Hold=>{
                        self.db.db.execute("DELETE FROM sync_plan WHERE path=?1 OR (path>=?2 AND path<?3)",sub)?;
                    }
                    MissingChoice::Restore=>{
                        self.db.db.execute("UPDATE sync_plan SET side=2,phase=CASE WHEN rk='dir' THEN 0 ELSE 1 END,
                            depth=length(path)-length(replace(path,'/',''))
                            WHERE (path=?1 OR (path>=?2 AND path<?3)) AND lk=''",sub)?;
                    }
                    MissingChoice::Remove=>{
                        self.db.db.execute("UPDATE sync_plan SET side=1 WHERE path=?1",[&path])?;
                    }
                }
            }else{
                let l=d::entry(&self.db.db,2,&path)?;
                let fp=self.w.path(&path)?;
                let item=Item::capture(&(epoch,&l,&r,&b),l.modified/1_000_000_000,
                    (r.modified/1_000_000_000) as i64,l.size,r.size)?;
                let Some(choice)=self.review.file(&path,item)? else {
                    d::done(&self.db,&path)?;
                    if self.cloud.is_some() {
                        cloudsync_base::platform::publish_file_feedback(&fp,cloudsync_base::platform::FileFeedback::Conflict);
                        cloudsync_base::platform::refresh_file(&fp);
                    }
                    continue;
                };
                ensure!(self.w.inspect(&path,None,true)?==l,"local conflict changed");
                // Side zero keeps the ordinary conflict-copy transaction,
                // including CF placeholder handling and pinned-file recovery.
                let side=match choice {Choice::Local=>1,Choice::Remote=>2,Choice::Both=>0,Choice::Latest=>unreachable!()};
                self.db.db.execute("UPDATE sync_plan SET side=?2 WHERE path=?1",rusqlite::params![path,side])?;
            }
        }
        Ok(())
    }
    fn sync_scan(&mut self,mode:Scan,observer:Option<&Observer>,resume:bool)->Result<()>{
        let _=self.sync_scan_with_interrupt(mode,observer,resume,None)?;
        Ok(())
    }
    fn sync_scan_with_interrupt(&mut self,mode:Scan,observer:Option<&Observer>,resume:bool,interrupt:Option<&(dyn Fn()->bool+Sync)>)->Result<bool>{
        use cloudsync_engine::clientdb as d;
        #[cfg(windows)]
        let mode=if self.recover_conflict_repin()? {Scan::Full(true)} else {mode};
        self.exclusions=cloudsync_base::exclusions::Rules::read(&self.w.state)?;
        let _shell_results=self.exclusions.publish_shell_scope(&self.w.state,None);
        let scope_changed=d::configure_rules(&self.db,&self.exclusions)?;
        let mode=if scope_changed{Scan::Full(true)}else{mode};
        let resume=resume&&!scope_changed;
        if matches!(mode,Scan::Unchanged)&&resume&&self.db.pending()?.is_none()&&!d::has_pending(&self.db)?&&!d::source_deferrals(&self.db)?&&!d::cache_pending(&self.db)?&&cloudsync_engine::journal::idle(&self.w,&self.db)?{
            if let Some((epoch,seq,count,bytes))=&self.idle{
                self.w.verify()?;
                let p:Page=self.get("/v1/changes",&[("epoch",epoch.clone()),("after",seq.to_string())])?;
                if !p.reset&&p.epoch==*epoch&&p.seq==*seq&&p.changes.is_empty()&&d::checkpoint(&self.db)?==p.anchor{
                    let (idle_epoch,idle_count,idle_bytes)=(epoch.clone(),*count,*bytes);
                    #[cfg(windows)]
                    self.recover_joint_readbacks_on_idle(&idle_epoch);
                    #[cfg(not(windows))]
                    let _=idle_epoch;
                    self.review.summary(idle_count,idle_bytes,None);return Ok(true);
                }
            }
        }
        #[cfg(windows)]
        let had_idle_checkpoint=self.idle.is_some();
        self.idle=None;
        if let Some(c)=&self.cloud{c.status(1);}
        let recovered=self.db.pending()?.is_some();
        self.db.recover(&self.w)?;
        #[cfg(windows)]
        {
            crate::client_replacement::reconcile_projections(&self.w,&self.db)?;
            self.reconcile_client_replacement_projections()?;
        }
        let mode=if recovered{Scan::Full(true)}else{mode};
        let (mode,cursor)=cloudsync_engine::journal::plan_client(&self.w,&self.db,mode,resume&&!recovered)?;
        #[cfg(windows)]
        let sparse_feedback=had_idle_checkpoint&&!matches!(mode,Scan::Full(_));
        let scrub=matches!(mode,Scan::Full(true));
        if let Some(c)=&self.cloud{if let Err(e)=c.service_policy(&self.w,&mode,&self.exclusions,&self.db){if let Some(o)=observer{o.invalidate();}return Err(e);}}
        let mut scan_deferred=match d::observe_filtered_deferred(&self.w,&self.db,mode,&self.exclusions){
            Ok(held)=>held,Err(e)=>{if let Some(o)=observer{o.invalidate();}return Err(e);}
        };
        cloudsync_engine::journal::save(&self.db,cursor.as_ref())?;
        if scope_changed&&!d::source_deferrals(&self.db)?{d::finish_rules_scan(&self.db)?;}
        if scrub{cloudsync_engine::catalog::prune(&self.db.db)?;crate::storage::cleanup_client(&self.w,&self.db,&crate::storage::Policy::default())?;}
        let (epoch,seq)=self.fetch_index()?;
        if d::recovery_scan_pending(&self.db)?{
            scan_deferred=d::observe_filtered_deferred(&self.w,&self.db,Scan::Full(true),&self.exclusions)?;
            if !d::source_deferrals(&self.db)?{d::finish_recovery_scan(&self.db)?;}
        }
        let (epoch,seq)=match self.reconcile_moves_indexed(epoch,seq){
            Ok(v)=>v,Err(e)=>{if let Some(o)=observer{o.invalidate();}return Err(e);}
        };
        d::prepare(&self.db)?;
        if self.review.active(){
            cloudsync_base::sync_protocol::emit_sync_start();
            self.review_native_plan(&epoch)?;
        }
        let mut after=String::new();
        while let Some(root)=d::next_preserve(&self.db,&after)?{
            self.preserve_tree_indexed(&epoch,&root)?;after=root;
        }
        d::adopt_matching(&self.db,self.cloud.is_some())?;
        struct BatchProgressReset{slot:std::sync::Arc<std::sync::Mutex<Option<std::sync::Arc<CloudTransferBatch>>>>}
        impl Drop for BatchProgressReset{
            fn drop(&mut self){
                if let Ok(mut g)=self.slot.lock(){
                    if let Some(b)=g.take(){b.clear_all();}
                }
            }
        }
        let _batch_reset=BatchProgressReset{slot:self.cloud_progress.clone()};
        let mut files=transfer::FileBatches::default();
        // Re-observe a current ordinary leaf before attaching the exclusive
        // sharing-conflict badge. A scan failure alone is not proof that a
        // subsequently replaced pathname belongs to that same file.
        if self.cloud.is_some(){
            for (rel,error) in &scan_deferred{
                if !matches!(error,cloudsync_base::upload_source::UploadSourceError::Busy){continue}
                let Ok(path)=self.w.path(rel)else{continue};
                let Some(id)=current_joint_file_id(&self.w,rel)else{continue};
                if !matches!(cloudsync_base::upload_source::StableUploadSource::open(&path),Err(cloudsync_base::upload_source::UploadSourceError::Busy)){continue}
                let diagnostic=JointDiagnostic::at_event(JointDiagKind::WaitingUpload,&id,current_joint_file_id(&self.w,rel));
                if diagnostic.physical.is_none(){continue}
                if let Ok(mut map)=self.joint_diagnostics.lock(){
                    if !map.get(rel).is_some_and(|r|r.matches_id(Some(&id))&&matches!(&r.kind,JointDiagKind::Failure(_)|JointDiagKind::Conflict(_))){
                        insert_joint_diagnostic_bounded(&mut map,rel.clone(),diagnostic,MAX_JOINT_DIAGNOSTICS,|k|current_joint_file_id(&self.w,k));
                    }
                }
            }
        }
        let mut errors=scan_deferred.into_iter().map(|(path,error)|(path,anyhow::Error::new(error))).collect::<Vec<_>>();
        if errors.is_empty()&&d::source_deferrals(&self.db)?{errors.push((String::new(),cloudsync_base::upload_source::UploadSourceError::Unknown("source scan deferred".into()).into()));}
        let mut started=false;let mut advisory_pass=None;let mut interrupted=false;
        #[cfg(windows)]
        let mut pushed_paths=BTreeSet::<String>::new();
        loop{
            let work=d::work(&self.db)?;
            if work.is_empty(){break;}
            if self.cloud.is_some(){
                let mut planned=Vec::new();
                for (p,side) in &work{
                    if let Ok((st,loc))=d::path_state(&self.db,&epoch,seq,p){
                        let b=st.base.get(p).cloned().unwrap_or_default();
                        let r=st.remote.get(p).cloned().unwrap_or_default();
                        if !loc.same(&r){
                            let size=match side{
                                Some(cloudsync_base::reconcile::Side::Local)=>if loc.kind=="file"{loc.size}else{0},
                                Some(cloudsync_base::reconcile::Side::Remote)=>if r.kind=="file"&&loc.kind=="file"&&self.w.path(p).ok().is_some_and(|fp|fp.exists()&&!cloudsync_engine::cloud::is_placeholder(&fp)){r.size}else{0},
                                None=>if r.same(&b)&&loc.kind=="file"{loc.size}
                                      else if loc.same(&b)&&r.kind=="file"&&loc.kind=="file"&&self.w.path(p).ok().is_some_and(|fp|fp.exists()&&!cloudsync_engine::cloud::is_placeholder(&fp)){r.size}
                                      else if r.kind=="file"&&loc.kind=="file"{loc.size.max(r.size)}
                                      else{0},
                            };
                            if size>0{if let Ok(fp)=self.w.path(p){planned.push((fp,size));}}
                        }
                    }
                }
                if let Ok(mut slot)=self.cloud_progress.lock(){
                    if let Some(old)=slot.take(){old.clear_all();}
                    *slot=CloudTransferBatch::plan(&self.w.root,&planned);
                }
            }
            let mut completed=std::collections::VecDeque::new();
            let mut cursor=0;
            while cursor<work.len()||!completed.is_empty(){
                if completed.is_empty(){
                    if interrupt.is_some_and(|f|f()){interrupted=true;break;}
                    if !started{
                        if !self.review.active(){cloudsync_base::sync_protocol::emit_sync_start();}started=true;
                        if let Some(session)=self.advisory.as_mut(){
                            advisory_pass=session.open_pass();
                        }
                    }
                    completed=self.transfer_window(&work[cursor..],&epoch,seq,advisory_pass.as_ref(),interrupt,&mut files)?;
                    cursor+=completed.len();
                }
                let (p,observed_file_key,outcome)=if let Some(done)=completed.pop_front(){done}else{
                    let (p,side)=work[cursor].clone();
                    cursor+=1;
                    let (mut state,local)=d::path_state(&self.db,&epoch,seq,&p)?;
                    let observed_file_key=local.file_key.clone();
                    let outcome=match side{
                        Some(side)=>self.reconcile_forced(&mut state,&p,local,side,advisory_pass.as_ref(),interrupt),
                        None=>self.reconcile(&mut state,&p,local,advisory_pass.as_ref(),interrupt),
                    };
                    (p,observed_file_key,outcome)
                };
                match outcome{
                    Err(e)=>{
                        if is_watch_interrupted(&e){interrupted=true;break;}
                        if let Ok(fp)=self.w.path(&p) {
                            let local_wire_size=fs::symlink_metadata(&fp).ok().filter(|m|m.is_file()).map_or(1,|m|m.len());
                            if self.empty_file_guard.handle_upload_error(&p,&fp,&observed_file_key,local_wire_size,&e) {
                                d::done(&self.db,&p)?;
                                continue;
                            }
                        }
                        if self.cloud.is_some()&&is_upload_source_busy(&e){
                            if let Ok(mut map)=self.joint_diagnostics.lock(){
                                let current=current_joint_file_id(&self.w,&p);
                                let diagnostic=JointDiagnostic::at_event(JointDiagKind::WaitingUpload,&observed_file_key,current);
                                if diagnostic.physical.is_some(){cloudsync_base::upload_source::mark_waiting(&self.w.root.join(&p));}
                                // Waiting is a transient cause and must never
                                // displace a previously qualified terminal issue.
                                if diagnostic.physical.is_some()&&!map.get(&p).is_some_and(|r|r.matches_id(diagnostic.physical.as_deref())&&matches!(&r.kind,JointDiagKind::Failure(_)|JointDiagKind::Conflict(_))){
                                    insert_joint_diagnostic_bounded(&mut map,p.clone(),diagnostic,MAX_JOINT_DIAGNOSTICS,|k|current_joint_file_id(&self.w,k));
                                }
                            }
                        }else if self.cloud.is_some()&&is_permanent_sync_error(&e){
                            if let Ok(mut map)=self.joint_diagnostics.lock(){
                                insert_joint_diagnostic_bounded(&mut map,p.clone(),JointDiagnostic::at_event(JointDiagKind::Failure(format!("{e}")),&observed_file_key,current_joint_file_id(&self.w,&p)),MAX_JOINT_DIAGNOSTICS,|k|current_joint_file_id(&self.w,k));
                            }
                            if let Ok(fp)=self.w.path(&p){
                                if fp.exists(){
                                    cloudsync_base::platform::publish_file_feedback(&fp,cloudsync_base::platform::FileFeedback::PermanentError);
                                    cloudsync_base::platform::refresh_file(&fp);
                                }
                            }
                        }
                        errors.push((p.clone(),e));
                    }
                    Ok(pushed)=>{
                        if pushed {
                            if let Ok(fp)=self.w.path(&p) {
                                self.empty_file_guard.clear_on_success(&p,&fp);
                            }
                        }
                        #[cfg(windows)]
                        if pushed{pushed_paths.insert(p.clone());}
                        #[cfg(not(windows))]
                        let _=pushed;
                        d::finish_remark(&self.db,&p)?;
                        if let Ok(mut map)=self.joint_diagnostics.lock(){
                            if let Some(record)=map.get(&p){
                                let current=joint_diagnostic_identity(&observed_file_key,current_joint_file_id(&self.w,&p));
                                if record.matches_id(current.as_deref()){
                                    if matches!(&record.kind,JointDiagKind::Failure(_)){map.remove(&p);}
                                    else if pushed&&matches!(&record.kind,JointDiagKind::WaitingUpload){
                                        let resolved=JointDiagnostic::at_event(JointDiagKind::ResolvedWaitingUpload,&observed_file_key,current);
                                        map.insert(p.clone(),resolved);
                                    }
                                }
                            }
                        }
                    }
                }
                d::done(&self.db,&p)?;
                }
            if interrupted{break;}
        }
        drop(_batch_reset);
        drop(advisory_pass);
        #[cfg(windows)]
        let changed_dirs=if sparse_feedback&&self.cloud.is_some()&&!interrupted&&errors.is_empty(){
            self.pending_directory_feedback().ok()
        }else{None};
        d::settle(&self.db)?;
        if interrupted{
            if let Some(o)=observer{o.invalidate();}
            if let Some(c)=&self.cloud{c.status(0);}
            return Ok(false);
        }
        #[cfg(windows)]
        self.publish_joint_workspace_items(&epoch);
        if !errors.is_empty(){return Err(anyhow::Error::new(SyncFailures{failures:errors}));}
        ensure!(d::protected_count(&self.db)?==0,"Synchronization deferred: a directory change affects excluded files or folders");
        if let Some(c)=&self.cloud{c.release_requests(&self.w,&self.db,&self.exclusions)?;}
        let (count,bytes)=d::summary(&self.db)?;
        let has_pending=d::has_pending(&self.db)?;
        let cache_pending=d::cache_pending(&self.db)?;
        if !has_pending&&!cache_pending{
            #[cfg(windows)]
            if self.cloud.is_some(){let _=self.settle_directory_feedback(changed_dirs,None);}
            self.idle=Some((epoch,seq,count,bytes));
        }else if !cache_pending{
            #[cfg(windows)]
            if self.cloud.is_some()&&self.pending_only_just_pushed(&pushed_paths).unwrap_or(false){
                let _=self.settle_directory_feedback(changed_dirs,Some(&pushed_paths));
            }
        }
        if let Some(c)=&self.cloud{c.status(0);}
        self.review.summary(count,bytes,None);Ok(true)
    }
    pub fn run(&mut self,interval:Duration,mode:&str)->Result<()>{
        let (tx,mut rx)=tokio::sync::mpsc::channel(1);
        let signal=tx.clone();
        let observer=match Observer::start(&self.w.root,move||{let _=signal.try_send(());}){
            Ok(o)=>Some(o),Err(e)=>{eprintln!("Filesystem notifications unavailable: {e:#}");None}
        };
        struct EventTask(tokio::task::JoinHandle<()>);
        impl Drop for EventTask {
            fn drop(&mut self) { self.0.abort(); }
        }
        let _events=if mode!="poll"{
            let endpoint=self.endpoint.clone();let token=self.token.clone();let mode=mode.to_string();let security=self.security;
            let events=tx.clone();
            Some(EventTask(cloudsync_transfer_io::runtime()?.spawn(async move {
                use futures_util::{StreamExt, TryStreamExt};
                use tokio::io::AsyncBufReadExt;
                let http=reqwest12_builder(security).connect_timeout(Duration::from_secs(10)).build();
                loop {
                    if events.is_closed() { break; }
                    if mode=="websocket"{
                        if let Ok(mut socket)=native_websocket_security::connect(&endpoint,&token,security).await{
                            while let Some(Ok(msg))=socket.next().await{if msg.is_text(){let _=events.try_send(());}}
                        }
                    } else if let Ok(h)=&http {
                        if let Ok(request)=h.get(format!("{endpoint}/v1/events")).bearer_auth(&token).build(){
                            if let Ok(response)=send_read12(h,request,security,&[]).await {
                                if response.status().is_success(){
                                    let bytes=response.bytes_stream().map_err(std::io::Error::other);
                                    let mut lines=tokio_util::io::StreamReader::new(bytes).lines();
                                    while let Ok(Some(line))=lines.next_line().await {
                                        if line.starts_with("data: "){let _=events.try_send(());}
                                    }
                                }
                            }
                        }
                    }
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
            })))
        } else { None };
        let wait_event=|rx:&mut tokio::sync::mpsc::Receiver<()>| cloudsync_base::observer::wait_event(rx,Duration::from_millis(250));
        let mut last=std::time::Instant::now();let mut first=true;
        let controls=cloudsync_base::sync_runtime::ControlFiles::new(&self.w.state);
        for a in self.db.recent_activity()?{
            let kind=match a.kind.as_deref(){
                Some("dir")=>cloudsync_base::sync_protocol::ItemKind::Dir,
                _=>cloudsync_base::sync_protocol::ItemKind::File,
            };
            cloudsync_base::sync_protocol::emit_activity(&a.path,&a.action,kind,a.size,a.time);
        }
        let mut paused=false;
        let mut hydration=cloudsync_engine::pause_hydration::Controller::new(self.pause_hydration);
        let mut auto_repair=cloudsync_base::sync_autorepair::AutoRepair::new("native",self.w.state.clone());
        let mut backoff=cloudsync_base::sync_runtime::RetryBackoff::new(Duration::from_secs(300));
        let mut pending_audit=cloudsync_engine::cloud::PendingAuditScheduler::new();
        let mut audit_startup_done=false;
        loop{
            if controls.take_stop()?{return Ok(());}
            let observation=hydration.refresh(&self.w.state,self.cloud.is_some(),|reject|match &self.cloud{Some(c)=>c.set_pause_hydration_reject(reject),None=>Ok(())})?;
            if controls.take_detach()?{
                if self.cloud.is_some(){
                    // The live control request is explicit user intent. Freeze
                    // current registered owner/mode before any hydration or
                    // provider reversion, while this Workspace is still held.
                    let transition=match self.registered_family.as_ref(){
                        Some(v)=>v.begin_native_client_detach(&self.w,&self.endpoint)?,
                        None=>None, // genuine isolated native fixtures
                    };
                    cloudsync_base::sync_protocol::emit_detach_start();
                    match cloudsync_engine::cloud::hydrate_tree(&self.w.root).map_err(|e|if observation.reject_new_fetch{e.context("Could not download files while pause hydration is rejected; resume syncing before detaching")}else{e}).and_then(|_|self.cloud.as_mut().expect("connected provider").disconnect()){
                        Ok(())=>{
                            drop(self.cloud.take());
                            match cloudsync_engine::cloud::revert_tree(&self.w.root,false).and_then(|_|cloudsync_engine::cloud::ensure_plain_tree(&self.w.root)).and_then(|_|cloudsync_engine::cloud::unregister(&self.w.root)){
                                Ok(())=>{
                                    if let Some(pending)=transition{
                                        let verified=self.registered_family.as_ref().context("Native detach owner vanished")?;
                                        if let Err(e)=pending.commit_native_client(&self.w,verified,&self.endpoint){
                                            cloudsync_base::sync_protocol::emit_detach_error(&format!("{e:#}"));return Err(e);
                                        }
                                    }
                                    cloudsync_base::sync_protocol::emit_detach_ok();return Ok(());
                                }
                                Err(e)=>{cloudsync_base::sync_protocol::emit_detach_error(&format!("{e:#}"));return Err(e);}
                            }
                        }
                        Err(e)=>cloudsync_base::sync_protocol::emit_detach_error(&format!("{e:#}")),
                    }
                }else{cloudsync_base::sync_protocol::emit_detach_error("Cloud Filter is not connected");}
            }
            if observation.paused{
                if observation.paused!=paused{cloudsync_base::sync_protocol::emit_sync_paused(observation.paused);paused=observation.paused;}
                let _=wait_event(&mut rx);continue;
            }
            if observation.paused!=paused{cloudsync_base::sync_protocol::emit_sync_paused(observation.paused);paused=observation.paused;}
            #[cfg(windows)]
            if let Some(provider)=&self.cloud{provider.maintain_search_index();}
            let manual=controls.take_sync(observation.paused)?;
            let force=manual||self.review.requested()||last.elapsed()>Duration::from_secs(900);
            if self.review.pending(){self.idle=None;}
            self.review.begin(&self.w.root,&self.w.state,observer.as_ref());
            self.review.online=self.cloud.is_some();
            let mode=observer.as_ref().map(|o|o.take(force||first)).unwrap_or(Scan::Full(force||first));
            let resume=!force;
            first=false;if force{last=std::time::Instant::now();}
            let should_interrupt=||controls.stop_path().exists()||controls.detach_path().exists()||watch_pause_requires_interrupt(controls.pause_path());
            let mut outcome=self.sync_scan_with_interrupt(mode,observer.as_ref(),resume,Some(&should_interrupt));
            let mut auto_retries=0u32;
            while let Err(ref e)=outcome{
                if only_source_deferred(e)||auto_retries>=3||should_interrupt(){break;}
                match auto_repair.plan(e){
                    cloudsync_base::sync_autorepair::RepairDecision::RetryAfter{kind,delay}=>{
                        first=true;
                        if matches!(kind,cloudsync_base::sync_autorepair::ErrorKind::CloudProviderOrShellDrift|cloudsync_base::sync_autorepair::ErrorKind::StaleRemoteCursor|cloudsync_base::sync_autorepair::ErrorKind::TransientRemoteNotFound){self.idle=None;}
                        if kind==cloudsync_base::sync_autorepair::ErrorKind::IndexBusyOrDiskStaging{let _=self.db.db.busy_timeout(Duration::from_secs(5));}
                        auto_retries+=1;
                        cloudsync_transfer_io::sleep(delay);
                        if should_interrupt(){break;}
                        let retry_mode=observer.as_ref().map(|o|o.take(true)).unwrap_or(Scan::Full(true));
                        outcome=self.sync_scan_with_interrupt(retry_mode,observer.as_ref(),false,Some(&should_interrupt));
                    }
                    cloudsync_base::sync_autorepair::RepairDecision::BackoffWithPressure{..}=>{first=true;break;}
                    cloudsync_base::sync_autorepair::RepairDecision::Escalate{..}=>{break;}
                }
            }
            match outcome{
                Ok(true)=>{
                    auto_repair.record_ok();
                    backoff.record_ok();
                    cloudsync_base::sync_protocol::emit_sync_ok();
                    #[cfg(windows)]
                    if let Some(provider)=&self.cloud{
                        if !audit_startup_done{
                            audit_startup_done=true;
                            let _=cloudsync_engine::cloud::audit_pending_generic(
                                "cloudsync",&self.w.root,&self.exclusions,&mut pending_audit,true,
                                |rel|cloudsync_engine::clientdb::entry(&self.db.db,0,rel).ok().filter(|e|e.exists()),
                                |_|0,|_|0,
                                |name,path,key|provider.directories.force_settle(name,path,key),
                            );
                        }
                    }
                }
                Ok(false)=>{first=true;continue;}
                Err(e) if only_source_deferred(&e)=>{
                    // An exclusive writer may close without modifying the
                    // file. Explicitly rescan on the next ordinary poll; do
                    // not interpret source contention as an error or run
                    // automatic repair, nor emit a false complete status.
                    first=true;self.idle=None;backoff.record_ok();
                    cloudsync_base::upload_source::emit_sync_deferred();
                },
                Err(e)=>{
                    backoff.record_err();
                    if let Some(c)=&self.cloud{c.status(2);}
                    if cloudsync_base::sync_autorepair::is_offline_sync_error(&e){
                        cloudsync_base::sync_protocol::emit_sync_status_error("offline",None,&format!("{e:#}"));
                    }else{
                        cloudsync_base::sync_protocol::emit_sync_error(&format!("{e:#}"));
                    }
                },
            }
            let deadline=std::time::Instant::now()+backoff.next_wait(interval);
            while std::time::Instant::now()<deadline&&!self.review.requested()&&!controls.stop_path().exists()&&!controls.sync_path().exists()&&matches!(pause_active(controls.pause_path()),Ok(false))&&!controls.detach_path().exists(){
                #[cfg(windows)]
                if let Some(provider)=&self.cloud{
                    if pending_audit.should_run(std::time::Instant::now()){
                        if cloudsync_engine::cloud::audit_pending_generic(
                            "cloudsync",&self.w.root,&self.exclusions,&mut pending_audit,false,
                            |rel|cloudsync_engine::clientdb::entry(&self.db.db,0,rel).ok().filter(|e|e.exists()),
                            |_|0,|_|0,
                            |name,path,key|provider.directories.force_settle(name,path,key),
                        ).needs_resync{break;}
                    }
                }
                if wait_event(&mut rx){break;}
            }
            cloudsync_transfer_io::sleep(Duration::from_millis(150));let _=rx.try_recv();
        }
    }
}
trait OptionalValue<T>{fn optional_value(self)->rusqlite::Result<Option<T>>;}
impl<T> OptionalValue<T> for rusqlite::Result<T>{fn optional_value(self)->rusqlite::Result<Option<T>>{use rusqlite::OptionalExtension;self.optional()}}

// A refresh is durable across pause and disconnect. Only take it at the
// start of an admitted pass. Never clear a second request at pass completion.
pub(crate) fn take_sync_request(path:&Path,paused:bool)->Result<bool>{
    if paused{return Ok(false)}
    consume_request(path)
}

// Do not hydrate or unregister on a marker we cannot claim. A concurrent
// cancellation can remove the request while we wait for the writer.
pub(crate) fn take_detach_request(path:&Path)->Result<bool>{
    match fs::symlink_metadata(path){
        Ok(meta)=>ensure!(meta.is_file(),"expected a regular detach request"),
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(false),
        Err(e)=>return Err(e.into()),
    }
    consume_request(path).context("cannot consume detach request")
}

fn consume_request(path:&Path)->Result<bool>{
    // A Windows desktop writer can still have the newly visible marker
    // open without FILE_SHARE_DELETE. Give it time to close before failing.
    let mut attempts=0;
    loop{
        match fs::remove_file(path){
            Ok(())=>return Ok(true),
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(false),
            Err(e) if cfg!(windows)&&e.raw_os_error()==Some(32)&&attempts<10=>{
                attempts+=1;
                cloudsync_transfer_io::sleep(Duration::from_millis(25));
            }
            Err(e)=>return Err(e.into()),
        }
    }
}

// A mid-pass read error is not proof that the operator has resumed. Stop
// admitting new work; the outer hydration controller will re-observe and
// retain/report the existing error without acknowledging a successful pause.
fn watch_pause_requires_interrupt(path:&Path)->bool{
    !matches!(pause_active(path),Ok(false))
}
#[cfg(test)]
#[test]
fn native_watch_pause_marker_error_interrupts_admitted_pass()->Result<()>{
    let owner=tempfile::tempdir()?;let marker=owner.path().join("pause.request");
    assert!(!watch_pause_requires_interrupt(&marker));
    fs::write(&marker,b"1\n")?;
    assert!(!watch_pause_requires_interrupt(&marker)); // expired, read-only
    fs::write(&marker,b"0\n")?;
    assert!(watch_pause_requires_interrupt(&marker));
    fs::write(&marker,[0xff,0x00])?;
    assert!(pause_active(&marker).is_err());
    assert!(watch_pause_requires_interrupt(&marker));
    assert_eq!(fs::read(&marker)?,[0xff,0x00]);
    fs::remove_file(&marker)?; // explicit owned synthetic resume
    assert!(!watch_pause_requires_interrupt(&marker));
    Ok(())
}


#[cfg(all(windows,test))]
mod desktop_advisory_pipe_tests{
    #[tokio::test]
    async fn inherited_overlapped_client_writes_on_shared_reactor()->Result<()>{
        use std::os::windows::{fs::OpenOptionsExt,io::{IntoRawHandle,AsRawHandle}};
        use tokio::{io::{AsyncReadExt,AsyncWriteExt},net::windows::named_pipe::ServerOptions};
        use windows_sys::Win32::{
            Foundation::{GENERIC_WRITE,SetHandleInformation,HANDLE_FLAG_INHERIT},
            Storage::FileSystem::{FILE_FLAG_OVERLAPPED,FILE_READ_ATTRIBUTES},
        };
        let name=format!(r"\\.\pipe\cloudsync-advisory-test-{}",std::process::id());
        let mut server=ServerOptions::new().access_outbound(false).first_pipe_instance(true)
            .max_instances(1).reject_remote_clients(true).create(&name)?;
        let file=OpenOptions::new().write(true).access_mode(GENERIC_WRITE|FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_OVERLAPPED).open(&name)?;
        ensure!(unsafe{SetHandleInformation(file.as_raw_handle(),HANDLE_FLAG_INHERIT,HANDLE_FLAG_INHERIT)}!=0,"inherit test pipe");
        let qualified=qualify_desktop_advisory_v2(file.into_raw_handle() as usize,"123456789abcdef0123456789abcdef0")?;
        assert!(qualified.overlapped());
        let mut sink=advisory_endpoint::Sink::open(qualified)?;
        tokio::time::timeout(Duration::from_secs(3),async{
            server.connect().await?;
            sink.write_all(b"CSAP").await?;
            let mut bytes=[0;4];
            server.read_exact(&mut bytes).await?;
            assert_eq!(&bytes,b"CSAP");
            Ok::<(),std::io::Error>(())
        }).await??;
        Ok(())
    }

    use super::*;
    #[test]
    fn desktop_advisory_pipe_requires_inherited_write_only_pipe_and_valid_generation()->Result<()>{
        use windows_sys::Win32::{
            Foundation::{CloseHandle,SetHandleInformation,HANDLE,HANDLE_FLAG_INHERIT},
            System::{Pipes::CreatePipe,Threading::CreateEventW},
        };
        struct Owned(HANDLE);
        impl Drop for Owned{fn drop(&mut self){if !self.0.is_null(){unsafe{CloseHandle(self.0);}}}}
        let valid_gen="123456789abcdef0123456789abcdef0";
        assert!(qualify_desktop_advisory_v2(0,valid_gen).is_err());
        let mut read=std::ptr::null_mut();let mut write=std::ptr::null_mut();
        ensure!(unsafe{CreatePipe(&mut read,&mut write,std::ptr::null(),0)}!=0,"pipe creation failed");
        let read=Owned(read);let mut write=Owned(write);
        assert!(qualify_desktop_advisory_v2(write.0 as usize,valid_gen).is_err());
        ensure!(unsafe{SetHandleInformation(read.0,HANDLE_FLAG_INHERIT,HANDLE_FLAG_INHERIT)}!=0,"set read inherit");
        assert!(qualify_desktop_advisory_v2(read.0 as usize,valid_gen).is_err());
        let ev=Owned(unsafe{CreateEventW(std::ptr::null(),1,0,std::ptr::null())});
        ensure!(!ev.0.is_null()&&unsafe{SetHandleInformation(ev.0,HANDLE_FLAG_INHERIT,HANDLE_FLAG_INHERIT)}!=0,"set event inherit");
        assert!(qualify_desktop_advisory_v2(ev.0 as usize,valid_gen).is_err());
        ensure!(unsafe{SetHandleInformation(write.0,HANDLE_FLAG_INHERIT,HANDLE_FLAG_INHERIT)}!=0,"set write inherit");
        assert!(qualify_desktop_advisory_v2(write.0 as usize,"00000000000000000000000000000000").is_err());
        assert!(qualify_desktop_advisory_v2(write.0 as usize,"123456789ABCDEF0123456789ABCDEF0").is_err());
        let raw=write.0 as usize;
        write.0=std::ptr::null_mut();
        let qualified=qualify_desktop_advisory_v2(raw,valid_gen)?;
        assert_eq!(qualified.generation,[0x12,0x34,0x56,0x78,0x9a,0xbc,0xde,0xf0,0x12,0x34,0x56,0x78,0x9a,0xbc,0xde,0xf0]);
        assert!(!qualified.overlapped());
        drop(advisory_endpoint::Sink::open(qualified)?);
        Ok(())
    }
}

#[cfg(test)]
mod pause_expiry_tests{
    use super::*;
    #[test]
    fn queued_refresh_survives_pause_until_admission(){
        let state=tempfile::tempdir().unwrap();
        let signal=state.path().join("sync.request");
        fs::write(&signal,b"pending").unwrap();
        assert!(!take_sync_request(&signal,true).unwrap());
        assert_eq!(fs::read(&signal).unwrap(),b"pending");
        assert!(take_sync_request(&signal,false).unwrap());
        assert!(!take_sync_request(&signal,false).unwrap());
        fs::create_dir(&signal).unwrap();
        assert!(take_sync_request(&signal,false).is_err());
        assert!(signal.is_dir());
    }
    #[test]
    #[cfg(windows)]
    fn queued_refresh_waits_for_writer_to_close(){
        use std::os::windows::fs::OpenOptionsExt;
        let state=tempfile::tempdir().unwrap();
        let path=state.path().join("sync.request");
        let writer=fs::OpenOptions::new().create_new(true).write(true).share_mode(3).open(&path).unwrap();
        let close=std::thread::spawn(move||{
            cloudsync_transfer_io::sleep(Duration::from_millis(50));
            drop(writer);
        });
        assert!(take_sync_request(&path,false).unwrap());
        close.join().unwrap();
        assert!(!path.exists());
    }
    #[test]
    fn detach_requires_a_consumable_marker(){
        let state=tempfile::tempdir().unwrap();
        let path=state.path().join("detach.request");
        assert!(!take_detach_request(&path).unwrap());
        fs::write(&path,b"1").unwrap();
        assert!(take_detach_request(&path).unwrap());
        assert!(!take_detach_request(&path).unwrap());
        fs::create_dir(&path).unwrap();
        assert!(take_detach_request(&path).is_err());
        assert!(path.is_dir());
    }
    #[test]
    fn expired_pause_observation_preserves_marker_and_later_request(){
        assert!(!pause_value_active_at("10",10));
        assert!(!pause_value_active_at("9",10));
        assert!(pause_value_active_at("11",10));
        assert!(pause_value_active_at("0",10));
        assert!(pause_value_active_at("",10));
        assert!(pause_value_active_at("invalid",10));
        let state=tempfile::tempdir().unwrap();
        let marker=state.path().join("pause.request");
        assert!(!pause_active(&marker).unwrap());
        fs::write(&marker,"1\n").unwrap();
        assert!(!pause_active(&marker).unwrap());
        assert_eq!(fs::read_to_string(&marker).unwrap(),"1\n");
        fs::write(&marker,"0\n").unwrap();
        assert!(pause_active(&marker).unwrap());
        assert_eq!(fs::read_to_string(&marker).unwrap(),"0\n");
        fs::write(&marker,format!("{}\n",u64::MAX)).unwrap();
        assert!(pause_active(&marker).unwrap());
        assert_eq!(fs::read_to_string(&marker).unwrap(),format!("{}\n",u64::MAX));
        fs::remove_file(&marker).unwrap(); // Explicit Resume of this owned fixture.
        assert!(!pause_active(&marker).unwrap());
    }
}

// Test-only contract for a future ordinary Native history UI.
// Do not wire to HTTP or shell before the current authorized session exposes a
// real workspace/profile/generation/remote-epoch binding. This is not auth.
#[cfg(test)]
mod history_ui_binding_contract {
    use cloudsync_base::model::{digest, valid_path, Entry};
    use crate::storage::Version;
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Stamp {
        profile: String,
        workspace: String,
        generation: u64,
        epoch: String,
    }
    #[derive(Clone)]
    struct Listed {
        stamp: Stamp,
        row: Version,
    }
    fn bind(stamp: &Stamp, approved_path: &str, row: Version) -> Option<Listed> {
        if stamp.profile.is_empty() || stamp.workspace.is_empty() || stamp.epoch.is_empty()
            || !valid_path(approved_path) || row.path != approved_path
            || row.entry.kind != "file" || !row.entry.valid()
            || row.id.len() != 32
            || !row.id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return None;
        }
        Some(Listed { stamp: stamp.clone(), row })
    }
    // Called only after the real owner has revalidated authorization and refreshed
    // the same selected history record; test projection does not implement either.
    fn same_selection(listed: &Listed, current: &Stamp, fresh: &Version) -> bool {
        listed.stamp == *current
            && listed.row.id == fresh.id
            && listed.row.path == fresh.path
            && listed.row.created == fresh.created
            && listed.row.entry == fresh.entry
    }
    // Synthetic bytes only. A real copy must be staged and verified before
    // publishing a new destination, never replacing an existing file.
    fn bytes_match(listed: &Listed, bytes: &[u8]) -> bool {
        u64::try_from(bytes.len()).ok() == Some(listed.row.entry.size)
            && digest(bytes) == listed.row.entry.hash
    }
    fn stamp() -> Stamp {
        Stamp { profile: "synthetic-profile".into(), workspace: "synthetic-root".into(), generation: 1, epoch: "synthetic-epoch".into() }
    }
    fn row(bytes: &[u8]) -> Version {
        Version {
            id: "0123456789abcdef0123456789abcdef".into(),
            path: "docs/example.txt".into(),
            entry: Entry { kind: "file".into(), size: bytes.len() as u64, hash: digest(bytes), revision: 7, modified: 1, object_id: "synthetic-object".into(), ..Entry::default() },
            created: 2,
        }
    }
    #[test]
    fn exact_listed_file_and_bytes() {
        let s = stamp(); let v = row(b"old"); let listed = bind(&s, &v.path.clone(), v.clone()).unwrap();
        assert!(same_selection(&listed, &s, &v));
        assert!(bytes_match(&listed, b"old"));
        assert!(!bytes_match(&listed, b"new"));
        assert!(!bytes_match(&listed, b"old "));
    }
    #[test]
    fn session_and_version_changes_require_fresh_review() {
        let s = stamp(); let v = row(b"old"); let listed = bind(&s, &v.path.clone(), v.clone()).unwrap();
        for changed in [
            Stamp { profile: "other".into(), ..s.clone() },
            Stamp { workspace: "other".into(), ..s.clone() },
            Stamp { generation: 2, ..s.clone() },
            Stamp { epoch: "other".into(), ..s.clone() },
        ] { assert!(!same_selection(&listed, &changed, &v)); }
        let mut changed = v.clone(); changed.id = "fedcba9876543210fedcba9876543210".into();
        assert!(!same_selection(&listed, &s, &changed)); // even same bytes
        let mut changed = v.clone(); changed.path = "docs/renamed.txt".into();
        assert!(!same_selection(&listed, &s, &changed));
        let mut changed = v.clone(); changed.entry.object_id = "different".into();
        assert!(!same_selection(&listed, &s, &changed));
        let mut changed = v.clone(); changed.entry.revision += 1;
        assert!(!same_selection(&listed, &s, &changed));
    }
    #[test]
    fn invalid_and_other_path_records_never_bind() {
        let s = stamp(); let v = row(b"old");
        assert!(bind(&s, "docs/other.txt", v.clone()).is_none());
        let mut dir = v.clone(); dir.entry = Entry::directory();
        assert!(bind(&s, "docs/example.txt", dir).is_none());
        let mut invalid = v.clone(); invalid.entry.hash = String::new();
        assert!(bind(&s, "docs/example.txt", invalid).is_none());
        let mut missing = s.clone(); missing.epoch.clear();
        assert!(bind(&missing, "docs/example.txt", v.clone()).is_none());
        let mut legacy = v.clone(); legacy.entry.object_id.clear();
        let selected = bind(&s, "docs/example.txt", legacy.clone()).unwrap();
        assert!(same_selection(&selected, &s, &legacy));
        assert!(bytes_match(&selected, b"old"));
    }
}

// Test-only projection from the actual desktop selection wire into a still
// missing live Native Client session capability. No Registry calls, IPC,
// credentials, network, filesystem access, or production scope decisions.
#[cfg(test)]
mod native_history_selection_contract {
    use cloudsync_engine::desktop_ipc_frame::ShellSelectionWire;
    use cloudsync_base::{model::valid_path,processor_family::ProcessorFamily};
    #[derive(Clone)]
    struct LiveBinding {
        profile: String,
        root: String,
        state: String,
        root_id: String,
        state_id: String,
        generation: u64,
        epoch: String,
    }
    // LiveBinding must be handed from the actual existing authenticated Client
    // owner. It cannot be made from this wire; this function is only a test.
    fn eligible(wire: &ShellSelectionWire, live: &LiveBinding) -> bool {
        wire.mode == "native"
            && wire.processor_family == ProcessorFamily::CloudSync
            && !wire.excluded
            && valid_path(&wire.relative)
            && !live.profile.is_empty()
            && !live.root_id.is_empty()
            && !live.state_id.is_empty()
            && !live.epoch.is_empty()
            && wire.profile == live.profile
            && wire.root == live.root
            && wire.state == live.state
            && wire.root_id == live.root_id
            && wire.state_id == live.state_id
    }
    fn same_live(a: &LiveBinding, b: &LiveBinding) -> bool {
        a.profile == b.profile && a.root == b.root && a.state == b.state
            && a.root_id == b.root_id && a.state_id == b.state_id
            && a.generation == b.generation && a.epoch == b.epoch
    }
    fn fixture() -> (ShellSelectionWire, LiveBinding) {
        let wire = ShellSelectionWire {
            profile: "synthetic-profile".into(), root: "synthetic-root".into(),
            state: "synthetic-state".into(), mode: "native".into(), cloud: false,
            processor_family: ProcessorFamily::CloudSync,
            root_id: "synthetic-root-id".into(), state_id: "synthetic-state-id".into(),
            relative: "docs/example.txt".into(), excluded: false, repository_path: "workspace/docs/example.txt".into(),
        };
        let live = LiveBinding {
            profile: wire.profile.clone(), root: wire.root.clone(), state: wire.state.clone(),
            root_id: wire.root_id.clone(), state_id: wire.state_id.clone(), generation: 1,
            epoch: "synthetic-epoch".into(),
        };
        (wire, live)
    }
    #[test]
    fn exact_wire_is_not_a_session() {
        let (wire, live) = fixture();
        assert!(eligible(&wire, &live));
        let mut excluded = wire.clone(); excluded.excluded = true;
        assert!(!eligible(&excluded, &live));
        let mut other = wire.clone(); other.mode = "restic".into();
        assert!(!eligible(&other, &live));
        let mut other = wire.clone(); other.processor_family = ProcessorFamily::Restic;
        assert!(!eligible(&other, &live));
        let mut other = wire.clone(); other.root_id = "different".into();
        assert!(!eligible(&other, &live));
        let mut other = wire.clone(); other.state_id = "different".into();
        assert!(!eligible(&other, &live));
        let mut other = wire.clone(); other.profile = "different".into();
        assert!(!eligible(&other, &live));
        let mut unknown = live.clone(); unknown.epoch.clear();
        assert!(!eligible(&wire, &unknown));
    }
    #[test]
    fn live_generation_and_epoch_are_independent_of_local_wire() {
        let (wire, live) = fixture();
        let mut changed = live.clone(); changed.generation += 1;
        assert!(eligible(&wire, &changed)); // same local path; not same session
        assert!(!same_live(&live, &changed));
        let mut changed = live.clone(); changed.epoch = "new-epoch".into();
        assert!(eligible(&wire, &changed));
        assert!(!same_live(&live, &changed));
    }
}

#[cfg(test)]
#[test]
fn native_preview_metadata_body_is_bounded_and_strictly_decoded(){
    use std::io::Cursor;
    let item=Entry{kind:"file".into(),hash:digest(b"synthetic preview metadata"),size:b"synthetic preview metadata".len() as u64,revision:1,
        modified:1,object_id:"1".repeat(32),file_key:String::new()};
    let directory=Entry{kind:"dir".into(),revision:1,object_id:"2".repeat(32),..Entry::default()};
    let parent=Entry{kind:"dir".into(),revision:1,object_id:"3".repeat(32),..Entry::default()};
    let q=NativePreviewQuery{epoch:"4".repeat(32),seq:1,checkpoint:"5".repeat(64),path:"docs/sub/item.png".into(),
        object_id:item.object_id.clone(),directory_id:directory.object_id.clone(),parent_id:parent.object_id.clone(),
        revision:item.revision,hash:item.hash.clone(),size:item.size,modified:item.modified};
    let expected=NativeIndexedPreview{query:q,item,directory,parent};
    let raw=serde_json::to_vec(&expected).unwrap();
    assert_eq!(read_native_preview_metadata(Cursor::new(&raw)).unwrap(),expected);
    assert!(read_native_preview_metadata(Cursor::new(&raw[..raw.len()-1])).is_err());
    assert!(read_native_preview_metadata(Cursor::new([0xffu8,0xfe])).is_err());
    let mut unknown=serde_json::to_value(&expected).unwrap();
    unknown.as_object_mut().unwrap().insert("unsupported".into(),serde_json::Value::Null);
    assert!(read_native_preview_metadata(Cursor::new(serde_json::to_vec(&unknown).unwrap())).is_err());
    // Reader larger than the cap: verify only limit+1 bytes are consumed,
    // not the whole declared/available body. Pure in-memory synthetic bytes.
    let mut oversized=Cursor::new(vec![b' ';(NATIVE_PREVIEW_METADATA_MAX*2) as usize]);
    assert!(read_native_preview_metadata(&mut oversized).is_err());
    assert_eq!(oversized.position(),NATIVE_PREVIEW_METADATA_MAX+1);
}
