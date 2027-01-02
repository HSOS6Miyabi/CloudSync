#[path = "support/typed_owner_fixture.rs"]
mod typed_owner_fixture;
use cloudsync::{client::Client,server::Server,model::*};
use std::{fs,path::Path,sync::mpsc};
const TOKEN:&str="native-integration-token";
fn put(root:&Path,p:&str,b:&[u8]){let f=root.join(p);fs::create_dir_all(f.parent().unwrap()).unwrap();fs::write(f,b).unwrap();}
fn get(root:&Path,p:&str)->Vec<u8>{fs::read(root.join(p)).unwrap()}
/// Owned test-only observation of an existing native commit error. Never emit
/// the body, endpoint, path, token, operation ID, or arbitrary error text.
fn commit_409_category(body:&[u8])->&'static str{
    match body{
        body if body.starts_with(b"unsupported owner or ACL")=>"owner_or_acl",
        b"managed directory must be owned by current user"=>"managed_owner",
        b"managed ACL not protected"=>"managed_acl_not_protected",
        b"managed directory ACL grants another principal"=>"managed_acl_scope",
        b"ordinary restore ACL cannot be preserved"|b"ordinary restore ACL changed"=>"acl_preservation",
        b"invalid mutation path"|b"invalid mutation"|b"invalid upload ID"=>"invalid_mutation",
        b"invalid history anchor"|b"invalid history sequence"=>"history_anchor_invalid",
        b"remote history changed"=>"history_anchor_rejected_or_epoch_changed",
        b"stale revision"=>"stale_revision",
        b"local server change not yet indexed"=>"local_unindexed",
        b"upload differs from mutation"=>"upload_mismatch",
        b"upload publication candidate retained; resolve before retry"=>"candidate_retained",
        b"staging storage quota exceeded"=>"staging_quota",
        b"insufficient free space for independent upload publication"=>"publish_space",
        b"pending operation"=>"pending_operation",
        b"retired version already exists"=>"retired_occupied",
        b"destination changed"=>"destination_changed",
        b"published content differs before ordinary acknowledgement"=>"ordinary_ack_content",
        b"ordinary upload recovery retained unchanged prior file and pending stage"=>"ordinary_recovery_hold",
        _=>"unknown",
    }
}
async fn owned_commit_409_observer(axum::extract::State(failed):axum::extract::State<std::sync::Arc<std::sync::atomic::AtomicBool>>,req:axum::extract::Request,next:axum::middleware::Next)->axum::response::Response{
    let selected=req.method()==axum::http::Method::POST
        &&req.uri().path_and_query().is_some_and(|path|path.as_str()=="/v1/commit");
    let response=next.run(req).await;
    if !selected||response.status()!=axum::http::StatusCode::CONFLICT{return response;}
    let(parts,body)=response.into_parts();
    // A body larger than this fixed limit is an explicit fixture failure.
    let bytes=match axum::body::to_bytes(body,4096).await{
        Ok(bytes)=>bytes,
        Err(_)=>{failed.store(true,std::sync::atomic::Ordering::SeqCst);panic!("owned commit diagnostic response exceeded bound or failed to read")},
    };
    eprintln!("OWN_EXPLORER_COMMIT_409 category={}",commit_409_category(&bytes));
    axum::response::Response::from_parts(parts,axum::body::Body::from(bytes))
}
fn fixture()->(tempfile::TempDir,Server,String,tokio::sync::oneshot::Sender<()>){
    fixture_in(tempfile::tempdir().unwrap(),None)
}
#[cfg(windows)]
fn cf_fixture()->(tempfile::TempDir,Server,String,tokio::sync::oneshot::Sender<()>){
    fixture_in(cloudsync::cloud::sync_root_tempdir("sync-cf-").unwrap(),None)
}
#[cfg(windows)]
fn cf_fixture_with_commit_409_observer(observe_commit_409:Option<std::sync::Arc<std::sync::atomic::AtomicBool>>)->(tempfile::TempDir,Server,String,tokio::sync::oneshot::Sender<()>){
    fixture_in(cloudsync::cloud::sync_root_tempdir("sync-cf-").unwrap(),observe_commit_409)
}
fn fixture_in(t:tempfile::TempDir,observe_commit_409:Option<std::sync::Arc<std::sync::atomic::AtomicBool>>)->(tempfile::TempDir,Server,String,tokio::sync::oneshot::Sender<()>){
    let root=t.path().join("server");fs::create_dir(&root).unwrap();
    let s=Server::open(&root,&t.path().join("state"),TOKEN.into()).unwrap();let x=s.clone();
    let (tx,rx)=mpsc::channel();let (stop,done)=tokio::sync::oneshot::channel();
    std::thread::spawn(move||{tokio::runtime::Runtime::new().unwrap().block_on(async{
        let l=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();tx.send(format!("http://{}",l.local_addr().unwrap())).unwrap();
        let router=x.router();
        // Outer test-only layer includes authentication/history-anchor
        // responses as well as commit handler errors.
        let router=if let Some(failed)=observe_commit_409{
            router.layer(axum::middleware::from_fn_with_state(failed,owned_commit_409_observer))
        }else{router};
        axum::serve(cloudsync::listener::low_latency(l),router).with_graceful_shutdown(async{let _=done.await;}).await.unwrap();
    });});
    let url=rx.recv().unwrap();(t,s,url,stop)
}
fn client(t:&Path,name:&str,url:&str)->Client{
    let p=t.join(name);fs::create_dir(&p).unwrap();
    Client::open(&p,&t.join(format!("{name}-index")),url.into(),TOKEN.into(),false).unwrap()
}
// This fixture alone owns the exact listener and its join, including on panic.
// The existing shared fixture and all other tests remain untouched.
struct NativeProgressServer{
    scratch:tempfile::TempDir,
    stop:Option<tokio::sync::oneshot::Sender<()>>,
    thread:Option<std::thread::JoinHandle<()>>,
}
impl NativeProgressServer{
    fn finish(&mut self)->bool{
        if let Some(stop)=self.stop.take(){let _=stop.send(());}
        self.thread.take().is_none_or(|thread|thread.join().is_ok())
    }
}
impl Drop for NativeProgressServer{fn drop(&mut self){let _=self.finish();}}
#[derive(Clone)]
struct ExpectedProgressCommit{epoch:String,basis:u64,hash:String,size:u64}
#[derive(Default)]
struct ProgressCommitFault{expected:Option<ExpectedProgressCommit>,captured:Option<cloudsync::index::Mutation>,refused:usize,invalid:bool}
type OwnedProgressFault=std::sync::Arc<std::sync::Mutex<ProgressCommitFault>>;
// Test-only, pre-handler refusal of the single explicitly armed, locally
// authenticated synthetic mutation. No production middleware is replaced.
async fn refuse_owned_progress_commit(axum::extract::State(gate):axum::extract::State<OwnedProgressFault>,req:axum::extract::Request,next:axum::middleware::Next)->axum::response::Response{
    use axum::response::IntoResponse;
    use axum::http::{header::AUTHORIZATION,Method,StatusCode};
    let expected=gate.lock().unwrap().expected.clone();
    let exact_route=req.method()==Method::POST&&req.uri().path_and_query().is_some_and(|p|p.as_str()=="/v1/commit");
    let authorized=req.headers().get(AUTHORIZATION).and_then(|h|h.to_str().ok()).is_some_and(|h|h==format!("Bearer {TOKEN}"));
    let Some(expected)=expected.filter(|_|exact_route&&authorized)else{return next.run(req).await};
    let parsed=axum::body::to_bytes(req.into_body(),16*1024).await.ok()
        .and_then(|body|serde_json::from_slice::<cloudsync::index::Mutation>(&body).ok());
    let mut observed=gate.lock().unwrap();
    let Some(m)=parsed.filter(|m|m.path=="sample.bin"&&valid_hash(&m.id)&&m.epoch==expected.epoch&&m.basis==expected.basis&&m.entry.kind=="file"&&m.entry.size==expected.size&&m.entry.hash==expected.hash)else{
        observed.invalid=true;return (StatusCode::BAD_REQUEST,"owned progress fixture mismatch").into_response()
    };
    // Every matching retry is refused as well, and would fail the exact count
    // assertion below. Do not pass an armed mutation into the commit handler.
    observed.refused+=1;
    if observed.captured.is_none(){observed.captured=Some(m)}
    (StatusCode::CONFLICT,"owned pre-handler progress refusal").into_response()
}
fn native_progress_fixture()->(NativeProgressServer,Server,String){native_progress_fixture_with_fault(None)}
fn native_progress_fixture_with_fault(fault:Option<OwnedProgressFault>)->(NativeProgressServer,Server,String){
    let scratch=tempfile::tempdir().unwrap();let root=scratch.path().join("server");fs::create_dir(&root).unwrap();
    let server=Server::open(&root,&scratch.path().join("state"),TOKEN.into()).unwrap();let hosted=server.clone();
    // Bind synchronously; this exact socket is then moved to the owned thread.
    let listener=std::net::TcpListener::bind("127.0.0.1:0").unwrap();listener.set_nonblocking(true).unwrap();
    let url=format!("http://{}",listener.local_addr().unwrap());
    let (stop,done)=tokio::sync::oneshot::channel();
    let thread=std::thread::spawn(move||tokio::runtime::Runtime::new().unwrap().block_on(async{
        let listener=tokio::net::TcpListener::from_std(listener).unwrap();
        let router=hosted.router();
        let router=if let Some(gate)=fault{router.layer(axum::middleware::from_fn_with_state(gate,refuse_owned_progress_commit))}else{router};
        axum::serve(cloudsync::listener::low_latency(listener),router).with_graceful_shutdown(async{let _=done.await;}).await.unwrap();
    }));
    (NativeProgressServer{scratch,stop:Some(stop),thread:Some(thread)},server,url)
}
// Stream to a strict retained byte cap, but drain even on overflow to avoid
// stranding a child on a full pipe. Never force-stop the child.
fn drain_native_progress(mut reader:impl std::io::Read)->std::io::Result<(Vec<u8>,bool)>{
    const CAP:usize=1024*1024;
    let mut captured=Vec::new();let mut overflow=false;let mut buffer=[0u8;8192];
    loop{
        let n=reader.read(&mut buffer)?;if n==0{break}
        let keep=n.min(CAP-captured.len());captured.extend_from_slice(&buffer[..keep]);overflow|=keep!=n;
    }
    Ok((captured,overflow))
}
// Exact ordinary Native CLI wire capture; no ambient profile, proxies, user
// config or credentials. All mutable destinations live under owned scratch.
fn ordinary_native_progress_once(root:&Path,state:&Path,url:&str,home:&Path,profile:&str,enroll:bool)->Vec<serde_json::Value>{
    let(status,events)=ordinary_native_progress_capture(root,state,url,home,profile,enroll);
    assert!(status.success(),"owned ordinary native CLI pass failed (exit={:?})",status.code());events
}
fn ordinary_native_progress_capture(root:&Path,state:&Path,url:&str,home:&Path,profile:&str,enroll:bool)->(std::process::ExitStatus,Vec<serde_json::Value>){
    use std::process::Stdio;
    assert!(url.starts_with("http://127.0.0.1:"));
    // Explicit fresh enrollment only on this fixture owner's first pass.
    // Reconnects must reuse that profile and actual registered state; never
    // infer permission to enroll from a missing or damaged registry.
    let home=home.canonicalize().unwrap();
    typed_owner_fixture::prepare_isolated_registry_root(&home).unwrap();
    let registration=typed_owner_fixture::workspace_registration_path(&home,profile);
    assert_eq!(registration.is_file(),!enroll,"fixture profile enrollment/reopen expectation");
    let mut command=std::process::Command::new(env!("CARGO_BIN_EXE_cloudsync"));
    command.arg("client").arg("--root").arg(root).arg("--state").arg(state)
        .arg("--server").arg(url).args(["--once","--parallelism","2"])
        .env_clear().current_dir(&home)
        .env("USERPROFILE",&home)
        .env("XDG_CONFIG_HOME",&home).env("XDG_CACHE_HOME",&home).env("XDG_DATA_HOME",&home)
        .env("TMP",&home).env("TEMP",&home).env("TMPDIR",&home)
        .env("NO_PROXY","127.0.0.1").env("CLOUDSYNC_TOKEN",TOKEN).env("CLOUDSYNC_USN_ACCESS","off")
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    typed_owner_fixture::apply_isolated_registry_env(&mut command,&home);
    typed_owner_fixture::apply_typed_profile_args(&mut command,profile,"cloudsync",enroll);
    // Windows needs its standard system root for process/DLL resolution. Do
    // not retain user PATH, proxy variables, desktop profile, or other flags.
    #[cfg(windows)]{
        let system=std::path::PathBuf::from(std::env::var_os("SystemRoot").expect("Windows system root"));
        assert!(system.is_absolute()&&system.is_dir());
        let bin=system.join("System32");assert!(bin.is_dir());
        command.env("SystemRoot",&system).env("WINDIR",&system)
            .env("PATH",std::env::join_paths([bin,system]).unwrap());
    }
    let mut child=command.spawn().unwrap();
    let stdout=child.stdout.take().unwrap();let stderr=child.stderr.take().unwrap();
    let(status,out,err)=std::thread::scope(|scope|{
        let out=scope.spawn(move||drain_native_progress(stdout));
        let err=scope.spawn(move||drain_native_progress(stderr));
        let status=child.wait(); // natural terminal; both readers remain active
        let out=out.join();let err=err.join();(status,out,err)
    });
    let status=status.unwrap();let(stdout,out_overflow)=out.unwrap().unwrap();let(_,err_overflow)=err.unwrap().unwrap();
    assert!(!out_overflow&&!err_overflow,"owned CLI output exceeded bound");
    if status.success(){assert!(registration.is_file(),"successful pass must have the typed profile registration");}
    let stdout=String::from_utf8(stdout).unwrap();
    let events=stdout.lines().filter_map(|line|line.strip_prefix("TRANSFER "))
        .map(|line|serde_json::from_str(line).unwrap()).collect();
    (status,events)
}
fn assert_ordinary_native_progress(events:&[serde_json::Value],direction:&str,total:u64){assert_ordinary_native_terminal(events,direction,total,"complete")}
fn assert_ordinary_native_terminal(events:&[serde_json::Value],direction:&str,total:u64,terminal:&str){
    assert_ordinary_native_path_terminal(events,"sample.bin",direction,total,terminal)
}
fn assert_ordinary_native_path_terminal(events:&[serde_json::Value],path:&str,direction:&str,total:u64,terminal:&str){
    assert!(events.len()>=3,"expected start, positive progress and terminal");
    let mut prior=0;
    for(index,event)in events.iter().enumerate(){
        let fields=event.as_object().expect("transfer event object");
        assert_eq!(fields.len(),6,"ordinary transfer schema changed");
        assert_eq!(event["path"].as_str(),Some(path));
        assert_eq!(event["direction"].as_str(),Some(direction));
        assert_eq!(event["total_bytes"].as_u64(),Some(total));
        let done=event["completed_bytes"].as_u64().expect("logical bytes");
        assert!(event["reused_bytes"].as_u64().expect("reuse basis")<=done);
        assert!(done>=prior&&done<=total,"nonmonotonic or overflowing logical progress");
        let expected=if index==0{"start"}else if index+1==events.len(){terminal}else{"progress"};
        assert_eq!(event["phase"].as_str(),Some(expected),"unexpected phase or duplicated terminal");
        if expected=="start"{assert_eq!(done,0)}
        else if expected==terminal{assert_eq!(done,total);assert_eq!(prior,total)}
        else{assert!(done>prior,"duplicate progress event")}
        prior=done;
    }
}
#[test]
fn ordinary_native_progress_new_subtree_reports_both_directions(){
    let(mut hosted,server,url)=native_progress_fixture();
    let scratch=hosted.scratch.path();
    let home=scratch.join("home");
    let left=scratch.join("left");let right=scratch.join("right");
    for dir in [&home,&left,&right]{fs::create_dir(dir).unwrap();}
    let path="new/subtree/sample.bin";
    let bytes=vec![0x53;2*MAX_CHUNK+17];
    put(&left,path,&bytes);
    let upload=ordinary_native_progress_once(&left,&scratch.join("left-state"),&url,&home,"native-progress-left",true);
    assert_ordinary_native_path_terminal(&upload,path,"upload",bytes.len() as u64,"complete");
    assert!(get(&server.w.root,path)==bytes);
    let download=ordinary_native_progress_once(&right,&scratch.join("right-state"),&url,&home,"native-progress-right",true);
    assert_ordinary_native_path_terminal(&download,path,"download",bytes.len() as u64,"complete");
    assert!(get(&right,path)==bytes);
    assert!(ordinary_native_progress_once(&right,&scratch.join("right-state"),&url,&home,"native-progress-right",false).is_empty());
    assert!(hosted.finish(),"owned Native progress server did not join naturally");
}
#[test]
fn ordinary_native_loopback_progress_positive_and_noop(){
    let(mut hosted,s,url)=native_progress_fixture();
    let home=hosted.scratch.path().join("native-progress-home");fs::create_dir(&home).unwrap();
    let left=hosted.scratch.path().join("native-progress-left");let right=hosted.scratch.path().join("native-progress-right");
    let left_state=hosted.scratch.path().join("native-progress-left-index");let right_state=hosted.scratch.path().join("native-progress-right-index");
    fs::create_dir(&left).unwrap();fs::create_dir(&right).unwrap();
    // Different repeated bytes stress logical-byte accounting after compression;
    // sizes cross multiple chunks and old/new chunk hashes cannot be reused.
    let before=vec![0x15;2*MAX_CHUNK+33];let after=vec![0x91;2*MAX_CHUNK+61];
    put(&left,"sample.bin",&before);
    let upload=ordinary_native_progress_once(&left,&left_state,&url,&home,"native-progress-left",true);
    assert_ordinary_native_progress(&upload,"upload",before.len() as u64);
    assert!(get(&s.w.root,"sample.bin")==before,"seed remote bytes differ");
    assert!(s.db.lock().unwrap().pending().unwrap().is_none());
    assert!(ordinary_native_progress_once(&left,&left_state,&url,&home,"native-progress-left",false).is_empty(),"unchanged pass emitted transfer");
    assert_ordinary_native_progress(&ordinary_native_progress_once(&right,&right_state,&url,&home,"native-progress-right",true),"download",before.len() as u64);
    assert!(get(&right,"sample.bin")==before,"first ordinary download bytes differ");
    put(&left,"sample.bin",&after);
    let upload=ordinary_native_progress_once(&left,&left_state,&url,&home,"native-progress-left",false);
    assert_ordinary_native_progress(&upload,"upload",after.len() as u64);
    assert!(get(&s.w.root,"sample.bin")==after,"updated remote bytes differ");
    assert!(s.db.lock().unwrap().pending().unwrap().is_none());
    let download=ordinary_native_progress_once(&right,&right_state,&url,&home,"native-progress-right",false);
    assert_ordinary_native_progress(&download,"download",after.len() as u64);
    assert!(get(&right,"sample.bin")==after,"ordinary download bytes differ");
    assert!(ordinary_native_progress_once(&right,&right_state,&url,&home,"native-progress-right",false).is_empty(),"reopened no-op pass emitted transfer");
    assert!(ordinary_native_progress_once(&left,&left_state,&url,&home,"native-progress-left",false).is_empty(),"reopened upload no-op emitted transfer");
    // Keep full prefix chunks, then append a new suffix. The original local
    // file provides a verified reuse basis for the receiving client.
    let mut extended=after.clone();
    extended.extend_from_slice(&[0x67;4096]);
    put(&left,"sample.bin",&extended);
    let upload=ordinary_native_progress_once(&left,&left_state,&url,&home,"native-progress-left",false);
    assert_ordinary_native_progress(&upload,"upload",extended.len() as u64);
    let download=ordinary_native_progress_once(&right,&right_state,&url,&home,"native-progress-right",false);
    assert_ordinary_native_progress(&download,"download",extended.len() as u64);
    let basis=download[1]["reused_bytes"].as_u64().unwrap();
    assert!(basis>0&&basis<extended.len() as u64);
    assert_eq!(download[1]["completed_bytes"].as_u64(),Some(basis));
    assert!(download[1..].iter().all(|e|e["reused_bytes"].as_u64()==Some(basis)));
    assert!(get(&right,"sample.bin")==extended,"reused download bytes differ");
    assert!(get(&left,"sample.bin")==get(&right,"sample.bin"),"final local bytes differ");
    assert!(s.db.lock().unwrap().pending().unwrap().is_none());
    assert!(hosted.finish(),"owned Native progress server did not join naturally");
}
#[test]
fn ordinary_native_progress_prehandler_commit_refusal_preserves_prior(){
    let gate=OwnedProgressFault::default();
    let(mut hosted,s,url)=native_progress_fixture_with_fault(Some(gate.clone()));
    let home=hosted.scratch.path().join("native-progress-fault-home");fs::create_dir(&home).unwrap();
    let root=hosted.scratch.path().join("native-progress-fault-client");fs::create_dir(&root).unwrap();
    let state=hosted.scratch.path().join("native-progress-fault-index");
    let prior=vec![0x15;2*MAX_CHUNK+33];let proposed=vec![0x91;2*MAX_CHUNK+61];
    put(&root,"sample.bin",&prior);
    assert_ordinary_native_progress(&ordinary_native_progress_once(&root,&state,&url,&home,"native-progress-fault",true),"upload",prior.len() as u64);
    assert!(get(&s.w.root,"sample.bin")==prior,"seed remote bytes differ");
    let old_physical=s.w.inspect("sample.bin",None,true).unwrap().file_key;
    assert!(!old_physical.is_empty(),"seed physical identity unknown");
    let(epoch,sequence,old)={let db=s.db.lock().unwrap();assert!(db.pending().unwrap().is_none());(db.epoch().unwrap(),db.seq().unwrap(),db.entry("sample.bin").unwrap())};
    gate.lock().unwrap().expected=Some(ExpectedProgressCommit{epoch:epoch.clone(),basis:old.revision,hash:digest(&proposed),size:proposed.len() as u64});
    put(&root,"sample.bin",&proposed);
    let(status,events)=ordinary_native_progress_capture(&root,&state,&url,&home,"native-progress-fault",false);
    assert!(!status.success(),"pre-handler refusal was reported as success");
    assert_ordinary_native_terminal(&events,"upload",proposed.len() as u64,"error");
    let mutation={let fault=gate.lock().unwrap();assert!(!fault.invalid&&fault.refused==1,"unexpected or repeated armed commit");fault.captured.clone().expect("armed mutation missing")};
    assert!(get(&s.w.root,"sample.bin")==prior,"refused mutation changed prior bytes");
    assert!(s.w.inspect("sample.bin",None,true).unwrap().file_key==old_physical,"refused mutation changed prior identity");
    {let db=s.db.lock().unwrap();let current=db.entry("sample.bin").unwrap();
        assert!(current.same(&old)&&current.revision==old.revision&&db.epoch().unwrap()==epoch&&db.seq().unwrap()==sequence,"refused mutation changed indexed prior");
        assert!(db.receipt(&mutation).unwrap().is_none()&&db.pending().unwrap().is_none(),"pre-handler refusal produced receipt or pending publication");}
    assert!(get(&root,"sample.bin")==proposed,"failed transfer changed local source");
    // Remain armed through natural shutdown; no manual stage disposal or retry.
    assert!(hosted.finish(),"owned Native progress fault server did not join naturally");
}
// The owned loopback server completes exactly the incoming upload through its
// actual authenticated router, then answers the same prepare using the real
// stored receipt. Only the optional final response corruption is synthetic.
// This forces the client fast path without racing the remote-index fetch.
#[derive(Clone)]
struct OwnedUploadReceiptFixture{
    server:Server,data:std::sync::Arc<Vec<u8>>,corrupt:bool,
    plans:std::sync::Arc<std::sync::atomic::AtomicUsize>,
    extra_writes:std::sync::Arc<std::sync::atomic::AtomicUsize>,
}
async fn owned_upload_receipt_dispatch(
    router:axum::Router,method:axum::http::Method,uri:&str,
    history:Option<&axum::http::HeaderValue>,body:Vec<u8>,
)->axum::response::Response{
    use tower::ServiceExt;
    let mut request=axum::http::Request::builder().method(method).uri(uri)
        .header("authorization",format!("Bearer {TOKEN}")).header("content-type","application/json");
    if let Some(history)=history{request=request.header("x-cloudsync-history",history.clone());}
    router.oneshot(request.body(axum::body::Body::from(body)).unwrap()).await.unwrap()
}
async fn owned_upload_receipt_json<T:serde::de::DeserializeOwned>(response:axum::response::Response)->T{
    assert!(response.status().is_success(),"owned real server fixture returned {}",response.status());
    let body=axum::body::to_bytes(response.into_body(),64*1024).await.unwrap();
    serde_json::from_slice(&body).unwrap()
}
async fn owned_upload_receipt_response(
    axum::extract::State(f):axum::extract::State<OwnedUploadReceiptFixture>,req:axum::extract::Request,next:axum::middleware::Next,
)->axum::response::Response{
    use axum::response::IntoResponse;
    use axum::http::{Method,StatusCode};
    let route=req.uri().path();
    if route=="/v1/upload/chunk"||route=="/v1/commit"{
        f.extra_writes.fetch_add(1,std::sync::atomic::Ordering::SeqCst);
        return (StatusCode::BAD_REQUEST,"unexpected client write after receipt").into_response();
    }
    if route!="/v1/upload"||req.method()!=Method::POST{return next.run(req).await;}
    assert!(req.headers().get("authorization").and_then(|x|x.to_str().ok())==Some(format!("Bearer {TOKEN}").as_str()));
    assert_eq!(f.plans.fetch_add(1,std::sync::atomic::Ordering::SeqCst),0);
    let history=req.headers().get("x-cloudsync-history").cloned();
    let body=axum::body::to_bytes(req.into_body(),64*1024).await.unwrap().to_vec();
    let upload:cloudsync::server::Upload=serde_json::from_slice(&body).unwrap();
    assert_eq!(upload.mutation.path,"receipt.bin");assert!(valid_hash(&upload.mutation.id));
    assert_eq!(upload.mutation.entry.kind,"file");assert_eq!(upload.mutation.entry.size,f.data.len() as u64);
    assert_eq!(upload.mutation.entry.hash,digest(&f.data));assert!(upload.manifest.valid());
    let router=f.server.router();
    let prepared:cloudsync::server::Missing=owned_upload_receipt_json(owned_upload_receipt_dispatch(
        router.clone(),Method::POST,"/v1/upload",history.as_ref(),body.clone()).await).await;
    assert!(prepared.committed.is_none());assert_eq!(prepared.missing,vec![0]);
    let chunk=&upload.manifest.chunks[0];
    assert_eq!(chunk.offset,0);assert_eq!(chunk.len as usize,f.data.len());
    let uri=format!("/v1/upload/chunk?id={}&index=0",upload.mutation.id);
    let written=owned_upload_receipt_dispatch(router.clone(),Method::PUT,&uri,None,f.data.as_ref().clone()).await;
    assert_eq!(written.status(),StatusCode::NO_CONTENT);
    let ack:Entry=owned_upload_receipt_json(owned_upload_receipt_dispatch(
        router.clone(),Method::POST,"/v1/commit",history.as_ref(),serde_json::to_vec(&upload.mutation).unwrap()).await).await;
    let mut receipt:cloudsync::server::Missing=owned_upload_receipt_json(owned_upload_receipt_dispatch(
        router,Method::POST,"/v1/upload",history.as_ref(),body).await).await;
    assert!(receipt.missing.is_empty());assert_eq!(receipt.committed.as_ref(),Some(&ack));
    assert!(ack.same(&upload.mutation.entry));assert!(ack.revision>0);
    if f.corrupt{receipt.committed.as_mut().unwrap().hash=digest(b"different receipt content");}
    axum::Json(receipt).into_response()
}
#[test]
fn ordinary_native_committed_upload_receipt_checks_content(){
    for corrupt in [false,true]{
        let scratch=tempfile::tempdir().unwrap();let server_root=scratch.path().join("server");fs::create_dir(&server_root).unwrap();
        let server=Server::open(&server_root,&scratch.path().join("state"),TOKEN.into()).unwrap();
        let data=std::sync::Arc::new(b"owned native receipt fixture".to_vec());
        let gate=OwnedUploadReceiptFixture{server:server.clone(),data:data.clone(),corrupt,
            plans:Default::default(),extra_writes:Default::default()};
        let listener=std::net::TcpListener::bind("127.0.0.1:0").unwrap();listener.set_nonblocking(true).unwrap();
        let url=format!("http://{}",listener.local_addr().unwrap());let(stop,done)=tokio::sync::oneshot::channel();
        let hosted=gate.clone();
        let thread=std::thread::spawn(move||tokio::runtime::Runtime::new().unwrap().block_on(async{
            let listener=tokio::net::TcpListener::from_std(listener).unwrap();
            let router=hosted.server.router().layer(axum::middleware::from_fn_with_state(hosted,owned_upload_receipt_response));
            axum::serve(cloudsync::listener::low_latency(listener),router).with_graceful_shutdown(async{let _=done.await;}).await.unwrap();
        }));
        let mut fixture=NativeProgressServer{scratch,stop:Some(stop),thread:Some(thread)};
        let mut local=client(fixture.scratch.path(),"client",&url);put(&local.w.root,"receipt.bin",&data);
        let result=local.sync_once(true);
        if corrupt{assert!(format!("{:#}",result.unwrap_err()).contains("commit mismatch"));}else{result.unwrap();}
        assert_eq!(gate.plans.load(std::sync::atomic::Ordering::SeqCst),1);
        assert_eq!(gate.extra_writes.load(std::sync::atomic::Ordering::SeqCst),0);
        assert_eq!(get(&local.w.root,"receipt.bin"),*data);assert_eq!(get(&server.w.root,"receipt.bin"),*data);
        let actual=server.db.lock().unwrap().entry("receipt.bin").unwrap().wire();
        assert_eq!(actual.hash,digest(&data));assert!(actual.revision>0);
        let state=local.db.client_state().unwrap();
        let pending:i64=local.db.db.query_row("SELECT COUNT(*) FROM client_operations WHERE path='receipt.bin'",[],|r|r.get(0)).unwrap();
        if corrupt{assert!(!state.base.contains_key("receipt.bin"));assert_eq!(pending,1);}
        else{assert_eq!(state.base.get("receipt.bin"),Some(&actual));assert_eq!(pending,0);}
        drop(local);assert!(fixture.finish(),"owned committed receipt server did not join naturally");
    }
}

#[test]
fn offline_and_conflict(){
    let(t,s,url,stop)=fixture();let mut a=client(t.path(),"a",&url);let mut b=client(t.path(),"b",&url);
    put(&a.w.root,"dir/a.txt",b"common");a.sync_once(true).unwrap();b.sync_once(true).unwrap();
    assert_eq!(get(&b.w.root,"dir/a.txt"),b"common");
    put(&a.w.root,"dir/a.txt",b"from a");put(&b.w.root,"dir/a.txt",b"from b");
    put(&s.w.root,"offline.txt",b"server");s.refresh(true).unwrap();
    a.sync_once(true).unwrap();b.sync_once(true).unwrap();a.sync_once(true).unwrap();b.sync_once(true).unwrap();
    assert_eq!(get(&b.w.root,"dir/a.txt"),b"from a");assert_eq!(get(&a.w.root,"offline.txt"),b"server");
    assert!(fs::read_dir(b.w.root.join("dir")).unwrap().any(|x|fs::read(x.unwrap().path()).unwrap()==b"from b"));
    let _=stop.send(());
}
#[test]
fn delta_and_resume(){
    let(t,s,url,stop)=fixture();let mut c=client(t.path(),"c",&url);
    let mut x=12345u64;let b:Vec<u8>=(0..5*1024*1024).map(|_|{x^=x<<13;x^=x>>7;x^=x<<17;x as u8}).collect();
    put(&c.w.root,"large",&b);c.sync_once(true).unwrap();assert_eq!(get(&s.w.root,"large"),b);
    let mut new=b"inserted".to_vec();new.extend_from_slice(&b);
    let old=manifest(&b[..]).unwrap();let next=manifest(&new[..]).unwrap();
    let reused:u64=next.chunks.iter().filter(|x|old.chunks.iter().any(|y|x.hash==y.hash)).map(|x|x.len as u64).sum();
    assert!(reused>new.len() as u64/2);
    put(&s.w.root,"large",&new);s.refresh(true).unwrap();c.sync_once(true).unwrap();assert_eq!(get(&c.w.root,"large"),new);
    let _=stop.send(());
}
#[cfg(unix)]
fn download_stage(c:&Client,p:&str,bytes:&[u8])->std::path::PathBuf{
    c.w.work.join(format!("download-{}",digest(format!("{p}\0{}",digest(bytes)).as_bytes())))
}
/// A change of the same size that could not be stored is still missing. It must
/// come again, and a later local edit must not replace it.
#[cfg(debug_assertions)]
#[test]
fn a_same_size_change_that_failed_locally_is_not_taken_as_received(){
    use cloudsync_transfer_io::fault::{arm,Fault};
    // None: on Windows another program holds the file open.
    for fault in [Some(Fault::Full(0)),Some(Fault::Sync),None]{
        if fault.is_none()&&!cfg!(windows){continue;}
        for edited in [false,true]{
            let (t,_server,url,_stop)=fixture();
            let mut other=client(t.path(),"other",&url);
            let mut c=client(t.path(),"mine",&url);let root=t.path().join("mine");
            put(&t.path().join("other"),"note.txt",b"old!");
            for client in [&mut other,&mut c]{client.sync_once(true).unwrap();}
            put(&t.path().join("other"),"note.txt",b"new!");
            other.sync_once(true).unwrap();
            {
                #[cfg(windows)]
                let _held=fault.is_none().then(||cloudsync_transfer_io::fault::hold_open(&root.join("note.txt")).unwrap());
                let disk=fault.map(|fault|arm(&root,fault));
                let failed=c.sync_once(true);
                assert!(failed.is_err(),"{fault:?} must be reported");
                assert!(disk.is_none_or(|disk|disk.hits()>0),"{fault:?} did not happen: {failed:?}");
                assert_eq!(get(&root,"note.txt"),b"old!");
            }
            if edited{put(&root,"note.txt",b"mine");}
            let result=(c.sync_once(true),c.sync_once(true));
            if !edited{
                assert_eq!(get(&root,"note.txt"),b"new!","{fault:?} {result:?}");
                continue;
            }
            let mut kept=Vec::new();
            for folder in [root.clone(),t.path().join("server")]{
                for entry in fs::read_dir(folder).unwrap(){
                    let path=entry.unwrap().path();
                    if path.is_file(){kept.push(fs::read(path).unwrap());}
                }
            }
            for version in [b"new!",b"mine"]{
                assert!(kept.iter().any(|bytes|bytes==version),"{fault:?} lost {version:?}: {result:?}");
            }
        }
    }
}

/// The file system clock moves in steps. An edit right after a scan can leave
/// size and time as they were. A remote change must not replace it.
#[test]
fn an_edit_with_the_same_time_as_the_last_scan_is_kept(){
    let (t,_server,url,_stop)=fixture();
    let mut other=client(t.path(),"other",&url);
    let mut c=client(t.path(),"mine",&url);let root=t.path().join("mine");
    put(&t.path().join("other"),"note.txt",b"old!");
    for client in [&mut other,&mut c]{client.sync_once(true).unwrap();}
    let path=root.join("note.txt");
    let now=std::time::SystemTime::now();
    let at=|bytes:&[u8]|{
        fs::write(&path,bytes).unwrap();
        fs::File::options().write(true).open(&path).unwrap().set_modified(now).unwrap();
    };
    at(b"old!");c.sync_once(false).unwrap();
    at(b"mine");
    put(&t.path().join("other"),"note.txt",b"new!");other.sync_once(true).unwrap();
    let result=(c.sync_once(false),c.sync_once(false));
    let mut kept=Vec::new();
    for folder in [root.clone(),t.path().join("server")]{
        for entry in fs::read_dir(folder).unwrap(){
            let path=entry.unwrap().path();
            if path.is_file(){kept.push(fs::read(path).unwrap());}
        }
    }
    for version in [b"new!",b"mine"]{
        assert!(kept.iter().any(|bytes|bytes==version),"lost {version:?}: {result:?}");
    }
}

#[cfg(unix)]
#[test]
fn download_stage_left_linked_after_publish_preserves_renamed_file(){
    use std::{io::Write,os::unix::fs::MetadataExt};
    let(t,s,url,stop)=fixture();let mut c=client(t.path(),"c",&url);
    put(&s.w.root,"a.txt",b"remote");s.refresh(true).unwrap();c.sync_once(true).unwrap();
    let live=c.w.root.join("a.txt");let draft=c.w.root.join("draft.tmp");
    // A crash after finish but before unlink also precedes finish_reconcile:
    // neither the common nor the observed entry has been saved yet.
    fs::hard_link(&live,download_stage(&c,"a.txt",b"remote")).unwrap();
    c.db.save_reconciled("a.txt",&Entry::default(),Some(&Entry::default())).unwrap();
    fs::rename(&live,&draft).unwrap();
    fs::OpenOptions::new().append(true).open(&draft).unwrap().write_all(b" edits").unwrap();
    c.sync_once(true).unwrap();
    assert_eq!(fs::read(&draft).unwrap(),b"remote edits");
    assert_eq!(fs::read(&live).unwrap(),b"remote");
    assert_ne!(fs::metadata(&draft).unwrap().ino(),fs::metadata(&live).unwrap().ino());
    let _=stop.send(());
}
#[cfg(unix)]
#[test]
fn download_stage_rejects_symlink_and_resumes_regular_partial(){
    use std::os::unix::fs::{symlink,MetadataExt};
    let(t,s,url,stop)=fixture();let mut c=client(t.path(),"c",&url);
    let bytes=vec![7;MAX_CHUNK+1];let stage=download_stage(&c,"a.txt",&bytes);
    put(&s.w.root,"a.txt",&bytes);s.refresh(true).unwrap();
    let draft=c.w.root.join("draft.tmp");fs::write(&draft,b"private").unwrap();
    symlink(&draft,&stage).unwrap();
    let result=c.sync_once(true);
    assert!(fs::read(&draft).unwrap()==b"private");
    assert!(result.is_err()&&c.db.pending().unwrap().is_none());
    fs::remove_file(&stage).unwrap();fs::write(&stage,&bytes[..MAX_CHUNK]).unwrap();
    let partial=fs::File::open(&stage).unwrap();
    c.sync_once(true).unwrap();
    assert_eq!(partial.metadata().unwrap().ino(),fs::metadata(c.w.root.join("a.txt")).unwrap().ino());
    assert!(get(&c.w.root,"a.txt")==bytes);
    let _=stop.send(());
}
#[test]
fn dav_http(){
    let(t,s,url,stop)=fixture();
    let h=reqwest::blocking::Client::new();
    let req=|method:&str,p:&str|h.request(reqwest::Method::from_bytes(method.as_bytes()).unwrap(),format!("{url}/dav/{p}")).basic_auth("cloudsync",Some(TOKEN));
    assert_eq!(req("MKCOL","folder").send().unwrap().status().as_u16(),201);
    assert_eq!(req("PUT","folder/file.txt").body("webdav").send().unwrap().status().as_u16(),201);
    assert_eq!(req("PROPFIND","folder").header("Depth","1").send().unwrap().status().as_u16(),207);
    let mut c=client(t.path(),"d",&url);c.sync_once(true).unwrap();assert_eq!(get(&c.w.root,"folder/file.txt"),b"webdav");
    assert_eq!(get(&s.w.root,"folder/file.txt"),b"webdav");let _=stop.send(());
}
#[test]
fn invalid_names(){for p in ["../x","/x","a/../b","a\\b","CON.txt",".cloudsync-work/a"]{assert!(!valid_path(p));}}

#[test]
fn expired_journal_reconciliation(){
    let(t,s,url,stop)=fixture();let mut c=client(t.path(),"expired",&url);
    put(&s.w.root,"old",b"old");put(&s.w.root,"removed",b"gone");s.refresh(true).unwrap();c.sync_once(true).unwrap();
    put(&s.w.root,"old",b"new");fs::remove_file(s.w.root.join("removed")).unwrap();put(&s.w.root,"added",b"added");s.refresh(true).unwrap();
    {let db=s.db.lock().unwrap();let seq=db.seq().unwrap();db.db.execute("INSERT INTO meta VALUES ('floor',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[seq.to_string()]).unwrap();}
    c.sync_once(true).unwrap();assert_eq!(get(&c.w.root,"old"),b"new");assert_eq!(get(&c.w.root,"added"),b"added");assert!(!c.w.root.join("removed").exists());
    let _=stop.send(());
}
#[cfg(windows)]
fn assert_native_fixture_detached(root:&Path){
    // Product detach/unregister has already required true native absence,
    // not merely absence of our provider identity. Recheck the public facts.
    assert!(!cloudsync::cloud::owned_root(root).unwrap());
    assert!(!cloudsync::cloud::explorer_registered(root).unwrap());
    cloudsync::cloud::ensure_plain_tree(root).unwrap();
}

#[cfg(windows)]
fn cleanup_verified_fixture(mut t:tempfile::TempDir,s:Server,stop:tokio::sync::oneshot::Sender<()>){
    let _=stop.send(());
    drop(s);
    let path=t.path().to_path_buf();
    t.disable_cleanup(false);
    drop(t);
    for _ in 0..40{
        if !path.exists()||fs::remove_dir_all(&path).is_ok(){break;}
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(!path.exists(),"verified native fixture temp dir remained locked: {}",path.display());
}

#[cfg(windows)]
#[ignore = "needs CLOUDSYNC_CFAPI_TEST=1"]
#[test]
fn cloud_filter_hydration(){
    assert_eq!(std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref(), Ok("1"), "CLOUDSYNC_CFAPI_TEST");
    let diagnostic_failed=std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let(mut t,s,url,stop)=cf_fixture_with_commit_409_observer(Some(diagnostic_failed.clone()));let path=t.path().join("cloud");fs::create_dir(&path).unwrap();
    // Retain the owned native fixture even if registration or detach is uncertain.
    t.disable_cleanup(true);
    let mut c=Client::open(&path,&t.path().join("cloud-index"),url.clone(),TOKEN.into(),true).unwrap();
    // Qualify the old server file through the normal authenticated product
    // path, rather than importing a file with the runner's default owner.
    let mut publisher=client(t.path(),"cloud-ordinary-publisher",&url);
    put(&publisher.w.root,"remote.txt",b"cloud filter test");publisher.sync_once(true).unwrap();
    assert_eq!(get(&s.w.root,"remote.txt"),b"cloud filter test");
    assert!(s.db.lock().unwrap().pending().unwrap().is_none());
    s.refresh(true).unwrap();
    c.sync_once(true).unwrap();
    assert!(cloudsync::cloud::is_placeholder(&path.join("remote.txt")));
    assert_eq!(get(&path,"remote.txt"),b"cloud filter test");
    put(&publisher.w.root,"remote.txt",b"new remote content");publisher.sync_once(true).unwrap();
    assert_eq!(get(&s.w.root,"remote.txt"),b"new remote content");
    assert!(s.db.lock().unwrap().pending().unwrap().is_none());
    drop(publisher);s.refresh(true).unwrap();
    c.sync_once(true).unwrap();assert_eq!(get(&path,"remote.txt"),b"new remote content");
    put(&path,"remote.txt",b"local content");c.sync_once(true).unwrap();assert_eq!(get(&s.w.root,"remote.txt"),b"local content");
    fs::remove_file(s.w.root.join("remote.txt")).unwrap();s.refresh(true).unwrap();c.sync_once(true).unwrap();assert!(!path.join("remote.txt").exists());
    drop(c);cloudsync::cloud::detach(&path,None,None).unwrap();
    assert_native_fixture_detached(&path);
    assert!(!diagnostic_failed.load(std::sync::atomic::Ordering::SeqCst),"owned commit diagnostic bound failed");
    cleanup_verified_fixture(t,s,stop);
}

#[test]
fn pause_requests_and_activity_history(){
    let t=tempfile::tempdir().unwrap();let p=t.path().join("pause.request");
    assert!(!cloudsync::client::pause_active(&p).unwrap());fs::write(&p,"0").unwrap();assert!(cloudsync::client::pause_active(&p).unwrap());
    fs::write(&p,"1").unwrap();assert!(!cloudsync::client::pause_active(&p).unwrap());
    // Expiry is read-only. Only explicit resume may remove a renewed pause.
    assert_eq!(fs::read_to_string(&p).unwrap(),"1");
    fs::write(&p,"0").unwrap();
    assert!(cloudsync::client::pause_active(&p).unwrap());
    fs::remove_file(&p).unwrap();
    assert!(!cloudsync::client::pause_active(&p).unwrap());
    let(t,s,url,stop)=fixture();let mut c=client(t.path(),"history",&url);
    put(&s.w.root,"recent.txt",b"recent");s.refresh(true).unwrap();c.sync_once(true).unwrap();
    let rows=c.db.recent_activity().unwrap();assert!(rows.iter().any(|a|a.path=="recent.txt"&&a.action=="downloaded"));
    let count=rows.len();c.sync_once(true).unwrap();assert_eq!(c.db.recent_activity().unwrap().len(),count);
    let h=reqwest::blocking::Client::new();
    let page=h.get(format!("{url}/")).basic_auth("cloudsync",Some(TOKEN)).send().unwrap().error_for_status().unwrap().text().unwrap();
    assert!(page.contains("recent.txt"));assert!(!page.contains(".cloudsync-work"));
    let _=stop.send(());
}

#[cfg(windows)]
#[ignore = "needs CLOUDSYNC_CFAPI_TEST=1"]
#[test]
fn cloud_filter_detach_preserves_files(){
    assert_eq!(std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref(), Ok("1"), "CLOUDSYNC_CFAPI_TEST");
    let(mut t,s,url,stop)=cf_fixture();let root=t.path().join("detach-root");fs::create_dir(&root).unwrap();
    let root=root.canonicalize().unwrap();
    put(&s.w.root,"online.txt",b"online only");put(&s.w.root,"local.txt",b"will be edited");s.refresh(true).unwrap();
    // Retain the owned native fixture even if registration or detach is uncertain.
    t.disable_cleanup(true);
    let state=t.path().join("detach-index");
    // Both the actual registered owner and the CLI subprocess must use the
    // same fresh registry, never the host's desktop workspace/AppData.
    let mut home=tempfile::Builder::new().prefix("detach-owner-").tempdir_in(t.path()).unwrap();
    home.disable_cleanup(true); // retain owner proof along with uncertain CF fixture
    let appdata=home.path().canonicalize().unwrap();
    let profile="native-detach-fixture";
    let registry=cloudsync::workspaces::Registry::owned_fixture_appdata(&home).unwrap();
    let route=cloudsync::processor_family_gate::RegisteredWorkspaceRoute::preflight_native_client_in(
        registry,profile,&root,&state,&url,true,true).unwrap();
    let mut c=Client::open_registered(route,url.clone(),TOKEN.into(),true,cloudsync::pause_hydration::Policy::Allow).unwrap();
    c.sync_once(true).unwrap();
    assert!(cloudsync::cloud::owned_root(&root).unwrap());
    assert!(cloudsync::cloud::is_placeholder(&root.join("online.txt")));
    assert_eq!(get(&root,"local.txt"),b"will be edited");
    put(&root,"local.txt",b"unsynchronized local edit");
    drop(c);
    assert!(url.starts_with("http://127.0.0.1:"));
    let detach_command=||{
        let mut cmd=std::process::Command::new(env!("CARGO_BIN_EXE_cloudsync"));
        cmd.arg("detach").arg("--root").arg(&root).arg("--state").arg(&state)
            .arg("--server").arg(&url).arg("--desktop-profile").arg(profile).arg("--processor-family").arg("cloudsync")
            .env_clear().current_dir(&appdata)
            .env("HOME",&appdata).env("USERPROFILE",&appdata).env("LOCALAPPDATA",&appdata).env("APPDATA",&appdata)
            .env("XDG_CONFIG_HOME",&appdata).env("XDG_CACHE_HOME",&appdata).env("XDG_DATA_HOME",&appdata)
            .env("TMP",&appdata).env("TEMP",&appdata).env("TMPDIR",&appdata)
            .env("NO_PROXY","127.0.0.1").env("CLOUDSYNC_USN_ACCESS","off");
        let system=std::path::PathBuf::from(std::env::var_os("SystemRoot").expect("Windows system root"));
        assert!(system.is_absolute()&&system.is_dir());
        let bin=system.join("System32");assert!(bin.is_dir());
        cmd.env("SystemRoot",&system).env("WINDIR",&system).env("PATH",std::env::join_paths([bin,system]).unwrap());
        cmd
    };
    let offline=detach_command().output().unwrap();
    assert!(!offline.status.success(),"a fresh process must refuse an offline placeholder");
    // A parser or family-admission refusal is not a passing offline fixture.
    let offline_error=String::from_utf8_lossy(&offline.stderr);
    let expected=format!("cannot revert locally: {}",root.join("online.txt").display());
    assert!(offline_error.contains(&expected),"expected online-only local-revert refusal: {offline_error}");
    assert!(cloudsync::cloud::owned_root(&root).unwrap());
    assert!(cloudsync::cloud::is_placeholder(&root.join("online.txt")));
    let online=detach_command().env("CLOUDSYNC_TOKEN",TOKEN).output().unwrap();
    assert!(online.status.success(),"{}",String::from_utf8_lossy(&online.stderr));
    assert!(!cloudsync::cloud::owned_root(&root).unwrap());
    assert!(!cloudsync::cloud::is_placeholder(&root.join("online.txt")));
    assert_eq!(get(&root,"online.txt"),b"online only");
    assert_eq!(get(&root,"local.txt"),b"unsynchronized local edit");
    cloudsync::cloud::detach(&root,None,None).unwrap();
    assert_native_fixture_detached(&root);
    drop(home); // retained registry is removed only by verified outer cleanup
    cleanup_verified_fixture(t,s,stop);
}

#[test]
fn webdav_internal_directory_and_native_locking(){
    let(t,s,url,stop)=fixture();let h=reqwest::blocking::Client::new();
    let dav=|method:&str,p:&str|h.request(reqwest::Method::from_bytes(method.as_bytes()).unwrap(),format!("{url}/dav/{p}")).basic_auth("cloudsync",Some(TOKEN));
    fs::write(s.w.work.join("private-stage"),b"private").unwrap();
    put(&s.w.root,"visible.txt",b"old");s.refresh(true).unwrap();
    let listing=dav("PROPFIND","").header("Depth","1").send().unwrap();
    assert_eq!(listing.status().as_u16(),207);
    let listing=listing.text().unwrap();assert!(listing.contains("visible.txt"));assert!(!listing.contains(".cloudsync-work"));
    assert!(!dav("GET","%2ecloudsync-work/private-stage").send().unwrap().status().is_success());
    assert!(!dav("DELETE","").send().unwrap().status().is_success());
    assert!(!dav("COPY","").header("Destination",format!("{url}/dav/copied")).send().unwrap().status().is_success());
    assert_eq!(get(&s.w.root,"visible.txt"),b"old");
    let mut c=client(t.path(),"locked",&url);c.sync_once(true).unwrap();
    let lock=dav("LOCK","visible.txt").header("Depth","0").header("Timeout","Second-600").header("Content-Type","application/xml")
        .body(r#"<?xml version="1.0"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner>test</D:owner></D:lockinfo>"#)
        .send().unwrap();
    assert!(lock.status().is_success(),"{}",lock.status());
    let token=lock.headers()["lock-token"].to_str().unwrap().to_string();
    put(&c.w.root,"visible.txt",b"changed");
    assert!(c.sync_once(true).is_err());
    assert_eq!(get(&s.w.root,"visible.txt"),b"old");
    assert!(dav("UNLOCK","visible.txt").header("Lock-Token",token).send().unwrap().status().is_success());
    c.sync_once(true).unwrap();assert_eq!(get(&s.w.root,"visible.txt"),b"changed");
    let _=stop.send(());
}

#[test]
fn concurrent_directory_removal_preserves_changed_children(){
    let(t,s,url,stop)=fixture();let mut c=client(t.path(),"tree",&url);
    put(&s.w.root,"folder/unchanged",b"old");put(&s.w.root,"folder/edited",b"common");
    s.refresh(true).unwrap();c.sync_once(true).unwrap();
    put(&c.w.root,"folder/edited",b"local edit");put(&c.w.root,"folder/sub/new",b"new child");
    fs::remove_dir_all(s.w.root.join("folder")).unwrap();
    s.refresh(true).unwrap();c.sync_once(true).unwrap();c.sync_once(true).unwrap();
    assert!(!c.w.root.join("folder").exists());assert!(!s.w.root.join("folder").exists());
    let conflict=fs::read_dir(&s.w.root).unwrap().filter_map(Result::ok).find(|e|e.file_name().to_string_lossy().starts_with("CloudSync-conflict-")).unwrap().file_name();
    assert_eq!(fs::read(s.w.root.join(&conflict).join("folder/edited")).unwrap(),b"local edit");
    assert_eq!(fs::read(c.w.root.join(&conflict).join("folder/sub/new")).unwrap(),b"new child");
    let _=stop.send(());
}
#[test]
fn type_replacement_and_remote_child_conflict(){
    let(t,s,url,stop)=fixture();let mut c=client(t.path(),"types",&url);
    put(&s.w.root,"item",b"file");s.refresh(true).unwrap();c.sync_once(true).unwrap();
    fs::remove_file(c.w.root.join("item")).unwrap();put(&c.w.root,"item/child",b"child");
    c.sync_once(true).unwrap();assert_eq!(get(&s.w.root,"item/child"),b"child");
    c.sync_once(true).unwrap();
    fs::remove_dir_all(s.w.root.join("item")).unwrap();put(&s.w.root,"item",b"replacement");
    s.refresh(true).unwrap();c.sync_once(true).unwrap();assert_eq!(get(&c.w.root,"item"),b"replacement");
    put(&s.w.root,"tree/old",b"base");s.refresh(true).unwrap();c.sync_once(true).unwrap();
    fs::remove_dir_all(c.w.root.join("tree")).unwrap();put(&c.w.root,"tree",b"local replacement");
    put(&s.w.root,"tree/new",b"remote new child");s.refresh(true).unwrap();
    c.sync_once(true).unwrap();c.sync_once(true).unwrap();
    assert_eq!(get(&c.w.root,"tree/new"),b"remote new child");
    let found=fs::read_dir(&s.w.root).unwrap().filter_map(Result::ok).any(|d|d.file_name().to_string_lossy().starts_with("CloudSync-conflict-")&&fs::read(d.path().join("tree")).is_ok_and(|x|x==b"local replacement"));
    assert!(found);
    let _=stop.send(());
}

#[cfg(target_os="linux")]
mod case_only_rename{
    use super::*;
    use cloudsync::{client::SyncFailures,clientdb};

    fn settle(c:&mut Client){
        let mut errors=Vec::new();
        for _ in 0..4{
            match c.sync_once(true){
                // Retry only per-path failures, never a failed journal replay.
                Err(e)=>{assert!(e.is::<SyncFailures>(),"{e:#}");errors.push(e);}
                Ok(()) if !clientdb::has_pending(&c.db).unwrap()=>return,
                Ok(())=>{},
            }
        }
        panic!("case rename did not settle: {errors:?} {:?}",c.db.client_state().unwrap());
    }
    fn check_idle(c:&mut Client,s:&Server){
        let snapshot=s.db.lock().unwrap().snapshot().unwrap();
        let state=c.db.client_state().unwrap();
        assert_eq!(state.seq,snapshot.seq);assert_eq!(state.remote,snapshot.entries);
        assert_eq!(state.base,snapshot.entries);assert!(state.observed.keys().eq(snapshot.entries.keys()));
        assert!(c.db.pending().unwrap().is_none());
        assert_eq!(c.db.db.query_row("SELECT COUNT(*) FROM client_operations",[],|r|r.get::<_,i64>(0)).unwrap(),0);
        let count=c.db.recent_activity().unwrap().len();
        c.sync_once(true).unwrap();
        assert!(!clientdb::has_pending(&c.db).unwrap());
        assert_eq!(c.db.recent_activity().unwrap().len(),count);
        assert_eq!(s.db.lock().unwrap().seq().unwrap(),snapshot.seq);
    }
    fn exercise(from:&str,to:&str,files:&[(&str,&[u8])]){
        let(t,s,url,stop)=fixture();let mut a=client(t.path(),"a",&url);let mut b=client(t.path(),"b",&url);
        for &(suffix,bytes) in files{put(&s.w.root,&format!("{from}{suffix}"),bytes);}
        s.refresh(true).unwrap();a.sync_once(true).unwrap();b.sync_once(true).unwrap();
        for &(suffix,bytes) in files{
            let path=format!("{from}{suffix}");
            assert_eq!(get(&a.w.root,&path),bytes);assert_eq!(get(&b.w.root,&path),bytes);
        }
        let before=s.db.lock().unwrap().snapshot().unwrap();
        fs::rename(a.w.root.join(from),a.w.root.join(to)).unwrap();
        settle(&mut a);
        let indexed=s.db.lock().unwrap().local_entries().unwrap();
        let page=s.db.lock().unwrap().page(&before.epoch,before.seq).unwrap();
        assert!(!page.reset);assert_eq!(indexed.len(),before.entries.len());
        for (old,entry) in &before.entries{
            let new=old.replacen(from,to,1);
            assert!(indexed[&new].same(entry),"{new}");
            // The peer must be able to replay every prefix of the journal.
            let removed=page.changes.iter().find(|ch|ch.path==*old&&!ch.entry.exists()).unwrap();
            let created=page.changes.iter().find(|ch|ch.path==new&&ch.entry.exists()).unwrap();
            assert!(removed.seq<created.seq,"{old} -> {new}");
        }
        let check=|w:&Workspace|{
            let disk=w.scan(&Entries::new(),true).unwrap();
            assert!(disk.keys().eq(indexed.keys()),"{disk:?}");
            for &(suffix,bytes) in files{assert_eq!(get(&w.root,&format!("{to}{suffix}")),bytes);}
        };
        check(&s.w);check(&a.w);check_idle(&mut a,&s);
        settle(&mut b);check(&b.w);check_idle(&mut b,&s);
        put(&b.w.root,"from-b",b"peer");b.sync_once(true).unwrap();a.sync_once(true).unwrap();
        assert_eq!(get(&a.w.root,"from-b"),b"peer");
        put(&a.w.root,"from-a",b"reply");a.sync_once(true).unwrap();b.sync_once(true).unwrap();
        assert_eq!(get(&b.w.root,"from-a"),b"reply");
        let _=stop.send(());
    }
    #[test]
    fn file(){exercise("foo.txt","Foo.txt",&[("",b"original")]);}
    #[test]
    fn directory(){exercise("Docs","docs",&[("/one.txt",b"one"),("/two.txt",b"two")]);}
}

#[test]
fn directory_move_retains_file_id_on_server_and_peer(){
    let(t,s,url,stop)=fixture();let mut a=client(t.path(),"move-a",&url);let mut b=client(t.path(),"move-b",&url);
    put(&a.w.root,"before/sub/file",b"original file");
    a.sync_once(true).unwrap();b.sync_once(true).unwrap();a.sync_once(true).unwrap();
    let server_before=s.w.inspect("before/sub/file",None,true).unwrap();
    let peer_before=b.w.inspect("before/sub/file",None,true).unwrap();
    let object=s.db.lock().unwrap().entry("before/sub/file").unwrap().object_id;
    fs::rename(a.w.root.join("before"),a.w.root.join("after")).unwrap();
    a.sync_once(true).unwrap();b.sync_once(true).unwrap();
    assert!(!s.w.root.join("before").exists());assert!(!b.w.root.join("before").exists());
    assert_eq!(get(&s.w.root,"after/sub/file"),b"original file");
    assert_eq!(get(&b.w.root,"after/sub/file"),b"original file");
    assert_eq!(s.w.inspect("after/sub/file",None,true).unwrap().file_key,server_before.file_key);
    assert_eq!(b.w.inspect("after/sub/file",None,true).unwrap().file_key,peer_before.file_key);
    assert_eq!(s.db.lock().unwrap().entry("after/sub/file").unwrap().object_id,object);
    let _=stop.send(());
}

#[test]
fn stable_object_locator_survives_move_and_path_reuse(){
    let(t,s,url,stop)=fixture();let mut c=client(t.path(),"stable",&url);
    put(&s.w.root,"old",b"original");s.refresh(true).unwrap();c.sync_once(true).unwrap();
    let e=s.db.lock().unwrap().entry("old").unwrap();
    fs::rename(s.w.root.join("old"),s.w.root.join("new")).unwrap();s.refresh(true).unwrap();
    put(&s.w.root,"old",b"replacement");s.refresh(true).unwrap();
    let h=reqwest::blocking::Client::new();
    let m:Manifest=h.get(format!("{url}/v1/manifest")).bearer_auth(TOKEN).query(&[("path","old"),("hash",e.hash.as_str()),("object_id",e.object_id.as_str())]).send().unwrap().error_for_status().unwrap().json().unwrap();
    let ch=&m.chunks[0];
    let body=h.get(format!("{url}/v1/chunk")).bearer_auth(TOKEN).query(&[("path","old".to_string()),("hash",e.hash.clone()),("object_id",e.object_id.clone()),("offset",ch.offset.to_string()),("len",ch.len.to_string()),("chunk_hash",ch.hash.clone())]).send().unwrap().error_for_status().unwrap().bytes().unwrap();
    assert_eq!(&body[..],b"original");
    assert!(!h.get(format!("{url}/v1/manifest")).bearer_auth(TOKEN).query(&[("path","old"),("hash",e.hash.as_str()),("object_id","ffffffffffffffffffffffffffffffff")]).send().unwrap().status().is_success());
    let _=stop.send(());
}
#[cfg(windows)]
#[ignore = "needs CLOUDSYNC_CFAPI_TEST=1"]
#[test]
fn cloud_filter_moves_preserve_identity_and_hydrated_ranges(){
    assert_eq!(std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref(), Ok("1"), "CLOUDSYNC_CFAPI_TEST");
    let(mut t,s,url,stop)=cf_fixture();let root=t.path().join("cloud-moves");fs::create_dir(&root).unwrap();
    let root=root.canonicalize().unwrap();
    let payload=vec![0x41;2*MAX_CHUNK];
    put(&s.w.root,"old/online.bin",&payload);put(&s.w.root,"old/cached.bin",&payload);
    s.refresh(true).unwrap();
    // Retain the owned native fixture even if registration or detach is uncertain.
    t.disable_cleanup(true);
    let mut c=Client::open(&root,&t.path().join("cloud-moves-index"),url.clone(),TOKEN.into(),true).unwrap();
    c.sync_once(true).unwrap();
    let online=root.join("old/online.bin");let cached=root.join("old/cached.bin");
    assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&online).unwrap(),Some(0));
    // A normal read may complete from the system cache before data reaches
    // the placeholder on disk. Explicitly pin and hydrate the test file.
    cloudsync::cloud::keep_local(&cached).unwrap();
    assert_eq!(cloudsync::cloud::placeholder_is_pinned(&cached).unwrap(),Some(true));
    assert_eq!(fs::read(&cached).unwrap(),payload);
    let deadline=std::time::Instant::now()+std::time::Duration::from_secs(10);
    let cache_bytes=loop{
        let bytes=cloudsync::cloud::placeholder_on_disk_bytes(&cached).unwrap().unwrap();
        if bytes>=payload.len() as u64{break bytes;}
        assert!(std::time::Instant::now()<deadline,"pinned file is not fully hydrated: {bytes}");
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    let local_id=cloudsync::cloud::file_id(&online).unwrap();let cached_id=cloudsync::cloud::file_id(&cached).unwrap();
    let server_id=s.w.inspect("old/online.bin",None,true).unwrap().file_key;
    let object_id=s.db.lock().unwrap().entry("old/online.bin").unwrap().object_id;
    fs::rename(root.join("old"),root.join("client-moved")).unwrap();
    c.sync_once(true).unwrap();
    let online=root.join("client-moved/online.bin");
    assert_eq!(cloudsync::cloud::file_id(&online).unwrap(),local_id);
    assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&online).unwrap(),Some(0));
    let cached=root.join("client-moved/cached.bin");
    assert_eq!(cloudsync::cloud::file_id(&cached).unwrap(),cached_id);
    assert_eq!(cloudsync::cloud::placeholder_is_pinned(&cached).unwrap(),Some(true));
    assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&cached).unwrap(),Some(cache_bytes));
    assert_eq!(s.w.inspect("client-moved/online.bin",None,true).unwrap().file_key,server_id);
    assert_eq!(s.db.lock().unwrap().entry("client-moved/online.bin").unwrap().object_id,object_id);
    fs::rename(s.w.root.join("client-moved"),s.w.root.join("remote-moved")).unwrap();s.refresh(true).unwrap();
    c.sync_once(true).unwrap();
    let online=root.join("remote-moved/online.bin");let cached=root.join("remote-moved/cached.bin");
    assert_eq!(cloudsync::cloud::file_id(&online).unwrap(),local_id);
    assert_eq!(cloudsync::cloud::file_id(&cached).unwrap(),cached_id);
    assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&online).unwrap(),Some(0));
    assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&cached).unwrap(),Some(cache_bytes));
    assert_eq!(cloudsync::cloud::placeholder_is_pinned(&cached).unwrap(),Some(true));
    // Hydration can resolve a stable object while the old path in the
    // placeholder is still present and a subsequent remote move is pending.
    fs::rename(s.w.root.join("remote-moved"),s.w.root.join("later")).unwrap();s.refresh(true).unwrap();
    assert_eq!(fs::read(&online).unwrap(),payload);
    drop(c);cloudsync::cloud::detach(&root,Some(url),Some(TOKEN.into())).unwrap();
    assert_native_fixture_detached(&root);
    cleanup_verified_fixture(t,s,stop);
}

#[cfg(windows)]
#[ignore = "needs CLOUDSYNC_CFAPI_TEST=1"]
#[test]
fn cloud_filter_rejects_marking_unverified_content(){
    assert_eq!(std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref(), Ok("1"), "CLOUDSYNC_CFAPI_TEST");
    let(mut t,s,url,stop)=cf_fixture();let root=t.path().join("mark-content");fs::create_dir(&root).unwrap();
    let root=root.canonicalize().unwrap();
    // Retain the owned native fixture even if registration or detach is uncertain.
    t.disable_cleanup(true);
    let p=cloudsync::cloud::Provider::start(&root,url,TOKEN.into()).unwrap();
    fs::write(root.join("local"),b"wrong").unwrap();
    let expected=manifest(&b"right"[..]).unwrap().entry();
    assert!(p.mark(&root,"local",&expected).is_err());
    assert!(!cloudsync::cloud::is_placeholder(&root.join("local")));
    drop(p);cloudsync::cloud::detach(&root,None,None).unwrap();
    assert_native_fixture_detached(&root);
    cleanup_verified_fixture(t,s,stop);
}

#[test]
fn exclusions_preserve_both_sides_and_resume_after_restart(){
    let(t,s,url,stop)=fixture();let mut c=client(t.path(),"excluded",&url);
    put(&s.w.root,"shared/private/file.txt",b"common");
    put(&s.w.root,"shared/public.txt",b"old");
    s.refresh(true).unwrap();c.sync_once(true).unwrap();
    let state=c.w.state.clone();let root=c.w.root.clone();
    fs::write(state.join("exclusions.txt"),"shared/private\nremote-only.txt\n").unwrap();
    put(&root,"shared/private/file.txt",b"local change");
    put(&root,"shared/private/local-only.txt",b"private");
    put(&s.w.root,"shared/private/file.txt",b"remote change");
    put(&s.w.root,"remote-only.txt",b"remote only");
    put(&s.w.root,"shared/public.txt",b"new");
    s.refresh(true).unwrap();c.sync_once(true).unwrap();
    assert_eq!(get(&root,"shared/private/file.txt"),b"local change");
    assert_eq!(get(&s.w.root,"shared/private/file.txt"),b"remote change");
    assert!(!s.w.root.join("shared/private/local-only.txt").exists());
    assert!(!root.join("remote-only.txt").exists());
    assert_eq!(get(&root,"shared/public.txt"),b"new");
    drop(c);
    let mut c=Client::open(&root,&state,url,TOKEN.into(),false).unwrap();
    c.sync_once(true).unwrap();
    assert_eq!(get(&root,"shared/private/file.txt"),b"local change");
    fs::remove_file(state.join("exclusions.txt")).unwrap();
    c.sync_once(true).unwrap();
    assert_eq!(get(&root,"shared/private/file.txt"),b"remote change");
    assert_eq!(get(&s.w.root,"shared/private/local-only.txt"),b"private");
    assert_eq!(get(&root,"remote-only.txt"),b"remote only");
    assert!(fs::read_dir(s.w.root.join("shared/private")).unwrap().any(|e|
        fs::read(e.unwrap().path()).unwrap()==b"local change"));
    let _=stop.send(());
}

#[test]
fn excluded_descendant_blocks_parent_deletion(){
    let(t,s,url,stop)=fixture();let mut c=client(t.path(),"protected",&url);
    put(&s.w.root,"folder/keep.txt",b"remote copy");
    put(&s.w.root,"folder/other.txt",b"other");
    s.refresh(true).unwrap();c.sync_once(true).unwrap();
    fs::write(c.w.state.join("exclusions.txt"),"folder/keep.txt\n").unwrap();
    c.sync_once(true).unwrap();
    fs::remove_dir_all(c.w.root.join("folder")).unwrap();
    assert!(c.sync_once(true).is_err());
    assert_eq!(get(&s.w.root,"folder/keep.txt"),b"remote copy");
    assert_eq!(get(&s.w.root,"folder/other.txt"),b"other");
    let _=stop.send(());
}

#[cfg(windows)]
#[ignore = "needs CLOUDSYNC_CFAPI_TEST=1"]
#[test]
fn cloud_filter_exclusion_preserves_local_data_and_can_resume(){
    assert_eq!(std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref(), Ok("1"), "CLOUDSYNC_CFAPI_TEST");
    let diagnostic_failed=std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let(mut t,s,url,stop)=cf_fixture_with_commit_409_observer(Some(diagnostic_failed.clone()));let root=t.path().join("cloud-excluded");let state=t.path().join("cloud-excluded-index");
    fs::create_dir(&root).unwrap();let root=root.canonicalize().unwrap();
    // Retain the owned native fixture even if seed, registration or detach is uncertain.
    t.disable_cleanup(true);
    // As in the hydration fixture, use a real non-CF client so the old
    // remote files are product-created before the exclusion test replaces them.
    let mut publisher=client(t.path(),"cloud-excluded-ordinary-publisher",&url);
    put(&publisher.w.root,"online.bin",&vec![42;MAX_CHUNK]);put(&publisher.w.root,"unchanged.bin",b"same");
    publisher.sync_once(true).unwrap();
    assert_eq!(get(&s.w.root,"online.bin"),vec![42;MAX_CHUNK]);assert_eq!(get(&s.w.root,"unchanged.bin"),b"same");
    assert!(s.db.lock().unwrap().pending().unwrap().is_none());
    drop(publisher);s.refresh(true).unwrap();
    let mut c=Client::open(&root,&state,url.clone(),TOKEN.into(),true).unwrap();
    c.sync_once(true).unwrap();
    put(&root,"private.bin",b"local only");
    fs::write(state.join("exclusions.txt"),"private.bin\nonline.bin\nunchanged.bin\n").unwrap();
    c.sync_once(true).unwrap();
    assert_eq!(cloudsync::cloud::placeholder_is_excluded(&root.join("private.bin")).unwrap(),Some(true));
    assert_eq!(cloudsync::cloud::placeholder_is_excluded(&root.join("online.bin")).unwrap(),Some(true));
    assert_eq!(get(&root,"online.bin"),vec![42;MAX_CHUNK]);
    assert!(!s.w.root.join("private.bin").exists());
    put(&root,"online.bin",b"local edit while excluded");
    c.sync_once(true).unwrap();
    assert_eq!(get(&s.w.root,"online.bin"),vec![42;MAX_CHUNK]);
    fs::remove_file(state.join("exclusions.txt")).unwrap();
    c.sync_once(true).unwrap();
    assert_eq!(get(&s.w.root,"private.bin"),b"local only");
    assert_eq!(get(&s.w.root,"online.bin"),b"local edit while excluded");
    assert_eq!(cloudsync::cloud::placeholder_is_excluded(&root.join("private.bin")).unwrap(),Some(false));
    assert_eq!(cloudsync::cloud::placeholder_is_excluded(&root.join("unchanged.bin")).unwrap(),Some(false));
    assert_eq!(get(&root,"unchanged.bin"),b"same");
    drop(c);cloudsync::cloud::detach(&root,Some(url),Some(TOKEN.into())).unwrap();
    assert_native_fixture_detached(&root);
    assert!(!diagnostic_failed.load(std::sync::atomic::Ordering::SeqCst),"owned commit diagnostic bound failed");
    cleanup_verified_fixture(t,s,stop);
}
#[cfg(windows)]
#[ignore = "needs CLOUDSYNC_CFAPI_TEST=1"]
#[test]
fn cloud_filter_honors_shell_pin_attributes(){
    assert_eq!(std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref(), Ok("1"), "CLOUDSYNC_CFAPI_TEST");
    let(mut t,s,url,stop)=cf_fixture();let root=t.path().join("cloud-policy");fs::create_dir(&root).unwrap();let root=root.canonicalize().unwrap();
    let payload=vec![7;2*MAX_CHUNK];put(&s.w.root,"file.bin",&payload);s.refresh(true).unwrap();
    // Retain the owned native fixture even if registration or detach is uncertain.
    t.disable_cleanup(true);
    let mut c=Client::open(&root,&t.path().join("policy-index"),url.clone(),TOKEN.into(),true).unwrap();c.sync_once(true).unwrap();
    let p=root.join("file.bin");
    let attrib=|a:&str,b:&str|{assert!(std::process::Command::new("attrib.exe").args([a,b]).arg(&p).status().unwrap().success());};
    attrib("+P","-U");c.sync_once(true).unwrap();
    assert_eq!(cloudsync::cloud::placeholder_is_pinned(&p).unwrap(),Some(true));
    assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&p).unwrap(),Some(payload.len() as u64));
    attrib("-P","+U");c.sync_once(true).unwrap();
    assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&p).unwrap(),Some(0));
    assert_eq!(get(&root,"file.bin"),payload);
    drop(c);cloudsync::cloud::detach(&root,Some(url),Some(TOKEN.into())).unwrap();
    assert_native_fixture_detached(&root);
    cleanup_verified_fixture(t,s,stop);
}

#[cfg(windows)]
#[ignore = "needs CLOUDSYNC_EXPLORER_TEST=1"]
#[test]
fn cloud_filter_shell_registration_lifecycle(){
    assert_eq!(std::env::var("CLOUDSYNC_EXPLORER_TEST").as_deref(), Ok("1"), "CLOUDSYNC_EXPLORER_TEST");
    let(mut t,s,url,stop)=cf_fixture();let root=t.path().join("explorer-root");fs::create_dir(&root).unwrap();let root=root.canonicalize().unwrap();
    // Retain the owned native fixture even if registration or detach is uncertain.
    t.disable_cleanup(true);
    let c=Client::open(&root,&t.path().join("explorer-index"),url,TOKEN.into(),true).unwrap();
    assert!(cloudsync::cloud::explorer_registered(&root).unwrap(),"Explorer sync root was not registered");
    drop(c);
    assert!(cloudsync::cloud::explorer_registered(&root).unwrap(),"Explorer sync root must persist while disconnected");
    // The work folder carries an exclusion badge, which makes it a cloud item.
    cloudsync::cloud::revert_tree(&root,false).unwrap();
    cloudsync::cloud::ensure_plain_tree(&root).unwrap();
    cloudsync::cloud::unregister(&root).unwrap();
    assert_native_fixture_detached(&root);
    assert!(!cloudsync::cloud::explorer_registered(&root).unwrap(),"Explorer sync root must be removed");
    cleanup_verified_fixture(t,s,stop);
}

#[test]
fn server_incremental_observation_preserves_unaffected_paths_and_move_identity(){
    let(t,s,_url,stop)=fixture();
    put(&s.w.root,"old/a.txt",b"original");
    put(&s.w.root,"unrelated.txt",b"indexed");
    s.refresh(true).unwrap();
    let before=s.db.lock().unwrap().entry("old/a.txt").unwrap();
    std::fs::rename(s.w.root.join("old"),s.w.root.join("new")).unwrap();
    put(&s.w.root,"new/a.txt",b"edited");
    put(&s.w.root,"unrelated.txt",b"not in this notification batch");
    {
        let mut db=s.db.lock().unwrap();
        assert!(db.observe_paths(&s.w,std::collections::BTreeMap::from([("old".into(),true),("new".into(),true),("new/a.txt".into(),false)])).unwrap());
        assert!(!db.entry("old/a.txt").unwrap().exists());
        assert_eq!(db.entry("new/a.txt").unwrap().object_id,before.object_id);
        assert_eq!(db.entry("new/a.txt").unwrap().hash,digest(b"edited"));
        assert_eq!(db.entry("unrelated.txt").unwrap().hash,digest(b"indexed"));
        assert!(!db.observe_paths(&s.w,std::collections::BTreeMap::new()).unwrap());
        assert!(db.observe_paths(&s.w,std::collections::BTreeMap::from([("unrelated.txt".into(),false)])).unwrap());
        assert_eq!(db.entry("unrelated.txt").unwrap().hash,digest(b"not in this notification batch"));
    }
    drop(t);let _=stop.send(());
}

#[cfg(windows)]
#[test]
fn ntfs_usn_server_and_client_recover_after_restart(){
    let diagnostic_failed=std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let(t,s,url,stop)=fixture_in(tempfile::tempdir().unwrap(),Some(diagnostic_failed.clone()));
    let sr=s.w.root.clone();
    // A raw file created by an elevated runner can have Administrators
    // ownership, which the ordinary tombstone history copy must reject.
    // Publish through the real server before exercising the offline rename.
    let mut publisher=client(t.path(),"usn-publisher",&url);
    put(&publisher.w.root,"before/file.txt",b"before");
    publisher.sync_once(true).unwrap();
    drop(publisher);
    assert_eq!(get(&sr,"before/file.txt"),b"before");
    assert!(s.db.lock().unwrap().pending().unwrap().is_none());
    s.refresh(true).unwrap();
    let mut c=client(t.path(),"usn-client",&url);c.sync_once(true).unwrap();
    let active=|db:&cloudsync::index::Index| db.db.query_row("SELECT EXISTS(SELECT 1 FROM meta WHERE key='ntfs_usn_cursor')",[],|r|r.get::<_,bool>(0)).unwrap();
    let both=active(&s.db.lock().unwrap())&&active(&c.db);
    if !both{
        assert_ne!(std::env::var("CLOUDSYNC_REQUIRE_USN_TEST").as_deref(),Ok("1"),"USN acceleration must be active on this runner");
        let _=stop.send(());return;
    }
    let local=c.w.root.clone();let state=c.w.state.clone();
    drop(c);
    std::fs::rename(local.join("before"),local.join("after")).unwrap();
    put(&local,"after/file.txt",b"local offline edit");
    let mut c=Client::open(&local,&state,url,TOKEN.into(),false).unwrap();
    let (mode,_)=cloudsync::journal::plan_client(&c.w,&c.db,cloudsync::observer::Scan::Full(true),true).unwrap();
    assert!(matches!(mode,cloudsync::observer::Scan::Paths(_)),"client journal replay: {mode:?}");
    c.sync_paths(std::collections::BTreeMap::new()).unwrap();
    assert_eq!(get(&sr,"after/file.txt"),b"local offline edit");
    put(&sr,"external.txt",b"server edit");
    {
        let db=s.db.lock().unwrap();
        let (mode,_)=cloudsync::journal::plan_server(&s.w,&db,cloudsync::observer::Scan::Unchanged,true).unwrap();
        assert!(matches!(mode,cloudsync::observer::Scan::Paths(_)),"server journal replay: {mode:?}");
    }
    s.refresh_paths(std::collections::BTreeMap::new()).unwrap();
    c.sync_once(true).unwrap();
    assert_eq!(get(&local,"external.txt"),b"server edit");
    assert!(active(&c.db));
    assert_eq!(fs::symlink_metadata(sr.join("before")).unwrap_err().kind(),std::io::ErrorKind::NotFound);
    assert!(s.db.lock().unwrap().pending().unwrap().is_none());
    assert!(!diagnostic_failed.load(std::sync::atomic::Ordering::SeqCst));
    let _=stop.send(());
}

#[cfg(windows)]
#[test]
fn ntfs_usn_server_reopens_with_retained_identity_and_invalid_cursor_fallback(){
    use cloudsync::{journal,observer::Scan};
    let t=tempfile::tempdir().unwrap();
    let root=t.path().join("server-restart");let state=t.path().join("server-state");
    fs::create_dir(&root).unwrap();
    put(&root,"before/a",b"old");put(&root,"untouched",b"same");
    let s=Server::open(&root,&state,TOKEN.into()).unwrap();
    let original=s.db.lock().unwrap().entry("before/a").unwrap();
    let seq=s.db.lock().unwrap().seq().unwrap();
    let has_cursor=s.db.lock().unwrap().db.query_row("SELECT EXISTS(SELECT 1 FROM meta WHERE key='ntfs_usn_cursor')",[],|r|r.get::<_,bool>(0)).unwrap();
    if !has_cursor{
        assert_ne!(std::env::var("CLOUDSYNC_REQUIRE_USN_TEST").as_deref(),Ok("1"),"USN journal must be active");
        return;
    }
    drop(s);
    fs::rename(root.join("before"),root.join("after")).unwrap();
    put(&root,"after/a",b"changed");
    {
        let w=Workspace::open(&root,&state).unwrap();
        let db=cloudsync::index::Index::open(&w.state.join("index.db"),&w.root).unwrap();
        let (mode,_)=journal::plan_server(&w,&db,Scan::Full(true),true).unwrap();
        match mode{
            Scan::Paths(paths)=>{assert!(paths.contains_key("before"));assert!(paths.contains_key("after"));assert!(!paths.contains_key("untouched"));}
            other=>panic!("expected bounded replay on restart, got {other:?}"),
        }
    }
    let s=Server::open(&root,&state,TOKEN.into()).unwrap();
    {
        let db=s.db.lock().unwrap();
        assert_eq!(db.entry("after/a").unwrap().object_id,original.object_id);
        assert_eq!(db.entry("after/a").unwrap().hash,digest(b"changed"));
        assert!(!db.entry("before/a").unwrap().exists());
        assert!(db.seq().unwrap()>seq);
        let raw:String=db.db.query_row("SELECT value FROM meta WHERE key='ntfs_usn_cursor'",[],|r|r.get(0)).unwrap();
        let mut cursor:serde_json::Value=serde_json::from_str(&raw).unwrap();
        cursor["journal"]=serde_json::json!(cursor["journal"].as_u64().unwrap()^1);
        db.db.execute("UPDATE meta SET value=?1 WHERE key='ntfs_usn_cursor'",[cursor.to_string()]).unwrap();
        let (mode,_)=journal::plan_server(&s.w,&db,Scan::Unchanged,true).unwrap();
        assert!(matches!(mode,Scan::Full(true)));
    }
    s.refresh_paths(std::collections::BTreeMap::new()).unwrap();
    assert_eq!(s.db.lock().unwrap().entry("after/a").unwrap().hash,digest(b"changed"));
}

#[cfg(windows)]
#[test]
fn ordinary_native_f1_csap_v2_unconsumed_pipe_never_blocks_and_emits_frames(){
    use std::io::Read;
    use std::os::windows::io::{FromRawHandle,RawHandle};
    use std::process::Stdio;
    use windows_sys::Win32::{
        Foundation::{CloseHandle,SetHandleInformation,HANDLE,HANDLE_FLAG_INHERIT},
        System::Pipes::CreatePipe,
    };

    let(mut hosted,server,url)=native_progress_fixture();
    let scratch=hosted.scratch.path();
    let home=scratch.join("home");
    let left=scratch.join("left");
    let state=scratch.join("left-state");
    for dir in [&home,&left]{fs::create_dir(dir).unwrap();}
    for idx in 0..36usize{
        let rel=format!("batch/file_{idx:02}.bin");
        let payload=vec![(idx as u8).wrapping_mul(17).wrapping_add(3);4096];
        put(&left,&rel,&payload);
    }

    let mut read_pipe:HANDLE=std::ptr::null_mut();
    let mut write_pipe:HANDLE=std::ptr::null_mut();
    assert!(unsafe{CreatePipe(&mut read_pipe,&mut write_pipe,std::ptr::null(),2048)}!=0,"CreatePipe failed");
    assert!(unsafe{SetHandleInformation(read_pipe,HANDLE_FLAG_INHERIT,0)}!=0);
    assert!(unsafe{SetHandleInformation(write_pipe,HANDLE_FLAG_INHERIT,HANDLE_FLAG_INHERIT)}!=0);

    let gen_hex="00112233445566778899aabbccddeeff";
    let system=std::path::PathBuf::from(std::env::var_os("SystemRoot").expect("Windows system root"));
    let bin=system.join("System32");
    let mut cmd=std::process::Command::new(env!("CARGO_BIN_EXE_cloudsync"));
    cmd.arg("client")
        .arg("--root").arg(&left)
        .arg("--state").arg(&state)
        .arg("--server").arg(&url)
        .args(["--interval","60","--notify","poll","--parallelism","4"])
        .arg("--desktop-advisory-v2-pipe-handle").arg((write_pipe as usize).to_string())
        .arg("--desktop-advisory-v2-generation").arg(gen_hex)
        .env_clear()
        .current_dir(&home)
        .env("HOME",&home).env("USERPROFILE",&home).env("LOCALAPPDATA",&home).env("APPDATA",&home)
        .env("TMP",&home).env("TEMP",&home).env("NO_PROXY","127.0.0.1")
        .env("CLOUDSYNC_TOKEN",TOKEN).env("CLOUDSYNC_DESKTOP_PROFILE","default").env("CLOUDSYNC_USN_ACCESS","off")
        .env("SystemRoot",&system).env("WINDIR",&system)
        .env("PATH",std::env::join_paths([bin,system]).unwrap())
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child=cmd.spawn().expect("spawn paired CSAP V2 client");
    unsafe{CloseHandle(write_pipe);}

    // Deliberately do NOT read read_pipe until child finishes its sync pass & exits: proves zero backpressure deadlock.
    let stdout=child.stdout.take().unwrap();
    let stderr=child.stderr.take().unwrap();
    let stop_state=state.clone();
    let(status,out,err)=std::thread::scope(|scope|{
        let out=scope.spawn(move||{
            use std::io::BufRead;
            let mut lines=Vec::new();
            let mut stopped=false;
            for line in std::io::BufReader::new(stdout).lines().map_while(Result::ok){
                if !stopped&&line=="SYNC OK"{
                    let _=fs::write(stop_state.join("stop.request"),b"1\n");
                    stopped=true;
                }
                lines.push(line);
            }
            lines
        });
        let err=scope.spawn(move||drain_native_progress(stderr));
        let status=child.wait();
        (status,out.join(),err.join())
    });
    let status=status.unwrap();
    let stdout_lines=out.unwrap();
    let(stderr_bytes,err_overflow)=err.unwrap().unwrap();
    assert!(!err_overflow);
    assert!(status.success(),"CSAP V2 client failed: {}",String::from_utf8_lossy(&stderr_bytes));

    let stdout_text=stdout_lines.join("\n");
    assert!(
        stdout_text.lines().any(|line|line=="ADVISORY V2 PASS 00112233445566778899aabbccddeeff 1"),
        "missing ADVISORY V2 PASS control anchor: {stdout_text}"
    );
    assert!(
        !stdout_text.lines().any(|line|line.starts_with("TRANSFER ")),
        "legacy TRANSFER JSON leaked onto stdout when CSAP V2 was active: {stdout_text}"
    );

    let mut pipe_file=unsafe{fs::File::from_raw_handle(read_pipe as RawHandle)};
    let mut wire=Vec::new();
    pipe_file.read_to_end(&mut wire).unwrap();
    assert!(wire.len()>68,"expected Hello + transfer CSAP V2 binary frames on advisory pipe, got {} bytes",wire.len());
    assert_eq!(&wire[0..4],b"CSAP");
    assert_eq!(u16::from_le_bytes([wire[4],wire[5]]),2);
    assert_eq!(
        &wire[12..28],
        &[0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff]
    );
    // First frame is Hello (52-byte header + 6-byte payload = 58 bytes), followed by pass=1 transfer frames.
    let first_payload_len=u32::from_le_bytes(wire[8..12].try_into().unwrap()) as usize;
    let second_offset=52+first_payload_len;
    assert!(wire.len()>=second_offset+52,"expected pass=1 frame after Hello");
    assert_eq!(&wire[second_offset..second_offset+4],b"CSAP");
    assert_eq!(u64::from_le_bytes(wire[second_offset+28..second_offset+36].try_into().unwrap()),1);

    for idx in 0..36usize{
        let rel=format!("batch/file_{idx:02}.bin");
        assert_eq!(get(&server.w.root,&rel).len(),4096);
    }
    assert!(hosted.finish());
}

#[test]
fn ordinary_native_f1_watch_pause_mid_transfer_interrupts_and_reuses_staged_chunks_on_resume(){
    use std::io::BufRead;
    use std::process::Stdio;
    use std::sync::{Arc,atomic::{AtomicBool,AtomicUsize,Ordering}};
    use std::time::{Duration,Instant};

    let scratch=tempfile::tempdir().unwrap();
    let srv_root=scratch.path().join("server");
    let srv_state=scratch.path().join("server-state");
    let cli_root=scratch.path().join("client");
    let cli_state=scratch.path().join("client-state");
    let home=scratch.path().join("home");
    for d in [&srv_root,&cli_root,&cli_state,&home]{fs::create_dir_all(d).unwrap();}
    let home=home.canonicalize().unwrap();
    typed_owner_fixture::prepare_isolated_registry_root(&home).unwrap();
    let profile="native-watch-fixture";
    let registration=typed_owner_fixture::workspace_registration_path(&home,profile);
    assert!(!registration.exists(),"fresh watch fixture profile already exists");

    let server=Server::open(&srv_root,&srv_state,TOKEN.into()).unwrap();
    let hosted_srv=server.clone();
    let put_chunks=Arc::new(AtomicUsize::new(0));
    let get_changes=Arc::new(AtomicUsize::new(0));
    let pace=Arc::new(AtomicBool::new(true));
    let (put_c,chg_c,pace_c)=(put_chunks.clone(),get_changes.clone(),pace.clone());

    let (url_tx,url_rx)=mpsc::channel();
    let (stop_tx,stop_rx)=tokio::sync::oneshot::channel::<()>();
    let srv_thread=std::thread::spawn(move||{
        tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap().block_on(async move{
            let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            url_tx.send(format!("http://{}",listener.local_addr().unwrap())).unwrap();
            let router=hosted_srv.router().layer(axum::middleware::from_fn(move|req:axum::extract::Request,next:axum::middleware::Next|{
                let (put_c,chg_c,pace_c)=(put_c.clone(),chg_c.clone(),pace_c.clone());
                async move{
                    let is_put=req.method()==axum::http::Method::PUT&&req.uri().path()=="/v1/upload/chunk";
                    let is_chg=req.method()==axum::http::Method::GET&&req.uri().path()=="/v1/changes";
                    if is_chg{chg_c.fetch_add(1,Ordering::SeqCst);}
                    let resp=next.run(req).await;
                    if is_put&&resp.status().is_success(){
                        put_c.fetch_add(1,Ordering::SeqCst);
                        if pace_c.load(Ordering::SeqCst){
                            tokio::time::sleep(Duration::from_millis(160)).await;
                        }
                    }
                    resp
                }
            }));
            axum::serve(cloudsync::listener::low_latency(listener),router).with_graceful_shutdown(async{let _=stop_rx.await;}).await.unwrap();
        });
    });
    let url=url_rx.recv().unwrap();

    // Deterministic payload whose exact CDC chunk count & sizes come from `manifest`.
    let mut payload=vec![0u8;4*MAX_CHUNK+257];
    let mut seed=0x9e37_79b9_7f4a_7c15u64;
    for b in &mut payload{
        seed^=seed<<13;seed^=seed>>7;seed^=seed<<17;
        *b=seed as u8;
    }
    let expected_manifest=manifest(&payload[..]).unwrap();
    let expected_chunks=expected_manifest.chunks.len();
    assert!(expected_chunks>=6,"expected multi-chunk CDC manifest, got {expected_chunks}");
    put(&cli_root,"sample.bin",&payload);

    let mut cmd=std::process::Command::new(env!("CARGO_BIN_EXE_cloudsync"));
    cmd.arg("client")
        .arg("--root").arg(&cli_root)
        .arg("--state").arg(&cli_state)
        .arg("--server").arg(&url)
        .args(["--interval","60","--notify","poll","--parallelism","1"])
        .env_clear().current_dir(&home)
        .env("USERPROFILE",&home)
        .env("XDG_CONFIG_HOME",&home).env("XDG_CACHE_HOME",&home).env("XDG_DATA_HOME",&home)
        .env("TMP",&home).env("TEMP",&home).env("TMPDIR",&home).env("NO_PROXY","127.0.0.1")
        .env("CLOUDSYNC_TOKEN",TOKEN).env("CLOUDSYNC_USN_ACCESS","off")
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    typed_owner_fixture::apply_isolated_registry_env(&mut cmd,&home);
    typed_owner_fixture::apply_typed_profile_args(&mut cmd,profile,"cloudsync",true);
    #[cfg(windows)]{
        let system=std::path::PathBuf::from(std::env::var_os("SystemRoot").expect("Windows system root"));
        let bin=system.join("System32");
        cmd.env("SystemRoot",&system).env("WINDIR",&system)
            .env("PATH",std::env::join_paths([bin,system]).unwrap());
    }
    let mut child=cmd.spawn().expect("spawn watch client");
    struct KillOnDrop(Option<std::process::Child>);
    impl Drop for KillOnDrop{
        fn drop(&mut self){
            if let Some(mut c)=self.0.take(){let _=c.kill();let _=c.wait();}
        }
    }
    let stdout=child.stdout.take().unwrap();
    let mut guard=KillOnDrop(Some(child));
    let (line_tx,line_rx)=mpsc::channel();
    let reader=std::thread::spawn(move||{
        for line in std::io::BufReader::new(stdout).lines().map_while(Result::ok){
            if line_tx.send(line).is_err(){break;}
        }
    });

    let wait_two=Instant::now()+Duration::from_secs(15);
    while put_chunks.load(Ordering::SeqCst)<2{
        let status=guard.0.as_mut().unwrap().try_wait().unwrap();
        assert!(status.is_none(),"owned watch CLI exited before first 2 uploaded chunks (exit={:?})",status.and_then(|s|s.code()));
        assert!(Instant::now()<wait_two,"timed out waiting for first 2 uploaded chunks");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(registration.is_file(),"watch uploads require the typed profile registration");
    let pause_file=cli_state.join("pause.request");
    fs::write(&pause_file,b"0\n").unwrap();

    let mut pre_pause_lines=Vec::new();
    let pause_deadline=Instant::now()+Duration::from_secs(15);
    loop{
        let rem=pause_deadline.saturating_duration_since(Instant::now());
        let line=line_rx.recv_timeout(rem).unwrap_or_else(|e|panic!("timed out waiting for SYNC PAUSED ({e}); pre_pause_lines={pre_pause_lines:?}, puts={}",put_chunks.load(Ordering::SeqCst)));
        if line=="SYNC PAUSED"{break;}
        assert_ne!(line,"SYNC OK","interrupted transfer must never emit false SYNC OK");
        assert!(!line.starts_with("SYNC ERROR"),"pause interrupt must never emit SYNC ERROR: {line}");
        pre_pause_lines.push(line);
    }

    let puts_at_pause=put_chunks.load(Ordering::SeqCst);
    assert!(puts_at_pause>=2&&puts_at_pause<expected_chunks,"expected partial chunk upload before pause, got {puts_at_pause}/{expected_chunks} (lines={pre_pause_lines:?})");
    let changes_at_pause=get_changes.load(Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(750));
    assert_eq!(put_chunks.load(Ordering::SeqCst),puts_at_pause,"paused client uploaded chunks while paused");
    assert_eq!(get_changes.load(Ordering::SeqCst),changes_at_pause,"paused client polled /v1/changes while paused");

    // Resume without pacing and verify staged chunks are reused rather than re-uploaded.
    pace.store(false,Ordering::SeqCst);
    fs::remove_file(&pause_file).unwrap();

    let mut saw_resumed=false;
    let mut resume_transfers:Vec<serde_json::Value>=Vec::new();
    let mut post_resume_lines=Vec::new();
    let resume_deadline=Instant::now()+Duration::from_secs(25);
    loop{
        let rem=resume_deadline.saturating_duration_since(Instant::now());
        let line=line_rx.recv_timeout(rem).unwrap_or_else(|e|panic!("timed out waiting for SYNC OK after resume ({e}); saw_resumed={saw_resumed}, post_resume_lines={post_resume_lines:?}, puts={}",put_chunks.load(Ordering::SeqCst)));
        if line=="SYNC RESUMED"{saw_resumed=true;continue;}
        if let Some(rest)=line.strip_prefix("TRANSFER "){
            resume_transfers.push(serde_json::from_str(rest).unwrap());
            continue;
        }
        if line=="SYNC OK"{break;}
        post_resume_lines.push(line);
    }
    assert!(saw_resumed,"expected SYNC RESUMED before SYNC OK");
    let total_puts=put_chunks.load(Ordering::SeqCst);
    assert_eq!(total_puts,expected_chunks,"expected exact CDC chunk count across pause+resume (zero duplicate chunk re-uploads), got {total_puts}/{expected_chunks}");
    let terminal=resume_transfers.last().expect("resume transfer events");
    assert_eq!(terminal["phase"].as_str(),Some("complete"));
    assert_eq!(terminal["completed_bytes"].as_u64(),Some(payload.len() as u64));
    let expected_reused:u64=expected_manifest.chunks[..puts_at_pause].iter().map(|c|c.len as u64).sum();
    assert_eq!(
        terminal["reused_bytes"].as_u64(),
        Some(expected_reused),
        "expected reused_bytes to match exact byte sum of previously staged CDC chunks"
    );
    assert_eq!(get(&server.w.root,"sample.bin"),payload);

    fs::write(cli_state.join("stop.request"),b"1\n").unwrap();
    let mut child=guard.0.take().unwrap();
    let stop_deadline=Instant::now()+Duration::from_secs(10);
    let mut exited_cleanly=false;
    while Instant::now()<stop_deadline{
        if let Some(st)=child.try_wait().unwrap(){
            exited_cleanly=st.success();
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    if !exited_cleanly{let _=child.kill();let _=child.wait();}
    let _=reader.join();
    let _=stop_tx.send(());
    srv_thread.join().unwrap();
    assert!(exited_cleanly,"watch client did not exit cleanly on stop.request");
}

#[cfg(windows)]
#[ignore = "needs CLOUDSYNC_CFAPI_TEST=1, CLOUDSYNC_EXPLORER_TEST=1"]
#[test]
fn ordinary_native_f1_cloud_files_upload_hydration_and_explorer_transfer_progress(){
    use std::sync::{Arc,atomic::{AtomicBool,Ordering}};
    use std::time::{Duration,Instant};

    for name in ["CLOUDSYNC_CFAPI_TEST", "CLOUDSYNC_EXPLORER_TEST"] {
        assert_eq!(std::env::var(name).as_deref(), Ok("1"), "{name}");
    }

    let mut temp=cloudsync::cloud::sync_root_tempdir("f1-cf-explorer-").unwrap();
    temp.disable_cleanup(true);
    let srv_root=temp.path().join("server");
    let srv_state=temp.path().join("server-state");
    let root_a=temp.path().join("client-a");
    let state_a=temp.path().join("state-a");
    let root_b=temp.path().join("client-b");
    let state_b=temp.path().join("state-b");
    for d in [&srv_root,&root_a,&state_a,&root_b,&state_b]{fs::create_dir_all(d).unwrap();}
    let root_a=root_a.canonicalize().unwrap();
    let root_b=root_b.canonicalize().unwrap();

    let server=Server::open(&srv_root,&srv_state,TOKEN.into()).unwrap();
    let hosted_srv=server.clone();
    let pace_put=Arc::new(AtomicBool::new(false));
    let pace_get=Arc::new(AtomicBool::new(false));
    let (pace_put_c,pace_get_c)=(pace_put.clone(),pace_get.clone());

    let (url_tx,url_rx)=mpsc::channel();
    let (stop_tx,stop_rx)=tokio::sync::oneshot::channel::<()>();
    let srv_thread=std::thread::spawn(move||{
        tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap().block_on(async move{
            let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            url_tx.send(format!("http://{}",listener.local_addr().unwrap())).unwrap();
            let router=hosted_srv.router().layer(axum::middleware::from_fn(move|req:axum::extract::Request,next:axum::middleware::Next|{
                let (pace_put_c,pace_get_c)=(pace_put_c.clone(),pace_get_c.clone());
                async move{
                    let is_put=req.method()==axum::http::Method::PUT&&req.uri().path()=="/v1/upload/chunk";
                    let is_get=req.method()==axum::http::Method::GET&&req.uri().path()=="/v1/chunk";
                    if is_put&&pace_put_c.load(Ordering::SeqCst){
                        tokio::time::sleep(Duration::from_millis(90)).await;
                    }
                    if is_get&&pace_get_c.load(Ordering::SeqCst){
                        tokio::time::sleep(Duration::from_millis(90)).await;
                    }
                    next.run(req).await
                }
            }));
            axum::serve(cloudsync::listener::low_latency(listener),router).with_graceful_shutdown(async{let _=stop_rx.await;}).await.unwrap();
        });
    });
    let url=url_rx.recv().unwrap();

    let mut payload=vec![0u8;2*MAX_CHUNK+99];
    let mut seed=0x517c_c1b7_2722_0a95u64;
    for b in &mut payload{
        seed^=seed<<13;seed^=seed>>7;seed^=seed<<17;
        *b=seed as u8;
    }

    let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
        // Part A: --cloud-files upload publishes live System.StorageProviderTransferProgress + STS_TRANSFERRING and clears on completion
        let mut client_a=Client::open(&root_a,&state_a,url.clone(),TOKEN.into(),true).unwrap();
        client_a.set_parallelism(1).unwrap();
        assert!(cloudsync::cloud::explorer_registered(&root_a).unwrap());
        let upload_target=root_a.join("hydratable.bin");
        put(&root_a,"hydratable.bin",&payload);
        pace_put.store(true,Ordering::SeqCst);
        let upload_done=Arc::new(AtomicBool::new(false));
        let poll_done=upload_done.clone();
        let poll_target=upload_target.clone();
        let payload_len=payload.len() as u64;
        let poller=std::thread::spawn(move||{
            let mut saw_flag=false;
            let mut saw_pos=false;
            let up_deadline=Instant::now()+Duration::from_secs(20);
            while !poll_done.load(Ordering::Acquire)&&Instant::now()<up_deadline{
                if let Ok(Some(flags))=cloudsync::cloud::shell_read_sync_flags(&poll_target){
                    if flags&0x04!=0{saw_flag=true;}
                }
                if let Ok(Some((done,total)))=cloudsync::cloud::shell_read_transfer_progress(&poll_target){
                    assert_eq!(total,payload_len);
                    assert!(done<=total);
                    if done>0{saw_pos=true;}
                }
                std::thread::sleep(Duration::from_millis(35));
            }
            (saw_flag,saw_pos)
        });
        client_a.sync_once(true).unwrap();
        upload_done.store(true,Ordering::Release);
        let (saw_upload_flag,saw_upload_positive_progress)=poller.join().unwrap();
        pace_put.store(false,Ordering::SeqCst);
        assert_eq!(get(&server.w.root,"hydratable.bin"),payload);
        assert!(saw_upload_flag,"expected Explorer STS_TRANSFERRING (0x04) during --cloud-files upload");
        assert!(saw_upload_positive_progress,"expected positive System.StorageProviderTransferProgress during --cloud-files upload");
        assert_eq!(cloudsync::cloud::shell_read_transfer_progress(&upload_target).unwrap(),None);
        assert_eq!(cloudsync::cloud::shell_read_sync_flags(&upload_target).unwrap().unwrap_or(0)&0x04,0);

        // Part B: --cloud-files placeholder creation leaves zero transfer flag, hydration exposes STS_TRANSFERRING and clears cleanly
        let mut client_b=Client::open(&root_b,&state_b,url.clone(),TOKEN.into(),true).unwrap();
        assert!(cloudsync::cloud::explorer_registered(&root_b).unwrap());
        client_b.sync_once(true).unwrap();
        let target=root_b.join("hydratable.bin");
        assert!(cloudsync::cloud::is_placeholder(&target));
        assert_eq!(cloudsync::cloud::shell_read_transfer_progress(&target).unwrap(),None);
        assert_eq!(cloudsync::cloud::shell_read_sync_flags(&target).unwrap().unwrap_or(0)&0x04,0);

        pace_get.store(true,Ordering::SeqCst);
        let read_target=target.clone();
        let reader=std::thread::spawn(move||fs::read(read_target).unwrap());

        let mut saw_hydration_flag=false;
        let deadline=Instant::now()+Duration::from_secs(20);
        while !reader.is_finished()&&Instant::now()<deadline{
            if let Ok(Some(flags))=cloudsync::cloud::shell_read_sync_flags(&target){
                if flags&0x04!=0{saw_hydration_flag=true;}
            }
            std::thread::sleep(Duration::from_millis(35));
        }
        let hydrated=reader.join().unwrap();
        assert_eq!(hydrated,payload);
        assert!(saw_hydration_flag,"expected Explorer STS_TRANSFERRING (0x04) during placeholder hydration");
        let settle_deadline=Instant::now()+Duration::from_secs(3);
        while Instant::now()<settle_deadline{
            if cloudsync::cloud::shell_read_sync_flags(&target).unwrap().unwrap_or(0)&0x04==0{break;}
            std::thread::sleep(Duration::from_millis(25));
        }
        let post_flags=cloudsync::cloud::shell_read_sync_flags(&target).unwrap().unwrap_or(0);
        assert_eq!(post_flags&0x04,0,"hydration must clear STS_TRANSFERRING on completion");
        assert_eq!(cloudsync::cloud::shell_read_transfer_progress(&target).unwrap(),None,"hydration must clear transfer progress on completion");

        drop(client_b);
        drop(client_a);
    }));

    let _=cloudsync::cloud::unregister(&root_b);
    let _=cloudsync::cloud::unregister(&root_a);
    let _=stop_tx.send(());
    let _=srv_thread.join();
    if result.is_ok(){
        assert!(!cloudsync::cloud::explorer_registered(&root_a).unwrap());
        assert!(!cloudsync::cloud::explorer_registered(&root_b).unwrap());
        temp.disable_cleanup(false);
    }else{
        std::panic::resume_unwind(result.unwrap_err());
    }
}

#[cfg(windows)]
#[test]
fn ordinary_native_f1_watch_409_error_then_recovery_clears_interrupted_and_converges_cleanly(){
    use std::io::{BufRead,Read};
    use std::os::windows::io::{FromRawHandle,RawHandle};
    use std::process::Stdio;
    use std::sync::{Arc,atomic::{AtomicBool,AtomicUsize,Ordering}};
    use std::time::{Duration,Instant};
    use windows_sys::Win32::{
        Foundation::{CloseHandle,SetHandleInformation,HANDLE,HANDLE_FLAG_INHERIT},
        System::Pipes::CreatePipe,
    };

    let scratch=tempfile::tempdir().unwrap();
    let srv_root=scratch.path().join("server");
    let srv_state=scratch.path().join("server-state");
    let cli_root=scratch.path().join("client");
    let cli_state=scratch.path().join("client-state");
    let home=scratch.path().join("home");
    for d in [&srv_root,&cli_root,&cli_state,&home]{fs::create_dir_all(d).unwrap();}

    let server=Server::open(&srv_root,&srv_state,TOKEN.into()).unwrap();
    let hosted_srv=server.clone();
    let put_chunks=Arc::new(AtomicUsize::new(0));
    let commits=Arc::new(AtomicUsize::new(0));
    let fail_commit_409=Arc::new(AtomicBool::new(true));
    let (put_c,commit_c,fail_c)=(put_chunks.clone(),commits.clone(),fail_commit_409.clone());

    let (url_tx,url_rx)=mpsc::channel();
    let (stop_tx,stop_rx)=tokio::sync::oneshot::channel::<()>();
    let srv_thread=std::thread::spawn(move||{
        tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap().block_on(async move{
            let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            url_tx.send(format!("http://{}",listener.local_addr().unwrap())).unwrap();
            let router=hosted_srv.router().layer(axum::middleware::from_fn(move|req:axum::extract::Request,next:axum::middleware::Next|{
                let (put_c,commit_c,fail_c)=(put_c.clone(),commit_c.clone(),fail_c.clone());
                async move{
                    let is_put=req.method()==axum::http::Method::PUT&&req.uri().path()=="/v1/upload/chunk";
                    let is_commit=req.method()==axum::http::Method::POST&&req.uri().path()=="/v1/commit";
                    if is_commit{
                        commit_c.fetch_add(1,Ordering::SeqCst);
                        if fail_c.load(Ordering::SeqCst){
                            return axum::response::Response::builder()
                                .status(axum::http::StatusCode::CONFLICT)
                                .body(axum::body::Body::from("stale revision"))
                                .unwrap();
                        }
                    }
                    let resp=next.run(req).await;
                    if is_put&&resp.status().is_success(){
                        put_c.fetch_add(1,Ordering::SeqCst);
                    }
                    resp
                }
            }));
            axum::serve(cloudsync::listener::low_latency(listener),router).with_graceful_shutdown(async{let _=stop_rx.await;}).await.unwrap();
        });
    });
    let url=url_rx.recv().unwrap();

    let mut payload=vec![0u8;3*MAX_CHUNK+513];
    let mut seed=0xa076_1d64_78bd_642fu64;
    for b in &mut payload{
        seed^=seed<<13;seed^=seed>>7;seed^=seed<<17;
        *b=seed as u8;
    }
    let expected_manifest=manifest(&payload[..]).unwrap();
    let expected_chunks=expected_manifest.chunks.len();
    assert!(expected_chunks>=4,"expected multi-chunk manifest, got {expected_chunks}");
    put(&cli_root,"recover-409.bin",&payload);

    let mut read_pipe:HANDLE=std::ptr::null_mut();
    let mut write_pipe:HANDLE=std::ptr::null_mut();
    assert!(unsafe{CreatePipe(&mut read_pipe,&mut write_pipe,std::ptr::null(),65536)}!=0,"CreatePipe failed");
    assert!(unsafe{SetHandleInformation(read_pipe,HANDLE_FLAG_INHERIT,0)}!=0);
    assert!(unsafe{SetHandleInformation(write_pipe,HANDLE_FLAG_INHERIT,HANDLE_FLAG_INHERIT)}!=0);

    let gen_hex="112233445566778899aabbccddeeff01";
    let system=std::path::PathBuf::from(std::env::var_os("SystemRoot").expect("Windows system root"));
    let bin=system.join("System32");
    let mut cmd=std::process::Command::new(env!("CARGO_BIN_EXE_cloudsync"));
    cmd.arg("client")
        .arg("--root").arg(&cli_root)
        .arg("--state").arg(&cli_state)
        .arg("--server").arg(&url)
        .args(["--interval","60","--notify","poll","--parallelism","2"])
        .arg("--desktop-advisory-v2-pipe-handle").arg((write_pipe as usize).to_string())
        .arg("--desktop-advisory-v2-generation").arg(gen_hex)
        .env_clear()
        .current_dir(&home)
        .env("HOME",&home).env("USERPROFILE",&home).env("LOCALAPPDATA",&home).env("APPDATA",&home)
        .env("TMP",&home).env("TEMP",&home).env("NO_PROXY","127.0.0.1")
        .env("CLOUDSYNC_TOKEN",TOKEN).env("CLOUDSYNC_DESKTOP_PROFILE","default").env("CLOUDSYNC_USN_ACCESS","off")
        .env("SystemRoot",&system).env("WINDIR",&system)
        .env("PATH",std::env::join_paths([bin,system]).unwrap())
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child=cmd.spawn().expect("spawn CSAP V2 watch client");
    unsafe{CloseHandle(write_pipe);}
    let spawned_pid=child.id();
    assert!(spawned_pid>0,"expected valid OS child PID");

    struct KillOnDrop(Option<std::process::Child>);
    impl Drop for KillOnDrop{
        fn drop(&mut self){
            if let Some(mut c)=self.0.take(){let _=c.kill();let _=c.wait();}
        }
    }
    let stdout=child.stdout.take().unwrap();
    let stderr=child.stderr.take().unwrap();
    let mut guard=KillOnDrop(Some(child));
    let (line_tx,line_rx)=mpsc::channel();
    let err_tx=line_tx.clone();
    let reader=std::thread::spawn(move||{
        for line in std::io::BufReader::new(stdout).lines().map_while(Result::ok){
            if line_tx.send(line).is_err(){break;}
        }
    });
    let err_reader=std::thread::spawn(move||{
        for line in std::io::BufReader::new(stderr).lines().map_while(Result::ok){
            if err_tx.send(line).is_err(){break;}
        }
    });
    let mut pipe_file=unsafe{fs::File::from_raw_handle(read_pipe as RawHandle)};
    let pipe_reader=std::thread::spawn(move||{
        let mut wire=Vec::new();
        pipe_file.read_to_end(&mut wire).unwrap();
        wire
    });

    // Pass 1: commit returns HTTP 409 Conflict -> expect SYNC ERROR and zero false SYNC OK.
    let mut saw_pass1_anchor=false;
    let mut seen=Vec::new();
    let err_deadline=Instant::now()+Duration::from_secs(20);
    loop{
        let rem=err_deadline.saturating_duration_since(Instant::now());
        let line=line_rx.recv_timeout(rem).unwrap_or_else(|e|panic!("no Pass 1 SYNC ERROR on 409: {e}; client output: {seen:#?}"));
        seen.push(line.clone());
        if line==format!("ADVISORY V2 PASS {gen_hex} 1"){saw_pass1_anchor=true;continue;}
        assert_ne!(line,"SYNC OK","409 commit conflict must never report SYNC OK");
        if line.starts_with("SYNC ERROR"){
            assert!(line.contains("409"),"expected 409 diagnostic in SYNC ERROR, got: {line}");
            break;
        }
    }
    assert!(saw_pass1_anchor,"expected ADVISORY V2 PASS 1 anchor before SYNC ERROR");
    assert_eq!(put_chunks.load(Ordering::SeqCst),expected_chunks,"all chunks should be staged before commit 409");
    assert_eq!(commits.load(Ordering::SeqCst),1);

    // Pass 2: clear 409 fault and trigger immediate sync.request -> expect staged chunk reuse + SYNC OK.
    fail_commit_409.store(false,Ordering::SeqCst);
    fs::write(cli_state.join("sync.request"),b"1\n").unwrap();
    let mut saw_pass2_anchor=false;
    let ok_deadline=Instant::now()+Duration::from_secs(20);
    loop{
        let rem=ok_deadline.saturating_duration_since(Instant::now());
        let line=line_rx.recv_timeout(rem).expect("timed out waiting for Pass 2 recovery SYNC OK");
        if line==format!("ADVISORY V2 PASS {gen_hex} 2"){saw_pass2_anchor=true;continue;}
        assert!(!line.starts_with("SYNC ERROR"),"recovery pass unexpectedly emitted SYNC ERROR: {line}");
        if line=="SYNC OK"{break;}
    }
    assert!(saw_pass2_anchor,"expected ADVISORY V2 PASS 2 anchor on recovery");
    assert_eq!(put_chunks.load(Ordering::SeqCst),expected_chunks,"recovery pass must reuse staged chunks with zero duplicate PUTs");
    assert_eq!(get(&server.w.root,"recover-409.bin"),payload);

    // Pass 3: warm no-op sync.request -> expect zero chunk/commit calls and clean SYNC OK.
    let commits_before_warm=commits.load(Ordering::SeqCst);
    fs::write(cli_state.join("sync.request"),b"2\n").unwrap();
    // The client opens an advisory stream only when there is work.
    // The summary counts the entire workspace, not just transferred files.
    let mut warm_summary=false;
    let warm_deadline=Instant::now()+Duration::from_secs(15);
    loop{
        let rem=warm_deadline.saturating_duration_since(Instant::now());
        let line=line_rx.recv_timeout(rem).expect("timed out waiting for Pass 3 warm SYNC OK");
        if let Some(raw)=line.strip_prefix("SYNC SUMMARY "){
            let summary:serde_json::Value=serde_json::from_str(raw).unwrap();
            assert_eq!(summary["files"],1);
            assert_eq!(summary["bytes"],payload.len() as u64);
            warm_summary=true;
        }
        assert!(!line.starts_with("ADVISORY V2 PASS "),"unexpected warm transfer: {line}");
        assert!(!line.starts_with("SYNC ERROR"),"warm pass unexpectedly emitted SYNC ERROR: {line}");
        if line=="SYNC OK"{break;}
    }
    assert!(warm_summary,"expected unchanged workspace SYNC SUMMARY before warm SYNC OK");
    assert_eq!(put_chunks.load(Ordering::SeqCst),expected_chunks,"warm pass must make zero chunk uploads");
    assert_eq!(commits.load(Ordering::SeqCst),commits_before_warm,"warm pass must make zero commit requests");

    // Request graceful stop and correlate same OS child PID with real exit code 0.
    fs::write(cli_state.join("stop.request"),b"1\n").unwrap();
    let mut child=guard.0.take().unwrap();
    assert_eq!(child.id(),spawned_pid);
    let stop_deadline=Instant::now()+Duration::from_secs(10);
    let mut real_exit_code=None;
    while Instant::now()<stop_deadline{
        if let Some(st)=child.try_wait().unwrap(){
            real_exit_code=st.code();
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    if real_exit_code.is_none(){let _=child.kill();let _=child.wait();}
    let _=reader.join();
    let _=err_reader.join();
    let wire=pipe_reader.join().unwrap();
    let _=stop_tx.send(());
    srv_thread.join().unwrap();
    assert_eq!(real_exit_code,Some(0),"expected watch client PID {spawned_pid} to exit with code 0");

    // Decode all CSAP V2 binary frames and verify Pass 1 ended in Error (4), Pass 2 ended in Complete (3) with full reuse, Pass 3 emitted 0 transfer frames.
    let mut offset=0usize;
    let mut pass1_kinds=Vec::new();
    let mut pass2_kinds=Vec::new();
    let mut pass2_complete_counts=None;
    let mut pass3_frames=0usize;
    while offset<wire.len(){
        assert!(wire.len()>=offset+52,"truncated CSAP V2 header at {offset}");
        assert_eq!(&wire[offset..offset+4],b"CSAP");
        assert_eq!(wire[offset+4],2);
        let kind=wire[offset+5];
        let plen=u32::from_le_bytes(wire[offset+8..offset+12].try_into().unwrap()) as usize;
        let pass=u64::from_le_bytes(wire[offset+28..offset+36].try_into().unwrap());
        let pstart=offset+52;
        assert!(wire.len()>=pstart+plen,"truncated CSAP V2 payload at {offset}");
        match pass{
            0=>assert_eq!(kind,0,"pass 0 must only be Hello"),
            1=>pass1_kinds.push(kind),
            2=>{
                pass2_kinds.push(kind);
                if kind==3{
                    let ready=u64::from_le_bytes(wire[pstart..pstart+8].try_into().unwrap());
                    let transferred=u64::from_le_bytes(wire[pstart+8..pstart+16].try_into().unwrap());
                    let total=u64::from_le_bytes(wire[pstart+16..pstart+24].try_into().unwrap());
                    pass2_complete_counts=Some((ready,transferred,total));
                }
            }
            3=>pass3_frames+=1,
            other=>panic!("unexpected CSAP V2 pass {other}"),
        }
        offset=pstart+plen;
    }
    assert!(pass1_kinds.contains(&1)&&pass1_kinds.contains(&4)&&!pass1_kinds.contains(&3),"Pass 1 CSAP V2 frames must contain Start(1) and Error(4) without Complete(3), got {pass1_kinds:?}");
    assert!(pass2_kinds.contains(&1)&&pass2_kinds.contains(&3)&&!pass2_kinds.contains(&4),"Pass 2 CSAP V2 frames must contain Start(1) and Complete(3) without Error(4), got {pass2_kinds:?}");
    assert_eq!(pass2_complete_counts,Some((payload.len() as u64,0,payload.len() as u64)),"Pass 2 Complete frame must report ready==total and transferred==0 (100% staged reuse)");
    assert_eq!(pass3_frames,0,"Pass 3 warm no-op must emit zero CSAP V2 transfer frames");
}
