use cloudsync::{client::Client,index::{Index,Mutation,Pending},model::*,server::{Server,Upload,Missing}};
use axum::{body::{Body,to_bytes},http::{Request,Method,StatusCode},Router};
use tower::ServiceExt;
use std::{fs,path::Path,sync::mpsc,thread::JoinHandle};

const TOKEN:&str="recovery-integration-token";
async fn request(app:&Router,method:Method,path:&str,body:Vec<u8>)->(StatusCode,Vec<u8>){
    let res=app.clone().oneshot(Request::builder().method(method).uri(path).header("authorization",format!("Bearer {TOKEN}"))
        .header("content-type","application/json").body(Body::from(body)).unwrap()).await.unwrap();
    let status=res.status();let b=to_bytes(res.into_body(),64*1024*1024).await.unwrap();
    (status,b.to_vec())
}
async fn prepare(app:&Router,u:&Upload)->Missing{
    let (s,b)=request(app,Method::POST,"/v1/upload",serde_json::to_vec(u).unwrap()).await;
    assert_eq!(s,StatusCode::OK,"{}",String::from_utf8_lossy(&b));serde_json::from_slice(&b).unwrap()
}
async fn commit(app:&Router,m:&Mutation)->(StatusCode,Vec<u8>){
    request(app,Method::POST,"/v1/commit",serde_json::to_vec(m).unwrap()).await
}
fn data(n:usize)->Vec<u8>{
    let mut x=0xb17345068a73d271u64;
    (0..n).map(|_|{x^=x<<13;x^=x>>7;x^=x<<17;x as u8}).collect()
}

#[tokio::test]
async fn partially_uploaded_file_survives_server_restart(){
    let t=tempfile::tempdir().unwrap();let root=t.path().join("files");let state=t.path().join("index");fs::create_dir(&root).unwrap();
    let s=Server::open(&root,&state,TOKEN.into()).unwrap();let app=s.router();
    let content=data(5*MAX_CHUNK);let manifest=manifest(&content[..]).unwrap();
    assert!(manifest.chunks.len()>2);
    let m=Mutation{id:digest(b"resume-operation"),path:"big.bin".into(),epoch:s.db.lock().unwrap().epoch().unwrap(),basis:0,entry:manifest.entry()};
    let u=Upload{mutation:m.clone(),manifest:manifest.clone()};
    let missing=prepare(&app,&u).await;assert_eq!(missing.missing.len(),manifest.chunks.len());
    let i=missing.missing[0];let c=&manifest.chunks[i];let bytes=content[c.offset as usize..c.offset as usize+c.len as usize].to_vec();
    let url=format!("/v1/upload/chunk?id={}&index={i}",m.id);
    let (status,_)=request(&app,Method::PUT,&url,vec![1;c.len as usize]).await;
    assert!(!status.is_success(),"corrupt chunks must be rejected");
    assert_eq!(request(&app,Method::PUT,&url,bytes).await.0,StatusCode::NO_CONTENT);
    assert!(!commit(&app,&m).await.0.is_success(),"incomplete upload must not become visible");
    assert!(!root.join("big.bin").exists());
    drop(app);drop(s);

    let s=Server::open(&root,&state,TOKEN.into()).unwrap();let app=s.router();
    fs::write(root.join("unrelated"),b"other").unwrap();s.refresh(true).unwrap();
    let missing=prepare(&app,&u).await;
    assert_eq!(missing.missing.len(),manifest.chunks.len()-1);assert!(!missing.missing.contains(&i));
    for i in missing.missing{
        let c=&manifest.chunks[i];
        let bytes=content[c.offset as usize..c.offset as usize+c.len as usize].to_vec();
        assert_eq!(request(&app,Method::PUT,&format!("/v1/upload/chunk?id={}&index={i}",m.id),bytes).await.0,StatusCode::NO_CONTENT);
    }
    let (status,b)=commit(&app,&m).await;assert_eq!(status,StatusCode::OK,"{}",String::from_utf8_lossy(&b));
    let first:Entry=serde_json::from_slice(&b).unwrap();assert_eq!(fs::read(root.join("big.bin")).unwrap(),content);
    let seq=s.db.lock().unwrap().seq().unwrap();
    let (status,b)=commit(&app,&m).await;assert_eq!(status,StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Entry>(&b).unwrap(),first);assert_eq!(s.db.lock().unwrap().seq().unwrap(),seq);
    assert_eq!(prepare(&app,&u).await.committed.unwrap(),first);
}

struct Running{url:String,stop:tokio::sync::oneshot::Sender<()>,join:JoinHandle<()>}
fn serve(s:Server,addr:String)->Running{serve_router(s.router(),addr)}
fn serve_router(app:Router,addr:String)->Running{
    let (tx,rx)=mpsc::channel();let (stop,done)=tokio::sync::oneshot::channel();
    let join=std::thread::spawn(move||{
        tokio::runtime::Runtime::new().unwrap().block_on(async{
            let l=tokio::net::TcpListener::bind(&addr).await.unwrap();
            tx.send(format!("http://{}",l.local_addr().unwrap())).unwrap();
            axum::serve(cloudsync::listener::low_latency(l),app).with_graceful_shutdown(async{let _=done.await;}).await.unwrap();
        });
    });
    Running{url:rx.recv().unwrap(),stop,join}
}
impl Running{fn finish(self){let _=self.stop.send(());self.join.join().unwrap();}}

#[test]
fn rename_during_replacement_download_leaves_no_pending_apply(){
    let t=tempfile::tempdir().unwrap();let root=t.path().join("server");let local=t.path().join("client");
    let state=t.path().join("client-index");fs::create_dir(&root).unwrap();fs::create_dir(&local).unwrap();
    let s=Server::open(&root,&t.path().join("server-index"),TOKEN.into()).unwrap();
    // Seed by upload so the first chunk GET is inside the replacement pull,
    // after the old file was inspected and before the download can finish.
    let peer=local.clone();let once=std::sync::Arc::new(std::sync::Once::new());
    let app=s.router().layer(axum::middleware::from_fn(move|req:axum::extract::Request,next:axum::middleware::Next|{
        if req.uri().path()=="/v1/chunk"{
            once.call_once(||fs::rename(peer.join("a.txt"),peer.join("draft.tmp")).unwrap());
        }
        next.run(req)
    }));
    let running=serve_router(app,"127.0.0.1:0".into());
    let open=||Client::open(&local,&state,running.url.clone(),TOKEN.into(),false);
    let mut c=open().unwrap();fs::write(local.join("a.txt"),b"old").unwrap();c.sync_once(true).unwrap();
    fs::write(root.join("a.txt"),b"replacement").unwrap();s.refresh(true).unwrap();
    let err=c.sync_once(true).unwrap_err();
    assert!(err.is::<cloudsync::client::SyncFailures>());
    assert!(!local.join("a.txt").exists());assert_eq!(fs::read(local.join("draft.tmp")).unwrap(),b"old");
    let pending=c.db.pending().unwrap();drop(c);
    let reopened=open();
    assert!(pending.is_none(),"pending after {err}; reopen error: {:?}",reopened.as_ref().err());
    assert_eq!(err.to_string(),"a.txt: local file changed");
    let mut c=reopened.unwrap();fs::write(local.join("other.txt"),b"unrelated").unwrap();c.sync_once(true).unwrap();
    assert_eq!(fs::read(local.join("draft.tmp")).unwrap(),b"old");
    assert_eq!(fs::read(local.join("a.txt")).unwrap(),b"replacement");
    assert_eq!(fs::read(root.join("other.txt")).unwrap(),b"unrelated");
    drop(c);running.finish();
}

#[test]
fn offline_changes_on_both_peers_survive_reopening(){
    let t=tempfile::tempdir().unwrap();let root=t.path().join("server");let local=t.path().join("client");
    let state=t.path().join("server-index");let client_state=t.path().join("client-index");
    fs::create_dir(&root).unwrap();fs::create_dir(&local).unwrap();
    fs::write(root.join("common"),b"initial").unwrap();fs::write(root.join("remove"),b"gone").unwrap();
    let s=Server::open(&root,&state,TOKEN.into()).unwrap();let running=serve(s,"127.0.0.1:0".into());let url=running.url.clone();
    {
        let mut c=Client::open(&local,&client_state,url.clone(),TOKEN.into(),false).unwrap();c.sync_once(true).unwrap();
        assert_eq!(fs::read(local.join("common")).unwrap(),b"initial");
    }
    running.finish();
    fs::write(root.join("common"),b"server edit").unwrap();fs::remove_file(root.join("remove")).unwrap();
    fs::write(local.join("common"),b"client edit").unwrap();fs::write(local.join("offline"),b"created offline").unwrap();
    let s=Server::open(&root,&state,TOKEN.into()).unwrap();let running=serve(s,url.trim_start_matches("http://").to_string());
    {
        let mut c=Client::open(&local,&client_state,url,TOKEN.into(),false).unwrap();
        c.sync_once(true).unwrap();c.sync_once(true).unwrap();
        assert_eq!(fs::read(local.join("common")).unwrap(),b"server edit");
        assert_eq!(fs::read(root.join("offline")).unwrap(),b"created offline");
        assert!(!local.join("remove").exists());
        assert!(fs::read_dir(&local).unwrap().filter_map(Result::ok).any(|d|fs::read(d.path()).is_ok_and(|x|x==b"client edit")));
    }
    running.finish();
}

#[test]
fn pending_replacement_is_recovered_after_index_reopen(){
    let t=tempfile::tempdir().unwrap();let root=t.path().join("files");let state=t.path().join("index");fs::create_dir(&root).unwrap();
    let w=Workspace::open(&root,&state).unwrap();fs::write(root.join("file"),b"old").unwrap();
    let path=state.join("index.db");let mut db=Index::open(&path,&w.root).unwrap();
    db.observe_scan(w.scan(&Entries::new(),true).unwrap()).unwrap();
    let old=db.entry("file").unwrap();let new=manifest(&b"new"[..]).unwrap().entry();
    let mutation=Mutation{id:digest(b"pending"),path:"file".into(),epoch:db.epoch().unwrap(),basis:old.revision,entry:new.clone()};
    let p=Pending{apply:Apply{path:"file".into(),old,new,stage:format!("upload-{}",mutation.id),backup:"retired-pending".into()},mutation:Some(mutation.clone())};
    fs::write(w.work.join(&p.apply.stage),b"new").unwrap();db.prepare(&p).unwrap();
    // Simulate termination after moving the old file aside, before the
    // replacement or its receipt has been committed.
    fs::rename(root.join("file"),w.work.join(&p.apply.backup)).unwrap();
    drop(db);drop(w);
    let s=Server::open(&root,&state,TOKEN.into()).unwrap();
    assert_eq!(fs::read(root.join("file")).unwrap(),b"new");
    assert_eq!(fs::read(s.w.work.join(&p.apply.backup)).unwrap(),b"old");
    let db=s.db.lock().unwrap();assert!(db.pending().unwrap().is_none());assert!(db.receipt(&mutation).unwrap().unwrap().same(&p.apply.new));
}

#[test]
fn crash_around_a_replacement_still_opens_and_keeps_both_versions(){
    // The published file shares its private stage until CloudSync removes it, so a
    // crash leaves two names: with the journal before the commit, without it after.
    for committed in [false,true]{
        let t=tempfile::tempdir().unwrap();let root=t.path().join("files");let state=t.path().join("index");fs::create_dir(&root).unwrap();
        let w=Workspace::open(&root,&state).unwrap();fs::write(root.join("file"),b"old").unwrap();
        let mut db=Index::open(&state.join("index.db"),&w.root).unwrap();
        db.observe_scan(w.scan(&Entries::new(),true).unwrap()).unwrap();
        let old=db.entry("file").unwrap();let new=manifest(&b"new"[..]).unwrap().entry();
        let mutation=Mutation{id:digest(b"replace"),path:"file".into(),epoch:db.epoch().unwrap(),basis:old.revision,entry:new.clone()};
        let p=Pending{apply:Apply{path:"file".into(),old,new:new.clone(),stage:format!("publish-{}",mutation.id),backup:format!("retired-{}",new_id())},mutation:Some(mutation.clone())};
        let stage=w.work.join(&p.apply.stage);
        fs::write(&stage,b"new").unwrap();db.prepare(&p).unwrap();w.apply(&p.apply).unwrap();
        if committed{db.finish(&p,w.inspect("file",None,true).unwrap(),&w).unwrap();}
        drop(db);drop(w);

        let s=Server::open(&root,&state,TOKEN.into()).unwrap();
        assert_eq!(fs::read(root.join("file")).unwrap(),b"new");
        assert_eq!(fs::read(s.w.work.join(&p.apply.backup)).unwrap(),b"old");
        {
            let db=s.db.lock().unwrap();assert!(db.pending().unwrap().is_none());
            assert!(db.receipt(&mutation).unwrap().unwrap().same(&new)&&db.entry("file").unwrap().same(&new));
        }
        // A later user edit is still noticed.
        fs::write(root.join("file"),b"edited").unwrap();s.refresh(true).unwrap();
        assert!(s.db.lock().unwrap().entry("file").unwrap().same(&manifest(&b"edited"[..]).unwrap().entry()));
    }
}

#[cfg(any(unix,windows))]
#[test]
fn server_rejects_replaced_root_after_restart(){
    let t=tempfile::tempdir().unwrap();
    let root=t.path().join("files");let original=t.path().join("original");let state=t.path().join("index");
    fs::create_dir(&root).unwrap();fs::write(root.join("keep"),b"original data").unwrap();
    let server=Server::open(&root,&state,TOKEN.into()).unwrap();
    let seq=server.db.lock().unwrap().seq().unwrap();drop(server);

    fs::rename(&root,&original).unwrap();fs::create_dir(&root).unwrap();
    fs::write(root.join("unrelated"),b"replacement filesystem").unwrap();
    let error=match Server::open(&root,&state,TOKEN.into()){
        Ok(_)=>panic!("replacement workspace must not be indexed"),
        Err(error)=>error,
    };
    assert!(error.to_string().contains("workspace root identity changed"));
    assert_eq!(fs::read(original.join("keep")).unwrap(),b"original data");
    assert_eq!(fs::read(root.join("unrelated")).unwrap(),b"replacement filesystem");

    fs::rename(&root,t.path().join("replacement")).unwrap();
    fs::rename(&original,&root).unwrap();
    let server=Server::open(&root,&state,TOKEN.into()).unwrap();
    assert_eq!(server.db.lock().unwrap().seq().unwrap(),seq);
    assert_eq!(fs::read(root.join("keep")).unwrap(),b"original data");
}

#[cfg(any(unix,windows))]
#[test]
fn client_rejects_replaced_root_before_sync(){
    let t=tempfile::tempdir().unwrap();
    let root=t.path().join("client");let original=t.path().join("original");let state=t.path().join("index");
    fs::create_dir(&root).unwrap();fs::write(root.join("offline"),b"unsynchronized").unwrap();
    let url="http://127.0.0.1:12345".to_string();
    let client=Client::open(&root,&state,url.clone(),TOKEN.into(),false).unwrap();
    drop(client);
    fs::rename(&root,&original).unwrap();fs::create_dir(&root).unwrap();
    let error=match Client::open(&root,&state,url.clone(),TOKEN.into(),false){
        Ok(_)=>panic!("replacement client workspace must not be synchronized"),
        Err(error)=>error,
    };
    assert!(error.to_string().contains("workspace root identity changed"));
    assert_eq!(fs::read(original.join("offline")).unwrap(),b"unsynchronized");

    fs::rename(&root,t.path().join("replacement")).unwrap();
    fs::rename(&original,&root).unwrap();
    let client=Client::open(&root,&state,url,TOKEN.into(),false).unwrap();
    assert_eq!(fs::read(client.w.root.join("offline")).unwrap(),b"unsynchronized");
}

#[test]
fn restored_server_history_preserves_both_live_trees_after_sequence_reuse(){
    let t=tempfile::tempdir().unwrap();let root=t.path().join("server");let local=t.path().join("client");
    let state=t.path().join("server-index");let client_state=t.path().join("client-index");
    fs::create_dir(&root).unwrap();fs::create_dir(&local).unwrap();
    fs::write(root.join("common"),b"old backup").unwrap();
    let s=Server::open(&root,&state,TOKEN.into()).unwrap();
    s.db.lock().unwrap().db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
    drop(s);let backup=t.path().join("backup.db");fs::copy(state.join("index.db"),&backup).unwrap();

    let s=Server::open(&root,&state,TOKEN.into()).unwrap();
    let running=serve(s.clone(),"127.0.0.1:0".into());let url=running.url.clone();
    let mut c=Client::open(&local,&client_state,url.clone(),TOKEN.into(),false).unwrap();
    c.sync_once(true).unwrap();
    fs::write(root.join("common"),b"newer client copy").unwrap();fs::write(root.join("client-only"),b"lost at server").unwrap();
    s.refresh(true).unwrap();c.sync_once(true).unwrap();
    let (epoch,seq)=cloudsync::clientdb::cursor(&c.db).unwrap();
    let anchor=cloudsync::clientdb::checkpoint(&c.db).unwrap().unwrap();
    assert_eq!(fs::read(local.join("common")).unwrap(),b"newer client copy");
    running.finish();drop(s);drop(c);

    fs::copy(&backup,state.join("index.db")).unwrap();
    fs::write(root.join("common"),b"restored server edit").unwrap();
    fs::remove_file(root.join("client-only")).unwrap();fs::write(root.join("server-only"),b"server data").unwrap();
    let s=Server::open(&root,&state,TOKEN.into()).unwrap();
    {let db=s.db.lock().unwrap();assert_eq!(db.epoch().unwrap(),epoch);assert!(db.seq().unwrap()>=seq);assert_ne!(db.history_checkpoint(seq).unwrap().as_deref(),Some(anchor.as_str()));}
    let running=serve(s.clone(),url.trim_start_matches("http://").to_string());
    let mut c=Client::open(&local,&client_state,url,TOKEN.into(),false).unwrap();
    c.sync_once(true).unwrap();c.sync_once(true).unwrap();
    for peer in [&root,&local]{
        assert_eq!(fs::read(peer.join("common")).unwrap(),b"restored server edit");
        assert_eq!(fs::read(peer.join("client-only")).unwrap(),b"lost at server");
        assert_eq!(fs::read(peer.join("server-only")).unwrap(),b"server data");
        assert!(fs::read_dir(peer).unwrap().filter_map(Result::ok).any(|d|fs::read(d.path()).is_ok_and(|x|x==b"newer client copy")));
    }
    running.finish();
}

#[tokio::test]
async fn forked_history_anchor_rejects_a_stale_mutation(){
    let t=tempfile::tempdir().unwrap();let root=t.path().join("root");let state=t.path().join("index");
    fs::create_dir(&root).unwrap();
    let s=Server::open(&root,&state,TOKEN.into()).unwrap();
    let (epoch,seq,anchor)={let db=s.db.lock().unwrap();let seq=db.seq().unwrap();(db.epoch().unwrap(),seq,db.history_checkpoint(seq).unwrap().unwrap())};
    let m=Mutation{id:digest(b"stale"),path:"directory".into(),epoch:epoch.clone(),basis:0,entry:Entry::directory()};
    let request=|hash:&str|Request::builder().method(Method::POST).uri("/v1/commit")
        .header("authorization",format!("Bearer {TOKEN}")).header("content-type","application/json")
        .header("x-cloudsync-history",format!("{epoch}:{seq}:{hash}"))
        .body(Body::from(serde_json::to_vec(&m).unwrap())).unwrap();
    let app=s.router();
    let response=app.clone().oneshot(request(&digest(b"fork"))).await.unwrap();
    assert_eq!(response.status(),StatusCode::CONFLICT);
    assert!(!root.join("directory").exists());
    let response=app.oneshot(request(&anchor)).await.unwrap();
    assert_eq!(response.status(),StatusCode::OK);
    assert!(root.join("directory").is_dir());
}

#[test]
fn file_only_restore_starts_new_history_and_recovers_client_data(){
    let t=tempfile::tempdir().unwrap();let root=t.path().join("server");let local=t.path().join("client");
    let state=t.path().join("server-index");let client_state=t.path().join("client-index");
    fs::create_dir(&root).unwrap();fs::create_dir(&local).unwrap();
    fs::write(root.join("shared"),b"latest local version").unwrap();
    fs::write(root.join("missing"),b"only surviving client version").unwrap();
    let s=Server::open(&root,&state,TOKEN.into()).unwrap();
    let epoch=s.db.lock().unwrap().epoch().unwrap();
    let running=serve(s.clone(),"127.0.0.1:0".into());let url=running.url.clone();
    {
        let mut c=Client::open(&local,&client_state,url.clone(),TOKEN.into(),false).unwrap();
        c.sync_once(true).unwrap();
    }
    let command=||std::process::Command::new(env!("CARGO_BIN_EXE_cloudsync"))
        .arg("recover-history").arg("--root").arg(&root).arg("--state").arg(&state).output().unwrap();
    assert!(!command().status.success(),"history rotation must refuse an active workspace");
    running.finish();drop(s);

    fs::write(root.join("shared"),b"restored server file").unwrap();
    fs::remove_file(root.join("missing")).unwrap();
    let result=command();assert!(result.status.success(),"{}",String::from_utf8_lossy(&result.stderr));
    let s=Server::open(&root,&state,TOKEN.into()).unwrap();
    assert_ne!(s.db.lock().unwrap().epoch().unwrap(),epoch);
    let running=serve(s.clone(),url.trim_start_matches("http://").to_string());
    {
        let mut c=Client::open(&local,&client_state,url,TOKEN.into(),false).unwrap();
        c.sync_once(true).unwrap();c.sync_once(true).unwrap();
    }
    for peer in [&root,&local]{
        assert_eq!(fs::read(peer.join("shared")).unwrap(),b"restored server file");
        assert_eq!(fs::read(peer.join("missing")).unwrap(),b"only surviving client version");
        assert!(fs::read_dir(peer).unwrap().filter_map(Result::ok).any(|d|fs::read(d.path()).is_ok_and(|x|x==b"latest local version")));
    }
    running.finish();
}

/// A hard link CloudSync did not create puts one file on hold. It must never
/// look like a deletion, and everything beside it goes on.
#[tokio::test]
async fn a_foreign_hard_link_holds_only_its_own_file(){
    let t=tempfile::tempdir().unwrap();let root=t.path().join("files");let state=t.path().join("index");fs::create_dir(&root).unwrap();
    let (synced,new,beside)=(root.join("synced.txt"),root.join("new.txt"),root.join("beside.txt"));
    fs::write(&synced,b"first").unwrap();fs::write(&beside,b"beside").unwrap();
    let s=Server::open(&root,&state,TOKEN.into()).unwrap();
    let entry=|s:&Server,p:&str|s.db.lock().unwrap().entry(p).unwrap();
    let held=|s:&Server|s.db.lock().unwrap().held_files().unwrap().into_iter().collect::<Vec<_>>();
    let before=entry(&s,"synced.txt");
    drop(s);

    // The links appear while the server is stopped; one file is also edited.
    fs::hard_link(&synced,t.path().join("link-a")).unwrap();fs::write(&synced,b"edited while linked").unwrap();
    fs::write(&new,b"new").unwrap();fs::hard_link(&new,t.path().join("link-b")).unwrap();
    for force in [false,true]{
        let s=Server::open(&root,&state,TOKEN.into()).unwrap();let app=s.router();
        s.refresh(force).unwrap();
        assert_eq!(entry(&s,"synced.txt"),before);assert!(!entry(&s,"new.txt").exists());
        assert_eq!(held(&s),["new.txt","synced.txt"]);
        fs::write(&beside,format!("beside {force}")).unwrap();
        s.refresh_paths([("beside.txt".into(),false),("synced.txt".into(),false),("new.txt".into(),false)].into()).unwrap();
        assert_eq!(entry(&s,"beside.txt").hash,digest(format!("beside {force}").as_bytes()));
        assert_eq!(entry(&s,"synced.txt"),before);
        // No client ever learns of a deletion, and none can replace or delete it.
        let epoch=s.db.lock().unwrap().epoch().unwrap();
        let changes=s.db.lock().unwrap().page(&epoch,0).unwrap().changes;
        assert!(changes.iter().all(|c|c.entry.exists()&&c.path!="new.txt"),"{changes:?}");
        let m=Mutation{id:digest(format!("delete {force}").as_bytes()),path:"synced.txt".into(),epoch,basis:before.revision,entry:Entry::default()};
        let (status,body)=commit(&app,&m).await;
        assert_eq!(status,StatusCode::CONFLICT);assert!(String::from_utf8(body).unwrap().contains("another hard link"));
        assert_eq!(fs::read(&synced).unwrap(),b"edited while linked");assert_eq!(entry(&s,"synced.txt"),before);
    }
    // Both resume by themselves: no notification names them.
    let s=Server::open(&root,&state,TOKEN.into()).unwrap();
    fs::remove_file(t.path().join("link-a")).unwrap();fs::remove_file(t.path().join("link-b")).unwrap();
    s.refresh_paths(Default::default()).unwrap();
    let after=entry(&s,"synced.txt");
    assert_eq!((after.hash,after.object_id),(digest(b"edited while linked"),before.object_id));
    assert_eq!(entry(&s,"new.txt").hash,digest(b"new"));assert!(held(&s).is_empty());
}
#[test]
fn a_held_file_that_was_moved_keeps_its_old_name_until_it_is_released(){
    for incremental in [false,true]{
        let t=tempfile::tempdir().unwrap();let root=t.path().join("files");fs::create_dir_all(root.join("old/deep")).unwrap();
        fs::write(root.join("old/deep/a.txt"),b"content").unwrap();fs::write(root.join("old/b.txt"),b"really deleted").unwrap();
        let s=Server::open(&root,&t.path().join("index"),TOKEN.into()).unwrap();
        let before=s.db.lock().unwrap().local_entries().unwrap();
        fs::create_dir(root.join("new")).unwrap();fs::rename(root.join("old/deep/a.txt"),root.join("new/a.txt")).unwrap();
        fs::remove_dir_all(root.join("old")).unwrap();
        // The second link lies inside the workspace: neither name is published.
        fs::hard_link(root.join("new/a.txt"),root.join("copy.txt")).unwrap();
        let refresh=|paths:&[&str]|if incremental{s.refresh_paths(paths.iter().map(|p|(p.to_string(),true)).collect()).unwrap()}else{s.refresh(true).unwrap()};
        for _ in 0..2{
            refresh(&["old","new","copy.txt"]);
            let now=s.db.lock().unwrap().local_entries().unwrap();
            assert_eq!(now.keys().collect::<Vec<_>>(),["new","old","old/deep","old/deep/a.txt"],"{incremental}");
            assert_eq!(now["old/deep/a.txt"],before["old/deep/a.txt"]);
        }
        fs::remove_file(root.join("copy.txt")).unwrap();
        refresh(&["copy.txt"]);
        let now=s.db.lock().unwrap().local_entries().unwrap();
        assert_eq!(now.keys().collect::<Vec<_>>(),["new","new/a.txt"],"{incremental}");
        assert_eq!(now["new/a.txt"].object_id,before["old/deep/a.txt"].object_id,"the move keeps the file's identity");
        assert!(s.db.lock().unwrap().held_files().unwrap().is_empty());
    }
}
/// The client's side: the held file is neither deleted nor overwritten anywhere,
/// and its neighbour goes on. Deletions wait for a complete view of the folder.
#[test]
fn a_client_never_deletes_or_replaces_a_file_with_a_foreign_hard_link(){
    // As the program does first: an elevated process would give these files to
    // Administrators, and the server does not replace files of another owner.
    #[cfg(windows)] cloudsync::own_created_objects().unwrap();
    let t=tempfile::tempdir().unwrap();let root=t.path().join("server");let local=t.path().join("client");
    fs::create_dir(&root).unwrap();fs::create_dir(&local).unwrap();
    for name in ["linked","beside","gone"]{fs::write(root.join(name),b"first").unwrap();}
    let s=Server::open(&root,&t.path().join("server-index"),TOKEN.into()).unwrap();
    let running=serve_router(s.router(),"127.0.0.1:0".into());
    let mut c=Client::open(&local,&t.path().join("client-index"),running.url.clone(),TOKEN.into(),false).unwrap();
    c.sync_once(true).unwrap();
    let link=t.path().join("foreign-link");fs::hard_link(local.join("linked"),&link).unwrap();
    fs::write(local.join("linked"),b"edited").unwrap();
    fs::write(local.join("beside"),b"second").unwrap();fs::remove_file(local.join("gone")).unwrap();
    for _ in 0..2{
        let error=c.sync_once(false).unwrap_err();
        assert!(error.to_string().contains("linked: file has another hard link"),"{error}");
        assert_eq!(fs::read(root.join("beside")).unwrap(),b"second","{error}");
        assert_eq!(fs::read(root.join("linked")).unwrap(),b"first");assert!(root.join("gone").exists());
    }
    // A change or a deletion on the server does not reach through the link.
    fs::write(root.join("linked"),b"changed on the server").unwrap();s.refresh(true).unwrap();
    c.sync_once(false).unwrap_err();assert_eq!(fs::read(local.join("linked")).unwrap(),b"edited");
    fs::remove_file(root.join("linked")).unwrap();s.refresh(true).unwrap();
    c.sync_once(false).unwrap_err();assert_eq!(fs::read(&link).unwrap(),b"edited");assert!(local.join("linked").exists());
    fs::remove_file(&link).unwrap();
    c.sync_once(false).unwrap();
    // Edited here, deleted there: the usual conflict copy keeps the edit.
    assert!(fs::read_dir(&root).unwrap().any(|e|fs::read(e.unwrap().path()).is_ok_and(|b|b==b"edited")));
    assert!(!root.join("gone").exists());
    drop(c);running.finish();
}
