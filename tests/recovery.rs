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
fn serve(s:Server,addr:String)->Running{
    let (tx,rx)=mpsc::channel();let (stop,done)=tokio::sync::oneshot::channel();
    let join=std::thread::spawn(move||{
        tokio::runtime::Runtime::new().unwrap().block_on(async{
            let l=tokio::net::TcpListener::bind(&addr).await.unwrap();
            tx.send(format!("http://{}",l.local_addr().unwrap())).unwrap();
            axum::serve(l,s.router()).with_graceful_shutdown(async{let _=done.await;}).await.unwrap();
        });
    });
    Running{url:rx.recv().unwrap(),stop,join}
}
impl Running{fn finish(self){let _=self.stop.send(());self.join.join().unwrap();}}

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
    let p=Pending{apply:Apply{path:"file".into(),old,new,stage:"upload-pending".into(),backup:"retired-pending".into()},mutation:Some(mutation.clone())};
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


// The fixture deliberately discards the observed successful commit response
// before closing the router. This is a logical lost receipt test, NOT a real
// network interruption, process crash or power-loss simulation.
#[tokio::test]
async fn complete_replacement_stage_and_discarded_receipt_survive_normal_reopen(){
    let t=tempfile::tempdir().unwrap();
    let root=t.path().join("server");
    let state=t.path().join("server-index");
    let fresh=t.path().join("fresh-client");
    let fresh_state=t.path().join("fresh-index");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&fresh).unwrap();
    let old=b"independent synthetic old logical version".to_vec();
    let neighbor=b"independent adjacent sentinel".to_vec();
    let new=data(2*MAX_CHUNK+113);
    fs::write(root.join("target.bin"),&old).unwrap();
    fs::write(root.join("neighbor.bin"),&neighbor).unwrap();
    let neighbor_mtime=fs::metadata(root.join("neighbor.bin")).unwrap().modified().unwrap();

    let s=Server::open(&root,&state,TOKEN.into()).unwrap();
    let app=s.router();
    let (epoch,before,old_entry,neighbor_entry)={
        let db=s.db.lock().unwrap();
        (db.epoch().unwrap(),db.seq().unwrap(),db.entry("target.bin").unwrap(),db.entry("neighbor.bin").unwrap())
    };
    assert!(old_entry.same(&manifest(&old[..]).unwrap().entry()));
    let new_manifest=manifest(&new[..]).unwrap();
    assert!(new_manifest.chunks.len()>1);
    let mutation=Mutation{id:digest(b"synthetic-replacement-receipt"),
        path:"target.bin".into(),epoch:epoch.clone(),basis:old_entry.revision,entry:new_manifest.entry()};
    let upload=Upload{mutation:mutation.clone(),manifest:new_manifest.clone()};
    let missing=prepare(&app,&upload).await;
    assert!(missing.committed.is_none()&&!missing.missing.is_empty());
    for i in missing.missing{
        let c=&new_manifest.chunks[i];
        let bytes=new[c.offset as usize..c.offset as usize+c.len as usize].to_vec();
        assert_eq!(request(&app,Method::PUT,&format!("/v1/upload/chunk?id={}&index={i}",mutation.id),bytes).await.0,StatusCode::NO_CONTENT);
    }
    // Re-prepare proves every chunk present and synchronizes the complete
    // staged payload via the ordinary API; it must not publish anything.
    let ready=prepare(&app,&upload).await;
    assert!(ready.missing.is_empty()&&ready.committed.is_none());
    assert_eq!(fs::read(root.join("target.bin")).unwrap(),old);
    {
        let db=s.db.lock().unwrap();
        assert_eq!(db.seq().unwrap(),before);
        assert!(db.pending().unwrap().is_none()&&db.receipt(&mutation).unwrap().is_none());
        assert!(cloudsync::storage::list(&db,Some("target.bin"),None,100).unwrap().is_empty());
    }
    drop(app);drop(s);

    // Ordinary clean server reopening must not publish uncommitted staging.
    let s=Server::open(&root,&state,TOKEN.into()).unwrap();
    let app=s.router();
    assert_eq!(fs::read(root.join("target.bin")).unwrap(),old);
    let (status,body)=request(&app,Method::GET,"/v1/snapshot",vec![]).await;
    assert_eq!(status,StatusCode::OK);
    let snapshot:cloudsync::index::Snapshot=serde_json::from_slice(&body).unwrap();
    assert_eq!(snapshot.epoch,epoch);assert_eq!(snapshot.seq,before);
    assert!(snapshot.entries["target.bin"].same(&old_entry));
    assert_eq!(snapshot.entries["target.bin"].revision,old_entry.revision);
    assert!(snapshot.entries["neighbor.bin"].same(&neighbor_entry));
    let ready=prepare(&app,&upload).await;
    assert!(ready.missing.is_empty()&&ready.committed.is_none());

    // Successful server-side response exists, but the fixture never uses
    // its body as the client's receipt. The authoritative server receipt
    // and later retry must independently establish what actually committed.
    let discarded=commit(&app,&mutation).await;
    assert_eq!(discarded.0,StatusCode::OK);
    drop(discarded);
    assert_eq!(fs::read(root.join("target.bin")).unwrap(),new);
    let (committed,after,old_version_id)={
        let db=s.db.lock().unwrap();
        let row=db.receipt(&mutation).unwrap().expect("persisted operation receipt");
        assert!(row.same(&new_manifest.entry()));
        assert!(db.pending().unwrap().is_none());
        let count:i64=db.db.query_row("SELECT COUNT(*) FROM receipts WHERE id=?1",[&mutation.id],|r|r.get(0)).unwrap();
        assert_eq!(count,1);
        let after=db.seq().unwrap();
        assert_eq!(after,before+1,"one logical commit only");
        let versions=cloudsync::storage::list(&db,Some("target.bin"),None,100).unwrap();
        assert_eq!(versions.len(),1);assert!(versions[0].entry.same(&old_entry));
        (row,after,versions[0].id.clone())
    };
    assert_eq!(fs::read(root.join("neighbor.bin")).unwrap(),neighbor);
    assert_eq!(fs::metadata(root.join("neighbor.bin")).unwrap().modified().unwrap(),neighbor_mtime);
    drop(app);drop(s);

    let s=Server::open(&root,&state,TOKEN.into()).unwrap();
    let app=s.router();
    // Exact same ordinary mutation: no second publication or duplicate row.
    let retry=prepare(&app,&upload).await;
    assert!(retry.missing.is_empty());assert_eq!(retry.committed,Some(committed.clone()));
    let (status,body)=commit(&app,&mutation).await;
    assert_eq!(status,StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Entry>(&body).unwrap(),committed);
    let (status,body)=request(&app,Method::GET,&format!("/v1/history/file?id={old_version_id}"),vec![]).await;
    assert_eq!(status,StatusCode::OK);
    assert_eq!(body,old,"historical version exact through normal read API");
    {
        let db=s.db.lock().unwrap();
        assert_eq!(db.epoch().unwrap(),epoch);assert_eq!(db.seq().unwrap(),after);
        assert!(db.pending().unwrap().is_none());
        let count:i64=db.db.query_row("SELECT COUNT(*) FROM receipts WHERE id=?1",[&mutation.id],|r|r.get(0)).unwrap();
        assert_eq!(count,1);
        let versions=cloudsync::storage::list(&db,Some("target.bin"),None,100).unwrap();
        assert_eq!(versions.len(),1);assert_eq!(versions[0].id,old_version_id);
        assert!(db.entry("neighbor.bin").unwrap().same(&neighbor_entry));
    }
    drop(app);
    // The existing loopback test helper starts an ordinary server; no CFAPI,
    // system registration, external endpoint or actual account is involved.
    let server=s.clone();
    let local=fresh.clone();let local_state=fresh_state.clone();
    let expect=new.clone();let adjacent=neighbor.clone();
    tokio::task::spawn_blocking(move||{
        let running=serve(server,"127.0.0.1:0".into());
        let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
            let mut client=Client::open(&local,&local_state,running.url.clone(),TOKEN.into(),false).unwrap();
            client.sync_once(true).unwrap();
            assert_eq!(fs::read(local.join("target.bin")).unwrap(),expect);
            assert_eq!(fs::read(local.join("neighbor.bin")).unwrap(),adjacent);
            client.sync_once(true).unwrap();
            assert_eq!(fs::read(local.join("target.bin")).unwrap(),expect);
        }));
        running.finish();
        if let Err(err)=result{std::panic::resume_unwind(err);}
    }).await.unwrap();
    assert_eq!(s.db.lock().unwrap().seq().unwrap(),after,"fresh reads must not republish");
    assert_eq!(fs::read(root.join("target.bin")).unwrap(),new);
    assert_eq!(fs::read(root.join("neighbor.bin")).unwrap(),neighbor);
    assert_eq!(fs::metadata(root.join("neighbor.bin")).unwrap().modified().unwrap(),neighbor_mtime);
}

#[tokio::test]
async fn partial_upload_reservation_survives_reopen_and_releases_for_waiting_upload(){
    use cloudsync::storage::{Policy,Usage};

    async fn usage(app:&Router)->Usage{
        let (status,raw)=request(app,Method::GET,"/v1/usage",vec![]).await;
        assert_eq!(status,StatusCode::OK);
        serde_json::from_slice(&raw).unwrap()
    }
    fn counters(u:&Usage)->(u64,u64,u64,u64){
        (u.live_bytes,u.history_bytes,u.staging_bytes,u.unmanaged_bytes)
    }
    async fn send_missing(app:&Router,u:&Upload,bytes:&[u8],indices:&[usize]){
        for &i in indices{
            let c=&u.manifest.chunks[i];
            let lo=c.offset as usize;
            let hi=lo+c.len as usize;
            let url=format!("/v1/upload/chunk?id={}&index={i}",u.mutation.id);
            assert_eq!(request(app,Method::PUT,&url,bytes[lo..hi].to_vec()).await.0,StatusCode::NO_CONTENT);
        }
    }
    async fn assert_waiting_upload_is_preserved(
        s:&Server,app:&Router,a:&Upload,b:&Upload,
        expected:(u64,u64,u64,u64),seq:u64,neighbor:&Entry,
        stage_bytes:&[u8],info_bytes:&[u8],neighbor_mtime:std::time::SystemTime
    ){
        let (status,error)=request(app,Method::POST,"/v1/upload",serde_json::to_vec(b).unwrap()).await;
        assert_eq!(status,StatusCode::CONFLICT);
        assert!(String::from_utf8(error).unwrap().contains("staging storage quota exceeded"));
        assert_eq!(counters(&usage(app).await),expected);
        let db=s.db.lock().unwrap();
        assert_eq!(db.seq().unwrap(),seq);
        assert_eq!(db.epoch().unwrap(),a.mutation.epoch);
        assert_eq!(db.entry("neighbor.bin").unwrap(),*neighbor);
        assert!(!db.entry(&a.mutation.path).unwrap().exists());
        assert!(!db.entry(&b.mutation.path).unwrap().exists());
        assert!(db.pending().unwrap().is_none());
        assert!(db.receipt(&a.mutation).unwrap().is_none());
        assert!(db.receipt(&b.mutation).unwrap().is_none());
        drop(db);
        let stage=s.w.work.join(format!("upload-{}",a.mutation.id));
        let info=s.w.work.join(format!("upload-{}.json",a.mutation.id));
        assert_eq!(fs::read(&stage).unwrap(),stage_bytes);
        assert_eq!(fs::read(&info).unwrap(),info_bytes);
        assert!(!s.w.work.join(format!("upload-{}",b.mutation.id)).exists());
        assert!(!s.w.work.join(format!("upload-{}.json",b.mutation.id)).exists());
        assert!(!s.w.root.join(&a.mutation.path).exists());
        assert!(!s.w.root.join(&b.mutation.path).exists());
        assert_eq!(fs::read(s.w.root.join("neighbor.bin")).unwrap(),b"ordinary unchanged neighbor");
        assert_eq!(fs::metadata(s.w.root.join("neighbor.bin")).unwrap().modified().unwrap(),neighbor_mtime);
    }

    let t=tempfile::tempdir().unwrap();
    let root=t.path().join("files");let state=t.path().join("state");
    fs::create_dir(&root).unwrap();
    let neighbor_path=root.join("neighbor.bin");
    fs::write(&neighbor_path,b"ordinary unchanged neighbor").unwrap();
    let neighbor_mtime=fs::metadata(&neighbor_path).unwrap().modified().unwrap();
    let bytes_a=data(2*MAX_CHUNK+37);
    let bytes_b=b"ordinary waiting second upload".to_vec();
    let mf_a=manifest(&bytes_a[..]).unwrap();
    let mf_b=manifest(&bytes_b[..]).unwrap();
    assert!(mf_a.chunks.len()>1);
    assert!(mf_a.size>mf_b.size);
    let policy=Policy{staging_bytes:mf_a.size,..Policy::default()};
    let s=Server::open_with_policy(&root,&state,TOKEN.into(),policy.clone()).unwrap();
    let app=s.router();
    let (epoch,seq,neighbor)={
        let db=s.db.lock().unwrap();
        (db.epoch().unwrap(),db.seq().unwrap(),db.entry("neighbor.bin").unwrap())
    };
    let a=Upload{mutation:Mutation{id:digest(b"ordinary partial reserved upload"),path:"a.bin".into(),
        epoch:epoch.clone(),basis:0,entry:mf_a.entry()},manifest:mf_a.clone()};
    let b=Upload{mutation:Mutation{id:digest(b"ordinary waiting second upload"),path:"b.bin".into(),
        epoch:epoch.clone(),basis:0,entry:mf_b.entry()},manifest:mf_b.clone()};
    let initial=usage(&app).await;
    assert_eq!(initial.staging_bytes,0);
    assert_eq!(initial.live_bytes,b"ordinary unchanged neighbor".len() as u64);
    let reserved=(initial.live_bytes,initial.history_bytes,mf_a.size,initial.unmanaged_bytes);

    let first=prepare(&app,&a).await;
    assert!(first.committed.is_none());
    assert_eq!(first.missing.len(),mf_a.chunks.len());
    assert_eq!(counters(&usage(&app).await),reserved);
    let first_chunk=first.missing[0];
    send_missing(&app,&a,&bytes_a,&[first_chunk]).await;
    let stage=s.w.work.join(format!("upload-{}",a.mutation.id));
    let info=s.w.work.join(format!("upload-{}.json",a.mutation.id));
    let stage_bytes=fs::read(&stage).unwrap();
    let info_bytes=fs::read(&info).unwrap();
    assert_eq!(stage_bytes.len() as u64,mf_a.size);
    let c=&mf_a.chunks[first_chunk];let lo=c.offset as usize;let hi=lo+c.len as usize;
    assert_eq!(&stage_bytes[lo..hi],&bytes_a[lo..hi]);
    let expected_missing:Vec<_>=first.missing.into_iter().filter(|i|*i!=first_chunk).collect();
    assert!(!expected_missing.is_empty());

    assert_waiting_upload_is_preserved(&s,&app,&a,&b,reserved,seq,&neighbor,&stage_bytes,&info_bytes,neighbor_mtime).await;
    let resumed=prepare(&app,&a).await;
    assert!(resumed.committed.is_none());
    assert_eq!(resumed.missing,expected_missing);
    assert_waiting_upload_is_preserved(&s,&app,&a,&b,reserved,seq,&neighbor,&stage_bytes,&info_bytes,neighbor_mtime).await;
    drop(app);drop(s);

    // A normal reopen must keep the entire reservation, even though only one
    // ordinary chunk has been uploaded. The same request must not reserve twice.
    let s=Server::open_with_policy(&root,&state,TOKEN.into(),policy).unwrap();let app=s.router();
    assert_waiting_upload_is_preserved(&s,&app,&a,&b,reserved,seq,&neighbor,&stage_bytes,&info_bytes,neighbor_mtime).await;
    let resumed=prepare(&app,&a).await;
    assert!(resumed.committed.is_none());
    assert_eq!(resumed.missing,expected_missing);
    assert_waiting_upload_is_preserved(&s,&app,&a,&b,reserved,seq,&neighbor,&stage_bytes,&info_bytes,neighbor_mtime).await;
    send_missing(&app,&a,&bytes_a,&resumed.missing).await;
    assert_eq!(counters(&usage(&app).await),reserved);
    assert_eq!(fs::read(&stage).unwrap(),bytes_a);
    let (status,raw)=commit(&app,&a.mutation).await;
    assert_eq!(status,StatusCode::OK);
    let ack_a:Entry=serde_json::from_slice(&raw).unwrap();
    assert_eq!(ack_a.hash,mf_a.hash);assert_eq!(ack_a.size,mf_a.size);
    assert_eq!(fs::read(root.join(&a.mutation.path)).unwrap(),bytes_a);
    assert!(!stage.exists());assert!(!info.exists());
    assert_eq!(counters(&usage(&app).await),(initial.live_bytes+mf_a.size,initial.history_bytes,0,initial.unmanaged_bytes));
    assert_eq!(s.db.lock().unwrap().seq().unwrap(),seq+1);

    // Release capacity by completing the legitimate first operation, not
    // deleting its staging artifacts from outside the implementation.
    let waiting=prepare(&app,&b).await;
    assert!(waiting.committed.is_none());
    assert_eq!(waiting.missing.len(),mf_b.chunks.len());
    assert_eq!(counters(&usage(&app).await),(initial.live_bytes+mf_a.size,initial.history_bytes,mf_b.size,initial.unmanaged_bytes));
    send_missing(&app,&b,&bytes_b,&waiting.missing).await;
    let (status,raw)=commit(&app,&b.mutation).await;
    assert_eq!(status,StatusCode::OK);
    let ack_b:Entry=serde_json::from_slice(&raw).unwrap();
    assert_eq!(ack_b.hash,mf_b.hash);assert_eq!(ack_b.size,mf_b.size);
    assert!(!s.w.work.join(format!("upload-{}",b.mutation.id)).exists());
    assert!(!s.w.work.join(format!("upload-{}.json",b.mutation.id)).exists());
    assert_eq!(counters(&usage(&app).await),(initial.live_bytes+mf_a.size+mf_b.size,initial.history_bytes,0,initial.unmanaged_bytes));
    assert_eq!(fs::read(root.join(&a.mutation.path)).unwrap(),bytes_a);
    assert_eq!(fs::read(root.join(&b.mutation.path)).unwrap(),bytes_b);
    assert_eq!(fs::read(&neighbor_path).unwrap(),b"ordinary unchanged neighbor");
    assert_eq!(fs::metadata(&neighbor_path).unwrap().modified().unwrap(),neighbor_mtime);
    let db=s.db.lock().unwrap();
    assert_eq!(db.seq().unwrap(),seq+2);
    assert_eq!(db.epoch().unwrap(),epoch);
    assert_eq!(db.entry("neighbor.bin").unwrap(),neighbor);
    assert!(db.pending().unwrap().is_none());
    assert_eq!(db.receipt(&a.mutation).unwrap(),Some(ack_a));
    assert_eq!(db.receipt(&b.mutation).unwrap(),Some(ack_b));
}
