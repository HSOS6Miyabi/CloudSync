use cloudsync::{index::Mutation,model::*,server::{Server,Upload,Missing},storage::{Policy,Version,Usage}};
use axum::{body::{Body,to_bytes},http::{Request,Method,StatusCode},Router};
use tower::ServiceExt;
use std::fs;
const TOKEN:&str="storage-test-token-123456";
async fn request(app:&Router,method:Method,uri:&str,data:Vec<u8>)->(StatusCode,Vec<u8>){
    let r=app.clone().oneshot(Request::builder().method(method).uri(uri).header("authorization",format!("Bearer {TOKEN}"))
        .header("content-type","application/json").body(Body::from(data)).unwrap()).await.unwrap();
    let answer=(r.status(),to_bytes(r.into_body(),64*1024*1024).await.unwrap().to_vec());
    // A failed test then shows why the server refused.
    if !answer.0.is_success(){eprintln!("{uri}: {} {}",answer.0,String::from_utf8_lossy(&answer.1));}
    answer
}
async fn upload(app:&Router,m:Mutation,bytes:&[u8])->StatusCode{
    let manifest=manifest(bytes).unwrap();
    let (status,b)=request(app,Method::POST,"/v1/upload",serde_json::to_vec(&Upload{mutation:m.clone(),manifest:manifest.clone()}).unwrap()).await;
    if !status.is_success(){return status;}
    let missing:Missing=serde_json::from_slice(&b).unwrap();
    for i in missing.missing{
        let c=&manifest.chunks[i];let data=bytes[c.offset as usize..c.offset as usize+c.len as usize].to_vec();
        assert_eq!(request(app,Method::PUT,&format!("/v1/upload/chunk?id={}&index={i}",m.id),data).await.0,StatusCode::NO_CONTENT);
    }
    request(app,Method::POST,"/v1/commit",serde_json::to_vec(&m).unwrap()).await.0
}
// Test-only Windows positive-fixture seed. Use the real ordinary upload path
// for these three initially missing files, not a default-owner import.
// No product helper/API or existing ACL is changed.
#[cfg(windows)]
async fn seed_owned_initial_history_source(s:&Server,app:&Router,root:&std::path::Path,path:&str,bytes:&[u8]){
    assert!(matches!(path,"target.bin"|"pinned"|"peer"));
    assert!(fs::symlink_metadata(root.join(path)).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound));
    let (epoch,seq)={
        let db=s.db.lock().unwrap();
        assert!(!db.entry(path).unwrap().exists()&&db.pending().unwrap().is_none());
        assert_eq!(cloudsync::storage::staging(&s.w).unwrap(),0);
        (db.epoch().unwrap(),db.seq().unwrap())
    };
    let m=Mutation{id:digest(format!("owned initial history fixture {path}").as_bytes()),path:path.into(),
        epoch:epoch.clone(),basis:0,entry:manifest(bytes).unwrap().entry()};
    assert_eq!(upload(app,m.clone(),bytes).await,StatusCode::OK);
    let db=s.db.lock().unwrap();let e=db.entry(path).unwrap();
    assert_eq!(db.seq().unwrap(),seq+1);assert_eq!(db.epoch().unwrap(),epoch);
    assert!(db.pending().unwrap().is_none());
    assert_eq!(db.receipt(&m).unwrap(),Some(e.wire()));
    assert_eq!(e.hash,digest(bytes));assert_eq!(e.size,bytes.len() as u64);
    assert!(!e.file_key.is_empty());assert_eq!(cloudsync::cloud::file_id(&root.join(path)).unwrap(),e.file_key);
    assert_eq!(fs::read(root.join(path)).unwrap(),bytes);
    assert!(cloudsync::storage::list(&db,Some(path),None,8).unwrap().is_empty());
    assert_eq!(cloudsync::storage::staging(&s.w).unwrap(),0);
    let usage=cloudsync::storage::usage(&s.w,&db).unwrap();
    assert_eq!(usage.history_bytes,0);assert_eq!(usage.staging_bytes,0);assert_eq!(usage.unmanaged_bytes,0);
}

#[tokio::test]
async fn history_restore_and_quotas(){
    let t=tempfile::tempdir().unwrap();let root=t.path().join("root");fs::create_dir(&root).unwrap();
    fs::write(root.join("file"),b"original").unwrap();
    let policy=Policy{workspace_bytes:64,staging_bytes:32,..Policy::default()};
    let s=Server::open_with_policy(&root,&t.path().join("state"),TOKEN.into(),policy.clone()).unwrap();let app=s.router();
    let epoch=s.db.lock().unwrap().epoch().unwrap();
    let old=s.db.lock().unwrap().entry("file").unwrap();
    let new=b"updated";
    let m=Mutation{id:digest(b"replace"),path:"file".into(),epoch:epoch.clone(),basis:old.revision,entry:manifest(&new[..]).unwrap().entry()};
    assert_eq!(upload(&app,m,new).await,StatusCode::OK);
    let (status,b)=request(&app,Method::GET,"/v1/history?path=file",vec![]).await;
    assert_eq!(status,StatusCode::OK);
    let rows:Vec<Version>=serde_json::from_slice(&b).unwrap();assert_eq!(rows.len(),1);assert_eq!(rows[0].entry.hash,digest(b"original"));
    let (status,b)=request(&app,Method::GET,&format!("/v1/history/file?id={}",rows[0].id),vec![]).await;
    assert_eq!(status,StatusCode::OK);assert_eq!(b,b"original");
    let rev=s.db.lock().unwrap().entry("file").unwrap().revision;
    let body=serde_json::json!({"id":rows[0].id,"operation":digest(b"restore"),"epoch":epoch,"basis":rev,"path":"file"});
    assert_eq!(request(&app,Method::POST,"/v1/history/restore",serde_json::to_vec(&body).unwrap()).await.0,StatusCode::OK);
    assert_eq!(fs::read(root.join("file")).unwrap(),b"original");
    let (_,b)=request(&app,Method::GET,"/v1/usage",vec![]).await;let used:Usage=serde_json::from_slice(&b).unwrap();assert_eq!(used.live_bytes,8);assert_eq!(used.history_bytes,15);
    let data=vec![3;40];
    let m=Mutation{id:digest(b"too much staging"),path:"large".into(),epoch:s.db.lock().unwrap().epoch().unwrap(),basis:0,entry:manifest(&data[..]).unwrap().entry()};
    assert!(!upload(&app,m,&data).await.is_success());assert!(!root.join("large").exists());
    let data=vec![4;60];
    let m=Mutation{id:digest(b"too much live"),path:"large".into(),epoch:s.db.lock().unwrap().epoch().unwrap(),basis:0,entry:manifest(&data[..]).unwrap().entry()};
    assert!(!upload(&app,m,&data).await.is_success());
    let db=s.db.lock().unwrap();
    let ids=cloudsync::storage::list(&db,None,None,100).unwrap();
    assert_eq!(ids.len(),2);
    let changed=s.w.work.join(format!("retired-{}",ids[0].id));fs::write(&changed,b"late external writer").unwrap();
    let policy=Policy{history_days:0,history_bytes:1,..policy};
    cloudsync::storage::prune_history(&s.w,&db,&policy).unwrap();
    assert!(changed.exists(),"changed retired file must be retained");
}

#[tokio::test]
async fn webdav_overwrites_and_deletions_retain_versions(){
    let t=tempfile::tempdir().unwrap();let root=t.path().join("root");fs::create_dir(&root).unwrap();
    fs::write(root.join("file"),b"before dav").unwrap();
    let s=Server::open(&root,&t.path().join("state"),TOKEN.into()).unwrap();let app=s.router();
    let r=app.clone().oneshot(Request::builder().method(Method::PUT).uri("/dav/file").header("authorization",format!("Bearer {TOKEN}")).header("content-length","9").body(Body::from("after dav")).unwrap()).await.unwrap();
    assert!(r.status().is_success());
    let r=app.clone().oneshot(Request::builder().method(Method::DELETE).uri("/dav/file").header("authorization",format!("Bearer {TOKEN}")).body(Body::empty()).unwrap()).await.unwrap();
    assert!(r.status().is_success());assert!(!root.join("file").exists());
    let (_,b)=request(&app,Method::GET,"/v1/history?path=file",vec![]).await;
    let rows:Vec<Version>=serde_json::from_slice(&b).unwrap();assert_eq!(rows.len(),2);
    assert!(rows.iter().any(|v|v.entry.hash==digest(b"before dav")));
    assert!(rows.iter().any(|v|v.entry.hash==digest(b"after dav")));
}


#[tokio::test]
async fn native_concurrent_commits_share_one_remaining_quota_slot() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("root");
    let state = t.path().join("state");
    fs::create_dir(&root).unwrap();
    let names = ["a.bin", "b.bin"];
    let original = [*b"a-before", *b"b-before"];
    let updated = [[b'A'; 16], [b'B'; 16]];
    for i in 0..2 {
        fs::write(root.join(names[i]), original[i]).unwrap();
    }
    let policy = Policy { workspace_bytes: 24, staging_bytes: 64, ..Policy::default() };
    let s = Server::open_with_policy(&root, &state, TOKEN.into(), policy.clone()).unwrap();
    let app = s.router();
    let manifests = updated.each_ref().map(|bytes| manifest(&bytes[..]).unwrap());
    let (initial_seq, mutations) = {
        let db = s.db.lock().unwrap();
        let epoch = db.epoch().unwrap();
        let mutations: [Mutation; 2] = std::array::from_fn(|i| {
            let prior = db.entry(names[i]).unwrap();
            assert_eq!(prior.hash, digest(&original[i]));
            Mutation {
                id: digest(names[i].as_bytes()),
                path: names[i].into(),
                epoch: epoch.clone(),
                basis: prior.revision,
                entry: manifests[i].entry(),
            }
        });
        (db.seq().unwrap(), mutations)
    };

    // Both ordinary updates are fully staged before either contends for live quota.
    for i in 0..2 {
        let u = Upload { mutation: mutations[i].clone(), manifest: manifests[i].clone() };
        let (status, body) =
            request(&app, Method::POST, "/v1/upload", serde_json::to_vec(&u).unwrap()).await;
        assert_eq!(status, StatusCode::OK);
        let missing: Missing = serde_json::from_slice(&body).unwrap();
        assert_eq!(missing.missing.len(), manifests[i].chunks.len());
        assert!(!missing.missing.is_empty() && missing.committed.is_none());
        for j in missing.missing {
            let c = &manifests[i].chunks[j];
            let from = c.offset as usize;
            let data = updated[i][from..from + c.len as usize].to_vec();
            let uri = format!("/v1/upload/chunk?id={}&index={j}", mutations[i].id);
            assert_eq!(request(&app, Method::PUT, &uri, data).await.0, StatusCode::NO_CONTENT);
        }
        assert_eq!(fs::read(root.join(names[i])).unwrap(), original[i].to_vec());
    }
    let (status, body) = request(&app, Method::GET, "/v1/usage", vec![]).await;
    assert_eq!(status, StatusCode::OK);
    let staged: Usage = serde_json::from_slice(&body).unwrap();
    assert_eq!((staged.live_bytes, staged.history_bytes, staged.staging_bytes), (16, 0, 32));

    let barrier = tokio::sync::Barrier::new(2);
    let submit = |i: usize| {
        let app = &app;
        let barrier = &barrier;
        let m = &mutations[i];
        async move {
            barrier.wait().await;
            request(app, Method::POST, "/v1/commit", serde_json::to_vec(m).unwrap()).await
        }
    };
    let (one, two) = tokio::join!(submit(0), submit(1));
    let replies = [one, two];
    let wins = replies.iter().filter(|r| r.0 == StatusCode::OK).count();
    assert_eq!(wins, 1, "commit statuses: {:?}", [replies[0].0, replies[1].0]);
    let winner = if replies[0].0 == StatusCode::OK { 0 } else { 1 };
    let loser = 1 - winner;
    assert_eq!(replies[loser].0, StatusCode::CONFLICT);
    assert!(
        String::from_utf8_lossy(&replies[loser].1).contains("workspace storage quota exceeded"),
        "failed commit must identify live quota: {:?}",
        replies[loser]
    );
    let committed: Entry = serde_json::from_slice(&replies[winner].1).unwrap();
    assert_eq!(committed.hash, digest(&updated[winner]));
    let read_history = |i: usize| format!("/v1/history?path={}", names[i]);
    let (status, body) = request(&app, Method::GET, &read_history(winner), vec![]).await;
    assert_eq!(status, StatusCode::OK);
    let retained: Vec<Version> = serde_json::from_slice(&body).unwrap();
    assert_eq!(retained.len(), 1);
    assert_eq!(retained[0].entry.hash, digest(&original[winner]));
    let version_id = retained[0].id.clone();

    async fn assert_outcome(
        s: &Server, app: &Router, root: &std::path::Path, names: &[&str; 2],
        original: &[[u8; 8]; 2], updated: &[[u8; 16]; 2], mutations: &[Mutation; 2],
        winner: usize, seq: u64, committed: &Entry, version_id: &str,
    ) {
        let loser = 1 - winner;
        assert_eq!(fs::read(root.join(names[winner])).unwrap(), updated[winner].to_vec());
        assert_eq!(fs::read(root.join(names[loser])).unwrap(), original[loser].to_vec());
        {
            let db = s.db.lock().unwrap();
            assert_eq!(db.seq().unwrap(), seq);
            assert!(db.pending().unwrap().is_none());
            assert_eq!(db.entry(names[winner]).unwrap().wire(), committed.clone());
            let unchanged = db.entry(names[loser]).unwrap();
            assert_eq!(unchanged.hash, digest(&original[loser]));
            assert_eq!(unchanged.revision, mutations[loser].basis);
            assert_eq!(db.receipt(&mutations[winner]).unwrap().as_ref(), Some(committed));
            assert!(db.receipt(&mutations[loser]).unwrap().is_none());
        }
        let (status, body) = request(app, Method::GET, "/v1/usage", vec![]).await;
        assert_eq!(status, StatusCode::OK);
        let used: Usage = serde_json::from_slice(&body).unwrap();
        assert_eq!((used.live_bytes, used.history_bytes), (24, 8));
        for i in 0..2 {
            let path = format!("/v1/history?path={}", names[i]);
            let (status, body) = request(app, Method::GET, &path, vec![]).await;
            assert_eq!(status, StatusCode::OK);
            let history: Vec<Version> = serde_json::from_slice(&body).unwrap();
            if i == winner {
                assert_eq!(history.len(), 1);
                assert_eq!(history[0].id, version_id);
                assert_eq!(history[0].entry.hash, digest(&original[i]));
            } else {
                assert!(history.is_empty(), "refused write created false history");
            }
        }
        let uri = format!("/v1/history/file?id={version_id}");
        let (status, body) = request(app, Method::GET, &uri, vec![]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, original[winner].to_vec());
    }
    let seq = initial_seq + 1;
    assert_outcome(&s, &app, &root, &names, &original, &updated, &mutations,
                   winner, seq, &committed, &version_id).await;
    drop(app);
    drop(s);
    let s = Server::open_with_policy(&root, &state, TOKEN.into(), policy).unwrap();
    let app = s.router();
    assert_outcome(&s, &app, &root, &names, &original, &updated, &mutations,
                   winner, seq, &committed, &version_id).await;

    let (status, body) = request(&app, Method::POST, "/v1/commit",
                                  serde_json::to_vec(&mutations[winner]).unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Entry>(&body).unwrap(), committed);
    let (status, body) = request(&app, Method::POST, "/v1/commit",
                                  serde_json::to_vec(&mutations[loser]).unwrap()).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(String::from_utf8_lossy(&body).contains("workspace storage quota exceeded"));
    assert_outcome(&s, &app, &root, &names, &original, &updated, &mutations,
                   winner, seq, &committed, &version_id).await;
}


#[tokio::test]
async fn history_restore_stage_quota_failure_preserves_live_history_and_retry_identity() {
    let parent=std::env::var_os("CLOUDSYNC_DEFENSIVE_LOCAL_TEST_PARENT")
        .expect("runner must nominate an existing disposable local test parent");
    let parent=std::path::PathBuf::from(parent);
    assert!(parent.is_absolute());
    #[cfg(windows)] {
        use std::os::windows::fs::MetadataExt;
        assert!(parent.components().next().unwrap().as_os_str().to_string_lossy().eq_ignore_ascii_case("D:"));
        for p in parent.ancestors() {
            let m=fs::symlink_metadata(p).unwrap();
            assert!(m.is_dir() && m.file_attributes() & 0x400 == 0);
        }
    }
    let t=tempfile::Builder::new().prefix("qrestore-").tempdir_in(parent).unwrap();
    let root=t.path().join("root");
    let state=t.path().join("idx");
    fs::create_dir(&root).unwrap();

    const TARGET:&str="target.bin";
    const NEIGHBOR:&str="neighbor.bin";
    const OCCUPIED:&str="capacity.bin";
    let prior=b"oldbytes";
    let current=b"newcopy";
    let adjacent=b"neighbor";
    let allocation=b"unrelated-stage!";
    assert_eq!((prior.len(),current.len(),allocation.len()),(8,7,16));
    #[cfg(not(windows))]
    fs::write(root.join(TARGET),prior).unwrap();
    fs::write(root.join(NEIGHBOR),adjacent).unwrap();
    fn owned_file_id(path: &std::path::Path) -> String {
        let m=fs::symlink_metadata(path).unwrap();
        assert!(m.is_file()&&!m.file_type().is_symlink());
        #[cfg(windows)] {
            use std::os::windows::fs::MetadataExt;
            assert_eq!(m.file_attributes()&0x400,0);
            cloudsync::cloud::file_id(path).unwrap()
        }
        #[cfg(unix)] {
            use std::os::unix::fs::MetadataExt;
            format!("{}:{}",m.dev(),m.ino())
        }
        #[cfg(not(any(windows,unix)))]
        panic!("fixture physical file identity unavailable")
    }
    #[cfg(not(windows))]
    let original_owner_id=owned_file_id(&root.join(TARGET));
    let neighbor_owner_id=owned_file_id(&root.join(NEIGHBOR));
    let neighbor_time=fs::metadata(root.join(NEIGHBOR)).unwrap().modified().unwrap();
    let policy=Policy{workspace_bytes:64,staging_bytes:16,..Policy::default()};
    let s=Server::open_with_policy(&root,&state,TOKEN.into(),policy.clone()).unwrap();
    let app=s.router();
    #[cfg(windows)]
    seed_owned_initial_history_source(&s,&app,&root,TARGET,prior).await;
    #[cfg(windows)]
    let original_owner_id=owned_file_id(&root.join(TARGET));

    let (epoch, base)={
        let db=s.db.lock().unwrap();
        (db.epoch().unwrap(),db.entry(TARGET).unwrap())
    };
    let replace=Mutation{id:digest(b"quota-restore-replace"),path:TARGET.into(),
        epoch:epoch.clone(),basis:base.revision,entry:manifest(&current[..]).unwrap().entry()};
    assert_eq!(upload(&app,replace,current).await,StatusCode::OK);
    let list_path="/v1/history?path=target.bin";
    let (status,body)=request(&app,Method::GET,list_path,vec![]).await;
    assert_eq!(status,StatusCode::OK);
    let history:Vec<Version>=serde_json::from_slice(&body).unwrap();
    assert_eq!(history.len(),1);
    let history_bytes=body;
    let original=&history[0];
    assert_eq!(original.entry.hash,digest(prior));
    let history_path=format!("/v1/history/file?id={}",original.id);
    let history_disk=s.w.work.join(format!("retired-{}",original.id));
    let history_mtime=fs::metadata(&history_disk).unwrap().modified().unwrap();
    #[cfg(windows)] let history_identity=cloudsync::cloud::file_id(&history_disk).unwrap();
    let history_owner_id=owned_file_id(&history_disk);
    assert_ne!(history_owner_id,original_owner_id,"independent history must not be the original rollback");
    let (before,before_entry,neighbor_entry)={
        let db=s.db.lock().unwrap();
        (db.seq().unwrap(),db.entry(TARGET).unwrap(),db.entry(NEIGHBOR).unwrap())
    };
    assert_eq!(before_entry.hash,digest(current));
    let current_owner_id=owned_file_id(&root.join(TARGET));
    assert_ne!(current_owner_id,original_owner_id);
    assert_ne!(current_owner_id,history_owner_id);
    let restore=Mutation{id:digest(b"quota-restore-same-operation"),path:TARGET.into(),
        epoch:epoch.clone(),basis:before_entry.revision,entry:original.entry.clone()};
    let restore_request=serde_json::to_vec(&serde_json::json!({
        "id":original.id,"operation":restore.id,"epoch":epoch,
        "basis":restore.basis,"path":TARGET
    })).unwrap();

    // A normal authenticated upload fully occupies all 16 logical staging bytes.
    // Actual disk capacity and data outside the fixture are never changed.
    let data=manifest(&allocation[..]).unwrap();
    let reserve=Mutation{id:digest(b"quota-restore-legitimate-staging"),path:OCCUPIED.into(),
        epoch:restore.epoch.clone(),basis:0,entry:data.entry()};
    let upload_body=serde_json::to_vec(&Upload{mutation:reserve.clone(),manifest:data.clone()}).unwrap();
    let (status,body)=request(&app,Method::POST,"/v1/upload",upload_body.clone()).await;
    assert_eq!(status,StatusCode::OK);
    let missing:Missing=serde_json::from_slice(&body).unwrap();
    assert!(missing.committed.is_none() && !missing.missing.is_empty());
    for i in missing.missing {
        let chunk=&data.chunks[i];
        let begin=chunk.offset as usize;
        let end=begin+chunk.len as usize;
        let path=format!("/v1/upload/chunk?id={}&index={i}",reserve.id);
        assert_eq!(request(&app,Method::PUT,&path,allocation[begin..end].to_vec()).await.0,StatusCode::NO_CONTENT);
    }
    let (status,body)=request(&app,Method::POST,"/v1/upload",upload_body.clone()).await;
    assert_eq!(status,StatusCode::OK);
    let complete:Missing=serde_json::from_slice(&body).unwrap();
    assert!(complete.missing.is_empty() && complete.committed.is_none());
    let work_bytes=|s:&Server| {
        let mut artifacts=std::collections::BTreeMap::new();
        for entry in fs::read_dir(&s.w.work).unwrap() {
            let entry=entry.unwrap();
            let name=entry.file_name().into_string().unwrap();
            if ["upload-","restore-","retired-","history-copy-","meta-","download-"].iter().any(|prefix|name.starts_with(*prefix)){
                let meta=fs::symlink_metadata(entry.path()).unwrap();
                assert!(meta.is_file()&&!meta.file_type().is_symlink()&&meta.len()<=64*1024,"fixture artifact namespace changed: {name}");
                #[cfg(windows)] {
                    use std::os::windows::fs::MetadataExt;
                    assert_eq!(meta.file_attributes()&0x400,0,"fixture artifact must not be a reparse point");
                }
                artifacts.insert(name,fs::read(entry.path()).unwrap());
            }
        }
        artifacts
    };
    // Distinguish the indexed independent version from the original rollback,
    // which remains an unmanaged on-disk object after the normal first commit.
    // Classify it by old physical identity AND the journal's history-id derivation,
    // not by count or content alone. No fixture artifact is removed.
    let observed=work_bytes(&s);
    let rollback:Vec<_>=observed.keys().filter_map(|name|{
        let id=name.strip_prefix("retired-")?;
        if id==original.id.as_str()||id.len()!=32||!id.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()){
            return None
        }
        let independent=digest(format!("cloudsync-independent-history-v1:{id}").as_bytes());
        (independent.get(..32)==Some(original.id.as_str())).then_some(name.clone())
    }).collect();
    assert_eq!(rollback.len(),1,"one independently attributable original rollback");
    let rollback_disk=s.w.work.join(&rollback[0]);
    assert_eq!(owned_file_id(&rollback_disk),original_owner_id);
    let expected_artifacts=std::collections::BTreeMap::from([
        (rollback[0].clone(),prior.to_vec()),
        (format!("retired-{}",original.id),prior.to_vec()),
        (format!("upload-{}",reserve.id),allocation.to_vec()),
    ]);
    assert_eq!(observed,expected_artifacts,"only exact original rollback/history and this reserve data");
    let description:Vec<u8>=rusqlite::Connection::open(s.w.state.join("state.db")).unwrap()
        .query_row("SELECT descriptor FROM server_upload_intents WHERE id=?1",[&reserve.id],|r|r.get(0)).unwrap();
    assert_eq!(description,upload_body);
    let assert_initial_ids=||{
        assert_eq!(owned_file_id(&rollback_disk),original_owner_id);
        assert_eq!(owned_file_id(&history_disk),history_owner_id);
        assert_eq!(owned_file_id(&root.join(TARGET)),current_owner_id);
        assert_eq!(owned_file_id(&root.join(NEIGHBOR)),neighbor_owner_id);
    };
    assert_initial_ids();
    let usage=request(&app,Method::GET,"/v1/usage",vec![]).await;
    assert_eq!(usage.0,StatusCode::OK);
    let usage:Usage=serde_json::from_slice(&usage.1).unwrap();
    assert_eq!((usage.live_bytes,usage.history_bytes,usage.staging_bytes,usage.unmanaged_bytes),(15,8,16,8));

    async fn rejected_and_preserved(
        s:&Server, app:&Router, call:&[u8], target:&str, neighbor:&str, vacant:&str,
        sequences:u64, live:&Entry, adjacent:&Entry, restore:&Mutation,reserve:&Mutation,
        neighbor_time:std::time::SystemTime, expected_list:&[u8], history_path:&str
    ) {
        let (status,error)=request(app,Method::POST,"/v1/history/restore",call.to_vec()).await;
        assert_eq!(status,StatusCode::CONFLICT);
        assert!(String::from_utf8(error).unwrap().contains("staging storage quota exceeded"));
        let space=request(app,Method::GET,"/v1/usage",vec![]).await;
        assert_eq!(space.0,StatusCode::OK);
        let actual:Usage=serde_json::from_slice(&space.1).unwrap();
        assert_eq!((actual.live_bytes,actual.history_bytes,actual.staging_bytes,actual.unmanaged_bytes),(15,8,16,8));
        assert_eq!(request(app,Method::GET,"/v1/history?path=target.bin",vec![]).await,
                   (StatusCode::OK,expected_list.to_vec()));
        assert_eq!(request(app,Method::GET,history_path,vec![]).await,
                   (StatusCode::OK,b"oldbytes".to_vec()));
        let db=s.db.lock().unwrap();
        assert_eq!(db.seq().unwrap(),sequences);
        assert_eq!(db.entry(target).unwrap(),*live);
        assert_eq!(db.entry(neighbor).unwrap(),*adjacent);
        assert!(db.pending().unwrap().is_none());
        assert!(db.receipt(restore).unwrap().is_none());
        assert!(db.receipt(reserve).unwrap().is_none());
        drop(db);
        assert_eq!(fs::read(s.w.root.join(target)).unwrap(),b"newcopy");
        assert_eq!(fs::read(s.w.root.join(neighbor)).unwrap(),b"neighbor");
        assert_eq!(fs::metadata(s.w.root.join(neighbor)).unwrap().modified().unwrap(),neighbor_time);
        assert!(!s.w.root.join(vacant).exists());
    }

    rejected_and_preserved(&s,&app,&restore_request,TARGET,NEIGHBOR,OCCUPIED,
        before,&before_entry,&neighbor_entry,&restore,&reserve,neighbor_time,&history_bytes,&history_path).await;
    assert_eq!(work_bytes(&s),expected_artifacts);
    assert_initial_ids();
    drop(app);drop(s);

    let s=Server::open_with_policy(&root,&state,TOKEN.into(),policy.clone()).unwrap();
    let app=s.router();
    rejected_and_preserved(&s,&app,&restore_request,TARGET,NEIGHBOR,OCCUPIED,
        before,&before_entry,&neighbor_entry,&restore,&reserve,neighbor_time,&history_bytes,&history_path).await;
    assert_eq!(work_bytes(&s),expected_artifacts);
    assert_initial_ids();
    let staged=request(&app,Method::POST,"/v1/upload",upload_body).await;
    assert_eq!(staged.0,StatusCode::OK);
    let still_complete:Missing=serde_json::from_slice(&staged.1).unwrap();
    assert!(still_complete.missing.is_empty() && still_complete.committed.is_none());
    // Windows publishes the staged file itself. Elsewhere a new file needs a
    // second allocation while its stage is held.
    let commit_body=serde_json::to_vec(&reserve).unwrap();
    let (status,error)=request(&app,Method::POST,"/v1/commit",commit_body).await;
    let (s,app)=if cfg!(windows){
        assert_eq!(status,StatusCode::OK,"{}",String::from_utf8_lossy(&error));
        (s,app)
    }else{
        assert_eq!(status,StatusCode::CONFLICT);
        assert!(String::from_utf8(error).unwrap().contains("staging storage quota exceeded"));
        assert_eq!(work_bytes(&s),expected_artifacts);
        assert_initial_ids();
        drop(app);drop(s);

        // Temporarily allow exactly one independent copy to complete the reserve.
        let publish_policy=Policy{staging_bytes:2*data.size,..policy.clone()};
        let s=Server::open_with_policy(&root,&state,TOKEN.into(),publish_policy).unwrap();
        let app=s.router();
        (s,app)
    };
    let committed=request(&app,Method::POST,"/v1/commit",serde_json::to_vec(&reserve).unwrap()).await;
    assert_eq!(committed.0,StatusCode::OK,"{}",String::from_utf8_lossy(&committed.1));
    assert_eq!(fs::read(root.join(OCCUPIED)).unwrap(),allocation);
    assert_eq!(s.db.lock().unwrap().seq().unwrap(),before+1);
    let space=request(&app,Method::GET,"/v1/usage",vec![]).await;
    assert_eq!(space.0,StatusCode::OK);
    let released:Usage=serde_json::from_slice(&space.1).unwrap();
    assert_eq!((released.live_bytes,released.history_bytes,released.staging_bytes,released.unmanaged_bytes),(31,8,0,8));
    assert_initial_ids();
    assert_eq!(fs::read(&rollback_disk).unwrap(),prior);
    // Retry the restore under the original quota after staging has been released.
    drop(app);drop(s);
    let s=Server::open_with_policy(&root,&state,TOKEN.into(),policy.clone()).unwrap();
    let app=s.router();
    let success=request(&app,Method::POST,"/v1/history/restore",restore_request.clone()).await;
    // This owned synthetic fixture already retains the response. Classify only
    // exact constant messages; never log a raw body, path, ID or credential.
    // A missing/unrecognized body cannot change the existing failing assertion.
    if success.0!=StatusCode::OK {
        let detail=if success.1.len()>4096{"body_oversize"}else{
            match success.1.as_slice(){
                b"managed directory must be owned by current user"=>"owner_current_user",
                body if body.starts_with(b"unsupported owner or ACL")=> "owner_or_acl",
                b"local ACL unavailable"|b"managed ACL not protected"|b"unsupported directory ACL"|
                b"cannot inspect directory ACL"|b"unexpected directory ACL entry"|b"invalid directory ACL SID"|
                b"managed directory ACL grants another principal"|b"managed directory has no owner permission"=> "private_acl",
                b"ordinary restore ACL cannot be preserved"|b"ordinary restore ACL changed"=> "restore_acl",
                b"staging storage quota exceeded"=> "staging_quota",
                b"workspace storage quota exceeded"=> "workspace_quota",
                b"stale revision"=> "stale_revision",
                b"remote history changed"=> "epoch_changed",
                b"local server change not yet indexed"|b"destination changed"=> "destination_changed",
                b"restore source content changed"|b"history rollback identity changed"|
                b"history source identity was not journaled"|b"history stage identity unavailable"|
                b"history copy is not independent"|b"published history is not independent"|
                b"retired version already exists"|b"cannot establish original version for history"=> "history_identity",
                b"pending operation"|b"restore journal changed before commit"|
                b"expected restore journal is missing or unbound"|b"restore operation identifier reused"=> "restore_journal",
                b""=> "body_empty",
                _=> "unrecognized",
            }
        };
        eprintln!("OWNED_QUOTA_RESTORE_RETRY_FAILURE status={} detail={detail}",success.0.as_u16());
    }
    assert_eq!(success.0,StatusCode::OK);
    let accepted:Entry=serde_json::from_slice(&success.1).unwrap();
    assert_eq!(accepted.hash,digest(prior));
    assert_eq!(fs::read(root.join(TARGET)).unwrap(),prior);
    assert_eq!(fs::read(root.join(NEIGHBOR)).unwrap(),adjacent);
    assert_eq!(fs::metadata(root.join(NEIGHBOR)).unwrap().modified().unwrap(),neighbor_time);
    assert_eq!(fs::read(&history_disk).unwrap(),prior);
    assert_eq!(fs::metadata(&history_disk).unwrap().modified().unwrap(),history_mtime);
    assert_eq!(owned_file_id(&history_disk),history_owner_id);
    assert_eq!(owned_file_id(&rollback_disk),original_owner_id);
    assert_eq!(fs::read(&rollback_disk).unwrap(),prior);
    let after_restore=request(&app,Method::GET,"/v1/usage",vec![]).await;
    assert_eq!(after_restore.0,StatusCode::OK);
    let after_restore:Usage=serde_json::from_slice(&after_restore.1).unwrap();
    assert_eq!((after_restore.live_bytes,after_restore.history_bytes,after_restore.staging_bytes,after_restore.unmanaged_bytes),(32,15,0,15));
    #[cfg(windows)] {
        assert_eq!(cloudsync::cloud::file_id(&history_disk).unwrap(),history_identity);
        assert_ne!(cloudsync::cloud::file_id(&root.join(TARGET)).unwrap(),history_identity);
    }
    let db=s.db.lock().unwrap();
    assert_eq!(db.seq().unwrap(),before+2);
    assert!(db.pending().unwrap().is_none());
    let (request_record,response):(String,String)=db.db.query_row("SELECT mutation,entry FROM receipts WHERE id=?1",[&restore.id],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
    let record:serde_json::Value=serde_json::from_str(&request_record).unwrap();
    assert_eq!(record["restore_receipt_v1"]["request"],serde_json::from_slice::<serde_json::Value>(&restore_request).unwrap());
    assert_eq!(record["restore_receipt_v1"]["mutation"],serde_json::to_value(&restore).unwrap());
    assert_eq!(serde_json::from_str::<Entry>(&response).unwrap(),accepted);
    assert!(db.receipt(&restore).is_err(),"ordinary receipt must not return a restore acknowledgement");
    let versions=cloudsync::storage::list(&db,Some(TARGET),None,100).unwrap();
    assert_eq!(versions.len(),2);
    assert!(versions.iter().any(|v|v.id==original.id&&v.entry.hash==digest(prior)));
    assert!(versions.iter().any(|v|v.id!=original.id&&v.entry.hash==digest(current)));
    drop(db);drop(app);drop(s);

    let s=Server::open_with_policy(&root,&state,TOKEN.into(),policy).unwrap();
    let app=s.router();
    let (status,reply)=request(&app,Method::POST,"/v1/history/restore",restore_request).await;
    assert_eq!(status,StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Entry>(&reply).unwrap(),accepted);
    assert_eq!(request(&app,Method::GET,&history_path,vec![]).await,(StatusCode::OK,prior.to_vec()));
    assert_eq!(fs::read(root.join(TARGET)).unwrap(),prior);
    assert_eq!(fs::read(root.join(OCCUPIED)).unwrap(),allocation);
    assert_eq!(fs::read(root.join(NEIGHBOR)).unwrap(),adjacent);
    let db=s.db.lock().unwrap();
    assert_eq!(db.seq().unwrap(),before+2);
    assert!(db.pending().unwrap().is_none());
    let receipt_count:i64=db.db.query_row("SELECT COUNT(*) FROM receipts WHERE id=?1",[&restore.id],|r|r.get(0)).unwrap();
    assert_eq!(receipt_count,1);
    assert_eq!(owned_file_id(&history_disk),history_owner_id);
    assert_eq!(owned_file_id(&rollback_disk),original_owner_id);
    assert_eq!(fs::read(&rollback_disk).unwrap(),prior);
    assert_eq!(cloudsync::storage::list(&db,Some(TARGET),None,100).unwrap().len(),2);
}

#[tokio::test]
async fn reopened_receipt_is_bound_to_the_original_operation(){
    let t=tempfile::tempdir().unwrap();
    let root=t.path().join("root");let state=t.path().join("state");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("file"),b"original").unwrap();
    fs::write(root.join("unrelated"),b"untouched").unwrap();
    let policy=Policy::default();
    let s=Server::open_with_policy(&root,&state,TOKEN.into(),policy.clone()).unwrap();
    let app=s.router();
    let epoch=s.db.lock().unwrap().epoch().unwrap();
    let old=s.db.lock().unwrap().entry("file").unwrap();
    let new=b"updated value";
    let mutation=Mutation{id:digest(b"ordinary persisted receipt fixture"),path:"file".into(),epoch:epoch.clone(),basis:old.revision,entry:manifest(&new[..]).unwrap().entry()};
    assert_eq!(upload(&app,mutation.clone(),new).await,StatusCode::OK);
    let (seq,receipt,count)={
        let db=s.db.lock().unwrap();
        let receipt=db.receipt(&mutation).unwrap().expect("normal commit must create a durable receipt");
        let count:i64=db.db.query_row("SELECT COUNT(*) FROM receipts",[],|r|r.get(0)).unwrap();
        (db.seq().unwrap(),serde_json::to_vec(&receipt).unwrap(),count)
    };
    assert_eq!(count,1);
    drop(app);drop(s);

    // A fresh server instance must recover the original acknowledgement.
    // A client-side operation identity collision is an error, not permission
    // to return the acknowledgement for a different operation.
    let reopened=Server::open_with_policy(&root,&state,TOKEN.into(),policy.clone()).unwrap();
    let mut mismatches=Vec::new();
    let mut other_path=mutation.clone();other_path.path="unrelated".into();mismatches.push(other_path);
    let mut other_basis=mutation.clone();other_basis.basis=other_basis.basis.saturating_add(1);mismatches.push(other_basis);
    let mut other_content=mutation.clone();other_content.entry=manifest(&b"different bytes"[..]).unwrap().entry();mismatches.push(other_content);
    let mut other_epoch=mutation.clone();other_epoch.epoch="different-synthetic-epoch".into();mismatches.push(other_epoch);
    {
        let db=reopened.db.lock().unwrap();
        assert_eq!(db.epoch().unwrap(),epoch);
        assert_eq!(db.seq().unwrap(),seq);
        assert_eq!(serde_json::to_vec(&db.receipt(&mutation).unwrap().unwrap()).unwrap(),receipt);
        for changed in &mismatches {
            assert!(db.receipt(changed).is_err(),"reused operation ID must not acknowledge different data");
        }
        assert_eq!(serde_json::to_vec(&db.receipt(&mutation).unwrap().unwrap()).unwrap(),receipt);
        assert_eq!(db.seq().unwrap(),seq);
        let after:i64=db.db.query_row("SELECT COUNT(*) FROM receipts",[],|r|r.get(0)).unwrap();
        assert_eq!(after,count);
    }
    assert_eq!(fs::read(root.join("file")).unwrap(),new);
    assert_eq!(fs::read(root.join("unrelated")).unwrap(),b"untouched");
}

#[tokio::test]
async fn aged_unclassified_stage_bytes_are_not_silently_deleted(){
    let t=tempfile::tempdir().unwrap();let root=t.path().join("root");let state=t.path().join("state");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("normal-file"),b"normal bytes").unwrap();
    let policy=Policy{staging_days:1,..Policy::default()};
    let s=Server::open_with_policy(&root,&state,TOKEN.into(),policy.clone()).unwrap();
    let upload=s.w.work.join(format!("upload-{}",digest(b"unclassified fixture")));
    let restore=s.w.work.join(format!("restore-{}",new_id()));
    fs::write(&upload,b"unclassified upload").unwrap();
    fs::write(&restore,b"unclassified restore").unwrap();
    let old=std::time::UNIX_EPOCH+std::time::Duration::from_secs(86400);
    fs::OpenOptions::new().write(true).open(&upload).unwrap().set_modified(old).unwrap();
    fs::OpenOptions::new().write(true).open(&restore).unwrap().set_modified(old).unwrap();
    assert!(s.db.lock().unwrap().pending().unwrap().is_none());
    s.refresh(true).unwrap();
    let app=s.router();
    let (status,raw)=request(&app,Method::GET,"/v1/usage",vec![]).await;
    assert_eq!(status,StatusCode::OK);
    let usage:Usage=serde_json::from_slice(&raw).unwrap();
    assert_eq!(usage.staging_bytes,(b"unclassified upload".len()+b"unclassified restore".len()) as u64);
    assert_eq!(fs::read(&upload).unwrap(),b"unclassified upload");
    assert_eq!(fs::read(&restore).unwrap(),b"unclassified restore");
    assert_eq!(fs::read(root.join("normal-file")).unwrap(),b"normal bytes");
    drop(app);drop(s);
    let reopen=Server::open_with_policy(&root,&state,TOKEN.into(),policy).unwrap();
    reopen.refresh(true).unwrap();
    assert_eq!(fs::read(&upload).unwrap(),b"unclassified upload");
    assert_eq!(fs::read(&restore).unwrap(),b"unclassified restore");
}

#[tokio::test]
async fn original_restore_receipt_remains_replayable_after_source_history_retention(){
    let t=tempfile::tempdir().unwrap();
    let root=t.path().join("root");let state=t.path().join("state");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("file"),b"original").unwrap();
    let policy=Policy::default();
    let s=Server::open_with_policy(&root,&state,TOKEN.into(),policy.clone()).unwrap();
    let app=s.router();
    let epoch=s.db.lock().unwrap().epoch().unwrap();
    let old=s.db.lock().unwrap().entry("file").unwrap();
    let new=b"updated";
    let m=Mutation{id:digest(b"ordinary version replacement"),path:"file".into(),epoch:epoch.clone(),basis:old.revision,entry:manifest(&new[..]).unwrap().entry()};
    assert_eq!(upload(&app,m,new).await,StatusCode::OK);
    let (status,raw)=request(&app,Method::GET,"/v1/history?path=file",vec![]).await;
    assert_eq!(status,StatusCode::OK);
    let history:Vec<Version>=serde_json::from_slice(&raw).unwrap();
    assert_eq!(history.len(),1);
    let restore=serde_json::to_vec(&serde_json::json!({"id":history[0].id,"operation":digest(b"ordinary separate restore"),"epoch":epoch,"basis":0,"path":"copy"})).unwrap();
    let (status,ack)=request(&app,Method::POST,"/v1/history/restore",restore.clone()).await;
    assert_eq!(status,StatusCode::OK);
    let seq=s.db.lock().unwrap().seq().unwrap();
    assert_eq!(fs::read(root.join("copy")).unwrap(),b"original");
    assert_eq!(fs::read(root.join("file")).unwrap(),new);
    drop(app);drop(s);
    // Here the fixture explicitly retains no retired history. The committed
    // copy and its durable operation receipt remain independent of retention.
    let reopen=Server::open_with_policy(&root,&state,TOKEN.into(),Policy{history_days:0,..policy}).unwrap();
    let app=reopen.router();
    let (status,raw)=request(&app,Method::GET,"/v1/history?path=file",vec![]).await;
    assert_eq!(status,StatusCode::OK);
    let remaining:Vec<Version>=serde_json::from_slice(&raw).unwrap();
    assert!(remaining.is_empty(),"fixture must actually retire the source history");
    let (status,replay)=request(&app,Method::POST,"/v1/history/restore",restore.clone()).await;
    assert_eq!(status,StatusCode::OK,"completed restore acknowledgement must not depend on source history retention");
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&ack).unwrap(),serde_json::from_slice::<serde_json::Value>(&replay).unwrap());
    assert_eq!(reopen.db.lock().unwrap().seq().unwrap(),seq);
    assert_eq!(fs::read(root.join("copy")).unwrap(),b"original");
    assert_eq!(fs::read(root.join("file")).unwrap(),new);
    let exact:serde_json::Value=serde_json::from_slice(&restore).unwrap();
    let (stored,original_entry):(String,String)=reopen.db.lock().unwrap().db.query_row(
        "SELECT mutation,entry FROM receipts WHERE id=?1",[exact["operation"].as_str().unwrap()],
        |r|Ok((r.get(0)?,r.get(1)?))).unwrap();
    let tagged:serde_json::Value=serde_json::from_str(&stored).unwrap();
    assert_eq!(tagged["restore_receipt_v1"]["request"],exact);
    assert_eq!(serde_json::from_str::<serde_json::Value>(&original_entry).unwrap(),
        serde_json::from_slice::<serde_json::Value>(&ack).unwrap());
    let ordinary:Mutation=serde_json::from_value(tagged["restore_receipt_v1"]["mutation"].clone()).unwrap();
    let (status,_)=request(&app,Method::POST,"/v1/commit",serde_json::to_vec(&ordinary).unwrap()).await;
    assert_eq!(status,StatusCode::CONFLICT);
    let up=Upload{mutation:ordinary,manifest:manifest(&b"original"[..]).unwrap()};
    let (status,_)=request(&app,Method::POST,"/v1/upload",serde_json::to_vec(&up).unwrap()).await;
    assert_eq!(status,StatusCode::CONFLICT);
    for (field,value) in [("id",serde_json::json!(new_id())),("path",serde_json::json!("other")),
        ("basis",serde_json::json!(1)),("epoch",serde_json::json!(new_id()))] {
        let mut changed=exact.clone();changed[field]=value;
        assert_eq!(request(&app,Method::POST,"/v1/history/restore",serde_json::to_vec(&changed).unwrap()).await.0,StatusCode::CONFLICT);
    }
    let unauth=app.clone().oneshot(Request::builder().method(Method::POST).uri("/v1/history/restore")
        .header("content-type","application/json").body(Body::from(restore.clone())).unwrap()).await.unwrap();
    assert_eq!(unauth.status(),StatusCode::UNAUTHORIZED);
    assert_eq!(reopen.db.lock().unwrap().seq().unwrap(),seq);
    assert!(!root.join("other").exists());
    let after=reopen.db.lock().unwrap().entry("copy").unwrap();
    let later=b"a later ordinary edit of the copy";
    let edit=Mutation{id:digest(b"later ordinary edit"),path:"copy".into(),
        epoch:reopen.db.lock().unwrap().epoch().unwrap(),basis:after.revision,entry:manifest(&later[..]).unwrap().entry()};
    assert_eq!(upload(&app,edit,later).await,StatusCode::OK);
    let advanced=reopen.db.lock().unwrap().seq().unwrap();
    assert!(advanced>seq);
    let (status,old_ack)=request(&app,Method::POST,"/v1/history/restore",restore.clone()).await;
    assert_eq!(status,StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Entry>(&old_ack).unwrap(),serde_json::from_slice::<Entry>(&ack).unwrap());
    assert_eq!(reopen.db.lock().unwrap().seq().unwrap(),advanced);
    assert_eq!(fs::read(root.join("copy")).unwrap(),later);
    assert_eq!(fs::read(root.join("file")).unwrap(),new);
    // A new-tag row with an unexpected inner field is not a valid v1 receipt.
    let damaged=stored.replacen(r#""mutation":{"#,r#""mutation":{"unexpected":false,"#,1);
    assert_ne!(damaged,stored);
    reopen.db.lock().unwrap().db.execute("UPDATE receipts SET mutation=?1 WHERE id=?2",
        rusqlite::params![damaged,exact["operation"].as_str().unwrap()]).unwrap();
    assert_eq!(request(&app,Method::POST,"/v1/history/restore",restore).await.0,StatusCode::CONFLICT);
    assert_eq!(reopen.db.lock().unwrap().seq().unwrap(),advanced);
    assert_eq!(fs::read(root.join("copy")).unwrap(),later);
}

#[tokio::test]
async fn historical_restore_ack_replay_preserves_renamed_deleted_and_recreated_destination(){
    let temp=tempfile::tempdir().unwrap();
    let root=temp.path().join("root");let state=temp.path().join("state");
    fs::create_dir(&root).unwrap();
    let original=b"synthetic original history";let updated=b"synthetic updated source";
    let recreated=b"synthetic independently recreated destination";let neighbor=b"synthetic neighbor";
    fs::write(root.join("source"),original).unwrap();
    fs::write(root.join("neighbor"),neighbor).unwrap();
    let policy=Policy::default();
    let server=Server::open_with_policy(&root,&state,TOKEN.into(),policy.clone()).unwrap();
    let app=server.router();
    let (epoch,old)={let db=server.db.lock().unwrap();(db.epoch().unwrap(),db.entry("source").unwrap())};
    let m=Mutation{id:digest(b"historical restore fixture source edit"),path:"source".into(),epoch:epoch.clone(),
        basis:old.revision,entry:manifest(&updated[..]).unwrap().entry()};
    assert_eq!(upload(&app,m,updated).await,StatusCode::OK);
    let(status,raw)=request(&app,Method::GET,"/v1/history?path=source",vec![]).await;
    assert_eq!(status,StatusCode::OK);
    let history:Vec<Version>=serde_json::from_slice(&raw).unwrap();
    assert_eq!(history.len(),1);
    let restore=serde_json::to_vec(&serde_json::json!({"id":history[0].id,
        "operation":digest(b"historical restore fixture exact operation"),"epoch":epoch,"basis":0,"path":"copy"})).unwrap();
    let(status,ack)=request(&app,Method::POST,"/v1/history/restore",restore.clone()).await;
    assert_eq!(status,StatusCode::OK);
    let historical:Entry=serde_json::from_slice(&ack).unwrap();
    assert_eq!(historical.hash,digest(original));
    assert_eq!(fs::read(root.join("copy")).unwrap(),original);
    drop(app);drop(server);

    // Only these three ordinary actions modify this owned fixture. Retrying
    // the same committed request afterward is just a historical acknowledgement.
    for phase in 0..3{
        match phase{
            0=>fs::rename(root.join("copy"),root.join("renamed")).unwrap(),
            1=>fs::remove_file(root.join("renamed")).unwrap(),
            2=>fs::write(root.join("copy"),recreated).unwrap(),
            _=>unreachable!(),
        }
        let server=Server::open_with_policy(&root,&state,TOKEN.into(),policy.clone()).unwrap();
        let app=server.router();
        let(seq,copy_before,renamed_before)={
            let db=server.db.lock().unwrap();
            (db.seq().unwrap(),db.entry("copy").unwrap(),db.entry("renamed").unwrap())
        };
        assert_eq!(copy_before.exists(),phase==2);
        assert_eq!(renamed_before.exists(),phase==0);
        if phase==2{assert_eq!(copy_before.hash,digest(recreated));}
        if phase==0{assert_eq!(renamed_before.hash,digest(original));}
        let(status,replay)=request(&app,Method::POST,"/v1/history/restore",restore.clone()).await;
        assert_eq!(status,StatusCode::OK);
        assert_eq!(serde_json::from_slice::<Entry>(&replay).unwrap(),historical);
        let db=server.db.lock().unwrap();
        assert_eq!(db.seq().unwrap(),seq);
        assert_eq!(db.entry("copy").unwrap(),copy_before);
        assert_eq!(db.entry("renamed").unwrap(),renamed_before);
        assert!(db.pending().unwrap().is_none());drop(db);
        assert_eq!(fs::read(root.join("source")).unwrap(),updated);
        assert_eq!(fs::read(root.join("neighbor")).unwrap(),neighbor);
        if phase==2{assert_eq!(fs::read(root.join("copy")).unwrap(),recreated);}
        else{assert!(matches!(fs::symlink_metadata(root.join("copy")),Err(e) if e.kind()==std::io::ErrorKind::NotFound));}
        if phase==0{assert_eq!(fs::read(root.join("renamed")).unwrap(),original);}
        else{assert!(matches!(fs::symlink_metadata(root.join("renamed")),Err(e) if e.kind()==std::io::ErrorKind::NotFound));}
    }
}

async fn do_restore_receipt_late_failure()->(tempfile::TempDir,Vec<u8>,String,u64,String){
    let t=tempfile::tempdir().unwrap();let root=t.path().join("root");let state=t.path().join("idx");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("file"),b"recoverable original").unwrap();
    let s=Server::open_with_policy(&root,&state,TOKEN.into(),Policy::default()).unwrap();
    let app=s.router();
    let (epoch,old)={let db=s.db.lock().unwrap();(db.epoch().unwrap(),db.entry("file").unwrap())};
    let new=b"later source version";
    let m=Mutation{id:digest(b"separate upload for restore test"),path:"file".into(),epoch:epoch.clone(),basis:old.revision,entry:manifest(&new[..]).unwrap().entry()};
    assert_eq!(upload(&app,m,new).await,StatusCode::OK);
    let (seq,basis,history)={let db=s.db.lock().unwrap();
        (db.seq().unwrap(),db.entry("file").unwrap().revision,cloudsync::storage::list(&db,Some("file"),None,5).unwrap())};
    assert_eq!(history.len(),1);
    let operation=digest(b"typed restore receipt abort fixture");
    // Intentionally omitted destination; the server must preserve that choice.
    let body=serde_json::to_vec(&serde_json::json!({"id":history[0].id,"operation":operation,"epoch":epoch,"basis":basis})).unwrap();
    s.db.lock().unwrap().db.execute_batch("CREATE TEMP TRIGGER restore_sink_fail BEFORE INSERT ON main.receipts BEGIN SELECT RAISE(ABORT,'synthetic restore receipt insertion blocked'); END;").unwrap();
    let (status,response)=request(&app,Method::POST,"/v1/history/restore",body.clone()).await;
    assert_eq!(status,StatusCode::CONFLICT);
    assert!(String::from_utf8(response).unwrap().contains("synthetic restore receipt insertion blocked"));
    assert_eq!(fs::read(root.join("file")).unwrap(),b"recoverable original");
    let saved={
        let db=s.db.lock().unwrap();
        assert_eq!(db.seq().unwrap(),seq);
        assert_eq!(db.entry("file").unwrap().revision,basis);
        assert!(db.pending().unwrap().is_some());
        let count:i64=db.db.query_row("SELECT COUNT(*) FROM receipts WHERE id=?1",[&operation],|r|r.get(0)).unwrap();
        assert_eq!(count,0,"failed transaction must not acknowledge restore");
        assert_eq!(cloudsync::storage::list(&db,Some("file"),None,5).unwrap().len(),1);
        let text:String=db.db.query_row("SELECT value FROM meta WHERE key='pending'",[],|r|r.get(0)).unwrap();
        let journal:serde_json::Value=serde_json::from_str(&text).unwrap();
        assert_eq!(journal["restore_pending_v1"]["request"]["id"],history[0].id);
        assert!(journal["restore_pending_v1"]["request"]["path"].is_null());
        text
    };
    drop(app);drop(s);
    (t,body,operation,seq,saved)
}

#[tokio::test]
async fn restore_receipt_sqlite_insert_failure_recovers_default_path_and_keeps_locks(){
    let (t,body,operation,seq,_)=do_restore_receipt_late_failure().await;
    let root=t.path().join("root");let state=t.path().join("idx");
    #[cfg(windows)]
    let initial_file_id=cloudsync::cloud::file_id(&root.join("file")).unwrap();
    let s=Server::open_with_policy(&root,&state,TOKEN.into(),Policy{history_days:0,..Policy::default()}).unwrap();
    let app=s.router();
    assert_eq!(fs::read(root.join("file")).unwrap(),b"recoverable original");
    #[cfg(windows)]
    assert_eq!(cloudsync::cloud::file_id(&root.join("file")).unwrap(),initial_file_id);
    let persisted:Entry={
        let db=s.db.lock().unwrap();
        assert_eq!(db.seq().unwrap(),seq+1);
        assert!(db.pending().unwrap().is_none());
        assert!(cloudsync::storage::list(&db,Some("file"),None,5).unwrap().is_empty());
        let ack:String=db.db.query_row("SELECT entry FROM receipts WHERE id=?1",[&operation],|r|r.get(0)).unwrap();
        serde_json::from_str(&ack).unwrap()
    };
    let lock=app.clone().oneshot(Request::builder().method("LOCK").uri("/dav/file")
        .header("authorization",format!("Bearer {TOKEN}")).header("Depth","0").header("Timeout","Second-600")
        .header("content-type","application/xml").body(Body::from(
            r#"<?xml version="1.0"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner>test</D:owner></D:lockinfo>"#)).unwrap()).await.unwrap();
    assert!(lock.status().is_success(),"actual WebDAV lock: {}",lock.status());
    let token=lock.headers().get("lock-token").unwrap().clone();
    assert_eq!(request(&app,Method::POST,"/v1/history/restore",body.clone()).await.0,StatusCode::LOCKED);
    let unlock=app.clone().oneshot(Request::builder().method("UNLOCK").uri("/dav/file")
         .header("authorization",format!("Bearer {TOKEN}")).header("Lock-Token",token).body(Body::empty()).unwrap()).await.unwrap();
    assert!(unlock.status().is_success());
    let mut wrong:serde_json::Value=serde_json::from_slice(&body).unwrap();
    wrong["path"]=serde_json::json!("file");
    assert_eq!(request(&app,Method::POST,"/v1/history/restore",serde_json::to_vec(&wrong).unwrap()).await.0,StatusCode::CONFLICT);
    let (status,r)=request(&app,Method::POST,"/v1/history/restore",body).await;
    assert_eq!(status,StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Entry>(&r).unwrap(),persisted);
    assert_eq!(s.db.lock().unwrap().seq().unwrap(),seq+1);
}

#[tokio::test]
async fn unknown_restore_pending_envelope_keeps_owned_pending_bytes(){
    let (t,_,operation,seq,saved)=do_restore_receipt_late_failure().await;
    let root=t.path().join("root");let state=t.path().join("idx");
    let db_path=state.join("index.db");
    let unknown={
        let db=rusqlite::Connection::open(&db_path).unwrap();
        let mut v:serde_json::Value=serde_json::from_str(&saved).unwrap();
        let old=v.as_object_mut().unwrap().remove("restore_pending_v1").unwrap();
        v["restore_pending_v9"]=old.clone();
        // The ordinary fields must not make an unknown tagged journal replayable.
        v["apply"]=old["pending"]["apply"].clone();
        v["mutation"]=old["pending"]["mutation"].clone();
        let new=serde_json::to_string(&v).unwrap();
        db.execute("UPDATE meta SET value=?1 WHERE key='pending'",[&new]).unwrap();
        new
    };
    assert!(Server::open_with_policy(&root,&state,TOKEN.into(),Policy::default()).is_err());
    let db=rusqlite::Connection::open(&db_path).unwrap();
    let kept:String=db.query_row("SELECT value FROM meta WHERE key='pending'",[],|r|r.get(0)).unwrap();
    assert_eq!(kept,unknown);
    let count:i64=db.query_row("SELECT COUNT(*) FROM receipts WHERE id=?1",[&operation],|r|r.get(0)).unwrap();
    assert_eq!(count,0);
    let now:String=db.query_row("SELECT value FROM meta WHERE key='seq'",[],|r|r.get(0)).unwrap();
    assert_eq!(now.parse::<u64>().unwrap(),seq);
    assert_eq!(fs::read(root.join("file")).unwrap(),b"recoverable original");
    let nested=saved.replacen(r#""mutation":{"#,r#""mutation":{"unexpected":false,"#,1);
    assert_ne!(nested,saved);
    db.execute("UPDATE meta SET value=?1 WHERE key='pending'",[&nested]).unwrap();
    drop(db);
    assert!(Server::open_with_policy(&root,&state,TOKEN.into(),Policy::default()).is_err());
    let db=rusqlite::Connection::open(&db_path).unwrap();
    let kept:String=db.query_row("SELECT value FROM meta WHERE key='pending'",[],|r|r.get(0)).unwrap();
    assert_eq!(kept,nested);
    let count:i64=db.query_row("SELECT COUNT(*) FROM receipts WHERE id=?1",[&operation],|r|r.get(0)).unwrap();
    assert_eq!(count,0);
    assert_eq!(fs::read(root.join("file")).unwrap(),b"recoverable original");
}

#[tokio::test]
async fn legacy_or_unknown_receipt_cannot_be_claimed_as_a_restore(){
    let t=tempfile::tempdir().unwrap();let root=t.path().join("root");let state=t.path().join("idx");
    fs::create_dir(&root).unwrap();fs::write(root.join("file"),b"original").unwrap();
    let s=Server::open_with_policy(&root,&state,TOKEN.into(),Policy::default()).unwrap();
    let app=s.router();
    let (epoch,basis)={let db=s.db.lock().unwrap();(db.epoch().unwrap(),db.entry("file").unwrap().revision)};
    let changed=b"newer live bytes";
    let m=Mutation{id:digest(b"ordinary archive source update"),path:"file".into(),epoch:epoch.clone(),basis,entry:manifest(&changed[..]).unwrap().entry()};
    assert_eq!(upload(&app,m,changed).await,StatusCode::OK);
    let source={let db=s.db.lock().unwrap();cloudsync::storage::list(&db,Some("file"),None,5).unwrap().remove(0)};
    let ordinary=Mutation{id:digest(b"ordinary copy, not a restore"),path:"copy".into(),epoch:epoch.clone(),basis:0,entry:source.entry.clone()};
    assert_eq!(upload(&app,ordinary.clone(),b"original").await,StatusCode::OK);
    let q=serde_json::json!({"id":source.id,"operation":ordinary.id,"epoch":epoch,"basis":0,"path":"copy"});
    let seq=s.db.lock().unwrap().seq().unwrap();
    assert!(s.db.lock().unwrap().receipt(&ordinary).unwrap().is_some());
    assert_eq!(request(&app,Method::POST,"/v1/history/restore",serde_json::to_vec(&q).unwrap()).await.0,StatusCode::CONFLICT);
    assert_eq!(request(&app,Method::POST,"/v1/commit",serde_json::to_vec(&ordinary).unwrap()).await.0,StatusCode::OK);
    let unknown=serde_json::to_string(&serde_json::json!({"restore_receipt_v9":{"request":q,"mutation":ordinary}})).unwrap();
    s.db.lock().unwrap().db.execute("UPDATE receipts SET mutation=?1 WHERE id=?2",rusqlite::params![unknown,ordinary.id]).unwrap();
    assert_eq!(request(&app,Method::POST,"/v1/history/restore",serde_json::to_vec(&q).unwrap()).await.0,StatusCode::CONFLICT);
    assert_eq!(request(&app,Method::POST,"/v1/commit",serde_json::to_vec(&ordinary).unwrap()).await.0,StatusCode::CONFLICT);
    let db=s.db.lock().unwrap();
    assert_eq!(db.seq().unwrap(),seq);
    assert!(db.pending().unwrap().is_none());
    let text:String=db.db.query_row("SELECT mutation FROM receipts WHERE id=?1",[ordinary.id],|r|r.get(0)).unwrap();
    assert_eq!(text,unknown);
    assert_eq!(fs::read(root.join("copy")).unwrap(),b"original");
    assert_eq!(fs::read(root.join("file")).unwrap(),changed);
}

#[tokio::test]
async fn pending_restore_reopen_never_acknowledges_or_overwrites_competing_local_edit(){
    // Repeat with ordinary in-place editing and with an ordinary editor's
    // atomic replacement, since the pending stage may share the visible inode.
    for replace in [false,true]{
        let (t,body,operation,seq,saved)=do_restore_receipt_late_failure().await;
        let root=t.path().join("root");let state=t.path().join("idx");
        let work=root.join(WORK);
        let journal:serde_json::Value=serde_json::from_str(&saved).unwrap();
        let apply:Apply=serde_json::from_value(journal["restore_pending_v1"]["pending"]["apply"].clone()).unwrap();
        assert_eq!(apply.path,"file");
        assert!(apply.stage.starts_with("restore-")&&apply.backup.starts_with("retired-"));
        let q:serde_json::Value=serde_json::from_slice(&body).unwrap();
        let source_id=q["id"].as_str().unwrap();
        let source=work.join(format!("retired-{source_id}"));
        let stage=work.join(&apply.stage);
        let rollback=work.join(&apply.backup);
        let backup_id=apply.backup.strip_prefix("retired-").unwrap();
        let history_id=blake3::hash(format!("cloudsync-independent-history-v1:{backup_id}").as_bytes()).to_hex();
        let prepared=work.join(format!("retired-{}",&history_id.as_str()[..32]));
        let visible=root.join("file");
        assert_eq!(fs::read(&visible).unwrap(),b"recoverable original");
        assert_eq!(fs::read(&source).unwrap(),b"recoverable original");
        assert_eq!(fs::read(&stage).unwrap(),b"recoverable original");
        assert_eq!(fs::read(&rollback).unwrap(),b"later source version");
        assert_eq!(fs::read(&prepared).unwrap(),b"later source version");
        #[cfg(windows)]
        let original_ids={
            let id=|p:&std::path::Path|cloudsync::cloud::file_id(p).unwrap();
            assert_eq!(id(&visible),id(&stage),"ordinary apply published the owned stage");
            assert_ne!(id(&stage),id(&source),"requested historical source is independent");
            assert_ne!(id(&rollback),id(&prepared),"retired rollback and prepared history are independent");
            (id(&source),id(&stage),id(&rollback),id(&prepared))
        };
        // The server and Router have already been normally dropped by the
        // real fixture; it reached a specific late receipt insertion failure.
        let edited=b"independent local edit while server was stopped";
        if replace{
            use std::io::Write;
            let mut tmp=tempfile::NamedTempFile::new_in(&root).unwrap();
            tmp.write_all(edited).unwrap();tmp.as_file().sync_all().unwrap();
            tmp.persist(&visible).unwrap();
        }else{
            fs::write(&visible,edited).unwrap();
            fs::OpenOptions::new().read(true).write(true).open(&visible).unwrap().sync_all().unwrap();
        }
        let stage_bytes:&[u8]=if replace{b"recoverable original"}else{edited};
        assert_eq!(fs::read(&stage).unwrap(),stage_bytes);
        #[cfg(windows)]
        let edited_id=cloudsync::cloud::file_id(&visible).unwrap();
        #[cfg(windows)]
        {
            if replace{assert_ne!(edited_id,original_ids.1);}else{assert_eq!(edited_id,original_ids.1);}
        }
        // Reopen twice using the real server startup and retry the old request.
        // Acknowledging the interrupted restore, applying it again, or losing
        // the competing edit/any retained copy must each fail this test.
        for _ in 0..2{
            let s=Server::open_with_policy(&root,&state,TOKEN.into(),Policy::default()).unwrap();
            let app=s.router();
            {
                let db=s.db.lock().unwrap();
                assert_eq!(db.seq().unwrap(),seq+1);
                assert!(db.pending().unwrap().is_none());
                assert_eq!(db.entry("file").unwrap().hash,digest(edited));
                let count:i64=db.db.query_row("SELECT COUNT(*) FROM receipts WHERE id=?1",[&operation],|r|r.get(0)).unwrap();
                assert_eq!(count,0);
                let row=cloudsync::storage::version(&db,source_id).unwrap();
                assert_eq!(row.entry.hash,digest(b"recoverable original"));
            }
            let (status,response)=request(&app,Method::POST,"/v1/history/restore",body.clone()).await;
            assert_eq!(status,StatusCode::CONFLICT);
            assert!(String::from_utf8(response).unwrap().contains("stale revision"));
            {
                let db=s.db.lock().unwrap();
                assert_eq!(db.seq().unwrap(),seq+1);
                assert!(db.pending().unwrap().is_none());
                let count:i64=db.db.query_row("SELECT COUNT(*) FROM receipts WHERE id=?1",[&operation],|r|r.get(0)).unwrap();
                assert_eq!(count,0);
            }
            assert_eq!(fs::read(&visible).unwrap(),edited);
            assert_eq!(fs::read(&stage).unwrap(),stage_bytes);
            assert_eq!(fs::read(&source).unwrap(),b"recoverable original");
            assert_eq!(fs::read(&rollback).unwrap(),b"later source version");
            assert_eq!(fs::read(&prepared).unwrap(),b"later source version");
            #[cfg(windows)]
            {
                let id=|p:&std::path::Path|cloudsync::cloud::file_id(p).unwrap();
                assert_eq!(id(&visible),edited_id);
                assert_eq!((id(&source),id(&stage),id(&rollback),id(&prepared)),original_ids);
            }
            drop(app);drop(s);
        }
    }
}

#[tokio::test]
async fn normal_delete_recreate_and_restore_old_history_to_separate_path(){
    let t=tempfile::tempdir().unwrap();let root=t.path().join("root");let state=t.path().join("idx");
    fs::create_dir(&root).unwrap();
    let a=b"original deleted generation A";let b=b"independent recreated generation B";
    let live=root.join("file");let copy=root.join("copy");let neighbor=root.join("neighbor");
    fs::write(&live,a).unwrap();fs::write(&neighbor,b"unrelated ordinary content").unwrap();
    #[cfg(windows)]
    let original_id=cloudsync::cloud::file_id(&live).unwrap();
    #[cfg(windows)]
    let neighbor_id=cloudsync::cloud::file_id(&neighbor).unwrap();
    let policy=Policy::default();
    let s=Server::open_with_policy(&root,&state,TOKEN.into(),policy.clone()).unwrap();
    let app=s.router();
    let (epoch,seq,original)={let db=s.db.lock().unwrap();(db.epoch().unwrap(),db.seq().unwrap(),db.entry("file").unwrap())};
    assert_eq!(original.hash,digest(a));assert!(!original.object_id.is_empty());
    let deletion=Mutation{id:digest(b"ordinary synthetic deletion of A"),path:"file".into(),epoch:epoch.clone(),basis:original.revision,entry:Entry::default()};
    let (status,raw)=request(&app,Method::POST,"/v1/commit",serde_json::to_vec(&deletion).unwrap()).await;
    assert_eq!(status,StatusCode::OK);
    let deleted_ack:Entry=serde_json::from_slice(&raw).unwrap();
    assert!(!deleted_ack.exists());
    assert!(matches!(fs::symlink_metadata(&live),Err(e) if e.kind()==std::io::ErrorKind::NotFound));
    let (status,raw)=request(&app,Method::GET,"/v1/history?path=file",vec![]).await;
    assert_eq!(status,StatusCode::OK);
    let history:Vec<Version>=serde_json::from_slice(&raw).unwrap();
    assert_eq!(history.len(),1);assert_eq!(history[0].entry.hash,digest(a));
    let history_id=history[0].id.clone();
    let version_url=format!("/v1/history/file?id={history_id}");
    assert_eq!(request(&app,Method::GET,&version_url,vec![]).await,(StatusCode::OK,a.to_vec()));
    let archive=s.w.work.join(format!("retired-{history_id}"));
    assert_eq!(fs::read(&archive).unwrap(),a);
    #[cfg(windows)]
    let archive_id={
        let id=cloudsync::cloud::file_id(&archive).unwrap();
        assert_ne!(id,original_id,"retired version must be an independent physical copy");
        id
    };
    let recreate={
        let db=s.db.lock().unwrap();
        assert_eq!(db.seq().unwrap(),seq+1);assert!(!db.entry("file").unwrap().exists());
        assert!(db.pending().unwrap().is_none());
        assert_eq!(db.receipt(&deletion).unwrap().unwrap(),deleted_ack);
        Mutation{id:digest(b"ordinary synthetic recreation of B"),path:"file".into(),epoch:epoch.clone(),basis:db.entry("file").unwrap().revision,entry:manifest(&b[..]).unwrap().entry()}
    };
    assert_eq!(upload(&app,recreate.clone(),b).await,StatusCode::OK);
    let occupant={
        let db=s.db.lock().unwrap();assert_eq!(db.seq().unwrap(),seq+2);
        let e=db.entry("file").unwrap();assert_eq!(e.hash,digest(b));
        assert_ne!(e.object_id,original.object_id,"new creation is not the deleted logical object");
        assert_eq!(db.receipt(&recreate).unwrap().unwrap(),e.wire());
        e
    };
    assert_eq!(fs::read(&live).unwrap(),b);assert!(!copy.exists());
    #[cfg(windows)]
    let occupant_id={
        let id=cloudsync::cloud::file_id(&live).unwrap();
        assert_ne!(id,archive_id);id
    };
    drop(app);drop(s);
    // Read the same ordinary history selection after a real normal restart.
    let s=Server::open_with_policy(&root,&state,TOKEN.into(),policy.clone()).unwrap();let app=s.router();
    let (status,raw)=request(&app,Method::GET,"/v1/history?path=file",vec![]).await;
    assert_eq!(status,StatusCode::OK);
    let again:Vec<Version>=serde_json::from_slice(&raw).unwrap();
    assert_eq!(again.len(),1);assert_eq!(again[0].id,history_id);
    assert_eq!(again[0].entry.hash,digest(a));assert_eq!(again[0].created,history[0].created);
    assert_eq!(request(&app,Method::GET,&version_url,vec![]).await,(StatusCode::OK,a.to_vec()));
    let operation=digest(b"ordinary separate-path restore A after B recreation");
    let body=serde_json::to_vec(&serde_json::json!({"id":history_id,"operation":operation,"epoch":epoch,"basis":0,"path":"copy"})).unwrap();
    {
        let db=s.db.lock().unwrap();assert_eq!(db.seq().unwrap(),seq+2);
        assert_eq!(db.entry("file").unwrap(),occupant);assert!(!db.entry("copy").unwrap().exists());
    }
    let (status,ack_bytes)=request(&app,Method::POST,"/v1/history/restore",body.clone()).await;
    assert_eq!(status,StatusCode::OK);
    let ack:Entry=serde_json::from_slice(&ack_bytes).unwrap();
    assert_eq!(ack.hash,digest(a));assert_eq!(ack.size,a.len() as u64);
    assert_ne!(ack.object_id,occupant.object_id);
    assert_eq!(fs::read(&live).unwrap(),b);assert_eq!(fs::read(&copy).unwrap(),a);
    #[cfg(windows)]
    let copy_id={
        let id=cloudsync::cloud::file_id(&copy).unwrap();
        assert_ne!(id,archive_id);assert_ne!(id,occupant_id);id
    };
    drop(app);drop(s);
    // The original history remains selectable, and the exact prior request
    // only acknowledges its already committed separate copy on each restart.
    for _ in 0..2{
        let s=Server::open_with_policy(&root,&state,TOKEN.into(),policy.clone()).unwrap();let app=s.router();
        {
            let db=s.db.lock().unwrap();assert_eq!(db.seq().unwrap(),seq+3);
            assert!(db.pending().unwrap().is_none());
            assert_eq!(db.entry("file").unwrap(),occupant);
            assert_eq!(db.entry("copy").unwrap().wire(),ack);
            let count:i64=db.db.query_row("SELECT COUNT(*) FROM receipts",[],|r|r.get(0)).unwrap();
            assert_eq!(count,3);
            assert_eq!(db.receipt(&deletion).unwrap().unwrap(),deleted_ack);
            assert_eq!(db.receipt(&recreate).unwrap().unwrap(),occupant.wire());
        }
        let (status,replay)=request(&app,Method::POST,"/v1/history/restore",body.clone()).await;
        assert_eq!(status,StatusCode::OK);
        assert_eq!(serde_json::from_slice::<Entry>(&replay).unwrap(),ack);
        assert_eq!(s.db.lock().unwrap().seq().unwrap(),seq+3);
        let (status,raw)=request(&app,Method::GET,"/v1/history?path=file",vec![]).await;
        assert_eq!(status,StatusCode::OK);
        let versions:Vec<Version>=serde_json::from_slice(&raw).unwrap();
        assert_eq!(versions.len(),1);assert_eq!(versions[0].id,history_id);
        assert_eq!(versions[0].entry.hash,digest(a));assert_eq!(versions[0].created,history[0].created);
        assert_eq!(request(&app,Method::GET,&version_url,vec![]).await,(StatusCode::OK,a.to_vec()));
        assert_eq!(fs::read(&archive).unwrap(),a);
        assert_eq!(fs::read(&live).unwrap(),b);assert_eq!(fs::read(&copy).unwrap(),a);
        assert_eq!(fs::read(&neighbor).unwrap(),b"unrelated ordinary content");
        #[cfg(windows)]
        {
            let id=|p:&std::path::Path|cloudsync::cloud::file_id(p).unwrap();
            assert_eq!(id(&live),occupant_id);assert_eq!(id(&copy),copy_id);
            assert_eq!(id(&archive),archive_id);assert_eq!(id(&neighbor),neighbor_id);
        }
        drop(app);drop(s);
    }
}

#[tokio::test]
async fn stopped_target_removed_with_verified_pending_stage_replays_original_restore(){
    // This is recovery of an already journaled but unacknowledged operation,
    // not a new synchronized deletion. A stopped-server pathname removal
    // alone was never submitted as a subsequent mutation.
    let (t,body,operation,seq,saved)=do_restore_receipt_late_failure().await;
    let root=t.path().join("root");let state=t.path().join("idx");
    let work=root.join(WORK);
    let journal:serde_json::Value=serde_json::from_str(&saved).unwrap();
    let apply:Apply=serde_json::from_value(journal["restore_pending_v1"]["pending"]["apply"].clone()).unwrap();
    assert_eq!(apply.path,"file");
    assert!(apply.stage.starts_with("restore-")&&apply.backup.starts_with("retired-"));
    let q:serde_json::Value=serde_json::from_slice(&body).unwrap();
    let source_id=q["id"].as_str().unwrap();
    let source=work.join(format!("retired-{source_id}"));
    let stage=work.join(&apply.stage);
    let rollback=work.join(&apply.backup);
    let backup_id=apply.backup.strip_prefix("retired-").unwrap();
    let history_id=blake3::hash(format!("cloudsync-independent-history-v1:{backup_id}").as_bytes()).to_hex();
    let prepared_id=&history_id.as_str()[..32];
    let prepared=work.join(format!("retired-{prepared_id}"));
    let visible=root.join("file");
    let original=b"recoverable original";let later=b"later source version";
    assert_eq!(fs::read(&visible).unwrap(),original);
    assert_eq!(fs::read(&stage).unwrap(),original);
    assert_eq!(fs::read(&source).unwrap(),original);
    assert_eq!(fs::read(&rollback).unwrap(),later);
    assert_eq!(fs::read(&prepared).unwrap(),later);
    #[cfg(windows)]
    let ids={
        let id=|p:&std::path::Path|cloudsync::cloud::file_id(p).unwrap();
        assert_eq!(id(&visible),id(&stage));assert_ne!(id(&stage),id(&source));
        assert_ne!(id(&rollback),id(&prepared));
        (id(&stage),id(&source),id(&rollback),id(&prepared))
    };
    // The fixture has already normally dropped the server and Router after
    // the real SQLite receipt-insert failure. Only our visible test file is
    // removed; the verified journal, stage and both historical copies remain.
    fs::remove_file(&visible).unwrap();
    assert!(matches!(fs::symlink_metadata(&visible),Err(e) if e.kind()==std::io::ErrorKind::NotFound));
    assert_eq!(fs::read(&stage).unwrap(),original);
    assert_eq!(fs::read(&source).unwrap(),original);
    assert_eq!(fs::read(&rollback).unwrap(),later);
    assert_eq!(fs::read(&prepared).unwrap(),later);
    let mut prior_ack:Option<Entry>=None;
    for _ in 0..2{
        let s=Server::open_with_policy(&root,&state,TOKEN.into(),Policy::default()).unwrap();
        let app=s.router();
        let row={
            let db=s.db.lock().unwrap();
            assert_eq!(db.seq().unwrap(),seq+1);
            assert!(db.pending().unwrap().is_none());
            let e=db.entry("file").unwrap();assert_eq!(e.hash,digest(original));
            let (count,ack):(i64,String)=db.db.query_row("SELECT COUNT(*),entry FROM receipts WHERE id=?1",[&operation],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
            assert_eq!(count,1);
            let total:i64=db.db.query_row("SELECT COUNT(*) FROM receipts",[],|r|r.get(0)).unwrap();
            assert_eq!(total,2);
            let ack:Entry=serde_json::from_str(&ack).unwrap();assert_eq!(ack,e.wire());
            let history=cloudsync::storage::list(&db,Some("file"),None,5).unwrap();
            assert_eq!(history.len(),2);
            assert!(history.iter().any(|v|v.id==source_id&&v.entry.hash==digest(original)));
            assert!(history.iter().any(|v|v.id==prepared_id&&v.entry.hash==digest(later)));
            ack
        };
        if let Some(ack)=&prior_ack{assert_eq!(&row,ack);}else{prior_ack=Some(row.clone());}
        assert_eq!(fs::read(&visible).unwrap(),original);
        assert!(matches!(fs::symlink_metadata(&stage),Err(e) if e.kind()==std::io::ErrorKind::NotFound));
        assert_eq!(fs::read(&source).unwrap(),original);
        assert_eq!(fs::read(&rollback).unwrap(),later);
        assert_eq!(fs::read(&prepared).unwrap(),later);
        #[cfg(windows)]
        {
            let id=|p:&std::path::Path|cloudsync::cloud::file_id(p).unwrap();
            assert_eq!((id(&visible),id(&source),id(&rollback),id(&prepared)),ids);
        }
        for (id,bytes) in [(source_id,&original[..]),(prepared_id,&later[..])]{
            let uri=format!("/v1/history/file?id={id}");
            assert_eq!(request(&app,Method::GET,&uri,vec![]).await,(StatusCode::OK,bytes.to_vec()));
        }
        let (status,ack)=request(&app,Method::POST,"/v1/history/restore",body.clone()).await;
        assert_eq!(status,StatusCode::OK);
        assert_eq!(serde_json::from_slice::<Entry>(&ack).unwrap(),row);
        {
            let db=s.db.lock().unwrap();
            assert_eq!(db.seq().unwrap(),seq+1);assert!(db.pending().unwrap().is_none());
            let count:i64=db.db.query_row("SELECT COUNT(*) FROM receipts",[],|r|r.get(0)).unwrap();
            assert_eq!(count,2);
        }
        assert_eq!(fs::read(&visible).unwrap(),original);
        #[cfg(windows)]
        assert_eq!(cloudsync::cloud::file_id(&visible).unwrap(),ids.0);
        drop(app);drop(s);
    }
}

#[cfg(windows)]
#[tokio::test]
async fn history_source_sharing_violation_preserves_existing_target_until_retry(){
    use std::os::windows::fs::OpenOptionsExt;
    let t=tempfile::tempdir().unwrap();let root=t.path().join("root");let state=t.path().join("idx");
    fs::create_dir(&root).unwrap();
    let original=b"ordinary recoverable history source A";
    let current=b"independent current target B";
    let visible=root.join("file");let neighbor=root.join("neighbor");
    fs::write(&visible,original).unwrap();fs::write(&neighbor,b"ordinary unrelated neighbor").unwrap();
    let id=|p:&std::path::Path|cloudsync::cloud::file_id(p).unwrap();
    let original_id=id(&visible);let neighbor_id=id(&neighbor);
    let policy=Policy::default();
    let s=Server::open_with_policy(&root,&state,TOKEN.into(),policy.clone()).unwrap();let app=s.router();
    let (epoch,initial_seq,old)={let db=s.db.lock().unwrap();(db.epoch().unwrap(),db.seq().unwrap(),db.entry("file").unwrap())};
    assert_eq!(old.hash,digest(original));
    let mutation=Mutation{id:digest(b"ordinary existing target replacement"),path:"file".into(),epoch:epoch.clone(),basis:old.revision,entry:manifest(&current[..]).unwrap().entry()};
    assert_eq!(upload(&app,mutation.clone(),current).await,StatusCode::OK);
    let (seq,occupant,history)={
        let db=s.db.lock().unwrap();
        let seq=db.seq().unwrap();assert_eq!(seq,initial_seq+1);
        let e=db.entry("file").unwrap();assert_eq!(e.hash,digest(current));
        assert!(db.pending().unwrap().is_none());
        let history=cloudsync::storage::list(&db,Some("file"),None,5).unwrap();
        assert_eq!(history.len(),1);assert_eq!(history[0].entry.hash,digest(original));
        (seq,e,history)
    };
    let source_id=history[0].id.clone();
    let archive=s.w.work.join(format!("retired-{source_id}"));
    let occupant_id=id(&visible);let archive_id=id(&archive);
    assert_ne!(archive_id,original_id);assert_ne!(archive_id,occupant_id);
    assert_eq!(fs::read(&archive).unwrap(),original);
    let version_url=format!("/v1/history/file?id={source_id}");
    assert_eq!(request(&app,Method::GET,&version_url,vec![]).await,(StatusCode::OK,original.to_vec()));
    let operation=digest(b"ordinary restore retry after historical source sharing violation");
    let body=serde_json::to_vec(&serde_json::json!({"id":source_id,"operation":operation,"epoch":epoch,"basis":occupant.revision,"path":"file"})).unwrap();
    let names=|p:&std::path::Path|{
        let mut files=fs::read_dir(p).unwrap().map(|v|v.unwrap().file_name()).collect::<Vec<_>>();
        files.sort();files
    };
    let before_work=names(&s.w.work);
    let before_root=names(&root);
    // One ordinary read-only handle to our own retired fixture, with no
    // sharing permission. This changes neither bytes nor ACL. Prove a real
    // ordinary Windows read attempt is rejected for this exact archive.
    let held=fs::OpenOptions::new().read(true).share_mode(0).open(&archive).unwrap();
    let denied=fs::File::open(&archive).err().expect("normal archive open must actually fail while held");
    assert_eq!(denied.raw_os_error(),Some(32));
    let (status,response)=request(&app,Method::GET,&version_url,vec![]).await;
    assert_eq!(status,StatusCode::CONFLICT);
    assert!(String::from_utf8(response).unwrap().contains("os error 32"));
    let (status,response)=request(&app,Method::POST,"/v1/history/restore",body.clone()).await;
    assert_eq!(status,StatusCode::CONFLICT);
    assert!(String::from_utf8(response).unwrap().contains("os error 32"));
    {
        let db=s.db.lock().unwrap();
        assert_eq!(db.seq().unwrap(),seq);
        assert_eq!(db.entry("file").unwrap(),occupant);
        assert!(db.pending().unwrap().is_none());
        assert_eq!(db.receipt(&mutation).unwrap().unwrap(),occupant.wire());
        let count:i64=db.db.query_row("SELECT COUNT(*) FROM receipts WHERE id=?1",[&operation],|r|r.get(0)).unwrap();
        assert_eq!(count,0);
        let total:i64=db.db.query_row("SELECT COUNT(*) FROM receipts",[],|r|r.get(0)).unwrap();
        assert_eq!(total,1);
        let versions=cloudsync::storage::list(&db,Some("file"),None,5).unwrap();
        assert_eq!(versions.len(),1);assert_eq!(versions[0].id,source_id);
        assert_eq!(versions[0].entry.hash,digest(original));assert_eq!(versions[0].created,history[0].created);
    }
    assert_eq!(names(&s.w.work),before_work,"source failure must precede any new staging file");
    assert_eq!(names(&root),before_root);
    assert_eq!(fs::read(&visible).unwrap(),current);assert_eq!(id(&visible),occupant_id);
    assert_eq!(fs::read(&neighbor).unwrap(),b"ordinary unrelated neighbor");assert_eq!(id(&neighbor),neighbor_id);
    drop(held);
    // Releasing the ordinary sharing conflict does not change history.
    assert_eq!(fs::read(&archive).unwrap(),original);assert_eq!(id(&archive),archive_id);
    assert_eq!(request(&app,Method::GET,&version_url,vec![]).await,(StatusCode::OK,original.to_vec()));
    let (status,raw)=request(&app,Method::POST,"/v1/history/restore",body.clone()).await;
    assert_eq!(status,StatusCode::OK);
    let ack:Entry=serde_json::from_slice(&raw).unwrap();
    assert_eq!(ack.hash,digest(original));assert_eq!(ack.size,original.len() as u64);
    assert_eq!(fs::read(&visible).unwrap(),original);
    let restored_id=id(&visible);assert_ne!(restored_id,archive_id);
    let later_history={
        let db=s.db.lock().unwrap();assert_eq!(db.seq().unwrap(),seq+1);
        assert_eq!(db.entry("file").unwrap().wire(),ack);assert!(db.pending().unwrap().is_none());
        let rows=cloudsync::storage::list(&db,Some("file"),None,5).unwrap();assert_eq!(rows.len(),2);
        assert!(rows.iter().any(|v|v.id==source_id&&v.entry.hash==digest(original)&&v.created==history[0].created));
        rows.into_iter().find(|v|v.entry.hash==digest(current)).unwrap()
    };
    let later_archive=s.w.work.join(format!("retired-{}",later_history.id));
    let later_id=id(&later_archive);assert_ne!(later_id,occupant_id);assert_ne!(later_id,archive_id);
    assert_eq!(fs::read(&later_archive).unwrap(),current);
    drop(app);drop(s);
    let s=Server::open_with_policy(&root,&state,TOKEN.into(),policy).unwrap();let app=s.router();
    let (status,raw)=request(&app,Method::POST,"/v1/history/restore",body).await;
    assert_eq!(status,StatusCode::OK);assert_eq!(serde_json::from_slice::<Entry>(&raw).unwrap(),ack);
    {
        let db=s.db.lock().unwrap();assert_eq!(db.seq().unwrap(),seq+1);assert!(db.pending().unwrap().is_none());
        assert_eq!(db.receipt(&mutation).unwrap().unwrap(),occupant.wire());
        let total:i64=db.db.query_row("SELECT COUNT(*) FROM receipts",[],|r|r.get(0)).unwrap();
        assert_eq!(total,2);
    }
    assert_eq!(request(&app,Method::GET,&version_url,vec![]).await,(StatusCode::OK,original.to_vec()));
    let later_url=format!("/v1/history/file?id={}",later_history.id);
    assert_eq!(request(&app,Method::GET,&later_url,vec![]).await,(StatusCode::OK,current.to_vec()));
    assert_eq!(fs::read(&visible).unwrap(),original);assert_eq!(id(&visible),restored_id);
    assert_eq!(fs::read(&archive).unwrap(),original);assert_eq!(id(&archive),archive_id);
    assert_eq!(fs::read(&later_archive).unwrap(),current);assert_eq!(id(&later_archive),later_id);
    assert_eq!(fs::read(&neighbor).unwrap(),b"ordinary unrelated neighbor");assert_eq!(id(&neighbor),neighbor_id);
}

#[tokio::test]
async fn same_size_history_checksum_mismatch_preserves_target_and_unverified_archive(){
    use std::io::Write;
    // Sole owned synthetic fixture. Preserve its small abnormal archive as
    // evidence even if an assertion fails; never repair or delete that copy.
    let fixture=tempfile::tempdir().unwrap().keep();
    println!("retained synthetic history evidence: {}",fixture.display());
    let root=fixture.join("root");let state=fixture.join("idx");
    fs::create_dir(&root).unwrap();
    let original=b"ordinary retained version A";
    let current=b"ordinary current target B";
    let visible=root.join("file");let neighbor=root.join("neighbor");
    fs::write(&visible,original).unwrap();fs::write(&neighbor,b"unrelated synthetic neighbor").unwrap();
    #[cfg(windows)]
    let id=|p:&std::path::Path|cloudsync::cloud::file_id(p).unwrap();
    #[cfg(unix)]
    let id=|p:&std::path::Path|{
        use std::os::unix::fs::MetadataExt;
        let meta=fs::metadata(p).unwrap();(meta.dev(),meta.ino())
    };
    #[cfg(any(windows,unix))]
    let original_id=id(&visible);
    #[cfg(any(windows,unix))]
    let neighbor_id=id(&neighbor);
    let policy=Policy::default();
    let s=Server::open_with_policy(&root,&state,TOKEN.into(),policy.clone()).unwrap();let app=s.router();
    let (epoch,seq0,old)={let db=s.db.lock().unwrap();(db.epoch().unwrap(),db.seq().unwrap(),db.entry("file").unwrap())};
    assert_eq!(old.hash,digest(original));
    let mutation=Mutation{id:digest(b"ordinary replacement for history checksum test"),path:"file".into(),epoch:epoch.clone(),basis:old.revision,entry:manifest(&current[..]).unwrap().entry()};
    assert_eq!(upload(&app,mutation.clone(),current).await,StatusCode::OK);
    let (seq,occupant,history)={
        let db=s.db.lock().unwrap();let seq=db.seq().unwrap();assert_eq!(seq,seq0+1);
        let e=db.entry("file").unwrap();assert_eq!(e.hash,digest(current));
        assert!(db.pending().unwrap().is_none());
        let versions=cloudsync::storage::list(&db,Some("file"),None,5).unwrap();
        assert_eq!(versions.len(),1);assert_eq!(versions[0].entry.hash,digest(original));
        let count:i64=db.db.query_row("SELECT COUNT(*) FROM receipts",[],|r|r.get(0)).unwrap();
        assert_eq!(count,1);assert_eq!(db.receipt(&mutation).unwrap().unwrap(),e.wire());
        (seq,e,versions)
    };
    let source_id=history[0].id.clone();let version_url=format!("/v1/history/file?id={source_id}");
    let archive=s.w.work.join(format!("retired-{source_id}"));
    assert_eq!(fs::read(&archive).unwrap(),original);
    assert_eq!(request(&app,Method::GET,&version_url,vec![]).await,(StatusCode::OK,original.to_vec()));
    #[cfg(any(windows,unix))]
    let archive_id={
        let archive_id=id(&archive);assert_ne!(archive_id,original_id);assert_ne!(archive_id,id(&visible));archive_id
    };
    #[cfg(any(windows,unix))]
    let occupant_id=id(&visible);
    let operation=digest(b"normal restore request for synthetic mismatched archive");
    let body=serde_json::to_vec(&serde_json::json!({"id":source_id,"operation":operation,"epoch":epoch,"basis":occupant.revision,"path":"file"})).unwrap();
    drop(app);drop(s);
    // Create a same-size checksum fault in this fixture only while its own
    // server is normally closed. Record the exact synthetic evidence; the
    // following requests may not expose it as a successful history response.
    let mut changed=original.to_vec();changed[0]^=1;
    assert_eq!(changed.len(),original.len());assert_ne!(digest(&changed),digest(original));
    let mut f=fs::OpenOptions::new().write(true).open(&archive).unwrap();
    f.write_all(&changed).unwrap();f.sync_all().unwrap();drop(f);
    assert_eq!(fs::metadata(&archive).unwrap().len(),original.len() as u64);
    assert_eq!(fs::read(&archive).unwrap(),changed);
    #[cfg(any(windows,unix))]
    assert_eq!(id(&archive),archive_id);
    let names=|p:&std::path::Path|{
        let mut files=fs::read_dir(p).unwrap().map(|v|v.unwrap().file_name()).collect::<Vec<_>>();
        files.sort();files
    };
    for _ in 0..2{
        let s=Server::open_with_policy(&root,&state,TOKEN.into(),policy.clone()).unwrap();let app=s.router();
        let before_work=names(&s.w.work);let before_root=names(&root);
        // The old metadata stays observable, but the mismatched content
        // is not a readable or restorable authenticated historical version.
        let (status,raw)=request(&app,Method::GET,"/v1/history?path=file",vec![]).await;
        assert_eq!(status,StatusCode::OK);
        let versions:Vec<Version>=serde_json::from_slice(&raw).unwrap();
        assert_eq!(versions.len(),1);assert_eq!(versions[0].id,source_id);
        assert_eq!(versions[0].entry.hash,digest(original));assert_eq!(versions[0].entry.size,original.len() as u64);
        assert_eq!(versions[0].created,history[0].created);
        let (status,raw)=request(&app,Method::GET,&version_url,vec![]).await;
        assert_eq!(status,StatusCode::CONFLICT);assert!(String::from_utf8_lossy(&raw).contains("history bytes or identity changed"),"{}",String::from_utf8_lossy(&raw));
        let (status,raw)=request(&app,Method::POST,"/v1/history/restore",body.clone()).await;
        assert_eq!(status,StatusCode::CONFLICT);assert!(String::from_utf8_lossy(&raw).contains("history bytes or identity changed"),"{}",String::from_utf8_lossy(&raw));
        {
            let db=s.db.lock().unwrap();
            assert_eq!(db.epoch().unwrap(),epoch);assert_eq!(db.seq().unwrap(),seq);
            assert_eq!(db.entry("file").unwrap(),occupant);assert!(db.pending().unwrap().is_none());
            assert_eq!(db.receipt(&mutation).unwrap().unwrap(),occupant.wire());
            let count:i64=db.db.query_row("SELECT COUNT(*) FROM receipts WHERE id=?1",[&operation],|r|r.get(0)).unwrap();
            assert_eq!(count,0);
            let total:i64=db.db.query_row("SELECT COUNT(*) FROM receipts",[],|r|r.get(0)).unwrap();
            assert_eq!(total,1);
            let v=cloudsync::storage::version(&db,&source_id).unwrap();
            assert_eq!(v.entry.hash,digest(original));assert_eq!(v.created,history[0].created);
        }
        assert_eq!(names(&s.w.work),before_work,"checksum failure must not create a new stage");
        assert_eq!(names(&root),before_root);
        assert_eq!(fs::read(&visible).unwrap(),current);
        assert_eq!(fs::read(&neighbor).unwrap(),b"unrelated synthetic neighbor");
        assert_eq!(fs::read(&archive).unwrap(),changed);
        #[cfg(any(windows,unix))]
        {
            assert_eq!(id(&visible),occupant_id);assert_eq!(id(&neighbor),neighbor_id);assert_eq!(id(&archive),archive_id);
        }
        drop(app);drop(s);
    }
    assert_eq!(fs::read(&archive).unwrap(),changed,"do not silently clear or repair the unverified archive");
}


#[tokio::test]
async fn normal_history_page_cursor_survives_reopen_without_duplicate_or_omission() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("root");
    let state = t.path().join("state");
    fs::create_dir(&root).unwrap();
    let versions: [&[u8]; 4] = [b"first", b"second ordinary", b"third", b"current ordinary"];
    fs::write(root.join("file"), versions[0]).unwrap();
    fs::write(root.join("neighbor"), b"unchanged").unwrap();
    let policy = Policy::default();
    let s = Server::open_with_policy(&root, &state, TOKEN.into(), policy.clone()).unwrap();
    let app = s.router();
    for (index, bytes) in versions.iter().enumerate().skip(1) {
        let (epoch,basis) = {
            let db = s.db.lock().unwrap();
            (db.epoch().unwrap(), db.entry("file").unwrap().revision)
        };
        let m = Mutation {
            id: digest(format!("ordinary page fixture {index}").as_bytes()),
            path: "file".into(), epoch, basis, entry: manifest(*bytes).unwrap().entry(),
        };
        assert_eq!(upload(&app, m, bytes).await, StatusCode::OK);
    }
    let (status, raw) = request(&app, Method::GET, "/v1/history?path=file", vec![]).await;
    assert_eq!(status, StatusCode::OK);
    let expected: Vec<Version> = serde_json::from_slice(&raw).unwrap();
    assert_eq!(expected.len(), 3);
    assert!(expected.iter().all(|row| row.path == "file"));
    let expected_hashes: std::collections::BTreeSet<_> =
        expected.iter().map(|row| row.entry.hash.clone()).collect();
    assert_eq!(expected_hashes,
        versions[..3].iter().map(|bytes| digest(bytes)).collect());
    assert!(expected.windows(2).all(|rows| {
        (rows[0].created, rows[0].id.as_str()) > (rows[1].created, rows[1].id.as_str())
    }));

    let (status, raw) = request(&app, Method::GET, "/v1/history?path=file&limit=1", vec![]).await;
    assert_eq!(status, StatusCode::OK);
    let first: Vec<Version> = serde_json::from_slice(&raw).unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].id, expected[0].id);
    let mut observed = first;
    let before_seq = s.db.lock().unwrap().seq().unwrap();
    drop(app);
    drop(s);

    // Ordinary server close/reopen: no DB/content edits, no injected faults.
    let s = Server::open_with_policy(&root, &state, TOKEN.into(), policy).unwrap();
    let app = s.router();
    for expected_next in expected.iter().skip(1) {
        let cursor = observed.last().unwrap().id.clone();
        let uri = format!("/v1/history?path=file&limit=1&before={cursor}");
        let (status, raw) = request(&app, Method::GET, &uri, vec![]).await;
        assert_eq!(status, StatusCode::OK);
        let mut rows: Vec<Version> = serde_json::from_slice(&raw).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, expected_next.id);
        assert_eq!(rows[0].entry, expected_next.entry);
        assert_eq!(rows[0].created, expected_next.created);
        observed.push(rows.pop().unwrap());
    }
    let cursor = observed.last().unwrap().id.clone();
    let uri = format!("/v1/history?path=file&limit=1&before={cursor}");
    let (status, raw) = request(&app, Method::GET, &uri, vec![]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(serde_json::from_slice::<Vec<Version>>(&raw).unwrap().is_empty());
    for row in &observed {
        let uri = format!("/v1/history/file?id={}", row.id);
        let (status, bytes) = request(&app, Method::GET, &uri, vec![]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(bytes.len() as u64, row.entry.size);
        assert_eq!(digest(&bytes), row.entry.hash);
        assert!(versions[..3].iter().any(|version| bytes.as_slice() == *version));
    }
    assert_eq!(s.db.lock().unwrap().seq().unwrap(), before_seq);
    assert_eq!(fs::read(root.join("file")).unwrap(), versions[3]);
    assert_eq!(fs::read(root.join("neighbor")).unwrap(), b"unchanged");
}

#[tokio::test]
async fn expired_classified_upload_releases_only_its_reservation(){
    async fn prepare_only(app:&Router,u:&Upload)->Missing{
        let (status,raw)=request(app,Method::POST,"/v1/upload",serde_json::to_vec(u).unwrap()).await;
        assert_eq!(status,StatusCode::OK);
        serde_json::from_slice(&raw).unwrap()
    }
    async fn fill(app:&Router,u:&Upload,bytes:&[u8],missing:&Missing){
        assert!(missing.committed.is_none());
        for &i in &missing.missing{
            let c=&u.manifest.chunks[i];
            let lo=c.offset as usize;
            let hi=lo+c.len as usize;
            let uri=format!("/v1/upload/chunk?id={}&index={i}",u.mutation.id);
            assert_eq!(request(app,Method::PUT,&uri,bytes[lo..hi].to_vec()).await.0,StatusCode::NO_CONTENT);
        }
    }
    async fn usage(app:&Router)->Usage{
        let (status,raw)=request(app,Method::GET,"/v1/usage",vec![]).await;
        assert_eq!(status,StatusCode::OK);
        serde_json::from_slice(&raw).unwrap()
    }
    fn counters(u:&Usage)->(u64,u64,u64,u64){
        (u.live_bytes,u.history_bytes,u.staging_bytes,u.unmanaged_bytes)
    }
    fn absent(p:&std::path::Path){
        assert!(matches!(fs::symlink_metadata(p),Err(e) if e.kind()==std::io::ErrorKind::NotFound));
    }

    let t=tempfile::tempdir().unwrap();
    let root=t.path().join("root");let state=t.path().join("state");
    fs::create_dir(&root).unwrap();
    let neighbor_path=root.join("neighbor");
    fs::write(&neighbor_path,b"ordinary unchanged neighbor").unwrap();
    let neighbor_mtime=fs::metadata(&neighbor_path).unwrap().modified().unwrap();
    let old_bytes=b"ordinary expired classified stage";
    let fresh_bytes=b"ordinary fresh classified stage";
    let old_mf=manifest(&old_bytes[..]).unwrap();
    let fresh_mf=manifest(&fresh_bytes[..]).unwrap();
    let policy=Policy{staging_days:1,staging_bytes:2*old_mf.size.max(fresh_mf.size),..Policy::default()};
    let s=Server::open_with_policy(&root,&state,TOKEN.into(),policy.clone()).unwrap();
    let app=s.router();
    let (epoch,seq,neighbor)={
        let db=s.db.lock().unwrap();
        (db.epoch().unwrap(),db.seq().unwrap(),db.entry("neighbor").unwrap())
    };
    let old=Upload{mutation:Mutation{id:digest(b"ordinary expiring classified upload"),
        path:"expired.bin".into(),epoch:epoch.clone(),basis:0,entry:old_mf.entry()},manifest:old_mf.clone()};
    let fresh=Upload{mutation:Mutation{id:digest(b"ordinary fresh classified upload"),
        path:"fresh.bin".into(),epoch:epoch.clone(),basis:0,entry:fresh_mf.entry()},manifest:fresh_mf.clone()};
    let baseline=usage(&app).await;
    assert_eq!((baseline.staging_bytes,baseline.live_bytes),(0,b"ordinary unchanged neighbor".len() as u64));
    let old_missing=prepare_only(&app,&old).await;
    assert_eq!(old_missing.missing.len(),old_mf.chunks.len());
    fill(&app,&old,old_bytes,&old_missing).await;
    let fresh_missing=prepare_only(&app,&fresh).await;
    assert_eq!(fresh_missing.missing.len(),fresh_mf.chunks.len());
    fill(&app,&fresh,fresh_bytes,&fresh_missing).await;
    let old_stage=s.w.work.join(format!("upload-{}",old.mutation.id));
    let state_db=s.w.state.join("state.db");
    let description=|u:&Upload|->Option<(Vec<u8>,i64)>{
        use rusqlite::OptionalExtension;
        rusqlite::Connection::open(&state_db).unwrap().query_row(
            "SELECT descriptor,touched FROM server_upload_intents WHERE id=?1",[&u.mutation.id],|r|Ok((r.get(0)?,r.get(1)?))).optional().unwrap()
    };
    let fresh_stage=s.w.work.join(format!("upload-{}",fresh.mutation.id));
    assert_eq!(fs::read(&old_stage).unwrap(),old_bytes);
    assert_eq!(fs::read(&fresh_stage).unwrap(),fresh_bytes);
    assert_eq!(serde_json::from_slice::<Upload>(&description(&old).unwrap().0).unwrap().manifest,old_mf);
    let fresh_description=description(&fresh).unwrap();
    let fresh_stage_mtime=fs::metadata(&fresh_stage).unwrap().modified().unwrap();
    assert_eq!(counters(&usage(&app).await),
        (baseline.live_bytes,baseline.history_bytes,old_mf.size+fresh_mf.size,baseline.unmanaged_bytes));

    // Age only this owned, normally prepared ordinary upload. Perform no
    // explicit file removal here; exercise the ordinary server expiry policy.
    let aged=std::time::UNIX_EPOCH+std::time::Duration::from_secs(86400);
    fs::OpenOptions::new().write(true).open(&old_stage).unwrap().set_modified(aged).unwrap();
    assert!(cloudsync::storage::old_enough(&old_stage,86400));
    assert_eq!(rusqlite::Connection::open(&state_db).unwrap()
        .execute("UPDATE server_upload_intents SET touched=86400 WHERE id=?1",[&old.mutation.id]).unwrap(),1);
    assert!(!cloudsync::storage::old_enough(&fresh_stage,86400));
    assert!(s.db.lock().unwrap().pending().unwrap().is_none());
    s.refresh(true).unwrap();
    absent(&old_stage);assert!(description(&old).is_none());
    assert_eq!(fs::read(&fresh_stage).unwrap(),fresh_bytes);
    assert_eq!(description(&fresh).unwrap(),fresh_description);
    assert_eq!(fs::metadata(&fresh_stage).unwrap().modified().unwrap(),fresh_stage_mtime);
    assert_eq!(counters(&usage(&app).await),
        (baseline.live_bytes,baseline.history_bytes,fresh_mf.size,baseline.unmanaged_bytes));
    absent(&root.join(&old.mutation.path));absent(&root.join(&fresh.mutation.path));
    {
        let db=s.db.lock().unwrap();
        assert_eq!(db.seq().unwrap(),seq);
        assert_eq!(db.epoch().unwrap(),epoch);
        assert_eq!(db.entry("neighbor").unwrap(),neighbor);
        assert!(db.pending().unwrap().is_none());
        assert!(db.receipt(&old.mutation).unwrap().is_none());
        assert!(db.receipt(&fresh.mutation).unwrap().is_none());
    }
    assert_eq!(fs::read(&neighbor_path).unwrap(),b"ordinary unchanged neighbor");
    assert_eq!(fs::metadata(&neighbor_path).unwrap().modified().unwrap(),neighbor_mtime);
    drop(app);drop(s);

    let s=Server::open_with_policy(&root,&state,TOKEN.into(),policy).unwrap();let app=s.router();
    s.refresh(true).unwrap();
    absent(&old_stage);assert!(description(&old).is_none());
    assert_eq!(fs::read(&fresh_stage).unwrap(),fresh_bytes);
    assert_eq!(description(&fresh).unwrap(),fresh_description);
    assert_eq!(counters(&usage(&app).await),
        (baseline.live_bytes,baseline.history_bytes,fresh_mf.size,baseline.unmanaged_bytes));
    assert_eq!(s.db.lock().unwrap().seq().unwrap(),seq);

    let remaining=prepare_only(&app,&fresh).await;
    assert!(remaining.committed.is_none()&&remaining.missing.is_empty());
    let (status,raw)=request(&app,Method::POST,"/v1/commit",serde_json::to_vec(&fresh.mutation).unwrap()).await;
    assert_eq!(status,StatusCode::OK);
    let fresh_ack:Entry=serde_json::from_slice(&raw).unwrap();
    assert_eq!(fresh_ack.hash,fresh_mf.hash);
    assert_eq!(counters(&usage(&app).await),
        (baseline.live_bytes+fresh_mf.size,baseline.history_bytes,0,baseline.unmanaged_bytes));
    absent(&fresh_stage);assert!(description(&fresh).is_none());

    // A formerly expired upload is retryable as a normal new staging cycle
    // with the same original operation, not a committed or fully staged upload.
    let retry=prepare_only(&app,&old).await;
    assert!(retry.committed.is_none());
    assert_eq!(retry.missing.len(),old_mf.chunks.len());
    assert_eq!(counters(&usage(&app).await),
        (baseline.live_bytes+fresh_mf.size,baseline.history_bytes,old_mf.size,baseline.unmanaged_bytes));
    fill(&app,&old,old_bytes,&retry).await;
    let (status,raw)=request(&app,Method::POST,"/v1/commit",serde_json::to_vec(&old.mutation).unwrap()).await;
    assert_eq!(status,StatusCode::OK,"{}",String::from_utf8_lossy(&raw));
    let old_ack:Entry=serde_json::from_slice(&raw).unwrap();
    assert_eq!(old_ack.hash,old_mf.hash);
    absent(&old_stage);assert!(description(&old).is_none());
    assert_eq!(fs::read(root.join(&old.mutation.path)).unwrap(),old_bytes);
    assert_eq!(fs::read(root.join(&fresh.mutation.path)).unwrap(),fresh_bytes);
    assert_eq!(fs::read(&neighbor_path).unwrap(),b"ordinary unchanged neighbor");
    assert_eq!(fs::metadata(&neighbor_path).unwrap().modified().unwrap(),neighbor_mtime);
    assert_eq!(counters(&usage(&app).await),
        (baseline.live_bytes+old_mf.size+fresh_mf.size,baseline.history_bytes,0,baseline.unmanaged_bytes));
    let db=s.db.lock().unwrap();
    assert_eq!(db.seq().unwrap(),seq+2);
    assert_eq!(db.entry("neighbor").unwrap(),neighbor);
    assert_eq!(db.receipt(&old.mutation).unwrap(),Some(old_ack));
    assert_eq!(db.receipt(&fresh.mutation).unwrap(),Some(fresh_ack));
    assert!(db.pending().unwrap().is_none());
}

// Test-only fixture. The optional ledger is explicitly seeded only in this
// owned synthetic DB; ordinary server startup must not create that ledger.
#[tokio::test]
async fn original_history_pin_prune_preserves_physical_bytes_and_fails_closed() {
    #[cfg(windows)]
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(), Ok("off"));
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("root");
    fs::create_dir(&root).unwrap();
    let pin_bytes = b"synthetic original history physically pinned";
    let peer_bytes = b"synthetic unrelated history ordinary pruning";
    let later = b"synthetic newer live bytes";
    let neighbor = b"synthetic untouched neighbor";
    #[cfg(not(windows))]
    fs::write(root.join("pinned"), pin_bytes).unwrap();
    #[cfg(not(windows))]
    fs::write(root.join("peer"), peer_bytes).unwrap();
    fs::write(root.join("neighbor"), neighbor).unwrap();
    let s = Server::open_with_policy(&root, &t.path().join("state"),
                                     TOKEN.into(), Policy::default()).unwrap();
    assert!(s.w.work.canonicalize().unwrap().starts_with(t.path().canonicalize().unwrap()));
    let app = s.router();
    #[cfg(windows)]
    {
        seed_owned_initial_history_source(&s,&app,&root,"pinned",pin_bytes).await;
        seed_owned_initial_history_source(&s,&app,&root,"peer",peer_bytes).await;
    }
    let epoch = s.db.lock().unwrap().epoch().unwrap();
    for name in ["pinned", "peer"] {
        let old = s.db.lock().unwrap().entry(name).unwrap();
        let m = Mutation {
            id: digest(format!("synthetic physical retention edit {name}").as_bytes()),
            path: name.into(), epoch: epoch.clone(), basis: old.revision,
            entry: manifest(&later[..]).unwrap().entry(),
        };
        assert_eq!(upload(&app, m, later).await, StatusCode::OK);
    }
    drop(app);
    let db = s.db.lock().unwrap();
    let mut pins = cloudsync::storage::list(&db, Some("pinned"), None, 8).unwrap();
    let mut peers = cloudsync::storage::list(&db, Some("peer"), None, 8).unwrap();
    assert_eq!(pins.len(), 1); assert_eq!(peers.len(), 1);
    let pin = pins.pop().unwrap(); let peer = peers.pop().unwrap();
    assert_ne!(pin.id, peer.id);
    assert_eq!(pin.entry.hash, digest(pin_bytes)); assert_eq!(peer.entry.hash, digest(peer_bytes));
    let pin_path = s.w.work.join(format!("retired-{}", pin.id));
    let peer_path = s.w.work.join(format!("retired-{}", peer.id));
    assert_eq!(fs::read(&pin_path).unwrap(), pin_bytes);
    assert_eq!(fs::read(&peer_path).unwrap(), peer_bytes);
    let pin_mtime = fs::metadata(&pin_path).unwrap().modified().unwrap();
    #[cfg(windows)]
    let pin_identity = cloudsync::cloud::file_id(&pin_path).unwrap();
    let pin_row: (String, String, u64, u64) = db.db.query_row(
        "SELECT path,entry,created,size FROM main.history WHERE id=?1",
        [&pin.id], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
    let peer_row: (String, String, u64, u64) = db.db.query_row(
        "SELECT path,entry,created,size FROM main.history WHERE id=?1",
        [&peer.id], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
    let seq = db.seq().unwrap();
    let charged = (pin_bytes.len()+peer_bytes.len()) as u64;
    assert_eq!(cloudsync::storage::usage(&s.w,&db).unwrap().history_bytes, charged);
    let absent_at_start: bool = db.db.query_row(
        "SELECT NOT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name='native_original_delete_v1')",
        [], |r|r.get(0)).unwrap();
    assert!(absent_at_start, "ordinary startup must not activate original-ID ledger");
    // Exact schema of the candidate, copied only for this owned test database.
    db.db.execute_batch("CREATE TABLE native_original_delete_v1(object_id TEXT PRIMARY KEY,epoch TEXT NOT NULL,path TEXT NOT NULL,parent_id TEXT NOT NULL,old_revision INTEGER NOT NULL,deleted_revision INTEGER NOT NULL,history_id TEXT NOT NULL UNIQUE,old_entry TEXT NOT NULL,delete_operation TEXT NOT NULL UNIQUE,delete_ack TEXT NOT NULL) WITHOUT ROWID").unwrap();
    let missing = "0".repeat(32);
    assert_ne!(missing, pin.id); assert_ne!(missing, peer.id);
    db.db.execute("INSERT INTO main.native_original_delete_v1 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
      rusqlite::params!["a".repeat(32),epoch,pin_row.0,"b".repeat(32),1u64,2u64,
                       missing,pin_row.1,"c".repeat(64),"synthetic ack not used by retention"])
      .unwrap();
    let policy = Policy {history_days:0, history_bytes:1, ..Policy::default()};
    let read_row = |id: &str| -> (String,String,u64,u64) {
        db.db.query_row("SELECT path,entry,created,size FROM main.history WHERE id=?1",
                        [id], |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap()
    };
    let both_retained = || {
        assert_eq!(fs::read(&pin_path).unwrap(), pin_bytes);
        assert_eq!(fs::read(&peer_path).unwrap(), peer_bytes);
        assert_eq!(read_row(&pin.id), pin_row);
        assert_eq!(read_row(&peer.id), peer_row);
        assert_eq!(db.seq().unwrap(), seq);
        assert_eq!(cloudsync::storage::usage(&s.w,&db).unwrap().history_bytes, charged);
    };
    // Missing referenced history, then malformed reference, then a mismatched
    // path must all hold before any candidate history file is removed.
    assert!(cloudsync::storage::prune_history(&s.w,&db,&policy).is_err()); both_retained();
    db.db.execute("UPDATE main.native_original_delete_v1 SET history_id='malformed'",[]).unwrap();
    assert!(cloudsync::storage::prune_history(&s.w,&db,&policy).is_err()); both_retained();
    db.db.execute("UPDATE main.native_original_delete_v1 SET history_id=?1,path='wrong-path'",
                  [&pin.id]).unwrap();
    assert!(cloudsync::storage::prune_history(&s.w,&db,&policy).is_err()); both_retained();
    db.db.execute("UPDATE main.native_original_delete_v1 SET path=?1",[&pin_row.0]).unwrap();
    // A single valid pin leaves exactly one eligible ordinary sibling to prune.
    assert_eq!(cloudsync::storage::prune_history(&s.w,&db,&policy).unwrap(),1);
    assert_eq!(fs::read(&pin_path).unwrap(),pin_bytes);
    assert_eq!(fs::metadata(&pin_path).unwrap().modified().unwrap(),pin_mtime);
    #[cfg(windows)]
    assert_eq!(cloudsync::cloud::file_id(&pin_path).unwrap(),pin_identity);
    assert_eq!(read_row(&pin.id),pin_row);
    assert!(matches!(fs::symlink_metadata(&peer_path),Err(e) if e.kind()==std::io::ErrorKind::NotFound));
    let peer_exists: bool = db.db.query_row("SELECT EXISTS(SELECT 1 FROM main.history WHERE id=?1)",
                                            [&peer.id],|r|r.get(0)).unwrap();
    assert!(!peer_exists);
    assert_eq!(db.seq().unwrap(),seq);
    assert_eq!(cloudsync::storage::usage(&s.w,&db).unwrap().history_bytes,pin_bytes.len() as u64);
    assert_eq!(fs::read(root.join("pinned")).unwrap(),later);
    assert_eq!(fs::read(root.join("peer")).unwrap(),later);
    assert_eq!(fs::read(root.join("neighbor")).unwrap(),neighbor);
    assert_eq!(cloudsync::storage::prune_history(&s.w,&db,&policy).unwrap(),0);
    assert_eq!(read_row(&pin.id),pin_row);
    assert_eq!(fs::read(&pin_path).unwrap(),pin_bytes);
}
// Actual in-process Native router regression. The oversized archive is an
// owned synthetic file; no account, server socket or real history is used.
#[tokio::test]
async fn native_restore_oversized_history_refuses_before_stage_or_ack(){
    let t=tempfile::tempdir().unwrap();
    let root=t.path().join("root");let state=t.path().join("state");
    fs::create_dir(&root).unwrap();
    let original=b"oldbytes";let current=b"newcopy";let neighbor=b"neighbor";
    fs::write(root.join("file"),original).unwrap();fs::write(root.join("neighbor"),neighbor).unwrap();
    let s=Server::open_with_policy(&root,&state,TOKEN.into(),Policy{staging_bytes:32,..Policy::default()}).unwrap();
    let app=s.router();
    let (epoch,prior)={let db=s.db.lock().unwrap();(db.epoch().unwrap(),db.entry("file").unwrap())};
    let put=Mutation{id:digest(b"native restore bound upload fixture"),path:"file".into(),
        epoch:epoch.clone(),basis:prior.revision,entry:manifest(&current[..]).unwrap().entry()};
    assert_eq!(upload(&app,put,current).await,StatusCode::OK);
    let (seq,basis,version)={let db=s.db.lock().unwrap();
        let rows=cloudsync::storage::list(&db,Some("file"),None,10).unwrap();assert_eq!(rows.len(),1);
        (db.seq().unwrap(),db.entry("file").unwrap().revision,rows[0].clone())};
    assert_eq!(version.entry.size,original.len() as u64);assert_eq!(version.entry.hash,digest(original));
    let archive=s.w.work.join(format!("retired-{}",version.id));
    assert_eq!(fs::read(&archive).unwrap(),original);
    let stages=||{let mut names=fs::read_dir(&s.w.work).unwrap().map(|e|e.unwrap().file_name())
        .filter(|n|n.to_str().is_some_and(|x|x.starts_with("restore-"))).collect::<Vec<_>>();
        names.sort();names};
    let before=stages();
    // A larger still-owned historical file no longer matches the committed
    // version. This test verifies the real admission path, while the pure
    // bounded stream regression covers growth during a copy.
    let oversized=vec![b'x';128];fs::write(&archive,&oversized).unwrap();
    let operation=digest(b"native restore oversized admission fixture");
    let body=serde_json::to_vec(&serde_json::json!({"id":version.id,"operation":operation,"epoch":epoch,"basis":basis,"path":"file"})).unwrap();
    let (status,_)=request(&app,Method::POST,"/v1/history/restore",body.clone()).await;
    assert!(!status.is_success());
    assert_eq!(stages(),before,"invalid archive must not create a restore stage");
    assert_eq!(fs::read(root.join("file")).unwrap(),current);
    assert_eq!(fs::read(root.join("neighbor")).unwrap(),neighbor);
    assert_eq!(fs::read(&archive).unwrap(),oversized);
    {
        let db=s.db.lock().unwrap();
        assert_eq!(db.seq().unwrap(),seq);assert_eq!(db.entry("file").unwrap().revision,basis);
        assert!(db.pending().unwrap().is_none());
        let a:i64=db.db.query_row("SELECT COUNT(*) FROM receipts WHERE id=?1",[&operation],|r|r.get(0)).unwrap();
        assert_eq!(a,0);
        let rows=cloudsync::storage::list(&db,Some("file"),None,10).unwrap();
        assert_eq!(rows.len(),1);assert_eq!(rows[0].id,version.id);
    }
    // Explicitly repair only our synthetic fixture, then one requested retry.
    // A rejected input must not have silently consumed its operation identity.
    fs::write(&archive,original).unwrap();
    assert_eq!(request(&app,Method::POST,"/v1/history/restore",body).await.0,StatusCode::OK);
    assert_eq!(fs::read(root.join("file")).unwrap(),original);
    assert_eq!(fs::read(root.join("neighbor")).unwrap(),neighbor);
    let db=s.db.lock().unwrap();
    assert_eq!(db.seq().unwrap(),seq+1);assert!(db.pending().unwrap().is_none());
    let a:i64=db.db.query_row("SELECT COUNT(*) FROM receipts WHERE id=?1",[&operation],|r|r.get(0)).unwrap();
    assert_eq!(a,1);
}

#[cfg(any(windows, unix))]
#[tokio::test]
async fn native_restore_replaced_file_refuses_before_quota_and_retries_once() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("root");
    let state = t.path().join("state");
    fs::create_dir(&root).unwrap();
    let mut policy = Policy { workspace_bytes: 12, staging_bytes: 16, ..Policy::default() };
    let s = Server::open_with_policy(&root, &state, TOKEN.into(), policy.clone()).unwrap();
    let app = s.router();
    let epoch = s.db.lock().unwrap().epoch().unwrap();
    let original: &[u8] = b"original";
    let current: &[u8] = b"live";
    for bytes in [original, current] {
        let basis = s.db.lock().unwrap().entry("file").unwrap().revision;
        let m = Mutation { id: digest(bytes), path: "file".into(), epoch: epoch.clone(), basis,
            entry: manifest(bytes).unwrap().entry() };
        assert_eq!(upload(&app, m, bytes).await, StatusCode::OK);
    }
    let (old, version, seq) = {
        let db = s.db.lock().unwrap();
        let versions = cloudsync::storage::list(&db, Some("file"), None, 8).unwrap();
        assert_eq!(versions.len(), 1);
        (db.entry("file").unwrap(), versions[0].clone(), db.seq().unwrap())
    };
    let operation = digest(b"replace stale target");
    let restore = |path: &str, basis: u64, op: &str| serde_json::to_vec(&serde_json::json!({
        "id":version.id, "path":path, "operation":op, "epoch":epoch, "basis":basis
    })).unwrap();
    let body = restore("file", old.revision, &operation);
    let uri = "/v1/history/restore";
    // Hold the original outside the sync tree to prevent FileID reuse.
    let path = root.join("file");
    let held = t.path().join("held.bin");
    fs::rename(&path, &held).unwrap();
    fs::write(&path, current).unwrap();
    let replaced = s.w.inspect("file", None, true).unwrap();
    assert!(replaced.same(&old) && !old.file_key.is_empty() && !replaced.file_key.is_empty());
    assert_ne!(replaced.file_key, old.file_key);
    let (a, b) = tokio::join!(request(&app, Method::POST, uri, body.clone()),
                              request(&app, Method::POST, uri, body.clone()));
    for reply in [a, b] {
        assert_eq!(reply.0, StatusCode::CONFLICT);
        assert!(String::from_utf8_lossy(&reply.1).contains("local server change not yet indexed"));
    }
    let receipts = |s: &Server| -> i64 {
        s.db.lock().unwrap().db.query_row("SELECT COUNT(*) FROM receipts WHERE id=?1",
            [&operation], |r| r.get(0)).unwrap()
    };
    assert_eq!(receipts(&s), 0);
    {
        let db = s.db.lock().unwrap();
        assert!(db.pending().unwrap().is_none());
        assert_eq!(db.seq().unwrap(), seq);
        assert_eq!(db.entry("file").unwrap(), old);
        let u = cloudsync::storage::usage(&s.w, &db).unwrap();
        assert_eq!((u.live_bytes, u.history_bytes, u.staging_bytes), (4, 8, 0));
    }
    assert_eq!(s.w.inspect("file", None, true).unwrap().file_key, replaced.file_key);
    assert_eq!(fs::read(&path).unwrap(), current);
    fs::rename(&path, t.path().join("other.bin")).unwrap();
    fs::rename(&held, &path).unwrap();
    let other = restore("copy", 0, &digest(b"fill remaining quota"));
    assert_eq!(request(&app, Method::POST, uri, other).await.0, StatusCode::OK);
    let denied = request(&app, Method::POST, uri, body.clone()).await;
    assert_eq!(denied.0, StatusCode::CONFLICT);
    assert!(String::from_utf8_lossy(&denied.1).contains("workspace storage quota exceeded"));
    assert_eq!(receipts(&s), 0);
    assert_eq!(cloudsync::storage::staging(&s.w).unwrap(), 0);
    assert_eq!(fs::read(&path).unwrap(), current);
    drop(app);
    drop(s);

    // A reopened server can admit exactly one replacement with the same ID.
    policy.workspace_bytes = 16;
    policy.staging_bytes = 8;
    let s = Server::open_with_policy(&root, &state, TOKEN.into(), policy).unwrap();
    let app = s.router();
    let (a, b) = tokio::join!(request(&app, Method::POST, uri, body.clone()),
                              request(&app, Method::POST, uri, body));
    assert_eq!(a.0, StatusCode::OK);
    assert_eq!(a, b);
    assert_eq!(receipts(&s), 1);
    let db = s.db.lock().unwrap();
    assert_eq!(db.seq().unwrap(), seq + 2);
    assert!(db.pending().unwrap().is_none());
    assert_eq!(serde_json::from_slice::<Entry>(&a.1).unwrap(), db.entry("file").unwrap().wire());
    let u = cloudsync::storage::usage(&s.w, &db).unwrap();
    assert_eq!((u.live_bytes, u.history_bytes, u.staging_bytes), (16, 12, 0));
    for target in [path, root.join("copy"), s.w.work.join(format!("retired-{}", version.id))] {
        assert_eq!(fs::read(target).unwrap(), original);
    }
    assert_eq!(fs::read(t.path().join("other.bin")).unwrap(), current);
}

#[cfg(target_os="linux")]
mod namespace_case_collisions{
    use super::*;
    use cloudsync::{clientdb,index::Index,storage};

    fn fixture()->(tempfile::TempDir,Server,Router,String){
        let t=tempfile::tempdir().unwrap();let root=t.path().join("root");
        fs::create_dir_all(root.join("Docs")).unwrap();fs::write(root.join("Docs/Report.txt"),b"old").unwrap();
        let s=Server::open(&root,&t.path().join("state"),TOKEN.into()).unwrap();let app=s.router();
        let epoch=s.db.lock().unwrap().epoch().unwrap();
        (t,s,app,epoch)
    }
    #[tokio::test]
    async fn directory_race_preserves_reopen_and_client_snapshot(){
        let (t,s,app,epoch)=fixture();
        let create=|path:&str|Mutation{id:digest(path.as_bytes()),epoch:epoch.clone(),path:path.into(),basis:0,entry:Entry::directory()};
        let first=create("Plans");let second=create("plans");
        assert_eq!(request(&app,Method::POST,"/v1/commit",serde_json::to_vec(&first).unwrap()).await.0,StatusCode::OK);
        let seq=s.db.lock().unwrap().seq().unwrap();
        assert_eq!(request(&app,Method::POST,"/v1/commit",serde_json::to_vec(&second).unwrap()).await.0,StatusCode::CONFLICT);
        assert!(s.w.root.join("Plans").is_dir()&&!s.w.root.join("plans").exists());
        {
            let db=s.db.lock().unwrap();assert_eq!(db.seq().unwrap(),seq);
            assert!(db.pending().unwrap().is_none()&&db.receipt(&second).unwrap().is_none());
        }
        drop(app);drop(s);
        let s=Server::open(&t.path().join("root"),&t.path().join("state"),TOKEN.into()).unwrap();
        let snapshot=s.db.lock().unwrap().snapshot().unwrap();assert_eq!(snapshot.seq,seq);
        let client=Index::open(&t.path().join("client.db"),t.path()).unwrap();
        clientdb::replace_remote(&client,&snapshot.epoch,snapshot.seq,None,|add|{
            for (path,entry) in &snapshot.entries{add(path.clone(),entry.clone())?;}
            Ok(())
        }).unwrap();
        assert_eq!(client.client_state().unwrap().remote,snapshot.entries);
    }
    #[tokio::test]
    async fn upload_checks_every_ancestor_before_reserving_space(){
        let (_t,s,app,epoch)=fixture();
        for path in ["docs/b.txt","docs/sub/b.txt","Docs/report.txt"]{
            let manifest=manifest(&b"new"[..]).unwrap();
            let m=Mutation{id:digest(path.as_bytes()),epoch:epoch.clone(),path:path.into(),basis:0,entry:manifest.entry()};
            let body=serde_json::to_vec(&Upload{mutation:m.clone(),manifest}).unwrap();
            assert_eq!(request(&app,Method::POST,"/v1/upload",body).await.0,StatusCode::CONFLICT,"{path}");
            assert!(!s.w.work.join(format!("upload-{}.json",m.id)).exists());
            assert_eq!(storage::staging(&s.w).unwrap(),0);assert!(!s.w.root.join(path).exists());
        }
    }
    #[tokio::test]
    async fn upload_rechecks_at_commit_after_another_client_claims_the_name(){
        let (_t,s,app,epoch)=fixture();
        let bytes=b"staged";let manifest=manifest(&bytes[..]).unwrap();
        let m=Mutation{id:digest(b"prepared"),epoch,path:"Docs/new.txt".into(),basis:0,entry:manifest.entry()};
        let body=serde_json::to_vec(&Upload{mutation:m.clone(),manifest}).unwrap();
        assert_eq!(request(&app,Method::POST,"/v1/upload",body).await.0,StatusCode::OK);
        let chunk=format!("/v1/upload/chunk?id={}&index=0",m.id);
        assert_eq!(request(&app,Method::PUT,&chunk,bytes.to_vec()).await.0,StatusCode::NO_CONTENT);
        let winner=Mutation{id:digest(b"winner"),path:"Docs/New.txt".into(),..m.clone()};
        assert_eq!(upload(&app,winner,bytes).await,StatusCode::OK);
        let seq=s.db.lock().unwrap().seq().unwrap();
        assert_eq!(request(&app,Method::POST,"/v1/commit",serde_json::to_vec(&m).unwrap()).await.0,StatusCode::CONFLICT);
        assert!(s.w.root.join("Docs/New.txt").is_file()&&!s.w.root.join(&m.path).exists());
        assert!(!s.w.work.join(format!("publish-{}",m.id)).exists());
        assert_eq!(storage::staging(&s.w).unwrap(),bytes.len() as u64); // Only the original resumable upload.
        let db=s.db.lock().unwrap();assert_eq!(db.seq().unwrap(),seq);
        assert!(db.pending().unwrap().is_none()&&db.receipt(&m).unwrap().is_none());
    }
    #[tokio::test]
    async fn restore_rejects_alias_but_exact_update_and_delete_work(){
        let (_t,s,app,epoch)=fixture();let path="Docs/Report.txt";
        let basis=s.db.lock().unwrap().entry(path).unwrap().revision;
        let update=Mutation{id:digest(b"update"),epoch:epoch.clone(),path:path.into(),basis,entry:manifest(&b"new"[..]).unwrap().entry()};
        assert_eq!(upload(&app,update,b"new").await,StatusCode::OK);
        let version=storage::list(&s.db.lock().unwrap(),Some(path),None,1).unwrap().remove(0);
        let body=serde_json::json!({"id":version.id,"operation":digest(b"restore"),"epoch":epoch,"basis":0,"path":"Docs/report.txt"});
        assert_eq!(request(&app,Method::POST,"/v1/history/restore",serde_json::to_vec(&body).unwrap()).await.0,StatusCode::CONFLICT);
        assert_eq!(storage::staging(&s.w).unwrap(),0);assert!(!s.w.root.join("Docs/report.txt").exists());
        assert_eq!(fs::read(s.w.root.join(path)).unwrap(),b"new");
        let basis=s.db.lock().unwrap().entry(path).unwrap().revision;
        let delete=Mutation{id:digest(b"delete"),epoch,path:path.into(),basis,entry:Entry::default()};
        assert_eq!(request(&app,Method::POST,"/v1/commit",serde_json::to_vec(&delete).unwrap()).await.0,StatusCode::OK);
        assert!(!s.w.root.join(path).exists());
    }
    #[tokio::test]
    async fn dav_exact_name_with_legacy_case_collision(){
        for workspace_bytes in [0,64]{
            let t=tempfile::tempdir().unwrap();let root=t.path().join("root");fs::create_dir(&root).unwrap();
            let policy=Policy{workspace_bytes,..Policy::default()};
            let s=Server::open_with_policy(&root,&t.path().join("state"),TOKEN.into(),policy).unwrap();let app=s.router();
            let mut entries=Entries::new();
            for path in ["File","file"]{
                fs::write(root.join(path),path).unwrap();
                entries.insert(path.into(),s.w.inspect(path,None,true).unwrap());
            }
            s.db.lock().unwrap().observe_scan(entries).unwrap();
            let (epoch,basis)={let db=s.db.lock().unwrap();(db.epoch().unwrap(),db.entry("File").unwrap().revision)};
            let update=Mutation{id:digest(b"exact"),epoch,path:"File".into(),basis,entry:manifest(&b"updated"[..]).unwrap().entry()};
            assert_eq!(upload(&app,update,b"updated").await,StatusCode::OK);
            assert_eq!(fs::read(root.join("File")).unwrap(),b"updated");
            assert_eq!(fs::read(root.join("file")).unwrap(),b"file");
            let dav=|method:&str,path:&str|Request::builder().method(method).uri(format!("/dav/{path}")).header("authorization",format!("Bearer {TOKEN}"));
            let lock=|path:&str|dav("LOCK",path).header("depth","0").header("content-type","application/xml")
                .body(Body::from(r#"<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>"#)).unwrap();
            // Quota refresh cannot scan two live spellings. Leave both indexed,
            // but remove the alias on disk before the first mandatory scan.
            if workspace_bytes!=0{fs::remove_file(root.join("file")).unwrap();}
            let locked=app.clone().oneshot(lock("File")).await.unwrap();
            assert_eq!(locked.status(),StatusCode::OK);
            assert_eq!(app.clone().oneshot(lock("FILE")).await.unwrap().status(),StatusCode::CONFLICT);
            assert!(!root.join("FILE").exists());
            let unlock=dav("UNLOCK","File").header("lock-token",&locked.headers()["lock-token"]).body(Body::empty()).unwrap();
            assert!(app.clone().oneshot(unlock).await.unwrap().status().is_success());
            if workspace_bytes==0{
                assert_eq!(fs::read(root.join("file")).unwrap(),b"file");
                fs::remove_file(root.join("file")).unwrap(); // PUT preflight also scans.
            }
            let put=dav("PUT","File").header("content-length","3").body(Body::from("new")).unwrap();
            assert!(app.oneshot(put).await.unwrap().status().is_success());
            assert_eq!(fs::read(root.join("File")).unwrap(),b"new");
            assert_eq!(s.db.lock().unwrap().entry("File").unwrap().hash,digest(b"new"));
        }
    }
    #[tokio::test]
    async fn dav_unicode_collision_precedes_quota_error(){
        let t=tempfile::tempdir().unwrap();let root=t.path().join("root");fs::create_dir(&root).unwrap();
        fs::write(root.join("É"),b"x").unwrap();
        let policy=Policy{workspace_bytes:1,..Policy::default()};
        let s=Server::open_with_policy(&root,&t.path().join("state"),TOKEN.into(),policy).unwrap();
        let put=Request::builder().method(Method::PUT).uri("/dav/%C3%A9").header("authorization",format!("Bearer {TOKEN}"))
            .header("content-length","1").body(Body::from("y")).unwrap();
        assert_eq!(s.router().oneshot(put).await.unwrap().status(),StatusCode::CONFLICT);
        assert!(!root.join("é").exists());assert_eq!(storage::staging(&s.w).unwrap(),0);
    }
    #[tokio::test]
    async fn dav_rejects_aliases_before_staging_or_history_capture(){
        let (_t,s,app,_)=fixture();let seq=s.db.lock().unwrap().seq().unwrap();
        let mut statuses=Vec::new();
        for (method,path) in [("PUT","Docs/report.txt"),("MKCOL","docs"),("COPY","Docs/Report.txt"),("MOVE","Docs/Report.txt")]{
            let mut req=Request::builder().method(method).uri(format!("/dav/{path}")).header("authorization",format!("Bearer {TOKEN}"));
            if matches!(method,"COPY"|"MOVE"){req=req.header("destination","/dav/DoCs");}
            let body=if method=="PUT"{req=req.header("content-length","3");Body::from("put")}else{Body::empty()};
            statuses.push(app.clone().oneshot(req.body(body).unwrap()).await.unwrap().status());
        }
        let lock=Request::builder().method("LOCK").uri("/dav/Docs/REPORT.txt")
            .header("authorization",format!("Bearer {TOKEN}")).header("depth","0").header("content-type","application/xml")
            .body(Body::from(r#"<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>"#)).unwrap();
        statuses.push(app.oneshot(lock).await.unwrap().status());
        assert_eq!(statuses,[StatusCode::CONFLICT;5]);
        assert!(!s.w.root.join("Docs/REPORT.txt").exists());
        assert!(!s.w.root.join("Docs/report.txt").exists()&&!s.w.root.join("docs").exists()&&!s.w.root.join("DoCs").exists());
        assert_eq!(fs::read(s.w.root.join("Docs/Report.txt")).unwrap(),b"old");
        let db=s.db.lock().unwrap();assert_eq!(db.seq().unwrap(),seq);assert!(db.pending().unwrap().is_none());
        let usage=storage::usage(&s.w,&db).unwrap();assert_eq!((usage.live_bytes,usage.history_bytes,usage.staging_bytes),(3,0,0));
    }
}
