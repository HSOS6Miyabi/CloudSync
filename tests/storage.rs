use cloudsync::{index::Mutation,model::*,server::{Server,Upload,Missing},storage::{Policy,Version,Usage}};
use axum::{body::{Body,to_bytes},http::{Request,Method,StatusCode},Router};
use tower::ServiceExt;
use std::fs;
const TOKEN:&str="storage-test-token-123456";
async fn request(app:&Router,method:Method,uri:&str,data:Vec<u8>)->(StatusCode,Vec<u8>){
    let r=app.clone().oneshot(Request::builder().method(method).uri(uri).header("authorization",format!("Bearer {TOKEN}"))
        .header("content-type","application/json").body(Body::from(data)).unwrap()).await.unwrap();
    (r.status(),to_bytes(r.into_body(),64*1024*1024).await.unwrap().to_vec())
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
