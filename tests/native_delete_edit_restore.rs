#![cfg(windows)]
// One owned loopback Native Server/Client scenario: delete vs offline file edit,
// occupied conflict destination, normal move of that destination, and restore.
use cloudsync::{client::Client, cloud::file_id, index::Mutation,
    model::{digest, manifest, new_id, Entry}, moves::{digest_tree, MoveRequest, MoveReceipt},
    server::{Missing, Server, Upload}, storage::Version};
use reqwest::{blocking::Client as Http, Method, StatusCode};
use serde::{de::DeserializeOwned, Serialize};
use std::{fs, io::Write, os::windows::fs::MetadataExt, path::{Path,PathBuf}, time::{Duration,SystemTime}};

const TOKEN:&str="native-delete-edit-restore-synthetic-only";
const TARGET:&str="visible.txt";
const NEIGHBOR:&str="neighbor.txt";
const MOVED:&str="unrelated-name-kept.txt";
const ORIGINAL:&[u8]=b"original server version";
const EDIT:&[u8]=b"edited offline by the existing client";
const EXISTS:&[u8]=b"unrelated legitimate conflict-path occupant";
const OTHER:&[u8]=b"unchanged neighbor file";

fn ordinary(p:&Path)->fs::Metadata {
    let m=fs::symlink_metadata(p).unwrap();
    assert_eq!(m.file_attributes()&0x400,0,"owned fixture reparse point");
    m
}
fn lab()->PathBuf {
    let p=PathBuf::from(std::env::var_os("CLOUDSYNC_NATIVE_DELETE_EDIT_PARENT")
        .expect("unique empty synthetic local D: parent required"));
    assert!(p.is_absolute());
    assert!(p.components().next().unwrap().as_os_str().to_string_lossy().eq_ignore_ascii_case("D:"));
    for a in p.ancestors(){assert!(ordinary(a).is_dir());}
    let c=p.canonicalize().unwrap();
    let c=c.to_str().unwrap();
    assert!(c.strip_prefix(r"\\?\").unwrap_or(c).eq_ignore_ascii_case(p.to_str().unwrap()));
    assert!(p.read_dir().unwrap().next().is_none());
    let lab=p.join(format!("native-delete-edit-restore-{}",new_id()));
    fs::create_dir(&lab).unwrap();
    eprintln!("NATIVE_DELETE_EDIT_RESTORE_FIXTURE {}",lab.display());
    lab
}
fn evidence(d:&Path,name:&str,v:&impl Serialize){
    let mut f=fs::OpenOptions::new().write(true).create_new(true).open(d.join(name)).unwrap();
    serde_json::to_writer_pretty(&mut f,v).unwrap();f.write_all(b"\n").unwrap();f.sync_all().unwrap();
}
fn missing(p:&Path)->bool {
    fs::symlink_metadata(p).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound)
}
#[derive(Debug, PartialEq, Eq, Serialize)]
struct FileProof { id:String,hash:String,len:u64,modified:SystemTime }
fn proof(p:&Path,expected:&[u8])->FileProof{
    let m=ordinary(p);
    assert!(m.is_file()&&m.len()==expected.len() as u64);
    let id=file_id(p).unwrap(); assert!(!id.is_empty());
    let b=fs::read(p).unwrap();assert_eq!(b,expected);
    assert_eq!(file_id(p).unwrap(),id);
    let mt=m.modified().unwrap();
    assert_eq!(ordinary(p).modified().unwrap(),mt);
    FileProof{id,hash:digest(&b),len:m.len(),modified:mt}
}
fn put_new(p:&Path,bytes:&[u8]){
    let mut f=fs::OpenOptions::new().write(true).create_new(true).open(p).unwrap();f.write_all(bytes).unwrap();f.sync_all().unwrap();
}

struct Listener {
    endpoint:String,
    stop:Option<tokio::sync::oneshot::Sender<()>>,
    join:Option<std::thread::JoinHandle<()>>,
}
impl Listener {
    fn start(server:Server)->Self {
        let (tx,rx)=std::sync::mpsc::sync_channel(1);
        let (stop,done)=tokio::sync::oneshot::channel();
        let join=std::thread::spawn(move||{
            let rt=tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async{
                let bound=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr=bound.local_addr().unwrap();
                assert!(addr.ip().is_loopback());
                tx.send(format!("http://{addr}")).unwrap();
                axum::serve(bound,server.router()).with_graceful_shutdown(async{let _=done.await;}).await.unwrap();
            });
        });
        let endpoint=rx.recv_timeout(Duration::from_secs(10)).unwrap();
        Self{endpoint,stop:Some(stop),join:Some(join)}
    }
    fn finish(mut self){
        self.stop.take().unwrap().send(()).unwrap();
        self.join.take().unwrap().join().unwrap();
    }
}
impl Drop for Listener{
    fn drop(&mut self){
        if let Some(stop)=self.stop.take(){let _=stop.send(());}
        if let Some(join)=self.join.take(){let _=join.join();}
    }
}
fn req(h:&Http,url:&str,m:Method,p:&str)->reqwest::blocking::RequestBuilder{
    assert!(url.starts_with("http://127.0.0.1:"));
    h.request(m,format!("{url}{p}")).bearer_auth(TOKEN)
}
fn json<T:DeserializeOwned>(r:reqwest::blocking::Response)->T {
    assert_eq!(r.status(),StatusCode::OK);
    r.json().unwrap()
}
fn complete_upload(h:&Http,url:&str,m:&Mutation,bytes:&[u8]){
    let mf=manifest(bytes).unwrap();
    let u=Upload{mutation:m.clone(),manifest:mf.clone()};
    let missing:Missing=json(req(h,url,Method::POST,"/v1/upload").json(&u).send().unwrap());
    assert!(missing.committed.is_none()&&!missing.missing.is_empty());
    for i in missing.missing {
        let c=&mf.chunks[i];let a=c.offset as usize;let b=a+c.len as usize;
        let r=req(h,url,Method::PUT,&format!("/v1/upload/chunk?id={}&index={i}",m.id))
            .body(bytes[a..b].to_vec()).send().unwrap();
        assert_eq!(r.status(),StatusCode::NO_CONTENT);
    }
    let ready:Missing=json(req(h,url,Method::POST,"/v1/upload").json(&u).send().unwrap());
    assert!(ready.committed.is_none()&&ready.missing.is_empty());
}
fn commit(h:&Http,url:&str,m:&Mutation)->Entry{
    json(req(h,url,Method::POST,"/v1/commit").json(m).send().unwrap())
}
fn version_bytes(h:&Http,url:&str,id:&str,expected:&[u8]){
    let x=req(h,url,Method::GET,&format!("/v1/history/file?id={id}")).send().unwrap();
    assert_eq!(x.status(),StatusCode::OK);
    assert_eq!(x.bytes().unwrap().as_ref(),expected);
}
fn histories(h:&Http,url:&str)->Vec<Version>{
    json(req(h,url,Method::GET,&format!("/v1/history?path={TARGET}")).send().unwrap())
}

#[test]
#[ignore = "explicit new isolated D: root and ordinary localhost only"]
fn native_delete_vs_offline_edit_preserves_blocked_conflict_and_restores_old_history(){
    let lab=lab();
    let root=lab.join("server");let local=lab.join("client");
    let state=lab.join("server-index");let local_state=lab.join("client-index");
    fs::create_dir(&root).unwrap();fs::create_dir(&local).unwrap();
    let server_file=root.join(TARGET);let client_file=local.join(TARGET);
    let neighbor=root.join(NEIGHBOR);
    put_new(&server_file,ORIGINAL);put_new(&neighbor,OTHER);
    let original=proof(&server_file,ORIGINAL);
    let neighbor_proof=proof(&neighbor,OTHER);
    let s=Server::open(&root,&state,TOKEN.into()).unwrap();
    let listener=Listener::start(s.clone());
    let url=&listener.endpoint;
    let h=Http::builder().timeout(Duration::from_secs(10)).no_proxy()
        .redirect(reqwest::redirect::Policy::none()).build().unwrap();
    let (client_id,client_edit)={
        let mut c=Client::open(&local,&local_state,url.clone(),TOKEN.into(),false).unwrap();
        c.sync_once(true).unwrap();
        proof(&client_file,ORIGINAL);
        let id=c.db.epoch().unwrap();assert!(id.len()>=8&&id.is_ascii());
        drop(c); // no client instance can observe the following two server changes
        let mut f=fs::OpenOptions::new().write(true).truncate(true).open(&client_file).unwrap();
        f.write_all(EDIT).unwrap();f.sync_all().unwrap();drop(f);
        (id,proof(&client_file,EDIT))
    };
    let conflict=format!("{TARGET}.conflict-{}-{}",&client_id[..8],&digest(EDIT)[..12]);
    let obstacle=root.join(&conflict);
    let moved=root.join(MOVED);
    let deletion={
        let db=s.db.lock().unwrap();
        let before=db.entry(TARGET).unwrap();assert_eq!(before.hash,digest(ORIGINAL));
        Mutation{id:digest(new_id().as_bytes()),epoch:db.epoch().unwrap(),path:TARGET.into(),
            basis:before.revision,entry:Entry::default()}
    };
    let tombstone=commit(&h,url,&deletion);
    assert!(!tombstone.exists()&&missing(&server_file));
    let deleted_history=histories(&h,url);
    assert_eq!(deleted_history.len(),1);
    let version=&deleted_history[0];
    assert_eq!(version.entry.hash,digest(ORIGINAL));
    version_bytes(&h,url,&version.id,ORIGINAL);
    let archive=s.w.work.join(format!("retired-{}",version.id));
    let old_history=proof(&archive,ORIGINAL);
    assert_ne!(original.id,old_history.id);
    let occupant={
        let db=s.db.lock().unwrap();
        assert!(!db.entry(&conflict).unwrap().exists());
        Mutation{id:digest(new_id().as_bytes()),epoch:db.epoch().unwrap(),path:conflict.clone(),
            basis:db.entry(&conflict).unwrap().revision,entry:manifest(EXISTS).unwrap().entry()}
    };
    complete_upload(&h,url,&occupant,EXISTS);
    let occupied_entry=commit(&h,url,&occupant);
    let occupant_proof=proof(&obstacle,EXISTS);
    let (blocked_seq,blocked_receipt_count)={
        let db=s.db.lock().unwrap();
        let count:i64=db.db.query_row("SELECT COUNT(*) FROM receipts",[],|r|r.get(0)).unwrap();
        (db.seq().unwrap(),count)
    };
    {
        let mut c=Client::open(&local,&local_state,url.clone(),TOKEN.into(),false).unwrap();
        assert_eq!(c.db.epoch().unwrap(),client_id);
        let err=c.sync_once(true).expect_err("occupied deterministic conflict path must fail closed");
        assert!(format!("{err:#}").contains("conflict destination occupied"),
            "must reach the actual blocked-conflict branch: {err:#}");
        assert_eq!(proof(&client_file,EDIT),client_edit);
        assert!(missing(&server_file));
        assert_eq!(proof(&obstacle,EXISTS),occupant_proof);
        assert_eq!(proof(&archive,ORIGINAL),old_history);
        assert_eq!(proof(&neighbor,OTHER),neighbor_proof);
        let db=s.db.lock().unwrap();
        assert_eq!(db.seq().unwrap(),blocked_seq);
        let n:i64=db.db.query_row("SELECT COUNT(*) FROM receipts",[],|r|r.get(0)).unwrap();
        assert_eq!(n,blocked_receipt_count);
        assert!(db.pending().unwrap().is_none());
        assert_eq!(db.receipt(&deletion).unwrap(),Some(tombstone.clone()));
        assert_eq!(db.receipt(&occupant).unwrap(),Some(occupied_entry.clone()));
        evidence(&lab,"00-blocked-conflict.json",&serde_json::json!({
            "seq":blocked_seq,"deletion_receipt":tombstone,"occupied_receipt":occupied_entry,
            "local_edit":&client_edit,"history":&old_history,"occupied_bytes":&occupant_proof,
        }));
    }

    // Resolve the collision only by a normal checked MOVE of that unrelated
    // fixture file; no deletes, manual repair, direct state edit or overwrite.
    let relocate={
        let db=s.db.lock().unwrap();
        MoveRequest{id:digest(new_id().as_bytes()),epoch:db.epoch().unwrap(),source:conflict.clone(),
            destination:MOVED.into(),basis:digest_tree(&db.subtree_entries(&conflict).unwrap(),&conflict,true)}
    };
    let relocated:MoveReceipt=json(req(&h,url,Method::POST,"/v1/move").json(&relocate).send().unwrap());
    assert!(relocated.seq>blocked_seq);
    assert!(missing(&obstacle)&&missing(&server_file));
    assert_eq!(proof(&moved,EXISTS),occupant_proof);
    assert_eq!(proof(&archive,ORIGINAL),old_history);

    let mut c=Client::open(&local,&local_state,url.clone(),TOKEN.into(),false).unwrap();
    c.sync_once(true).unwrap();c.sync_once(true).unwrap();
    assert!(missing(&server_file)&&missing(&client_file));
    let edited=proof(&obstacle,EDIT);
    let edited_local=proof(&local.join(&conflict),EDIT);
    assert_ne!(edited.id,occupant_proof.id);
    assert_eq!(proof(&moved,EXISTS),occupant_proof);
    assert_eq!(proof(&archive,ORIGINAL),old_history);
    assert_eq!(proof(&neighbor,OTHER),neighbor_proof);
    let before_restore={
        let db=s.db.lock().unwrap();
        assert!(db.move_receipt(&relocate).unwrap().is_some());
        assert_eq!(db.receipt(&deletion).unwrap(),Some(tombstone.clone()));
        assert!(!db.entry(TARGET).unwrap().exists());
        db.seq().unwrap()
    };
    c.sync_once(true).unwrap();
    assert_eq!(s.db.lock().unwrap().seq().unwrap(),before_restore);
    assert_eq!(proof(&obstacle,EDIT),edited);
    assert_eq!(proof(&local.join(&conflict),EDIT),edited_local);
    evidence(&lab,"01-edit-preserved-and-delete-unchanged.json",&serde_json::json!({
        "seq":before_restore,"conflict_path":conflict,"server_edit":&edited,"client_edit":&edited_local,
        "relocated_unrelated":&occupant_proof,"old_history":&old_history,
    }));

    let restore={
        let db=s.db.lock().unwrap();
        Mutation{id:digest(new_id().as_bytes()),epoch:db.epoch().unwrap(),path:TARGET.into(),
            basis:db.entry(TARGET).unwrap().revision,entry:version.entry.clone()}
    };
    let req_body=serde_json::json!({"id":&version.id,"operation":&restore.id,"epoch":&restore.epoch,
        "basis":restore.basis,"path":TARGET});
    let restored:Entry=json(req(&h,url,Method::POST,"/v1/history/restore").json(&req_body).send().unwrap());
    assert_eq!(restored.hash,digest(ORIGINAL));
    let retry:Entry=json(req(&h,url,Method::POST,"/v1/history/restore").json(&req_body).send().unwrap());
    assert_eq!(retry,restored);
    let live=proof(&server_file,ORIGINAL);
    assert_ne!(live.id,old_history.id);
    c.sync_once(true).unwrap();c.sync_once(true).unwrap();
    proof(&client_file,ORIGINAL);
    assert_eq!(proof(&obstacle,EDIT),edited);
    assert_eq!(proof(&local.join(&conflict),EDIT),edited_local);
    assert_eq!(proof(&moved,EXISTS),occupant_proof);
    assert_eq!(proof(&neighbor,OTHER),neighbor_proof);
    assert_eq!(proof(&archive,ORIGINAL),old_history);
    let after=histories(&h,url);
    assert_eq!(after.len(),1);assert_eq!(after[0].id,version.id);
    version_bytes(&h,url,&version.id,ORIGINAL);
    {
        let db=s.db.lock().unwrap();
        assert_eq!(db.seq().unwrap(),before_restore+1);
        let (request_record,response):(String,String)=db.db.query_row("SELECT mutation,entry FROM receipts WHERE id=?1",[&restore.id],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
        let record:serde_json::Value=serde_json::from_str(&request_record).unwrap();
        assert_eq!(record["restore_receipt_v1"]["request"],req_body);
        assert_eq!(record["restore_receipt_v1"]["mutation"],serde_json::to_value(&restore).unwrap());
        assert_eq!(serde_json::from_str::<Entry>(&response).unwrap(),restored);
        assert!(db.receipt(&restore).is_err(),"ordinary receipt must not return a restore acknowledgement");
        assert_eq!(db.receipt(&deletion).unwrap(),Some(tombstone));
        assert!(db.pending().unwrap().is_none());
        let count:i64=db.db.query_row("SELECT COUNT(*) FROM receipts WHERE id=?1",[&restore.id],|r|r.get(0)).unwrap();
        assert_eq!(count,1);
    }
    evidence(&lab,"02-explicit-restore-keeps-all-versions.json",&serde_json::json!({
        "canonical":&live,"old_history":&old_history,"conflict":&edited,"unrelated_occupant":&occupant_proof,
        "restore_receipt":restored,"seq":before_restore+1,"restore_receipt_count":1,
    }));
    drop(c);drop(h);listener.finish();drop(s);
}
