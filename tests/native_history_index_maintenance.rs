#![cfg(windows)]
// Controlled durable Native history index migration and DDL rollback gate.
// A connection-local authorizer refuses the actual CREATE after the ordinary DROP.
use axum::{body::{to_bytes, Body}, http::{Method, Request, StatusCode}, Router};
use cloudsync::{
    cloud::file_id, index::{Index, Mutation}, model::{digest, manifest, new_id, Apply, Entry},
    server::{Missing, Server, Upload}, storage::Version,
};
use rusqlite::{Connection, Error};
use serde::Serialize;
use std::{fs, io::Write, os::windows::fs::MetadataExt, path::{Path, PathBuf}};
use tower::ServiceExt;

const TOKEN: &str = "native-history-index-maintenance-owned-fixture";
const TARGET: &str = "live.bin";

fn ordinary(p: &Path) -> fs::Metadata {
    let md = fs::symlink_metadata(p).unwrap();
    assert_eq!(md.file_attributes() & 0x400, 0, "unexpected fixture reparse point");
    md
}

fn lab() -> PathBuf {
    let parent = PathBuf::from(std::env::var_os("CLOUDSYNC_NATIVE_LATE_ABORT_PARENT")
        .expect("explicit empty ordinary synthetic D: parent required"));
    assert!(parent.is_absolute());
    assert!(parent.components().next().unwrap().as_os_str().to_string_lossy().eq_ignore_ascii_case("D:"));
    for p in parent.ancestors() { assert!(ordinary(p).is_dir()); }
    let canonical = parent.canonicalize().unwrap();
    let normal = canonical.to_str().unwrap();
    assert!(normal.strip_prefix(r"\\?\").unwrap_or(normal).eq_ignore_ascii_case(parent.to_str().unwrap()));
    assert!(parent.read_dir().unwrap().next().is_none());
    let lab = parent.join(format!("native-history-index-maintenance-{}", new_id()));
    fs::create_dir(&lab).unwrap();
    assert!(ordinary(&lab).is_dir());
    eprintln!("NATIVE_HISTORY_INDEX_MAINTENANCE_FIXTURE {}", lab.display());
    lab // retain this self-owned fixture, including assertion failures
}

fn evidence(lab: &Path, name: &str, value: &impl Serialize) {
    let mut f = fs::OpenOptions::new().write(true).create_new(true).open(lab.join(name)).unwrap();
    serde_json::to_writer_pretty(&mut f, value).unwrap();
    f.write_all(b"\n").unwrap();
    f.sync_all().unwrap();
}

#[derive(Debug, PartialEq, Eq, Serialize)]
struct FileProof { id: String, hash: String, len: u64, modified: std::time::SystemTime }

fn proof(p: &Path, expected: &[u8]) -> FileProof {
    let m = ordinary(p);
    assert!(m.is_file());
    assert_eq!(m.len(), expected.len() as u64);
    let id = file_id(p).unwrap();
    assert!(!id.is_empty());
    let bytes = fs::read(p).unwrap();
    assert_eq!(bytes, expected);
    assert_eq!(file_id(p).unwrap(), id);
    assert_eq!(ordinary(p).modified().unwrap(), m.modified().unwrap());
    FileProof { id, hash: digest(&bytes), len: m.len(), modified: m.modified().unwrap() }
}

async fn request(app: &Router, method: Method, url: &str, data: Vec<u8>) -> (StatusCode, Vec<u8>) {
    let response = app.clone().oneshot(Request::builder().method(method).uri(url)
        .header("authorization", format!("Bearer {TOKEN}"))
        .header("content-type", "application/json").body(Body::from(data)).unwrap()).await.unwrap();
    let status = response.status();
    (status, to_bytes(response.into_body(), 64 * 1024).await.unwrap().to_vec())
}

async fn stage(app: &Router, mutation: &Mutation, contents: &[u8]) {
    let mf = manifest(contents).unwrap();
    let offer = serde_json::to_vec(&Upload { mutation: mutation.clone(), manifest: mf.clone() }).unwrap();
    let (status, response) = request(app, Method::POST, "/v1/upload", offer.clone()).await;
    assert_eq!(status, StatusCode::OK);
    let open: Missing = serde_json::from_slice(&response).unwrap();
    assert!(open.committed.is_none() && !open.missing.is_empty());
    for i in open.missing {
        let c = &mf.chunks[i];
        let at = c.offset as usize;
        let end = at + c.len as usize;
        assert_eq!(request(app, Method::PUT, &format!("/v1/upload/chunk?id={}&index={i}", mutation.id),
            contents[at..end].to_vec()).await.0, StatusCode::NO_CONTENT);
    }
    let (status, response) = request(app, Method::POST, "/v1/upload", offer).await;
    assert_eq!(status, StatusCode::OK);
    let ready: Missing = serde_json::from_slice(&response).unwrap();
    assert!(ready.committed.is_none() && ready.missing.is_empty());
}

fn new_mutation(db: &Index, path: &str, contents: &[u8]) -> Mutation {
    Mutation {
        id: digest(new_id().as_bytes()), path: path.into(), epoch: db.epoch().unwrap(),
        basis: db.entry(path).unwrap().revision, entry: manifest(contents).unwrap().entry(),
    }
}

async fn commit(app: &Router, mutation: &Mutation) -> Entry {
    let (status, body) = request(app, Method::POST, "/v1/commit", serde_json::to_vec(mutation).unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    serde_json::from_slice(&body).unwrap()
}


use rusqlite::{ffi,params};
use std::ffi::{c_char,c_int,c_void,CStr};

const DENSE:&str="dense.bin";
const DENSE_COUNT:usize=6000;
const MIXED:&str="CREATE INDEX history_path ON history(path,created DESC,id)";
const DESC:&str="CREATE INDEX history_path ON history(path,created DESC,id DESC)";
const CUSTOM:&str="CREATE INDEX history_path ON history(path COLLATE NOCASE,created DESC,id DESC)";
const TARGET1:&[u8]=b"independently retained old business bytes";
const TARGET2:&[u8]=b"subsequent live business bytes";

#[derive(Default)]
struct Hook{drop_seen:u32,deny_seen:u32,premature:u32}
unsafe extern "C" fn deny_recreate(p:*mut c_void,kind:c_int,a:*const c_char,b:*const c_char,d:*const c_char,_:*const c_char)->c_int{
    if p.is_null()||a.is_null()||b.is_null()||d.is_null()||
        (kind!=ffi::SQLITE_DROP_INDEX&&kind!=ffi::SQLITE_CREATE_INDEX){return ffi::SQLITE_OK;}
    let eq=|s:*const c_char,value:&[u8]|unsafe{CStr::from_ptr(s).to_bytes()==value};
    if !(eq(a,b"history_path")&&eq(b,b"history")&&eq(d,b"main")){return ffi::SQLITE_OK;}
    // Connection-local, called only synchronously by SQLite. No SQL from the hook.
    let stats=unsafe{&mut *p.cast::<Hook>()};
    if kind==ffi::SQLITE_DROP_INDEX{stats.drop_seen+=1;return ffi::SQLITE_OK;}
    if stats.drop_seen==1{stats.deny_seen+=1;}else{stats.premature+=1;}
    ffi::SQLITE_DENY
}
struct Armed{raw:*mut ffi::sqlite3,data:Box<Hook>}
impl Armed{
    fn arm(db:&Connection)->Self{
        let raw=unsafe{db.handle()};
        let mut data=Box::new(Hook::default());
        assert_eq!(unsafe{ffi::sqlite3_set_authorizer(raw,Some(deny_recreate),(&mut *data as *mut Hook).cast())},ffi::SQLITE_OK);
        Self{raw,data}
    }
}
impl Drop for Armed{
    fn drop(&mut self){
        // Follows the fixture Index guard's lifetime; unregister before dropping Box.
        let code=unsafe{ffi::sqlite3_set_authorizer(self.raw,None,std::ptr::null_mut())};
        assert_eq!(code,ffi::SQLITE_OK);
    }
}
fn shape(c:&Connection,sql:&str,desc:bool){
    assert_eq!(c.query_row("SELECT sql FROM sqlite_schema WHERE type='index' AND name='history_path'",[],|r|r.get::<_,String>(0)).unwrap(),sql);
    let mut q=c.prepare("PRAGMA main.index_xinfo('history_path')").unwrap();
    let got=q.query_map([],|r|Ok((r.get::<_,Option<String>>(2)?,r.get::<_,i64>(3)?,r.get::<_,String>(4)?,r.get::<_,i64>(5)?))).unwrap()
        .collect::<rusqlite::Result<Vec<_>>>().unwrap();
    if sql!=CUSTOM{
        assert_eq!(got,vec![(Some("path".into()),0,"BINARY".into(),1),(Some("created".into()),1,"BINARY".into(),1),
            (Some("id".into()),if desc{1}else{0},"BINARY".into(),1),(None,0,"BINARY".into(),0)]);
    }else{assert_eq!(got[0].2,"NOCASE");}
    let mode:String=c.pragma_query_value(Some(rusqlite::DatabaseName::Main),"journal_mode",|row|row.get(0)).unwrap();
    let sync:i64=c.pragma_query_value(Some(rusqlite::DatabaseName::Main),"synchronous",|row|row.get(0)).unwrap();
    assert_eq!((mode.as_str(),sync),("wal",2));
}
type HistoryRow=(String,String,String,i64,i64);
#[derive(Debug,PartialEq,Eq,Serialize)]
struct Snapshot{
    epoch:String, seq:u64, checkpoint:Option<String>, data:String,
    receipts:Vec<(String,String,String)>, pending:bool,
}
fn snapshot(db:&Index)->Snapshot{
    let mut q=db.db.prepare("SELECT id,path,entry,created,size FROM history ORDER BY id").unwrap();
    let rows:Vec<HistoryRow>=q.query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
    assert_eq!(rows.len(),DENSE_COUNT+1);
    let mut q=db.db.prepare("SELECT id,mutation,entry FROM receipts ORDER BY id").unwrap();
    let receipts=q.query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
    assert_eq!(receipts.len(),1);
    let seq=db.seq().unwrap();
    Snapshot{epoch:db.epoch().unwrap(),seq,checkpoint:db.history_checkpoint(seq).unwrap(),
        data:digest(&serde_json::to_vec(&rows).unwrap()),receipts,pending:db.pending().unwrap().is_some()}
}
fn stable(server:&Server,base:&Snapshot,live:&FileProof,archive:&FileProof,id:&str){
    assert_eq!(&snapshot(&server.db.lock().unwrap()),base);
    let w=&server.w;
    assert_eq!(&proof(&w.root.join(TARGET),TARGET2),live);
    assert_eq!(&proof(&w.work.join(format!("retired-{id}")),TARGET1),archive);
}
async fn page(app:&Router,uri:&str)->Vec<Version>{
    let response=app.clone().oneshot(Request::builder().method(Method::GET).uri(uri)
        .header("authorization",format!("Bearer {TOKEN}")).body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(response.status(),StatusCode::OK);
    serde_json::from_slice(&to_bytes(response.into_body(),4*1024*1024).await.unwrap()).unwrap()
}
async fn exact_pages(app:&Router,anchor:&str)->String{
    let mut output=vec![];
    let mut cursor=String::new();
    for count in [512usize;11].into_iter().chain([368,0]){
        let rows=page(app,&format!("/v1/history?path={DENSE}&limit=512{cursor}")).await;
        assert_eq!(rows.len(),count);
        if let Some(last)=rows.last(){cursor=format!("&before={}",last.id);}
        output.extend(rows);
    }
    let ids:Vec<_>=output.iter().map(|x|x.id.clone()).collect();
    assert_eq!(ids,(1..=DENSE_COUNT).rev().map(|i|format!("{i:032x}")).collect::<Vec<_>>());
    assert!(output.windows(2).all(|pair|pair[0].created==pair[1].created));
    let cross=page(app,&format!("/v1/history?path={DENSE}&limit=512&before={anchor}")).await;
    assert!(cross.is_empty(),"the other path's cursor must retain its global cutoff");
    assert!(page(app,"/v1/history?path=unmatched.bin&limit=512").await.is_empty());
    let all=page(app,"/v1/history?limit=512").await;
    assert_eq!(all.len(),512);
    assert_eq!(all[0].id,output[0].id);
    // The dense versions share a timestamp; a global deep cursor must use
    // the ID tie-breaker and continue onto the older, different-path anchor.
    let deep=page(app,&format!("/v1/history?limit=5&before={}",output[output.len()-3].id)).await;
    let deep_ids:Vec<_>=deep.iter().map(|v|v.id.as_str()).collect();
    assert_eq!(deep_ids,vec![output[output.len()-2].id.as_str(),output[output.len()-1].id.as_str(),anchor]);
    assert!(page(app,&format!("/v1/history?limit=5&before={anchor}")).await.is_empty());
    digest(&serde_json::to_vec(&(&output,&all,&deep)).unwrap())
}

#[tokio::test]
#[ignore = "requires explicit new synthetic D parent; exercises controlled connection-local DDL refusal"]
async fn native_history_index_create_denial_rolls_back_and_exact_reopen_keeps_history() {
    let lab=lab();
    let root=lab.join("files");
    let state=lab.join("state");
    fs::create_dir(&root).unwrap();
    let brand_new=lab.join("brand-new-state");
    let fresh=Server::open(&root,&brand_new,TOKEN.into()).unwrap();
    shape(&fresh.db.lock().unwrap().db,DESC,true);
    drop(fresh);

    // Create the exact older on-disk history table/index in this own fixture.
    // This does not replace the separate real old-CLI compatibility gate.
    fs::create_dir(&state).unwrap();
    let old_index=Connection::open(state.join("index.db")).unwrap();
    old_index.execute_batch("CREATE TABLE history(id TEXT PRIMARY KEY,path TEXT NOT NULL,entry TEXT NOT NULL,created INTEGER NOT NULL,size INTEGER NOT NULL);
        CREATE INDEX history_path ON history(path,created DESC,id);").unwrap();
    drop(old_index);
    let mut target=fs::OpenOptions::new().create_new(true).write(true).open(root.join(TARGET)).unwrap();
    target.write_all(TARGET1).unwrap();target.sync_all().unwrap();drop(target);
    let old=proof(&root.join(TARGET),TARGET1);
    let server=Server::open(&root,&state,TOKEN.into()).unwrap();
    let app=server.router();
    let m={new_mutation(&server.db.lock().unwrap(),TARGET,TARGET2)};
    stage(&app,&m,TARGET2).await;
    let committed=commit(&app,&m).await;
    let v=page(&app,&format!("/v1/history?path={TARGET}&limit=512")).await;
    assert_eq!(v.len(),1);
    let anchor=v[0].id.clone();
    let live=proof(&root.join(TARGET),TARGET2);
    let archive=proof(&server.w.work.join(format!("retired-{anchor}")),TARGET1);
    assert_ne!(archive.id,old.id);assert_ne!(archive.id,live.id);
    assert_eq!(archive.hash,old.hash);
    let baseline={
        let mut db=server.db.lock().unwrap();
        shape(&db.db,MIXED,false);
        assert_eq!(db.receipt(&m).unwrap().unwrap().revision,committed.revision);
        let epoch=v[0].created+1;
        let payload=serde_json::to_string(&v[0].entry).unwrap();
        // Seed only synthetic pagination metadata. The actual business archive and
        // receipt above are ordinary Native protocol operations, not fabricated.
        let t=db.db.transaction().unwrap();
        {
            let mut q=t.prepare("INSERT INTO history(id,path,entry,created,size) VALUES (?,?,?,?,?)").unwrap();
            for i in 1..=DENSE_COUNT{
                q.execute(params![format!("{i:032x}"),DENSE,&payload,epoch,v[0].entry.size]).unwrap();
            }
        }
        t.commit().unwrap();
        let s=snapshot(&db);
        assert!(!s.pending&&s.checkpoint.is_some()&&s.seq>=committed.revision);
        s
    };
    let expected=exact_pages(&app,&anchor).await;
    evidence(&lab,"00-before.json",&(&baseline,&expected,&live,&archive,&anchor));
    drop(app);drop(server);

    // Acquire normal exclusive Server owner guard and use its own durable connection.
    let server=Server::open(&root,&state,TOKEN.into()).unwrap();
    {
        let mut db=server.db.lock().unwrap();
        shape(&db.db,MIXED,false);
        let armed=Armed::arm(&db.db);
        let err=cloudsync::storage::maintain_history_path_order(&mut db).unwrap_err();
        assert!(err.downcast_ref::<Error>().is_some_and(|e|matches!(e,Error::SqliteFailure(x,_) if x.extended_code==ffi::SQLITE_AUTH)));
        assert_eq!((armed.data.drop_seen,armed.data.deny_seen,armed.data.premature),(1,1,0),
            "must reach denied CREATE after normal DROP, not fail preflight");
        drop(armed);
        assert!(db.db.is_autocommit());
        shape(&db.db,MIXED,false);
    }
    stable(&server,&baseline,&live,&archive,&anchor);
    drop(server);
    let server=Server::open(&root,&state,TOKEN.into()).unwrap();
    shape(&server.db.lock().unwrap().db,MIXED,false);
    stable(&server,&baseline,&live,&archive,&anchor);
    assert_eq!(exact_pages(&server.router(),&anchor).await,expected);
    evidence(&lab,"01-rollback-reopen.json",&(&baseline,&expected,MIXED));
    drop(server);

    let server=Server::open(&root,&state,TOKEN.into()).unwrap();
    {
        let mut db=server.db.lock().unwrap();
        assert!(cloudsync::storage::maintain_history_path_order(&mut db).unwrap());
        assert!(!cloudsync::storage::maintain_history_path_order(&mut db).unwrap());
        shape(&db.db,DESC,true);
    }
    drop(server);
    let server=Server::open(&root,&state,TOKEN.into()).unwrap();
    shape(&server.db.lock().unwrap().db,DESC,true);
    stable(&server,&baseline,&live,&archive,&anchor);
    assert_eq!(exact_pages(&server.router(),&anchor).await,expected);
    evidence(&lab,"02-descending-reopen.json",&(&baseline,&expected,DESC));

    // Deliberately unknown *synthetic* definition, with same data. Test-only DDL
    // stages the negative control; the actual maintenance helper may not change it.
    {
        let mut db=server.db.lock().unwrap();
        let t=db.db.transaction().unwrap();
        t.execute_batch("DROP INDEX history_path;").unwrap();
        t.execute_batch(CUSTOM).unwrap();t.commit().unwrap();
        shape(&db.db,CUSTOM,true);
        let error=cloudsync::storage::maintain_history_path_order(&mut db).unwrap_err();
        assert_eq!(error.to_string(),"unsupported history index; existing schema left unchanged");
        shape(&db.db,CUSTOM,true);
    }
    drop(server);
    let server=Server::open(&root,&state,TOKEN.into()).unwrap();
    shape(&server.db.lock().unwrap().db,CUSTOM,true);
    stable(&server,&baseline,&live,&archive,&anchor);
    assert_eq!(exact_pages(&server.router(),&anchor).await,expected);
    evidence(&lab,"03-unknown-reopen.json",&(&baseline,&expected,CUSTOM));
}
