#![cfg(windows)]
// Synthetic durable Native history index WAL high-water under a deliberately pinned SQLite reader.
use axum::{body::{to_bytes, Body}, http::{Method, Request, StatusCode}, Router};
use cloudsync::{
    cloud::file_id, index::{Index, Mutation}, model::{digest, manifest, new_id, Apply, Entry},
    server::{Missing, Server, Upload},
};
use rusqlite::{params, Connection, OpenFlags};
use serde::Serialize;
use std::{fs, io::Write, os::windows::fs::MetadataExt, path::{Path, PathBuf}};
use tower::ServiceExt;

const TOKEN: &str = "native-history-wal-owned-fixture";
const TARGET: &str = "visible.bin";

fn ordinary(p: &Path) -> fs::Metadata {
    let md = fs::symlink_metadata(p).unwrap();
    assert_eq!(md.file_attributes() & 0x400, 0, "unexpected fixture reparse point");
    md
}

fn lab() -> PathBuf {
    let parent = PathBuf::from(std::env::var_os("CLOUDSYNC_NATIVE_HISTORY_WAL_PARENT")
        .expect("explicit empty ordinary synthetic D: parent required"));
    assert!(parent.is_absolute());
    assert!(parent.components().next().unwrap().as_os_str().to_string_lossy().eq_ignore_ascii_case("D:"));
    for p in parent.ancestors() { assert!(ordinary(p).is_dir()); }
    let canonical = parent.canonicalize().unwrap();
    let normal = canonical.to_str().unwrap();
    assert!(normal.strip_prefix(r"\\?\").unwrap_or(normal).eq_ignore_ascii_case(parent.to_str().unwrap()));
    assert!(parent.read_dir().unwrap().next().is_none());
    let lab = parent.join(format!("native-history-wal-{}", new_id()));
    fs::create_dir(&lab).unwrap();
    assert!(ordinary(&lab).is_dir());
    eprintln!("NATIVE_HISTORY_WAL_FIXTURE {}", lab.display());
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

const BENCH_ROWS:u64=60_000;
const WAL_BYTES_GUARD:u64=128*1024*1024; // fixture bound only, not product capacity policy
const OLD_HISTORY_SQL:&str="CREATE INDEX history_path ON history(path,created DESC,id)";
const NEW_HISTORY_SQL:&str="CREATE INDEX history_path ON history(path,created DESC,id DESC)";
fn ddl(c:&Connection)->String{
    c.query_row("SELECT sql FROM main.sqlite_schema WHERE name='history_path' AND type='index'",[],|r|r.get(0)).unwrap()
}
fn length(p:&Path)->u64{
    match fs::symlink_metadata(p){
        Ok(md)=>{assert!(md.is_file()&&md.file_attributes()&0x400==0);md.len()},
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>0,
        Err(e)=>panic!("fixture file metadata failed: {e}"),
    }
}
fn history_digest(c:&Connection)->String{
    let mut q=c.prepare("SELECT id,path,entry,created,size FROM history ORDER BY id").unwrap();
    let mut rows=q.query([]).unwrap();
    let mut out=blake3::Hasher::new();
    while let Some(row)=rows.next().unwrap(){
        let v:(String,String,String,u64,u64)=(row.get(0).unwrap(),row.get(1).unwrap(),row.get(2).unwrap(),row.get(3).unwrap(),row.get(4).unwrap());
        out.update(&serde_json::to_vec(&v).unwrap());out.update(b"\n");
    }
    out.finalize().to_hex().to_string()
}
#[tokio::test]
#[ignore = "fresh bounded owned D: fixture; measure actual disk WAL logical bytes with pinned reader; no real user DB"]
async fn native_history_index_rebuild_measures_retained_wal_with_old_reader() {
    let lab=lab();
    let root=lab.join("files");let state=lab.join("state");
    fs::create_dir(&root).unwrap();fs::create_dir(&state).unwrap();
    let path=state.join("index.db");
    // Exact shipped legacy schema, synthetic only. Do not run this on a preexisting DB.
    assert!(!path.exists());
    let initial=Connection::open(&path).unwrap();
    initial.execute_batch("CREATE TABLE history(id TEXT PRIMARY KEY,path TEXT NOT NULL,entry TEXT NOT NULL,created INTEGER NOT NULL,size INTEGER NOT NULL);
        CREATE INDEX history_path ON history(path,created DESC,id);").unwrap();drop(initial);
    let old=b"ordinary legacy live";
    let new=b"ordinary subsequent version";
    let mut seeded=fs::OpenOptions::new().write(true).create_new(true).open(root.join(TARGET)).unwrap();
    seeded.write_all(old).unwrap();seeded.sync_all().unwrap();drop(seeded);
    let old_visible=proof(&root.join(TARGET),old);
    let server=Server::open(&root,&state,TOKEN.into()).unwrap();let app=server.router();
    let m={new_mutation(&server.db.lock().unwrap(),TARGET,new)};
    stage(&app,&m,new).await;let committed=commit(&app,&m).await;
    let live=proof(&root.join(TARGET),new);
    let archived_id:String=server.db.lock().unwrap().db.query_row("SELECT id FROM history WHERE path=?1",[TARGET],|r|r.get(0)).unwrap();
    let archived=proof(&server.w.work.join(format!("retired-{archived_id}")),old);
    assert_ne!(archived.id,old_visible.id);assert_ne!(archived.id,live.id);
    let wal=state.join("index.db-wal");let shm=state.join("index.db-shm");
    let (seq,checkpoint,hash)={
        let mut index=server.db.lock().unwrap();
        assert_eq!(ddl(&index.db),OLD_HISTORY_SQL);
        let existing=cloudsync::storage::version(&index,&archived_id).unwrap();
        let raw=serde_json::to_string(&existing.entry).unwrap();
        let t=index.db.transaction().unwrap();
        {
            let mut q=t.prepare("INSERT INTO history VALUES(?1,?2,?3,?4,?5)").unwrap();
            for i in 1..=BENCH_ROWS{
                q.execute(params![format!("{i:032x}"),format!("synthetic-{:04}.bin",i%900),
                    &raw,existing.created+i%7,existing.entry.size]).unwrap();
            }
        }
        t.commit().unwrap();
        let status:(u64,u64,u64)=index.db.query_row("PRAGMA main.wal_checkpoint(TRUNCATE)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        assert_eq!(status,(0,0,0),"fixture baseline checkpoint must be complete");
        assert_eq!(length(&wal),0);
        assert!(length(&path)>0&&length(&path)<WAL_BYTES_GUARD);
        let seq=index.seq().unwrap();
        (seq,index.history_checkpoint(seq).unwrap(),history_digest(&index.db))
    };
    evidence(&lab,"00-wal-baseline.json",&serde_json::json!({"db_bytes":length(&path),"wal_bytes":length(&wal),"shm_bytes":length(&shm),"history_digest":hash,"seq":seq,"checkpoint":checkpoint}));
    // A real isolated old SQLite reader pins the pre-maintenance snapshot. The
    // WAL is not checkpointed/deleted during this observation. This deliberately
    // measures retained logical WAL size under a pinned reader, not all workloads
    // or allocated sectors, and does not lower FULL or remove an original WAL.
    let reader=Connection::open_with_flags(&path,OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    reader.execute_batch("BEGIN;").unwrap();
    assert_eq!(ddl(&reader),OLD_HISTORY_SQL);
    assert_eq!(reader.query_row("SELECT count(*) FROM history",[],|r|r.get::<_,u64>(0)).unwrap(),BENCH_ROWS+1);
    let old_snapshot=history_digest(&reader);
    assert_eq!(old_snapshot,hash);
    let t=std::time::Instant::now();
    {
        let mut index=server.db.lock().unwrap();
        let mode:String=index.db.pragma_query_value(Some(rusqlite::DatabaseName::Main),"journal_mode",|r|r.get(0)).unwrap();
        let sync:i64=index.db.pragma_query_value(Some(rusqlite::DatabaseName::Main),"synchronous",|r|r.get(0)).unwrap();
        assert_eq!((mode.as_str(),sync),("wal",2));
        assert!(cloudsync::storage::maintain_history_path_order(&mut index).unwrap());
        assert_eq!(ddl(&index.db),NEW_HISTORY_SQL);
        assert_eq!(index.seq().unwrap(),seq);
        assert_eq!(index.history_checkpoint(seq).unwrap(),checkpoint);
        assert_eq!(index.receipt(&m).unwrap().unwrap().revision,committed.revision);
        assert!(index.pending().unwrap().is_none());
        assert_eq!(history_digest(&index.db),hash);
    }
    let maintained_ms=t.elapsed().as_millis();
    assert_eq!(ddl(&reader),OLD_HISTORY_SQL,"reader must retain old schema: no early checkpoint capability claim");
    assert_eq!(history_digest(&reader),hash);
    let retained=length(&wal);
    assert!(retained>0&&retained<WAL_BYTES_GUARD);
    evidence(&lab,"01-wal-pinned-reader.json",&serde_json::json!({"db_bytes":length(&path),"wal_retained_logical_bytes":retained,
        "shm_bytes":length(&shm),"end_to_end_with_internal_check_ms":maintained_ms,"history_digest":hash,"synthetic_rows":BENCH_ROWS}));
    reader.execute_batch("COMMIT;").unwrap();drop(reader);
    drop(app);drop(server);
    let server=Server::open(&root,&state,TOKEN.into()).unwrap();
    {
        let index=server.db.lock().unwrap();
        assert_eq!(ddl(&index.db),NEW_HISTORY_SQL);
        assert_eq!(history_digest(&index.db),hash);
        assert_eq!(index.seq().unwrap(),seq);
        assert_eq!(index.history_checkpoint(seq).unwrap(),checkpoint);
        assert_eq!(index.receipt(&m).unwrap().unwrap().revision,committed.revision);
        assert!(index.pending().unwrap().is_none());
    }
    assert_eq!(proof(&root.join(TARGET),new),live);
    assert_eq!(proof(&server.w.work.join(format!("retired-{archived_id}")),old),archived);
    drop(server);
    evidence(&lab,"02-wal-reopen.json",&serde_json::json!({"db_bytes":length(&path),"wal_bytes":length(&wal),
        "history_digest":hash,"seq":seq,"retained_wal_prior":retained,"release":"normal reader release and Server reopen; no forced cleanup"}));
}
