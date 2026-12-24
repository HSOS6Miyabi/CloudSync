#![cfg(windows)]
// Test a rollback between real transaction writes and insertion of the receipt.
// TEMP trigger exists only on the synthetic test connection; no crash is simulated.
use axum::{body::{to_bytes, Body}, http::{Method, Request, StatusCode}, Router};
use cloudsync::{
    cloud::file_id, index::{Index, Mutation, Pending}, model::{digest, manifest, new_id, Apply, Entry},
    server::{Missing, Server, Upload}, storage::Version,
};
use rusqlite::{Connection, Error, ErrorCode, OpenFlags};
use serde::Serialize;
use std::{fs, io::Write, os::windows::fs::MetadataExt, path::{Path, PathBuf}};
use tower::ServiceExt;

const TOKEN: &str = "native-finish-late-abort-owned-fixture";
const TARGET: &str = "visible.bin";
const NEIGHBOR: &str = "neighbor.bin";
const EARLIEST: &[u8] = b"previous already archived native version";
const OLD: &[u8] = b"already committed immediate predecessor";
const NEW: &[u8] = b"actually published replacement";
const OTHER: &[u8] = b"neighbor with a prior committed receipt";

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
    let lab = parent.join(format!("native-finish-late-abort-{}", new_id()));
    fs::create_dir(&lab).unwrap();
    assert!(ordinary(&lab).is_dir());
    eprintln!("NATIVE_FINISH_LATE_ABORT_FIXTURE {}", lab.display());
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

#[tokio::test]
#[ignore = "requires an explicit empty synthetic D: parent and isolated connection-local SQLite trigger"]
async fn native_receipt_late_abort_rolls_back_written_index_and_reopens_with_one_receipt() {
    const LATE:&str="fixture: reached receipt insert after history entry and sequence writes";
    const EARLY:&str="fixture: unexpectedly reached receipt insert without preceding writes";
    let lab=lab();
    let root=lab.join("files");
    let state=lab.join("state");
    fs::create_dir(&root).unwrap();
    let visible=root.join(TARGET);
    let neighbor=root.join(NEIGHBOR);
    for (path,bytes) in [(&visible,EARLIEST),(&neighbor,OTHER)] {
        let mut f=fs::OpenOptions::new().write(true).create_new(true).open(path).unwrap();
        f.write_all(bytes).unwrap();f.sync_all().unwrap();
    }
    let neighbor_before=proof(&neighbor,OTHER);
    let server=Server::open(&root,&state,TOKEN.into()).unwrap();
    let app=server.router();

    // A genuine first replacement seeds a real earlier receipt and independent history.
    let previous={new_mutation(&server.db.lock().unwrap(),TARGET,OLD)};
    stage(&app,&previous,OLD).await;
    let previous_receipt=commit(&app,&previous).await;
    let old_visible=proof(&visible,OLD);
    let (seq,old_indexed,old_neighbor,earliest)={
        let db=server.db.lock().unwrap();
        let versions=cloudsync::storage::list(&db,Some(TARGET),None,10).unwrap();
        assert_eq!(versions.len(),1);
        assert_eq!(versions[0].entry.hash,digest(EARLIEST));
        assert_eq!(db.receipt(&previous).unwrap(),Some(previous_receipt.clone()));
        (db.seq().unwrap(),db.entry(TARGET).unwrap(),db.entry(NEIGHBOR).unwrap(),versions.into_iter().next().unwrap())
    };
    let old_archive=server.w.work.join(format!("retired-{}",earliest.id));
    let earliest_proof=proof(&old_archive,EARLIEST);

    let mutation={new_mutation(&server.db.lock().unwrap(),TARGET,NEW)};
    stage(&app,&mutation,NEW).await;
    let pending=Pending{
        apply:Apply{path:TARGET.into(),old:old_indexed.clone(),new:mutation.entry.clone(),
            stage:format!("upload-{}",mutation.id),backup:format!("retired-{}",new_id())},
        mutation:Some(mutation.clone()),
    };
    let stored_pending=serde_json::to_vec(&pending).unwrap();
    let staged=server.w.work.join(&pending.apply.stage);
    let stage_proof=proof(&staged,NEW);
    fs::OpenOptions::new().write(true).open(&staged).unwrap().sync_all().unwrap();
    {
        let db=server.db.lock().unwrap();
        assert!(db.pending().unwrap().is_none());
        assert!(db.receipt(&mutation).unwrap().is_none());
        db.prepare(&pending).unwrap();
    }
    server.w.apply(&pending.apply).unwrap();
    let new_visible=proof(&visible,NEW);
    assert_eq!(new_visible,stage_proof);
    let rollback=server.w.work.join(&pending.apply.backup);
    let former=proof(&rollback,OLD);
    assert_eq!(former,old_visible);
    let b=pending.apply.backup.strip_prefix("retired-").unwrap();
    let new_history_id=digest(format!("cloudsync-independent-history-v1:{b}").as_bytes())[..32].to_string();
    let new_archive=server.w.work.join(format!("retired-{new_history_id}"));
    let archived=proof(&new_archive,OLD);
    assert_ne!(archived.id,former.id);
    assert_ne!(archived.id,new_visible.id);
    assert_ne!(archived.id,earliest_proof.id);
    assert_eq!(proof(&old_archive,EARLIEST),earliest_proof);
    assert_eq!(proof(&neighbor,OTHER),neighbor_before);
    let next_seq=seq.checked_add(1).unwrap();
    let encoded_hash=digest(NEW);
    for safe in [&mutation.id,&new_history_id,&encoded_hash] {
        assert!(safe.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()));
    }
    evidence(&lab,"00-physical-apply-before-finish.json",&serde_json::json!({
        "seq":seq,"pending":&pending,"stage_and_visible":&new_visible,"rollback":&former,
        "new_independent_history":&archived,"prior_history":&earliest_proof,"previous_receipt":&previous_receipt,
    }));

    // This trigger is connection-local, targets precisely one new synthetic
    // mutation, and inspects the transaction's own data. A failure before these
    // SQL writes must produce a different message or no trigger, not pass.
    let sql=format!(
      "CREATE TEMP TRIGGER fixture_late_abort BEFORE INSERT ON main.receipts
       WHEN NEW.id='{mutation_id}'
       BEGIN
         SELECT CASE WHEN
           EXISTS(SELECT 1 FROM main.history WHERE id='{history_id}' AND path='{target}')
           AND EXISTS(SELECT 1 FROM main.entries WHERE path='{target}' AND json_extract(entry,'$.hash')='{hash}')
           AND EXISTS(SELECT 1 FROM main.changes WHERE seq={next_seq} AND path='{target}')
         THEN RAISE(ABORT,'{LATE}') ELSE RAISE(ABORT,'{EARLY}') END;
       END;",mutation_id=mutation.id,history_id=new_history_id,target=TARGET,hash=encoded_hash
    );
    let err={
        let mut db=server.db.lock().unwrap();
        assert_eq!(db.db.query_row("PRAGMA journal_mode",[],|r|r.get::<_,String>(0)).unwrap(),"wal");
        assert_eq!(db.db.query_row("PRAGMA synchronous",[],|r|r.get::<_,i64>(0)).unwrap(),2);
        db.db.execute_batch(&sql).unwrap();
        let result=db.finish(&pending,server.w.inspect(TARGET,None,true).unwrap(),&server.w)
            .expect_err("the actual receipt insert must hit the late fixture trigger");
        assert!(db.db.is_autocommit());
        result
    };
    match err.downcast_ref::<Error>() {
        Some(Error::SqliteFailure(code,Some(kind)))=>{
            assert_eq!(code.code,ErrorCode::ConstraintViolation);
            assert_eq!(code.extended_code,rusqlite::ffi::SQLITE_CONSTRAINT_TRIGGER);
            assert_eq!(kind,LATE);
        }
        _=>panic!("not the actual late SQLite receipt fault: {err:#}"),
    }
    // Observe the durable database through a second connection without the
    // TEMP trigger. None of the observed uncommitted writes may have survived.
    let path=server.w.state.join("index.db");assert!(ordinary(&path).is_file());
    {
        let other=Connection::open_with_flags(&path,OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let seen:Option<String>=other.query_row("SELECT value FROM meta WHERE key='pending'",[],|r|r.get(0)).unwrap();
        let actual:Pending=serde_json::from_str(&seen.expect("durable original pending row")).unwrap();
        assert_eq!(serde_json::to_vec(&actual).unwrap(),stored_pending);
        let raw:String=other.query_row("SELECT entry FROM entries WHERE path=?1",[TARGET],|r|r.get(0)).unwrap();
        assert_eq!(serde_json::from_str::<Entry>(&raw).unwrap(),old_indexed);
        let n:i64=other.query_row("SELECT COUNT(*) FROM changes WHERE seq=?1",[next_seq],|r|r.get(0)).unwrap();
        assert_eq!(n,0);
        let n:i64=other.query_row("SELECT COUNT(*) FROM receipts WHERE id=?1",[&mutation.id],|r|r.get(0)).unwrap();
        assert_eq!(n,0);
        let n:i64=other.query_row("SELECT COUNT(*) FROM history WHERE id=?1",[&new_history_id],|r|r.get(0)).unwrap();
        assert_eq!(n,0);
    }
    {
        let db=server.db.lock().unwrap();
        assert_eq!(db.seq().unwrap(),seq);
        assert_eq!(db.entry(NEIGHBOR).unwrap(),old_neighbor);
        assert_eq!(db.receipt(&previous).unwrap(),Some(previous_receipt.clone()));
        let h=cloudsync::storage::list(&db,Some(TARGET),None,10).unwrap();
        assert_eq!(h.len(),1);assert_eq!(h[0].id,earliest.id);
    }
    assert_eq!(proof(&visible,NEW),new_visible);
    assert_eq!(proof(&staged,NEW),stage_proof);
    assert_eq!(proof(&rollback,OLD),former);
    assert_eq!(proof(&new_archive,OLD),archived);
    assert_eq!(proof(&old_archive,EARLIEST),earliest_proof);
    assert_eq!(proof(&neighbor,OTHER),neighbor_before);
    evidence(&lab,"01-late-trigger-rollback.json",&serde_json::json!({
        "error":format!("{err:#}"),"history_entry_and_sequence_seen_inside_transaction":true,
        "independent_reader_saw_no_partial_commit":true,"old_seq":seq,"original_pending_retained":true,
    }));
    drop(app);
    drop(server); // ordinary close removes the test-only TEMP trigger, without SQL or file repair

    let resumed=Server::open(&root,&state,TOKEN.into()).unwrap();
    let app=resumed.router();
    assert_eq!(proof(&visible,NEW),new_visible);
    assert_eq!(proof(&rollback,OLD),former);
    assert_eq!(proof(&new_archive,OLD),archived);
    assert_eq!(proof(&old_archive,EARLIEST),earliest_proof);
    assert_eq!(proof(&neighbor,OTHER),neighbor_before);
    assert_eq!(fs::symlink_metadata(&staged).unwrap_err().kind(),std::io::ErrorKind::NotFound);
    for (id,expected) in [(&earliest.id,EARLIEST),(&new_history_id,OLD)] {
        assert_eq!(request(&app,Method::GET,&format!("/v1/history/file?id={id}"),vec![]).await,
            (StatusCode::OK,expected.to_vec()));
    }
    let indexed={
        let db=resumed.db.lock().unwrap();
        assert_eq!(db.epoch().unwrap(),mutation.epoch);
        assert_eq!(db.seq().unwrap(),next_seq);
        assert!(db.pending().unwrap().is_none());
        assert_eq!(db.entry(NEIGHBOR).unwrap(),old_neighbor);
        assert_eq!(db.receipt(&previous).unwrap(),Some(previous_receipt.clone()));
        let entry=db.entry(TARGET).unwrap();
        assert_eq!(entry.hash,digest(NEW));
        assert_eq!(db.receipt(&mutation).unwrap(),Some(entry.wire()));
        entry.wire()
    };
    assert_eq!(commit(&app,&mutation).await,indexed);
    let db=resumed.db.lock().unwrap();
    let count:i64=db.db.query_row("SELECT COUNT(*) FROM receipts WHERE id=?1",[&mutation.id],|r|r.get(0)).unwrap();
    assert_eq!(count,1);
    assert_eq!(db.seq().unwrap(),next_seq);
    assert!(db.pending().unwrap().is_none());
    let versions=cloudsync::storage::list(&db,Some(TARGET),None,10).unwrap();
    assert_eq!(versions.len(),2);
    assert!(versions.iter().any(|v|v.id==earliest.id&&v.entry.hash==digest(EARLIEST)));
    assert!(versions.iter().any(|v|v.id==new_history_id&&v.entry.hash==digest(OLD)));
    assert_eq!(db.receipt(&previous).unwrap(),Some(previous_receipt));
    assert_eq!(proof(&visible,NEW),new_visible);
    assert_eq!(proof(&rollback,OLD),former);
    assert_eq!(proof(&new_archive,OLD),archived);
    assert_eq!(proof(&old_archive,EARLIEST),earliest_proof);
    assert_eq!(proof(&neighbor,OTHER),neighbor_before);
    evidence(&lab,"02-one-reopen-and-receipt.json",&serde_json::json!({
        "seq":next_seq,"receipt_count":count,"resumed_from_actual_stage":true,"history_ids":[earliest.id,new_history_id],
    }));
}
