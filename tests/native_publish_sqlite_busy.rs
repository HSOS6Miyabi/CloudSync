#![cfg(windows)]
// Native single-test fixture: actual filesystem apply succeeded, then SQLite
// writer contention prevents finish. This is not a power-cut simulation.
use axum::{body::{to_bytes, Body}, http::{Method, Request, StatusCode}, Router};
use cloudsync::{
    cloud::file_id, index::{Index, Mutation, Pending}, model::{digest, manifest, new_id, Apply, Entry},
    server::{Missing, Server, Upload}, storage::Version,
};
use rusqlite::{Connection, Error, ErrorCode, OpenFlags};
use serde::Serialize;
use std::{fs, io::Write, os::windows::fs::MetadataExt, path::{Path, PathBuf}, time::Duration};
use tower::ServiceExt;

const TOKEN: &str = "native-sqlite-busy-owned-fixture";
const TARGET: &str = "visible.bin";
const NEIGHBOR: &str = "neighbor.bin";
const OLD: &[u8] = b"first native version";
const NEW: &[u8] = b"actually published replacement";
const OTHER: &[u8] = b"neighbor with a prior committed receipt";

fn ordinary(p: &Path) -> fs::Metadata {
    let md = fs::symlink_metadata(p).unwrap();
    assert_eq!(md.file_attributes() & 0x400, 0, "unexpected fixture reparse point");
    md
}

fn lab() -> PathBuf {
    let parent = PathBuf::from(std::env::var_os("CLOUDSYNC_NATIVE_SQLITE_BUSY_PARENT")
        .expect("explicit empty ordinary synthetic D: parent required"));
    assert!(parent.is_absolute());
    assert!(parent.components().next().unwrap().as_os_str().to_string_lossy().eq_ignore_ascii_case("D:"));
    for p in parent.ancestors() { assert!(ordinary(p).is_dir()); }
    let canonical = parent.canonicalize().unwrap();
    let normal = canonical.to_str().unwrap();
    assert!(normal.strip_prefix(r"\\?\").unwrap_or(normal).eq_ignore_ascii_case(parent.to_str().unwrap()));
    assert!(parent.read_dir().unwrap().next().is_none());
    let lab = parent.join(format!("native-busy-after-apply-{}", new_id()));
    fs::create_dir(&lab).unwrap();
    assert!(ordinary(&lab).is_dir());
    eprintln!("NATIVE_BUSY_AFTER_APPLY_FIXTURE {}", lab.display());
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
#[ignore = "requires explicit owned synthetic Windows D: parent and real SQLite writer contention"]
async fn published_replace_sqlite_busy_keeps_pending_history_and_recovers_once() {
    let lab = lab();
    let root = lab.join("files");
    let state = lab.join("state");
    fs::create_dir(&root).unwrap();
    let visible = root.join(TARGET);
    let neighbor = root.join(NEIGHBOR);
    let mut first = fs::OpenOptions::new().write(true).create_new(true).open(&visible).unwrap();
    first.write_all(OLD).unwrap();
    first.sync_all().unwrap();
    drop(first);
    let old_file = proof(&visible, OLD);

    let server = Server::open(&root, &state, TOKEN.into()).unwrap();
    let app = server.router();
    let previous = { new_mutation(&server.db.lock().unwrap(), NEIGHBOR, OTHER) };
    stage(&app, &previous, OTHER).await;
    let previous_receipt = commit(&app, &previous).await;
    let neighbor_file = proof(&neighbor, OTHER);
    let mutation = { new_mutation(&server.db.lock().unwrap(), TARGET, NEW) };
    stage(&app, &mutation, NEW).await;
    let stage_name = format!("upload-{}", mutation.id);
    let staged = server.w.work.join(&stage_name);
    let stage_meta = proof(&staged, NEW);
    fs::OpenOptions::new().write(true).open(&staged).unwrap().sync_all().unwrap();

    let (seq, old_entry, neighbor_entry, pending) = {
        let db = server.db.lock().unwrap();
        assert!(db.pending().unwrap().is_none());
        assert_eq!(db.receipt(&previous).unwrap(), Some(previous_receipt.clone()));
        assert!(db.receipt(&mutation).unwrap().is_none());
        assert!(cloudsync::storage::list(&db, Some(TARGET), None, 10).unwrap().is_empty());
        let old = db.entry(TARGET).unwrap();
        assert_eq!(old.hash, digest(OLD));
        assert_eq!(old.revision, mutation.basis);
        let p = Pending { apply: Apply { path: TARGET.into(), old: old.clone(),
            new: mutation.entry.clone(), stage: stage_name, backup: format!("retired-{}", new_id()) },
            mutation: Some(mutation.clone()) };
        db.prepare(&p).unwrap();
        (db.seq().unwrap(), old, db.entry(NEIGHBOR).unwrap(), p)
    };
    let pending_exact = serde_json::to_vec(&pending).unwrap();
    // Same actual product filesystem operation used by Server::commit_mutation.
    // This publishes the stage and independently archives old bytes, but does not finish the index.
    server.w.apply(&pending.apply).unwrap();
    let published = proof(&visible, NEW);
    assert_eq!(published, stage_meta);
    let rollback = server.w.work.join(&pending.apply.backup);
    assert_eq!(proof(&rollback, OLD), old_file);
    let old_backup_id = pending.apply.backup.strip_prefix("retired-").unwrap();
    let independent_id = digest(format!("cloudsync-independent-history-v1:{old_backup_id}").as_bytes())[..32].to_string();
    let archive = server.w.work.join(format!("retired-{independent_id}"));
    let saved = proof(&archive, OLD);
    assert_ne!(saved.id, old_file.id);
    assert_ne!(saved.id, published.id);
    assert_ne!(published.id, old_file.id);
    assert_eq!(proof(&neighbor, OTHER), neighbor_file);
    evidence(&lab, "00-post-apply-before-finish.json", &serde_json::json!({
        "epoch": &mutation.epoch, "old_seq": seq, "pending": &pending,
        "published": &published, "stage": &stage_meta, "rollback": &old_file, "archive": &saved,
    }));

    // An independent real connection takes the WAL writer reservation only.
    // No SQL policy, journal mode, data, table, trigger or application setting is modified.
    let holder_path = server.w.state.join("index.db");
    assert!(ordinary(&holder_path).is_file());
    let holder = Connection::open_with_flags(&holder_path, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    holder.busy_timeout(Duration::from_millis(100)).unwrap();
    holder.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert!(!holder.is_autocommit());
    let failed = {
        let mut db = server.db.lock().unwrap();
        assert_eq!(db.db.query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0)).unwrap(), "wal");
        assert_eq!(db.db.query_row("PRAGMA synchronous", [], |row| row.get::<_, i64>(0)).unwrap(), 2);
        db.db.busy_timeout(Duration::from_millis(100)).unwrap();
        let observed = server.w.inspect(TARGET, None, true).unwrap();
        assert_eq!(observed.hash, digest(NEW));
        db.finish(&pending, observed, &server.w).expect_err("Index::finish must fail with another writer")
    };
    let sqlite = failed.downcast_ref::<Error>().expect("must come from real SQLite Index::finish");
    assert_eq!(sqlite.sqlite_error_code(), Some(ErrorCode::DatabaseBusy));
    assert!(!holder.is_autocommit());
    {
        let db = server.db.lock().unwrap();
        assert!(db.db.is_autocommit(), "failed finish must not leave a transaction");
        assert_eq!(db.seq().unwrap(), seq);
        assert_eq!(db.epoch().unwrap(), mutation.epoch);
        assert_eq!(db.entry(TARGET).unwrap(), old_entry);
        assert_eq!(db.entry(NEIGHBOR).unwrap(), neighbor_entry);
        assert_eq!(serde_json::to_vec(&db.pending().unwrap().unwrap()).unwrap(), pending_exact);
        assert!(db.receipt(&mutation).unwrap().is_none());
        assert_eq!(db.receipt(&previous).unwrap(), Some(previous_receipt.clone()));
        assert!(cloudsync::storage::list(&db, Some(TARGET), None, 10).unwrap().is_empty());
    }
    assert_eq!(proof(&visible, NEW), published);
    assert_eq!(proof(&staged, NEW), stage_meta);
    assert_eq!(proof(&rollback, OLD), old_file);
    assert_eq!(proof(&archive, OLD), saved);
    assert_eq!(proof(&neighbor, OTHER), neighbor_file);
    evidence(&lab, "01-finish-busy.json", &serde_json::json!({
        "error": format!("{sqlite:?}"), "before_sql_commit": true, "seq": seq,
        "new_visible": &published, "rollback": &old_file, "archive": &saved,
        "pending_preserved": true, "new_receipt": false, "previous_receipt": &previous_receipt,
    }));
    holder.execute_batch("ROLLBACK").unwrap(); // no writes were made on the holder
    drop(holder);
    drop(app);
    drop(server);

    // Only one normal recovery reopen. The original stage, rollback and
    // independent history were neither edited nor repaired by the harness.
    let recovered = Server::open(&root, &state, TOKEN.into()).unwrap();
    let app = recovered.router();
    assert_eq!(proof(&visible, NEW), published);
    assert_eq!(fs::symlink_metadata(&staged).unwrap_err().kind(), std::io::ErrorKind::NotFound);
    assert_eq!(proof(&rollback, OLD), old_file);
    assert_eq!(proof(&archive, OLD), saved);
    assert_eq!(proof(&neighbor, OTHER), neighbor_file);
    let recovered_entry = {
        let db = recovered.db.lock().unwrap();
        assert_eq!(db.seq().unwrap(), seq + 1);
        assert_eq!(db.epoch().unwrap(), mutation.epoch);
        assert!(db.pending().unwrap().is_none());
        assert_eq!(db.entry(NEIGHBOR).unwrap(), neighbor_entry);
        assert_eq!(db.receipt(&previous).unwrap(), Some(previous_receipt.clone()));
        let indexed = db.entry(TARGET).unwrap();
        assert_eq!(indexed.hash, digest(NEW));
        assert_eq!(db.receipt(&mutation).unwrap(), Some(indexed.wire()));
        indexed.wire()
    };
    let (status, bytes) = request(&app, Method::GET, "/v1/history?path=visible.bin", vec![]).await;
    assert_eq!(status, StatusCode::OK);
    let history: Vec<Version> = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].id, independent_id);
    assert_eq!(history[0].entry, old_entry.wire());
    assert_eq!(request(&app, Method::GET, &format!("/v1/history/file?id={independent_id}"), vec![]).await,
        (StatusCode::OK, OLD.to_vec()));

    assert_eq!(commit(&app, &mutation).await, recovered_entry);
    let db = recovered.db.lock().unwrap();
    let receipts: i64 = db.db.query_row("SELECT COUNT(*) FROM receipts WHERE id=?1", [&mutation.id], |row| row.get(0)).unwrap();
    assert_eq!(receipts, 1);
    assert_eq!(db.seq().unwrap(), seq + 1);
    assert!(db.pending().unwrap().is_none());
    assert_eq!(db.receipt(&previous).unwrap(), Some(previous_receipt));
    let stable = cloudsync::storage::list(&db, Some(TARGET), None, 10).unwrap();
    assert_eq!(stable.len(), 1);
    assert_eq!(stable[0].id, independent_id);
    assert_eq!(proof(&visible, NEW), published);
    assert_eq!(proof(&rollback, OLD), old_file);
    assert_eq!(proof(&archive, OLD), saved);
    assert_eq!(proof(&neighbor, OTHER), neighbor_file);
    evidence(&lab, "02-normal-recovery-and-retry.json", &serde_json::json!({
        "one_reopen": true, "published": &published, "rollback": &old_file, "history": &saved,
        "history_id": &independent_id, "recovered_receipt": &recovered_entry, "receipt_count": receipts, "seq": seq + 1,
    }));
}
