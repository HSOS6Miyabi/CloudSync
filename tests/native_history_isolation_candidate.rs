
#![cfg(windows)]
// Authorised synthetic server routes only. No listener, profiles, links, or retained handles.
use axum::{body::{to_bytes, Body}, http::{Method, Request, StatusCode}, Router};
use cloudsync::{cloud::file_id, index::Mutation, model::{digest, manifest, new_id, Entry},
                server::{Missing, Server, Upload}, storage::Version};
use std::{fs, os::windows::fs::MetadataExt, path::{Path, PathBuf}};
use tower::ServiceExt;

const NAME: &str = "fixture-visible.txt";
const OLD: &[u8] = b"fixture v1 original";
const NEW: &[u8] = b"fixture v2 replacement";
const LATER: &[u8] = b"fixture v3 local edit";

fn fixture_parent() -> PathBuf {
    let raw = std::env::var_os("CLOUDSYNC_DEFENSIVE_LOCAL_TEST_PARENT")
        .expect("test runner must explicitly provide an approved isolated D: parent");
    let raw = PathBuf::from(raw);
    assert!(raw.is_absolute());
    let prefix = raw.components().next().unwrap().as_os_str();
    assert!(prefix.to_string_lossy().eq_ignore_ascii_case("D:"));
    for a in raw.ancestors() {
        let m = fs::symlink_metadata(a).expect("existing fixture ancestor");
        assert!(m.is_dir() && m.file_attributes() & 0x400 == 0,
                "fixture root must be a normal directory, not a reparse point");
    }
    // Parent is nominated by the runner. Nothing outside a newly created child is written.
    raw
}

async fn request(app: &Router, fixture_auth: &str, method: Method, uri: &str, data: Vec<u8>)
                 -> (StatusCode, Vec<u8>) {
    let request = Request::builder().method(method).uri(uri)
        .header("authorization", format!("Bearer {fixture_auth}"))
        .header("content-type", "application/json")
        .body(Body::from(data)).unwrap();
    let res = app.clone().oneshot(request).await.unwrap();
    let status = res.status();
    let body = to_bytes(res.into_body(), 64 * 1024).await.unwrap();
    (status, body.to_vec())
}

async fn publish(app: &Router, fixture_auth: &str, mutation: &Mutation, bytes: &[u8]) -> Entry {
    let m = manifest(bytes).unwrap();
    let (status, body) = request(app, fixture_auth, Method::POST, "/v1/upload",
        serde_json::to_vec(&Upload{mutation: mutation.clone(), manifest: m.clone()}).unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    let missing: Missing = serde_json::from_slice(&body).unwrap();
    for i in missing.missing {
        let c = &m.chunks[i];
        let start = c.offset as usize;
        let end = start + c.len as usize;
        let (s, _) = request(app, fixture_auth, Method::PUT,
            &format!("/v1/upload/chunk?id={}&index={i}", mutation.id), bytes[start..end].to_vec()).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
    }
    let (s, body) = request(app, fixture_auth, Method::POST, "/v1/commit",
        serde_json::to_vec(mutation).unwrap()).await;
    assert_eq!(s, StatusCode::OK);
    serde_json::from_slice(&body).unwrap()
}

async fn versions(app: &Router, auth: &str) -> Vec<Version> {
    let (s, body) = request(app, auth, Method::GET, "/v1/history?path=fixture-visible.txt", vec![]).await;
    assert_eq!(s, StatusCode::OK);
    serde_json::from_slice(&body).unwrap()
}
async fn version_bytes(app: &Router, auth: &str, version: &Version, bytes: &[u8]) {
    let (s, observed) = request(app, auth, Method::GET,
        &format!("/v1/history/file?id={}", version.id), vec![]).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(observed, bytes);
    assert_eq!(digest(&observed), version.entry.hash);
}

struct Fixture { _scratch: tempfile::TempDir, root: PathBuf, state: PathBuf,
                 auth: String, old_identity: String, server: Server, app: Router }

impl Fixture {
    fn new() -> Self {
        let scratch = tempfile::Builder::new().prefix("cs-defensive-history-").tempdir_in(fixture_parent()).unwrap();
        let root = scratch.path().join("files");
        let state = scratch.path().join("state");
        fs::create_dir(&root).unwrap();
        fs::write(root.join(NAME), OLD).unwrap();
        // Existing helper briefly opens for identity and closes before any server action.
        let old_identity = file_id(&root.join(NAME)).unwrap();
        assert!(!old_identity.is_empty());
        let auth = format!("local-synthetic-fixture-{}", new_id());
        let server = Server::open(&root, &state, auth.clone()).unwrap();
        let app = server.router();
        Self { _scratch: scratch, root, state, auth, old_identity, server, app }
    }

    async fn replace_plain(&self) -> (Mutation, Version) {
        let (epoch, old) = {
            let db = self.server.db.lock().unwrap();
            (db.epoch().unwrap(), db.entry(NAME).unwrap())
        };
        assert_eq!(old.hash, digest(OLD));
        let m = Mutation { id: digest(new_id().as_bytes()), epoch, path: NAME.into(),
            basis: old.revision, entry: manifest(NEW).unwrap().entry() };
        let now = publish(&self.app, &self.auth, &m, NEW).await;
        assert!(now.same(&m.entry));
        assert_eq!(digest(&fs::read(self.root.join(NAME)).unwrap()), digest(NEW));
        {
            let db = self.server.db.lock().unwrap();
            assert!(db.pending().unwrap().is_none());
            assert!(db.receipt(&m).unwrap().expect("committed receipt").same(&m.entry));
        }
        let mut before = versions(&self.app, &self.auth).await;
        assert_eq!(before.len(), 1);
        let original = before.remove(0);
        version_bytes(&self.app, &self.auth, &original, OLD).await;
        (m, original)
    }
}

#[tokio::test]
async fn retired_snapshot_has_new_identity_on_plain_server_replacement() {
    let f = Fixture::new();
    let (_, original) = f.replace_plain().await;
    let archived = f.server.w.work.join(format!("retired-{}", original.id));
    let archived_id = file_id(&archived).unwrap();
    let visible = file_id(&f.root.join(NAME)).unwrap();
    assert!(!archived_id.is_empty() && !visible.is_empty());
    // This is a defensive immutable-history invariant. Never write an alias or hold a handle open.
    assert_ne!(archived_id, f.old_identity, "history must have an independent filesystem identity");
    assert_ne!(archived_id, visible, "live file and history cannot share file identity");
}

#[tokio::test]
async fn ordinary_restore_reopen_keeps_verified_history_separate_from_visible_file() {
    let f = Fixture::new();
    let (_, original) = f.replace_plain().await;
    let (epoch, basis) = {
        let db = f.server.db.lock().unwrap();
        (db.epoch().unwrap(), db.entry(NAME).unwrap().revision)
    };
    let restore = serde_json::json!({"id":original.id,"operation":digest(new_id().as_bytes()),"epoch":epoch,"basis":basis,"path":NAME});
    let (status, response) = request(&f.app, &f.auth, Method::POST, "/v1/history/restore",
        serde_json::to_vec(&restore).unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    let confirmed: Entry = serde_json::from_slice(&response).unwrap();
    assert_eq!(confirmed.hash, digest(OLD));
    let Fixture{_scratch, root, state, auth, old_identity: _, server, app} = f;
    drop(app);
    drop(server);
    let reopened = Server::open(&root, &state, auth.clone()).unwrap();
    let app = reopened.router();
    assert!(reopened.db.lock().unwrap().pending().unwrap().is_none());
    assert_eq!(fs::read(root.join(NAME)).unwrap(), OLD);
    assert_eq!(reopened.db.lock().unwrap().entry(NAME).unwrap().hash, digest(OLD));
    let captured = versions(&app, &auth).await;
    assert_eq!(captured.len(), 2);
    let second = captured.iter().find(|v| v.entry.hash == digest(NEW)).unwrap();
    let archived_old = reopened.w.work.join(format!("retired-{}", original.id));
    let archived_new = reopened.w.work.join(format!("retired-{}", second.id));
    let visible_id = file_id(&root.join(NAME)).unwrap();
    let first_id = file_id(&archived_old).unwrap();
    let second_id = file_id(&archived_new).unwrap();
    assert!([&visible_id, &first_id, &second_id].into_iter().all(|x| !x.is_empty()));
    assert_ne!(first_id, second_id);
    assert_ne!(visible_id, first_id, "stop before any write if recovered visible file is not independent");
    assert_ne!(visible_id, second_id, "stop before any write if recovered visible file is not independent");
    version_bytes(&app, &auth, &original, OLD).await;
    version_bytes(&app, &auth, second, NEW).await;
    // Only after the independence barrier, a normal edit of the fixture's own visible file.
    fs::write(root.join(NAME), LATER).unwrap();
    assert_eq!(digest(&fs::read(root.join(NAME)).unwrap()), digest(LATER));
    version_bytes(&app, &auth, &original, OLD).await;
    version_bytes(&app, &auth, second, NEW).await;
    drop(app);
    drop(reopened);
    drop(_scratch);
}


#[tokio::test]
async fn stale_uncommitted_restore_keeps_new_same_path_object_after_two_server_reopens() {
    let f = Fixture::new();
    let (_, original) = f.replace_plain().await;
    let (epoch, stale_basis) = {
        let db = f.server.db.lock().unwrap();
        (db.epoch().unwrap(), db.entry(NAME).unwrap().revision)
    };
    let old_operation = Mutation { id: digest(new_id().as_bytes()), path: NAME.into(),
        epoch: epoch.clone(), basis: stale_basis, entry: original.entry.clone() };
    let old_request = serde_json::to_vec(&serde_json::json!({
        "id": original.id, "operation": old_operation.id, "epoch": epoch,
        "basis": stale_basis, "path": NAME
    })).unwrap();
    // A client prepared a restore intent but never submitted it on the old connection.
    let Fixture { _scratch, root, state, auth, old_identity: _, server, app } = f;
    drop(app); drop(server);

    let server = Server::open(&root, &state, auth.clone()).unwrap();
    let app = server.router();
    let intervening = Mutation { id: digest(new_id().as_bytes()), path: NAME.into(),
        epoch: old_operation.epoch.clone(), basis: stale_basis, entry: manifest(LATER).unwrap().entry() };
    let new_live = publish(&app, &auth, &intervening, LATER).await;
    assert_eq!(new_live.hash, digest(LATER));
    assert!(new_live.revision > stale_basis);
    let (seq, indexed) = {
        let db = server.db.lock().unwrap(); (db.seq().unwrap(), db.entry(NAME).unwrap())
    };
    let new_physical_id = file_id(&root.join(NAME)).unwrap();
    assert!(!new_physical_id.is_empty());
    let new_mtime = fs::metadata(root.join(NAME)).unwrap().modified().unwrap();
    let retained = versions(&app, &auth).await;
    assert_eq!(retained.len(), 2);
    assert!(retained.iter().any(|v| v.id == original.id && v.entry.hash == digest(OLD)));
    let second = retained.iter().find(|v| v.entry.hash == digest(NEW)).unwrap();
    let history_stamp = |s: &Server, id: &str| {
        let path = s.w.work.join(format!("retired-{id}"));
        let physical_id = file_id(&path).unwrap();
        assert!(!physical_id.is_empty());
        assert_ne!(physical_id, new_physical_id);
        (physical_id, fs::metadata(&path).unwrap().modified().unwrap())
    };
    let old_archive = history_stamp(&server, &original.id);
    let second_archive = history_stamp(&server, &second.id);
    assert_ne!(old_archive.0, second_archive.0);
    let namespace = |s: &Server| {
        let mut names: Vec<_> = fs::read_dir(&s.w.work).unwrap().map(|e| e.unwrap().file_name())
            .filter(|name| ["restore-", "retired-", "history-copy-"].iter()
                .any(|prefix| name.to_string_lossy().starts_with(*prefix))).collect();
        names.sort();
        names
    };
    let before_work = namespace(&server);

    async fn refuse(app: &Router, auth: &str, old_request: &[u8]) {
        let (status, response) = request(app, auth, Method::POST, "/v1/history/restore", old_request.to_vec()).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(String::from_utf8(response).unwrap().contains("stale revision"));
    }
    let unchanged = |s: &Server| {
        let db = s.db.lock().unwrap();
        assert_eq!(db.seq().unwrap(), seq);
        assert_eq!(db.entry(NAME).unwrap(), indexed);
        assert!(db.pending().unwrap().is_none());
        assert!(db.receipt(&old_operation).unwrap().is_none());
        assert_eq!(db.receipt(&intervening).unwrap(), Some(new_live.clone()));
        drop(db);
        assert_eq!(fs::read(root.join(NAME)).unwrap(), LATER);
        assert_eq!(file_id(&root.join(NAME)).unwrap(), new_physical_id);
        assert_eq!(fs::metadata(root.join(NAME)).unwrap().modified().unwrap(), new_mtime);
        assert_eq!(namespace(s), before_work);
        assert_eq!(history_stamp(s, &original.id), old_archive);
        assert_eq!(history_stamp(s, &second.id), second_archive);
    };

    refuse(&app, &auth, &old_request).await;
    unchanged(&server);
    version_bytes(&app, &auth, &original, OLD).await;
    version_bytes(&app, &auth, second, NEW).await;
    drop(app); drop(server);

    let restarted = Server::open(&root, &state, auth.clone()).unwrap();
    let app = restarted.router();
    refuse(&app, &auth, &old_request).await;
    unchanged(&restarted);
    let versions_after = versions(&app, &auth).await;
    assert_eq!(versions_after.len(), 2);
    assert!(versions_after.iter().any(|version| version.id == original.id));
    assert!(versions_after.iter().any(|version| version.id == second.id));
    version_bytes(&app, &auth, &original, OLD).await;
    version_bytes(&app, &auth, second, NEW).await;
}
