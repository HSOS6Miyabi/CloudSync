//! Real cross-process OS-level verification for `server --shared-workspace`:
//! 1. Ordinary shared companion running as a separate `cloudsync` OS process
//!    beside an exclusive owner process: read-only snapshot, WebDAV write
//!    refusal, live WAL observation, pending HOLD (503) without recovery, and
//!    clean `cloud-media.stop.request` shutdown.
//! 2. WPS shared memory companion (`CLOUDSYNC_WPS_STORAGE` with an offline
//!    synthetic local config; never touches any real WPS account or network):
//!    in-memory observation from committed `wps-sync.db`, zero durable
//!    `index.db` creation, transfer route refusal (503), unconfirmed upload
//!    HOLD (503) and recovery after owner confirmation, and clean shutdown.

use anyhow::{Context, Result};
use cloudsync::index::Pending;
use cloudsync::model::{digest, manifest, new_id, Apply, Entry, Workspace};
use cloudsync::server::Server;
use reqwest::StatusCode;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const TOKEN: &str = "multiprocess-shared-companion-token";

struct ChildGuard(Option<Child>);
impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }
    fn wait_exit_zero(&mut self, timeout: Duration) -> Result<()> {
        let child = self.0.as_mut().context("child already stopped")?;
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = child.try_wait()? {
                anyhow::ensure!(status.success(), "child exited with non-zero status: {status}");
                self.0 = None;
                return Ok(());
            }
            anyhow::ensure!(Instant::now() < deadline, "timed out waiting for child exit");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

fn spawn_server(
    root: &Path,
    state: &Path,
    shared: bool,
    wps_storage: Option<&Path>,
) -> Result<(ChildGuard, String)> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cloudsync"));
    cmd.args(["server", "--root"])
        .arg(root)
        .arg("--state")
        .arg(state)
        .args(["--listen", "127.0.0.1:0", "--interval", "1"]);
    if shared {
        cmd.arg("--shared-workspace");
    }
    cmd.env("CLOUDSYNC_TOKEN", TOKEN)
        .env("CLOUDSYNC_USN_ACCESS", "off")
        .env_remove("CLOUDSYNC_DOCUMENT_INDEXER")
        .env_remove("CLOUDSYNC_DOCUMENT_INDEXER_PIPE");
    match wps_storage {
        Some(path) => {
            cmd.env("CLOUDSYNC_WPS_STORAGE", path);
        }
        None => {
            cmd.env_remove("CLOUDSYNC_WPS_STORAGE");
        }
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::inherit());
    let mut child = cmd.spawn().context("spawn cloudsync server process")?;
    let stdout = child.stdout.take().context("capture child stdout")?;
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            let status = child.wait()?;
            anyhow::bail!("cloudsync server exited before listening: {status}");
        }
        if let Some(addr) = line.trim().strip_prefix("CloudSync listening on ") {
            let base = format!("http://{addr}");
            return Ok((ChildGuard::new(child), base));
        }
        anyhow::ensure!(Instant::now() < deadline, "timed out waiting for server listen address");
    }
}

fn http_client() -> Result<reqwest::blocking::Client> {
    Ok(reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()?)
}

#[test]
fn multiprocess_ordinary_shared_companion_readonly_and_owner_only_recovery() -> Result<()> {
    let t = tempfile::tempdir()?;
    let root = t.path().join("root");
    let state = t.path().join("state");
    fs::create_dir(&root)?;
    fs::write(root.join("owner.txt"), b"initial owner bytes")?;
    let client = http_client()?;
    let auth = format!("Bearer {TOKEN}");

    // Part 1: Two real `cloudsync` OS processes (exclusive owner + shared companion).
    let (mut owner_proc, owner_url) = spawn_server(&root, &state, false, None)?;
    let (mut shared_proc, shared_url) = spawn_server(&root, &state, true, None)?;

    let snap = client
        .get(format!("{shared_url}/v1/snapshot"))
        .header("authorization", &auth)
        .send()?;
    assert_eq!(snap.status(), StatusCode::OK);
    let snap_json: serde_json::Value = snap.json()?;
    assert_eq!(
        snap_json["entries"]["owner.txt"]["hash"].as_str(),
        Some(digest(b"initial owner bytes").as_str())
    );
    let portal = client
        .get(format!("{shared_url}/"))
        .header("authorization", &auth)
        .send()?;
    assert_eq!(portal.status(), StatusCode::OK);
    assert!(portal.text()?.contains("owner.txt"));

    // Companion refuses mutations over HTTP/WebDAV with 403.
    let put_denied = client
        .put(format!("{shared_url}/dav/unauthorized.txt"))
        .header("authorization", &auth)
        .body("must-not-write")
        .send()?;
    assert_eq!(put_denied.status(), StatusCode::FORBIDDEN);
    let commit_denied = client
        .post(format!("{shared_url}/v1/commit"))
        .header("authorization", &auth)
        .body("{}")
        .send()?;
    assert_eq!(commit_denied.status(), StatusCode::FORBIDDEN);
    assert!(!root.join("unauthorized.txt").exists());

    // Exclusive owner accepts real WebDAV PUT; separate shared process observes live WAL commit.
    let put_owner = client
        .put(format!("{owner_url}/dav/live.txt"))
        .header("authorization", &auth)
        .body("cross-process committed bytes")
        .send()?;
    assert!(put_owner.status().is_success(), "owner DAV PUT failed: {}", put_owner.status());

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut saw_live = false;
    while Instant::now() < deadline {
        let resp = client
            .get(format!("{shared_url}/v1/snapshot"))
            .header("authorization", &auth)
            .send()?;
        if resp.status() == StatusCode::OK {
            let v: serde_json::Value = resp.json()?;
            if v["entries"]["live.txt"]["hash"].as_str()
                == Some(digest(b"cross-process committed bytes").as_str())
            {
                saw_live = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(saw_live, "shared companion process did not observe owner's live WAL commit");

    // Clean stop of shared companion via `cloud-media.stop.request`.
    fs::write(state.join("cloud-media.stop.request"), b"stop")?;
    shared_proc.wait_exit_zero(Duration::from_secs(10))?;
    owner_proc.kill_and_wait();

    // Part 2: Owner prepares a durable pending transaction while a separate companion OS process is live.
    let owner = Server::open(&root, &state, TOKEN.into())?;
    owner.refresh(true)?;
    let (mut companion_proc, companion_url) = spawn_server(&root, &state, true, None)?;

    assert_eq!(
        client
            .get(format!("{companion_url}/v1/snapshot"))
            .header("authorization", &auth)
            .send()?
            .status(),
        StatusCode::OK
    );

    let payload = b"cross-process pending recovery payload";
    let stage = format!("download-{}", digest(b"cross-process-pending-op"));
    let staged = owner.w.work.join(&stage);
    fs::write(&staged, payload)?;
    let pending = Pending {
        apply: Apply {
            path: "recovered.bin".into(),
            old: Entry::default(),
            new: manifest(&payload[..])?.entry(),
            stage,
            backup: format!("retired-{}", new_id()),
        },
        mutation: None,
    };
    let raw_pending = {
        let db = owner.db.lock().unwrap();
        db.prepare(&pending)?;
        db.db.query_row("SELECT value FROM meta WHERE key='pending'", [], |r| {
            r.get::<_, String>(0)
        })?
    };

    // Separate companion OS process must return 503 on snapshot, ranges, and portal, and NEVER recover.
    for path in ["/v1/snapshot", "/v1/ranges", "/"] {
        let resp = client
            .get(format!("{companion_url}{path}"))
            .header("authorization", &auth)
            .send()?;
        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "expected 503 for {path} during owner pending"
        );
        assert!(resp.text()?.contains("SHARED_INDEX_UNAVAILABLE"));
    }
    assert!(!root.join("recovered.bin").exists());
    assert_eq!(fs::read(&staged)?, payload);
    assert_eq!(
        owner
            .db
            .lock()
            .unwrap()
            .db
            .query_row("SELECT value FROM meta WHERE key='pending'", [], |r| r.get::<_, String>(0))?,
        raw_pending
    );

    // Exclusive owner settles its pending transaction; companion OS process immediately serves 200 OK.
    owner.db.lock().unwrap().recover(&owner.w)?;
    owner.refresh(true)?;
    let after = client
        .get(format!("{companion_url}/v1/snapshot"))
        .header("authorization", &auth)
        .send()?;
    assert_eq!(after.status(), StatusCode::OK);
    let after_json: serde_json::Value = after.json()?;
    assert_eq!(
        after_json["entries"]["recovered.bin"]["hash"].as_str(),
        Some(digest(payload).as_str())
    );

    fs::write(state.join("cloud-media.stop.request"), b"stop")?;
    companion_proc.wait_exit_zero(Duration::from_secs(10))?;
    Ok(())
}

#[test]
fn multiprocess_wps_memory_companion_no_durable_index_and_hold() -> Result<()> {
    let t = tempfile::tempdir()?;
    let root = t.path().join("root");
    let state = t.path().join("state");
    fs::create_dir(&root)?;
    let owner = Workspace::open(&root, &state)?;
    let wps_db_path = owner.state.join("wps-sync.db");
    let index_db_path = owner.state.join("index.db");
    let media_path = owner.root.join("media.txt");
    let bytes = b"multiprocess WPS committed resident media";
    fs::write(&media_path, bytes)?;
    let inspected = owner.inspect("media.txt", None, false)?;
    let modified = inspected.modified;
    let key = inspected.file_key;

    // Active WAL wps-sync.db held open by the exclusive owner process; NO index.db exists.
    let wps = rusqlite::Connection::open(&wps_db_path)?;
    wps.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
         CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
         CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;
         CREATE TABLE wps_upload_revision(id TEXT PRIMARY KEY,confirmed_id INTEGER,confirmed_ver INTEGER);",
    )?;
    let baseline = serde_json::json!({
        "kind": "file",
        "hash": digest(bytes),
        "size": bytes.len(),
        "local_mtime": modified,
        "local_file_key": key,
        "group_id": 1,
        "remote_id": 2,
        "parent_id": 0,
        "remote_name": "media.txt",
        "fver": 1,
        "remote_mtime": 0,
        "remote_size": bytes.len(),
        "fsha": ""
    })
    .to_string();
    wps.execute(
        "INSERT INTO wps_meta VALUES('binding',?1)",
        [digest(b"multiprocess-synthetic-wps-binding")],
    )?;
    // The owner records which directory its baseline describes. Read that
    // identity the way the product does, through a workspace around the root.
    let outer = tempfile::tempdir()?;
    let identity = Workspace::open(t.path(), &outer.path().join("state"))?
        .inspect("root", None, false)?
        .file_key;
    wps.execute(
        "INSERT INTO wps_meta VALUES('local_root_v1',?1)",
        [serde_json::json!({"identity": identity, "path": &owner.root}).to_string()],
    )?;
    wps.execute("INSERT INTO wps_base VALUES('media.txt',?1)", [&baseline])?;

    // Offline local synthetic WPS storage config (no real account, no network calls).
    let wps_config = t.path().join("wps.json");
    fs::write(
        &wps_config,
        r#"{"backend":"wps","processor_family":"cloudsync","options":{"cookie":"wps_sid=synthetic-offline","thumbnail_policy":"local"},"credentials":{}}"#,
    )?;

    let (mut companion_proc, companion_url) =
        spawn_server(&root, &state, true, Some(&wps_config))?;
    let client = http_client()?;
    let auth = format!("Bearer {TOKEN}");

    assert!(!index_db_path.exists(), "WPS memory companion must never create index.db");

    // In-memory baseline endpoints return 200 OK.
    let snap = client
        .get(format!("{companion_url}/v1/snapshot"))
        .header("authorization", &auth)
        .send()?;
    assert_eq!(snap.status(), StatusCode::OK);
    let snap_json: serde_json::Value = snap.json()?;
    assert_eq!(
        snap_json["entries"]["media.txt"]["hash"].as_str(),
        Some(digest(bytes).as_str())
    );
    for path in ["/v1/ranges", "/v1/tree", "/v1/thumbnail/version?path=media.txt", "/"] {
        let resp = client
            .get(format!("{companion_url}{path}"))
            .header("authorization", &auth)
            .send()?;
        assert_eq!(resp.status(), StatusCode::OK, "expected 200 for {path}");
    }

    // Transfer endpoints explicitly refused (503); writes refused (403).
    for path in [
        "/dav/media.txt",
        "/v1/manifest?path=media.txt&hash=0000000000000000000000000000000000000000000000000000000000000000",
        "/v1/chunk?path=media.txt&hash=0000000000000000000000000000000000000000000000000000000000000000&offset=0&len=1&chunk_hash=0000000000000000000000000000000000000000000000000000000000000000",
        "/v1/history/file?id=00000000000000000000000000000000",
    ] {
        let resp = client
            .get(format!("{companion_url}{path}"))
            .header("authorization", &auth)
            .send()?;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "expected 503 for {path}");
    }
    assert_eq!(
        client
            .post(format!("{companion_url}/v1/commit"))
            .header("authorization", &auth)
            .body("{}")
            .send()?
            .status(),
        StatusCode::FORBIDDEN
    );
    assert!(!index_db_path.exists());

    // Unconfirmed WPS upload in owner DB triggers immediate cross-process HOLD (503).
    wps.execute(
        "INSERT INTO wps_upload_revision VALUES('pending-upload',NULL,NULL)",
        [],
    )?;
    for path in ["/v1/snapshot", "/"] {
        let resp = client
            .get(format!("{companion_url}{path}"))
            .header("authorization", &auth)
            .send()?;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "expected HOLD 503 on {path}");
        assert!(resp.text()?.contains("SHARED_INDEX_UNAVAILABLE"));
    }
    assert!(!index_db_path.exists());

    // Once owner confirms the upload, the companion's periodic refresh resumes 200 OK.
    wps.execute(
        "UPDATE wps_upload_revision SET confirmed_id=2, confirmed_ver=2 WHERE id='pending-upload'",
        [],
    )?;
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut resumed = false;
    while Instant::now() < deadline {
        let resp = client
            .get(format!("{companion_url}/v1/snapshot"))
            .header("authorization", &auth)
            .send()?;
        if resp.status() == StatusCode::OK {
            resumed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    assert!(resumed, "WPS memory companion did not resume after owner confirmed upload");
    assert!(!index_db_path.exists(), "WPS memory companion created durable index.db");

    fs::write(state.join("cloud-media.stop.request"), b"stop")?;
    companion_proc.wait_exit_zero(Duration::from_secs(10))?;
    Ok(())
}
