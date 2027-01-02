//! A separate test process exits after an acknowledged delete and rolled-back
//! settlement, while WpsSync still owns the database and workspace locks.
use super::*;
use std::process::{self, Command};

const CHILD: &str = "CLOUDSYNC_OWNED_WPS_RESTART_CHILD";
const TEST: &str = "process_restart::owned_pending_delete_process_restart_and_offline_batch";
const INTERRUPTED: i32 = 73;
const LEAF: &str = "Root/hello.txt";

fn pending(state: &Path) -> String {
    let db = rusqlite::Connection::open_with_flags(
        state.join("wps-sync.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    db.query_row(
        "SELECT coalesce((SELECT value FROM wps_meta WHERE key='remote_delete_intent_v1'),'')",
        [],
        |r| r.get(0),
    )
    .unwrap()
}

fn inventory(server: &MockWps) -> Value {
    let nodes: BTreeMap<_, _> = state_lock(&server.state)
        .nodes
        .iter()
        .map(|(&id, n)| (id, (n.listing_json(), n.content.clone())))
        .collect();
    json!(nodes)
}

fn interrupt_after_ack() -> ! {
    let cwd = std::env::current_dir().unwrap();
    assert_eq!(cwd.file_name(), std::env::var_os(CHILD).as_deref());
    assert!(cwd
        .file_name()
        .unwrap()
        .to_string_lossy()
        .starts_with("wps-restart-"));
    let h = Harness::with_server_in(MockWps::start(), tempfile::tempdir_in(cwd).unwrap());
    state_lock(&h.server.state).current_kso = Some("fixture-fixed".into());
    let mut sync = WpsSync::open_owned_sync_fixture(
        &h.temp,
        &h.family,
        &h.server.fixture_listener,
        OwnedSyncFixture::RemoteDeleteSettlementFailure,
    )
    .unwrap();
    sync_ok(&h, &mut sync);
    let baseline = owned_fixture_baseline_raw(&h, LEAF);
    fs::rename(h.root.join(LEAF), h.temp.path().join("saved.bin")).unwrap();
    let err = sync.sync(false).expect_err("settlement fault must fire");
    assert!(
        format!("{err:#}").contains("fixture settlement interrupted"),
        "{err:#}"
    );
    assert_eq!(h.server.delete_requests().len(), 1);
    assert_eq!(h.server.delete_requests()[0]["fileids"], json!([201]));
    assert!(h.server.node(201).is_none());
    assert!(h.server.protocol_errors().is_empty());
    assert_eq!(owned_fixture_baseline_raw(&h, LEAF), baseline);
    let intent = pending(&h.state);
    assert!(!intent.is_empty());
    let receipt = json!({
        "pid": process::id(), "baseline": baseline, "intent": intent,
        "remote": inventory(&h.server), "local": local_files(&h.root)
    });
    fs::write(
        h.temp.path().join("receipt.json"),
        serde_json::to_vec(&receipt).unwrap(),
    )
    .unwrap();
    // No drop(sync), SQLite close, workspace unlock or TempDir cleanup.
    process::exit(INTERRUPTED)
}

#[test]
fn owned_pending_delete_process_restart_and_offline_batch() {
    if std::env::var_os(CHILD).is_some() {
        interrupt_after_ack();
    }
    let owner = tempfile::Builder::new()
        .prefix("wps-restart-")
        .tempdir()
        .unwrap();
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", TEST, "--nocapture"])
        .stdin(process::Stdio::null())
        .stdout(process::Stdio::piped())
        .stderr(process::Stdio::piped())
        .current_dir(owner.path())
        .env(CHILD, owner.path().file_name().unwrap())
        .spawn()
        .unwrap();
    let pid = child.id();
    assert_ne!(pid, process::id());
    let output = child.wait_with_output().unwrap();
    let status = output.status;
    assert_eq!(
        status.code(),
        Some(INTERRUPTED),
        "wrong child exit: {status}\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let mut entries = fs::read_dir(owner.path()).unwrap();
    let phase = entries.next().unwrap().unwrap().path();
    assert!(entries.next().is_none());
    let receipt: Value =
        serde_json::from_slice(&fs::read(phase.join("receipt.json")).unwrap()).unwrap();
    assert_eq!(receipt["pid"], json!(pid));
    // Keep the child's registered workspace, state, and fixture registry at
    // their exact original paths inside `owner` so the restarted parent
    // genuinely reconnects through the typed registry without re-enrolling.
    let registry_dir = fs::read_dir(&phase)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("family-registry-"))
        })
        .expect("child fixture registry directory");
    let mut h = Harness::with_server_in(MockWps::start(), owner);
    h.root = phase.join("workspace");
    h.state = phase.join("state");
    h.family = cloudsync::wps::sync::OwnedWpsFixtureFamily::reopen(&h.temp, &registry_dir)
        .expect("reopen child fixture registry");
    h.server.fixture_delete(201);
    assert_eq!(inventory(&h.server), receipt["remote"]);
    assert_eq!(json!(local_files(&h.root)), receipt["local"]);
    assert_eq!(pending(&h.state), receipt["intent"].as_str().unwrap());
    assert_eq!(
        owned_fixture_baseline_raw(&h, LEAF),
        receipt["baseline"].as_str().unwrap()
    );

    // Both sides change while no sync engine is running.
    let mut expected = local_files(&h.root);
    for i in 0..4 {
        let path = format!("Root/local-{i}.bin");
        let bytes = vec![i as u8 + 1; 4097 + i];
        h.write_local(&path, &bytes);
        expected.insert(path, bytes);
        let name = format!("remote-{i}.bin");
        let bytes = vec![i as u8 + 11; 8193 + i];
        h.server.fixture_add_file(ROOT_ID, &name, &bytes);
        expected.insert(format!("Root/{name}"), bytes);
    }
    state_lock(&h.server.state).current_kso = Some("fixture-fixed".into());
    let mut resumed = WpsSync::open_owned_loopback_fixture_at(
        &h.temp,
        &h.root,
        &h.state,
        &h.family,
        &h.server.fixture_listener,
    )
    .expect("reopen owned deletion fixture after crash");
    sync_ok(&h, &mut resumed);
    assert!(pending(&h.state).is_empty());
    let rows = baseline_rows(&h.state);
    assert!(!rows.contains_key(LEAF));
    assert!(expected.keys().all(|path| rows.contains_key(path)));
    assert_eq!(local_files(&h.root), expected);
    assert_eq!(h.server.remote_tree(ROOT_ID, "Root"), expected);
    assert_eq!(
        fs::read(phase.join("saved.bin")).unwrap(),
        b"hello from remote\n"
    );
    assert_eq!(h.server.commits().len(), 4);
    let remote = inventory(&h.server);
    let writes = h.server.mutations();
    let reads = h.server.blob_downloads();
    sync_ok(&h, &mut resumed);
    assert_eq!(baseline_rows(&h.state), rows);
    assert_eq!(local_files(&h.root), expected);
    assert_eq!(inventory(&h.server), remote);
    assert_eq!(h.server.mutations(), writes);
    assert_eq!(h.server.blob_downloads(), reads);
    assert!(h.server.delete_requests().is_empty());
    assert!(h.server.protocol_errors().is_empty());
}

/// Changes on both sides while no sync engine runs: new local files, new remote
/// files. Returns every file that both sides must have afterwards.
fn offline_batch(
    server: &MockWps,
    root: &Path,
    prefix: &str,
    mut expected: BTreeMap<String, Vec<u8>>,
) -> BTreeMap<String, Vec<u8>> {
    for i in 0..4 {
        let (name, bytes) = (format!("local-{i}.bin"), vec![i as u8 + 1; 4097 + i]);
        fs::write(root.join(prefix).join(&name), &bytes).unwrap();
        expected.insert(format!("{prefix}{name}"), bytes);
        let (name, bytes) = (format!("remote-{i}.bin"), vec![i as u8 + 11; 8193 + i]);
        server.fixture_add_file(ROOT_ID, &name, &bytes);
        expected.insert(format!("{prefix}{name}"), bytes);
    }
    expected
}

fn open_sdk(server: &MockWps, root: &Path, state: &Path) -> wps365_sdk::Syncer {
    state_lock(&server.state).current_kso = Some("fixture-fixed".into());
    let client = WpsClient::from_owned_loopback_fixture(&server.fixture_listener).unwrap();
    wps365_sdk::Syncer::open(
        root,
        state,
        Arc::new(client),
        wps365_sdk::SyncScope::folder(GROUP_ID, ROOT_ID),
        wps365_sdk::SyncOptions::default(),
    )
    .unwrap()
}

const SDK_TEST: &str = "process_restart::sdk_pending_delete_survives_the_death_of_its_process";

/// The SDK engine needs no host registration, so the next process can open the
/// folder that the dead one left behind.
#[test]
fn sdk_pending_delete_survives_the_death_of_its_process() {
    if std::env::var_os(CHILD).is_some() {
        let h = Harness::with_server_in(
            MockWps::start(),
            tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap(),
        );
        let mut sync = open_sdk(&h.server, &h.root, &h.state);
        sync.sync_once().unwrap();
        let db = rusqlite::Connection::open(h.state.join("wps-sdk-sync.db")).unwrap();
        db.execute_batch(
            "CREATE TRIGGER fail_settlement BEFORE DELETE ON sync_base
             BEGIN SELECT RAISE(ABORT,'settlement fault'); END;",
        )
        .unwrap();
        fs::remove_file(h.root.join("hello.txt")).unwrap();
        let err = sync.sync_once().unwrap_err();
        assert!(format!("{err:#}").contains("settlement fault"), "{err:#}");
        assert_eq!(h.server.delete_requests().len(), 1);
        db.execute_batch("DROP TRIGGER fail_settlement").unwrap();
        // No drop(sync), SQLite close, workspace unlock or TempDir cleanup.
        process::exit(INTERRUPTED)
    }
    let owner = tempfile::tempdir().unwrap();
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", SDK_TEST, "--nocapture"])
        .current_dir(owner.path())
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert_eq!(
        child.status.code(),
        Some(INTERRUPTED),
        "{}\n{}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
    let left = fs::read_dir(owner.path()).unwrap().next().unwrap().unwrap().path();
    let (root, state) = (left.join("workspace"), left.join("state"));
    let wal = fs::metadata(state.join("wps-sdk-sync.db-wal")).unwrap();
    assert!(wal.len() > 0, "the process must leave its WAL behind");

    // The server still lists the file, as after a lost or delayed answer.
    let server = MockWps::start();
    let expected = offline_batch(&server, &root, "", local_files(&root));
    let mut resumed = open_sdk(&server, &root, &state);
    let pending = || {
        rusqlite::Connection::open(state.join("wps-sdk-sync.db"))
            .unwrap()
            .query_row("SELECT count(*) FROM sync_meta WHERE key='remote_delete_v1'", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap()
    };
    assert_eq!(pending(), 1, "the intent was committed before the request");
    let err = resumed.sync_once().unwrap_err();
    assert!(format!("{err:#}").contains("no delete was resubmitted"), "{err:#}");
    assert_eq!(pending(), 1);
    assert!(server.node(201).is_some());
    assert!(server.delete_requests().is_empty(), "the deletion must not be sent again");
    server.fixture_delete(201);
    resumed.sync_once().unwrap();
    assert_eq!(pending(), 0);
    assert_eq!(local_files(&root), expected);
    let remote: BTreeMap<_, _> = server
        .remote_tree(ROOT_ID, "Root")
        .into_iter()
        .map(|(path, bytes)| (path.trim_start_matches("Root/").to_owned(), bytes))
        .collect();
    assert_eq!(remote, expected);
    assert!(server.delete_requests().is_empty());
    assert!(server.protocol_errors().is_empty());
    assert!(!resumed.sync_once().unwrap().changed());
}

/// The host engine after a crash: its index is put back to the bytes that were on
/// disk while it was still open, with the intent only in the WAL.
#[test]
fn host_pending_delete_survives_a_crash_image_of_its_index() {
    let h = Harness::new();
    state_lock(&h.server.state).current_kso = Some("fixture-fixed".into());
    let mut sync = WpsSync::open_owned_sync_fixture(
        &h.temp,
        &h.family,
        &h.server.fixture_listener,
        OwnedSyncFixture::RemoteDeleteSettlementFailure,
    )
    .unwrap();
    sync_ok(&h, &mut sync);
    let baseline = owned_fixture_baseline_raw(&h, LEAF);
    let leaf = h.server.node(201).unwrap();
    fs::remove_file(h.root.join(LEAF)).unwrap();
    let err = sync.sync(false).expect_err("settlement fault must fire");
    assert!(format!("{err:#}").contains("fixture settlement interrupted"), "{err:#}");
    assert_eq!(h.server.delete_requests().len(), 1);

    let files = ["wps-sync.db", "wps-sync.db-wal"].map(|name| h.state.join(name));
    let image = files.each_ref().map(|path| fs::read(path).unwrap());
    let intent = pending(&h.state);
    drop(sync);
    for (path, bytes) in files.iter().zip(&image) {
        fs::write(path, bytes).unwrap();
    }
    let alone = h.temp.path().join("main-file-only.db");
    fs::write(&alone, &image[0]).unwrap();
    let found: rusqlite::Result<i64> = rusqlite::Connection::open(&alone).unwrap().query_row(
        "SELECT count(*) FROM wps_meta WHERE key='remote_delete_intent_v1'",
        [],
        |r| r.get(0),
    );
    assert_ne!(found.ok(), Some(1), "the WAL must be what carries the intent");

    let expected = offline_batch(&h.server, &h.root, "Root/", local_files(&h.root));
    let mut resumed = open_fixed_owned_deletion_fixture(&h);
    assert!(!intent.is_empty());
    assert_eq!(pending(&h.state), intent);
    assert_eq!(owned_fixture_baseline_raw(&h, LEAF), baseline);
    // The server still lists the file, as after a lost or delayed answer.
    state_lock(&h.server.state).nodes.insert(201, leaf);
    let _ = resumed.sync(false);
    assert_eq!(pending(&h.state), intent);
    assert!(h.server.node(201).is_some());
    assert_eq!(h.server.delete_requests().len(), 1, "the deletion must not be sent again");
    h.server.fixture_delete(201);
    sync_ok(&h, &mut resumed);
    assert!(pending(&h.state).is_empty());
    assert!(!baseline_rows(&h.state).contains_key(LEAF));
    assert_eq!(local_files(&h.root), expected);
    assert_eq!(h.server.remote_tree(ROOT_ID, "Root"), expected);
    assert_eq!(h.server.delete_requests().len(), 1);
    assert!(h.server.protocol_errors().is_empty());
}
