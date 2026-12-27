#![cfg(windows)]
use cloudsync::cloud;
use std::{fs, path::PathBuf, thread};

fn cycle(root: PathBuf) {
    fs::create_dir(&root).unwrap();
    let root = root.canonicalize().unwrap();
    for _ in 0..3 {
        let provider = cloud::Provider::start(
            &root,
            "http://127.0.0.1:9".into(),
            "shell-lifetime-test-token".into(),
        ).unwrap();
        assert!(cloud::owned_root(&root).unwrap());
        if std::env::var("CLOUDSYNC_EXPLORER_TEST").as_deref() == Ok("1") {
            assert!(cloud::explorer_registered(&root).unwrap());
        }
        drop(provider);
        let unregister_root = root.clone();
        thread::spawn(move || cloud::unregister(&unregister_root).unwrap()).join().unwrap();
        assert!(!cloud::owned_root(&root).unwrap());
        assert!(!cloud::explorer_registered(&root).unwrap());
    }
}

#[test]
fn repeated_registration_across_threads() {
    if std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref() != Ok("1") { return; }
    let directory = cloud::sync_root_tempdir("shell-lifetime-").unwrap();
    cycle(directory.path().join("sequential"));
    let workers: Vec<_> = (0..3).map(|index| {
        let root = directory.path().join(format!("concurrent-{index}"));
        thread::spawn(move || cycle(root))
    }).collect();
    for worker in workers { worker.join().unwrap(); }
}

#[test]
fn appdata_temp_root_falls_back_cleanly_without_orphaned_shell_registration() {
    if std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref() != Ok("1") { return; }
    let Some(local_appdata) = std::env::var_os("LOCALAPPDATA") else { return; };
    let base = PathBuf::from(local_appdata).join("Temp");
    if !base.is_dir() { return; }
    let mut temp = tempfile::Builder::new().prefix("cs-appdata-guard-").tempdir_in(&base).unwrap();
    temp.disable_cleanup(true);
    let root = temp.path().join("appdata-root");
    fs::create_dir(&root).unwrap();
    let root = root.canonicalize().unwrap();
    let provider = cloud::Provider::start(
        &root,
        "http://127.0.0.1:9".into(),
        "shell-appdata-guard-token".into(),
    ).unwrap();
    assert!(cloud::owned_root(&root).unwrap());
    assert!(!cloud::explorer_registered(&root).unwrap(), "AppData roots must never create un-queryable SyncRootManager entries");
    drop(provider);
    cloud::unregister(&root).unwrap();
    assert!(!cloud::owned_root(&root).unwrap());
    assert!(!cloud::explorer_registered(&root).unwrap());
    temp.disable_cleanup(false);
}

#[test]
fn explorer_volatile_five_status_and_progress_roundtrip() {
    if std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref() != Ok("1")
        || std::env::var("CLOUDSYNC_EXPLORER_TEST").as_deref() != Ok("1")
    {
        return;
    }
    let mut temp = cloud::sync_root_tempdir("shell-volatile-states-").unwrap();
    temp.disable_cleanup(true);
    let root = temp.path().join("workspace");
    fs::create_dir(&root).unwrap();
    let root = root.canonicalize().unwrap();
    let provider = cloud::Provider::start(
        &root,
        "http://127.0.0.1:9".into(),
        "shell-volatile-states-token".into(),
    ).unwrap();
    assert!(cloud::owned_root(&root).unwrap());
    assert!(cloud::explorer_registered(&root).unwrap());

    let excluded = root.join("excluded.txt");
    let perm_err = root.join("perm-error.txt");
    let conflict = root.join("conflict.txt");
    let progress = root.join("transfer.bin");
    for file in [&excluded, &perm_err, &conflict, &progress] {
        fs::write(file, b"volatile-state-payload").unwrap();
    }

    let base_excluded = cloud::shell_read_sync_flags(&excluded).unwrap().unwrap_or(0);
    let base_perm_err = cloud::shell_read_sync_flags(&perm_err).unwrap().unwrap_or(0);
    let base_conflict = cloud::shell_read_sync_flags(&conflict).unwrap().unwrap_or(0);
    let base_progress = cloud::shell_read_sync_flags(&progress).unwrap().unwrap_or(0);

    cloud::shell_sync_status(&excluded, cloud::ShellSyncState::Excluded);
    cloud::shell_sync_status(&perm_err, cloud::ShellSyncState::PermanentError);
    cloud::shell_sync_status(&conflict, cloud::ShellSyncState::Conflict);
    cloud::shell_transfer_progress(&progress, 524_288, 1_048_576, true).unwrap();

    assert_eq!(cloud::shell_read_sync_flags(&excluded).unwrap(), Some(base_excluded | 0x100));
    assert_eq!(cloud::shell_read_sync_flags(&perm_err).unwrap(), Some(base_perm_err | 0x10));
    assert_eq!(cloud::shell_read_sync_flags(&conflict).unwrap(), Some(base_conflict | 0x80));
    assert_eq!(cloud::shell_read_sync_flags(&progress).unwrap(), Some(base_progress | 0x04));
    assert_eq!(
        cloud::shell_read_transfer_progress(&progress).unwrap(),
        Some((524_288, 1_048_576))
    );

    // Clear active transfer progress and verify dynamic flag clearing preserves diagnostic bits
    cloud::shell_sync_status(&progress, cloud::ShellSyncState::Conflict);
    cloud::shell_transfer_progress(&progress, 1_048_576, 1_048_576, false).unwrap();
    assert_eq!(cloud::shell_read_transfer_progress(&progress).unwrap(), None);
    assert_eq!(
        cloud::shell_read_sync_flags(&progress).unwrap(),
        Some((base_progress | 0x80) & !0x04)
    );

    drop(provider);
    cloud::unregister(&root).unwrap();
    assert!(!cloud::owned_root(&root).unwrap());
    assert!(!cloud::explorer_registered(&root).unwrap());
    temp.disable_cleanup(false);
}
