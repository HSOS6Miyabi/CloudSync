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

#[ignore = "needs CLOUDSYNC_CFAPI_TEST=1"]
#[test]
fn repeated_registration_across_threads() {
    assert_eq!(std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref(), Ok("1"), "CLOUDSYNC_CFAPI_TEST");
    let directory = cloud::sync_root_tempdir("shell-lifetime-").unwrap();
    cycle(directory.path().join("sequential"));
    let workers: Vec<_> = (0..3).map(|index| {
        let root = directory.path().join(format!("concurrent-{index}"));
        thread::spawn(move || cycle(root))
    }).collect();
    for worker in workers { worker.join().unwrap(); }
}

#[ignore = "needs CLOUDSYNC_CFAPI_TEST=1"]
#[test]
fn appdata_temp_root_falls_back_cleanly_without_orphaned_shell_registration() {
    assert_eq!(std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref(), Ok("1"), "CLOUDSYNC_CFAPI_TEST");
    let local_appdata = std::env::var_os("LOCALAPPDATA").expect("LOCALAPPDATA");
    let base = PathBuf::from(local_appdata).join("Temp");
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

#[ignore = "needs CLOUDSYNC_CFAPI_TEST=1, CLOUDSYNC_EXPLORER_TEST=1"]
#[test]
fn explorer_volatile_five_status_and_progress_roundtrip() {
    for name in ["CLOUDSYNC_CFAPI_TEST", "CLOUDSYNC_EXPLORER_TEST"] {
        assert_eq!(std::env::var(name).as_deref(), Ok("1"), "{name}");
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

    cloud::shell_transfer_progress(&excluded, 1, 2, true).unwrap();
    cloud::shell_sync_status(&excluded, cloud::ShellSyncState::Excluded);
    cloud::shell_sync_status(&perm_err, cloud::ShellSyncState::PermanentError);
    cloud::shell_sync_status(&conflict, cloud::ShellSyncState::Conflict);
    cloud::shell_transfer_progress(&progress, 524_288, 1_048_576, true).unwrap();

    assert_eq!(cloud::shell_read_sync_flags(&excluded).unwrap(), Some((base_excluded | 0x100) & !0x04));
    assert_eq!(cloud::shell_read_transfer_progress(&excluded).unwrap(), None);
    cloud::shell_transfer_progress(&excluded, 2, 3, true).unwrap();
    assert_eq!(cloud::shell_read_sync_flags(&excluded).unwrap(), Some((base_excluded | 0x100) & !0x04));
    assert_eq!(cloud::shell_read_transfer_progress(&excluded).unwrap(), None);
    assert_eq!(cloud::shell_read_sync_flags(&perm_err).unwrap(), Some(base_perm_err | 0x10));
    assert_eq!(cloud::shell_read_sync_flags(&conflict).unwrap(), Some(base_conflict | 0x80));
    for (path,state,flag) in [(&conflict,cloud::ShellSyncState::Conflict,0x80),(&perm_err,cloud::ShellSyncState::PermanentError,0x10)] {
        cloud::shell_transfer_progress(path,2,10,true).unwrap();
        cloud::shell_sync_status(path,state);
        assert_eq!(cloud::shell_read_sync_flags(path).unwrap().unwrap() & (flag|4),flag);
        assert_eq!(cloud::shell_read_transfer_progress(path).unwrap(),None);
    }
    assert_eq!(cloud::shell_read_sync_flags(&progress).unwrap(), Some(base_progress | 0x04));
    assert_eq!(
        cloud::shell_read_transfer_progress(&progress).unwrap(),
        Some((524_288, 1_048_576))
    );

    // Clear active transfer progress and verify dynamic flag clearing preserves diagnostic bits
    cloud::shell_sync_status(&progress, cloud::ShellSyncState::Conflict);
    cloud::shell_transfer_progress(&progress, 1_048_576, 1_048_576, false).unwrap();
    assert_eq!(cloud::shell_read_transfer_progress(&progress).unwrap(), None);
    // Windows adds and drops the queued bits (needs upload/download, fetching
    // metadata, incomplete) itself; CloudSync ends them with a diagnostic.
    let queued = 0x01 | 0x02 | 0x20 | 0x200;
    assert_eq!(
        cloud::shell_read_sync_flags(&progress).unwrap().unwrap() & !queued,
        (base_progress | 0x80) & !0x04 & !queued
    );

    drop(provider);
    cloud::unregister(&root).unwrap();
    assert!(!cloud::owned_root(&root).unwrap());
    assert!(!cloud::explorer_registered(&root).unwrap());
    temp.disable_cleanup(false);
}

#[ignore = "needs CLOUDSYNC_CFAPI_TEST=1, CLOUDSYNC_EXPLORER_TEST=1, CLOUDSYNC_WAITING_UPLOAD_TEST=1"]
#[test]
fn explorer_waiting_upload_from_actual_shared_read_conflict() {
    for name in ["CLOUDSYNC_CFAPI_TEST", "CLOUDSYNC_EXPLORER_TEST", "CLOUDSYNC_WAITING_UPLOAD_TEST"] {
        assert_eq!(std::env::var(name).as_deref(), Ok("1"), "{name}");
    }
    use cloudsync::upload_source::{StableUploadSource, UploadSourceError};
    use std::{fs::OpenOptions, os::windows::fs::OpenOptionsExt, time::Duration};
    // A valid companion resource is required for this *actual* readback test.
    let icon=std::env::var_os("CLOUDSYNC_DESKTOP_ICON_EXE").expect("exact test icon module path required");
    let expected_icon_module=PathBuf::from(&icon).canonicalize().expect("exact test icon module");
    assert!(expected_icon_module.is_file());
    let mut temp=cloud::sync_root_tempdir("shell-waiting-upload-").unwrap();
    temp.disable_cleanup(true);
    let root=temp.path().join("workspace");fs::create_dir(&root).unwrap();
    let root=root.canonicalize().unwrap();
    // On assertion failure still attempt to unregister only this synthetic root.
    struct Cleanup(Option<PathBuf>);
    impl Drop for Cleanup { fn drop(&mut self){ if let Some(root)=&self.0 {let _=cloud::unregister(root);} } }
    let mut cleanup=Cleanup(Some(root.clone()));
    let provider=cloud::Provider::start(&root,"http://127.0.0.1:9".into(),"shell-waiting-upload-test-token".into()).unwrap();
    assert!(cloud::owned_root(&root).unwrap()&&cloud::explorer_registered(&root).unwrap());
    let file=root.join("busy.bin");
    let conflict=root.join("independent-conflict.bin");
    fs::write(&file,b"isolated waiting upload").unwrap();
    fs::write(&conflict,b"isolated conflict").unwrap();
    let waiting=|p:&std::path::Path|cloud::shell_read_item_properties(p).unwrap().custom_states.iter().any(|entry|
        entry.id==2&&entry.icon_reference.rsplit_once(',').is_some_and(|(module,resource)|
            resource=="-239"&&PathBuf::from(module).canonicalize().ok().as_ref()==Some(&expected_icon_module))&&
        (entry.value=="Waiting for file lock to be released"||entry.value=="等待文件锁释放"));
    let until=|p:&std::path::Path,desired:bool|{
        for _ in 0..30 {
            if waiting(p)==desired{return true}
            thread::sleep(Duration::from_millis(100));
        }
        false
    };
    let flags_before=cloud::shell_read_sync_flags(&file).unwrap();
    {
        // This is an actual incompatible data-sharing handle, not a fake
        // PID observation. Close it before the shell property readback.
        let blocker=OpenOptions::new().read(true).write(true).share_mode(0).open(&file).unwrap();
        assert!(matches!(StableUploadSource::open(&file),Err(UploadSourceError::Busy)));
        drop(blocker);
    }
    assert!(until(&file,true),"actual readback lacks resource 239");
    assert_eq!(cloud::shell_read_sync_flags(&file).unwrap(),flags_before,"busy modified independent CF flags");
    let reader=StableUploadSource::open(&file).unwrap();
    let read=reader.open_reader();assert!(read.is_ok(),"reader after clearing owned waiting badge: {read:?}");
    assert!(until(&file,false),"admitted shared source left stale 239");
    assert!(!cloud::shell_read_item_properties(&file).unwrap().custom_states.iter()
        .any(|entry|entry.id==2&&entry.icon_reference.ends_with(",-239")),
        "stale resource 239 still present under another module spelling");
    assert_eq!(fs::read(&file).unwrap(),b"isolated waiting upload");
    cloud::shell_sync_status(&conflict,cloud::ShellSyncState::Conflict);
    let prior_conflict=cloud::shell_read_item_properties(&conflict).unwrap();
    let prior_conflict_flags=cloud::shell_read_sync_flags(&conflict).unwrap().expect("actual conflict flag absent");
    assert_ne!(prior_conflict_flags&0x80,0,"actual independent conflict was not established");
    {
        let blocker=OpenOptions::new().read(true).write(true).share_mode(0).open(&conflict).unwrap();
        assert!(matches!(StableUploadSource::open(&conflict),Err(UploadSourceError::Busy)));
        drop(blocker);
    }
    assert!(!waiting(&conflict),"waiting replaced independent conflict");
    assert!(StableUploadSource::open(&conflict).is_ok());
    let after_conflict=cloud::shell_read_item_properties(&conflict).unwrap();
    assert_eq!(after_conflict.sync_transfer_status,prior_conflict.sync_transfer_status);
    assert_eq!(after_conflict.custom_states,prior_conflict.custom_states);
    assert_eq!(cloud::shell_read_sync_flags(&conflict).unwrap(),Some(prior_conflict_flags));
    println!("actual_EX=Busy actual_239_readback=present resolved_239=absent independent_conflict_flags=0x{prior_conflict_flags:X} preserved");
    drop(reader);drop(provider);
    cloud::unregister(&root).unwrap();
    assert!(!cloud::owned_root(&root).unwrap()&&!cloud::explorer_registered(&root).unwrap());
    cleanup.0=None;temp.disable_cleanup(false);
}

#[ignore = "needs CLOUDSYNC_CFAPI_TEST=1, CLOUDSYNC_EXPLORER_TEST=1"]
#[test]
fn sync_root_dual_query_by_id_and_folder_persists_across_disconnect_and_clears_on_unregister() {
    for name in ["CLOUDSYNC_CFAPI_TEST", "CLOUDSYNC_EXPLORER_TEST"] {
        assert_eq!(std::env::var(name).as_deref(), Ok("1"), "{name}");
    }
    let mut temp = cloud::sync_root_tempdir("shell-dual-query-").unwrap();
    temp.disable_cleanup(true);
    let root = temp.path().join("workspace");
    fs::create_dir(&root).unwrap();
    let root = root.canonicalize().unwrap();
    let mut provider = cloud::Provider::start(
        &root,
        "http://127.0.0.1:9".into(),
        "shell-dual-query-test-token".into(),
    )
    .unwrap();

    // 1. Connected: both ById and ByFolder return matching registration
    let connected = cloud::shell_query_sync_root(&root).unwrap();
    assert!(connected.registry_present);
    assert!(connected.cf_owned);
    assert!(!connected.cf_definitely_absent);
    assert!(connected.by_id_found, "ById failed: 0x{:08X}", connected.by_id_hr);
    assert!(connected.by_folder_found, "ByFolder failed: 0x{:08X}", connected.by_folder_hr);
    assert_eq!(connected.by_id_id, connected.expected_id);
    assert_eq!(connected.by_folder_id, connected.expected_id);
    assert!(connected.by_id_path.eq_ignore_ascii_case(&connected.by_folder_path));

    // 2. Disconnected (before unregister): registration persists in Registry, CFAPI, and WinRT ById/ByFolder
    provider.disconnect().unwrap();
    drop(provider);
    let disconnected = cloud::shell_query_sync_root(&root).unwrap();
    assert!(disconnected.registry_present);
    assert!(disconnected.cf_owned);
    assert!(disconnected.by_id_found);
    assert!(disconnected.by_folder_found);
    assert_eq!(disconnected.by_id_id, connected.expected_id);
    assert_eq!(disconnected.by_folder_id, connected.expected_id);

    // 3. Unregistered: Registry, CFAPI (0x80070186), and WinRT ById/ByFolder (0x80070490) all confirm absence
    cloud::unregister(&root).unwrap();
    let removed = cloud::shell_query_sync_root(&root).unwrap();
    assert!(!removed.registry_present);
    assert!(!removed.cf_owned);
    assert!(removed.cf_definitely_absent);
    assert!(!removed.by_id_found);
    assert!(!removed.by_folder_found);
    assert_eq!(removed.by_id_hr, 0x8007_0490);
    assert_eq!(removed.by_folder_hr, 0x8007_0490);
    cloud::ensure_plain_tree(&root).unwrap();
    temp.disable_cleanup(false);
}

#[ignore = "needs CLOUDSYNC_CFAPI_TEST=1, CLOUDSYNC_EXPLORER_TEST=1"]
#[test]
fn notification_stats_suppress_whole_dir_refresh_on_byte_progress_and_inplace_updates() {
    for name in ["CLOUDSYNC_CFAPI_TEST", "CLOUDSYNC_EXPLORER_TEST"] {
        assert_eq!(std::env::var(name).as_deref(), Ok("1"), "{name}");
    }
    let mut temp = cloud::sync_root_tempdir("shell-notify-counts-").unwrap();
    temp.disable_cleanup(true);
    let root = temp.path().join("workspace");
    fs::create_dir(&root).unwrap();
    let root = root.canonicalize().unwrap();
    let provider = cloud::Provider::start(
        &root,
        "http://127.0.0.1:9".into(),
        "shell-notify-counts-token".into(),
    )
    .unwrap();
    let target = root.join("progress.bin");
    fs::write(&target, vec![0xABu8; 4096]).unwrap();

    // Ensure clean status bit baseline
    cloud::shell_transfer_progress(&target, 4096, 4096, false).unwrap();
    let _ = cloud::shell_notification_stats(true).unwrap();

    // Transition 0 -> STS_TRANSFERRING (1 parent dir refresh expected)
    cloud::shell_transfer_progress(&target, 0, 1_048_576, true).unwrap();
    let (items_start, dirs_start) = cloud::shell_notification_stats(true).unwrap();
    assert!(items_start >= 1);
    assert_eq!(dirs_start, 1, "starting transfer bit transition should refresh parent dir once");

    // 5 byte-only progress ticks: 0 SHCNE_UPDATEDIR whole-directory refreshes!
    for done in [131_072u64, 262_144, 524_288, 786_432, 917_504] {
        cloud::shell_transfer_progress(&target, done, 1_048_576, true).unwrap();
    }
    let (items_mid, dirs_mid) = cloud::shell_notification_stats(true).unwrap();
    assert_eq!(items_mid, 5);
    assert_eq!(dirs_mid, 0, "byte-only progress ticks must not trigger whole-directory refresh");

    // Transition STS_TRANSFERRING -> 0 (1 parent dir refresh expected)
    cloud::shell_transfer_progress(&target, 1_048_576, 1_048_576, false).unwrap();
    let (items_end, dirs_end) = cloud::shell_notification_stats(true).unwrap();
    assert!(items_end >= 1);
    assert_eq!(dirs_end, 1);

    // A completed phase is remembered only for notification de-duplication;
    // it does not alter volatile property writes or inhibit the next transfer.
    cloud::shell_transfer_progress(&target, 1_048_576, 1_048_576, false).unwrap();
    assert_eq!(cloud::shell_notification_stats(true).unwrap().1, 0);
    cloud::shell_transfer_progress(&target, 0, 1_048_576, true).unwrap();
    assert_eq!(cloud::shell_notification_stats(true).unwrap().1, 1);
    cloud::shell_transfer_progress(&target, 131_072, 1_048_576, true).unwrap();
    assert_eq!(cloud::shell_notification_stats(true).unwrap().1, 0);
    // Replacing the synthetic file gives the same pathname a different native
    // file identity. The first non-zero sample must not inherit old activity.
    fs::remove_file(&target).unwrap();
    fs::write(&target, vec![0xCDu8; 4096]).unwrap();
    cloud::shell_transfer_progress(&target, 131_072, 1_048_576, true).unwrap();
    assert_eq!(cloud::shell_notification_stats(true).unwrap().1, 1);
    cloud::shell_transfer_progress(&target, 262_144, 1_048_576, true).unwrap();
    assert_eq!(cloud::shell_notification_stats(true).unwrap().1, 0);
    cloud::shell_transfer_progress(&target, 1_048_576, 1_048_576, false).unwrap();
    assert_eq!(cloud::shell_notification_stats(true).unwrap().1, 1);

    drop(provider);
    cloud::unregister(&root).unwrap();
    temp.disable_cleanup(false);
}

// Diagnose fixture admission before allocating any sync roots, starting the
// server or registering Cloud Files. This does not replace the actual native
// registration/resource gate; it only checks the explicitly supplied PE.
fn require_joint_desktop_fixture_resource(){
    use std::os::windows::{ffi::OsStrExt,fs::MetadataExt};
    #[link(name="kernel32")]
    unsafe extern "system"{
        fn LoadLibraryExW(path:*const u16,file:isize,flags:u32)->isize;
        fn FindResourceW(module:isize,name:*const u16,kind:*const u16)->isize;
        fn FreeLibrary(module:isize)->i32;
    }
    struct DataImage(isize);
    impl Drop for DataImage{fn drop(&mut self){unsafe{FreeLibrary(self.0);}}}
    let path=PathBuf::from(std::env::var_os("CLOUDSYNC_DESKTOP_ICON_EXE").expect("explicit actual Desktop resource required"));
    assert!(path.is_absolute()&&path.file_name().is_some_and(|name|name.to_string_lossy().eq_ignore_ascii_case("CloudSyncDesktop.exe")),
        "CLOUDSYNC_DESKTOP_ICON_EXE must be an absolute exact CloudSyncDesktop.exe basename (not a renamed icon copy)");
    let meta=fs::symlink_metadata(&path).expect("actual Desktop resource");
    let parent=path.parent().expect("Desktop resource parent");
    let parent_meta=fs::symlink_metadata(parent).expect("actual Desktop resource parent");
    assert!(meta.is_file()&&meta.file_attributes()&0x400==0&&parent_meta.is_dir()&&parent_meta.file_attributes()&0x400==0,
        "Desktop resource and direct parent must be ordinary no-reparse objects");
    assert_eq!(path.canonicalize().unwrap().parent(),Some(parent.canonicalize().unwrap().as_path()),"Desktop resource resolved parent differs");
    let wide:Vec<u16>=path.as_os_str().encode_wide().chain(Some(0)).collect();
    // Exactly LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE | LOAD_LIBRARY_AS_IMAGE_RESOURCE;
    // the Desktop process and executable initialization are never run.
    let image=unsafe{LoadLibraryExW(wide.as_ptr(),0,0x40|0x20)};
    assert_ne!(image,0,"Desktop PE cannot load as data-only image: {}",std::io::Error::last_os_error());
    let image=DataImage(image);
    for id in [202usize,231,232,233,241,242,243,244]{
        assert_ne!(unsafe{FindResourceW(image.0,id as *const u16,14usize as *const u16)},0,"Desktop RT_GROUP_ICON {id} missing");
    }
}

#[ignore = "needs CLOUDSYNC_CFAPI_TEST=1, CLOUDSYNC_EXPLORER_TEST=1, CLOUDSYNC_DESKTOP_ICON_EXE"]
#[test]
fn real_native_cloud_files_sync_drives_exclusion_conflict_error_folder_progress_and_joint_custom_properties() {
    for name in ["CLOUDSYNC_CFAPI_TEST", "CLOUDSYNC_EXPLORER_TEST"] {
        assert_eq!(std::env::var(name).as_deref(), Ok("1"), "{name}");
    }
    use cloudsync::{
        managed_local_profile::processor_policy_control::workspace_explorer_policy_binding,
        client::Client,
        processor_policy::{Compression, Effective, Kind, NameMode, Patch, Rule},
        server::Server,
    };
    use std::sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    };

    require_joint_desktop_fixture_resource();
    let mut temp = cloud::sync_root_tempdir("shell-real-cf-sync-").unwrap();
    temp.disable_cleanup(true);
    let server_root = temp.path().join("server");
    let server_state = temp.path().join("server-state");
    let peer_root = temp.path().join("peer");
    let peer_state = temp.path().join("peer-state");
    let client_root = temp.path().join("workspace");
    let client_state = temp.path().join("client-state");
    for d in [&server_root, &server_state, &peer_root, &peer_state, &client_root, &client_state] {
        fs::create_dir_all(d).unwrap();
    }
    let client_root = client_root.canonicalize().unwrap();
    struct RootCleanupGuard(PathBuf);
    impl Drop for RootCleanupGuard {
        fn drop(&mut self) {
            let _ = cloud::revert_tree(&self.0, false);
            let _ = cloud::unregister(&self.0);
        }
    }
    let _cleanup_client = RootCleanupGuard(client_root.clone());
    let token = "real-cf-sync-explorer-token-2026";

    // Seed remote multi-chunk download placeholder file (5.25 MiB -> >4 MiB CFAPI multi-slice + multi-chunk)
    fs::create_dir_all(server_root.join("downloads")).unwrap();
    let remote_payload: Vec<u8> = (0..(5 * 1024 * 1024 + 262_144)).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
    fs::write(server_root.join("downloads/remote-big.bin"), &remote_payload).unwrap();
    fs::write(server_root.join("conflict.txt"), b"base-version").unwrap();

    let chunk_delay_ms = Arc::new(AtomicU64::new(0));
    let reject_upload_403 = Arc::new(AtomicBool::new(false));

    let srv = Server::open(&server_root, &server_state, token.into()).unwrap();
    let srv_clone = srv.clone();
    let delay_state = chunk_delay_ms.clone();
    let reject_state = reject_upload_403.clone();
    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

    std::thread::spawn(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            addr_tx.send(endpoint).unwrap();
            let router = srv_clone.router().layer(axum::middleware::from_fn(move |req: axum::extract::Request, next: axum::middleware::Next| {
                let d = delay_state.clone();
                let r = reject_state.clone();
                async move {
                    let path = req.uri().path().to_string();
                    if r.load(Ordering::SeqCst) && path == "/v1/upload" {
                        return axum::http::Response::builder()
                            .status(axum::http::StatusCode::FORBIDDEN)
                            .body(axum::body::Body::from("forbidden by policy"))
                            .unwrap();
                    }
                    let ms = d.load(Ordering::SeqCst);
                    if ms > 0 && (path == "/v1/upload/chunk" || path == "/v1/chunk") {
                        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
                    }
                    next.run(req).await
                }
            }));
            axum::serve(cloudsync::listener::low_latency(listener), router)
                .with_graceful_shutdown(async { let _ = stop_rx.await; })
                .await
                .unwrap();
        });
    });
    let endpoint = addr_rx.recv().unwrap();

    // Configure verified processor policy for ID 1..6 joint publication
    let binding = workspace_explorer_policy_binding(&client_root,&client_state).unwrap();
    cloud::write_verified_explorer_processor_policy(
        &client_state,
        binding,
        1,
        Effective::default(),
        vec![
            Rule {
                kind: Kind::Directory,
                path: "vault".into(),
                patch: Patch {
                    content_crypt: Some(true),
                    name: Some(NameMode::Plain),
                    compress: Some(Compression::Zstd),
                    pack: Some(true),
                    self_preview: Some(true),
                },
            },
            Rule {
                kind: Kind::File,
                path: "compressed.bin".into(),
                patch: Patch {
                    content_crypt: Some(false),
                    name: None,
                    compress: Some(Compression::Zstd),
                    pack: Some(false),
                    self_preview: Some(true),
                },
            },
        ],
        1,
        true,
    )
    .unwrap();

    let has_desktop_icons = true; // mandatory exact resource preflight above
    let mut client = Client::open(&client_root, &client_state, endpoint.clone(), token.into(), true).unwrap();
    client.set_parallelism(1).unwrap();

    let reg_report = cloud::shell_query_sync_root(&client_root).unwrap();
    assert!(reg_report.by_id_found && reg_report.by_folder_found);
    if has_desktop_icons {
        assert_eq!(reg_report.by_id_property_ids, vec![1, 2, 3, 4, 5, 6]);
        assert_eq!(reg_report.by_folder_property_ids, vec![1, 2, 3, 4, 5, 6]);
    }

    // Initial sync pulls online-only placeholders
    client.sync_once(true).unwrap();
    assert!(cloud::is_placeholder(&client_root.join("downloads/remote-big.bin")));
    assert!(cloud::is_placeholder(&client_root.join("downloads")), "managed directory must be settled");
    assert_eq!(cloud::placeholder_on_disk_bytes(&client_root.join("downloads/remote-big.bin")).unwrap(), Some(0));

    // 1. Real multi-chunk hydration download + parent folder aggregated progress
    chunk_delay_ms.store(160, Ordering::SeqCst);
    let dl_file = client_root.join("downloads").join("remote-big.bin");
    let dl_dir = client_root.join("downloads");
    let dl_seen = Arc::new(Mutex::new((Vec::new(), Vec::new())));
    let dl_stop = Arc::new(AtomicBool::new(false));
    let obs_thread = {
        let f = dl_file.clone();
        let d = dl_dir.clone();
        let seen = dl_seen.clone();
        let stop = dl_stop.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                if let Ok(Some(dp)) = cloud::shell_read_transfer_progress(&d) {
                    if dp.0 > 0 && dp.0 < dp.1 {
                        seen.lock().unwrap().1.push(dp);
                    }
                }
                if let Ok(Some(flags)) = cloud::shell_read_sync_flags(&f) {
                    if flags & 0x04 != 0 {
                        seen.lock().unwrap().0.push(flags);
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
        })
    };
    let hydrated = fs::read(&dl_file).unwrap();
    dl_stop.store(true, Ordering::SeqCst);
    obs_thread.join().unwrap();
    assert_eq!(hydrated, remote_payload);
    let (dl_file_flags, dl_dir_samples) = dl_seen.lock().unwrap().clone();
    assert!(!dl_file_flags.is_empty(), "expected live STS_TRANSFERRING (0x04) on hydrating file");
    assert!(!dl_dir_samples.is_empty(), "expected live intermediate download byte progress on parent folder");
    assert!(
        dl_dir_samples.windows(2).all(|w| w[0].0 <= w[1].0 && w[0].1 == remote_payload.len() as u64),
        "folder download progress must advance monotonically against exact file size: {dl_dir_samples:?}"
    );
    // Explorer can clear the transfer flag asynchronously after the last read.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while cloud::shell_read_sync_flags(&dl_file).unwrap().unwrap_or(0) & 0x04 != 0
        && std::time::Instant::now() < deadline
    {
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert_eq!(cloud::shell_read_sync_flags(&dl_file).unwrap().unwrap_or(0) & 0x04, 0);
    assert_eq!(cloud::shell_read_transfer_progress(&dl_file).unwrap(), None);
    assert_eq!(cloud::shell_read_transfer_progress(&dl_dir).unwrap(), None);

    // 2. Real multi-file multi-chunk upload + directory aggregation + processor custom properties
    fs::create_dir_all(client_root.join("vault")).unwrap();
    let up_a: Vec<u8> = (0..(2 * 1024 * 1024 + 300_000)).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
    let up_b: Vec<u8> = (0..(1 * 1024 * 1024 + 500_000)).map(|i| ((i * 29 + 11) & 0xFF) as u8).collect();
    fs::write(client_root.join("vault/secret-a.bin"), &up_a).unwrap();
    fs::write(client_root.join("vault/secret-b.bin"), &up_b).unwrap();
    fs::write(client_root.join("compressed.bin"), b"zstd-preview-configured").unwrap();
    fs::write(client_root.join("plain.txt"), b"unconfigured-negative-control").unwrap();

    let up_file = client_root.join("vault/secret-a.bin");
    let up_dir = client_root.join("vault");
    let up_seen = Arc::new(Mutex::new((Vec::new(), Vec::new())));
    let up_stop = Arc::new(AtomicBool::new(false));
    let up_obs = {
        let f = up_file.clone();
        let d = up_dir.clone();
        let seen = up_seen.clone();
        let stop = up_stop.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                if let Ok(Some(fp)) = cloud::shell_read_transfer_progress(&f) {
                    if fp.0 < fp.1 {
                        seen.lock().unwrap().0.push(fp);
                    }
                }
                if let Ok(Some(dp)) = cloud::shell_read_transfer_progress(&d) {
                    if dp.0 > 0 && dp.0 < dp.1 {
                        seen.lock().unwrap().1.push(dp);
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        })
    };
    client.sync_once(true).unwrap();
    up_stop.store(true, Ordering::SeqCst);
    up_obs.join().unwrap();
    chunk_delay_ms.store(0, Ordering::SeqCst);

    let (up_file_samples, up_dir_samples) = up_seen.lock().unwrap().clone();
    assert!(!up_file_samples.is_empty(), "expected live intermediate upload progress on file");
    assert!(!up_dir_samples.is_empty(), "expected live aggregated upload progress on vault directory");
    assert!(
        up_dir_samples.iter().any(|&(_, tot)| tot as usize == up_a.len() + up_b.len()),
        "vault folder total must aggregate both uploading files: {up_dir_samples:?}"
    );
    assert_eq!(cloud::shell_read_transfer_progress(&up_file).unwrap(), None);
    assert_eq!(cloud::shell_read_transfer_progress(&up_dir).unwrap(), None);

    let sanitize_readback = |label: &str, p: &cloud::ShellItemProperties| -> serde_json::Value {
        let fqid = if p.custom_provider_fqid.is_empty() {
            String::new()
        } else {
            let parts: Vec<&str> = p.custom_provider_fqid.split('!').collect();
            if parts.len() == 3 {
                format!("{}!<SID>!{}", parts[0], parts[2])
            } else {
                "<malformed>".to_string()
            }
        };
        let states: Vec<serde_json::Value> = p
            .custom_states
            .iter()
            .map(|s| {
                let icon_tail = s
                    .icon_reference
                    .rsplit(['\\', '/'])
                    .next()
                    .unwrap_or(&s.icon_reference);
                serde_json::json!({
                    "id": s.id,
                    "value": s.value,
                    "icon_reference": icon_tail,
                })
            })
            .collect();
        let v = serde_json::json!({
            "item": label,
            "placeholder_status": p.placeholder_status,
            "provider_state": p.provider_state,
            "sync_transfer_status": p.sync_transfer_status,
            "custom_provider_fqid": fqid,
            "custom_states": states,
        });
        println!("A2_READBACK {}", serde_json::to_string(&v).unwrap());
        v
    };

    if has_desktop_icons {
        let vault_dir_props = cloud::shell_read_item_properties(&up_dir).unwrap();
        let vault_ids: Vec<i32> = vault_dir_props.custom_states.iter().map(|s| s.id).collect();
        assert_eq!(vault_ids, vec![3, 4, 5, 6], "directory must receive Crypt/Compress/Pack/Preview IDs");
        assert!(vault_dir_props.custom_provider_fqid.starts_with("CloudSync!S-1-5-"));
        let vault_icons: Vec<bool> = [",-241", ",-242", ",-243", ",-244"]
            .iter()
            .zip(vault_dir_props.custom_states.iter())
            .map(|(suf, st)| st.icon_reference.ends_with(suf))
            .collect();
        assert_eq!(vault_icons, vec![true, true, true, true]);
        sanitize_readback("vault/", &vault_dir_props);

        let vault_file_props = cloud::shell_read_item_properties(&up_file).unwrap();
        let file_ids: Vec<i32> = vault_file_props.custom_states.iter().map(|s| s.id).collect();
        assert_eq!(file_ids, vec![3, 4, 5, 6]);
        assert!(vault_file_props.custom_provider_fqid.starts_with("CloudSync!S-1-5-"));
        sanitize_readback("vault/secret-a.bin", &vault_file_props);

        let comp_props = cloud::shell_read_item_properties(&client_root.join("compressed.bin")).unwrap();
        let comp_ids: Vec<i32> = comp_props.custom_states.iter().map(|s| s.id).collect();
        assert_eq!(comp_ids, vec![4, 6]);
        sanitize_readback("compressed.bin", &comp_props);

        // Negative control: included plain.txt has no visible custom icons, but exact provider FQID persists.
        let plain_props = cloud::shell_read_item_properties(&client_root.join("plain.txt")).unwrap();
        let plain_ids: Vec<i32> = plain_props.custom_states.iter().map(|s| s.id).collect();
        assert!(plain_ids.is_empty());
        assert_eq!(plain_props.custom_provider_fqid,vault_dir_props.custom_provider_fqid);
        sanitize_readback("plain.txt", &plain_props);
    }

    // 3. Real exclusion & dynamic re-inclusion
    fs::write(client_root.join("excluded.txt"), b"local-excluded").unwrap();
    fs::write(client_state.join("exclusions.txt"), "excluded.txt\n").unwrap();
    client.sync_once(true).unwrap();
    assert_eq!(cloud::placeholder_is_excluded(&client_root.join("excluded.txt")).unwrap(), Some(true));
    assert_ne!(cloud::shell_read_sync_flags(&client_root.join("excluded.txt")).unwrap().unwrap_or(0) & 0x100, 0);
    if has_desktop_icons {
        let ex_props = cloud::shell_read_item_properties(&client_root.join("excluded.txt")).unwrap();
        assert!(ex_props.custom_states.iter().any(|s| s.id == 1 && s.icon_reference.ends_with(",-231")));
        sanitize_readback("excluded.txt (excluded)", &ex_props);
    }
    fs::write(client_state.join("exclusions.txt"), "").unwrap();
    client.sync_once(true).unwrap();
    assert_eq!(cloud::shell_read_sync_flags(&client_root.join("excluded.txt")).unwrap().unwrap_or(0) & 0x100, 0);
    if has_desktop_icons {
        let reincluded_props = cloud::shell_read_item_properties(&client_root.join("excluded.txt")).unwrap();
        sanitize_readback("excluded.txt (reincluded-reverted)", &reincluded_props);
        // CfRevertPlaceholder strips the excluded placeholder custom-state reparse data while JointQueue ClearHeld holds re-publication.
        assert!(reincluded_props.custom_states.is_empty());
    }

    // 4. Real concurrent conflict via second client (hydrate base locally first so CFAPI does not hydrate newer server bytes on write)
    assert_eq!(fs::read(client_root.join("conflict.txt")).unwrap(), b"base-version");
    let mut peer = Client::open(&peer_root, &peer_state, endpoint.clone(), token.into(), false).unwrap();
    peer.sync_once(true).unwrap();
    fs::write(peer_root.join("conflict.txt"), b"remote-peer-concurrent-edit").unwrap();
    peer.sync_once(true).unwrap();

    fs::write(client_root.join("conflict.txt"), b"local-client-concurrent-edit").unwrap();
    client.sync_once(true).unwrap();
    assert_ne!(cloud::shell_read_sync_flags(&client_root.join("conflict.txt")).unwrap().unwrap_or(0) & 0x80, 0);
    if has_desktop_icons {
        let cf_props = cloud::shell_read_item_properties(&client_root.join("conflict.txt")).unwrap();
        assert!(cf_props.custom_states.iter().any(|s| s.id == 2 && s.icon_reference.ends_with(",-233")));
        sanitize_readback("conflict.txt", &cf_props);
    }

    // Both edits must survive converting the dirty resident placeholder for history.
    assert_eq!(fs::read(client_root.join("conflict.txt")).unwrap(), b"remote-peer-concurrent-edit");
    let copies: Vec<_> = fs::read_dir(&server_root).unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.file_name().unwrap().to_string_lossy().starts_with("conflict.txt.conflict-"))
        .collect();
    assert_eq!(copies.len(), 1);
    assert_eq!(fs::read(&copies[0]).unwrap(), b"local-client-concurrent-edit");

    // 5. Real permanent sync error (HTTP 403 Forbidden)
    reject_upload_403.store(true, Ordering::SeqCst);
    fs::write(client_root.join("forbidden.txt"), b"rejected-by-server-403").unwrap();
    let err = client.sync_once(true).unwrap_err();
    assert!(err.to_string().contains("forbidden.txt"));
    assert_ne!(cloud::shell_read_sync_flags(&client_root.join("forbidden.txt")).unwrap().unwrap_or(0) & 0x10, 0);
    if has_desktop_icons {
        let err_props = cloud::shell_read_item_properties(&client_root.join("forbidden.txt")).unwrap();
        assert!(err_props.custom_states.iter().any(|s| s.id == 2 && s.icon_reference.ends_with(",-232")));
        sanitize_readback("forbidden.txt", &err_props);
    }
    reject_upload_403.store(false, Ordering::SeqCst);

    if has_desktop_icons {
        assert!(!cloud::shell_joint_schema_qualified(&peer_root).unwrap(), "non-CF ordinary peer workspace must never gain joint publication authority");
    }
    drop(peer);

    // Hydrate, disconnect, revert, unregister, verify clean removal
    cloud::hydrate_tree(&client_root).unwrap();
    drop(client);
    cloud::revert_tree(&client_root, false).unwrap();
    cloud::ensure_plain_tree(&client_root).unwrap();
    cloud::unregister(&client_root).unwrap();
    let final_q = cloud::shell_query_sync_root(&client_root).unwrap();
    assert!(!final_q.registry_present && !final_q.cf_owned && final_q.cf_definitely_absent);
    assert!(!final_q.by_id_found && !final_q.by_folder_found);

    // 6. Negative control: missing key (key_ready = false) with encryption policy -> zero custom states published
    if has_desktop_icons {
        let neg_root = temp.path().join("neg-workspace");
        let neg_state = temp.path().join("neg-state");
        fs::create_dir_all(&neg_root).unwrap();
        fs::create_dir_all(&neg_state).unwrap();
        let neg_root = neg_root.canonicalize().unwrap();
        let neg_binding = workspace_explorer_policy_binding(&neg_root,&neg_state).unwrap();
        cloud::write_verified_explorer_processor_policy(
            &neg_state,
            neg_binding,
            1,
            Effective {
                content_crypt: true,
                name: NameMode::Plain,
                compress: Compression::Zstd,
                pack: false,
                self_preview: true,
            },
            vec![],
            1,
            false, // key_ready = false!
        )
        .unwrap();
        let mut neg_client = Client::open(&neg_root, &neg_state, endpoint.clone(), token.into(), true).unwrap();
        fs::write(neg_root.join("no-key.bin"), b"missing-key-payload").unwrap();
        neg_client.sync_once(true).unwrap();
        let neg_props = cloud::shell_read_item_properties(&neg_root.join("no-key.bin")).unwrap();
        assert!(neg_props.custom_states.is_empty(), "missing key must fail closed with zero processor glyphs");
        cloud::hydrate_tree(&neg_root).unwrap();
        drop(neg_client);
        cloud::revert_tree(&neg_root, false).unwrap();
        cloud::unregister(&neg_root).unwrap();

        // 7. A2 Comprehensive Registration Identity, Generation & CFAPI FileIdentity Negative Controls:
        //    - Empty GUID (GUID_NULL) never grants publication authority
        //    - Wrong GUID rejected (both in CloudSync.Joint.v2 context and Registry ProviderId, plus split WinRT/CFAPI generation)
        //    - Different root / cross-root / unregistered root rejected
        //    - Same-directory re-registration invalidates old generation & old queue while admitting new generation
        //    - Replaced item rejected: replaced NTFS FileId, file<->dir swap, hardlink (nNumberOfLinks > 1),
        //      moved CF placeholder with mismatched CFAPI FileIdentity.path, foreign CF placeholder, and excluded CF placeholder spoof
        {
            use std::os::windows::ffi::OsStrExt;
            #[repr(C)]
            #[derive(Clone, Copy, PartialEq, Eq)]
            struct RawGuid {
                d1: u32,
                d2: u16,
                d3: u16,
                d4: [u8; 8],
            }
            #[repr(C)]
            #[derive(Clone, Copy)]
            struct RawJointIdentity {
                magic: [u8; 20],
                provider: RawGuid,
                generation: RawGuid,
                volume: u32,
                high: u32,
                low: u32,
            }
            const _: [(); 64] = [(); std::mem::size_of::<RawJointIdentity>()];

            unsafe extern "C" {
                fn cs_shell_joint_generation(root: *const u16, generation: *mut u8) -> i32;
                fn cs_shell_publish_joint_vector(
                    root: *const u16,
                    path: *const u16,
                    generation: *const u8,
                    root_volume: u64,
                    root_file: u64,
                    volume: u64,
                    file: u64,
                    is_directory: i32,
                    prop_ids: *const u8,
                    icon_ids: *const u16,
                    count: u32,
                ) -> i32;
                fn cs_shell_test_register_joint_fixture(
                    root: *const u16,
                    provider_guid: *const u8,
                    winrt_context: *const u8,
                    winrt_context_len: u32,
                    cf_identity: *const u8,
                    cf_identity_len: u32,
                    persist_registry_provider: i32,
                ) -> i32;
                fn cs_shell_test_unregister_joint_fixture(root: *const u16) -> i32;
                fn cs_create(dir: *const u16, name: *const u16, size: i64, id: *const u8, len: u32) -> i32;
                fn cs_cache_policy(path: *const u16, id: *const u8, len: u32, action: i32) -> i32;
            }

            let to_wide = |p: &std::path::Path| -> Vec<u16> {
                p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
            };
            let parse_phys = |p: &std::path::Path| -> (u64, u64) {
                let s = cloud::file_id(p).unwrap();
                let (v, f) = s.split_once(':').unwrap();
                (u64::from_str_radix(v, 16).unwrap(), u64::from_str_radix(f, 16).unwrap())
            };
            let guid_bytes = |g: &RawGuid| -> [u8; 16] {
                unsafe { std::ptr::read(g as *const RawGuid as *const [u8; 16]) }
            };
            let identity_bytes = |id: &RawJointIdentity| -> [u8; 64] {
                unsafe { std::ptr::read(id as *const RawJointIdentity as *const [u8; 64]) }
            };

            let own_guid = RawGuid {
                d1: 0x47fd9afa,
                d2: 0x242a,
                d3: 0x4437,
                d4: [0x91, 0xf3, 0x9a, 0x5b, 0x89, 0x56, 0x82, 0x1c],
            };
            let null_guid = RawGuid { d1: 0, d2: 0, d3: 0, d4: [0; 8] };
            let foreign_guid = RawGuid {
                d1: 0x11111111,
                d2: 0x2222,
                d3: 0x3333,
                d4: [0x44, 0x44, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55],
            };
            let sample_gen = RawGuid {
                d1: 0xa2a2a2a2,
                d2: 0x2026,
                d3: 0x4dec,
                d4: [0x81, 0x27, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06],
            };
            let alt_gen = RawGuid {
                d1: 0xb3b3b3b3,
                d2: 0x2026,
                d3: 0x4dec,
                d4: [0x91, 0x27, 0x09, 0x08, 0x07, 0x06, 0x05, 0x04],
            };
            let mut magic = [0u8; 20];
            magic[..18].copy_from_slice(b"CloudSync.Joint.v2");

            let raw_publish = |root: &std::path::Path,
                               target: &std::path::Path,
                               gen_bytes: &[u8; 16],
                               (rv, rf): (u64, u64),
                               (iv, fid): (u64, u64),
                               is_dir: bool,
                               props: &[(u8, u16)]|
             -> i32 {
                let rw = to_wide(root);
                let tw = to_wide(target);
                let pids: Vec<u8> = props.iter().map(|(p, _)| *p).collect();
                let iids: Vec<u16> = props.iter().map(|(_, i)| *i).collect();
                unsafe {
                    cs_shell_publish_joint_vector(
                        rw.as_ptr(),
                        tw.as_ptr(),
                        gen_bytes.as_ptr(),
                        rv,
                        rf,
                        iv,
                        fid,
                        i32::from(is_dir),
                        pids.as_ptr(),
                        iids.as_ptr(),
                        props.len() as u32,
                    )
                }
            };

            // (A) Empty GUID (GUID_NULL) & Wrong GUID real WinRT + CFAPI registration rejection matrix
            let guid_fixture_base = temp.path().join("guid-neg-matrix");
            fs::create_dir_all(&guid_fixture_base).unwrap();
            let assert_fixture_rejected = |case_name: &str,
                                           winrt_guid: RawGuid,
                                           ctx_bytes: &[u8],
                                           cf_bytes: &[u8],
                                           attempt_gen: [u8; 16],
                                           persist_reg_provider: bool| {
                let root = guid_fixture_base.join(case_name);
                fs::create_dir_all(root.join("vault")).unwrap();
                let root = root.canonicalize().unwrap();
                let file = root.join("vault").join("probe.bin");
                fs::write(&file, b"probe-payload").unwrap();
                let rw = to_wide(&root);
                let wg = guid_bytes(&winrt_guid);
                let reg_hr = unsafe {
                    cs_shell_test_register_joint_fixture(
                        rw.as_ptr(),
                        wg.as_ptr(),
                        ctx_bytes.as_ptr(),
                        ctx_bytes.len() as u32,
                        cf_bytes.as_ptr(),
                        cf_bytes.len() as u32,
                        i32::from(persist_reg_provider),
                    )
                };
                if persist_reg_provider && (reg_hr as u32) == 0x80070005 { let _ = unsafe { cs_shell_test_unregister_joint_fixture(rw.as_ptr()) }; println!("A2_NEGATIVE_PASS case={case_name} (HKLM direct write denied under non-elevated token)"); return; } assert_eq!(reg_hr, 0, "register fixture {case_name} failed: {reg_hr:#x}");
                let q = cloud::shell_query_sync_root(&root).unwrap();
                assert!(q.by_id_found && q.by_folder_found && q.by_id_property_ids == vec![1, 2, 3, 4, 5, 6]);

                let mut out_gen = [0u8; 16];
                let gen_hr = unsafe { cs_shell_joint_generation(rw.as_ptr(), out_gen.as_mut_ptr()) };
                // Windows can project the replacement CFAPI identity back
                // through both WinRT queries. Only the new generation may
                // qualify. The original publisher must still fail below.
                if case_name == "split-winrt-cfapi-generation" && gen_hr == 0 {
                    assert_eq!(out_gen, guid_bytes(&alt_gen));
                    assert_ne!(out_gen, attempt_gen);
                    assert!(cloud::shell_joint_schema_qualified(&root).unwrap());
                    println!("A2_REPROJECTED updated CFAPI generation visible through both WinRT queries");
                } else {
                    assert_eq!(gen_hr, 1, "{case_name}: cs_shell_joint_generation must return S_FALSE");
                    assert_eq!(out_gen, [0u8; 16]);
                    assert!(!cloud::shell_joint_schema_qualified(&root).unwrap(), "{case_name}: must not qualify");
                }

                let (rv, rf) = parse_phys(&root);
                let (dv, df) = parse_phys(&root.join("vault"));
                let (fv, ff) = parse_phys(&file);
                assert_eq!(raw_publish(&root, &root.join("vault"), &attempt_gen, (rv, rf), (dv, df), true, &[(1, 202), (3, 241)]), 1);
                assert_eq!(raw_publish(&root, &file, &attempt_gen, (rv, rf), (fv, ff), false, &[(1, 202), (3, 241)]), 1);
                assert!(cloud::shell_read_item_properties(&root.join("vault")).unwrap().custom_states.is_empty());
                assert!(cloud::shell_read_item_properties(&file).unwrap().custom_states.is_empty());

                let unreg_hr = unsafe { cs_shell_test_unregister_joint_fixture(rw.as_ptr()) };
                assert_eq!(unreg_hr, 0, "unregister fixture {case_name} failed: {unreg_hr:#x}");
                let after = cloud::shell_query_sync_root(&root).unwrap();
                assert!(!after.registry_present && after.cf_definitely_absent && !after.by_id_found && !after.by_folder_found);
                println!("A2_NEGATIVE_PASS case={case_name}");
            };

            let make_id_for = |case_name: &str, prov: RawGuid, g: RawGuid| -> [u8; 64] {
                let dir = guid_fixture_base.join(case_name);
                fs::create_dir_all(&dir).unwrap();
                let dir = dir.canonicalize().unwrap();
                let (vol, fid) = parse_phys(&dir);
                identity_bytes(&RawJointIdentity {
                    magic,
                    provider: prov,
                    generation: g,
                    volume: vol as u32,
                    high: (fid >> 32) as u32,
                    low: fid as u32,
                })
            };

            // 1. Bare GUID_NULL + legacy "CloudSync.Native\0" context despite full 1..6 joint schema definitions
            let legacy_ctx = b"CloudSync.Native\0";
            assert_fixture_rejected("empty-guid-legacy-ctx", null_guid, legacy_ctx, legacy_ctx, guid_bytes(&sample_gen), false);
            // 2. CloudSync.Joint.v2 with Identity.provider = GUID_NULL
            let id_null_prov = make_id_for("empty-guid-joint-provider", null_guid, sample_gen);
            assert_fixture_rejected("empty-guid-joint-provider", null_guid, &id_null_prov, &id_null_prov, guid_bytes(&sample_gen), false);
            // 3. CloudSync.Joint.v2 with Identity.generation = GUID_NULL
            let id_null_gen = make_id_for("empty-guid-joint-generation", own_guid, null_guid);
            assert_fixture_rejected("empty-guid-joint-generation", own_guid, &id_null_gen, &id_null_gen, [0u8; 16], false);
            // 4. Wrong GUID in CloudSync.Joint.v2 Identity.provider
            let id_wrong_prov = make_id_for("wrong-guid-context-provider", foreign_guid, sample_gen);
            assert_fixture_rejected("wrong-guid-context-provider", foreign_guid, &id_wrong_prov, &id_wrong_prov, guid_bytes(&sample_gen), false);
            // 5. Wrong GUID persisted in Registry SyncRootManager\<id>\ProviderId even when Context carries valid own_guid
            let id_valid_for_reg = make_id_for("wrong-guid-registry-provider", own_guid, sample_gen);
            assert_fixture_rejected("wrong-guid-registry-provider", foreign_guid, &id_valid_for_reg, &id_valid_for_reg, guid_bytes(&sample_gen), true);
            // 6. Split generation between WinRT Context and CFAPI SyncRootIdentity
            let id_winrt_split = make_id_for("split-winrt-cfapi-generation", own_guid, sample_gen);
            let id_cf_split = make_id_for("split-winrt-cfapi-generation", own_guid, alt_gen);
            assert_fixture_rejected("split-winrt-cfapi-generation", own_guid, &id_winrt_split, &id_cf_split, guid_bytes(&sample_gen), false);

            // (B) Different Root, Same-Directory Re-registration, Hardlink, Replaced Item & CFAPI FileIdentity Verification
            let root_a = temp.path().join("a2-root-a");
            let state_a = temp.path().join("a2-state-a");
            let root_b = temp.path().join("a2-root-b");
            let unreg_root = temp.path().join("a2-unregistered");
            fs::create_dir_all(root_a.join("vault")).unwrap();
            fs::create_dir_all(&state_a).unwrap();
            fs::create_dir_all(root_b.join("vault")).unwrap();
            fs::create_dir_all(&unreg_root).unwrap();
            let root_a = root_a.canonicalize().unwrap();
            let root_b = root_b.canonicalize().unwrap();
            let unreg_root = unreg_root.canonicalize().unwrap();
            fs::write(root_a.join("vault/doc.bin"), b"doc-a").unwrap();
            fs::write(root_b.join("vault/other.bin"), b"doc-b").unwrap();
            fs::write(unreg_root.join("plain.bin"), b"unreg").unwrap();

            cloud::write_verified_explorer_processor_policy(
                &state_a,
                workspace_explorer_policy_binding(&root_a,&state_a).unwrap(),
                1,
                Effective::default(),
                vec![Rule {
                    kind: Kind::Directory,
                    path: "vault".into(),
                    patch: Patch {
                        content_crypt: Some(true),
                        name: Some(NameMode::Plain),
                        compress: Some(Compression::Zstd),
                        pack: Some(true),
                        self_preview: Some(true),
                    },
                }],
                1,
                true,
            )
            .unwrap();

            let _cleanup_a = RootCleanupGuard(root_a.clone());
            let _cleanup_b = RootCleanupGuard(root_b.clone());
            let prov_a1 = cloud::Provider::start_with_options(&root_a, endpoint.clone(), token.into(), false, true).unwrap();
            let prov_b = cloud::Provider::start_with_options(&root_b, endpoint.clone(), token.into(), false, true).unwrap();
            let mut gen_a1 = [0u8; 16];
            let mut gen_b = [0u8; 16];
            assert_eq!(unsafe { cs_shell_joint_generation(to_wide(&root_a).as_ptr(), gen_a1.as_mut_ptr()) }, 0);
            assert_eq!(unsafe { cs_shell_joint_generation(to_wide(&root_b).as_ptr(), gen_b.as_mut_ptr()) }, 0);
            assert_ne!(gen_a1, [0u8; 16]);
            assert_ne!(gen_b, [0u8; 16]);
            assert_ne!(gen_a1, gen_b);

            let (rv_a, rf_a) = parse_phys(&root_a);
            let (rv_b, rf_b) = parse_phys(&root_b);
            let (iv_b, f_b) = parse_phys(&root_b.join("vault/other.bin"));
            let (rv_u, rf_u) = parse_phys(&unreg_root);
            let (iv_u, f_u) = parse_phys(&unreg_root.join("plain.bin"));

            // Different Root 1: root_a context/generation targeting file inside root_b
            assert_eq!(raw_publish(&root_a, &root_b.join("vault/other.bin"), &gen_a1, (rv_a, rf_a), (iv_b, f_b), false, &[(1, 202)]), 1);
            // Different Root 2: root_b path with root_a's generation or root_a's root FileId
            assert_eq!(raw_publish(&root_b, &root_b.join("vault/other.bin"), &gen_a1, (rv_b, rf_b), (iv_b, f_b), false, &[(1, 202)]), 1);
            assert_eq!(raw_publish(&root_b, &root_b.join("vault/other.bin"), &gen_b, (rv_a, rf_a), (iv_b, f_b), false, &[(1, 202)]), 1);
            assert!(cloud::shell_read_item_properties(&root_b.join("vault/other.bin")).unwrap().custom_states.is_empty());
            // Incomplete full-vector shapes are rejected before registration
            // lookup or any Shell mutation, even on this existing unregistered
            // negative fixture. The valid ID1-only shape below is unchanged.
            for invalid in [&[(3, 241)][..], &[(2, 232), (3, 241)][..], &[(1, 232)][..]] {
                assert_eq!(raw_publish(&unreg_root, &unreg_root.join("plain.bin"), &gen_a1,
                    (rv_u, rf_u), (iv_u, f_u), false, invalid) as u32, 0x80070057);
            }
            // Different Root 3: unregistered directory
            let rejected = raw_publish(&unreg_root, &unreg_root.join("plain.bin"), &gen_a1, (rv_u, rf_u), (iv_u, f_u), false, &[(1, 202)]);
            // WinRT can reject a missing registration before qualification.
            assert!(matches!(rejected as u32, 1 | 0x80070490), "unexpected result {rejected:#x}");
            assert!(cloud::shell_read_item_properties(&unreg_root.join("plain.bin")).unwrap().custom_states.is_empty());
            println!("A2_NEGATIVE_PASS case=different-root-and-unregistered");

            drop(prov_b);
            cloud::revert_tree(&root_b, false).unwrap();
            cloud::unregister(&root_b).unwrap();
            let qb = cloud::shell_query_sync_root(&root_b).unwrap();
            assert!(!qb.registry_present && qb.cf_definitely_absent && !qb.by_id_found && !qb.by_folder_found);

            // Replaced Item 1: NTFS FileId replaced at same pathname
            let rep_path = root_a.join("vault/replaced.bin");
            fs::write(&rep_path, b"v1").unwrap();
            let (rep_v, old_rep_fid) = parse_phys(&rep_path);
            let rep_tmp = root_a.join("vault/replaced.tmp");
            fs::write(&rep_tmp, b"v2").unwrap();
            fs::remove_file(&rep_path).unwrap();
            fs::rename(&rep_tmp, &rep_path).unwrap();
            let (_, new_rep_fid) = parse_phys(&rep_path);
            assert_ne!(old_rep_fid, new_rep_fid);
            assert_eq!(raw_publish(&root_a, &rep_path, &gen_a1, (rv_a, rf_a), (rep_v, old_rep_fid), false, &[(1, 202), (3, 241)]), 1);
            assert!(cloud::shell_read_item_properties(&rep_path).unwrap().custom_states.is_empty());

            // Replaced Item 2: File <-> Directory kind mismatch
            let (dv_a, df_a) = parse_phys(&root_a.join("vault"));
            assert_eq!(raw_publish(&root_a, &rep_path, &gen_a1, (rv_a, rf_a), (rep_v, new_rep_fid), true, &[(1, 202)]), 1);
            assert_eq!(raw_publish(&root_a, &root_a.join("vault"), &gen_a1, (rv_a, rf_a), (dv_a, df_a), false, &[(1, 202)]), 1);
            assert!(cloud::shell_read_item_properties(&rep_path).unwrap().custom_states.is_empty());

            // Replaced Item 3: Hardlinked file (nNumberOfLinks == 2) rejected to prevent cross-path property bleed
            let hl_alias = root_a.join("hardlink-alias.bin");
            fs::hard_link(&rep_path, &hl_alias).unwrap();
            assert_eq!(raw_publish(&root_a, &rep_path, &gen_a1, (rv_a, rf_a), (rep_v, new_rep_fid), false, &[(1, 202), (3, 241)]), 1);
            assert!(cloud::shell_read_item_properties(&rep_path).unwrap().custom_states.is_empty());
            fs::remove_file(&hl_alias).unwrap();

            // Replaced Item 4: Moved CF placeholder whose CFAPI FileIdentity.path ("cf_origin.bin") != "vault/cf_moved.bin"
            let valid_cf_json = br#"{"provider":"CloudSync.Native","path":"cf_origin.bin","entry":{"kind":"file","size":5,"hash":"af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262","modified":1700000000}}"#;
            let name_origin = to_wide(std::path::Path::new("cf_origin.bin"));
            assert_eq!(unsafe { cs_create(to_wide(&root_a).as_ptr(), name_origin.as_ptr(), 0, valid_cf_json.as_ptr(), valid_cf_json.len() as u32) }, 0);
            let moved_cf = root_a.join("vault/cf_moved.bin");
            fs::rename(root_a.join("cf_origin.bin"), &moved_cf).unwrap();
            let (m_v, m_fid) = parse_phys(&moved_cf);
            assert_eq!(raw_publish(&root_a, &moved_cf, &gen_a1, (rv_a, rf_a), (m_v, m_fid), false, &[(1, 202), (3, 241)]), 1);
            assert!(cloud::shell_read_item_properties(&moved_cf).unwrap().custom_states.is_empty());
            // Rename back to matching path "cf_origin.bin" -> now CFAPI FileIdentity.path matches and publication succeeds!
            let restored_cf = root_a.join("cf_origin.bin");
            fs::rename(&moved_cf, &restored_cf).unwrap();
            assert_eq!(raw_publish(&root_a, &restored_cf, &gen_a1, (rv_a, rf_a), (m_v, m_fid), false, &[(1, 202)]), 0);
            assert!(cloud::shell_read_item_properties(&restored_cf).unwrap().custom_states.is_empty());
            fs::remove_file(&restored_cf).unwrap();

            // Replaced Item 5: Foreign / non-Native CF placeholder rejected
            let foreign_cf_blob = b"ForeignProvider.SpoofedIdentity";
            let name_foreign = to_wide(std::path::Path::new("cf_foreign.bin"));
            assert_eq!(unsafe { cs_create(to_wide(&root_a.join("vault")).as_ptr(), name_foreign.as_ptr(), 0, foreign_cf_blob.as_ptr(), foreign_cf_blob.len() as u32) }, 0);
            let foreign_cf_path = root_a.join("vault/cf_foreign.bin");
            let (fg_v, fg_fid) = parse_phys(&foreign_cf_path);
            assert_eq!(raw_publish(&root_a, &foreign_cf_path, &gen_a1, (rv_a, rf_a), (fg_v, fg_fid), false, &[(1, 202)]), 1);
            assert!(cloud::shell_read_item_properties(&foreign_cf_path).unwrap().custom_states.is_empty());
            fs::remove_file(&foreign_cf_path).unwrap();

            // Replaced Item 6: Excluded CF placeholder ("CloudSync.Excluded") cannot be published with Included (-202)
            let excl_probe = root_a.join("excl_probe.bin");
            fs::write(&excl_probe, b"excl").unwrap();
            assert!(unsafe { cs_cache_policy(to_wide(&excl_probe).as_ptr(), std::ptr::null(), 0, 1) } >= 0);
            let (ex_v, ex_fid) = parse_phys(&excl_probe);
            assert_eq!(raw_publish(&root_a, &excl_probe, &gen_a1, (rv_a, rf_a), (ex_v, ex_fid), false, &[(1, 202)]), 1);
            assert!(cloud::shell_read_item_properties(&excl_probe).unwrap().custom_states.is_empty());
            assert_eq!(raw_publish(&root_a, &excl_probe, &gen_a1, (rv_a, rf_a), (ex_v, ex_fid), false, &[(1, 231)]), 0);
            assert_eq!(cloud::shell_read_item_properties(&excl_probe).unwrap().custom_states[0].id, 1); fs::remove_file(&excl_probe).unwrap();
            println!("A2_NEGATIVE_PASS case=replaced-item-hardlink-and-cfapi-file-identity");

            // Same-Directory Re-registration: publish under gen_a1, unregister & re-register same NTFS directory -> gen_a2 != gen_a1
            let mut pub_a1 = cloud::JointWorkspacePublisher::open_fresh_if_configured(&root_a, &state_a).unwrap().unwrap();
            assert!(pub_a1.publish_item(&root_a, &state_a, "ep1", "vault", "dir:v1", false, &cloud::JointBadgeEvidence::KnownAbsent).unwrap());
            assert!(pub_a1.publish_item(&root_a, &state_a, "ep1", "vault/doc.bin", "file:v1", false, &cloud::JointBadgeEvidence::KnownAbsent).unwrap());
            let prior_vault = cloud::shell_read_item_properties(&root_a.join("vault")).unwrap().custom_states;
            assert_eq!(prior_vault.iter().map(|s| s.id).collect::<Vec<_>>(), vec![3, 4, 5, 6]);

            drop(prov_a1);
            cloud::revert_tree(&root_a, false).unwrap();
            cloud::unregister(&root_a).unwrap();
            let prov_a2 = cloud::Provider::start_with_options(&root_a, endpoint.clone(), token.into(), false, true).unwrap();
            assert_eq!(parse_phys(&root_a), (rv_a, rf_a), "same directory physical NTFS FileId must be preserved across re-registration");
            let mut gen_a2 = [0u8; 16];
            assert_eq!(unsafe { cs_shell_joint_generation(to_wide(&root_a).as_ptr(), gen_a2.as_mut_ptr()) }, 0);
            assert_ne!(gen_a2, [0u8; 16]);
            assert_ne!(gen_a2, gen_a1, "re-registration must mint a distinct generation GUID");

            // Stale gen_a1 raw FFI, stale JointWorkspacePublisher, and old queue directory must all be rejected
            assert_eq!(raw_publish(&root_a, &root_a.join("vault"), &gen_a1, (rv_a, rf_a), (dv_a, df_a), true, &[(1, 231)]), 1);
            assert!(!pub_a1.publish_item(&root_a, &state_a, "ep1", "vault", "dir:v2", true, &cloud::JointBadgeEvidence::KnownAbsent).unwrap());
            drop(pub_a1);
            assert!(cloud::JointWorkspacePublisher::open_fresh_if_configured(&root_a, &state_a).is_err());
            assert_eq!(cloud::shell_read_item_properties(&root_a.join("vault")).unwrap().custom_states, prior_vault);

            // Fresh generation gen_a2 succeeds immediately
            assert_eq!(raw_publish(&root_a, &root_a.join("vault"), &gen_a2, (rv_a, rf_a), (dv_a, df_a), true, &[(1, 231), (3, 241), (4, 242), (5, 243), (6, 244)]), 0);
            let updated_vault = cloud::shell_read_item_properties(&root_a.join("vault")).unwrap().custom_states;
            assert!(updated_vault[0].icon_reference.ends_with(",-231"));
            println!("A2_NEGATIVE_PASS case=same-directory-reregistration-generation-fencing");

            drop(prov_a2);
            cloud::revert_tree(&root_a, false).unwrap();
            cloud::ensure_plain_tree(&root_a).unwrap();
            cloud::unregister(&root_a).unwrap();
            let qa = cloud::shell_query_sync_root(&root_a).unwrap();
            assert!(!qa.registry_present && qa.cf_definitely_absent && !qa.by_id_found && !qa.by_folder_found);
        }
    }

    let _ = stop_tx.send(());
    temp.disable_cleanup(false);
}

// Actual WinRT ById and ByFolder registration through the product-native hook.
// Both child processes are this exact fixture executable, copied only into a
// private synthetic test directory with real old/new Desktop sibling assets.
// Changing the companion module must affect a new root, not migrate a valid
// existing root or write ordinary sync-root desktop.ini/hidden attributes.
#[ignore = "needs CLOUDSYNC_CFAPI_TEST=1, CLOUDSYNC_EXPLORER_TEST=1, CLOUDSYNC_SYNC_ROOT_ICON_TEST=1"]
#[test]
fn explorer_sync_root_blue_resource_is_owned_registration_only() {
    for name in ["CLOUDSYNC_CFAPI_TEST", "CLOUDSYNC_EXPLORER_TEST", "CLOUDSYNC_SYNC_ROOT_ICON_TEST"] {
        assert_eq!(std::env::var(name).as_deref(), Ok("1"), "{name}");
    }
    use std::{path::Path,os::windows::{ffi::OsStrExt,fs::MetadataExt},process::Command};
    // Raw additive diagnostic member keeps the public exhaustively constructed
    // Rust SyncRootQueryReport type unchanged.
    unsafe extern "C" {
        fn cs_shell_query_sync_root(root:*const u16,out:*mut u8,cap:u32,written:*mut u32)->i32;
    }
    fn query(root:&Path)->serde_json::Value{
        let wide:Vec<u16>=root.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut buf=vec![0u8;65536];let mut written=0;
        let hr=unsafe{cs_shell_query_sync_root(wide.as_ptr(),buf.as_mut_ptr(),buf.len() as u32,&mut written)};
        assert_eq!(hr,0,"native dual registration query HRESULT={hr:#x}");
        assert!(written as usize<=buf.len());buf.truncate(written as usize);
        serde_json::from_slice(&buf).unwrap()
    }
    fn ordinary(root:&Path){
        let attrs=fs::symlink_metadata(root).unwrap().file_attributes();
        assert_eq!(attrs&6,0,"ordinary sync root must not be hidden/system");
        assert_eq!(fs::symlink_metadata(root.join("desktop.ini")).unwrap_err().kind(),std::io::ErrorKind::NotFound);
    }
    fn verify_extracted_icon(module:&Path,id:&str){
        #[link(name="shell32")]
        unsafe extern "system" {fn ExtractIconExW(file:*const u16,index:i32,large:*mut isize,small:*mut isize,count:u32)->u32;}
        #[link(name="user32")]
        unsafe extern "system" {fn DestroyIcon(icon:isize)->i32;}
        let wide:Vec<u16>=module.as_os_str().encode_wide().chain(Some(0)).collect();
        let (mut large,mut small)=(0,0);
        let count=unsafe{ExtractIconExW(wide.as_ptr(),id.parse().unwrap(),&mut large,&mut small,1)};
        let valid=count!=0&&count!=u32::MAX&&large!=0&&small!=0;
        unsafe{if large!=0{DestroyIcon(large);}if small!=0{DestroyIcon(small);}}
        assert!(valid,"the registered icon must really decode in both Shell sizes");
    }
    fn expect(root:&Path,module:&Path,id:&str)->serde_json::Value{
        let q=query(root);
        for field in ["registry_present","cf_owned","by_id_found","by_folder_found","icon_resource_valid"]{assert_eq!(q[field],true,"missing owned registration {field}");}
        assert_eq!(q["by_id_id"],q["expected_id"]);assert_eq!(q["by_folder_id"],q["expected_id"]);
        assert_eq!(q["by_id_property_ids"],q["by_folder_property_ids"]);
        assert_eq!(PathBuf::from(q["by_id_path"].as_str().unwrap()).canonicalize().unwrap(),root.canonicalize().unwrap());
        assert_eq!(PathBuf::from(q["by_folder_path"].as_str().unwrap()).canonicalize().unwrap(),root.canonicalize().unwrap());
        for field in ["by_id_icon_resource","by_folder_icon_resource"]{
            let (actual,resource)=q[field].as_str().unwrap().rsplit_once(',').unwrap();
            assert_eq!(PathBuf::from(actual).canonicalize().unwrap(),module.canonicalize().unwrap(),"{field}");
            assert_eq!(resource,id,"{field}");
        }
        verify_extracted_icon(module,id);ordinary(root);q
    }
    let executable=std::env::current_exe().unwrap().canonicalize().unwrap();
    if let Ok(mode)=std::env::var("CLOUDSYNC_ROOT_ICON_CHILD"){
        let bin=executable.parent().unwrap();let base=bin.parent().unwrap();
        let token=std::env::var("CLOUDSYNC_ROOT_ICON_CHILD_TOKEN").expect("parent fixture token");
        assert!(base.file_name().unwrap().to_string_lossy().starts_with("shell-root-icon-"));
        assert_eq!(fs::read_to_string(base.join("parent-fixture-token")).unwrap(),token);
        let old=base.join("legacy-root");let new=base.join("fresh-root");
        let legacy_module=base.join("old-bin").join("CloudSyncDesktop.exe");
        let fresh_module=base.join("new-bin").join("CloudSyncDesktop.exe");
        let start=|root:&Path|cloud::Provider::start(root,"http://127.0.0.1:9".into(),"shell-root-icon-test-token".into()).unwrap();
        if mode=="legacy"{
            assert_eq!(bin.file_name().unwrap(),"old-bin");ordinary(&old);
            let mut provider=start(&old);expect(&old,&legacy_module,"0");
            provider.disconnect().unwrap();drop(provider);expect(&old,&legacy_module,"0");
            eprintln!("actual legacy ById/ByFolder icon remains old module,0");
        }else if mode=="fresh"{
            assert_eq!(bin.file_name().unwrap(),"new-bin");ordinary(&new);
            let before=expect(&old,&legacy_module,"0");
            let mut old_provider=start(&old);
            let after=expect(&old,&legacy_module,"0");
            for f in ["expected_id","by_id_version","by_id_property_ids","by_folder_property_ids"]{assert_eq!(before[f],after[f],"legacy registration changed {f}");}
            old_provider.disconnect().unwrap();drop(old_provider);expect(&old,&legacy_module,"0");
            let mut new_provider=start(&new);expect(&new,&fresh_module,"-248");
            new_provider.disconnect().unwrap();drop(new_provider);expect(&new,&fresh_module,"-248");
            eprintln!("actual new ById/ByFolder resource -248; legacy not migrated; ordinary roots H/S clear and desktop.ini absent");
        }else{panic!("unexpected fixture phase");}
        return;
    }
    let old_module=PathBuf::from(std::env::var_os("CLOUDSYNC_ROOT_ICON_LEGACY_EXE").expect("actual older Desktop PE required")).canonicalize().unwrap();
    let fresh_module=PathBuf::from(std::env::var_os("CLOUDSYNC_DESKTOP_ICON_EXE").expect("actual new Desktop PE required")).canonicalize().unwrap();
    assert!(old_module.is_file()&&fresh_module.is_file()&&old_module!=fresh_module);
    let mut temp=cloud::sync_root_tempdir("shell-root-icon-").unwrap();temp.disable_cleanup(true);
    let base=temp.path().canonicalize().unwrap();
    let old=base.join("legacy-root");let new=base.join("fresh-root");
    fs::create_dir(&old).unwrap();fs::create_dir(&new).unwrap();
    // Even on a child assertion failure, only these two fixture roots may be
    // unregistered; retain the test directory if cleanup is not proven.
    struct Cleanup {roots:[PathBuf;2]}
    impl Drop for Cleanup {fn drop(&mut self){for root in &self.roots{if cloud::owned_root(root).unwrap_or(false){let _=cloud::unregister(root);}}}}
    let _cleanup=Cleanup{roots:[old.clone(),new.clone()]};
    let token=uuid::Uuid::new_v4().to_string();fs::write(base.join("parent-fixture-token"),&token).unwrap();
    for (bin,phase,module) in [("old-bin","legacy",old_module),("new-bin","fresh",fresh_module)]{
        let bin=base.join(bin);fs::create_dir(&bin).unwrap();
        let child=bin.join("shell-icon-probe.exe");
        // Test executables/modules only, never any synchronized data.
        fs::copy(&executable,&child).unwrap();fs::copy(&module,bin.join("CloudSyncDesktop.exe")).unwrap();
        let status=Command::new(&child).args(["explorer_sync_root_blue_resource_is_owned_registration_only","--exact","--include-ignored","--nocapture","--test-threads=1"])
            .env("CLOUDSYNC_ROOT_ICON_CHILD",phase).env("CLOUDSYNC_ROOT_ICON_CHILD_TOKEN",&token).status().unwrap();
        assert!(status.success(),"actual {phase} child exited {status}");
    }
    for root in [&old,&new]{
        cloud::unregister(root).unwrap();
        let q=query(root);assert_eq!(q["registry_present"],false);assert_eq!(q["cf_definitely_absent"],true);
        assert_eq!(q["by_id_found"],false);assert_eq!(q["by_folder_found"],false);
        cloud::ensure_plain_tree(root).unwrap();ordinary(root);
    }
    temp.disable_cleanup(false);
}
