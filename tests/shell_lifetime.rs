#![cfg(windows)]
use cloudsync::cloud;
mod explorer_a3_observer;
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

#[test]
fn sync_root_dual_query_by_id_and_folder_persists_across_disconnect_and_clears_on_unregister() {
    if std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref() != Ok("1")
        || std::env::var("CLOUDSYNC_EXPLORER_TEST").as_deref() != Ok("1")
    {
        return;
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

#[test]
fn notification_stats_suppress_whole_dir_refresh_on_byte_progress_and_inplace_updates() {
    if std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref() != Ok("1")
        || std::env::var("CLOUDSYNC_EXPLORER_TEST").as_deref() != Ok("1")
    {
        return;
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

    drop(provider);
    cloud::unregister(&root).unwrap();
    temp.disable_cleanup(false);
}

#[test]
fn real_native_cloud_files_sync_drives_exclusion_conflict_error_folder_progress_and_joint_custom_properties() {
    if std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref() != Ok("1")
        || std::env::var("CLOUDSYNC_EXPLORER_TEST").as_deref() != Ok("1")
    {
        return;
    }
    use cloudsync::{
        allow_roots::Binding,
        client::Client,
        processor_policy::{Compression, Effective, Kind, NameMode, Patch, Rule},
        server::Server,
    };
    use std::sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    };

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
    let a3=explorer_a3_observer::Observer::from_env(&client_root).unwrap();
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
    if a3.is_some(){fs::write(server_root.join("status-online.bin"),b"actual remote online witness").unwrap();}

    let chunk_delay_ms = Arc::new(AtomicU64::new(0));
    let reject_upload_403 = Arc::new(AtomicBool::new(false));
    let visual_hold=Arc::new(AtomicBool::new(false));

    let srv = Server::open(&server_root, &server_state, token.into()).unwrap();
    let srv_clone = srv.clone();
    let delay_state = chunk_delay_ms.clone();
    let reject_state = reject_upload_403.clone();
    let hold_state=visual_hold.clone();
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
                let hold=hold_state.clone();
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
                    // A3 freezes a real subsequent upload response only while
                    // actual intermediate progress is being captured. No fake
                    // Shell status, and never a permanent server stall.
                    if path=="/v1/upload/chunk"{
                        let deadline=std::time::Instant::now()+std::time::Duration::from_secs(40);
                        while hold.load(Ordering::SeqCst)&&std::time::Instant::now()<deadline{tokio::time::sleep(std::time::Duration::from_millis(25)).await;}
                    }
                    next.run(req).await
                }
            }));
            axum::serve(listener, router)
                .with_graceful_shutdown(async { let _ = stop_rx.await; })
                .await
                .unwrap();
        });
    });
    let endpoint = addr_rx.recv().unwrap();

    // Configure verified processor policy for ID 1..6 joint publication
    let binding = Binding::new("native", "explorer-acceptance", "workspace").unwrap();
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

    let has_desktop_icons = std::env::var_os("CLOUDSYNC_DESKTOP_ICON_EXE")
        .is_some_and(|p| PathBuf::from(p).is_file());
    if a3.is_some(){assert!(has_desktop_icons,"A3 requires actual same-package desktop icon resources");}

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
    let up_a: Vec<u8> = if a3.is_some(){
        // Multiple distinct actual chunks; no repeated-pattern dedup shortcut.
        let mut x=0x1234_5678u32;(0..(9*1024*1024+123)).map(|_|{x^=x<<13;x^=x>>17;x^=x<<5;x as u8}).collect()
    }else{(0..(2 * 1024 * 1024 + 300_000)).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect()};
    if a3.is_some(){chunk_delay_ms.store(250,Ordering::SeqCst);}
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
        let visual=a3.clone();let hold=visual_hold.clone();
        std::thread::spawn(move || {
            let mut captured=false;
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
                if !captured&&visual.is_some(){
                    let active=|p:&std::path::Path|cloud::shell_read_transfer_progress(p).ok().flatten().is_some_and(|(done,total)|done>0&&done<total);
                    if active(&f)&&active(&d){
                        hold.store(true,Ordering::SeqCst);
                        let result=visual.as_ref().unwrap().capture("active-upload",&["vault","vault/secret-a.bin"],true);
                        hold.store(false,Ordering::SeqCst);result.unwrap();captured=true;
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            if visual.is_some(){assert!(captured,"actual A3 intermediate upload was not captured");}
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

    if has_desktop_icons {
        let vault_dir_props = cloud::shell_read_item_properties(&up_dir).unwrap();
        let vault_ids: Vec<i32> = vault_dir_props.custom_states.iter().map(|s| s.id).collect();
        assert_eq!(vault_ids, vec![1, 3, 4, 5, 6], "directory must receive Crypt/Compress/Pack/Preview IDs");

        let vault_file_props = cloud::shell_read_item_properties(&up_file).unwrap();
        let file_ids: Vec<i32> = vault_file_props.custom_states.iter().map(|s| s.id).collect();
        assert_eq!(file_ids, vec![1, 3, 4, 5, 6]);

        let comp_props = cloud::shell_read_item_properties(&client_root.join("compressed.bin")).unwrap();
        let comp_ids: Vec<i32> = comp_props.custom_states.iter().map(|s| s.id).collect();
        assert_eq!(comp_ids, vec![1, 4, 6]);

        // Negative control: plain.txt has only ID 1 (202), zero 3..6 processor icons
        let plain_props = cloud::shell_read_item_properties(&client_root.join("plain.txt")).unwrap();
        let plain_ids: Vec<i32> = plain_props.custom_states.iter().map(|s| s.id).collect();
        assert_eq!(plain_ids, vec![1]);
        assert!(plain_props.custom_states[0].icon_reference.ends_with(",-202"));
    }

    if let Some(a)=&a3{a.capture("glyphs",&["vault","vault/secret-a.bin","compressed.bin","plain.txt","status-online.bin"],false).unwrap();}
    // 3. Real exclusion & dynamic re-inclusion
    fs::write(client_root.join("excluded.txt"), b"local-excluded").unwrap();
    fs::write(client_state.join("exclusions.txt"), "excluded.txt\n").unwrap();
    client.sync_once(true).unwrap();
    assert_eq!(cloud::placeholder_is_excluded(&client_root.join("excluded.txt")).unwrap(), Some(true));
    assert_ne!(cloud::shell_read_sync_flags(&client_root.join("excluded.txt")).unwrap().unwrap_or(0) & 0x100, 0);
    if has_desktop_icons {
        let ex_props = cloud::shell_read_item_properties(&client_root.join("excluded.txt")).unwrap();
        assert!(ex_props.custom_states.iter().any(|s| s.id == 1 && s.icon_reference.ends_with(",-231")));
    }
    if let Some(a)=&a3{a.capture("excluded",&["excluded.txt"],false).unwrap();}
    fs::write(client_state.join("exclusions.txt"), "").unwrap();
    client.sync_once(true).unwrap();
    assert_eq!(cloud::shell_read_sync_flags(&client_root.join("excluded.txt")).unwrap().unwrap_or(0) & 0x100, 0);
    if has_desktop_icons {
        let included_props=cloud::shell_read_item_properties(&client_root.join("excluded.txt")).unwrap();
        assert!(included_props.custom_states.iter().any(|s|s.id==1&&s.icon_reference.ends_with(",-202")),
            "actual custom exclusion glyph must clear on real rule removal; native stock flag alone is insufficient");
        assert!(!included_props.custom_states.iter().any(|s|s.id==1&&s.icon_reference.ends_with(",-231")));
    }

    if let Some(a)=&a3{a.capture("reincluded",&["excluded.txt"],false).unwrap();}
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
    }

    // Both edits must survive converting the dirty resident placeholder for history.
    assert_eq!(fs::read(client_root.join("conflict.txt")).unwrap(), b"remote-peer-concurrent-edit");
    let copies: Vec<_> = fs::read_dir(&server_root).unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.file_name().unwrap().to_string_lossy().starts_with("conflict.txt.conflict-"))
        .collect();
    assert_eq!(copies.len(), 1);
    assert_eq!(fs::read(&copies[0]).unwrap(), b"local-client-concurrent-edit");

    if let Some(a)=&a3{a.capture("conflict",&["conflict.txt"],false).unwrap();}
    // 5. Real permanent sync error (HTTP 403 Forbidden)
    reject_upload_403.store(true, Ordering::SeqCst);
    fs::write(client_root.join("forbidden.txt"), b"rejected-by-server-403").unwrap();
    let err = client.sync_once(true).unwrap_err();
    assert!(err.to_string().contains("forbidden.txt"));
    assert_ne!(cloud::shell_read_sync_flags(&client_root.join("forbidden.txt")).unwrap().unwrap_or(0) & 0x10, 0);
    if has_desktop_icons {
        let err_props = cloud::shell_read_item_properties(&client_root.join("forbidden.txt")).unwrap();
        assert!(err_props.custom_states.iter().any(|s| s.id == 2 && s.icon_reference.ends_with(",-232")));
    }
    if let Some(a)=&a3{a.capture("permanent-error",&["forbidden.txt"],false).unwrap();}
    reject_upload_403.store(false, Ordering::SeqCst);
    if let Some(a)=&a3{
        // Real successful retry, independently record whether the old custom
        // diagnostic remains. No synthesized KnownAbsent or property write.
        client.sync_once(true).unwrap();
        assert_eq!(fs::read(server_root.join("forbidden.txt")).unwrap(),b"rejected-by-server-403");
        let recovered=cloud::shell_read_item_properties(&client_root.join("forbidden.txt")).unwrap();
        assert!(!recovered.custom_states.iter().any(|s|s.id==2),"exact committed retry must remove red ID2");
        assert!(cloud::shell_read_sync_flags(&client_root.join("forbidden.txt")).unwrap().is_some_and(|f|f&0x10==0),"exact committed retry must remove stock permanent-error bit");
        a.capture("error-recovered",&["forbidden.txt"],false).unwrap();
    }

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
        let neg_binding = Binding::new("native", "explorer-neg", "neg-workspace").unwrap();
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
    }

    let _ = stop_tx.send(());
    temp.disable_cleanup(false);
}

/// Separate targeted acceptance; never repeats the already accepted A1 or
/// active four-view test just to exercise a directory's real scope transition.
#[test]
fn native_indexed_directory_reinclude_clears_actual_scope_without_file_placeholder() {
    if std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref()!=Ok("1")||
       std::env::var("CLOUDSYNC_EXPLORER_TEST").as_deref()!=Ok("1")||
       std::env::var("CLOUDSYNC_DIRECTORY_REINCLUDE_TEST").as_deref()!=Ok("1"){return}
    assert!(std::env::var_os("CLOUDSYNC_DESKTOP_ICON_EXE").is_some_and(|p|PathBuf::from(p).is_file()),"same-source real desktop icon resources required");
    use cloudsync::{allow_roots::Binding,client::Client,processor_policy::{Compression,Effective,Kind,NameMode,Patch,Rule},server::Server};
    let mut temp=cloud::sync_root_tempdir("shell-real-directory-reinclude-").unwrap();
    temp.disable_cleanup(true);
    let sr=temp.path().join("server");let ss=temp.path().join("server-state");let cr=temp.path().join("workspace");let cs=temp.path().join("client-state");
    for p in [&sr,&ss,&cr,&cs]{fs::create_dir_all(p).unwrap();}
    fs::create_dir_all(sr.join("vault")).unwrap();fs::write(sr.join("vault/seed.bin"),b"real directory scope fixture").unwrap();
    let root=cr.canonicalize().unwrap();
    struct Cleanup(Option<PathBuf>);
    impl Drop for Cleanup{fn drop(&mut self){if let Some(p)=&self.0{let _=cloud::revert_tree(p,false);let _=cloud::unregister(p);}}}
    let mut cleanup=Cleanup(Some(root.clone()));
    let token="actual-directory-reinclude-synthetic";
    let server=Server::open(&sr,&ss,token.into()).unwrap();
    let (addr_tx,addr_rx)=std::sync::mpsc::channel();let (stop_tx,stop_rx)=tokio::sync::oneshot::channel::<()>();
    let server_process=std::thread::spawn(move||tokio::runtime::Runtime::new().unwrap().block_on(async move{
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        addr_tx.send(format!("http://{}",listener.local_addr().unwrap())).unwrap();
        axum::serve(listener,server.router()).with_graceful_shutdown(async{let _=stop_rx.await;}).await.unwrap();
    }));
    let endpoint=addr_rx.recv().unwrap();
    cloud::write_verified_explorer_processor_policy(&cs,Binding::new("native","directory-reinclude","workspace").unwrap(),1,Effective::default(),
        vec![Rule{kind:Kind::Directory,path:"vault".into(),patch:Patch{content_crypt:Some(true),name:Some(NameMode::Plain),compress:Some(Compression::Zstd),pack:Some(true),self_preview:Some(true)}}],1,true).unwrap();
    let mut client=Client::open(&root,&cs,endpoint,token.into(),true).unwrap();
    client.sync_once(true).unwrap();
    let vault=root.join("vault");let physical=cloud::file_id(&vault).unwrap();
    assert!(vault.is_dir()&&!cloud::is_placeholder(&vault),"Native directory must be ordinary");
    let initial=cloud::shell_read_item_properties(&vault).unwrap().custom_states;
    assert_eq!(initial.iter().map(|v|v.id).collect::<Vec<_>>(),vec![1,3,4,5,6]);
    assert!(initial[0].icon_reference.ends_with(",-202"));
    fs::write(cs.join("exclusions.txt"),"vault
").unwrap();client.sync_once(true).unwrap();
    assert_eq!(cloud::file_id(&vault).unwrap(),physical);
    let excluded=cloud::shell_read_item_properties(&vault).unwrap().custom_states;
    assert_eq!(excluded.iter().map(|v|v.id).collect::<Vec<_>>(),vec![1,3,4,5,6]);
    assert!(excluded[0].icon_reference.ends_with(",-231"));
    assert_eq!(&excluded[1..],&initial[1..]);
    fs::write(cs.join("exclusions.txt"),"").unwrap();client.sync_once(true).unwrap();
    assert_eq!(cloud::file_id(&vault).unwrap(),physical);
    assert!(!cloud::is_placeholder(&vault),"never invent file identity for directory");
    let included=cloud::shell_read_item_properties(&vault).unwrap().custom_states;
    assert_eq!(included,initial,"the actual directory returns to included without other glyph changes");
    assert_eq!(fs::read(sr.join("vault/seed.bin")).unwrap(),b"real directory scope fixture");
    println!("actual_directory_reinclude_display prior=231 current=202 same_physical=true other_glyphs_unchanged=true");
    cloud::hydrate_tree(&root).unwrap();drop(client);cloud::revert_tree(&root,false).unwrap();cloud::ensure_plain_tree(&root).unwrap();cloud::unregister(&root).unwrap();
    let final_q=cloud::shell_query_sync_root(&root).unwrap();assert!(!final_q.registry_present&&!final_q.cf_owned&&final_q.cf_definitely_absent&&!final_q.by_id_found&&!final_q.by_folder_found);
    cleanup.0=None;let _=stop_tx.send(());server_process.join().unwrap();temp.disable_cleanup(false);
}
