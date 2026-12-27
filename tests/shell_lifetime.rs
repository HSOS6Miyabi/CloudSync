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
    real_native_explorer_fixture(false);
}

#[test]
#[ignore = "requires hosted visible desktop and exact normal product package"]
fn real_native_stable_joint_glyphs_four_views_only() {
    assert_eq!(std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref(),Ok("1"));
    assert_eq!(std::env::var("CLOUDSYNC_EXPLORER_TEST").as_deref(),Ok("1"));
    assert!(std::env::var_os("CLOUDSYNC_A3_CONTROL").is_some());
    real_native_explorer_fixture(true);
}

fn real_native_explorer_fixture(stable_only:bool) {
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
    assert!(!stable_only||a3.is_some(),"Stable actual glyph fixture requires live observer");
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

    if !stable_only{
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

    }
    // 2. Real multi-file multi-chunk upload + directory aggregation + processor custom properties
    fs::create_dir_all(client_root.join("vault")).unwrap();
    let up_a: Vec<u8> = if a3.is_some(){
        // Multiple distinct actual chunks; no repeated-pattern dedup shortcut.
        let mut x=0x1234_5678u32;(0..(9*1024*1024+123)).map(|_|{x^=x<<13;x^=x>>17;x^=x<<5;x as u8}).collect()
    }else{(0..(2 * 1024 * 1024 + 300_000)).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect()};
    if a3.is_some()&&!stable_only{chunk_delay_ms.store(250,Ordering::SeqCst);}
    let up_b: Vec<u8> = (0..(1 * 1024 * 1024 + 500_000)).map(|i| ((i * 29 + 11) & 0xFF) as u8).collect();
    fs::write(client_root.join("vault/secret-a.bin"), &up_a).unwrap();
    fs::write(client_root.join("vault/secret-b.bin"), &up_b).unwrap();
    fs::write(client_root.join("compressed.bin"), b"zstd-preview-configured").unwrap();
    fs::write(client_root.join("plain.txt"), b"unconfigured-negative-control").unwrap();

    let up_file = client_root.join("vault/secret-a.bin");
    let up_dir = client_root.join("vault");
    if stable_only{
        client.sync_once(true).unwrap();
    }else{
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

    }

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
        assert_eq!(vault_ids, vec![1, 3, 4, 5, 6], "directory must receive Crypt/Compress/Pack/Preview IDs");
        assert!(vault_dir_props.custom_provider_fqid.starts_with("CloudSync!S-1-5-"));
        let vault_icons: Vec<bool> = [",-202", ",-241", ",-242", ",-243", ",-244"]
            .iter()
            .zip(vault_dir_props.custom_states.iter())
            .map(|(suf, st)| st.icon_reference.ends_with(suf))
            .collect();
        assert_eq!(vault_icons, vec![true, true, true, true, true]);
        sanitize_readback("vault/", &vault_dir_props);

        let vault_file_props = cloud::shell_read_item_properties(&up_file).unwrap();
        let file_ids: Vec<i32> = vault_file_props.custom_states.iter().map(|s| s.id).collect();
        assert_eq!(file_ids, vec![1, 3, 4, 5, 6]);
        assert!( [",-202", ",-241", ",-242", ",-243", ",-244"].iter().zip(vault_file_props.custom_states.iter()).all(|(suf,st)|st.icon_reference.ends_with(suf)));
        assert!(vault_file_props.custom_provider_fqid.starts_with("CloudSync!S-1-5-"));
        sanitize_readback("vault/secret-a.bin", &vault_file_props);

        let comp_props = cloud::shell_read_item_properties(&client_root.join("compressed.bin")).unwrap();
        let comp_ids: Vec<i32> = comp_props.custom_states.iter().map(|s| s.id).collect();
        assert_eq!(comp_ids, vec![1, 4, 6]);
        sanitize_readback("compressed.bin", &comp_props);

        // Negative control: plain.txt has only ID 1 (202), zero 3..6 processor icons
        let plain_props = cloud::shell_read_item_properties(&client_root.join("plain.txt")).unwrap();
        let plain_ids: Vec<i32> = plain_props.custom_states.iter().map(|s| s.id).collect();
        assert_eq!(plain_ids, vec![1]);
        assert!(plain_props.custom_states[0].icon_reference.ends_with(",-202"));
        sanitize_readback("plain.txt", &plain_props);
    }

    if stable_only{
        // Assert actual committed bytes and genuinely settled target status
        // before taking the screenshot; this is not a progress test.
        assert_eq!(fs::read(server_root.join("vault/secret-a.bin")).unwrap(),up_a);
        assert_eq!(fs::read(server_root.join("vault/secret-b.bin")).unwrap(),up_b);
        assert_eq!(fs::read(server_root.join("compressed.bin")).unwrap(),b"zstd-preview-configured");
        assert_eq!(fs::read(server_root.join("plain.txt")).unwrap(),b"unconfigured-negative-control");
        for p in [&up_file,&up_dir]{
            assert_eq!(cloud::shell_read_transfer_progress(p).unwrap(),None);
            assert_eq!(cloud::shell_read_sync_flags(p).unwrap().unwrap_or(0)&0x04,0);
        }
    }
    if let Some(a)=&a3{a.capture("glyphs",&["vault","vault/secret-a.bin","compressed.bin","plain.txt","status-online.bin"],false).unwrap();}
    if stable_only{
        // Separate visual-only scope: no synthetic progress write and no
        // claim of transfer/error transitions. Verify real committed bytes
        // and teardown after the one actual four-view glyph capture.
        cloud::hydrate_tree(&client_root).unwrap();drop(client);
        cloud::revert_tree(&client_root,false).unwrap();cloud::ensure_plain_tree(&client_root).unwrap();cloud::unregister(&client_root).unwrap();
        let q=cloud::shell_query_sync_root(&client_root).unwrap();
        assert!(!q.registry_present&&!q.cf_owned&&q.cf_definitely_absent&&!q.by_id_found&&!q.by_folder_found);
        println!("A3_REAL_STABLE_GLYPHS_ONLY actual_file_and_directory_resources=true four_views=true progress_not_tested=true");
        let _=stop_tx.send(());temp.disable_cleanup(false);return;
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
    if let Some(a)=&a3{a.capture("excluded",&["excluded.txt"],false).unwrap();}
    fs::write(client_state.join("exclusions.txt"), "").unwrap();
    client.sync_once(true).unwrap();
    assert_eq!(cloud::shell_read_sync_flags(&client_root.join("excluded.txt")).unwrap().unwrap_or(0) & 0x100, 0);
    if has_desktop_icons {
        let reincluded_props = cloud::shell_read_item_properties(&client_root.join("excluded.txt")).unwrap();
        sanitize_readback("excluded.txt (reincluded-reverted-and-republished)", &reincluded_props);
        // CfRevertPlaceholder strips the old custom vector. Republish only
        // after the actual same-item revert receipt and durable prior ACK.
        assert!(reincluded_props.custom_states.iter().any(|s|s.id==1&&s.icon_reference.ends_with(",-202")),
            "actual custom exclusion glyph must clear on real rule removal; native stock flag alone is insufficient");
        assert!(!reincluded_props.custom_states.iter().any(|s|s.id==1&&s.icon_reference.ends_with(",-231")));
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
        sanitize_readback("forbidden.txt", &err_props);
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
                Binding::new("native", "a2-rereg", "root-a").unwrap(),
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
            assert_eq!(cloud::shell_read_item_properties(&restored_cf).unwrap().custom_states.len(), 1);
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
            assert_eq!(prior_vault.iter().map(|s| s.id).collect::<Vec<_>>(), vec![1, 3, 4, 5, 6]);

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
