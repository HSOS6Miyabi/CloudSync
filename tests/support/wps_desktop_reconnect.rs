// Keep the process-global desktop sink isolated. The child owns both the
// temporary root and the loopback listener throughout all reconnects.
#[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
#[test]
fn wps_desktop_reconnect_existing_placeholders() -> anyhow::Result<()> {
    use anyhow::{ensure, Context};
    use cloudsync::{cloud, sync_protocol::EventKind};
    const CHILD: &str = "CLOUDSYNC_TEST_DESKTOP_REOPEN";
    const ROUNDS: u32 = 3;
    const LEN: usize = 512 * 1024 + 113;
    let name = |i| format!("reconnect-{i}.bin");
    require_cloud_files();
    const CASE: &str = "windows_cloud::wps_desktop_reconnect_existing_placeholders";
    if std::env::var(CHILD).as_deref() != Ok(CASE) {
        let out = std::process::Command::new(std::env::current_exe()?)
            .env(CHILD, CASE)
            .env_remove("CLOUDSYNC_EVENT_PIPE").env_remove("CLOUDSYNC_ADVISORY_PIPE")
            .args(["--exact", CASE, "--include-ignored", "--nocapture", "--test-threads=1"]).output()?;
        let log = String::from_utf8_lossy(&out.stderr);
        eprintln!("{log}");
        ensure!(out.status.success() && log.contains("desktop reconnect detach verified"),
            "desktop reconnect exited {:?} {}", out.status.code(), String::from_utf8_lossy(&out.stdout));
        return Ok(());
    }

    let mock = MockWps::start();
    for i in 1..=ROUNDS { mock.add_file(0, &name(i), &data(i, LEN)); }
    let mut temp = retained_cloud_status_temp();
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp)?;
    let (root, _) = upload_root(&temp);
    eprintln!("Owned desktop reconnect fixture: {}", temp.path().display());
    let (_lease, frames) = wps_repair_pipe::before_open()?;
    let open = || WpsSync::open_owned_drive_fixture(&temp,&fixture_family, &mock.fixture_listener, true, "copy");
    let run_round = |round: u32| -> anyhow::Result<()> {
        let path = root.join("Team").join(name(round));
        if round > 0 {
            ensure!(cloud::owned_root(&root)? && cloud::is_placeholder(&path));
            ensure!(cloud::placeholder_on_disk_bytes(&path)? == Some(0));
        }
        eprintln!("desktop reconnect round={round} before open");
        let mut sync = open()?;
        ensure!(cloud::owned_root(&root)?);
        let next = |kind: EventKind, accept: &dyn Fn(&Value) -> bool| -> anyhow::Result<Value> {
            let deadline = Instant::now() + Duration::from_secs(15);
            loop {
                let (event, value) = frames.recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .with_context(|| format!("round={round} missing {kind:?}"))?;
                ensure!(event != EventKind::SyncError, "agent reported an error");
                if event == kind && accept(&value) { return Ok(value); }
            }
        };
        next(EventKind::ProviderNotice, &|v| v["code"] == "transfer-capabilities-v1")?;
        sync.sync(true)?;
        next(EventKind::SyncSummary, &|v| v["files"] == ROUNDS)?;
        if round == 0 {
            for i in 1..=ROUNDS {
                ensure!(cloud::placeholder_on_disk_bytes(&root.join("Team").join(name(i)))? == Some(0));
            }
        } else {
            ensure!(cloud::placeholder_on_disk_bytes(&path)? == Some(0));
            ensure!(fs::read(&path)? == data(round, LEN), "wrong hydration bytes");
            let start = next(EventKind::Transfer, &|v| v["direction"] == "hydrate"
                && v["path"] == format!("Team/{}", name(round)) && v["phase"] == "start")?;
            let id = start["operation_id"].as_u64().context("missing cache operation id")?;
            let done = next(EventKind::Transfer, &|v| v["operation_id"] == id
                && (v["phase"] == "complete" || v["phase"] == "error"))?;
            ensure!(done["phase"] == "complete" && done["completed_bytes"] == done["total_bytes"]
                && done["completed_bytes"].as_u64().unwrap_or(0) > 0);
        }
        if round == ROUNDS { sync.detach()?; }
        drop(sync);
        eprintln!("desktop reconnect round={round} CSAE verified");
        Ok(())
    };
    let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> anyhow::Result<()> {
        for round in 0..=ROUNDS {
            run_round(round)?;
            ensure!(cloud::owned_root(&root)? == (round < ROUNDS), "unexpected registration after round={round}");
        }
        ensure!(mock.commits().is_empty() && mock.errors().is_empty(), "unexpected mock writes/errors");
        Ok(())
    }));
    // A Rust error or unwind still gets a normal detach attempt with the same
    // listener. An abort leaves the owned directory intact for inspection.
    if cloud::owned_root(&root)? {
        open()?.detach().context("owned fixture recovery detach failed")?;
    }
    ensure!(!cloud::owned_root(&root)? && !cloud::explorer_registered(&root)?);
    match run {
        Ok(result) => result?,
        Err(panic) => std::panic::resume_unwind(panic),
    }
    temp.disable_cleanup(false);
    eprintln!("desktop reconnect detach verified");
    Ok(())
}
