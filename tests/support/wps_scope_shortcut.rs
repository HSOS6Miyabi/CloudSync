// Create a real Shell shortcut while the selected team is idle.
#[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
#[test]
fn wps_fod_scope_shortcut_created_during_watch() -> anyhow::Result<()> {
    require_cloud_files();
        if !wps_repair_pipe::child("windows_cloud::wps_fod_scope_shortcut_created_during_watch") { return Ok(()); }
    use cloudsync::{cloud, sync_protocol::EventKind};
    use std::os::windows::process::CommandExt;
    let mock = MockWps::start();
    let mut temp = retained_cloud_status_temp();
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
    let (root, state) = upload_root(&temp);
    eprintln!("Owned live shortcut fixture (retained on failure): {}",temp.path().display());
    let target = temp.path().join("inert-test-target.txt");
    let target_bytes = b"Test-only link target.";
    fs::write(&target, target_bytes)?;
    let target_key = cloud::file_id(&target)?;
    let sample = temp.path().join("inert.lnk");
    let exe_sample = temp.path().join("exe-target.lnk");
    let exe_target = std::path::PathBuf::from(r"C:\Windows\System32\notepad.exe");
    // WScript saves a link but never executes it. Both names are private.
    let script = r#"$ErrorActionPreference='Stop'
        $shell=New-Object -ComObject WScript.Shell
        $link=$shell.CreateShortcut($env:CLOUDSYNC_TEST_LINK)
        $link.TargetPath=$env:CLOUDSYNC_TEST_TARGET
        $link.Save()
        $exeLink=$shell.CreateShortcut($env:CLOUDSYNC_TEST_EXE_LINK)
        $exeLink.TargetPath=$env:CLOUDSYNC_TEST_EXE_TARGET
        $exeLink.Save()"#;
    let status = std::process::Command::new("powershell.exe")
        .args(["-NoProfile","-NonInteractive","-Command",script])
        .creation_flags(0x08000000)
        .env("CLOUDSYNC_TEST_LINK",&sample).env("CLOUDSYNC_TEST_TARGET",&target)
        .env("CLOUDSYNC_TEST_EXE_LINK",&exe_sample).env("CLOUDSYNC_TEST_EXE_TARGET",&exe_target).status()?;
    anyhow::ensure!(status.success(),"could not build isolated shortcut");
    let bytes=fs::read(&sample)?;
    let exe_bytes=fs::read(&exe_sample)?;
    anyhow::ensure!(bytes.len()>=76 && bytes[..4]==[76,0,0,0],"invalid Shell link header");
    anyhow::ensure!(exe_bytes.len()>=76 && exe_bytes[..4]==[76,0,0,0],"invalid exe Shell link header");
    let mut sync=open_upload(&temp,&fixture_family,&mock,true);
    let check=Arc::new(Mutex::new(None::<anyhow::Result<()>>));
    let result=check.clone();
    let active_root=root.clone();
    let payload=bytes.clone();
    let exe_payload=exe_bytes.clone();
    let visual=std::env::var("CLOUDSYNC_CFAPI_SCOPE_VISUAL").as_deref()==Ok("1");
    let inspect=|path:&Path| -> anyhow::Result<bool> {
        let item=cloud::shell_read_item_properties(path)?;
        let excluded=item.sync_transfer_status.is_some_and(|v|v&0x100!=0 && v&0x27==0);
        let custom=item.custom_states.iter().any(|b|b.id==9001 && b.value=="未在同步范围内" && b.icon_reference.ends_with("CloudSyncDesktop.exe,-231"));
        Ok(excluded && custom && item.transfer_progress.is_none() && item.provider_state!=Some(6))
    };
    let lease=wps_repair_pipe::watch_with_timeout_keep_pipe(&mut sync,&state,Duration::from_secs(65),move |kind,_| {
        if !matches!(kind, EventKind::SyncSummary) {return false;}
        let observation=(|| -> anyhow::Result<()> {
            let link=active_root.join("Snow Shot.lnk");
            let exe_link=active_root.join("Notepad Ref.lnk");
            let other=active_root.join("compare.txt");
            let folder=active_root.join("outside-folder");
            fs::write(&link,&payload)?;
            fs::write(&exe_link,&exe_payload)?;
            fs::write(&other,b"scope-control")?;
            fs::create_dir(&folder)?;
            let entries=[link,exe_link,other,folder];
            let start=Instant::now();
            let mut shown=false;
            // A normal cloud poll is 120s away. Only local changes can help.
            while start.elapsed()<Duration::from_secs(9){
                if entries.iter().all(|p|inspect(p).unwrap_or(false)){shown=true;break;}
                thread::sleep(Duration::from_millis(150));
            }
            for path in &entries {
                let props=cloud::shell_read_item_properties(path);
                eprintln!("SCOPE_READBACK item={:?} elapsed_ms={} props={props:?} pin={:?}",
                    path.file_name(),start.elapsed().as_millis(),cloud::placeholder_is_excluded(path));
            }
            if visual {
                let ack=active_root.parent().unwrap().join("scope-visual.ack");
                eprintln!("SCOPE_VISUAL_READY root={}",active_root.display());
                let waiting=Instant::now();
                while !ack.is_file() && waiting.elapsed()<Duration::from_secs(25) {
                    thread::sleep(Duration::from_millis(100));
                }
                anyhow::ensure!(fs::read_to_string(&ack)?.trim()=="ok","no scope visual acknowledgement");
            }
            anyhow::ensure!(shown,"live root entries did not get the exclusion state before the next poll");
            Ok(())
        })();
        *result.lock().unwrap()=Some(observation);
        true
    });
    let live_check=check.lock().unwrap().take();
    let initial_commits=mock.commits().len();
    let not_in_cloud=lock(&mock.state).nodes.values().all(|n|!matches!(n.name.as_str(),"Snow Shot.lnk"|"Notepad Ref.lnk"|"outside-folder"|"compare.txt"));
    let link=root.join("Snow Shot.lnk");
    let original=fs::read(&link).ok();
    let moved=root.join("Team/Snow Shot.lnk");
    let moved_result=(|| -> anyhow::Result<()> {
        let key=cloud::file_id(&link)?;
        fs::rename(&link,&moved)?;
        sync.sync(true)?;
        let props=cloud::shell_read_item_properties(&moved)?;
        eprintln!("SCOPE_AFTER_MOVE props={props:?}");
        anyhow::ensure!(props.sync_transfer_status.is_some_and(|v|v&(0x100|0x27)==0)
            && !props.custom_states.iter().any(|b|b.id==9001) && cloud::file_id(&moved)?==key,
            "in-scope link retained outside marker or changed identity");
        anyhow::ensure!(mock.commits().len()==initial_commits+1 && lock(&mock.state).nodes.values().any(|n|n.name=="Snow Shot.lnk" && n.content==bytes),
            "only the moved link bytes may upload");
        Ok(())
    })();
    let detach=sync.detach();drop(sync);drop(lease);
    anyhow::ensure!(detach.is_ok() && !cloud::owned_root(&root)? && !cloud::explorer_registered(&root)?,
        "normal detach failed: {detach:?}");
    cloud::ensure_plain_tree(temp.path())?;
    anyhow::ensure!(fs::read(&target)?==target_bytes && cloud::file_id(&target)?==target_key &&
        original.as_deref()==Some(bytes.as_slice()) && fs::read(&moved)?==bytes,"link or target changed");
    anyhow::ensure!(initial_commits==0 && not_in_cloud,"outside item uploaded");
    live_check.ok_or_else(||anyhow::anyhow!("watcher did not complete initial scan"))??;
    moved_result?;
    anyhow::ensure!(mock.errors().is_empty(),"loopback errors: {:?}",mock.errors());
    temp.disable_cleanup(false);
    Ok(())
}
