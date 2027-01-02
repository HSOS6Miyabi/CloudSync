//! The ignored legacy integration runner must provide a
//! private fresh TEMP + localappdata child and exact legacy cloudsync.exe pin.
//! No account, user data, network, CF registration, or force termination.
#![cfg(windows)]
use anyhow::{ensure, Context, Result};
use cloudsync::{model::WORK,workspaces::Registry};
use std::{fs,os::windows::fs::MetadataExt,path::PathBuf,process::{Command,Stdio},time::{Duration,Instant}};
use tokio::{io::{AsyncReadExt,AsyncWriteExt},net::windows::named_pipe::ClientOptions};

use cloudsync::workspaces::RegistryRetirement;
#[tokio::test(flavor="current_thread")]
#[ignore="requires isolated Windows pre-query-role legacy CLI and private sterile scope, no existing app processes"]
async fn owned_ipc_natural_quit_allows_retire_without_weakening_busy_gate()->Result<()> {
    ensure!(std::env::var("CS_OWNED_IPC_RETIRE_ARM").as_deref()==Ok("owned-ipc-retire-v1"),"fixture not explicitly armed");
    let scope=std::env::temp_dir();
    ensure!(scope.is_absolute()&&scope.canonicalize()?==scope&&fs::read_dir(&scope)?.next().is_none(),"fixture TEMP must be canonical and fresh");
    for p in scope.ancestors(){if p.is_absolute(){let m=fs::symlink_metadata(p)?;ensure!(m.is_dir()&&m.file_attributes()&0x400==0,"unqualified fixture ancestor");}}
    let localapp=PathBuf::from(std::env::var_os("LOCALAPPDATA").context("private localappdata unavailable")?);
    ensure!(localapp==scope.join("l"),"LOCALAPPDATA must be exact owned fresh child");
    let exe=PathBuf::from(std::env::var_os("CS_OWNED_IPC_RETIRE_CLI").context("paired own CLI required")?);
    ensure!(exe.is_absolute()&&exe.file_name().and_then(|v|v.to_str())==Some("cloudsync.exe")&&exe.canonicalize()?==exe,
        "paired CLI must be exact immutable cloudsync.exe path");
    let meta=fs::symlink_metadata(&exe)?;ensure!(meta.is_file()&&meta.file_attributes()&0x400==0,"paired CLI is not ordinary");
    // Use a legacy build without the query-role pipe. The outer runner pins source/PE IDs/hash and verifies no other agents.
    fs::create_dir(&localapp)?;
    let root=scope.join("root");let state=scope.join("state");let peer=scope.join("peer");
    fs::create_dir(&root)?;fs::create_dir(&peer)?;
    let reg=Registry::user()?;reg.register("fixture",&root,&state,"direct",false)?;
    fs::create_dir(root.join(WORK))?;
    fs::OpenOptions::new().write(true).create_new(true).open(root.join(WORK).join("instance.lock"))?;
    fs::OpenOptions::new().write(true).create_new(true).open(state.join("instance.lock"))?;
    fs::write(root.join("local"),b"owned local retained")?;
    fs::write(state.join("direct.db"),b"owned index retained")?;
    fs::write(peer.join("remote"),b"owned peer retained")?;
    let registry_record=localapp.join("CloudSync").join("Workspaces").join("fixture.json");
    let active_bytes=fs::read(&registry_record)?;
    let pipe=format!(r"\\.\pipe\cloudsync-ipc-owned-retire-{}",uuid::Uuid::new_v4());
    let out=fs::OpenOptions::new().write(true).create_new(true).open(scope.join("ipc.stdout"))?;
    let err=fs::OpenOptions::new().write(true).create_new(true).open(scope.join("ipc.stderr"))?;
    let mut cmd=Command::new(&exe);
    cmd.arg("ipc-server").arg("--pipe").arg(&pipe).env_clear().current_dir(&scope);
    for key in ["SystemRoot","WINDIR","COMSPEC","SystemDrive","ProgramFiles","ProgramFiles(x86)","ProgramW6432","OS","PROCESSOR_ARCHITECTURE"]{
        if let Some(value)=std::env::var_os(key){cmd.env(key,value);}
    }
    cmd.env("TEMP",&scope).env("TMP",&scope).env("LOCALAPPDATA",&localapp).env("APPDATA",&localapp).env("HOME",&scope).env("USERPROFILE",&scope);
    cmd.stdin(Stdio::null()).stdout(Stdio::from(out)).stderr(Stdio::from(err));
    let mut child=cmd.spawn()?;println!("owned_ipc_pid={}",child.id());
    let started=Instant::now();
    let mut client=loop{match ClientOptions::new().open(&pipe){
        Ok(c)=>break c,
        Err(_) if started.elapsed()<Duration::from_secs(5)&&child.try_wait()?.is_none()=>tokio::time::sleep(Duration::from_millis(20)).await,
        Err(e)=>return Err(e).context("own IPC did not become ready; no force/replay"),
    }};
    // Actual native global process census must still reject the genuine paired
    // IPC child. Record before quitting, but do not panic until child naturally
    // exits so the negative assertion cannot strand a qualified owned child.
    let busy=reg.retire_preserve("fixture",&root,&state);
    let status_while_busy=reg.retirement_status("fixture");
    let same_while_busy=fs::read(&registry_record).map(|v|v==active_bytes);
    // Existing wire protocol empty OP_QUIT; exact response before natural exit.
    let exchange=tokio::time::timeout(Duration::from_secs(5),async{
        let frame:[u8;12]=[b'C',b'S',b'I',b'P',1,4,0,0,0,0,0,0];
        client.write_all(&frame).await?;client.flush().await?;
        let mut response=[0u8;12];client.read_exact(&mut response).await?;
        Ok::<_,std::io::Error>(response)
    }).await;
    drop(client);
    let deadline=Instant::now()+Duration::from_secs(5);
    let exit=loop{if let Some(status)=child.try_wait()?{break status};ensure!(Instant::now()<deadline,"owned IPC natural exit pending; do not force or retry");tokio::time::sleep(Duration::from_millis(20)).await;};
    ensure!(exit.success(),"owned IPC did not exit naturally zero");println!("owned_ipc_pid={} natural_exit=0",child.id());
    ensure!(exchange.context("quit response timeout")??==[b'C',b'S',b'R',b'P',1,0,4,0,0,0,0,0],"exact OP_QUIT response mismatch");
    ensure!(busy.is_err_and(|e|format!("{e:#}").contains("agent or drive helper is active")),"actual process census did not reject live own IPC");
    ensure!(status_while_busy?=="active"&&same_while_busy?,"busy status changed original registration");
    // Actual lifecycle primary lease remains a separate fence after IPC quit.
    let lease=reg.admit_desktop_profile("fixture")?;
    ensure!(reg.retire_preserve("fixture",&root,&state).is_err(),"active primary lease must still block retirement");
    ensure!(reg.retirement_status("fixture")?=="active","active lease changed registration");
    drop(lease);
    reg.retire_preserve("fixture",&root,&state)?;
    ensure!(reg.retirement_status("fixture")?=="retired"&&reg.admit_desktop_profile("fixture").is_err(),"retired registration reopened");
    ensure!(fs::read(root.join("local"))?==b"owned local retained"&&fs::read(state.join("direct.db"))?==b"owned index retained"&&fs::read(peer.join("remote"))?==b"owned peer retained","original synthetic data changed");
    println!("ipc_busy_guard=1 exact_quit_ack=1 primary_lease_guard=1 retirement=1 local_index_peer_preserved=1");
    // Preserve own test evidence. No cleanup/restart, no explicit child kill.
    Ok(())
}

unsafe extern "C" {
    fn cs_workspace_query_process(pid: u32) -> i32;
    fn cs_check_workspace_retire_idle() -> i32;
}

// Test only the specific child. This test also runs on a developer desktop
// where unrelated older agents legitimately keep the global census busy.
#[tokio::test(flavor = "current_thread")]
async fn query_role_is_bound_to_the_live_ipc_server_pid() -> Result<()> {
    use tokio::net::windows::named_pipe::ServerOptions;
    let scope = tempfile::tempdir()?;
    // Only assert an explicit expected census in a controlled harness. Normal
    // test runs can legitimately see unrelated agents start or stop.
    let expected = match std::env::var("CS_EXPECT_RETIRE_CENSUS").as_deref() {
        Ok("busy") => Some(0x800700aau32 as i32),
        Ok("idle") => Some(0),
        _ => None,
    };
    if let Some(hr) = expected {
        assert_eq!(unsafe { cs_check_workspace_retire_idle() }, hr);
    }
    let pipe = format!(r"\\.\pipe\cloudsync-ipc-role-test-{}", uuid::Uuid::new_v4());
    let mut child = Command::new(env!("CARGO_BIN_EXE_cloudsync"))
        .args(["ipc-server", "--pipe", &pipe, "--once"])
        .current_dir(scope.path())
        .env("LOCALAPPDATA", scope.path())
        .stdin(Stdio::null())
        .spawn()?;
    let pid = child.id();
    let started = Instant::now();
    let client = loop {
        match ClientOptions::new().open(&pipe) {
            Ok(c) => break c,
            Err(_) if started.elapsed() < Duration::from_secs(10) && child.try_wait()?.is_none() =>
                tokio::time::sleep(Duration::from_millis(20)).await,
            Err(e) => return Err(e).context("owned IPC startup failed"),
        }
    };
    let mut accepted = 0;
    for _ in 0..12 {
        accepted += unsafe { cs_workspace_query_process(pid) };
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let census = expected.map(|_| unsafe { cs_check_workspace_retire_idle() });
    drop(client);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(exit) = child.try_wait()? {
            ensure!(exit.success(), "IPC unsuccessful exit");
            break;
        }
        ensure!(Instant::now() < deadline, "IPC did not exit after disconnect");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(accepted, 12);
    assert_eq!(census, expected);
    if let Some(hr) = expected {
        assert_eq!(unsafe { cs_check_workspace_retire_idle() }, hr);
    }
    assert_eq!(unsafe { cs_workspace_query_process(pid) }, 0);
    // The right pipe name served by a different process must not qualify.
    let name = format!(r"\\.\pipe\CloudSync!DesktopQueryV1!{pid}");
    let _other_server = ServerOptions::new().first_pipe_instance(true).create(&name)?;
    assert_eq!(unsafe { cs_workspace_query_process(pid) }, 0);
    Ok(())
}
