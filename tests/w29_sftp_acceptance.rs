//! CloudSync Wave 29 — SSH (Direct SFTP & Dual-Namespace Path Mapping) End-to-End Acceptance Suite.
//!
//! Verifies against BOTH:
//! 1. Real Microsoft-signed OpenSSH (`sshd.exe` + `sftp-server.exe`) on ephemeral loopback ports
//! 2. Controllable SFTP server (`tests/w29_sftp_controlled_server.py`, AsyncSSH)
//!
//! Scope covered (with full byte-level readback and archive inspection on every step):
//! - OpenSSH extension negotiation (`copy-data`, `fsync@openssh.com`, `statvfs@openssh.com`, `posix-rename@openssh.com`),
//!   extension fallback (`copy_data=false, statvfs=false`), malformed `statvfs` geometry rejection, and missing `posix-rename` replacement guard
//! - Server-side `copy-data` execution (both 1-to-1 rename/copy and in-place replacement history archival) + full byte readback
//! - Windows drive-letter paths (`/D:/...`, case-normalized `/d:/...`) and Synology `/volume1/...` dual-namespace mapping (`sftp_mapping_root` / `ssh_mapping_root`)
//! - Out-of-bounds symlink (`S_IFLNK`), NTFS directory junction (`mklink /J`), and stealth bind-directory (`realpath` escape) rejection on both remote and local sides
//! - Mid-session SFTP transport disconnect & automatic pass-boundary reconnect (both real `sshd.exe` restart and TCP abort), plus changed host-key / capability rejection
//! - Full General Bidirectional Matrix (two-way additions, same-size + same-mtime different-content edits, two-way 1-to-1 renames,
//!   delete switches OFF vs ON with local & remote archive readback, `preserved_both` conflict protection & `--conflict-copy` convergence,
//!   >300 folders 256-entry pagination + single-use `continuation` replay rejection + Chinese search + selective-sync enforcement,
//!   continuous `pause.request` freeze/resume, and post-crash durable journal `ROLLED_BACK` & `SETTLED` recovery).

#![cfg(windows)]

#[path = "w29_direct_support/mod.rs"]
mod w29_direct_support;

use anyhow::{ensure, Context, Result};
use rusqlite::Connection;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn hosted_openssh_only() -> bool {
    std::env::var("CLOUDSYNC_W29_HOSTED_OPENSSH_ONLY").as_deref() == Ok("1")
}

fn cloudsync_exe() -> PathBuf {
    if hosted_openssh_only() {
        assert_eq!(
            std::env::var("RUNNER_ENVIRONMENT").as_deref(),
            Ok("github-hosted")
        );
        let exe = PathBuf::from(
            std::env::var_os("CLOUDSYNC_W29_HOSTED_CLI")
                .expect("qualified shipping CLI required"),
        );
        assert!(exe.is_absolute() && exe.is_file());
        return exe;
    }
    PathBuf::from(env!("CARGO_BIN_EXE_cloudsync"))
}

fn controlled_server_script() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("w29_sftp_controlled_server.py")
}

fn find_openssh_binaries() -> Result<(PathBuf, PathBuf, PathBuf)> {
    let sshd = PathBuf::from(r"C:\Windows\System32\OpenSSH\sshd.exe");
    let sftp_server = PathBuf::from(r"C:\Windows\System32\OpenSSH\sftp-server.exe");
    let ssh_keygen = PathBuf::from(r"C:\Windows\System32\OpenSSH\ssh-keygen.exe");
    ensure!(sshd.is_file(), "OpenSSH sshd.exe not found at {}", sshd.display());
    ensure!(
        sftp_server.is_file(),
        "OpenSSH sftp-server.exe not found at {}",
        sftp_server.display()
    );
    ensure!(
        ssh_keygen.is_file(),
        "OpenSSH ssh-keygen.exe not found at {}",
        ssh_keygen.display()
    );
    Ok((sshd, sftp_server, ssh_keygen))
}

fn find_asyncssh_python() -> Result<PathBuf> {
    if let Ok(explicit) = std::env::var("CLOUDSYNC_W29_PYTHON") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Ok(p);
        }
    }
    let candidates = [
        PathBuf::from(r"C:\Python314\python.exe"),
        PathBuf::from(r"C:\Python313\python.exe"),
        PathBuf::from(r"C:\Python312\python.exe"),
        PathBuf::from(r"C:\Python311\python.exe"),
    ];
    for c in candidates {
        if c.is_file() {
            let status = Command::new(&c)
                .args(["-c", "import asyncssh"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            if status.is_ok_and(|s| s.success()) {
                return Ok(c);
            }
        }
    }
    anyhow::bail!("No Python interpreter with asyncssh found; set CLOUDSYNC_W29_PYTHON")
}

fn free_loopback_port() -> Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

fn generate_rsa_keypair(keygen: &Path, path: &Path) -> Result<()> {
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    let pub_path = PathBuf::from(format!("{}.pub", path.display()));
    if pub_path.exists() {
        let _ = fs::remove_file(&pub_path);
    }
    let out = Command::new(keygen)
        .args(["-q", "-t", "rsa", "-b", "2048", "-m", "PEM", "-N", ""])
        .arg("-f")
        .arg(path)
        .output()
        .context("invoke ssh-keygen")?;
    ensure!(
        out.status.success(),
        "ssh-keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

fn write_known_hosts(host_pub_path: &Path, port: u16, dest: &Path) -> Result<()> {
    let raw = fs::read_to_string(host_pub_path)?;
    let parts: Vec<&str> = raw.split_whitespace().collect();
    ensure!(parts.len() >= 2, "malformed public key file");
    fs::write(
        dest,
        format!("[127.0.0.1]:{port} {} {}\n", parts[0], parts[1]),
    )?;
    Ok(())
}

fn wait_tcp_ready(port: u16, child: &mut Child, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait()? {
            anyhow::bail!("SFTP server exited early with {status}");
        }
        if std::net::TcpStream::connect_timeout(
            &format!("127.0.0.1:{port}").parse().unwrap(),
            Duration::from_millis(200),
        )
        .is_ok()
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(80));
    }
    anyhow::bail!("SFTP server did not start listening on 127.0.0.1:{port}")
}

struct OpenSshServerGuard {
    child: Option<Child>,
    port: u16,
    sshd_exe: PathBuf,
    sshd_cfg: PathBuf,
    host_key: PathBuf,
    user_key: PathBuf,
    known_hosts: PathBuf,
    storage_dir: PathBuf,
    current_user: String,
}

impl OpenSshServerGuard {
    fn start(work: &Path) -> Result<Self> {
        let (sshd_exe, sftp_server, keygen) = find_openssh_binaries()?;
        fs::create_dir_all(work)?;
        let storage_dir = work.join("openssh_storage");
        fs::create_dir_all(&storage_dir)?;
        let host_key = work.join("ssh_host_rsa");
        let user_key = work.join("ssh_user_rsa");
        let auth_keys = work.join("authorized_keys");
        let known_hosts = work.join("known_hosts");
        let sshd_cfg = work.join("sshd_config");
        let pid_file = work.join("sshd.pid");

        generate_rsa_keypair(&keygen, &host_key)?;
        generate_rsa_keypair(&keygen, &user_key)?;
        fs::copy(format!("{}.pub", user_key.display()), &auth_keys)?;

        let port = free_loopback_port()?;
        write_known_hosts(
            &PathBuf::from(format!("{}.pub", host_key.display())),
            port,
            &known_hosts,
        )?;

        let current_user = std::env::var("USERNAME").context("USERNAME env missing")?;
        let hosted_scope = if hosted_openssh_only() {
            ensure!(current_user.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'), "unexpected disposable runner username");
            format!("AllowUsers {}\nDisableForwarding yes\nPermitTTY no\n", current_user.to_ascii_lowercase())
        } else { String::new() };
        let cfg = format!(
            "Port {port}\n\
             ListenAddress 127.0.0.1\n\
             HostKey \"{}\"\n\
             PidFile \"{}\"\n\
             AuthorizedKeysFile \"{}\"\n\
             StrictModes {}\n\
             PubkeyAuthentication yes\n\
             PasswordAuthentication no\n\
             KbdInteractiveAuthentication no\n\
             Subsystem sftp {}\n{hosted_scope}",
            host_key.to_string_lossy().replace('\\', "/"),
            pid_file.to_string_lossy().replace('\\', "/"),
            auth_keys.to_string_lossy().replace('\\', "/"),
            if hosted_openssh_only() { "yes" } else { "no" },
            sftp_server.to_string_lossy().replace('\\', "/"),
        );
        fs::write(&sshd_cfg, cfg)?;

        let mut child = Command::new(&sshd_exe)
            .args(["-D", "-e", "-f"])
            .arg(&sshd_cfg)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .context("spawn OpenSSH sshd.exe")?;
        if let Err(error) = wait_tcp_ready(port, &mut child, Duration::from_secs(10)) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        Ok(Self {
            child: Some(child),
            port,
            sshd_exe,
            sshd_cfg,
            host_key,
            user_key,
            known_hosts,
            storage_dir,
            current_user,
        })
    }

    fn sftp_drive_root(&self, sub: &str) -> String {
        let base = format!("/{}", self.storage_dir.to_string_lossy().replace('\\', "/"));
        if sub.is_empty() {
            base
        } else {
            format!("{}/{}", base.trim_end_matches('/'), sub.trim_matches('/'))
        }
    }

    fn stop_daemon(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    fn restart_daemon(&mut self) -> Result<()> {
        self.stop_daemon();
        std::thread::sleep(Duration::from_millis(250));
        let mut child = Command::new(&self.sshd_exe)
            .args(["-D", "-e", "-f"])
            .arg(&self.sshd_cfg)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .context("restart OpenSSH sshd.exe")?;
        if let Err(error) = wait_tcp_ready(self.port, &mut child, Duration::from_secs(10)) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        self.child = Some(child);
        Ok(())
    }

    fn restart_with_new_host_key(&mut self, work: &Path) -> Result<()> {
        self.stop_daemon();
        let (_, _, keygen) = find_openssh_binaries()?;
        let new_host = work.join("ssh_host_rsa_rotated");
        generate_rsa_keypair(&keygen, &new_host)?;
        let old_line = format!(
            "HostKey \"{}\"",
            self.host_key.to_string_lossy().replace('\\', "/")
        );
        let new_line = format!(
            "HostKey \"{}\"",
            new_host.to_string_lossy().replace('\\', "/")
        );
        let updated = fs::read_to_string(&self.sshd_cfg)?.replace(&old_line, &new_line);
        fs::write(&self.sshd_cfg, updated)?;
        self.host_key = new_host;
        self.restart_daemon()
    }
}

impl Drop for OpenSshServerGuard {
    fn drop(&mut self) {
        self.stop_daemon();
    }
}

struct ControlledSftpGuard {
    child: Option<Child>,
    port: u16,
    known_hosts: PathBuf,
    storage_root: PathBuf,
    outside_root: PathBuf,
    metrics_file: PathBuf,
    control_file: PathBuf,
    user: String,
    password: String,
}

impl ControlledSftpGuard {
    fn start(
        work: &Path,
        extensions: &str,
        namespace_mode: &str,
        visible_prefix: &str,
        canonical_prefix: &str,
        strip_leading_drive_slash: bool,
    ) -> Result<Self> {
        let (_, _, keygen) = find_openssh_binaries()?;
        let py = find_asyncssh_python()?;
        fs::create_dir_all(work)?;
        let storage_root = work.join("ctrl_storage");
        let outside_root = work.join("ctrl_outside");
        fs::create_dir_all(&storage_root)?;
        fs::create_dir_all(&outside_root)?;

        let host_key = work.join("ctrl_host_rsa");
        let known_hosts = work.join("ctrl_known_hosts");
        let metrics_file = work.join("ctrl_metrics.json");
        let ready_file = work.join("ctrl_ready.json");
        let control_file = work.join("ctrl_control.json");
        generate_rsa_keypair(&keygen, &host_key)?;

        let port = free_loopback_port()?;
        write_known_hosts(
            &PathBuf::from(format!("{}.pub", host_key.display())),
            port,
            &known_hosts,
        )?;

        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let user = format!("w29u_{}", &nonce[..8]);
        let password = format!("W29p!{nonce}");
        let user_env = format!("CS_W29_CTRL_U_{port}");
        let pass_env = format!("CS_W29_CTRL_P_{port}");

        let mut cmd = Command::new(&py);
        cmd.arg(controlled_server_script())
            .args(["--port", &port.to_string()])
            .arg("--host-key")
            .arg(&host_key)
            .args(["--user-env", &user_env, "--pass-env", &pass_env])
            .arg("--storage-root")
            .arg(&storage_root)
            .arg("--outside-root")
            .arg(&outside_root)
            .arg("--metrics-file")
            .arg(&metrics_file)
            .arg("--ready-file")
            .arg(&ready_file)
            .arg("--control-file")
            .arg(&control_file)
            .args(["--extensions", extensions])
            .args(["--namespace-mode", namespace_mode])
            .args(["--visible-prefix", visible_prefix])
            .args(["--canonical-prefix", canonical_prefix])
            .env(&user_env, &user)
            .env(&pass_env, &password)
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        if strip_leading_drive_slash {
            cmd.arg("--strip-leading-drive-slash");
        }
        let mut child = cmd.spawn().context("spawn controlled AsyncSSH server")?;
        let deadline = Instant::now() + Duration::from_secs(12);
        while !ready_file.exists() {
            if let Some(st) = child.try_wait()? {
                anyhow::bail!("controlled SFTP server exited early: {st}");
            }
            ensure!(
                Instant::now() < deadline,
                "controlled SFTP server ready timeout"
            );
            std::thread::sleep(Duration::from_millis(80));
        }
        wait_tcp_ready(port, &mut child, Duration::from_secs(5))?;
        Ok(Self {
            child: Some(child),
            port,
            known_hosts,
            storage_root,
            outside_root,
            metrics_file,
            control_file,
            user,
            password,
        })
    }

    fn read_metrics(&self) -> Result<Value> {
        let raw = fs::read_to_string(&self.metrics_file)?;
        Ok(serde_json::from_str(&raw)?)
    }

    fn drop_active_connections(&self, seq: u64) -> Result<()> {
        fs::write(
            &self.control_file,
            serde_json::to_vec(&json!({ "drop_seq": seq }))?,
        )?;
        Ok(())
    }

    fn stop(&mut self) {
        let _ = fs::write(&self.control_file, br#"{"shutdown": true}"#);
        if let Some(mut c) = self.child.take() {
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if c.try_wait().ok().flatten().is_some() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(60));
            }
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for ControlledSftpGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Clone)]
struct CliCreds {
    envs: Vec<(String, String)>,
}

struct CmdRunOutput {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run_cloudsync(args: &[&str], creds: &CliCreds, temp_dir: &Path) -> Result<CmdRunOutput> {
    let mut cmd = Command::new(cloudsync_exe());
    cmd.args(args)
        .env("CLOUDSYNC_USN_ACCESS", "off")
        .env("TEMP", temp_dir)
        .env("TMP", temp_dir);
    for (k, v) in &creds.envs {
        cmd.env(k, v);
    }
    let out = cmd.output().context("invoke cloudsync.exe")?;
    Ok(CmdRunOutput {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

fn parse_prefixed_json(stdout: &str, prefix: &str) -> Result<Value> {
    for line in stdout.lines().rev() {
        if let Some(rest) = line.trim().strip_prefix(prefix) {
            return Ok(serde_json::from_str(rest.trim())?);
        }
    }
    anyhow::bail!("missing `{prefix}` in stdout:\n{stdout}")
}

struct DaemonGuard(Option<Child>);

impl DaemonGuard {
    fn new(c: Child) -> Self {
        Self(Some(c))
    }
    fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        self.0.take().unwrap().wait()
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn create_ntfs_junction(link: &Path, target: &Path) -> Result<()> {
    let status = Command::new("cmd.exe")
        .args(["/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    ensure!(status.success() && link.exists(), "mklink /J failed");
    Ok(())
}

fn remove_ntfs_junction(link: &Path) {
    if link.exists() {
        let _ = Command::new("cmd.exe")
            .args(["/c", "rmdir"])
            .arg(link)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn collect_archive_payloads(dir: &Path, prefix: &str) -> Result<Vec<Vec<u8>>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(prefix) && entry.file_type()?.is_file() {
            out.push(fs::read(entry.path())?);
        }
    }
    Ok(out)
}

/// Execute and assert the complete 8-part Direct SFTP General Bidirectional Matrix,
/// performing full byte-level and archive readback verification after every operation.
fn execute_full_general_matrix(
    case_root: &Path,
    storage_json: &Path,
    remote_physical_root: &Path,
    creds: &CliCreds,
    expect_server_copy: bool,
) -> Result<Value> {
    let local_root = case_root.join("workspace_local");
    let state_dir = case_root.join("workspace_state");
    let temp_dir = case_root.join("tmp");
    fs::create_dir_all(&local_root)?;
    fs::create_dir_all(&state_dir)?;
    fs::create_dir_all(&temp_dir)?;
    fs::create_dir_all(remote_physical_root)?;

    let remote_files = remote_physical_root.join("files");

    // -------------------------------------------------------------------------
    // 0. storage-test --write preflight
    // -------------------------------------------------------------------------
    let st = run_cloudsync(
        &[
            "storage-test",
            "--storage",
            storage_json.to_str().unwrap(),
            "--write",
        ],
        creds,
        &temp_dir,
    )?;
    ensure!(
        st.code == 0,
        "storage-test --write failed: {} {}",
        st.stdout,
        st.stderr
    );

    // -------------------------------------------------------------------------
    // 1. Two-way additions (两端新增) + full byte readback
    // -------------------------------------------------------------------------
    let local_add_bytes = b"W29-LOCAL-ADD-\xE4\xB8\xAD\xE6\x96\x87-PAYLOAD-001".to_vec();
    let remote_add_bytes = b"W29-REMOTE-ADD-\xE5\x8F\x8C\xE5\x90\x91-PAYLOAD-002".to_vec();
    fs::create_dir_all(local_root.join("alpha"))?;
    fs::write(local_root.join("alpha/本地新增.bin"), &local_add_bytes)?;
    fs::write(local_root.join("same_stat.bin"), b"SAME_LEN_V1_0001")?;
    fs::write(local_root.join("del_guard_l.txt"), b"KEEP_WHEN_DEL_OFF_L")?;
    fs::write(local_root.join("del_guard_r.txt"), b"KEEP_WHEN_DEL_OFF_R")?;
    fs::create_dir_all(local_root.join("shared"))?;
    fs::write(local_root.join("shared/conflict.txt"), b"CONFLICT_BASE_V0")?;

    let init = run_cloudsync(
        &[
            "direct",
            "--root",
            local_root.to_str().unwrap(),
            "--state",
            state_dir.to_str().unwrap(),
            "--storage",
            storage_json.to_str().unwrap(),
            "--initialize",
            "--sync-bidirectional",
            "--once",
        ],
        creds,
        &temp_dir,
    )?;
    ensure!(
        init.code == 0,
        "initial bidirectional sync failed: {}\n{}",
        init.stdout,
        init.stderr
    );
    let caps = parse_prefixed_json(&init.stdout, "SYNC SFTP CAPABILITIES")?;
    assert_eq!(
        fs::read(remote_files.join("alpha/本地新增.bin"))?,
        local_add_bytes
    );

    // Add a new file directly on remote SFTP + another new file on local
    fs::create_dir_all(remote_files.join("beta"))?;
    fs::write(remote_files.join("beta/远端新增.bin"), &remote_add_bytes)?;
    let local_second = b"LOCAL_SECOND_WAVE_BYTES_7788".to_vec();
    fs::write(local_root.join("alpha/second.bin"), &local_second)?;

    let add_pass = run_cloudsync(
        &[
            "direct",
            "--root",
            local_root.to_str().unwrap(),
            "--state",
            state_dir.to_str().unwrap(),
            "--storage",
            storage_json.to_str().unwrap(),
            "--sync-bidirectional",
            "--once",
        ],
        creds,
        &temp_dir,
    )?;
    ensure!(
        add_pass.code == 0,
        "two-way additions failed: {}",
        add_pass.stderr
    );
    assert_eq!(
        fs::read(local_root.join("beta/远端新增.bin"))?,
        remote_add_bytes
    );
    assert_eq!(
        fs::read(remote_files.join("alpha/second.bin"))?,
        local_second
    );

    // -------------------------------------------------------------------------
    // 2. Same-size + same-timestamp different content (同大小同时间戳异内容) + history archive readback
    // -------------------------------------------------------------------------
    let same_file = local_root.join("same_stat.bin");
    let orig_mtime = fs::metadata(&same_file)?.modified()?;
    {
        let mut f = fs::OpenOptions::new().write(true).open(&same_file)?;
        f.write_all(b"SAME_LEN_V2_9999")?; // exact same 16 bytes!
        f.sync_all()?;
        f.set_modified(orig_mtime)?; // exact same nanosecond timestamp!
    }
    assert_eq!(fs::metadata(&same_file)?.modified()?, orig_mtime);
    assert_eq!(fs::metadata(&same_file)?.len(), 16);

    // Also perform same-size + same-mtime edit on remote side (`beta/远端新增.bin`)
    let rem_same = remote_files.join("beta/远端新增.bin");
    let rem_orig_mtime = fs::metadata(&rem_same)?.modified()?;
    let mut remote_edited_bytes = remote_add_bytes.clone();
    remote_edited_bytes[0] = b'Z';
    remote_edited_bytes[1] = b'9';
    {
        let mut rf = fs::OpenOptions::new().write(true).open(&rem_same)?;
        rf.write_all(&remote_edited_bytes)?;
        rf.sync_all()?;
        rf.set_modified(rem_orig_mtime)?;
    }

    let same_pass = run_cloudsync(
        &[
            "direct",
            "--root",
            local_root.to_str().unwrap(),
            "--state",
            state_dir.to_str().unwrap(),
            "--storage",
            storage_json.to_str().unwrap(),
            "--sync-bidirectional",
            "--once",
        ],
        creds,
        &temp_dir,
    )?;
    ensure!(
        same_pass.code == 0,
        "same-stat edit sync failed: {}",
        same_pass.stderr
    );
    // Full byte readback on both sides
    assert_eq!(
        fs::read(remote_files.join("same_stat.bin"))?,
        b"SAME_LEN_V2_9999"
    );
    assert_eq!(
        fs::read(local_root.join("beta/远端新增.bin"))?,
        remote_edited_bytes
    );
    // Verify archived old versions exist and match pre-update bytes!
    let remote_hist = collect_archive_payloads(
        &remote_physical_root.join(".cloudsync-direct/history"),
        "",
    )?;
    assert!(
        remote_hist.iter().any(|b| b == b"SAME_LEN_V1_0001"),
        "expected remote .cloudsync-direct/history to preserve pre-update bytes of same_stat.bin"
    );
    let local_prev_arch = collect_archive_payloads(
        &local_root.join(".cloudsync-work/bidirectional-archive"),
        "previous-",
    )?;
    assert!(
        local_prev_arch.iter().any(|b| b == &remote_add_bytes),
        "expected local bidirectional-archive/previous-* to preserve pre-pull bytes"
    );

    // -------------------------------------------------------------------------
    // 3. 1-to-1 Rename in both directions + server-side copy-data byte readback (重命名与服务端复制读回)
    // -------------------------------------------------------------------------
    fs::rename(
        local_root.join("alpha/本地新增.bin"),
        local_root.join("alpha/本地已重命名.bin"),
    )?;
    fs::rename(
        remote_files.join("alpha/second.bin"),
        remote_files.join("alpha/远端已重命名.bin"),
    )?;
    let ren_pass = run_cloudsync(
        &[
            "direct",
            "--root",
            local_root.to_str().unwrap(),
            "--state",
            state_dir.to_str().unwrap(),
            "--storage",
            storage_json.to_str().unwrap(),
            "--sync-bidirectional",
            "--delete-local",
            "--delete-remote",
            "--once",
        ],
        creds,
        &temp_dir,
    )?;
    ensure!(
        ren_pass.code == 0,
        "rename pass failed: {}",
        ren_pass.stderr
    );
    let ren_sum = parse_prefixed_json(&ren_pass.stdout, "SYNC SUMMARY")?;
    if expect_server_copy {
        assert!(
            ren_sum["sftp_server_copies"].as_u64().unwrap_or(0) >= 1,
            "expected sftp_server_copies >= 1, got {ren_sum}"
        );
    }
    assert!(!remote_files.join("alpha/本地新增.bin").exists());
    assert_eq!(
        fs::read(remote_files.join("alpha/本地已重命名.bin"))?,
        local_add_bytes
    );
    assert!(!local_root.join("alpha/second.bin").exists());
    assert_eq!(
        fs::read(local_root.join("alpha/远端已重命名.bin"))?,
        local_second
    );

    // -------------------------------------------------------------------------
    // 4. Bidirectional delete switches OFF vs ON + archive readback (双向删除开关与归档)
    // -------------------------------------------------------------------------
    // 4a) Delete switches OFF: delete `del_guard_l.txt` locally and `del_guard_r.txt` remotely -> must NOT delete peer copy!
    fs::remove_file(local_root.join("del_guard_l.txt"))?;
    fs::remove_file(remote_files.join("del_guard_r.txt"))?;
    let del_off = run_cloudsync(
        &[
            "direct",
            "--root",
            local_root.to_str().unwrap(),
            "--state",
            state_dir.to_str().unwrap(),
            "--storage",
            storage_json.to_str().unwrap(),
            "--sync-bidirectional",
            "--once",
        ],
        creds,
        &temp_dir,
    )?;
    ensure!(
        del_off.code == 0,
        "delete-off sync failed: {}",
        del_off.stderr
    );
    // Neither peer copy was destroyed AND neither deleted side was resurrected (`Plan::Deferred`)!
    assert_eq!(
        fs::read(remote_files.join("del_guard_l.txt"))?,
        b"KEEP_WHEN_DEL_OFF_L"
    );
    assert!(!local_root.join("del_guard_l.txt").exists());
    assert_eq!(
        fs::read(local_root.join("del_guard_r.txt"))?,
        b"KEEP_WHEN_DEL_OFF_R"
    );
    assert!(!remote_files.join("del_guard_r.txt").exists());

    // 4b) Delete switches ON (`--delete-local --delete-remote`): propagate deferred deletions + new deletion + empty dir cleanup + archive readback
    fs::create_dir_all(local_root.join("temp_dir_to_clean"))?;
    fs::write(
        local_root.join("temp_dir_to_clean/ephemeral.txt"),
        b"EPHEMERAL_ARCHIVE_CHECK",
    )?;
    let seed_dir = run_cloudsync(
        &[
            "direct",
            "--root",
            local_root.to_str().unwrap(),
            "--state",
            state_dir.to_str().unwrap(),
            "--storage",
            storage_json.to_str().unwrap(),
            "--sync-bidirectional",
            "--once",
        ],
        creds,
        &temp_dir,
    )?;
    ensure!(seed_dir.code == 0, "seed temp_dir_to_clean failed");
    assert_eq!(
        fs::read(remote_files.join("temp_dir_to_clean/ephemeral.txt"))?,
        b"EPHEMERAL_ARCHIVE_CHECK"
    );

    fs::remove_file(local_root.join("temp_dir_to_clean/ephemeral.txt"))?;
    fs::remove_dir(local_root.join("temp_dir_to_clean"))?;

    let del_on = run_cloudsync(
        &[
            "direct",
            "--root",
            local_root.to_str().unwrap(),
            "--state",
            state_dir.to_str().unwrap(),
            "--storage",
            storage_json.to_str().unwrap(),
            "--sync-bidirectional",
            "--delete-local",
            "--delete-remote",
            "--once",
        ],
        creds,
        &temp_dir,
    )?;
    ensure!(del_on.code == 0, "delete-on sync failed: {}", del_on.stderr);
    assert!(!remote_files.join("temp_dir_to_clean/ephemeral.txt").exists());
    assert!(!remote_files.join("temp_dir_to_clean").exists());
    assert!(!remote_files.join("del_guard_l.txt").exists());
    assert!(!local_root.join("del_guard_r.txt").exists());

    // Read back both remote & local deletion archives byte-for-byte!
    let rem_del_archives = collect_archive_payloads(
        &remote_physical_root.join(".cloudsync-direct/bidirectional-archive"),
        "deleted-",
    )?;
    assert!(
        rem_del_archives
            .iter()
            .any(|b| b == b"EPHEMERAL_ARCHIVE_CHECK"),
        "remote bidirectional-archive missing exact deleted bytes of ephemeral.txt"
    );
    let loc_del_archives = collect_archive_payloads(
        &local_root.join(".cloudsync-work/bidirectional-archive"),
        "deleted-",
    )?;
    assert!(
        loc_del_archives
            .iter()
            .any(|b| b == b"KEEP_WHEN_DEL_OFF_R"),
        "local bidirectional-archive missing exact deleted bytes of del_guard_r.txt"
    );

    // -------------------------------------------------------------------------
    // 5. Conflict preservation (`preserved_both`) & `--conflict-copy` convergence (保留冲突及冲突副本)
    // -------------------------------------------------------------------------
    fs::write(
        local_root.join("shared/conflict.txt"),
        b"LOCAL_CONCURRENT_EDIT_V1",
    )?;
    fs::write(
        remote_files.join("shared/conflict.txt"),
        b"REMOTE_CONCURRENT_EDIT_V1",
    )?;

    let c_preserve = run_cloudsync(
        &[
            "direct",
            "--root",
            local_root.to_str().unwrap(),
            "--state",
            state_dir.to_str().unwrap(),
            "--storage",
            storage_json.to_str().unwrap(),
            "--sync-bidirectional",
            "--once",
        ],
        creds,
        &temp_dir,
    )?;
    ensure!(c_preserve.code == 0, "conflict preserve pass failed");
    assert!(c_preserve.stdout.contains("\"preserved_both\""));
    assert_eq!(
        fs::read(local_root.join("shared/conflict.txt"))?,
        b"LOCAL_CONCURRENT_EDIT_V1"
    );
    assert_eq!(
        fs::read(remote_files.join("shared/conflict.txt"))?,
        b"REMOTE_CONCURRENT_EDIT_V1"
    );

    let c_copy = run_cloudsync(
        &[
            "direct",
            "--root",
            local_root.to_str().unwrap(),
            "--state",
            state_dir.to_str().unwrap(),
            "--storage",
            storage_json.to_str().unwrap(),
            "--sync-bidirectional",
            "--conflict-copy",
            "--once",
        ],
        creds,
        &temp_dir,
    )?;
    ensure!(c_copy.code == 0, "conflict-copy pass failed: {}", c_copy.stderr);
    let conflict_json = parse_prefixed_json(&c_copy.stdout, "SYNC CONFLICT")?;
    assert_eq!(conflict_json["resolution"], "conflict_copy");
    let copy_rel = conflict_json["conflict_copy"]
        .as_str()
        .context("missing conflict_copy path")?;
    assert_eq!(
        fs::read(local_root.join("shared/conflict.txt"))?,
        b"LOCAL_CONCURRENT_EDIT_V1"
    );
    assert_eq!(
        fs::read(remote_files.join("shared/conflict.txt"))?,
        b"LOCAL_CONCURRENT_EDIT_V1"
    );
    assert_eq!(
        fs::read(local_root.join(copy_rel))?,
        b"REMOTE_CONCURRENT_EDIT_V1"
    );
    assert_eq!(
        fs::read(remote_files.join(copy_rel))?,
        b"REMOTE_CONCURRENT_EDIT_V1"
    );

    // -------------------------------------------------------------------------
    // 6. >300 Directories Pagination (256 page size + single-use continuation) & Chinese Search (超过300个目录的分页和中文搜索)
    // -------------------------------------------------------------------------
    for i in 0..165 {
        fs::create_dir_all(local_root.join(format!("目录分页_{i:03}")))?;
    }
    for i in 165..325 {
        fs::create_dir_all(remote_files.join(format!("目录分页_{i:03}")))?;
    }
    fs::create_dir_all(local_root.join("目录分页_005/本地财务_中文"))?;
    fs::create_dir_all(local_root.join("watch_box"))?;
    fs::create_dir_all(remote_files.join("目录分页_180/远端研发_中文"))?;
    fs::create_dir_all(remote_files.join("目录分页_288/专项检索_深层中文目标"))?;

    // Open live JSONL `direct-select serve` pipe session against SFTP to verify 256 pagination + continuation replay rejection + Chinese search
    {
        let mut child = Command::new(cloudsync_exe());
        child
            .args([
                "direct-select",
                "--root",
                local_root.to_str().unwrap(),
                "--state",
                state_dir.to_str().unwrap(),
                "--storage",
                storage_json.to_str().unwrap(),
                "serve",
            ])
            .env("CLOUDSYNC_USN_ACCESS", "off")
            .env("TEMP", &temp_dir)
            .env("TMP", &temp_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in &creds.envs {
            child.env(k, v);
        }
        let mut proc = child.spawn().context("spawn direct-select serve")?;
        let mut stdin = proc.stdin.take().unwrap();
        let mut reader = BufReader::new(proc.stdout.take().unwrap());

        let mut rpc = |req: Value| -> Result<Value> {
            writeln!(stdin, "{}", serde_json::to_string(&req)?)?;
            stdin.flush()?;
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line)?;
                ensure!(n > 0, "direct-select serve closed stdout unexpectedly");
                let trimmed = line.trim();
                if trimmed.starts_with('{') {
                    return Ok(serde_json::from_str(trimmed)?);
                }
            }
        };

        let opened = rpc(json!({"op": "hello"}))?;
        ensure!(opened["ok"] == true, "hello failed: {opened}");
        let binding = opened["value"]["binding"].clone();
        let root_cursor = opened["value"]["root"]["cursor"]
            .as_str()
            .context("root cursor")?
            .to_owned();
        let rev0 = opened["value"]["revision"]
            .as_str()
            .context("revision string")?
            .to_owned();

        // Page 1 (default 256)
        let p1 = rpc(json!({
            "op": "load",
            "binding": binding,
            "query": { "parent_cursor": root_cursor }
        }))?;
        ensure!(p1["ok"] == true, "load page1 failed: {p1}");
        let e1 = p1["value"]["entries"].as_array().unwrap();
        assert_eq!(e1.len(), 256, "first page must return 256 directories");
        let cont1 = p1["value"]["continuation"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(!cont1.is_empty(), "expected continuation token for >300 dirs");

        // Page 2 consumes continuation
        let p2 = rpc(json!({
            "op": "load",
            "binding": binding,
            "query": { "parent_cursor": root_cursor, "continuation": cont1 }
        }))?;
        ensure!(p2["ok"] == true, "load page2 failed: {p2}");
        let e2 = p2["value"]["entries"].as_array().unwrap();
        assert!(
            e1.len() + e2.len() >= 325,
            "expected >= 325 merged top-level dirs across pages, got {}",
            e1.len() + e2.len()
        );
        assert_eq!(p2["value"]["continuation"].as_str(), Some(""));

        let unique_rels: BTreeSet<String> = e1
            .iter()
            .chain(e2.iter())
            .map(|n| n["relative"].as_str().unwrap().to_owned())
            .collect();
        assert!(unique_rels.contains("目录分页_000"));
        assert!(unique_rels.contains("目录分页_324"));

        // Replay of single-use continuation token MUST fail closed
        let replay = rpc(json!({
            "op": "load",
            "binding": binding,
            "query": { "parent_cursor": root_cursor, "continuation": cont1 }
        }))?;
        assert_eq!(
            replay["ok"], false,
            "single-use continuation replay must be rejected"
        );

        // Chinese nested search across >300 SFTP + Local directories (following bounded search continuation)
        let mut search_cont = String::new();
        let mut all_hits: Vec<Value> = Vec::new();
        for _ in 0..32 {
            let search_resp = rpc(json!({
                "op": "load",
                "binding": binding,
                "query": {
                    "parent_cursor": root_cursor,
                    "continuation": search_cont,
                    "search": "深层中文目标",
                    "page_size": 50
                }
            }))?;
            ensure!(search_resp["ok"] == true, "Chinese search failed: {search_resp}");
            if let Some(arr) = search_resp["value"]["entries"].as_array() {
                all_hits.extend(arr.iter().cloned());
            }
            search_cont = search_resp["value"]["continuation"]
                .as_str()
                .unwrap_or("")
                .to_owned();
            if search_cont.is_empty() {
                break;
            }
        }
        assert!(
            all_hits
                .iter()
                .any(|h| h["relative"].as_str() == Some("目录分页_288/专项检索_深层中文目标")),
            "expected nested Chinese folder in SFTP search hits: {all_hits:?}"
        );

        // Preview + Commit selective-sync policy (`Only` explicit folder roots including Chinese target, excluding `目录分页_324` and unselected pagination dirs)
        let selection = json!({
            "mode": "only",
            "value": [
                "alpha",
                "beta",
                "shared",
                "watch_box",
                "目录分页_005/本地财务_中文",
                "目录分页_288/专项检索_深层中文目标"
            ]
        });
        let prev = rpc(json!({
            "op": "preview",
            "binding": binding,
            "expected_revision": rev0,
            "selection": selection
        }))?;
        ensure!(prev["ok"] == true, "preview failed: {prev}");
        let comm = rpc(json!({
            "op": "commit",
            "binding": binding,
            "expected_revision": rev0,
            "selection": selection
        }))?;
        ensure!(comm["ok"] == true, "commit failed: {comm}");
        let status = proc.wait()?;
        ensure!(status.success(), "direct-select serve exited with {status}");
    }

    // Verify excluded remote folder `目录分页_324` is NOT pulled locally while included folder syncs
    fs::write(
        remote_files.join("目录分页_324/excluded_only.txt"),
        b"MUST_STAY_REMOTE_ONLY",
    )?;
    fs::write(
        remote_files.join("目录分页_288/专项检索_深层中文目标/included_cn.txt"),
        b"INCLUDED_CN_READBACK_OK",
    )?;
    let sel_sync = run_cloudsync(
        &[
            "direct",
            "--root",
            local_root.to_str().unwrap(),
            "--state",
            state_dir.to_str().unwrap(),
            "--storage",
            storage_json.to_str().unwrap(),
            "--sync-bidirectional",
            "--delete-local",
            "--delete-remote",
            "--once",
        ],
        creds,
        &temp_dir,
    )?;
    ensure!(sel_sync.code == 0, "selective sync pass failed: {}", sel_sync.stderr);
    assert!(!local_root.join("目录分页_324/excluded_only.txt").exists());
    assert_eq!(
        fs::read(remote_files.join("目录分页_324/excluded_only.txt"))?,
        b"MUST_STAY_REMOTE_ONLY"
    );
    assert_eq!(
        fs::read(local_root.join("目录分页_288/专项检索_深层中文目标/included_cn.txt"))?,
        b"INCLUDED_CN_READBACK_OK"
    );

    // Prune the unused empty pagination fixture dirs (000..323 except 005, 180, 288) on both sides
    // so Steps 7 & 8 watch passes complete rapidly without redundant empty-dir round-trips, while keeping
    // the active Chinese folders and excluded `目录分页_324` intact.
    for i in 0..324 {
        if matches!(i, 5 | 180 | 288) {
            continue;
        }
        let _ = fs::remove_dir(local_root.join(format!("目录分页_{i:03}")));
        let _ = fs::remove_dir(remote_files.join(format!("目录分页_{i:03}")));
    }

    // -------------------------------------------------------------------------
    // 7. Continuous Pause & Resume (`pause.request`) + byte readback (暂停恢复)
    // -------------------------------------------------------------------------
    let pause_file = state_dir.join("pause.request");
    let stop_file = state_dir.join("stop.request");
    let cont_out = case_root.join("pause_resume.out");
    let cont_err = case_root.join("pause_resume.err");
    {
        let out_f = fs::File::create(&cont_out)?;
        let err_f = fs::File::create(&cont_err)?;
        let mut cmd = Command::new(cloudsync_exe());
        cmd.args([
            "direct",
            "--root",
            local_root.to_str().unwrap(),
            "--state",
            state_dir.to_str().unwrap(),
            "--storage",
            storage_json.to_str().unwrap(),
            "--sync-bidirectional",
            "--delete-local",
            "--delete-remote",
            "--interval",
            "1",
        ])
        .env("CLOUDSYNC_USN_ACCESS", "off")
        .env("TEMP", &temp_dir)
        .env("TMP", &temp_dir)
        .stdout(Stdio::from(out_f))
        .stderr(Stdio::from(err_f));
        for (k, v) in &creds.envs {
            cmd.env(k, v);
        }
        let mut daemon = DaemonGuard::new(cmd.spawn().context("spawn continuous cloudsync direct")?);
        let wait_marker = |marker: &str, timeout_s: u64| -> Result<()> {
            let dl = Instant::now() + Duration::from_secs(timeout_s);
            while Instant::now() < dl {
                if fs::read_to_string(&cont_out)
                    .unwrap_or_default()
                    .contains(marker)
                {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            anyhow::bail!(
                "timed out waiting for `{marker}` in stdout:\n{}\nstderr:\n{}",
                fs::read_to_string(&cont_out).unwrap_or_default(),
                fs::read_to_string(&cont_err).unwrap_or_default()
            )
        };

        wait_marker("SYNC OK", 90)?;
        fs::write(&pause_file, "0")?;
        wait_marker("SYNC PAUSED", 30)?;

        fs::write(local_root.join("watch_box/while_paused_l.txt"), b"PAUSED_LOCAL_BYTES")?;
        fs::create_dir_all(remote_files.join("watch_box"))?;
        fs::write(
            remote_files.join("watch_box/while_paused_r.txt"),
            b"PAUSED_REMOTE_BYTES",
        )?;
        std::thread::sleep(Duration::from_millis(1500));
        // Must remain frozen while paused!
        assert!(
            !remote_files.join("watch_box/while_paused_l.txt").exists(),
            "local file leaked to remote while SYNC PAUSED"
        );
        assert!(
            !local_root.join("watch_box/while_paused_r.txt").exists(),
            "remote file leaked to local while SYNC PAUSED"
        );

        fs::remove_file(&pause_file)?;
        wait_marker("SYNC RESUMED", 30)?;
        let dl = Instant::now() + Duration::from_secs(90);
        while Instant::now() < dl {
            if remote_files.join("watch_box/while_paused_l.txt").exists()
                && local_root.join("watch_box/while_paused_r.txt").exists()
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(120));
        }
        fs::write(&stop_file, "stop")?;
        let status = daemon.wait()?;
        ensure!(status.success(), "continuous daemon exited with {status}");
    }
    assert_eq!(
        fs::read(remote_files.join("watch_box/while_paused_l.txt"))?,
        b"PAUSED_LOCAL_BYTES"
    );
    assert_eq!(
        fs::read(local_root.join("watch_box/while_paused_r.txt"))?,
        b"PAUSED_REMOTE_BYTES"
    );

    // -------------------------------------------------------------------------
    // 8. Post-crash durable journal recovery (`ROLLED_BACK` + `SETTLED`) + byte & archive readback (崩溃后日志恢复)
    // -------------------------------------------------------------------------
    let base_l_digest = blake3::hash(b"PAUSED_LOCAL_BYTES").to_hex().to_string();
    let new_r_bytes = b"CRASH_NEW_REMOTE_V2_PAYLOAD";
    let new_r_digest = blake3::hash(new_r_bytes).to_hex().to_string();
    fs::write(remote_files.join("watch_box/while_paused_l.txt"), new_r_bytes)?;
    fs::create_dir_all(local_root.join(".cloudsync-work"))?;
    fs::write(
        local_root.join(".cloudsync-work/bidir-stage-crash_pull_op1"),
        b"PARTIAL_ORPHAN_STAGE_BYTES",
    )?;

    let base_r_digest = blake3::hash(b"PAUSED_REMOTE_BYTES").to_hex().to_string();
    let pushed_bytes = b"CRASH_ALREADY_PUSHED_BOTH_SIDES_V2";
    let pushed_digest = blake3::hash(pushed_bytes).to_hex().to_string();
    fs::write(local_root.join("watch_box/while_paused_r.txt"), pushed_bytes)?;
    fs::write(remote_files.join("watch_box/while_paused_r.txt"), pushed_bytes)?;

    {
        let db = Connection::open(state_dir.join("direct.db"))?;
        db.execute(
            "INSERT INTO direct_bidirectional_journal_v1
             (op_id,path,action,base_size,base_digest,target_size,target_digest,aux_path,state)
             VALUES (?1,?2,'PULL_UPDATE',?3,?4,?5,?6,NULL,'PENDING')",
            rusqlite::params![
                "crash_pull_op1",
                "watch_box/while_paused_l.txt",
                b"PAUSED_LOCAL_BYTES".len() as i64,
                base_l_digest,
                new_r_bytes.len() as i64,
                new_r_digest,
            ],
        )?;
        db.execute(
            "INSERT INTO direct_bidirectional_journal_v1
             (op_id,path,action,base_size,base_digest,target_size,target_digest,aux_path,state)
             VALUES (?1,?2,'PUSH_UPDATE',?3,?4,?5,?6,NULL,'PENDING')",
            rusqlite::params![
                "crash_push_op2",
                "watch_box/while_paused_r.txt",
                b"PAUSED_REMOTE_BYTES".len() as i64,
                base_r_digest,
                pushed_bytes.len() as i64,
                pushed_digest,
            ],
        )?;
        // Checkpoint WAL cleanly so we match a sudden process death after committed WAL checkpoint
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    }
    for sidecar in ["direct.db-wal", "direct.db-shm"] {
        let p = state_dir.join(sidecar);
        if p.exists() && fs::metadata(&p)?.len() == 0 {
            let _ = fs::remove_file(&p);
        }
    }

    let crash_rec = run_cloudsync(
        &[
            "direct",
            "--root",
            local_root.to_str().unwrap(),
            "--state",
            state_dir.to_str().unwrap(),
            "--storage",
            storage_json.to_str().unwrap(),
            "--sync-bidirectional",
            "--delete-local",
            "--delete-remote",
            "--once",
        ],
        creds,
        &temp_dir,
    )?;
    ensure!(
        crash_rec.code == 0,
        "crash journal recovery failed: {}\n{}",
        crash_rec.stdout,
        crash_rec.stderr
    );
    assert!(
        crash_rec.stdout.contains("SYNC BIDIRECTIONAL RECOVERY"),
        "expected SYNC BIDIRECTIONAL RECOVERY lines:\n{}",
        crash_rec.stdout
    );
    assert!(crash_rec.stdout.contains("\"ROLLED_BACK\""));
    assert!(crash_rec.stdout.contains("\"SETTLED\""));
    let rec_sum = parse_prefixed_json(&crash_rec.stdout, "SYNC SUMMARY")?;
    assert_eq!(rec_sum["recovered_operations"].as_u64(), Some(2));

    // Exact byte readback after crash recovery on Local, Remote, and retained stage archive!
    assert_eq!(
        fs::read(local_root.join("watch_box/while_paused_l.txt"))?,
        new_r_bytes
    );
    assert_eq!(
        fs::read(remote_files.join("watch_box/while_paused_l.txt"))?,
        new_r_bytes
    );
    assert_eq!(
        fs::read(local_root.join("watch_box/while_paused_r.txt"))?,
        pushed_bytes
    );
    assert_eq!(
        fs::read(remote_files.join("watch_box/while_paused_r.txt"))?,
        pushed_bytes
    );
    assert_eq!(
        fs::read(local_root.join(".cloudsync-work/bidirectional-archive/retained-crash_pull_op1"))?,
        b"PARTIAL_ORPHAN_STAGE_BYTES"
    );

    Ok(caps)
}

#[test]
#[ignore = "requires an isolated Windows OpenSSH or AsyncSSH test instance"]
fn w29_sftp_openssh_extensions_windows_drive_mapping_and_statvfs() -> Result<()> {
    let tmp = tempfile::Builder::new()
        .prefix("w29-sftp-openssh-ext-")
        .tempdir()?;
    let srv = OpenSshServerGuard::start(tmp.path())?;
    fs::create_dir_all(srv.storage_dir.join("share/project"))?;

    // Test lowercase drive-letter input (`/d:/...`) mapped to uppercase Windows drive root (`/D:/...`)
    let full_drive_root = srv.sftp_drive_root("share/project");
    let vis_parent = srv.sftp_drive_root("share");
    let lower_root = format!(
        "/{}{}",
        full_drive_root.as_bytes()[1].to_ascii_lowercase() as char,
        &full_drive_root[2..]
    );

    let cfg_path = tmp.path().join("openssh_mapped.json");
    fs::write(
        &cfg_path,
        serde_json::to_vec_pretty(&json!({
            "backend": "sftp",
            "options": {
                "endpoint": format!("sftp://127.0.0.1:{}", srv.port),
                "root": lower_root,
                "sftp_mapping_root": vis_parent,
                "ssh_mapping_root": vis_parent,
                "known_hosts": srv.known_hosts,
            },
            "credentials": {
                "user": "CS_W29_OSSH_USER",
                "private_key": "CS_W29_OSSH_KEY",
            }
        }))?,
    )?;
    let creds = CliCreds {
        envs: vec![
            ("CS_W29_OSSH_USER".into(), srv.current_user.clone()),
            (
                "CS_W29_OSSH_KEY".into(),
                srv.user_key.to_string_lossy().into_owned(),
            ),
        ],
    };

    let local = tmp.path().join("local");
    let state = tmp.path().join("state");
    let tdir = tmp.path().join("t");
    fs::create_dir_all(&local)?;
    fs::create_dir_all(&state)?;
    fs::create_dir_all(&tdir)?;
    let payload_v1 = vec![0x5Au8; 131_072]; // 128 KiB binary payload
    fs::write(local.join("dataset.bin"), &payload_v1)?;

    let init = run_cloudsync(
        &[
            "direct",
            "--root",
            local.to_str().unwrap(),
            "--state",
            state.to_str().unwrap(),
            "--storage",
            cfg_path.to_str().unwrap(),
            "--initialize",
            "--sync-bidirectional",
            "--delete-local",
            "--delete-remote",
            "--once",
        ],
        &creds,
        &tdir,
    )?;
    ensure!(init.code == 0, "OpenSSH init failed: {}\n{}", init.stdout, init.stderr);
    let caps = parse_prefixed_json(&init.stdout, "SYNC SFTP CAPABILITIES")?;
    assert_eq!(caps["native_session"], true);
    assert_eq!(caps["copy_data"], true);
    assert_eq!(caps["fsync"], true);
    assert_eq!(caps["statvfs"], true);
    assert_eq!(caps["posix_rename"], true);
    let total_b = caps["capacity_bytes"].as_u64().context("capacity_bytes")?;
    let avail_b = caps["available_bytes"].as_u64().context("available_bytes")?;
    assert!(total_b > 0 && avail_b > 0 && avail_b <= total_b);
    assert!(caps["mapping"]["ssh_mapped_root"]
        .as_str()
        .unwrap()
        .ends_with("/share/project"));

    // In-place update triggers NativeSftp::publish_with_history (`copy-data` -> `.cloudsync-direct/history/*.bin`)
    let payload_v2 = vec![0xA5u8; 131_072];
    fs::write(local.join("dataset.bin"), &payload_v2)?;
    let upd = run_cloudsync(
        &[
            "direct",
            "--root",
            local.to_str().unwrap(),
            "--state",
            state.to_str().unwrap(),
            "--storage",
            cfg_path.to_str().unwrap(),
            "--sync-bidirectional",
            "--delete-local",
            "--delete-remote",
            "--once",
        ],
        &creds,
        &tdir,
    )?;
    ensure!(upd.code == 0, "OpenSSH update failed: {}", upd.stderr);
    let remote_project = srv.storage_dir.join("share/project");
    assert_eq!(
        fs::read(remote_project.join("files/dataset.bin"))?,
        payload_v2
    );
    let hist = collect_archive_payloads(&remote_project.join(".cloudsync-direct/history"), "")?;
    assert!(
        hist.iter().any(|b| b == &payload_v1),
        "OpenSSH server-side copy-data history archive must match exact 128 KiB v1 payload"
    );

    // Rename triggers Store::sftp_server_side_copy_verified (`copy-data` range copy + full byte readback)
    fs::rename(local.join("dataset.bin"), local.join("dataset_copied.bin"))?;
    let ren = run_cloudsync(
        &[
            "direct",
            "--root",
            local.to_str().unwrap(),
            "--state",
            state.to_str().unwrap(),
            "--storage",
            cfg_path.to_str().unwrap(),
            "--sync-bidirectional",
            "--delete-local",
            "--delete-remote",
            "--once",
        ],
        &creds,
        &tdir,
    )?;
    ensure!(ren.code == 0, "OpenSSH rename failed: {}", ren.stderr);
    let sum = parse_prefixed_json(&ren.stdout, "SYNC SUMMARY")?;
    assert_eq!(sum["sftp_server_copies"].as_u64(), Some(1));
    assert!(!remote_project.join("files/dataset.bin").exists());
    assert_eq!(
        fs::read(remote_project.join("files/dataset_copied.bin"))?,
        payload_v2
    );
    Ok(())
}

#[test]
#[ignore = "requires an isolated Windows OpenSSH or AsyncSSH test instance"]
fn w29_sftp_openssh_symlink_and_junction_escape_rejected() -> Result<()> {
    let tmp = tempfile::Builder::new()
        .prefix("w29-sftp-openssh-esc-")
        .tempdir()?;
    let srv = OpenSshServerGuard::start(tmp.path())?;
    let remote_root = srv.storage_dir.join("scoped_root");
    let outside_secret = tmp.path().join("outside_secret_vault");
    fs::create_dir_all(&remote_root)?;
    fs::create_dir_all(&outside_secret)?;
    fs::write(outside_secret.join("canary.txt"), b"OUTSIDE_CANARY_UNTOUCHED")?;

    let cfg_path = tmp.path().join("openssh_esc.json");
    fs::write(
        &cfg_path,
        serde_json::to_vec_pretty(&json!({
            "backend": "sftp",
            "options": {
                "endpoint": format!("sftp://127.0.0.1:{}", srv.port),
                "root": srv.sftp_drive_root("scoped_root"),
                "known_hosts": srv.known_hosts,
            },
            "credentials": {
                "user": "CS_W29_OSSH_USER",
                "private_key": "CS_W29_OSSH_KEY",
            }
        }))?,
    )?;
    let creds = CliCreds {
        envs: vec![
            ("CS_W29_OSSH_USER".into(), srv.current_user.clone()),
            (
                "CS_W29_OSSH_KEY".into(),
                srv.user_key.to_string_lossy().into_owned(),
            ),
        ],
    };

    let local = tmp.path().join("local");
    let state = tmp.path().join("state");
    let tdir = tmp.path().join("t");
    fs::create_dir_all(&local)?;
    fs::create_dir_all(&state)?;
    fs::create_dir_all(&tdir)?;
    fs::write(local.join("safe.txt"), b"SAFE_BASELINE")?;

    let init = run_cloudsync(
        &[
            "direct",
            "--root",
            local.to_str().unwrap(),
            "--state",
            state.to_str().unwrap(),
            "--storage",
            cfg_path.to_str().unwrap(),
            "--initialize",
            "--sync-bidirectional",
            "--once",
        ],
        &creds,
        &tdir,
    )?;
    ensure!(init.code == 0, "baseline init failed: {}", init.stderr);

    // 1) Remote NTFS directory junction escaping `scoped_root/files/escaped_junction` -> `outside_secret_vault`
    let remote_junction = remote_root.join("files/escaped_junction");
    create_ntfs_junction(&remote_junction, &outside_secret)?;
    let r1 = run_cloudsync(
        &[
            "direct",
            "--root",
            local.to_str().unwrap(),
            "--state",
            state.to_str().unwrap(),
            "--storage",
            cfg_path.to_str().unwrap(),
            "--sync-bidirectional",
            "--once",
        ],
        &creds,
        &tdir,
    )?;
    remove_ntfs_junction(&remote_junction);
    assert_ne!(
        r1.code, 0,
        "remote out-of-bounds junction must be rejected, stdout={}",
        r1.stdout
    );
    assert!(!local.join("escaped_junction/canary.txt").exists());
    assert_eq!(
        fs::read(outside_secret.join("canary.txt"))?,
        b"OUTSIDE_CANARY_UNTOUCHED"
    );

    // 2) Local NTFS directory junction escaping `local/local_escaped_junction` -> `outside_secret_vault`
    let local_junction = local.join("local_escaped_junction");
    create_ntfs_junction(&local_junction, &outside_secret)?;
    let r2 = run_cloudsync(
        &[
            "direct",
            "--root",
            local.to_str().unwrap(),
            "--state",
            state.to_str().unwrap(),
            "--storage",
            cfg_path.to_str().unwrap(),
            "--sync-bidirectional",
            "--once",
        ],
        &creds,
        &tdir,
    )?;
    remove_ntfs_junction(&local_junction);
    assert_ne!(r2.code, 0, "local out-of-bounds reparse point must be rejected");
    assert!(!remote_root.join("files/local_escaped_junction/canary.txt").exists());
    assert_eq!(
        fs::read(outside_secret.join("canary.txt"))?,
        b"OUTSIDE_CANARY_UNTOUCHED"
    );
    Ok(())
}

#[test]
#[ignore = "requires an isolated Windows OpenSSH or AsyncSSH test instance"]
fn w29_sftp_controlled_extensions_volume1_mapping_escape_and_bad_statvfs() -> Result<()> {
    let tmp = tempfile::Builder::new()
        .prefix("w29-sftp-ctrl-ext-")
        .tempdir()?;
    let tdir = tmp.path().join("t");
    fs::create_dir_all(&tdir)?;

    // -------------------------------------------------------------------------
    // A. Simulated Windows drive-letter mapping with stripped leading slash (`D:/...` wire realpath)
    // -------------------------------------------------------------------------
    {
        let sub = tmp.path().join("win_drive_map");
        let srv = ControlledSftpGuard::start(
            &sub,
            "all",
            "windows_drive_mapped",
            "/documents",
            "/D:/sftp_chroot/documents",
            true,
        )?;
        fs::create_dir_all(srv.storage_root.join("documents/课题"))?;
        let cfg = sub.join("cfg.json");
        fs::write(
            &cfg,
            serde_json::to_vec_pretty(&json!({
                "backend": "sftp",
                "options": {
                    "endpoint": format!("sftp://127.0.0.1:{}", srv.port),
                    "root": "/documents/课题",
                    "sftp_mapping_root": "/documents",
                    "ssh_mapping_root": "/D:/sftp_chroot/documents",
                    "known_hosts": srv.known_hosts,
                },
                "credentials": { "user": "U", "password": "P" }
            }))?,
        )?;
        let creds = CliCreds {
            envs: vec![
                ("U".into(), srv.user.clone()),
                ("P".into(), srv.password.clone()),
            ],
        };
        let loc = sub.join("loc");
        let st = sub.join("st");
        fs::create_dir_all(&loc)?;
        fs::create_dir_all(&st)?;
        fs::write(loc.join("win_mapped.txt"), b"WIN_DRIVE_MAPPED_BYTES")?;

        let r = run_cloudsync(
            &[
                "direct",
                "--root",
                loc.to_str().unwrap(),
                "--state",
                st.to_str().unwrap(),
                "--storage",
                cfg.to_str().unwrap(),
                "--initialize",
                "--sync-bidirectional",
                "--once",
            ],
            &creds,
            &tdir,
        )?;
        ensure!(r.code == 0, "windows_drive_mapped failed: {}", r.stderr);
        let caps = parse_prefixed_json(&r.stdout, "SYNC SFTP CAPABILITIES")?;
        assert_eq!(
            caps["mapping"]["ssh_mapped_root"].as_str(),
            Some("/D:/sftp_chroot/documents/课题")
        );
        assert_eq!(
            fs::read(srv.storage_root.join("documents/课题/files/win_mapped.txt"))?,
            b"WIN_DRIVE_MAPPED_BYTES"
        );
    }

    // -------------------------------------------------------------------------
    // B. Extension fallbacks: `bad_statvfs`, `no_copy_no_statvfs`, `no_posix_rename`
    // -------------------------------------------------------------------------
    {
        let sub = tmp.path().join("bad_statvfs");
        let srv = ControlledSftpGuard::start(
            &sub,
            "bad_statvfs",
            "synology_volume1",
            "/documents",
            "/volume1/share",
            false,
        )?;
        fs::create_dir_all(srv.storage_root.join("documents/vol"))?;
        let cfg = sub.join("cfg.json");
        fs::write(
            &cfg,
            serde_json::to_vec_pretty(&json!({
                "backend": "sftp",
                "options": {
                    "endpoint": format!("sftp://127.0.0.1:{}", srv.port),
                    "root": "/documents/vol",
                    "sftp_mapping_root": "/documents",
                    "ssh_mapping_root": "/volume1/share",
                    "known_hosts": srv.known_hosts,
                },
                "credentials": { "user": "U", "password": "P" }
            }))?,
        )?;
        let creds = CliCreds {
            envs: vec![
                ("U".into(), srv.user.clone()),
                ("P".into(), srv.password.clone()),
            ],
        };
        let loc = sub.join("loc");
        let st = sub.join("st");
        fs::create_dir_all(&loc)?;
        fs::create_dir_all(&st)?;
        fs::write(loc.join("f.txt"), b"BAD_STATVFS_SAFE")?;
        let r = run_cloudsync(
            &[
                "direct",
                "--root",
                loc.to_str().unwrap(),
                "--state",
                st.to_str().unwrap(),
                "--storage",
                cfg.to_str().unwrap(),
                "--initialize",
                "--sync-bidirectional",
                "--once",
            ],
            &creds,
            &tdir,
        )?;
        ensure!(r.code == 0, "bad_statvfs sync failed: {}", r.stderr);
        let caps = parse_prefixed_json(&r.stdout, "SYNC SFTP CAPABILITIES")?;
        assert_eq!(caps["statvfs"], true);
        assert!(
            caps.get("capacity_bytes").is_none(),
            "corrupt bavail > blocks statvfs must not publish bogus capacity_bytes: {caps}"
        );
        assert_eq!(
            fs::read(srv.storage_root.join("documents/vol/files/f.txt"))?,
            b"BAD_STATVFS_SAFE"
        );
    }

    {
        let sub = tmp.path().join("no_copy");
        let srv = ControlledSftpGuard::start(
            &sub,
            "no_copy_no_statvfs",
            "synology_volume1",
            "/documents",
            "/volume1/share",
            false,
        )?;
        fs::create_dir_all(srv.storage_root.join("documents/vol"))?;
        let cfg = sub.join("cfg.json");
        fs::write(
            &cfg,
            serde_json::to_vec_pretty(&json!({
                "backend": "sftp",
                "options": {
                    "endpoint": format!("sftp://127.0.0.1:{}", srv.port),
                    "root": "/documents/vol",
                    "sftp_mapping_root": "/documents",
                    "ssh_mapping_root": "/volume1/share",
                    "known_hosts": srv.known_hosts,
                },
                "credentials": { "user": "U", "password": "P" }
            }))?,
        )?;
        let creds = CliCreds {
            envs: vec![
                ("U".into(), srv.user.clone()),
                ("P".into(), srv.password.clone()),
            ],
        };
        let loc = sub.join("loc");
        let st = sub.join("st");
        fs::create_dir_all(&loc)?;
        fs::create_dir_all(&st)?;
        fs::write(loc.join("orig.txt"), b"FALLBACK_V1_BYTES")?;
        let r0 = run_cloudsync(
            &[
                "direct",
                "--root",
                loc.to_str().unwrap(),
                "--state",
                st.to_str().unwrap(),
                "--storage",
                cfg.to_str().unwrap(),
                "--initialize",
                "--sync-bidirectional",
                "--delete-local",
                "--delete-remote",
                "--once",
            ],
            &creds,
            &tdir,
        )?;
        ensure!(r0.code == 0, "no_copy init failed: {}", r0.stderr);
        let caps = parse_prefixed_json(&r0.stdout, "SYNC SFTP CAPABILITIES")?;
        assert_eq!(caps["copy_data"], false);
        assert_eq!(caps["statvfs"], false);
        assert_eq!(caps["posix_rename"], true);

        // Update + Rename still succeed via stream fallback with 0 server copy-data calls
        fs::write(loc.join("orig.txt"), b"FALLBACK_V2_BYTES")?;
        let r1 = run_cloudsync(
            &[
                "direct",
                "--root",
                loc.to_str().unwrap(),
                "--state",
                st.to_str().unwrap(),
                "--storage",
                cfg.to_str().unwrap(),
                "--sync-bidirectional",
                "--delete-local",
                "--delete-remote",
                "--once",
            ],
            &creds,
            &tdir,
        )?;
        ensure!(r1.code == 0, "no_copy update failed: {}", r1.stderr);
        fs::rename(loc.join("orig.txt"), loc.join("moved.txt"))?;
        let r2 = run_cloudsync(
            &[
                "direct",
                "--root",
                loc.to_str().unwrap(),
                "--state",
                st.to_str().unwrap(),
                "--storage",
                cfg.to_str().unwrap(),
                "--sync-bidirectional",
                "--delete-local",
                "--delete-remote",
                "--once",
            ],
            &creds,
            &tdir,
        )?;
        ensure!(r2.code == 0, "no_copy rename failed: {}", r2.stderr);
        let sum = parse_prefixed_json(&r2.stdout, "SYNC SUMMARY")?;
        assert_eq!(sum["sftp_server_copies"].as_u64(), Some(0));
        let m = srv.read_metrics()?;
        assert_eq!(m["copy_data_calls"].as_u64(), Some(0));
        assert_eq!(
            fs::read(srv.storage_root.join("documents/vol/files/moved.txt"))?,
            b"FALLBACK_V2_BYTES"
        );
    }

    {
        let sub = tmp.path().join("no_posix_rename");
        let srv = ControlledSftpGuard::start(
            &sub,
            "no_posix_rename",
            "standard",
            "/",
            "/",
            false,
        )?;
        fs::create_dir_all(srv.storage_root.join("vol"))?;
        let cfg = sub.join("cfg.json");
        fs::write(
            &cfg,
            serde_json::to_vec_pretty(&json!({
                "backend": "sftp",
                "options": {
                    "endpoint": format!("sftp://127.0.0.1:{}", srv.port),
                    "root": "/vol",
                    "known_hosts": srv.known_hosts,
                },
                "credentials": { "user": "U", "password": "P" }
            }))?,
        )?;
        let creds = CliCreds {
            envs: vec![
                ("U".into(), srv.user.clone()),
                ("P".into(), srv.password.clone()),
            ],
        };
        let loc = sub.join("loc");
        let st = sub.join("st");
        fs::create_dir_all(&loc)?;
        fs::create_dir_all(&st)?;
        fs::write(loc.join("doc.txt"), b"INITIAL_V1_NO_OVERWRITE")?;
        let r0 = run_cloudsync(
            &[
                "direct",
                "--root",
                loc.to_str().unwrap(),
                "--state",
                st.to_str().unwrap(),
                "--storage",
                cfg.to_str().unwrap(),
                "--initialize",
                "--once",
            ],
            &creds,
            &tdir,
        )?;
        ensure!(r0.code == 0, "no_posix_rename create failed: {}", r0.stderr);
        assert_eq!(
            fs::read(srv.storage_root.join("vol/files/doc.txt"))?,
            b"INITIAL_V1_NO_OVERWRITE"
        );

        // Overwrite without posix-rename MUST fail closed and preserve remote original untouched!
        fs::write(loc.join("doc.txt"), b"ATTEMPTED_OVERWRITE_V2")?;
        let r1 = run_cloudsync(
            &[
                "direct",
                "--root",
                loc.to_str().unwrap(),
                "--state",
                st.to_str().unwrap(),
                "--storage",
                cfg.to_str().unwrap(),
                "--once",
            ],
            &creds,
            &tdir,
        )?;
        assert_ne!(r1.code, 0, "overwrite without posix-rename must be refused");
        assert_eq!(
            fs::read(srv.storage_root.join("vol/files/doc.txt"))?,
            b"INITIAL_V1_NO_OVERWRITE"
        );
        assert_eq!(fs::read(loc.join("doc.txt"))?, b"ATTEMPTED_OVERWRITE_V2");
    }

    // -------------------------------------------------------------------------
    // C. Symlink file (`S_IFLNK`), symlink dir (`S_IFLNK`), and stealth bind-dir (`S_IFDIR` escaping `/volume1`)
    // -------------------------------------------------------------------------
    {
        let sub = tmp.path().join("escapes");
        let srv = ControlledSftpGuard::start(
            &sub,
            "all",
            "synology_volume1",
            "/documents",
            "/volume1/share",
            false,
        )?;
        let rem_proj = srv.storage_root.join("documents/课题");
        fs::create_dir_all(&rem_proj)?;
        fs::write(
            srv.outside_root.join("secret.txt"),
            b"STEALTH_BIND_CANARY_DO_NOT_READ",
        )?;

        let cfg = sub.join("cfg.json");
        fs::write(
            &cfg,
            serde_json::to_vec_pretty(&json!({
                "backend": "sftp",
                "options": {
                    "endpoint": format!("sftp://127.0.0.1:{}", srv.port),
                    "root": "/documents/课题",
                    "sftp_mapping_root": "/documents",
                    "ssh_mapping_root": "/volume1/share",
                    "known_hosts": srv.known_hosts,
                },
                "credentials": { "user": "U", "password": "P" }
            }))?,
        )?;
        let creds = CliCreds {
            envs: vec![
                ("U".into(), srv.user.clone()),
                ("P".into(), srv.password.clone()),
            ],
        };
        let loc = sub.join("loc");
        let st = sub.join("st");
        fs::create_dir_all(&loc)?;
        fs::create_dir_all(&st)?;
        fs::write(loc.join("ok.txt"), b"OK")?;
        let r0 = run_cloudsync(
            &[
                "direct",
                "--root",
                loc.to_str().unwrap(),
                "--state",
                st.to_str().unwrap(),
                "--storage",
                cfg.to_str().unwrap(),
                "--initialize",
                "--sync-bidirectional",
                "--once",
            ],
            &creds,
            &tdir,
        )?;
        ensure!(r0.code == 0, "escapes baseline init failed: {}", r0.stderr);

        for marker in [
            "__escape_symlink_file_marker__",
            "__escape_symlink_dir_marker__",
            "__escape_bind_dir_marker__",
        ] {
            let mpath = rem_proj.join("files").join(marker);
            fs::write(&mpath, b"m")?;
            let res = run_cloudsync(
                &[
                    "direct",
                    "--root",
                    loc.to_str().unwrap(),
                    "--state",
                    st.to_str().unwrap(),
                    "--storage",
                    cfg.to_str().unwrap(),
                    "--sync-bidirectional",
                    "--once",
                ],
                &creds,
                &tdir,
            )?;
            fs::remove_file(&mpath)?;
            assert_ne!(
                res.code, 0,
                "escape marker {marker} must be rejected fail-closed"
            );
            assert!(!loc.join("__escape_symlink_file__").exists());
            assert!(!loc.join("__escape_symlink_dir__").exists());
            assert!(!loc.join("__escape_bind_dir__/secret.txt").exists());
        }
        assert_eq!(
            fs::read(srv.outside_root.join("secret.txt"))?,
            b"STEALTH_BIND_CANARY_DO_NOT_READ"
        );
        let metrics = srv.read_metrics()?;
        assert!(metrics["escape_intercepts"].as_u64().unwrap_or(0) >= 3);
    }
    Ok(())
}

#[test]
#[ignore = "requires an isolated Windows OpenSSH or AsyncSSH test instance"]
fn w29_sftp_disconnect_reconnect_and_identity_change_rejection() -> Result<()> {
    let tmp = tempfile::Builder::new()
        .prefix("w29-sftp-reconn-")
        .tempdir()?;
    let tdir = tmp.path().join("t");
    fs::create_dir_all(&tdir)?;

    // -------------------------------------------------------------------------
    // 1) Real Windows OpenSSH (`sshd.exe`) daemon stop & restart reconnect + host-key rotation rejection
    // -------------------------------------------------------------------------
    {
        let sub = tmp.path().join("openssh_reconn");
        let mut srv = OpenSshServerGuard::start(&sub)?;
        let remote_root = srv.storage_dir.join("reconn_vol");
        fs::create_dir_all(&remote_root)?;

        let cfg = sub.join("cfg.json");
        fs::write(
            &cfg,
            serde_json::to_vec_pretty(&json!({
                "backend": "sftp",
                "options": {
                    "endpoint": format!("sftp://127.0.0.1:{}", srv.port),
                    "root": srv.sftp_drive_root("reconn_vol"),
                    "known_hosts": srv.known_hosts,
                },
                "credentials": {
                    "user": "CS_W29_OSSH_USER",
                    "private_key": "CS_W29_OSSH_KEY",
                }
            }))?,
        )?;
        let creds = CliCreds {
            envs: vec![
                ("CS_W29_OSSH_USER".into(), srv.current_user.clone()),
                (
                    "CS_W29_OSSH_KEY".into(),
                    srv.user_key.to_string_lossy().into_owned(),
                ),
            ],
        };
        let loc = sub.join("loc");
        let st = sub.join("st");
        fs::create_dir_all(&loc)?;
        fs::create_dir_all(&st)?;
        fs::write(loc.join("before.txt"), b"BEFORE_OPENSSH_RESTART")?;

        let init = run_cloudsync(
            &[
                "direct",
                "--root",
                loc.to_str().unwrap(),
                "--state",
                st.to_str().unwrap(),
                "--storage",
                cfg.to_str().unwrap(),
                "--initialize",
                "--sync-bidirectional",
                "--delete-local",
                "--delete-remote",
                "--once",
            ],
            &creds,
            &tdir,
        )?;
        ensure!(init.code == 0, "OpenSSH reconnect init failed: {}", init.stderr);

        let out_p = sub.join("daemon.out");
        let err_p = sub.join("daemon.err");
        let mut cmd = Command::new(cloudsync_exe());
        cmd.args([
            "direct",
            "--root",
            loc.to_str().unwrap(),
            "--state",
            st.to_str().unwrap(),
            "--storage",
            cfg.to_str().unwrap(),
            "--sync-bidirectional",
            "--delete-local",
            "--delete-remote",
            "--interval",
            "1",
        ])
        .env("CLOUDSYNC_USN_ACCESS", "off")
        .env("TEMP", &tdir)
        .env("TMP", &tdir)
        .stdout(Stdio::from(fs::File::create(&out_p)?))
        .stderr(Stdio::from(fs::File::create(&err_p)?));
        for (k, v) in &creds.envs {
            cmd.env(k, v);
        }
        let mut daemon = DaemonGuard::new(cmd.spawn()?);

        // Wait for initial SYNC OK
        let dl = Instant::now() + Duration::from_secs(60);
        while !fs::read_to_string(&out_p).unwrap_or_default().contains("SYNC OK") {
            ensure!(Instant::now() < dl, "timeout waiting for initial SYNC OK");
            std::thread::sleep(Duration::from_millis(100));
        }

        // Kill and restart real OpenSSH sshd.exe on the exact same port & host key!
        srv.restart_daemon()?;
        fs::write(loc.join("after_restart_l.txt"), b"LOCAL_AFTER_SSHD_RESTART")?;
        fs::write(
            remote_root.join("files/after_restart_r.txt"),
            b"REMOTE_AFTER_SSHD_RESTART",
        )?;

        let dl2 = Instant::now() + Duration::from_secs(25);
        while !(remote_root.join("files/after_restart_l.txt").exists()
            && loc.join("after_restart_r.txt").exists())
        {
            ensure!(
                Instant::now() < dl2,
                "OpenSSH automatic reconnect timeout:\nout={}\nerr={}",
                fs::read_to_string(&out_p).unwrap_or_default(),
                fs::read_to_string(&err_p).unwrap_or_default()
            );
            std::thread::sleep(Duration::from_millis(150));
        }
        assert_eq!(
            fs::read(remote_root.join("files/after_restart_l.txt"))?,
            b"LOCAL_AFTER_SSHD_RESTART"
        );
        assert_eq!(
            fs::read(loc.join("after_restart_r.txt"))?,
            b"REMOTE_AFTER_SSHD_RESTART"
        );

        // Now rotate sshd host key (AND append rotated key to known_hosts so known_hosts would pass,
        // proving reconnect STILL pins the original session's exact host_binding!)
        srv.restart_with_new_host_key(&sub)?;
        let rotated_pub = fs::read_to_string(format!("{}.pub", srv.host_key.display()))?;
        let rparts: Vec<&str> = rotated_pub.split_whitespace().collect();
        let mut kh_text = fs::read_to_string(&srv.known_hosts)?;
        kh_text.push_str(&format!(
            "[127.0.0.1]:{} {} {}\n",
            srv.port, rparts[0], rparts[1]
        ));
        fs::write(&srv.known_hosts, kh_text)?;
        fs::write(loc.join("must_not_send.txt"), b"BLOCKED_BY_HOST_PIN")?;

        let dl3 = Instant::now() + Duration::from_secs(20);
        while !fs::read_to_string(&err_p)
            .unwrap_or_default()
            .contains("SFTP_HOST_IDENTITY_REJECTED")
        {
            ensure!(
                Instant::now() < dl3,
                "expected SFTP_HOST_IDENTITY_REJECTED on rotated host key:\nerr={}",
                fs::read_to_string(&err_p).unwrap_or_default()
            );
            std::thread::sleep(Duration::from_millis(120));
        }
        assert!(!remote_root.join("files/must_not_send.txt").exists());
        fs::write(st.join("stop.request"), "stop")?;
        let _ = daemon.wait()?;
    }

    if hosted_openssh_only() { return Ok(()); }

    // -------------------------------------------------------------------------
    // 2) Controllable AsyncSSH `/volume1` mapped live TCP abort & automatic reconnect
    // -------------------------------------------------------------------------
    {
        let sub = tmp.path().join("ctrl_reconn");
        let srv = ControlledSftpGuard::start(
            &sub,
            "all",
            "synology_volume1",
            "/documents",
            "/volume1/share",
            false,
        )?;
        let rem_proj = srv.storage_root.join("documents/课题");
        fs::create_dir_all(&rem_proj)?;
        let cfg = sub.join("cfg.json");
        fs::write(
            &cfg,
            serde_json::to_vec_pretty(&json!({
                "backend": "sftp",
                "options": {
                    "endpoint": format!("sftp://127.0.0.1:{}", srv.port),
                    "root": "/documents/课题",
                    "sftp_mapping_root": "/documents",
                    "ssh_mapping_root": "/volume1/share",
                    "known_hosts": srv.known_hosts,
                },
                "credentials": { "user": "U", "password": "P" }
            }))?,
        )?;
        let creds = CliCreds {
            envs: vec![
                ("U".into(), srv.user.clone()),
                ("P".into(), srv.password.clone()),
            ],
        };
        let loc = sub.join("loc");
        let st = sub.join("st");
        fs::create_dir_all(&loc)?;
        fs::create_dir_all(&st)?;
        fs::write(loc.join("init.txt"), b"INIT_VOL1")?;
        let r0 = run_cloudsync(
            &[
                "direct",
                "--root",
                loc.to_str().unwrap(),
                "--state",
                st.to_str().unwrap(),
                "--storage",
                cfg.to_str().unwrap(),
                "--initialize",
                "--sync-bidirectional",
                "--once",
            ],
            &creds,
            &tdir,
        )?;
        ensure!(r0.code == 0, "ctrl reconnect init failed");

        let out_p = sub.join("c.out");
        let err_p = sub.join("c.err");
        let mut cmd = Command::new(cloudsync_exe());
        cmd.args([
            "direct",
            "--root",
            loc.to_str().unwrap(),
            "--state",
            st.to_str().unwrap(),
            "--storage",
            cfg.to_str().unwrap(),
            "--sync-bidirectional",
            "--interval",
            "1",
        ])
        .env("CLOUDSYNC_USN_ACCESS", "off")
        .env("TEMP", &tdir)
        .env("TMP", &tdir)
        .stdout(Stdio::from(fs::File::create(&out_p)?))
        .stderr(Stdio::from(fs::File::create(&err_p)?));
        for (k, v) in &creds.envs {
            cmd.env(k, v);
        }
        let mut daemon = DaemonGuard::new(cmd.spawn()?);
        let dl = Instant::now() + Duration::from_secs(60);
        while !fs::read_to_string(&out_p).unwrap_or_default().contains("SYNC OK") {
            ensure!(Instant::now() < dl, "timeout waiting for ctrl SYNC OK");
            std::thread::sleep(Duration::from_millis(100));
        }

        srv.drop_active_connections(1)?;
        std::thread::sleep(Duration::from_millis(300));
        fs::write(loc.join("post_drop.txt"), b"RECONNECTED_VOL1_BYTES")?;
        let dl2 = Instant::now() + Duration::from_secs(25);
        while !rem_proj.join("files/post_drop.txt").exists() {
            ensure!(Instant::now() < dl2, "ctrl reconnect sync timeout");
            std::thread::sleep(Duration::from_millis(120));
        }
        fs::write(st.join("stop.request"), "stop")?;
        let _ = daemon.wait()?;
        assert_eq!(
            fs::read(rem_proj.join("files/post_drop.txt"))?,
            b"RECONNECTED_VOL1_BYTES"
        );
        let m = srv.read_metrics()?;
        assert!(m["forced_aborts"].as_u64().unwrap_or(0) >= 1);
    }
    Ok(())
}

#[test]
#[ignore = "requires an isolated Windows OpenSSH or AsyncSSH test instance"]
fn w29_sftp_openssh_full_general_matrix_end_to_end() -> Result<()> {
    let tmp = tempfile::Builder::new()
        .prefix("w29-sftp-ossh-matrix-")
        .tempdir()?;
    let srv = OpenSshServerGuard::start(tmp.path())?;
    let remote_phys = srv.storage_dir.join("matrix_root");
    fs::create_dir_all(&remote_phys)?;

    let cfg = tmp.path().join("openssh_matrix.json");
    fs::write(
        &cfg,
        serde_json::to_vec_pretty(&json!({
            "backend": "sftp",
            "options": {
                "endpoint": format!("sftp://127.0.0.1:{}", srv.port),
                "root": srv.sftp_drive_root("matrix_root"),
                "known_hosts": srv.known_hosts,
            },
            "credentials": {
                "user": "CS_W29_OSSH_USER",
                "private_key": "CS_W29_OSSH_KEY",
            }
        }))?,
    )?;
    let creds = CliCreds {
        envs: vec![
            ("CS_W29_OSSH_USER".into(), srv.current_user.clone()),
            (
                "CS_W29_OSSH_KEY".into(),
                srv.user_key.to_string_lossy().into_owned(),
            ),
        ],
    };

    let caps = execute_full_general_matrix(
        &tmp.path().join("case"),
        &cfg,
        &remote_phys,
        &creds,
        true,
    )?;
    assert_eq!(caps["native_session"], true);
    assert_eq!(caps["copy_data"], true);
    assert_eq!(caps["statvfs"], true);
    assert_eq!(caps["posix_rename"], true);
    assert_eq!(caps["fsync"], true);
    Ok(())
}

#[test]
#[ignore = "requires an isolated Windows OpenSSH or AsyncSSH test instance"]
fn w29_sftp_controlled_volume1_full_general_matrix_end_to_end() -> Result<()> {
    let tmp = tempfile::Builder::new()
        .prefix("w29-sftp-vol1-matrix-")
        .tempdir()?;
    let srv = ControlledSftpGuard::start(
        tmp.path(),
        "all",
        "synology_volume1",
        "/documents",
        "/volume1/share",
        false,
    )?;
    let remote_phys = srv.storage_root.join("documents/课题矩阵");
    fs::create_dir_all(&remote_phys)?;

    let cfg = tmp.path().join("vol1_matrix.json");
    fs::write(
        &cfg,
        serde_json::to_vec_pretty(&json!({
            "backend": "sftp",
            "options": {
                "endpoint": format!("sftp://127.0.0.1:{}", srv.port),
                "root": "/documents/课题矩阵",
                "sftp_mapping_root": "/documents",
                "ssh_mapping_root": "/volume1/share",
                "known_hosts": srv.known_hosts,
            },
            "credentials": { "user": "U", "password": "P" }
        }))?,
    )?;
    let creds = CliCreds {
        envs: vec![
            ("U".into(), srv.user.clone()),
            ("P".into(), srv.password.clone()),
        ],
    };

    let caps = execute_full_general_matrix(
        &tmp.path().join("case"),
        &cfg,
        &remote_phys,
        &creds,
        true,
    )?;
    assert_eq!(caps["native_session"], true);
    assert_eq!(
        caps["mapping"]["canonical_root"].as_str(),
        Some("/volume1/share/课题矩阵")
    );
    let metrics = srv.read_metrics()?;
    assert!(
        metrics["copy_data_calls"].as_u64().unwrap_or(0) >= 2,
        "expected wire copy_data_calls >= 2 in controlled server metrics, got {metrics}"
    );
    assert!(
        metrics["copy_data_bytes"].as_u64().unwrap_or(0) > 0,
        "expected wire copy_data_bytes > 0 in controlled server metrics, got {metrics}"
    );
    assert!(
        metrics["statvfs_calls"].as_u64().unwrap_or(0) >= 1,
        "expected wire statvfs_calls >= 1 in controlled server metrics, got {metrics}"
    );
    Ok(())
}

#[test]
#[ignore = "requires an isolated Windows OpenSSH or AsyncSSH test instance"]
fn w29_sftp_f0_universal_matrix_openssh_and_volume1() -> Result<()> {
    use w29_direct_support::{run_universal_direct_matrix, DirectMatrixParams};

    let tmp = tempfile::Builder::new()
        .prefix("w29-sftp-f0-univ-")
        .tempdir()?;
    let receipt_out_dir = std::env::var_os("W29_SFTP_RECEIPT_DIR").map(PathBuf::from);
    if let Some(ref d) = receipt_out_dir {
        fs::create_dir_all(d)?;
    }

    // 1) F0 Universal Matrix on Real Microsoft-signed Windows OpenSSH (`sshd.exe` + `sftp-server.exe`)
    {
        let sub = tmp.path().join("f0_openssh");
        let srv = OpenSshServerGuard::start(&sub)?;
        fs::create_dir_all(srv.storage_dir.join("f0_openssh_root"))?;
        let u_env = format!("CS_W29_F0_OSSH_U_{}", srv.port);
        let k_env = format!("CS_W29_F0_OSSH_K_{}", srv.port);
        std::env::set_var(&u_env, &srv.current_user);
        std::env::set_var(&k_env, srv.user_key.to_string_lossy().as_ref());

        let cfg_path = sub.join("openssh_storage.json");
        fs::write(
            &cfg_path,
            serde_json::to_vec_pretty(&json!({
                "backend": "sftp",
                "options": {
                    "endpoint": format!("sftp://127.0.0.1:{}", srv.port),
                    "root": srv.sftp_drive_root("f0_openssh_root"),
                    "known_hosts": srv.known_hosts,
                },
                "credentials": {
                    "user": u_env,
                    "private_key": k_env,
                }
            }))?,
        )?;
        let extra = BTreeMap::from([
            (u_env.clone(), srv.current_user.clone()),
            (k_env.clone(), srv.user_key.to_string_lossy().into_owned()),
        ]);
        let receipt = run_universal_direct_matrix(&DirectMatrixParams {
            backend_label: "sftp-openssh-windows-9.5p2".into(),
            storage_config_path: cfg_path,
            verify_storage_config_path: None,
            cloudsync_bin: cloudsync_exe(),
            scratch_dir: sub.join("scratch"),
            extra_env: extra,
        })?;
        std::env::remove_var(&u_env);
        std::env::remove_var(&k_env);

        assert_eq!(receipt.total_stages, 8);
        assert_eq!(receipt.passed_stages, 8);
        assert!(
            receipt.total_sftp_server_copies_observed >= 1,
            "expected OpenSSH sftp_server_copies >= 1 in F0 universal matrix, got {}",
            receipt.total_sftp_server_copies_observed
        );
        if let Some(ref d) = receipt_out_dir {
            fs::write(
                d.join("w29-sftp-openssh-universal-matrix-receipt.json"),
                serde_json::to_vec_pretty(&receipt)?,
            )?;
        }
    }

    // 2) F0 Universal Matrix on Simulated Synology `/volume1` Dual-Namespace Controllable SFTP Server
    {
        let sub = tmp.path().join("f0_volume1");
        let srv = ControlledSftpGuard::start(
            &sub,
            "all",
            "synology_volume1",
            "/documents",
            "/volume1/share",
            false,
        )?;
        fs::create_dir_all(srv.storage_root.join("documents/f0_vol1_root"))?;
        let u_env = format!("CS_W29_F0_VOL1_U_{}", srv.port);
        let p_env = format!("CS_W29_F0_VOL1_P_{}", srv.port);
        std::env::set_var(&u_env, &srv.user);
        std::env::set_var(&p_env, &srv.password);

        let cfg_path = sub.join("vol1_storage.json");
        fs::write(
            &cfg_path,
            serde_json::to_vec_pretty(&json!({
                "backend": "sftp",
                "options": {
                    "endpoint": format!("sftp://127.0.0.1:{}", srv.port),
                    "root": "/documents/f0_vol1_root",
                    "sftp_mapping_root": "/documents",
                    "ssh_mapping_root": "/volume1/share",
                    "known_hosts": srv.known_hosts,
                },
                "credentials": {
                    "user": u_env,
                    "password": p_env,
                }
            }))?,
        )?;
        let extra = BTreeMap::from([
            (u_env.clone(), srv.user.clone()),
            (p_env.clone(), srv.password.clone()),
        ]);
        let receipt = run_universal_direct_matrix(&DirectMatrixParams {
            backend_label: "sftp-simulated-synology-volume1-asyncssh".into(),
            storage_config_path: cfg_path,
            verify_storage_config_path: None,
            cloudsync_bin: cloudsync_exe(),
            scratch_dir: sub.join("scratch"),
            extra_env: extra,
        })?;
        std::env::remove_var(&u_env);
        std::env::remove_var(&p_env);

        assert_eq!(receipt.total_stages, 8);
        assert_eq!(receipt.passed_stages, 8);
        assert!(receipt.total_sftp_server_copies_observed >= 1);
        let metrics = srv.read_metrics()?;
        assert!(metrics["copy_data_calls"].as_u64().unwrap_or(0) >= 2);
        assert!(metrics["statvfs_calls"].as_u64().unwrap_or(0) >= 1);
        if let Some(ref d) = receipt_out_dir {
            fs::write(
                d.join("w29-sftp-simulated-volume1-universal-matrix-receipt.json"),
                serde_json::to_vec_pretty(&receipt)?,
            )?;
            fs::write(
                d.join("w29-sftp-simulated-volume1-wire-telemetry.json"),
                serde_json::to_vec_pretty(&metrics)?,
            )?;
        }
    }
    Ok(())
}
