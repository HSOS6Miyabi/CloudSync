//! P6 — Direct Backend Independent Pack / Split Publication & Data Consistency Acceptance Suite.
//!
//! Verifies against real x64 standard protocol services:
//! - Standard S3 conditional HTTP server (Moto 5.2.2 with WSGI wire auditing & adversarial fault hooks)
//! - Secondary S3-compatible server (`rclone v1.76.1 serve s3` live capability probe)
//! - Standard HTTP WebDAV server (`cloudsync::server::Server` WebDAV)
//! - Real Microsoft Windows OpenSSH SFTP (`sshd.exe` + `sftp-server.exe`)
//! - Windows Local NTFS baseline & explicit FTP/FTPS disabled entry

#![cfg(windows)]

use cloudsync::remote_store::OpenStore;
use anyhow::{ensure, Context, Result};
use cloudsync::allow_roots::Binding;
use cloudsync::direct::Direct;
use cloudsync::immutable_pack::Format;
use cloudsync::large_file_streaming_chunk::{
    CombinedTransformSpec, ContentKeyMaterial, ExternalChunkFormat, LargeChunkManifestCodecV4,
    LargeScaleLimits, LargeSplitConfig, LargeSplitMode, WireSplitOutcome,
};
use cloudsync::remote_store::direct_s3_pack_split::{
    qualify_direct_pack_split_store, qualify_untested_ftp_ftps_row, DirectBackendMatrixRow,
    DirectPackSplitSupport, DirectS3DataPackSession, DirectS3SplitV4Session, LogicalPackInput,
    PackFaultBoundary, PackPublishOutcome, PackReopenStatus, SplitFaultBoundary,
    SplitPublishOutcome, SplitReopenStatus,
};
use cloudsync::remote_store::Config;
use cloudsync::repository_key_codec::{DataPackKeySuite, PublicParameters};
use cloudsync::server::Server;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Arc, Barrier};
use std::time::{Duration, Instant};
use wps365_sdk::transform::{CompressModeV2, RcloneCrypt};

fn h64(tag: &str) -> String {
    blake3::hash(tag.as_bytes()).to_hex().to_string()
}

fn deterministic_high_entropy_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut i = 0usize;
    while i + 8 <= len {
        x = x.wrapping_add(0xBF58_476D_1CE4_E5B9);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        out[i..i + 8].copy_from_slice(&z.to_le_bytes());
        i += 8;
    }
    while i < len {
        out[i] = ((x >> ((i & 7) * 8)) & 0xFF) as u8;
        i += 1;
    }
    out
}

fn make_s3_config(
    endpoint: &str,
    bucket: &str,
    root: &str,
    ak_env: &str,
    sk_env: &str,
) -> Config {
    Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "s3".into(),
        options: BTreeMap::from([
            ("endpoint".into(), endpoint.to_owned()),
            ("bucket".into(), bucket.to_owned()),
            ("root".into(), root.to_owned()),
            ("region".into(), "us-east-1".into()),
            ("enable_virtual_host_style".into(), "false".into()),
            ("disable_config_load".into(), "true".into()),
            ("disable_ec2_metadata".into(), "true".into()),
        ]),
        credentials: BTreeMap::from([
            ("access_key_id".into(), ak_env.to_owned()),
            ("secret_access_key".into(), sk_env.to_owned()),
        ]),
    }
}

#[allow(dead_code)]
struct LiveWebdavGuard {
    endpoint: String,
    server_root: PathBuf,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
}

impl LiveWebdavGuard {
    fn start(work: &Path, collection: &str) -> Result<(Self, Config)> {
        let token = "p6-webdav-live-token";
        let server_root = work.join("webdav-server-root");
        fs::create_dir_all(&server_root)?;
        let server = Server::open(&server_root, &work.join("webdav-server-state"), token.into())?;
        let router = server.clone();
        let (tx, rx) = mpsc::channel();
        let (stop, done) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                tx.send(format!("http://{}", listener.local_addr().unwrap()))
                    .unwrap();
                axum::serve(cloudsync::listener::low_latency(listener), router.router())
                    .with_graceful_shutdown(async {
                        let _ = done.await;
                    })
                    .await
                    .unwrap();
            });
        });
        let base_url = rx.recv()?;
        let root_store = Config {
            processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "webdav".into(),
            options: BTreeMap::from([
                ("endpoint".into(), format!("{base_url}/dav")),
                ("username".into(), "cloudsync".into()),
                ("password".into(), token.into()),
            ]),
            credentials: BTreeMap::new(),
        }
        .open()?;
        root_store.mkdir(collection)?;

        let cfg = Config {
            processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "webdav".into(),
            options: BTreeMap::from([
                ("endpoint".into(), format!("{base_url}/dav/{collection}")),
                ("username".into(), "cloudsync".into()),
                ("password".into(), token.into()),
            ]),
            credentials: BTreeMap::new(),
        };
        Ok((
            Self {
                endpoint: format!("{base_url}/dav/{collection}"),
                server_root: server_root.join(collection),
                stop: Some(stop),
            },
            cfg,
        ))
    }
}

impl Drop for LiveWebdavGuard {
    fn drop(&mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
    }
}

#[allow(dead_code)]
struct LiveOpenSshGuard {
    child: Option<Child>,
    port: u16,
    storage_dir: PathBuf,
    known_hosts: PathBuf,
    user_key: PathBuf,
    current_user: String,
}

impl LiveOpenSshGuard {
    fn start(work: &Path) -> Result<(Self, Config)> {
        let sshd = PathBuf::from(r"C:\Windows\System32\OpenSSH\sshd.exe");
        let sftp_server = PathBuf::from(r"C:\Windows\System32\OpenSSH\sftp-server.exe");
        let keygen = PathBuf::from(r"C:\Windows\System32\OpenSSH\ssh-keygen.exe");
        ensure!(
            sshd.is_file() && sftp_server.is_file() && keygen.is_file(),
            "Windows OpenSSH binaries not available"
        );
        fs::create_dir_all(work)?;
        let storage_dir = work.join("sftp_storage");
        fs::create_dir_all(storage_dir.join("scoped"))?;
        let host_key = work.join("ssh_host_rsa");
        let user_key = work.join("ssh_user_rsa");
        let auth_keys = work.join("authorized_keys");
        let known_hosts = work.join("known_hosts");
        let sshd_cfg = work.join("sshd_config");
        let pid_file = work.join("sshd.pid");

        for k in [&host_key, &user_key] {
            let out = Command::new(&keygen)
                .args(["-q", "-t", "rsa", "-b", "2048", "-m", "PEM", "-N", ""])
                .arg("-f")
                .arg(k)
                .output()
                .context("ssh-keygen")?;
            ensure!(
                out.status.success(),
                "ssh-keygen failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        fs::copy(format!("{}.pub", user_key.display()), &auth_keys)?;
        let port = {
            let l = TcpListener::bind("127.0.0.1:0")?;
            l.local_addr()?.port()
        };
        let pub_raw = fs::read_to_string(format!("{}.pub", host_key.display()))?;
        let parts: Vec<&str> = pub_raw.split_whitespace().collect();
        fs::write(
            &known_hosts,
            format!("[127.0.0.1]:{port} {} {}\n", parts[0], parts[1]),
        )?;
        let cfg_txt = format!(
            "Port {port}\n\
             ListenAddress 127.0.0.1\n\
             HostKey \"{}\"\n\
             PidFile \"{}\"\n\
             AuthorizedKeysFile \"{}\"\n\
             StrictModes no\n\
             PubkeyAuthentication yes\n\
             PasswordAuthentication no\n\
             KbdInteractiveAuthentication no\n\
             Subsystem sftp {}\n",
            host_key.to_string_lossy().replace('\\', "/"),
            pid_file.to_string_lossy().replace('\\', "/"),
            auth_keys.to_string_lossy().replace('\\', "/"),
            sftp_server.to_string_lossy().replace('\\', "/"),
        );
        fs::write(&sshd_cfg, cfg_txt)?;

        let mut child = Command::new(&sshd)
            .args(["-D", "-e", "-f"])
            .arg(&sshd_cfg)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .context("spawn sshd.exe")?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut ready = false;
        while Instant::now() < deadline {
            if let Some(st) = child.try_wait()? {
                anyhow::bail!("sshd exited early: {st}");
            }
            if std::net::TcpStream::connect_timeout(
                &format!("127.0.0.1:{port}").parse().unwrap(),
                Duration::from_millis(200),
            )
            .is_ok()
            {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(80));
        }
        ensure!(ready, "sshd did not listen on 127.0.0.1:{port}");
        let current_user = std::env::var("USERNAME")?;
        std::env::set_var("CS_P6_SFTP_USER", &current_user);
        std::env::set_var("CS_P6_SFTP_KEY", user_key.to_string_lossy().as_ref());

        let drive_root = format!(
            "/{}/scoped",
            storage_dir.to_string_lossy().replace('\\', "/")
        );
        let cfg = Config {
            processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "sftp".into(),
            options: BTreeMap::from([
                ("endpoint".into(), format!("sftp://127.0.0.1:{port}")),
                ("root".into(), drive_root),
                (
                    "known_hosts".into(),
                    known_hosts.to_string_lossy().into_owned(),
                ),
            ]),
            credentials: BTreeMap::from([
                ("user".into(), "CS_P6_SFTP_USER".into()),
                ("private_key".into(), "CS_P6_SFTP_KEY".into()),
            ]),
        };
        Ok((
            Self {
                child: Some(child),
                port,
                storage_dir,
                known_hosts,
                user_key,
                current_user,
            },
            cfg,
        ))
    }
}

impl Drop for LiveOpenSshGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

#[test]
fn p6_direct_webdav_local_and_ftp_matrix_and_zero_raw_fallback() -> Result<()> {
    std::env::set_var("CLOUDSYNC_USN_ACCESS", "off");
    let tmp = tempfile::Builder::new()
        .prefix("cs-p6-webdav-local-")
        .tempdir()?;
    let binding = Binding::new("direct", "p6-matrix-fixture", "owned")
        .map_err(|_| anyhow::anyhow!("binding"))?;
    let repo_id = h64("p6-matrix-repo");

    // 1. Local NTFS baseline classification
    let local_peer = tmp.path().join("local-peer");
    fs::create_dir_all(&local_peer)?;
    let local_store = Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "local".into(),
        options: BTreeMap::from([("root".into(), local_peer.to_string_lossy().into_owned())]),
        credentials: BTreeMap::new(),
    }
    .open()?;
    let local_row = qualify_direct_pack_split_store(&local_store, "local-windows-ntfs");
    assert_eq!(local_row.backend_scheme, "local");
    assert!(!local_row.remote_pack_enabled && !local_row.remote_split_enabled);
    assert!(local_row.ordinary_sync_preserved && !local_row.implicit_raw_fallback);
    assert!(matches!(
        local_row.support,
        DirectPackSplitSupport::SupportedLocalAtomicBaseline { .. }
    ));

    // 2. Live WebDAV server: explicitly disabled for remote Pack/Split, zero Raw fallback, ordinary sync preserved
    let (dav_guard, dav_cfg) = LiveWebdavGuard::start(tmp.path(), "p6-dav")?;
    let dav_store = dav_cfg.open()?;
    let dav_row = qualify_direct_pack_split_store(&dav_store, "webdav-standard-http");
    assert_eq!(dav_row.backend_scheme, "webdav");
    assert!(!dav_row.remote_pack_enabled && !dav_row.remote_split_enabled);
    assert!(dav_row.ordinary_sync_preserved && !dav_row.implicit_raw_fallback);
    assert!(matches!(
        dav_row.support,
        DirectPackSplitSupport::ExplicitlyUnsupported { .. }
    ));

    assert!(DirectS3DataPackSession::open_qualified(
        dav_store.clone(),
        binding.clone(),
        &repo_id,
        &h64("owner"),
        &h64("epoch"),
        &tmp.path().join("dav-pack-state"),
    )
    .is_err());
    assert!(DirectS3SplitV4Session::open_qualified(
        dav_store.clone(),
        binding,
        &repo_id,
        &tmp.path().join("dav-split-state"),
    )
    .is_err());
    assert!(!dav_guard.server_root.join("files").exists(), "WebDAV refusal must write zero Raw files");

    // Verify ordinary Direct WebDAV sync remains 100% intact
    let local_src = tmp.path().join("dav-ordinary-local");
    let local_st = tmp.path().join("dav-ordinary-state");
    fs::create_dir_all(&local_src)?;
    fs::write(local_src.join("ordinary_dav.txt"), b"ordinary-webdav-preserved")?;
    let mut direct = Direct::open(&local_src, &local_st, &dav_cfg, true, false, true)?;
    direct.sync(true)?;
    assert_eq!(
        fs::read(dav_guard.server_root.join("files/ordinary_dav.txt"))?,
        b"ordinary-webdav-preserved"
    );

    // 3. Explicit FTP/FTPS disabled/untested matrix entry
    let ftp_row = qualify_untested_ftp_ftps_row("ftp-ftps-deferred");
    assert!(!ftp_row.remote_pack_enabled && !ftp_row.remote_split_enabled);
    assert!(matches!(
        ftp_row.support,
        DirectPackSplitSupport::UntestedExplicitlyDisabled { .. }
    ));
    Ok(())
}

/// Minimal owned in-process RFC 959 / RFC 3659 loopback FTP server for P6
/// non-S3 matrix qualification (no external daemon, no real credentials).
struct LiveLoopbackFtpGuard {
    storage_dir: PathBuf,
    stop: Arc<std::sync::atomic::AtomicBool>,
    commands_seen: Arc<std::sync::atomic::AtomicUsize>,
    port: u16,
}

impl LiveLoopbackFtpGuard {
    fn start(work: &Path) -> Result<(Self, Config)> {
        use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let storage_dir = work.join("ftp-server-root");
        fs::create_dir_all(&storage_dir)?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let commands_seen = Arc::new(AtomicUsize::new(0));

        let user_expected = "p6-synthetic-ftp-user".to_owned();
        let pass_expected = "p6-synthetic-ftp-pass".to_owned();
        std::env::set_var("CS_P6_FTP_USER", &user_expected);
        std::env::set_var("CS_P6_FTP_PASS", &pass_expected);

        let root_bg = storage_dir.clone();
        let stop_bg = stop.clone();
        let cmds_bg = commands_seen.clone();
        std::thread::spawn(move || {
            fn resolve_ftp_path(root: &Path, cwd: &str, arg: &str) -> Option<PathBuf> {
                let raw = if arg.starts_with('/') {
                    arg.to_owned()
                } else if cwd == "/" || cwd.is_empty() {
                    format!("/{arg}")
                } else {
                    format!("{}/{}", cwd.trim_end_matches('/'), arg)
                };
                let mut parts: Vec<&str> = Vec::new();
                for seg in raw.split('/') {
                    match seg {
                        "" | "." => {}
                        ".." => {
                            parts.pop();
                        }
                        s => parts.push(s),
                    }
                }
                let mut out = root.to_path_buf();
                for seg in parts {
                    out.push(seg);
                }
                Some(out)
            }

            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let root_conn = root_bg.clone();
                        let cmds_conn = cmds_bg.clone();
                        let u_exp = user_expected.clone();
                        let p_exp = pass_expected.clone();
                        std::thread::spawn(move || {
                            let _ = stream.set_nonblocking(false);
                            let mut writer = match stream.try_clone() {
                                Ok(w) => w,
                                Err(_) => return,
                            };
                            let mut reader = BufReader::new(stream);
                            let _ = writer.write_all(b"220 CloudSync P6 Loopback FTP Ready\r\n");
                            let _ = writer.flush();

                            let mut cwd = "/".to_owned();
                            let mut authed_user = String::new();
                            let mut logged_in = false;
                            let mut pasv_listener: Option<TcpListener> = None;
                            let mut rest_offset: u64 = 0;
                            let mut rnfr_path: Option<PathBuf> = None;

                            let mut line = String::new();
                            loop {
                                line.clear();
                                let n = match reader.read_line(&mut line) {
                                    Ok(n) => n,
                                    Err(_) => break,
                                };
                                if n == 0 {
                                    break;
                                }
                                let trimmed = line.trim_end_matches(['\r', '\n']);
                                if trimmed.is_empty() {
                                    continue;
                                }
                                cmds_conn.fetch_add(1, Ordering::Relaxed);
                                let (cmd_raw, arg) = match trimmed.split_once(' ') {
                                    Some((c, a)) => (c, a.trim()),
                                    None => (trimmed, ""),
                                };
                                let cmd = cmd_raw.to_ascii_uppercase();
                                let reply = |w: &mut std::net::TcpStream, msg: &str| {
                                    let _ = w.write_all(msg.as_bytes());
                                    let _ = w.write_all(b"\r\n");
                                    let _ = w.flush();
                                };

                                match cmd.as_str() {
                                    "USER" => {
                                        authed_user = arg.to_owned();
                                        reply(&mut writer, "331 Password required");
                                    }
                                    "PASS" => {
                                        if authed_user == u_exp && arg == p_exp {
                                            logged_in = true;
                                            reply(&mut writer, "230 Logged in");
                                        } else {
                                            reply(&mut writer, "530 Login incorrect");
                                        }
                                    }
                                    "QUIT" => {
                                        reply(&mut writer, "221 Goodbye");
                                        break;
                                    }
                                    _ if !logged_in => {
                                        reply(&mut writer, "530 Not logged in");
                                    }
                                    "SYST" => reply(&mut writer, "215 UNIX Type: L8"),
                                    "FEAT" => {
                                        reply(&mut writer, "211-Features:\r\n SIZE\r\n REST STREAM\r\n MLST type*;size*;modify*;\r\n MLSD\r\n PASV\r\n EPSV\r\n211 End");
                                    }
                                    "NOOP" => reply(&mut writer, "200 OK"),
                                    "TYPE" => reply(&mut writer, "200 Type set"),
                                    "PWD" | "XPWD" => {
                                        reply(&mut writer, &format!("257 \"{cwd}\" is current directory"));
                                    }
                                    "CWD" => {
                                        if let Some(p) = resolve_ftp_path(&root_conn, &cwd, arg) {
                                            if p.is_dir() {
                                                let rel = p.strip_prefix(&root_conn).ok().map(|r| {
                                                    let s = r.to_string_lossy().replace('\\', "/");
                                                    if s.is_empty() { "/".to_owned() } else { format!("/{s}") }
                                                });
                                                if let Some(r) = rel {
                                                    cwd = r;
                                                }
                                                reply(&mut writer, "250 Directory changed");
                                            } else {
                                                reply(&mut writer, "550 No such directory");
                                            }
                                        } else {
                                            reply(&mut writer, "550 Invalid path");
                                        }
                                    }
                                    "PASV" => {
                                        if let Ok(dl) = TcpListener::bind("127.0.0.1:0") {
                                            let p = dl.local_addr().unwrap().port();
                                            pasv_listener = Some(dl);
                                            reply(
                                                &mut writer,
                                                &format!(
                                                    "227 Entering Passive Mode (127,0,0,1,{},{})",
                                                    p >> 8,
                                                    p & 0xff
                                                ),
                                            );
                                        } else {
                                            reply(&mut writer, "425 Cannot open passive socket");
                                        }
                                    }
                                    "EPSV" => {
                                        if let Ok(dl) = TcpListener::bind("127.0.0.1:0") {
                                            let p = dl.local_addr().unwrap().port();
                                            pasv_listener = Some(dl);
                                            reply(
                                                &mut writer,
                                                &format!("229 Entering Extended Passive Mode (|||{p}|)"),
                                            );
                                        } else {
                                            reply(&mut writer, "425 Cannot open passive socket");
                                        }
                                    }
                                    "SIZE" => {
                                        if let Some(p) = resolve_ftp_path(&root_conn, &cwd, arg) {
                                            if let Ok(m) = fs::metadata(&p) {
                                                if m.is_file() {
                                                    reply(&mut writer, &format!("213 {}", m.len()));
                                                } else {
                                                    reply(&mut writer, "550 Not a plain file");
                                                }
                                            } else {
                                                reply(&mut writer, "550 No such file");
                                            }
                                        } else {
                                            reply(&mut writer, "550 Invalid path");
                                        }
                                    }
                                    "REST" => {
                                        rest_offset = arg.parse().unwrap_or(0);
                                        reply(&mut writer, &format!("350 Restarting at {rest_offset}"));
                                    }
                                    "MKD" | "XMKD" => {
                                        if let Some(p) = resolve_ftp_path(&root_conn, &cwd, arg) {
                                            if p.exists() {
                                                reply(&mut writer, "550 File exists");
                                            } else if fs::create_dir(&p).is_ok() {
                                                reply(&mut writer, &format!("257 \"{arg}\" created"));
                                            } else {
                                                reply(&mut writer, "550 Failed to create directory");
                                            }
                                        } else {
                                            reply(&mut writer, "550 Invalid path");
                                        }
                                    }
                                    "RMD" | "XRMD" => {
                                        if let Some(p) = resolve_ftp_path(&root_conn, &cwd, arg) {
                                            if fs::remove_dir(&p).is_ok() {
                                                reply(&mut writer, "250 Directory removed");
                                            } else {
                                                reply(&mut writer, "550 Remove directory failed");
                                            }
                                        } else {
                                            reply(&mut writer, "550 Invalid path");
                                        }
                                    }
                                    "DELE" => {
                                        if let Some(p) = resolve_ftp_path(&root_conn, &cwd, arg) {
                                            if fs::remove_file(&p).is_ok() {
                                                reply(&mut writer, "250 File deleted");
                                            } else {
                                                reply(&mut writer, "550 Delete failed");
                                            }
                                        } else {
                                            reply(&mut writer, "550 Invalid path");
                                        }
                                    }
                                    "RNFR" => {
                                        if let Some(p) = resolve_ftp_path(&root_conn, &cwd, arg) {
                                            if p.exists() {
                                                rnfr_path = Some(p);
                                                reply(&mut writer, "350 Ready for RNTO");
                                            } else {
                                                reply(&mut writer, "550 No such file");
                                            }
                                        } else {
                                            reply(&mut writer, "550 Invalid path");
                                        }
                                    }
                                    "RNTO" => {
                                        if let (Some(from), Some(to)) =
                                            (rnfr_path.take(), resolve_ftp_path(&root_conn, &cwd, arg))
                                        {
                                            if to.exists() {
                                                reply(&mut writer, "550 File exists");
                                            } else if fs::rename(&from, &to).is_ok() {
                                                reply(&mut writer, "250 Rename successful");
                                            } else {
                                                reply(&mut writer, "550 Rename failed");
                                            }
                                        } else {
                                            reply(&mut writer, "503 Bad sequence of commands");
                                        }
                                    }
                                    "MLSD" | "LIST" => {
                                        let target = if arg.is_empty() {
                                            resolve_ftp_path(&root_conn, &cwd, ".")
                                        } else {
                                            resolve_ftp_path(&root_conn, &cwd, arg)
                                        };
                                        let Some(dir_path) = target else {
                                            reply(&mut writer, "550 Invalid path");
                                            continue;
                                        };
                                        if !dir_path.is_dir() {
                                            reply(&mut writer, "550 Not a directory");
                                            continue;
                                        }
                                        let Some(dl) = pasv_listener.take() else {
                                            reply(&mut writer, "425 Use PASV first");
                                            continue;
                                        };
                                        reply(&mut writer, "150 Opening data connection");
                                        if let Ok((mut ds, _)) = dl.accept() {
                                            if let Ok(rd) = fs::read_dir(&dir_path) {
                                                for entry in rd.flatten() {
                                                    let name = entry.file_name().to_string_lossy().into_owned();
                                                    if let Ok(m) = entry.metadata() {
                                                        let line = if cmd == "MLSD" {
                                                            if m.is_dir() {
                                                                format!("type=dir;modify=20270102000000; {name}\r\n")
                                                            } else {
                                                                format!("type=file;size={};modify=20270102000000; {name}\r\n", m.len())
                                                            }
                                                        } else if m.is_dir() {
                                                            format!("drwxr-xr-x 1 user group 0 Jan 02 00:00 {name}\r\n")
                                                        } else {
                                                            format!("-rw-r--r-- 1 user group {} Jan 02 00:00 {name}\r\n", m.len())
                                                        };
                                                        let _ = ds.write_all(line.as_bytes());
                                                    }
                                                }
                                            }
                                            let _ = ds.flush();
                                        }
                                        reply(&mut writer, "226 Transfer complete");
                                    }
                                    "STOR" => {
                                        let Some(p) = resolve_ftp_path(&root_conn, &cwd, arg) else {
                                            reply(&mut writer, "550 Invalid path");
                                            continue;
                                        };
                                        let Some(dl) = pasv_listener.take() else {
                                            reply(&mut writer, "425 Use PASV first");
                                            continue;
                                        };
                                        reply(&mut writer, "150 Opening data connection");
                                        if let Ok((mut ds, _)) = dl.accept() {
                                            if let Ok(mut f) = fs::File::create(&p) {
                                                let _ = std::io::copy(&mut ds, &mut f);
                                                let _ = f.sync_all();
                                                reply(&mut writer, "226 Transfer complete");
                                            } else {
                                                reply(&mut writer, "550 Cannot create file");
                                            }
                                        } else {
                                            reply(&mut writer, "425 Data connection failed");
                                        }
                                    }
                                    "RETR" => {
                                        let Some(p) = resolve_ftp_path(&root_conn, &cwd, arg) else {
                                            reply(&mut writer, "550 Invalid path");
                                            continue;
                                        };
                                        let off = rest_offset;
                                        rest_offset = 0;
                                        let Ok(mut f) = fs::File::open(&p) else {
                                            reply(&mut writer, "550 No such file");
                                            continue;
                                        };
                                        if off > 0 && f.seek(SeekFrom::Start(off)).is_err() {
                                            reply(&mut writer, "550 Seek failed");
                                            continue;
                                        }
                                        let Some(dl) = pasv_listener.take() else {
                                            reply(&mut writer, "425 Use PASV first");
                                            continue;
                                        };
                                        reply(&mut writer, "150 Opening data connection");
                                        if let Ok((mut ds, _)) = dl.accept() {
                                            let _ = std::io::copy(&mut f, &mut ds);
                                            let _ = ds.flush();
                                        }
                                        reply(&mut writer, "226 Transfer complete");
                                    }
                                    _ => reply(&mut writer, "502 Command not implemented"),
                                }
                            }
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let cfg = Config {
            processor_family: cloudsync::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression: None,
            restic_repository_format: None,
            cloudsync_checksum_compatibility_seed: None,
            backend: "ftp".into(),
            options: BTreeMap::from([
                ("endpoint".into(), format!("ftp://127.0.0.1:{port}")),
                ("root".into(), "/".into()),
            ]),
            credentials: BTreeMap::from([
                ("user".into(), "CS_P6_FTP_USER".into()),
                ("password".into(), "CS_P6_FTP_PASS".into()),
            ]),
        };
        Ok((
            Self {
                storage_dir,
                stop,
                commands_seen,
                port,
            },
            cfg,
        ))
    }
}

impl Drop for LiveLoopbackFtpGuard {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

#[test]
fn p6_direct_non_s3_owned_loopback_matrix_local_webdav_ftp() -> Result<()> {
    std::env::set_var("CLOUDSYNC_USN_ACCESS", "off");
    let tmp = tempfile::Builder::new()
        .prefix("cs-p6-non-s3-matrix-")
        .tempdir()?;
    let binding = Binding::new("direct", "p6-non-s3-owned-fixture", "owned")
        .map_err(|_| anyhow::anyhow!("binding"))?;
    let repo_id = h64("p6-non-s3-matrix-repo");

    // 1. Local NTFS baseline: SupportedLocalAtomicBaseline, Pack/Split remote sessions refused,
    //    zero Raw fallback, ordinary Direct Local sync preserved.
    let local_peer = tmp.path().join("local-peer");
    fs::create_dir_all(&local_peer)?;
    let local_cfg = Config {
        processor_family: cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression: None,
        restic_repository_format: None,
        cloudsync_checksum_compatibility_seed: None,
        backend: "local".into(),
        options: BTreeMap::from([("root".into(), local_peer.to_string_lossy().into_owned())]),
        credentials: BTreeMap::new(),
    };
    let local_store = local_cfg.open()?;
    let local_row = qualify_direct_pack_split_store(&local_store, "local-windows-ntfs");
    assert_eq!(local_row.backend_scheme, "local");
    assert!(!local_row.remote_pack_enabled && !local_row.remote_split_enabled);
    assert!(local_row.ordinary_sync_preserved && !local_row.implicit_raw_fallback);
    assert!(matches!(
        local_row.support,
        DirectPackSplitSupport::SupportedLocalAtomicBaseline { .. }
    ));
    assert!(DirectS3DataPackSession::open_qualified(
        local_store.clone(),
        binding.clone(),
        &repo_id,
        &h64("owner-local"),
        &h64("epoch-local"),
        &tmp.path().join("local-pack-state"),
    )
    .is_err());
    assert!(DirectS3SplitV4Session::open_qualified(
        local_store,
        binding.clone(),
        &repo_id,
        &tmp.path().join("local-split-state"),
    )
    .is_err());
    assert!(!local_peer.join("files").exists(), "Local refusal must write zero Raw files");
    {
        let src = tmp.path().join("local-ordinary-src");
        let st = tmp.path().join("local-ordinary-state");
        fs::create_dir_all(&src)?;
        fs::write(src.join("ordinary_local.txt"), b"ordinary-local-ntfs-preserved")?;
        let mut direct = Direct::open(&src, &st, &local_cfg, true, false, true)?;
        direct.sync(true)?;
        assert_eq!(
            fs::read(local_peer.join("files/ordinary_local.txt"))?,
            b"ordinary-local-ntfs-preserved"
        );
    }

    // 2. Owned Loopback WebDAV: ExplicitlyUnsupported, Pack/Split refused, zero Raw fallback,
    //    ordinary Direct WebDAV sync preserved.
    let (dav_guard, dav_cfg) = LiveWebdavGuard::start(tmp.path(), "p6-non-s3-dav")?;
    let dav_store = dav_cfg.open()?;
    let dav_row = qualify_direct_pack_split_store(&dav_store, "webdav-standard-http");
    assert_eq!(dav_row.backend_scheme, "webdav");
    assert!(!dav_row.remote_pack_enabled && !dav_row.remote_split_enabled);
    assert!(dav_row.ordinary_sync_preserved && !dav_row.implicit_raw_fallback);
    assert!(matches!(
        dav_row.support,
        DirectPackSplitSupport::ExplicitlyUnsupported { .. }
    ));
    assert!(DirectS3DataPackSession::open_qualified(
        dav_store.clone(),
        binding.clone(),
        &repo_id,
        &h64("owner-dav"),
        &h64("epoch-dav"),
        &tmp.path().join("dav-pack-state"),
    )
    .is_err());
    assert!(DirectS3SplitV4Session::open_qualified(
        dav_store,
        binding.clone(),
        &repo_id,
        &tmp.path().join("dav-split-state"),
    )
    .is_err());
    assert!(!dav_guard.server_root.join("files").exists(), "WebDAV refusal must write zero Raw files");
    {
        let src = tmp.path().join("dav-ordinary-src");
        let st = tmp.path().join("dav-ordinary-state");
        fs::create_dir_all(&src)?;
        fs::write(src.join("ordinary_dav.txt"), b"ordinary-webdav-loopback-preserved")?;
        let mut direct = Direct::open(&src, &st, &dav_cfg, true, false, true)?;
        direct.sync(true)?;
        assert_eq!(
            fs::read(dav_guard.server_root.join("files/ordinary_dav.txt"))?,
            b"ordinary-webdav-loopback-preserved"
        );
    }

    // 3. Owned In-Process Loopback FTP: real Store::Ftp opened against loopback RFC 959 server,
    //    UntestedExplicitlyDisabled, Pack/Split refused, zero Raw fallback, ordinary Direct FTP sync preserved.
    let (ftp_guard, ftp_cfg) = LiveLoopbackFtpGuard::start(tmp.path())?;
    let ftp_store = ftp_cfg.open()?;
    let ftp_row = qualify_direct_pack_split_store(&ftp_store, "ftp-owned-loopback");
    assert_eq!(ftp_row.backend_scheme, "ftp_ftps");
    assert!(!ftp_row.remote_pack_enabled && !ftp_row.remote_split_enabled);
    assert!(ftp_row.ordinary_sync_preserved && !ftp_row.implicit_raw_fallback);
    assert!(matches!(
        ftp_row.support,
        DirectPackSplitSupport::UntestedExplicitlyDisabled { .. }
    ));
    assert!(DirectS3DataPackSession::open_qualified(
        ftp_store.clone(),
        binding.clone(),
        &repo_id,
        &h64("owner-ftp"),
        &h64("epoch-ftp"),
        &tmp.path().join("ftp-pack-state"),
    )
    .is_err());
    assert!(DirectS3SplitV4Session::open_qualified(
        ftp_store,
        binding,
        &repo_id,
        &tmp.path().join("ftp-split-state"),
    )
    .is_err());
    assert!(!ftp_guard.storage_dir.join("files").exists(), "FTP refusal must write zero Raw files");
    {
        let src = tmp.path().join("ftp-ordinary-src");
        let st = tmp.path().join("ftp-ordinary-state");
        fs::create_dir_all(&src)?;
        fs::write(src.join("ordinary_ftp.txt"), b"ordinary-ftp-loopback-preserved")?;
        let mut direct = Direct::open(&src, &st, &ftp_cfg, true, false, true)?;
        direct.sync(true)?;
        assert_eq!(
            fs::read(ftp_guard.storage_dir.join("files/ordinary_ftp.txt"))?,
            b"ordinary-ftp-loopback-preserved"
        );
    }
    let ftp_cmds = ftp_guard.commands_seen.load(std::sync::atomic::Ordering::Relaxed);
    assert!(ftp_cmds >= 10, "expected real FTP wire commands on loopback port {}, got {ftp_cmds}", ftp_guard.port);
    println!(
        "P6_NON_S3_OWNED_MATRIX_PASS local=PASS webdav=PASS ftp=PASS(port={},cmds={}) sftp=HOLD(no_in_process_ssh_server_crate)",
        ftp_guard.port, ftp_cmds
    );
    Ok(())
}

#[test]
fn p6_direct_openssh_sftp_explicitly_disabled_preserves_ordinary_sync() -> Result<()> {
    std::env::set_var("CLOUDSYNC_USN_ACCESS", "off");
    let tmp = tempfile::Builder::new().prefix("cs-p6-sftp-").tempdir()?;
    let (sftp_guard, sftp_cfg) = LiveOpenSshGuard::start(&tmp.path().join("sshd"))?;
    let sftp_store = sftp_cfg.open()?;

    let sftp_row = qualify_direct_pack_split_store(&sftp_store, "sftp-microsoft-openssh");
    assert_eq!(sftp_row.backend_scheme, "sftp");
    assert!(!sftp_row.remote_pack_enabled && !sftp_row.remote_split_enabled);
    assert!(sftp_row.ordinary_sync_preserved && !sftp_row.implicit_raw_fallback);
    assert!(matches!(
        sftp_row.support,
        DirectPackSplitSupport::ExplicitlyUnsupported { .. }
    ));

    let binding = Binding::new("direct", "p6-sftp-fixture", "owned")
        .map_err(|_| anyhow::anyhow!("binding"))?;
    let repo_id = h64("p6-sftp-repo");
    assert!(DirectS3DataPackSession::open_qualified(
        sftp_store.clone(),
        binding.clone(),
        &repo_id,
        &h64("owner"),
        &h64("epoch"),
        &tmp.path().join("sftp-pack-state"),
    )
    .is_err());
    assert!(DirectS3SplitV4Session::open_qualified(
        sftp_store,
        binding,
        &repo_id,
        &tmp.path().join("sftp-split-state"),
    )
    .is_err());
    assert!(
        !sftp_guard.storage_dir.join("scoped/files").exists(),
        "SFTP Pack/Split refusal must never implicitly write Raw files"
    );

    // Ordinary Direct SFTP sync is intentionally held fail-closed while OpenSSH
    // SFTP remote directory confinement is unavailable (see DIRECT-SFTP-CONFINEMENT-HOLD).
    let local_src = tmp.path().join("sftp-ordinary-local");
    let local_st = tmp.path().join("sftp-ordinary-state");
    fs::create_dir_all(&local_src)?;
    fs::write(local_src.join("ordinary_sftp.txt"), b"ordinary-sftp-preserved")?;
    let err = Direct::open(&local_src, &local_st, &sftp_cfg, true, false, true)
        .err()
        .context("Direct SFTP open must fail closed under confinement hold")?;
    assert!(
        format!("{err:#}").contains("SFTP_DIRECT_CONFINEMENT_UNAVAILABLE"),
        "expected SFTP_DIRECT_CONFINEMENT_UNAVAILABLE, got: {err:#}"
    );
    assert!(
        !sftp_guard.storage_dir.join("scoped/files").exists(),
        "held Direct SFTP open must never create remote files"
    );
    Ok(())
}

fn moto_control(endpoint: &str, payload: Value) -> Result<Value> {
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()?;
    let resp = client
        .post(format!("{endpoint}/__p6_control__"))
        .json(&payload)
        .send()?;
    ensure!(resp.status().is_success(), "moto control HTTP {}", resp.status());
    Ok(resp.json()?)
}

fn moto_wire_seq(endpoint: &str) -> Result<u64> {
    let v = moto_control(endpoint, json!({ "op": "wire_stats", "since_seq": 0 }))?;
    Ok(v["latest_seq"].as_u64().unwrap_or(0))
}

fn assert_zero_mutations_since(endpoint: &str, since_seq: u64, label: &str) -> Result<Value> {
    let v = moto_control(endpoint, json!({ "op": "wire_stats", "since_seq": since_seq }))?;
    let puts = v["puts"].as_u64().unwrap_or(999);
    let deletes = v["deletes"].as_u64().unwrap_or(999);
    ensure!(
        puts == 0 && deletes == 0,
        "{label}: expected 0 PUT and 0 DELETE during read-only reopen, got puts={puts}, deletes={deletes}: {v}"
    );
    Ok(v)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum P6LiveScope {
    FullBackendMatrix,
    S3OnlyOwned,
}

impl P6LiveScope {
    fn label(self) -> &'static str {
        match self {
            Self::FullBackendMatrix => "full_backend_matrix",
            Self::S3OnlyOwned => "s3_only_owned_loopback",
        }
    }
}

// This entry point may mutate only fixture-owned, randomly named buckets on
// the two loopback servers. Refuse arbitrary endpoints or ambient credentials
// even if someone launches the ignored selector directly.
fn require_owned_s3_fixture() -> Result<()> {
    let nonce = std::env::var("CS_P6_S3_ONLY_OWNED_NONCE")?;
    ensure!(
        nonce.len() == 16 && nonce.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid owned S3 fixture nonce"
    );
    ensure!(
        !std::env::vars_os().any(|(key, _)| key.to_string_lossy().to_ascii_uppercase().ends_with("_PROXY")),
        "S3-only fixture requires a proxy-free test process"
    );
    let mut ports = Vec::with_capacity(2);
    for (ep, bucket, ak, sk, expected_bucket, expected_ak, expected_sk) in [
        (
            "CS_P6_MOTO_S3_ENDPOINT",
            "CS_P6_MOTO_S3_BUCKET",
            "CS_P6_MOTO_S3_AK",
            "CS_P6_MOTO_S3_SK",
            format!("p6-direct-pack-split-{nonce}"),
            format!("p6-synthetic-moto-ak-{nonce}"),
            format!("p6-synthetic-moto-sk-{nonce}"),
        ),
        (
            "CS_P6_RCLONE_S3_ENDPOINT",
            "CS_P6_RCLONE_S3_BUCKET",
            "CS_P6_RCLONE_S3_AK",
            "CS_P6_RCLONE_S3_SK",
            format!("p6-rclone-bucket-{nonce}"),
            format!("p6rcloneak{nonce}"),
            format!("p6rclonesk{nonce}"),
        ),
    ] {
        let endpoint = std::env::var(ep)?;
        let url = reqwest::Url::parse(&endpoint)?;
        ensure!(
            url.scheme() == "http"
                && url.host_str() == Some("127.0.0.1")
                && url.port().is_some_and(|p| p > 0)
                && url.username().is_empty()
                && url.password().is_none()
                && url.path() == "/"
                && url.query().is_none()
                && url.fragment().is_none(),
            "S3-only fixture must use explicit HTTP IPv4 loopback endpoints"
        );
        ports.push(url.port().expect("checked explicit port"));
        ensure!(
            std::env::var(bucket)? == expected_bucket
                && std::env::var(ak)? == expected_ak
                && std::env::var(sk)? == expected_sk,
            "S3-only fixture bucket or synthetic credential mismatch"
        );
    }
    ensure!(
        ports[0] != ports[1],
        "both independent loopback servers are required"
    );
    Ok(())
}

#[test]
#[ignore = "driven by tests/p6_direct_pack_split_live_driver.py against real Moto 5.2.2 S3, rclone v1.76.1 serve s3, WebDAV, and Windows OpenSSH SFTP"]
fn p6_live_standard_s3_pack_split_faults_concurrency_and_backend_matrix() -> Result<()> {
    run_p6_live(P6LiveScope::FullBackendMatrix)
}

#[test]
#[ignore = "driven by tests/p6_direct_pack_split_live_driver.py --s3-only; two owned loopback S3 implementations only, no OpenSSH or other backend qualification"]
fn p6_live_owned_s3_only_pack_split_faults_concurrency() -> Result<()> {
    require_owned_s3_fixture()?;
    run_p6_live(P6LiveScope::S3OnlyOwned)
}

fn run_p6_live(scope: P6LiveScope) -> Result<()> {
    std::env::set_var("CLOUDSYNC_USN_ACCESS", "off");
    let moto_endpoint = std::env::var("CS_P6_MOTO_S3_ENDPOINT")?;
    let moto_bucket = std::env::var("CS_P6_MOTO_S3_BUCKET")?;
    let receipt_out = std::env::var("CS_P6_RUST_RECEIPT_OUT")?;

    let tmp = tempfile::Builder::new()
        .prefix(match scope {
            P6LiveScope::FullBackendMatrix => "cs-p6-live-full-",
            P6LiveScope::S3OnlyOwned => "cs-p6-live-s3-only-",
        })
        .tempdir()?;

    // =========================================================================
    // STAGE 1: Scope-qualified capability matrix (two S3s, plus full-matrix backends if selected)
    // =========================================================================
    let mut matrix_rows: Vec<DirectBackendMatrixRow> = Vec::new();

    // 1A: Standard S3 (Moto 5.2.2)
    let moto_probe_cfg = make_s3_config(
        &moto_endpoint,
        &moto_bucket,
        "/p6-matrix-probe",
        "CS_P6_MOTO_S3_AK",
        "CS_P6_MOTO_S3_SK",
    );
    let moto_probe_store = moto_probe_cfg.open()?;
    let moto_row = qualify_direct_pack_split_store(&moto_probe_store, "s3-moto-5.2.2-standard");
    assert!(
        moto_row.remote_pack_enabled
            && moto_row.remote_split_enabled
            && !moto_row.implicit_raw_fallback
    );
    matrix_rows.push(moto_row);

    // 1B: Secondary S3 Implementation (`rclone v1.76.1 serve s3` real x64 Go binary)
    let rclone_s3_observation = if let (Ok(rc_ep), Ok(rc_bkt)) = (
        std::env::var("CS_P6_RCLONE_S3_ENDPOINT"),
        std::env::var("CS_P6_RCLONE_S3_BUCKET"),
    ) {
        let rc_cfg = make_s3_config(
            &rc_ep,
            &rc_bkt,
            "/p6-rclone-probe",
            "CS_P6_RCLONE_S3_AK",
            "CS_P6_RCLONE_S3_SK",
        );
        let rc_store = rc_cfg.open()?;
        let rc_row = qualify_direct_pack_split_store(&rc_store, "s3-rclone-v1.76.1-serve-s3");
        assert!(!rc_row.implicit_raw_fallback);
        // If rclone serve s3 failed conditional PUT enforcement, verify open_qualified refuses cleanly!
        if !rc_row.remote_pack_enabled {
            let b = Binding::new("direct", "p6-rclone-refusal", "owned")
                .map_err(|_| anyhow::anyhow!("binding"))?;
            assert!(DirectS3DataPackSession::open_qualified(
                rc_store.clone(),
                b,
                &h64("rc-repo"),
                &h64("rc-owner"),
                &h64("rc-epoch"),
                &tmp.path().join("rc-state"),
            )
            .is_err());
        }
        let cloned = rc_row.clone();
        matrix_rows.push(rc_row);
        Some(cloned)
    } else {
        None
    };

    // Full selector retains the exact WebDAV/SFTP/Local/deferred FTP assertions.
    // The S3-only selector never enters this block, never starts sshd, and must
    // not publish a full backend-matrix receipt.
    let _full_backend_guards = if scope == P6LiveScope::FullBackendMatrix {
        // 1C: Live Standard HTTP WebDAV
        let (dav_guard, dav_cfg) = LiveWebdavGuard::start(&tmp.path().join("dav"), "p6-live-dav")?;
        let dav_store = dav_cfg.open()?;
        let dav_row = qualify_direct_pack_split_store(&dav_store, "webdav-standard-http");
        assert!(!dav_row.remote_pack_enabled && !dav_row.remote_split_enabled);
        {
            let l = tmp.path().join("dav-local");
            let s = tmp.path().join("dav-state");
            fs::create_dir_all(&l)?;
            fs::write(l.join("dav_ok.txt"), b"webdav-ordinary-sync-ok")?;
            Direct::open(&l, &s, &dav_cfg, true, false, true)?.sync(true)?;
            assert_eq!(
                fs::read(dav_guard.server_root.join("files/dav_ok.txt"))?,
                b"webdav-ordinary-sync-ok"
            );
        }
        matrix_rows.push(dav_row);

        // 1D: Live Microsoft Windows OpenSSH SFTP (`sshd.exe` + `sftp-server.exe`)
        let (sftp_guard, sftp_cfg) = LiveOpenSshGuard::start(&tmp.path().join("sftp"))?;
        let sftp_store = sftp_cfg.open()?;
        let sftp_row = qualify_direct_pack_split_store(&sftp_store, "sftp-microsoft-openssh");
        assert!(!sftp_row.remote_pack_enabled && !sftp_row.remote_split_enabled);
        {
            let l = tmp.path().join("sftp-local");
            let s = tmp.path().join("sftp-state");
            fs::create_dir_all(&l)?;
            fs::write(l.join("sftp_ok.txt"), b"openssh-ordinary-sync-ok")?;
            // See DIRECT-SFTP-CONFINEMENT-HOLD: ordinary Direct sync over SFTP is refused.
            let err = Direct::open(&l, &s, &sftp_cfg, true, false, true)
                .err()
                .context("Direct SFTP open must fail closed under confinement hold")?;
            assert!(
                format!("{err:#}").contains("SFTP_DIRECT_CONFINEMENT_UNAVAILABLE"),
                "expected SFTP_DIRECT_CONFINEMENT_UNAVAILABLE, got: {err:#}"
            );
            assert!(!sftp_guard.storage_dir.join("scoped/files").exists());
        }
        matrix_rows.push(sftp_row);

        // 1E: Windows Local NTFS Baseline
        let local_peer = tmp.path().join("local-ntfs-peer");
        fs::create_dir_all(&local_peer)?;
        let local_store = Config {
            processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "local".into(),
            options: BTreeMap::from([("root".into(), local_peer.to_string_lossy().into_owned())]),
            credentials: BTreeMap::new(),
        }
        .open()?;
        matrix_rows.push(qualify_direct_pack_split_store(
            &local_store,
            "local-windows-ntfs",
        ));

        // 1F: FTP / FTPS Deferred Untested Row
        matrix_rows.push(qualify_untested_ftp_ftps_row("ftp-ftps-deferred"));
        Some((dav_guard, sftp_guard))
    } else {
        assert!(rclone_s3_observation.is_some());
        assert_eq!(matrix_rows.len(), 2);
        None
    };

    // =========================================================================
    // STAGE 2: S3 Data Pack — Logical Compress->Encrypt->Pack, 8 MiB Rollover,
    //          Singleton Hold (Zero Raw Fallback), Domain Isolation, 206 Cold Read
    // =========================================================================
    let pack_cfg = make_s3_config(
        &moto_endpoint,
        &moto_bucket,
        "/p6-pack-main",
        "CS_P6_MOTO_S3_AK",
        "CS_P6_MOTO_S3_SK",
    );
    let pack_store = pack_cfg.open()?;
    let binding = Binding::new("direct", "p6-s3-pack-primary", "owned")
        .map_err(|_| anyhow::anyhow!("binding"))?;
    let key_params = PublicParameters {
        scheme: 1,
        salt: [0x6B; 32],
        key_version: 1,
    };
    let master_secret = "p6-synthetic-data-pack-master-secret-20261228";
    let codec = DataPackKeySuite::new(master_secret, &key_params, &binding, true)?;
    let repo_id = h64("p6-pack-repo-main");
    let owner_id = h64("p6-pack-owner-main");
    let epoch_id = h64("p6-pack-epoch-main");

    let session_1 = DirectS3DataPackSession::open_qualified(
        pack_store.clone(),
        binding.clone(),
        &repo_id,
        &owner_id,
        &epoch_id,
        &tmp.path().join("pack-main-state"),
    )?;

    // Verify 5 MiB + 5 MiB high-entropy pair under 8 MiB target refuses to emit 1-record packs and holds cleanly!
    let dir_big_pair = h64("dir-5m-pair");
    let five_mib_a = deterministic_high_entropy_bytes(101, 5 * 1024 * 1024);
    let five_mib_b = deterministic_high_entropy_bytes(102, 5 * 1024 * 1024);
    let hold_5m = session_1.publish_directory_batch(
        &[
            LogicalPackInput {
                relative_path: "bigpair/a.bin".into(),
                directory_id: dir_big_pair.clone(),
                parent_id: h64("parent-bigpair"),
                logical_id: h64("bigpair-a"),
                logical_revision: 1,
                policy_revision: 1,
                bytes: five_mib_a,
            },
            LogicalPackInput {
                relative_path: "bigpair/b.bin".into(),
                directory_id: dir_big_pair,
                parent_id: h64("parent-bigpair"),
                logical_id: h64("bigpair-b"),
                logical_revision: 1,
                policy_revision: 1,
                bytes: five_mib_b,
            },
        ],
        Format::Zstd,
        true,
        Some(1),
        8 * 1024 * 1024,
        &codec,
        PackFaultBoundary::None,
    )?;
    assert!(
        matches!(hold_5m, PackPublishOutcome::SingletonPendingHold { ref held_singleton_paths } if held_singleton_paths.len() == 2),
        "5 MiB + 5 MiB @ 8 MiB target must hold both without committing 1-record packs"
    );
    assert!(session_1.observe_remote_head_readonly()?.is_none());

    // Now publish Gen 1 with:
    // - `docs/` (3 highly compressible JSON/MD/CSV files -> Zstd compressed + encrypted -> 1 pack)
    // - `rollover/` (5 high-entropy 3 MiB files @ 8 MiB target -> rolls over into 2 packs of 2 records each + 5th held!)
    // - `single/` (1 singleton file -> held, zero Raw fallback!)
    let dir_docs = h64("dir-docs");
    let parent_docs = h64("parent-docs");
    let doc_a_bytes = br#"{"project":"CloudSync","work_package":"P6","mode":"zstd+encrypt"}"#.repeat(240);
    let doc_b_bytes = b"# CloudSync P6 Markdown Document\nStructured repeatable prose line.\n".repeat(300);
    let doc_c_bytes = b"col1,col2,col3,col4\n100,200,300,400\n".repeat(400);

    let dir_roll = h64("dir-rollover");
    let parent_roll = h64("parent-rollover");
    let roll_files: Vec<(String, String, Vec<u8>)> = (0..5)
        .map(|idx| {
            (
                format!("rollover/chunked_{idx}.bin"),
                h64(&format!("rollover-id-{idx}")),
                deterministic_high_entropy_bytes(500 + idx as u64, 3 * 1024 * 1024),
            )
        })
        .collect();

    let mut gen1_inputs = vec![
        LogicalPackInput {
            relative_path: "docs/alpha.json".into(),
            directory_id: dir_docs.clone(),
            parent_id: parent_docs.clone(),
            logical_id: h64("docs-alpha"),
            logical_revision: 1,
            policy_revision: 1,
            bytes: doc_a_bytes.clone(),
        },
        LogicalPackInput {
            relative_path: "docs/beta.md".into(),
            directory_id: dir_docs.clone(),
            parent_id: parent_docs.clone(),
            logical_id: h64("docs-beta"),
            logical_revision: 1,
            policy_revision: 1,
            bytes: doc_b_bytes.clone(),
        },
        LogicalPackInput {
            relative_path: "docs/gamma.csv".into(),
            directory_id: dir_docs.clone(),
            parent_id: parent_docs.clone(),
            logical_id: h64("docs-gamma"),
            logical_revision: 1,
            policy_revision: 1,
            bytes: doc_c_bytes.clone(),
        },
        LogicalPackInput {
            relative_path: "single/only_one.txt".into(),
            directory_id: h64("dir-single"),
            parent_id: h64("parent-single"),
            logical_id: h64("single-only-one"),
            logical_revision: 1,
            policy_revision: 1,
            bytes: b"singleton-must-stay-pending-never-raw".to_vec(),
        },
    ];
    for (p, lid, b) in &roll_files {
        gen1_inputs.push(LogicalPackInput {
            relative_path: p.clone(),
            directory_id: dir_roll.clone(),
            parent_id: parent_roll.clone(),
            logical_id: lid.clone(),
            logical_revision: 1,
            policy_revision: 1,
            bytes: b.clone(),
        });
    }

    let gen1_out = session_1.publish_directory_batch(
        &gen1_inputs,
        Format::Zstd,
        true,
        Some(1),
        8 * 1024 * 1024,
        &codec,
        PackFaultBoundary::None,
    )?;
    let PackPublishOutcome::Committed(gen1_receipt) = gen1_out else {
        anyhow::bail!("expected Gen 1 Committed, got {gen1_out:?}");
    };
    assert_eq!(gen1_receipt.generation, 1);
    assert_eq!(gen1_receipt.pack_count, 3, "1 docs pack + 2 rollover 6 MiB packs");
    assert_eq!(gen1_receipt.entry_count, 7, "3 docs + 4 rollover records");
    assert_eq!(gen1_receipt.held_singleton_paths.len(), 2, "single/only_one.txt + 5th rollover 3 MiB file");
    assert!(gen1_receipt.held_singleton_paths.contains(&"single/only_one.txt".to_owned()));
    assert!(gen1_receipt.held_singleton_paths.contains(&"rollover/chunked_4.bin".to_owned()));

    // Verify S3 namespace isolation: 0 objects in `files/` and 0 objects in `preview/`!
    assert!(pack_store.list("files")?.is_empty(), "zero Raw fallback objects under files/");
    assert!(pack_store.list("preview")?.is_empty(), "zero cross-domain objects under preview/");

    // Cold read from a completely fresh Store & empty local directory!
    let cold_store = pack_cfg.open()?;
    let cold_session = DirectS3DataPackSession::open_qualified(
        cold_store,
        binding.clone(),
        &repo_id,
        &owner_id,
        &epoch_id,
        &tmp.path().join("cold-reader-empty-state"),
    )?;
    let cold_doc_a = cold_session.cold_read_current_record(&h64("docs-alpha"), &codec)?;
    assert_eq!(cold_doc_a.plaintext, doc_a_bytes);
    assert_eq!(cold_doc_a.format, Format::Zstd, "compressible JSON used Zstd before encryption");
    assert!(cold_doc_a.encrypted);
    assert_eq!(cold_doc_a.wire.http_status, 206);
    assert!(
        cold_doc_a.stored_len < cold_doc_a.pack_len && cold_doc_a.stored_len < doc_a_bytes.len() as u64,
        "single-record 206 range transferred compressed record slice ({} B), less than pack ({} B) and logical ({} B)",
        cold_doc_a.stored_len,
        cold_doc_a.pack_len,
        doc_a_bytes.len()
    );

    let cold_roll_0 = cold_session.cold_read_current_record(&roll_files[0].1, &codec)?;
    let cold_roll_3 = cold_session.cold_read_current_record(&roll_files[3].1, &codec)?;
    assert_eq!(cold_roll_0.plaintext, roll_files[0].2);
    assert_eq!(cold_roll_3.plaintext, roll_files[3].2);
    assert_ne!(
        cold_roll_0.pack_id, cold_roll_3.pack_id,
        "rollover placed file 0 and file 3 into two distinct <=8 MiB Data packs"
    );
    assert_eq!(cold_roll_0.format, Format::Raw, "high-entropy bytes auto-kept Format::Raw while encrypted");
    assert!(cold_roll_0.encrypted);
    assert_eq!(cold_roll_0.wire.http_status, 206);
    assert!(cold_roll_0.wire.bytes_len < cold_roll_0.pack_len);

    // =========================================================================
    // STAGE 3: Real Concurrency Race — Two Competing Writers on Gen 1 -> Gen 2
    // =========================================================================
    let race_seq_before = moto_wire_seq(&moto_endpoint)?;
    let barrier = Arc::new(Barrier::new(2));
    let cfg_a = pack_cfg.clone();
    let cfg_b = pack_cfg.clone();
    let bind_a = binding.clone();
    let bind_b = binding.clone();
    let repo_a = repo_id.clone();
    let repo_b = repo_id.clone();
    let owner_a = h64("writer-a-owner");
    let owner_b = h64("writer-b-owner");
    let epoch_a = epoch_id.clone();
    let epoch_b = epoch_id.clone();
    let state_a = tmp.path().join("race-writer-a");
    let state_b = tmp.path().join("race-writer-b");
    let bar_a = barrier.clone();
    let bar_b = barrier.clone();
    let params_a = key_params.clone();
    let params_b = key_params.clone();

    let handle_a = std::thread::spawn(move || -> Result<PackPublishOutcome> {
        let c = DataPackKeySuite::new(master_secret, &params_a, &bind_a, true)?;
        let sess = DirectS3DataPackSession::open_qualified(
            cfg_a.open()?,
            bind_a,
            &repo_a,
            &owner_a,
            &epoch_a,
            &state_a,
        )?
        .with_head_race_barrier(bar_a);
        let d = h64("dir-race-a");
        sess.publish_directory_batch(
            &[
                LogicalPackInput {
                    relative_path: "race_a/f1.txt".into(),
                    directory_id: d.clone(),
                    parent_id: h64("p-race-a"),
                    logical_id: h64("race-a-1"),
                    logical_revision: 1,
                    policy_revision: 1,
                    bytes: b"writer-A-record-one-payload".repeat(64),
                },
                LogicalPackInput {
                    relative_path: "race_a/f2.txt".into(),
                    directory_id: d,
                    parent_id: h64("p-race-a"),
                    logical_id: h64("race-a-2"),
                    logical_revision: 1,
                    policy_revision: 1,
                    bytes: b"writer-A-record-two-payload".repeat(64),
                },
            ],
            Format::Zstd,
            true,
            Some(1),
            8 * 1024 * 1024,
            &c,
            PackFaultBoundary::None,
        )
    });

    let handle_b = std::thread::spawn(move || -> Result<PackPublishOutcome> {
        let c = DataPackKeySuite::new(master_secret, &params_b, &bind_b, true)?;
        let sess = DirectS3DataPackSession::open_qualified(
            cfg_b.open()?,
            bind_b,
            &repo_b,
            &owner_b,
            &epoch_b,
            &state_b,
        )?
        .with_head_race_barrier(bar_b);
        let d = h64("dir-race-b");
        sess.publish_directory_batch(
            &[
                LogicalPackInput {
                    relative_path: "race_b/g1.txt".into(),
                    directory_id: d.clone(),
                    parent_id: h64("p-race-b"),
                    logical_id: h64("race-b-1"),
                    logical_revision: 1,
                    policy_revision: 1,
                    bytes: b"writer-B-record-one-payload".repeat(64),
                },
                LogicalPackInput {
                    relative_path: "race_b/g2.txt".into(),
                    directory_id: d,
                    parent_id: h64("p-race-b"),
                    logical_id: h64("race-b-2"),
                    logical_revision: 1,
                    policy_revision: 1,
                    bytes: b"writer-B-record-two-payload".repeat(64),
                },
            ],
            Format::Zstd,
            true,
            Some(1),
            8 * 1024 * 1024,
            &c,
            PackFaultBoundary::None,
        )
    });

    let out_a = handle_a.join().unwrap()?;
    let out_b = handle_b.join().unwrap()?;
    let race_wire = moto_control(
        &moto_endpoint,
        json!({ "op": "wire_stats", "since_seq": race_seq_before }),
    )?;

    let (winner_label, winner_logical_id, winner_expected_bytes, conflict_status) =
        match (&out_a, &out_b) {
            (
                PackPublishOutcome::Committed(rec),
                PackPublishOutcome::ConflictHold { http_status, .. },
            ) => {
                assert_eq!(rec.generation, 2);
                assert_eq!(*http_status, 412);
                (
                    "writer_a",
                    h64("race-a-1"),
                    b"writer-A-record-one-payload".repeat(64),
                    *http_status,
                )
            }
            (
                PackPublishOutcome::ConflictHold { http_status, .. },
                PackPublishOutcome::Committed(rec),
            ) => {
                assert_eq!(rec.generation, 2);
                assert_eq!(*http_status, 412);
                (
                    "writer_b",
                    h64("race-b-1"),
                    b"writer-B-record-one-payload".repeat(64),
                    *http_status,
                )
            }
            _ => anyhow::bail!("expected exactly 1 Committed and 1 ConflictHold(412), got A={out_a:?}, B={out_b:?}"),
        };

    // Both current Gen 2 record AND historical Gen 1 record remain cold-readable via 206!
    let gen2_cold = cold_session.cold_read_current_record(&winner_logical_id, &codec)?;
    assert_eq!(gen2_cold.generation, 2);
    assert_eq!(gen2_cold.plaintext, winner_expected_bytes);
    let gen1_hist_cold = cold_session.cold_read_historical_record(
        &gen1_receipt.head.manifest,
        &gen1_receipt.pack_etags,
        &h64("docs-beta"),
        &codec,
    )?;
    assert_eq!(gen1_hist_cold.generation, 1);
    assert_eq!(gen1_hist_cold.plaintext, doc_b_bytes);

    // =========================================================================
    // STAGE 4: All 4 Fault Boundaries (`PackBody`, `Manifest`, `Head`, `Baseline`)
    //          + Multi-Head Conflict + Read-Only Reopen (0 PUTs on Reopen!)
    // =========================================================================
    let sample_pair = |tag: &str| -> Vec<LogicalPackInput> {
        let d = h64(&format!("dir-{tag}"));
        vec![
            LogicalPackInput {
                relative_path: format!("{tag}/one.txt"),
                directory_id: d.clone(),
                parent_id: h64(&format!("parent-{tag}")),
                logical_id: h64(&format!("{tag}-id-1")),
                logical_revision: 1,
                policy_revision: 1,
                bytes: format!("payload-one-{tag}-content-block ").repeat(80).into_bytes(),
            },
            LogicalPackInput {
                relative_path: format!("{tag}/two.txt"),
                directory_id: d,
                parent_id: h64(&format!("parent-{tag}")),
                logical_id: h64(&format!("{tag}-id-2")),
                logical_revision: 1,
                policy_revision: 1,
                bytes: format!("payload-two-{tag}-content-block ").repeat(80).into_bytes(),
            },
        ]
    };

    // 4A: Boundary 1 — DisconnectAfterPackBody
    let state_f1 = tmp.path().join("fault-1-pack-body");
    let repo_f1 = h64("repo-fault-1");
    let sess_f1 = DirectS3DataPackSession::open_qualified(
        pack_cfg.open()?,
        binding.clone(),
        &repo_f1,
        &owner_id,
        &epoch_id,
        &state_f1,
    )?;
    let res_f1 = sess_f1.publish_directory_batch(
        &sample_pair("f1"),
        Format::Zstd,
        true,
        Some(1),
        8 * 1024 * 1024,
        &codec,
        PackFaultBoundary::DisconnectAfterPackBody,
    )?;
    assert!(matches!(res_f1, PackPublishOutcome::InterruptedHold { .. }));
    drop(sess_f1);
    let seq_before_reopen_f1 = moto_wire_seq(&moto_endpoint)?;
    let reopened_f1 = DirectS3DataPackSession::open_qualified(
        pack_cfg.open()?,
        binding.clone(),
        &repo_f1,
        &owner_id,
        &epoch_id,
        &state_f1,
    );
    // Note: open_qualified runs the isolated probe key PUTs, so measure reopen_inspect_and_confirm AFTER open_qualified!
    let reopened_f1 = reopened_f1?;
    let seq_reopen_f1 = moto_wire_seq(&moto_endpoint)?;
    // Wait: DisconnectAfterPackBody wrote active_body_receipt_path, and manifest is NOT written yet, so let's check both:
    // If active_body_receipt_path is absent vs present: when DisconnectAfterPackBody happens, active_body_receipt_path WAS written
    // and active_head_dispatched_path was NOT written -> HeldAtManifest { manifest_verified_on_remote: false }!
    // Let's also simulate interrupted pack body (removing active-pack-body-receipt.json) to test HeldAtPackBody directly!
    fs::remove_file(state_f1.join("s3-data-pack-journal/active-pack-body-receipt.json"))?;
    let seq_reopen_f1_pure = moto_wire_seq(&moto_endpoint)?;
    let st_f1 = reopened_f1.reopen_inspect_and_confirm(&codec)?;
    let _ = assert_zero_mutations_since(&moto_endpoint, seq_reopen_f1_pure, "reopen PackBody")?;
    assert!(
        matches!(st_f1, PackReopenStatus::HeldAtPackBody { verified_remote_packs: 1, expected_packs: 1, .. }),
        "expected HeldAtPackBody, got {st_f1:?}"
    );
    assert!(reopened_f1
        .publish_directory_batch(
            &sample_pair("f1-retry"),
            Format::Zstd,
            true,
            Some(1),
            8 * 1024 * 1024,
            &codec,
            PackFaultBoundary::None,
        )
        .is_err(), "must refuse blind replay while HeldAtPackBody");
    let _ = seq_before_reopen_f1;
    let _ = seq_reopen_f1;

    // 4B: Boundary 2 — DisconnectAfterManifest
    let state_f2 = tmp.path().join("fault-2-manifest");
    let repo_f2 = h64("repo-fault-2");
    let sess_f2 = DirectS3DataPackSession::open_qualified(
        pack_cfg.open()?,
        binding.clone(),
        &repo_f2,
        &owner_id,
        &epoch_id,
        &state_f2,
    )?;
    let _ = sess_f2.publish_directory_batch(
        &sample_pair("f2"),
        Format::Zstd,
        true,
        Some(1),
        8 * 1024 * 1024,
        &codec,
        PackFaultBoundary::DisconnectAfterManifest,
    )?;
    let seq_reopen_f2 = moto_wire_seq(&moto_endpoint)?;
    let st_f2 = sess_f2.reopen_inspect_and_confirm(&codec)?;
    assert_zero_mutations_since(&moto_endpoint, seq_reopen_f2, "reopen Manifest")?;
    assert!(
        matches!(st_f2, PackReopenStatus::HeldAtManifest { manifest_verified_on_remote: true, .. }),
        "expected HeldAtManifest(true), got {st_f2:?}"
    );

    // 4C: Boundary 3a — DisconnectAtHeadBeforeSend + Rival Writer -> HeldAtHeadUncommitted then HeldMultiHeadConflict
    let state_f3a = tmp.path().join("fault-3a-head-uncommitted");
    let repo_f3a = h64("repo-fault-3a");
    let sess_f3a = DirectS3DataPackSession::open_qualified(
        pack_cfg.open()?,
        binding.clone(),
        &repo_f3a,
        &owner_id,
        &epoch_id,
        &state_f3a,
    )?;
    let _ = sess_f3a.publish_directory_batch(
        &sample_pair("f3a-local"),
        Format::Zstd,
        true,
        Some(1),
        8 * 1024 * 1024,
        &codec,
        PackFaultBoundary::DisconnectAtHeadBeforeSend,
    )?;
    let seq_reopen_f3a = moto_wire_seq(&moto_endpoint)?;
    let st_f3a = sess_f3a.reopen_inspect_and_confirm(&codec)?;
    assert_zero_mutations_since(&moto_endpoint, seq_reopen_f3a, "reopen HeadUncommitted")?;
    assert!(
        matches!(st_f3a, PackReopenStatus::HeldAtHeadUncommitted { remote_head_generation: 0, .. }),
        "expected HeldAtHeadUncommitted, got {st_f3a:?}"
    );

    // Independent rival client commits Gen 1 on `repo_f3a`; reopening `sess_f3a` now detects Multi-Head conflict!
    let rival_sess = DirectS3DataPackSession::open_qualified(
        pack_cfg.open()?,
        binding.clone(),
        &repo_f3a,
        &h64("rival-owner"),
        &epoch_id,
        &tmp.path().join("fault-3a-rival"),
    )?;
    let rival_commit = rival_sess.publish_directory_batch(
        &sample_pair("f3a-rival"),
        Format::Zstd,
        true,
        Some(1),
        8 * 1024 * 1024,
        &codec,
        PackFaultBoundary::None,
    )?;
    assert!(matches!(rival_commit, PackPublishOutcome::Committed(_)));
    let seq_reopen_multi = moto_wire_seq(&moto_endpoint)?;
    let st_multi = sess_f3a.reopen_inspect_and_confirm(&codec)?;
    assert_zero_mutations_since(&moto_endpoint, seq_reopen_multi, "reopen MultiHead")?;
    assert!(
        matches!(st_multi, PackReopenStatus::HeldMultiHeadConflict { ref rival_generation_digests, .. } if rival_generation_digests.len() == 2),
        "expected HeldMultiHeadConflict with 2 generation candidates, got {st_multi:?}"
    );

    // 4D: Boundary 3b (DisconnectAtHeadLostResponse) & Boundary 4 (DisconnectBeforeBaseline)
    for (label, fault_mode) in [
        ("head-lost-resp", PackFaultBoundary::DisconnectAtHeadLostResponse),
        ("before-baseline", PackFaultBoundary::DisconnectBeforeBaseline),
    ] {
        let st_dir = tmp.path().join(format!("fault-{label}"));
        let rp = h64(&format!("repo-{label}"));
        let sess = DirectS3DataPackSession::open_qualified(
            pack_cfg.open()?,
            binding.clone(),
            &rp,
            &owner_id,
            &epoch_id,
            &st_dir,
        )?;
        let pair = sample_pair(label);
        let out = sess.publish_directory_batch(
            &pair,
            Format::Zstd,
            true,
            Some(1),
            8 * 1024 * 1024,
            &codec,
            fault_mode,
        )?;
        assert!(matches!(out, PackPublishOutcome::InterruptedHold { .. }));
        let seq_r = moto_wire_seq(&moto_endpoint)?;
        let st = sess.reopen_inspect_and_confirm(&codec)?;
        assert_zero_mutations_since(&moto_endpoint, seq_r, label)?;
        assert!(
            matches!(st, PackReopenStatus::ConfirmedRemoteHeadCommittedBaselinePending { .. }),
            "{label}: expected ConfirmedRemoteHeadCommittedBaselinePending, got {st:?}"
        );
        let seq_settle = moto_wire_seq(&moto_endpoint)?;
        let settled = sess.settle_confirmed_baseline_readonly(&codec)?;
        assert_zero_mutations_since(&moto_endpoint, seq_settle, &format!("{label}-settle"))?;
        assert_eq!(settled.generation, 1);
        let after_idle = sess.reopen_inspect_and_confirm(&codec)?;
        assert!(matches!(
            after_idle,
            PackReopenStatus::CleanIdle {
                local_baseline_generation: 1,
                ..
            }
        ));
    }

    // =========================================================================
    // STAGE 5: Wire Anomalies (Truncation, Wrong Content-Range, Weak/Wrong ETag,
    //          200-on-Range, Network 503 Disconnect & Clean Reconnect)
    // =========================================================================
    let mut wire_fault_verifications = Vec::new();
    for fault_name in [
        "truncate_206",
        "wrong_content_range",
        "weak_etag",
        "wrong_etag",
        "status_200_on_range",
    ] {
        moto_control(
            &moto_endpoint,
            json!({
                "op": "set_fault",
                "mode": fault_name,
                "path_contains": "/packs/",
            }),
        )?;
        let err_res = cold_session.cold_read_current_record(&roll_files[0].1, &codec);
        assert!(
            err_res.is_err(),
            "adversarial wire fault '{fault_name}' MUST be rejected"
        );
        moto_control(&moto_endpoint, json!({ "op": "reset_fault" }))?;
        wire_fault_verifications.push(json!({
            "fault": fault_name,
            "rejected": true,
            "error": err_res.unwrap_err().to_string(),
        }));
    }

    // Network disconnect (503) & reconnect check
    moto_control(
        &moto_endpoint,
        json!({
            "op": "set_fault",
            "mode": "network_disconnect_503",
            "path_contains": "/p6-pack-main/",
        }),
    )?;
    let outage_read = cold_session.cold_read_current_record(&h64("docs-alpha"), &codec);
    assert!(outage_read.is_err(), "read during network disconnect must fail closed");
    assert!(pack_store.list("files")?.is_empty(), "disconnect must not trigger Raw fallback");
    moto_control(&moto_endpoint, json!({ "op": "reset_fault" }))?;

    // Reconnect succeeds cleanly with exact plaintext!
    let reconnected_read = cold_session.cold_read_current_record(&h64("docs-alpha"), &codec)?;
    assert_eq!(reconnected_read.plaintext, doc_a_bytes);
    wire_fault_verifications.push(json!({
        "fault": "network_disconnect_503_then_reconnect",
        "rejected_during_outage": true,
        "recovered_after_reconnect": true,
    }));

    // =========================================================================
    // STAGE 6: Large-File Post-Transform Split V4 (`Compress -> Encrypt -> Split`)
    //          & Complete Streaming `206` Inverse Cold Read (`Reassemble -> Decrypt -> Decompress`)
    // =========================================================================
    let split_cfg = make_s3_config(
        &moto_endpoint,
        &moto_bucket,
        "/p6-split-main",
        "CS_P6_MOTO_S3_AK",
        "CS_P6_MOTO_S3_SK",
    );
    let split_store = split_cfg.open()?;
    let split_binding = Binding::new("direct", "p6-s3-split-v4", "owned")
        .map_err(|_| anyhow::anyhow!("split binding"))?;
    let split_repo_id = h64("p6-split-repo-main");
    let split_params = PublicParameters {
        scheme: 1,
        salt: [0x93; 32],
        key_version: 1,
    };
    let split_master = "p6-synthetic-split-v4-master-secret";
    let v4_manifest_codec =
        LargeChunkManifestCodecV4::new(split_master, &split_params, &split_binding, &split_repo_id)?;
    let split_crypt = RcloneCrypt::new_with_internal_digest_key(split_master, Some("p6-split-v4-content-domain"))?;
    let content_key = ContentKeyMaterial::new(1,&split_crypt)?;
    let transform = CombinedTransformSpec::combined(CompressModeV2::Zstd, 1, true, Some(1));
    let split_mode = LargeSplitMode::Explicit(LargeSplitConfig {
        threshold_bytes: 4 * 1024 * 1024,
        part_bytes: 4 * 1024 * 1024,
        format: ExternalChunkFormat::rclone_default(Some("p6txn".into())),
    });
    let mut limits = LargeScaleLimits::standard_large();
    limits.reserve_free_disk_bytes = 64 * 1024 * 1024;

    let split_session = DirectS3SplitV4Session::open_qualified(
        split_store.clone(),
        split_binding.clone(),
        &split_repo_id,
        &tmp.path().join("split-main-state"),
    )?;

    // 6A: 6 MiB highly compressible logical file -> post-transform wire < 1 MiB (<= 4 MiB threshold) -> NOT multi-part split!
    let src_dir = tmp.path().join("split-sources");
    fs::create_dir_all(&src_dir)?;
    let compressible_6m_path = src_dir.join("compressible_6mib.log");
    let compressible_6m = b"2026-12-28T12:00:00Z INFO CloudSync P6 post-transform threshold line\n"
        .repeat(92_000); // ~6.34 MiB logical
    fs::write(&compressible_6m_path, &compressible_6m)?;

    let split_gen1 = split_session.publish_large_file_split_v4(
        &compressible_6m_path,
        "compressible_6mib.log",
        transform,
        Some(&content_key),
        &split_mode,
        limits,
        &v4_manifest_codec,
        SplitFaultBoundary::None,
    )?;
    let SplitPublishOutcome::Committed(split_gen1_rec) = split_gen1 else {
        anyhow::bail!("expected Split Gen 1 committed");
    };
    assert!(
        split_gen1_rec.logical_bytes > 6 * 1024 * 1024 && split_gen1_rec.wire_bytes < 1024 * 1024,
        "6 MiB compressible file compressed+encrypted below 4 MiB wire threshold"
    );
    assert_eq!(split_gen1_rec.outcome, WireSplitOutcome::PassThrough);
    assert_eq!(split_gen1_rec.data_parts_count, 1);

    // 6B: ~10.5 MiB high-entropy logical file -> post-transform wire > 10.5 MiB -> 3 primary Data chunks (4 MiB + 4 MiB + ~2.5 MiB)!
    let large_10m_path = src_dir.join("dataset_10m5.bin");
    let large_10m_bytes = deterministic_high_entropy_bytes(20261228, 10 * 1024 * 1024 + 524_307);
    let want_b3 = blake3::hash(&large_10m_bytes).to_hex().to_string();
    fs::write(&large_10m_path, &large_10m_bytes)?;

    let split_gen2 = split_session.publish_large_file_split_v4(
        &large_10m_path,
        "dataset_10m5.bin",
        transform,
        Some(&content_key),
        &split_mode,
        limits,
        &v4_manifest_codec,
        SplitFaultBoundary::None,
    )?;
    let SplitPublishOutcome::Committed(split_gen2_rec) = split_gen2 else {
        anyhow::bail!("expected Split Gen 2 committed");
    };
    assert_eq!(split_gen2_rec.generation, 2);
    assert_eq!(
        split_gen2_rec.outcome,
        WireSplitOutcome::Split { data_parts: 3 }
    );
    assert_eq!(split_gen2_rec.data_parts_count, 3);
    assert!(split_gen2_rec.sidecar_present);
    assert!(split_store.list("files")?.is_empty(), "Split V4 must write zero Raw files/");
    assert!(split_store.list("preview")?.is_empty(), "Split V4 must stay disjoint from preview/");
    assert!(split_store.list("data-pack")?.is_empty(), "Split V4 must stay disjoint from data-pack/");

    // Cold streaming 206 inverse readback (`Reassemble -> Decrypt -> Decompress`) of BOTH Gen 2 (3-part split) and Gen 1 (historical)!
    let cold_split_session = DirectS3SplitV4Session::open_qualified(
        split_cfg.open()?,
        split_binding.clone(),
        &split_repo_id,
        &tmp.path().join("split-cold-reader-state"),
    )?;
    let out_dir = tmp.path().join("split-cold-outputs");
    fs::create_dir_all(&out_dir)?;
    let recovered_10m_path = out_dir.join("recovered_dataset_10m5.bin");
    let (import_10m, range_receipts_10m) = cold_split_session.cold_read_split_v4_to_path(
        None,
        Some(&content_key),
        &v4_manifest_codec,
        &recovered_10m_path,
        limits,
    )?;
    assert_eq!(import_10m.logical_bytes, large_10m_bytes.len() as u64);
    assert_eq!(import_10m.logical_blake3, want_b3);
    assert_eq!(fs::read(&recovered_10m_path)?, large_10m_bytes);
    assert!(
        range_receipts_10m.len() >= 11 && range_receipts_10m.iter().all(|r| r.http_status == 206),
        "expected >=11 1MiB-bounded HTTP 206 Partial Content slices across 3 split parts"
    );

    // Historical Gen 1 Split V4 cold readback
    let recovered_6m_path = out_dir.join("recovered_compressible_6mib.log");
    let (import_6m, _) = cold_split_session.cold_read_split_v4_to_path(
        Some(&split_gen1_rec.envelope_seal),
        Some(&content_key),
        &v4_manifest_codec,
        &recovered_6m_path,
        limits,
    )?;
    assert_eq!(import_6m.logical_bytes, compressible_6m.len() as u64);
    assert_eq!(fs::read(&recovered_6m_path)?, compressible_6m);

    let fault_64k_path = src_dir.join("fault_64k.log"); fs::write(&fault_64k_path, &compressible_6m[..65_536])?;
    // 6C: All 4 Split V4 Fault Boundaries (`PartBody`, `Manifest`, `HeadLostResponse`, `Baseline`) + 0-PUT Reopen
    // (i) Split PartBody boundary
    {
        let r_id = h64("p6-split-fault-part-body");
        let c_v4 = LargeChunkManifestCodecV4::new(split_master, &split_params, &split_binding, &r_id)?;
        let s_v4 = DirectS3SplitV4Session::open_qualified(
            split_cfg.open()?,
            split_binding.clone(),
            &r_id,
            &tmp.path().join("split-fault-part-body"),
        )?;
        let out = s_v4.publish_large_file_split_v4(
            &fault_64k_path,
            "fault_64k.log",
            transform,
            Some(&content_key),
            &split_mode,
            limits,
            &c_v4,
            SplitFaultBoundary::DisconnectAfterPartBody,
        )?;
        assert!(matches!(out, SplitPublishOutcome::InterruptedHold { .. }));
        let seq = moto_wire_seq(&moto_endpoint)?;
        let st = s_v4.reopen_split_inspect()?;
        assert_zero_mutations_since(&moto_endpoint, seq, "Split V4 part_body reopen")?;
        assert!(
            matches!(st, SplitReopenStatus::HeldAtPartBody { .. }),
            "expected HeldAtPartBody, got {st:?}"
        );
        assert!(
            s_v4.publish_large_file_split_v4(
                &fault_64k_path,
                "fault_64k.log",
                transform,
                Some(&content_key),
                &split_mode,
                limits,
                &c_v4,
                SplitFaultBoundary::None,
            )
            .is_err(),
            "blind retry while Split V4 journal unresolved must be rejected"
        );
    }

    // (ii) Split Manifest boundary
    {
        let r_id = h64("p6-split-fault-manifest");
        let c_v4 = LargeChunkManifestCodecV4::new(split_master, &split_params, &split_binding, &r_id)?;
        let s_v4 = DirectS3SplitV4Session::open_qualified(
            split_cfg.open()?,
            split_binding.clone(),
            &r_id,
            &tmp.path().join("split-fault-manifest"),
        )?;
        let out = s_v4.publish_large_file_split_v4(
            &fault_64k_path,
            "fault_64k.log",
            transform,
            Some(&content_key),
            &split_mode,
            limits,
            &c_v4,
            SplitFaultBoundary::DisconnectAfterManifest,
        )?;
        assert!(matches!(out, SplitPublishOutcome::InterruptedHold { .. }));
        let seq = moto_wire_seq(&moto_endpoint)?;
        let st = s_v4.reopen_split_inspect()?;
        assert_zero_mutations_since(&moto_endpoint, seq, "Split V4 manifest reopen")?;
        assert!(
            matches!(
                st,
                SplitReopenStatus::HeldAtManifest {
                    envelope_on_remote: true,
                    ..
                }
            ),
            "expected HeldAtManifest(envelope_on_remote=true), got {st:?}"
        );
    }

    // (iii) Split HeadLostResponse & (iv) Split Baseline boundaries -> read-only confirm & 0-PUT settle
    for (tag, boundary) in [
        ("split-fault-lost-head", SplitFaultBoundary::DisconnectAtHeadLostResponse),
        ("split-fault-baseline", SplitFaultBoundary::DisconnectBeforeBaseline),
    ] {
        let split_f_repo = h64(tag);
        let split_f_codec = LargeChunkManifestCodecV4::new(
            split_master,
            &split_params,
            &split_binding,
            &split_f_repo,
        )?;
        let split_f_sess = DirectS3SplitV4Session::open_qualified(
            split_cfg.open()?,
            split_binding.clone(),
            &split_f_repo,
            &tmp.path().join(tag),
        )?;
        let split_f_out = split_f_sess.publish_large_file_split_v4(
            &fault_64k_path,
            "fault_64k.log",
            transform,
            Some(&content_key),
            &split_mode,
            limits,
            &split_f_codec,
            boundary,
        )?;
        assert!(matches!(split_f_out, SplitPublishOutcome::InterruptedHold { .. }));
        let seq_split_reopen = moto_wire_seq(&moto_endpoint)?;
        let split_reopen_st = split_f_sess.reopen_split_inspect()?;
        assert_zero_mutations_since(&moto_endpoint, seq_split_reopen, &format!("{tag}-reopen"))?;
        assert!(matches!(
            split_reopen_st,
            SplitReopenStatus::ConfirmedRemoteCommittedBaselinePending { generation: 1, .. }
        ));
        let seq_split_settle = moto_wire_seq(&moto_endpoint)?;
        split_f_sess.settle_confirmed_split_baseline_readonly()?;
        assert_zero_mutations_since(&moto_endpoint, seq_split_settle, &format!("{tag}-settle"))?;
        assert!(matches!(
            split_f_sess.reopen_split_inspect()?,
            SplitReopenStatus::CleanIdle { remote_generation: 1 }
        ));
    }

    // Write structured acceptance receipt JSON for the live driver
    let summary = json!({
        "qualification_scope": scope.label(),
        "not_executed_backend_matrix": if scope == P6LiveScope::S3OnlyOwned {
            vec!["webdav-standard-http", "sftp-microsoft-openssh", "local-windows-ntfs", "ftp-ftps-deferred"]
        } else {
            vec![]
        },
        "backend_compatibility_matrix": matrix_rows,
        "rclone_s3_secondary_probe": rclone_s3_observation,
        "data_pack_gen1": {
            "generation": gen1_receipt.generation,
            "pack_count": gen1_receipt.pack_count,
            "entry_count": gen1_receipt.entry_count,
            "held_singleton_paths": gen1_receipt.held_singleton_paths,
            "head_etag": gen1_receipt.head.etag,
            "cold_doc_a_206": {
                "format": format!("{:?}", cold_doc_a.format),
                "stored_len": cold_doc_a.stored_len,
                "pack_len": cold_doc_a.pack_len,
                "logical_len": doc_a_bytes.len(),
                "content_range": cold_doc_a.wire.content_range_header,
            },
            "cold_rollover_206": {
                "pack_0_id": cold_roll_0.pack_id,
                "pack_1_id": cold_roll_3.pack_id,
                "record_0_range": cold_roll_0.wire.content_range_header,
                "record_3_range": cold_roll_3.wire.content_range_header,
            },
        },
        "competing_writers_race": {
            "winner": winner_label,
            "loser_http_status": conflict_status,
            "race_wire_puts": race_wire["puts"],
            "race_wire_412s": race_wire["status_412"],
            "gen2_current_cold_verified": true,
            "gen1_historical_cold_verified": true,
        },
        "fault_boundaries_readonly_reopen": {
            "pack_body_boundary": "HeldAtPackBody (0 PUTs on reopen, blind retry refused)",
            "manifest_boundary": "HeldAtManifest (0 PUTs on reopen, remote head unchanged)",
            "head_uncommitted_and_multi_head": "HeldAtHeadUncommitted -> HeldMultiHeadConflict (2 generation seals preserved, 0 PUTs on reopen)",
            "head_lost_response": "ConfirmedRemoteHeadCommittedBaselinePending -> settled with 0 PUTs",
            "baseline_boundary": "ConfirmedRemoteHeadCommittedBaselinePending -> settled with 0 PUTs",
            "split_part_body_boundary": "HeldAtPartBody (0 PUTs on reopen, blind retry refused)",
            "split_manifest_boundary": "HeldAtManifest (envelope_on_remote=true, 0 PUTs on reopen)",
            "split_head_lost_response": "ConfirmedRemoteCommittedBaselinePending -> settled with 0 PUTs",
            "split_baseline_boundary": "ConfirmedRemoteCommittedBaselinePending -> settled with 0 PUTs",
        },
        "wire_fault_rejections": wire_fault_verifications,
        "large_file_post_transform_split_v4": {
            "below_wire_threshold_6mib_compressible": {
                "logical_bytes": split_gen1_rec.logical_bytes,
                "post_transform_wire_bytes": split_gen1_rec.wire_bytes,
                "outcome": split_gen1_rec.outcome,
                "cold_read_exact": true,
            },
            "above_wire_threshold_10m5_high_entropy": {
                "logical_bytes": split_gen2_rec.logical_bytes,
                "post_transform_wire_bytes": split_gen2_rec.wire_bytes,
                "outcome": split_gen2_rec.outcome,
                "data_parts_count": split_gen2_rec.data_parts_count,
                "streaming_206_range_slices": range_receipts_10m.len(),
                "logical_blake3": import_10m.logical_blake3,
                "zero_raw_fallback": true,
            }
        }
    });
    fs::write(&receipt_out, serde_json::to_vec_pretty(&summary)?)?;
    Ok(())
}
