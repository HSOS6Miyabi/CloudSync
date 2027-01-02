//! CloudSync virtual disk mounts backed by WinFsp.
//!
//! Public CLI surface (see `docs/winfsp-mount.md`):
//! * `cloudsync mount <remote:path> <mountpoint> [rclone-style flags]`
//! * `cloudsync mount --storage <config.json> [--remote-path <subpath>] <mountpoint> [flags]`
//! * `cloudsync unmount <mountpoint> [--json]`
//! * `cloudsync mount-status [--json]`
//! * `cloudsync storage-usage [--storage <config.json>] [--root <dir>] [--json]`
//!
//! The Rust side resolves the CloudSync source, validates and auto-tunes the
//! VFS options, starts the storage bridge when needed, and supervises the
//! bundled native WinFsp helper (`mount-helper/`, adapted from OpenList's
//! proven go-winfsp VFS). Default Windows behaviour is a network drive
//! (DriveType=4); `--network-mode=false` exposes a local disk drive instead.

pub mod bridge;
pub mod capacity;
pub mod helper;
pub mod options;
pub mod status;
pub mod wps_bridge;

use anyhow::{bail, ensure, Context, Result};
use clap::Args;
use serde_json::{json, Value};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use status::MountRecord;

// The Go local backend uses the same lowercase 128-bit prefix for one path.
// WPS virtual IDs keep their existing NUL-delimited component boundaries.
fn entry_id(parts: &[&str]) -> String {
    let mut h = blake3::Hasher::new();
    for (i, part) in parts.iter().enumerate() {
        if i != 0 {
            h.update(&[0]);
        }
        h.update(part.as_bytes());
    }
    h.finalize().to_hex()[..32].to_owned()
}

/// The synchronous mount supervisor owns exactly one loopback listener.
pub struct BridgeHandle {
    pub endpoint: String,
    pub token: String,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    listener: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
}

impl BridgeHandle {
    fn start(app: axum::Router, token: String) -> Result<Self> {
        let runtime = cloudsync_transfer_io::runtime()?;
        let socket = std::net::TcpListener::bind("127.0.0.1:0").context("bind VFS loopback listener")?;
        socket.set_nonblocking(true)?;
        let endpoint = format!("http://{}", socket.local_addr()?);
        // Register before returning the endpoint. A failed registration is
        // a startup error, never an apparently successful dead bridge.
        let listener = {
            let _entered = runtime.enter();
            tokio::net::TcpListener::from_std(socket).context("register VFS listener")?
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = runtime.spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move { let _ = rx.await; })
                .await
        });
        Ok(Self { endpoint, token, stop: Some(tx), listener: Some(task) })
    }

    fn stop(&mut self) {
        let Some(mut listener) = self.listener.take() else { return };
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        let drain = async move {
            match tokio::time::timeout(Duration::from_secs(10), &mut listener).await {
                Ok(Ok(Ok(()))) => {}
                Ok(Ok(Err(e))) => eprintln!("VFS listener failed: {e}"),
                Ok(Err(e)) => eprintln!("VFS listener task failed: {e}"),
                Err(_) => {
                    // Stop waiting for stalled HTTP connections. Never cancel
                    // the separate dispatch job owning a publication lease.
                    listener.abort();
                    let _ = tokio::time::timeout(Duration::from_secs(1), listener).await;
                    eprintln!("VFS listener shutdown timed out; outstanding requests may be incomplete");
                }
            }
        };
        if tokio::runtime::Handle::try_current().is_ok() {
            // A handle dropped by an async owner must never block its reactor.
            // This runtime is process-wide and already initialized by start.
            if let Ok(runtime) = cloudsync_transfer_io::runtime() {
                runtime.spawn(drain);
            }
        } else {
            cloudsync_transfer_io::wait(drain);
        }
    }

    pub fn shutdown(mut self) {
        self.stop();
    }
}

impl Drop for BridgeHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Both bridges stage only complete HTTP bodies. The path guard moves into
/// the publication job so cancellation never deletes a file under a reader.
async fn stage_http_body(
    body: axum::body::Body,
    expected: Option<u64>,
) -> Result<(tempfile::TempPath, u64), (axum::http::StatusCode, String)> {
    use axum::http::StatusCode;
    use futures_util::StreamExt;
    let error = |e:std::io::Error| (StatusCode::INTERNAL_SERVER_ERROR, format!("upload staging: {e}"));
    let (file,path)=tempfile::Builder::new().prefix("cloudsync-vfs-upload-")
        .suffix(".part").tempfile().map_err(error)?.into_parts();
    let mut writer=cloudsync_transfer_io::file::StageWriter::new(file).map_err(error)?;
    let mut total=0u64;
    let mut stream=body.into_data_stream();
    while let Some(chunk)=stream.next().await {
        let chunk=chunk.map_err(|_|(StatusCode::BAD_REQUEST,"incomplete upload body".to_owned()))?;
        total=total.checked_add(chunk.len() as u64).filter(|n|expected.is_none_or(|e|*n<=e))
            .ok_or_else(||(StatusCode::BAD_REQUEST,"upload exceeds declared length".to_owned()))?;
        writer.write_all(&chunk).await.map_err(error)?;
    }
    if expected.is_some_and(|e|e!=total){
        return Err((StatusCode::BAD_REQUEST,"upload size mismatch".into()));
    }
    writer.finish().map_err(error)?;
    Ok((path,total))
}

#[derive(Args, Clone, Debug)]
pub struct MountArgs {
    /// Source and mount point. Either `<remote:path> <mountpoint>` or, with
    /// --storage, just `<mountpoint>`. Remotes: local:<dir>,
    /// storage:<config.json>[:<subpath>], wps:<config.json>[:<subpath>],
    /// <name>:<path> from --config, or a bare existing directory/config path.
    #[arg(value_name = "REMOTE_OR_MOUNTPOINT", num_args = 0..=2)]
    pub paths: Vec<String>,
    /// CloudSync storage configuration file (direct storage or WPS).
    #[arg(long)]
    pub storage: Option<PathBuf>,
    /// Subdirectory inside the remote tree (or inside the local WPS workspace).
    #[arg(long)]
    pub remote_path: Option<String>,
    /// Local synced workspace folder (required for WPS config storage mounts;
    /// optional for storage-usage workspace sizing).
    #[arg(long)]
    pub root: Option<PathBuf>,
    /// Workspace state directory (accepted for parity/identity; optional).
    #[arg(long)]
    pub state: Option<PathBuf>,
    /// Explicit private, standalone CloudSync mounted processor state (Windows
    /// Local fresh-create-only). Never uses the generic mount cache/status.
    #[arg(long)]
    pub owned_processor_state:Option<PathBuf>,
    /// Enroll a genuinely new standalone owner with its actual remote-root
    /// marker. Existing/registered state or root owner is never adopted.
    #[arg(long,requires="owned_processor_state")]
    pub enroll_owned_processor:bool,
    /// Remotes registry JSON for `<name>:<path>` syntax.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// VFS cache mode: auto, off, minimal, writes or full (default auto).
    #[arg(long, value_name = "MODE")]
    pub vfs_cache_mode: Option<String>,
    /// Maximum VFS disk cache size, e.g. 10Gi (0/off = unlimited; default auto).
    #[arg(long, visible_alias = "cache-max-size", value_name = "SIZE")]
    pub vfs_cache_max_size: Option<String>,
    /// Maximum age of VFS cache entries, e.g. 24h or 7d (0/off = never expire).
    #[arg(long, visible_alias = "cache-max-age", value_name = "DURATION")]
    pub vfs_cache_max_age: Option<String>,
    /// Directory for cache and staged uploads (alias: --cache-dir).
    #[arg(long, visible_alias = "cache-dir", value_name = "DIR")]
    pub vfs_cache_dir: Option<String>,
    /// Extra read-ahead per request, e.g. 16Mi (0 = disabled; default auto).
    #[arg(long, value_name = "SIZE")]
    pub vfs_read_ahead: Option<String>,
    /// VFS read block size, e.g. 4Mi (default auto per backend).
    #[arg(long, value_name = "SIZE")]
    pub vfs_read_chunk_size: Option<String>,
    /// Upper bound for the read-ahead window, e.g. 64Mi (0 = unlimited).
    #[arg(long, value_name = "SIZE")]
    pub vfs_read_chunk_size_limit: Option<String>,
    /// Per-handle read buffer, e.g. 1Mi (0 = disabled; default auto).
    #[arg(long, value_name = "SIZE")]
    pub buffer_size: Option<String>,
    /// Directory listing cache TTL, e.g. 1m (0 = disabled; default auto).
    #[arg(long, value_name = "DURATION")]
    pub dir_cache_time: Option<String>,
    /// File attribute cache TTL, e.g. 1s (0 = disabled; default auto).
    #[arg(long, value_name = "DURATION")]
    pub attr_timeout: Option<String>,
    /// Volume label (default CloudSync).
    #[arg(long, value_name = "NAME")]
    pub volname: Option<String>,
    /// Force a read-only mount.
    #[arg(long)]
    pub read_only: bool,
    /// Expose as a Windows network drive (default true). Use
    /// --network-mode=false for a local disk drive. `--network-mode` and
    /// `--network-mode=<true|false>` are both accepted.
    #[arg(long, num_args = 0..=1, default_missing_value = "true", value_name = "BOOL")]
    pub network_mode: Option<String>,
    /// Resolve and print the effective options without mounting.
    #[arg(long)]
    pub dry_run: bool,
    /// Detach after the mount is ready; the command returns one JSON result.
    #[arg(long, visible_alias = "daemon")]
    pub background: bool,
    /// Machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
    /// Enable WinFsp debug logging in the helper.
    #[arg(long)]
    pub debug: bool,
}

#[derive(Args, Clone, Debug)]
pub struct UnmountArgs {
    /// Mount point: drive letter (R:) or directory previously mounted.
    pub mountpoint: String,
    /// Machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Clone, Debug)]
pub struct StatusArgs {
    /// Machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Clone, Debug)]
pub struct StorageUsageArgs {
    /// CloudSync storage configuration JSON.
    #[arg(long)]
    pub storage: Option<PathBuf>,
    /// Local workspace/root directory; may be used alone for local volume
    /// quota, or with --storage / --server / --restic-repo for workspace_bytes.
    #[arg(long)]
    pub root: Option<PathBuf>,
    /// CloudSync Server base URL (queries authenticated GET /v1/storage/usage).
    #[arg(long, value_name = "URL")]
    pub server: Option<String>,
    /// Security choices for the Native CloudSync Server API only.
    #[command(flatten)]
    pub connection_security: crate::native_connection_security_cli::NativeConnectionSecurityArgs,
    /// Restic repository target (local directory path, storage config JSON, or remote repo URI).
    #[arg(long, value_name = "REPO")]
    pub restic_repo: Option<String>,
    /// Workspace state directory (accepted; optional).
    #[arg(long)]
    pub state: Option<PathBuf>,
    /// Machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug)]
enum MountSource {
    Local { root: PathBuf },
    Bridge { config_path: PathBuf, remote_path: String, driver: String },
    /// Direct remote WPS 365 tree served by `wps_bridge` over the loopback
    /// bridge protocol (no local synced workspace required).
    WpsBridge { config_path: PathBuf, remote_path: String },
}

#[derive(Debug)]
struct ResolvedRemote {
    /// Human/registry identity recorded in mount state.
    remote: String,
    /// MountInfo.backend: "local" | "direct" | "wps".
    backend: String,
    caps: options::Caps,
    source: MountSource,
}

fn parse_bool_flag(raw: Option<&str>, flag: &str) -> Result<Option<bool>> {
    match raw {
        None => Ok(None),
        Some(v) => match v.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Ok(Some(true)),
            "false" | "0" | "no" | "off" => Ok(Some(false)),
            other => bail!("invalid {flag} value {other:?} (want true or false)"),
        },
    }
}

fn validate_rel(raw: &str) -> Result<String> {
    let s = raw.trim().trim_matches(['/', '\\']).replace('\\', "/");
    if s.is_empty() {
        return Ok(String::new());
    }
    ensure!(!s.contains('\0'), "remote path contains a NUL character");
    for part in s.split('/') {
        ensure!(!part.is_empty() && part != "." && part != "..", "invalid remote path {raw:?}");
        ensure!(!part.contains(':'), "invalid remote path {raw:?}");
    }
    Ok(s)
}

fn join_rel(a: &str, b: &str) -> String {
    match (a.trim_matches('/'), b.trim_matches('/')) {
        ("", x) => x.to_string(),
        (x, "") => x.to_string(),
        (x, y) => format!("{x}/{y}"),
    }
}

/// Extract the mountpoint from positional arguments (also used by background
/// mode before the daemon is started).
fn mountpoint_string(args: &MountArgs) -> Result<String> {
    let expected = if args.storage.is_some() { 1 } else { 2 };
    ensure!(
        args.paths.len() == expected,
        "usage: cloudsync mount <remote:path> <mountpoint>  (or: cloudsync mount --storage <config.json> [--remote-path <subpath>] <mountpoint>)"
    );
    Ok(if args.storage.is_some() { args.paths[0].clone() } else { args.paths[1].clone() })
}

fn default_cache_dir(id: &str) -> String {
    if std::env::var("CLOUDSYNC_MOUNT_STATE_DIR").ok().is_some_and(|v| !v.trim().is_empty()) {
        return status::state_dir().join("cache").join(id).to_string_lossy().to_string();
    } else if let Ok(v) = std::env::var("LOCALAPPDATA") {
        if !v.trim().is_empty() {
            return PathBuf::from(v).join("CloudSync").join("mount-cache").join(id).to_string_lossy().to_string();
        }
    }
    std::env::temp_dir().join("cloudsync-mount-cache").join(id).to_string_lossy().to_string()
}

// Older default cache directories used the previous mount ID. Staging paths
// in recovery.json are absolute, so never rename or copy those directories.
// Only a matching, stopped mount may reuse its own verified default location.
fn recovery_cache_dir(state_dir: &Path, mp: &str, remote: &str, backend: &str, current: String) -> String {
    let Some(parent) = Path::new(&current).parent() else { return current };
    let pending = |dir: &Path| dir.join("cloudsync-vfs-writes").join("recovery.json").is_file();
    if pending(Path::new(&current)) {
        return current;
    }
    let Ok(entries) = fs::read_dir(parent) else { return current };
    let mut candidates = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(id) = name.to_str() else { continue };
        if id.len() != 16 || !id.bytes().all(|b| b.is_ascii_hexdigit())
            || !entry.file_type().is_ok_and(|t| t.is_dir()) || !pending(&entry.path()) {
            continue;
        }
        candidates.push(entry.path());
    }
    if candidates.is_empty() {
        return current;
    }
    if let Some((id, record)) = status::find_record_for(state_dir, mp) {
        let previous = parent.join(id);
        if record.remote == remote && record.backend == backend && !status::process_alive_pub(record.pid)
            && Path::new(&record.cache_dir) == previous && candidates.contains(&previous) {
            return record.cache_dir;
        }
    }
    for path in candidates {
        eprintln!("mount: retained writes in {} left untouched. Verify the original mount before using --vfs-cache-dir to recover them.", path.display());
    }
    current
}

fn source_notes() -> &'static str {
    "local:<dir> mounts a local CloudSync workspace/synced folder; --storage <config.json> mounts a direct-storage config (remote tree under files/), a direct remote WPS 365 tree (no --root), or, with --root <local synced folder>, a WPS local workspace; restic repositories are not file trees."
}

/// Verify that `candidate` (which may not exist yet) stays below `base`.
/// Both are canonicalized as far as they exist so `..` segments and symlink or
/// junction components cannot redirect a remote subpath outside its root.
fn ensure_within(base: &Path, candidate: &Path) -> Result<()> {
    let base_c = fs::canonicalize(base).with_context(|| format!("resolve mount base {}", base.display()))?;
    let mut probe = candidate.to_path_buf();
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    while !probe.exists() {
        let Some(name) = probe.file_name().map(|n| n.to_os_string()) else { break };
        suffix.push(name);
        if !probe.pop() {
            break;
        }
    }
    let mut resolved = fs::canonicalize(&probe).with_context(|| format!("resolve path {}", probe.display()))?;
    for part in suffix.iter().rev() {
        resolved.push(part);
    }
    ensure!(
        resolved.starts_with(&base_c),
        "remote subpath {} escapes mount root {}",
        candidate.display(),
        base_c.display()
    );
    Ok(())
}

fn disabled_processor_value(value:&str)->bool{
    matches!(value.trim().to_ascii_lowercase().as_str(),""|"off"|"false"|"0"|"none")
}
/// Raw configured Local passthrough must have no active or unknown configured
/// processors. Known harmless compression tuning alone does not turn on a
/// processor, but rules, credentials and unknown aliases never imply raw.
fn local_config_requires_processor(config:&cloudsync_store::remote_store::Config)->bool{
    use cloudsync_base::processor_family::ProcessorFamily;
    if config.processor_family!=ProcessorFamily::CloudSync{return true}
    if config.credentials.keys().any(|key|key.starts_with("transform_")){return true}
    config.options.iter().any(|(key,value)|match key.as_str(){
        "transform_compress"|"transform_encrypt"|"transform_pack"|"transform_split"|"transform_split_mode"|"transform_encrypt_names"|"transform_filename_encryption"=>!disabled_processor_value(value),
        "transform_compress_level"|"transform_write_levels"|"transform_split_chunk_mib"|"transform_split_threshold_mib"|"transform_split_part_bytes"|"transform_split_threshold_bytes"=>false,
        "transform_rules"=>!matches!(value.trim(),""|"[]"),
        "extension_rules"=>!value.trim().is_empty(),
        _=>key.starts_with("transform_"),
    })
}
/// The actual fresh owned actor implements only ordinary adaptive codec and
/// encryption. Pack/split/name or unknown preprocessing are not raw fallback.
fn require_owned_ordinary_policy(config:&cloudsync_store::remote_store::Config)->Result<()>{
    config.require_processor_family(cloudsync_base::processor_family::ProcessorFamily::CloudSync)?;
    ensure!(config.backend=="local","owned mount native scope is currently Windows Local only");
    for (key,value) in &config.options{
        if !key.starts_with("transform_"){continue}
        let allowed=match key.as_str(){
            "transform_compress"|"transform_encrypt"|"transform_compress_level"|"transform_rules"|"transform_write_levels"|"transform_crypt_password"|"transform_crypt_password2"=>true,
            "transform_pack"|"transform_split"|"transform_split_mode"|"transform_encrypt_names"|"transform_filename_encryption"=>disabled_processor_value(value),
            "transform_split_chunk_mib"|"transform_split_threshold_mib"|"transform_split_part_bytes"|"transform_split_threshold_bytes"=>true,
            _=>false,
        };
        ensure!(allowed,"owned ordinary mount does not qualify configured processor {key}");
    }
    ensure!(config.credentials.keys().all(|key|!key.starts_with("transform_")||matches!(key.as_str(),"transform_crypt_password"|"transform_crypt_password2")),"unknown owned mount processor credential");
    Ok(())
}
fn owned_mount_source(args:&MountArgs)->Result<(ResolvedRemote,String)>{
    ensure!(cfg!(windows),"owned mounted random-write scope is not qualified on this platform");
    ensure!(!args.read_only&&args.root.is_none()&&args.config.is_none()&&args.state.is_none(),"owned mount requires explicit --storage and --owned-processor-state, not workspace/cache overrides");
    let storage=args.storage.as_ref().context("owned mount requires explicit --storage <config>")?;
    let state=args.owned_processor_state.as_ref().context("owned processor state missing")?;
    let mountpoint=mountpoint_string(args)?;let config=cloudsync_store::remote_store::Config::read(storage)?;
    require_owned_ordinary_policy(&config)?;
    let sub=validate_rel(args.remote_path.as_deref().unwrap_or(""))?;
    let prefix=if sub.is_empty(){"files".to_owned()}else{format!("files/{sub}")};
    #[cfg(windows)]
    cloudsync_engine::processor_family_gate::StandaloneLocalProcessorOwner::preflight_vfs(&config,&prefix,state,args.enroll_owned_processor)?;
    let _=state;
    let remote=if sub.is_empty(){format!("storage:{}",storage.display())}else{format!("storage:{}:{sub}",storage.display())};
    Ok((ResolvedRemote{remote,backend:"direct".into(),caps:options::Caps::remote("local","CloudSync owned Local fresh create",false),source:MountSource::Bridge{config_path:storage.clone(),remote_path:sub,driver:"local".into()}},mountpoint))
}

fn resolved_from_storage(config_path: &Path, sub: &str, root: Option<&Path>, read_only: bool) -> Result<ResolvedRemote> {
    let config = cloudsync_store::remote_store::Config::read(config_path)
        .with_context(|| format!("read storage configuration {}", config_path.display()))?;
    // Embedded subpaths (`storage:<cfg>:<sub>`, registry `path`) are validated
    // here as well as CLI flags, so ".." can never escape the mount root.
    let sub = validate_rel(sub)?;
    match config.backend.as_str() {
        "wps" => {
            let remote = if sub.is_empty() { format!("wps:{}", config_path.display()) } else { format!("wps:{}:{sub}", config_path.display()) };
            if let Some(base_raw) = root {
                // Backwards-compatible local-workspace mode: `--root <local
                // synced folder>` exposes that folder (no WPS network needed).
                let base = fs::canonicalize(base_raw).with_context(|| format!("resolve WPS workspace root {}", base_raw.display()))?;
                let mount_root = if sub.is_empty() { base.clone() } else { base.join(sub.replace('/', std::path::MAIN_SEPARATOR_STR)) };
                ensure_within(&base, &mount_root)?;
                let info = fs::metadata(&mount_root).with_context(|| format!("inspect WPS workspace root {}", mount_root.display()))?;
                ensure!(info.is_dir(), "WPS workspace root {} is not a directory", mount_root.display());
                return Ok(ResolvedRemote { remote, backend: "wps".into(), caps: options::Caps::local("wps-local", "WPS 365 local workspace", read_only), source: MountSource::Local { root: mount_root } });
            }
            // No `--root`: mount the remote WPS tree directly through the
            // authenticated WPS bridge (spaces / selected folders / subpath).
            ensure!(config.options.get("scope").map(|s| s.trim().eq_ignore_ascii_case("drive") || s.trim().eq_ignore_ascii_case("folders")).unwrap_or(true),
                "WPS option scope must be 'drive' or 'folders'");
            let caps = options::Caps::remote("wps-remote", "WPS 365 remote", read_only);
            Ok(ResolvedRemote { remote, backend: "wps".into(), caps, source: MountSource::WpsBridge { config_path: config_path.to_path_buf(), remote_path: sub.to_string() } })
        }
        "local" => {
            ensure!(!local_config_requires_processor(&config),"configured Local processor policy cannot be mounted as raw; use qualified --owned-processor-state for supported fresh ordinary writes");
            let base_raw = config.options.get("root").filter(|v| !v.trim().is_empty()).context("local storage config is missing options.root")?;
            let mut mount_root = PathBuf::from(base_raw);
            let marker=mount_root.join(".cloudsync-direct").join("owner.json");
            match fs::symlink_metadata(&marker){
                Ok(m)=>{
                    ensure!(m.is_file()&&!m.file_type().is_symlink()&&m.len()<=4096,"configured Local owner marker unknown; raw mount held");
                    use std::io::Read;
                    let mut open=fs::OpenOptions::new();open.read(true);
                    #[cfg(windows)]{
                        use std::os::windows::fs::{OpenOptionsExt,MetadataExt};
                        ensure!(m.file_attributes()&0x400==0,"configured Local owner marker reparse; raw mount held");
                        open.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
                    }
                    let file=open.open(&marker)?;
                    #[cfg(windows)]{
                        use std::os::windows::fs::MetadataExt;
                        ensure!(file.metadata()?.file_attributes()&0x400==0,"configured Local owner marker changed");
                    }
                    let mut bytes=Vec::new();file.take(4097).read_to_end(&mut bytes)?;
                    ensure!(bytes.len()<=4096,"configured Local owner marker exceeded bound");
                    let owner:Value=serde_json::from_slice(&bytes)?;
                    ensure!(owner.get("version").and_then(Value::as_u64)==Some(1)&&owner.get("workspace").and_then(Value::as_str).is_some(),"configured Local root belongs to a different processor owner; raw mount held");
                }
                Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{
                    ensure!(fs::symlink_metadata(mount_root.join(".cloudsync-direct")).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"configured Local ownership incomplete; raw mount held");
                },
                Err(e)=>return Err(e.into()),
            }
            // --root is not normally passed for direct local configs (direct
            // storage always lives in files/); it is only used for capacity.
            mount_root.push("files");
            if !sub.is_empty() {
                mount_root.push(sub.replace('/', std::path::MAIN_SEPARATOR_STR));
            }
            if read_only {
                ensure!(mount_root.is_dir(), "local direct-storage tree {} does not exist; remove --read-only or run a direct sync first", mount_root.display());
            } else {
                fs::create_dir_all(&mount_root).with_context(|| format!("create local direct-storage tree {}", mount_root.display()))?;
            }
            let base = fs::canonicalize(base_raw).with_context(|| format!("resolve local storage root {}", base_raw))?;
            let mount_root = fs::canonicalize(&mount_root).with_context(|| format!("resolve local storage tree {}", mount_root.display()))?;
            ensure_within(&base, &mount_root)?;
            let info = fs::metadata(&mount_root)?;
            ensure!(info.is_dir(), "local direct-storage tree {} is not a directory", mount_root.display());
            let remote = if sub.is_empty() { format!("storage:{}", config_path.display()) } else { format!("storage:{}:{sub}", config_path.display()) };
            Ok(ResolvedRemote { remote, backend: "direct".into(), caps: options::Caps::local("local", "CloudSync direct storage (local)", read_only), source: MountSource::Local { root: mount_root } })
        }
        other @ ("s3" | "webdav" | "ftp" | "ftps" | "sftp") => {
            let label = format!("CloudSync direct storage ({other})");
            let caps = options::Caps::remote(other, &label, read_only);
            let remote = if sub.is_empty() { format!("storage:{}", config_path.display()) } else { format!("storage:{}:{sub}", config_path.display()) };
            Ok(ResolvedRemote { remote, backend: "direct".into(), caps, source: MountSource::Bridge { config_path: config_path.to_path_buf(), remote_path: sub.to_string(), driver: other.into() } })
        }
        other => bail!("storage backend {other:?} is not mountable as a virtual disk; restic repositories are snapshots rather than file trees, and other backends are not supported. {}", source_notes()),
    }
}

fn split_config_sub(rest: &str) -> (PathBuf, String) {
    let direct = PathBuf::from(rest);
    if direct.is_file() {
        return (direct, String::new());
    }
    if let Some(idx) = rest.rfind(':') {
        let left = &rest[..idx];
        let right = &rest[idx + 1..];
        if Path::new(left).is_file() {
            return (PathBuf::from(left), right.trim_matches(['/', '\\']).to_string());
        }
    }
    (direct, String::new())
}

fn find_remotes_config(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    if let Ok(v) = std::env::var("CLOUDSYNC_REMOTES_CONFIG") {
        if !v.trim().is_empty() {
            return Some(PathBuf::from(v));
        }
    }
    if let Ok(v) = std::env::var("APPDATA") {
        if !v.trim().is_empty() {
            let p = PathBuf::from(v).join("CloudSync").join("remotes.json");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn resolve_registered_remote(name: &str, sub: &str, config_file: Option<&Path>, root_override: Option<&Path>, read_only: bool) -> Result<ResolvedRemote> {
    let Some(path) = find_remotes_config(config_file) else {
        bail!("unknown remote {name:?}: define it in a remotes file passed with --config <remotes.json> (or %APPDATA%\\CloudSync\\remotes.json), or use local:<dir> / storage:<config.json>");
    };
    let data = fs::read(&path).with_context(|| format!("read remotes config {}", path.display()))?;
    let value: Value = serde_json::from_slice(&data).with_context(|| format!("parse remotes config {}", path.display()))?;
    let entry = value.get("remotes").and_then(|v| {
        if let Some(map) = v.as_object() {
            return map.get(name).cloned();
        }
        v.as_array().and_then(|items| items.iter().find(|it| it.get("name").and_then(Value::as_str) == Some(name)).cloned())
    }).or_else(|| value.get("remotes").is_none().then(|| value.get(name).cloned()).flatten());
    let entry = entry.with_context(|| format!("remote {name:?} is not defined in {}", path.display()))?;
    let entry_sub = entry.get("path").and_then(Value::as_str).unwrap_or("").trim_matches(['/', '\\']);
    // Registry `path` and the `<name>:<path>` suffix are both caller data and
    // are validated together before any path is joined.
    let combined = validate_rel(&join_rel(entry_sub, sub))?;
    let ro = read_only || entry.get("read_only").and_then(Value::as_bool).unwrap_or(false);
    if let Some(local) = entry.get("local").and_then(Value::as_str) {
        let base = fs::canonicalize(local).with_context(|| format!("resolve local remote {local:?}"))?;
        let full = if combined.is_empty() { base.clone() } else { base.join(combined.replace('/', std::path::MAIN_SEPARATOR_STR)) };
        ensure_within(&base, &full)?;
        let info = fs::metadata(&full).with_context(|| format!("inspect local remote {} for remote {name:?}", full.display()))?;
        ensure!(info.is_dir(), "local remote root {} is not a directory", full.display());
        return Ok(ResolvedRemote { remote: format!("{name}:{combined}"), backend: "local".into(), caps: options::Caps::local("local", "CloudSync local workspace", ro), source: MountSource::Local { root: full } });
    }
    let storage = entry.get("storage").and_then(Value::as_str).context("registered remote needs a 'storage' (config.json) or 'local' (directory) field")?;
    let mut resolved = resolved_from_storage(Path::new(storage), &combined, root_override, ro)?;
    resolved.remote = format!("{name}:{combined}");
    Ok(resolved)
}

fn resolve_remote(args: &MountArgs, read_only: bool) -> Result<(ResolvedRemote, String)> {
    if let Some(storage) = &args.storage {
        let mountpoint = mountpoint_string(args)?;
        let sub = validate_rel(args.remote_path.as_deref().unwrap_or(""))?;
        let resolved = resolved_from_storage(storage, &sub, args.root.as_deref(), read_only)?;
        return Ok((resolved, mountpoint));
    }
    ensure!(args.paths.len() == 2, "usage: cloudsync mount <remote:path> <mountpoint>  (or: cloudsync mount --storage <config.json> [--remote-path <subpath>] <mountpoint>)");
    let remote_arg = args.paths[0].trim();
    let mountpoint = args.paths[1].clone();
    let sub_opt = validate_rel(args.remote_path.as_deref().unwrap_or(""))?;
    if let Some(rest) = remote_arg.strip_prefix("local:").or_else(|| remote_arg.strip_prefix("workspace:")).or_else(|| remote_arg.strip_prefix("dir:")) {
        let base = fs::canonicalize(rest).with_context(|| format!("resolve local folder {rest:?}"))?;
        let full = if sub_opt.is_empty() { base.clone() } else { base.join(sub_opt.replace('/', std::path::MAIN_SEPARATOR_STR)) };
        ensure_within(&base, &full)?;
        let info = fs::metadata(&full).with_context(|| format!("inspect local folder {}", full.display()))?;
        ensure!(info.is_dir(), "local mount root {} is not a directory", full.display());
        let remote = format!("local:{}", full.display());
        return Ok((ResolvedRemote { remote, backend: "local".into(), caps: options::Caps::local("local", "CloudSync local workspace", read_only), source: MountSource::Local { root: full } }, mountpoint));
    }
    if let Some(rest) = remote_arg.strip_prefix("storage:") {
        let (cfg, sub) = split_config_sub(rest);
        let sub = validate_rel(&sub)?;
        let combined = join_rel(&sub, &sub_opt);
        let resolved = resolved_from_storage(&cfg, &combined, args.root.as_deref(), read_only)?;
        return Ok((resolved, mountpoint));
    }
    if let Some(rest) = remote_arg.strip_prefix("wps:") {
        let (cfg, sub) = split_config_sub(rest);
        let sub = validate_rel(&sub)?;
        let combined = join_rel(&sub, &sub_opt);
        let resolved = resolved_from_storage(&cfg, &combined, args.root.as_deref(), read_only)?;
        return Ok((resolved, mountpoint));
    }
    // Bare existing path: local directory or storage config JSON.
    let bare = Path::new(remote_arg);
    if bare.exists() && !(remote_arg.len() >= 2 && remote_arg.as_bytes()[1] == b':') {
        if bare.is_dir() {
            let bare = fs::canonicalize(bare)?;
            let info = fs::metadata(&bare)?;
            ensure!(info.is_dir(), "{} is not a directory", bare.display());
            let remote = format!("local:{}", bare.display());
            return Ok((ResolvedRemote { remote, backend: "local".into(), caps: options::Caps::local("local", "CloudSync local workspace", read_only), source: MountSource::Local { root: bare.to_path_buf() } }, mountpoint));
        }
        if bare.is_file() && remote_arg.to_ascii_lowercase().ends_with(".json") {
            let resolved = resolved_from_storage(bare, &sub_opt, args.root.as_deref(), read_only)?;
            return Ok((resolved, mountpoint));
        }
    }
    // rclone-style <name>:<path> registry remote.
    if let Some((name, path)) = remote_arg.split_once(':') {
        if !name.is_empty() && !(name.len() == 1 && name.as_bytes()[0].is_ascii_alphabetic()) {
            let sub = join_rel(path.trim_matches(['/', '\\']), &sub_opt);
            let resolved = resolve_registered_remote(name, &sub, args.config.as_deref(), args.root.as_deref(), read_only)?;
            return Ok((resolved, mountpoint));
        }
    }
    bail!("cannot resolve remote {remote_arg:?}. {} Example: cloudsync mount local:D:\\Documents R: --network-mode", source_notes())
}

pub fn run_mount(args: MountArgs) -> Result<()> {
    let state_dir = status::state_dir();
    let daemon_child = std::env::var("CLOUDSYNC_MOUNT_DAEMON_CHILD").ok().as_deref() == Some("1");
    if args.background && !daemon_child && !args.dry_run {
        if args.owned_processor_state.is_some(){let _=owned_mount_source(&args)?;}
        return run_background(&args, &state_dir);
    }
    match mount_inner(&args, &state_dir, daemon_child) {
        Ok(()) => Ok(()),
        Err(e) => {
            if daemon_child {
                if let Ok(mp) = mountpoint_string(&args) {
                    if let Ok((mp, _)) = status::normalize_mountpoint(&mp) {
                        let id = status::mount_id(&mp);
                        let ready = state_dir.join(format!("{id}.ready"));
                        let _ = write_json_atomic(&ready, &json!({"version": 1, "ok": false, "mountpoint": mp, "error": format!("{e:#}")}));
                    }
                }
            }
            Err(e)
        }
    }
}

fn write_json_atomic(path: &Path, value: &Value) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    fs::write(&tmp, serde_json::to_vec(value)?)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn run_background(args: &MountArgs, state_dir: &Path) -> Result<()> {
    let mountpoint = mountpoint_string(args)?;
    let (mp, _) = status::normalize_mountpoint(&mountpoint)?;
    let id = status::mount_id(&mp);
    fs::create_dir_all(state_dir)?;
    let ready_file = state_dir.join(format!("{id}.ready"));
    let daemon_log = state_dir.join(format!("{id}.daemon.log"));
    let _ = fs::remove_file(&ready_file);
    let exe = std::env::current_exe().context("resolve current cloudsync executable")?;
    let mut argv: Vec<OsString> = std::env::args_os().skip(1).collect();
    // Ensure no duplicate --background handling; the env marker makes the
    // child run the foreground path.
    let _ = &mut argv;
    let mut daemon = helper::spawn_daemon(&exe, &argv, &daemon_log)?;
    let deadline = Instant::now() + Duration::from_secs(35);
    loop {
        if let Some(value) = helper::read_ready(&ready_file) {
            let _ = fs::remove_file(&ready_file);
            let ok = value.get("ok").and_then(Value::as_bool).unwrap_or(false);
            if ok {
                if args.json {
                    println!("{}", serde_json::to_string(&value)?);
                } else if let Some(m) = value.get("mount") {
                    print_mounted_human(m);
                }
                return Ok(());
            }
            let message = value.get("error").and_then(Value::as_str).unwrap_or("mount failed").to_string();
            if args.json {
                println!("{}", serde_json::to_string(&value)?);
            }
            bail!("{message}");
        }
        if let Ok(Some(status)) = daemon.try_wait() {
            if let Some(value) = helper::read_ready(&ready_file) {
                let _ = fs::remove_file(&ready_file);
                let ok = value.get("ok").and_then(Value::as_bool).unwrap_or(false);
                if ok {
                    if args.json { println!("{}", serde_json::to_string(&value)?); } else if let Some(m) = value.get("mount") { print_mounted_human(m); }
                    return Ok(());
                }
                if args.json { println!("{}", serde_json::to_string(&value)?); }
                bail!("{}", value.get("error").and_then(Value::as_str).unwrap_or("mount failed"));
            }
            let tail = tail_file(&daemon_log, 3000);
            let message = format!("mount daemon exited before becoming ready ({status}){}", if tail.is_empty() { String::new() } else { format!(": {tail}") });
            if args.json {
                println!("{}", serde_json::to_string(&json!({"version": 1, "ok": false, "mountpoint": mp, "error": message}))?);
            }
            bail!("{message}");
        }
        if Instant::now() >= deadline {
            let _ = daemon.kill();
            let _ = daemon.wait();
            let _ = fs::remove_file(&ready_file);
            let message = format!("timed out after 35s waiting for the background mount at {mp} to become ready");
            if args.json {
                println!("{}", serde_json::to_string(&json!({"version": 1, "ok": false, "mountpoint": mp, "error": message}))?);
            }
            bail!("{message}");
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}

fn tail_file(path: &Path, max: usize) -> String {
    let Ok(data) = fs::read(path) else { return String::new() };
    let text = String::from_utf8_lossy(&data);
    let text = text.trim();
    if text.len() <= max { text.to_string() } else { format!("…{}", &text[text.len() - max..]) }
}

fn print_mounted_human(m: &Value) {
    let mode = if m.get("network_mode").and_then(Value::as_bool).unwrap_or(true) { "network" } else { "local" };
    println!("mounted {} at {} as {mode} drive (profile: {}, cache: {}, read-only: {})",
        m.get("remote").and_then(Value::as_str).unwrap_or("?"),
        m.get("mountpoint").and_then(Value::as_str).unwrap_or("?"),
        m.get("profile").and_then(Value::as_str).unwrap_or("?"),
        m.get("cache_mode").and_then(Value::as_str).unwrap_or("?"),
        m.get("read_only").and_then(Value::as_bool).unwrap_or(false));
    println!("press Ctrl+C to unmount, or run: cloudsync unmount {}", m.get("mountpoint").and_then(Value::as_str).unwrap_or("<mountpoint>"));
}

fn print_effective_human(remote: &ResolvedRemote, mp: &str, e: &options::Effective, dry_run: bool) {
    println!("remote: {} (backend {}, driver {})", remote.remote, remote.backend, remote.caps.driver);
    println!("mountpoint: {mp}");
    println!("profile: {}", e.profile);
    println!("vfs-cache-mode: {}", e.cache_mode);
    println!("vfs-cache-dir: {}", if e.cache_dir.is_empty() { "-" } else { &e.cache_dir });
    println!("vfs-cache-max-size: {}", e.cache_max_size_label());
    println!("vfs-cache-max-age: {}", e.cache_max_age_label());
    println!("vfs-read-chunk-size: {}", e.read_chunk_size_label());
    println!("vfs-read-chunk-size-limit: {}", e.read_chunk_size_limit_label());
    println!("vfs-read-ahead: {}", e.read_ahead_label());
    println!("buffer-size: {}", if e.buffer_size == 0 { "disabled".into() } else { options::format_size(e.buffer_size) });
    println!("dir-cache-time: {}", e.dir_cache_time_label());
    println!("attr-timeout: {}", e.attr_timeout_label());
    println!("read-only: {}", e.read_only);
    println!("network-mode: {}", e.network_mode);
    println!("volname: {}", e.volname);
    if dry_run { println!("dry-run: not mounting"); }
}

// Explorer checks these session-local names without inspecting the volume,
// reading state.json, or connecting to the helper. Existence is presentation
// only. Invoke still resolves and verifies the actual live mount record.
#[cfg(windows)]
fn shell_mount_hints(point:&str)->Vec<std::os::windows::io::OwnedHandle>{
    use std::os::windows::io::FromRawHandle;
    let mut leases=Vec::new();
    let mut publish=|name:String|{
        let wide:Vec<_>=name.encode_utf16().chain(Some(0)).collect();
        let event=unsafe{windows_sys::Win32::System::Threading::CreateEventW(
            std::ptr::null(),1,0,wide.as_ptr())};
        if !event.is_null(){leases.push(unsafe{std::os::windows::io::OwnedHandle::from_raw_handle(event)});}
    };
    let point=point.to_ascii_lowercase();
    if point.as_bytes().get(1)==Some(&b':'){
        let hash=point.encode_utf16().fold(14695981039346656037u64,|h,c|
            (h^u64::from(c)).wrapping_mul(1099511628211));
        publish(format!(r"Local\CloudSync.LiveMount.v1.{hash}"));
        publish(format!(r"Local\CloudSync.MountVolume.v1.{}",&point[..1]));
    }
    leases
}

fn mount_inner(args: &MountArgs, state_dir: &Path, daemon_child: bool) -> Result<()> {
    let network_mode = parse_bool_flag(args.network_mode.as_deref(), "--network-mode")?;
    let read_only_flag = args.read_only;
    let (resolved, mountpoint_raw) = if args.owned_processor_state.is_some(){owned_mount_source(args)?}else{resolve_remote(args, read_only_flag)?};
    let (mountpoint, is_drive) = status::normalize_mountpoint(&mountpoint_raw)?;
    let id = status::mount_id(&mountpoint);
    let default_cache_dir = default_cache_dir(&id);
    let default_cache_dir = if args.vfs_cache_dir.is_none() {
        recovery_cache_dir(state_dir, &mountpoint, &resolved.remote, &resolved.backend, default_cache_dir)
    } else {
        default_cache_dir
    };
    let raw = options::RawOptions {
        cache_mode: args.vfs_cache_mode.clone(),
        cache_max_size: args.vfs_cache_max_size.clone(),
        cache_max_age: args.vfs_cache_max_age.clone(),
        cache_dir: args.vfs_cache_dir.clone(),
        read_ahead: args.vfs_read_ahead.clone(),
        read_chunk_size: args.vfs_read_chunk_size.clone(),
        read_chunk_size_limit: args.vfs_read_chunk_size_limit.clone(),
        buffer_size: args.buffer_size.clone(),
        dir_cache_time: args.dir_cache_time.clone(),
        attr_timeout: args.attr_timeout.clone(),
        read_only: Some(read_only_flag),
        network_mode,
        volname: args.volname.clone(),
        debug: args.debug,
        default_cache_dir,
    };
    let effective = options::resolve(&raw, &resolved.caps)?;
    if effective.network_mode && !is_drive {
        bail!("WinFsp network mode needs a drive-letter mount point such as R:, got {mountpoint:?}; choose a free drive letter or pass --network-mode=false to mount at a directory");
    }
    if args.dry_run {
        let value = json!({
            "version": 1, "dry_run": true, "ok": true,
            "mount_point": mountpoint,
            "remote": resolved.remote,
            "backend": resolved.backend,
            "profile": effective.profile,
            "network_mode": effective.network_mode,
            "drive_type": if effective.network_mode { 4 } else { 3 },
            "effective": effective,
            "capabilities": {
                "driver": resolved.caps.driver, "label": resolved.caps.label,
                "local": resolved.caps.local, "range_reads": resolved.caps.range_reads,
                "read_only": resolved.caps.read_only || effective.read_only,
            }
        });
        if args.json { println!("{}", serde_json::to_string(&value)?); } else { print_effective_human(&resolved, &mountpoint, &effective, true); }
        return Ok(());
    }
    // Preconditions that can be checked before spawning anything.
    let helper_path = helper::find_helper()?;
    if args.owned_processor_state.is_some(){helper::require_owned_write_helper(&helper_path)?;}
    fs::create_dir_all(state_dir).with_context(|| format!("create mount state directory {}", state_dir.display()))?;
    if effective.cache_mode != "off" && !effective.cache_dir.is_empty() {
        fs::create_dir_all(&effective.cache_dir).with_context(|| format!("create VFS cache directory {}", effective.cache_dir))?;
    }
    let helper_ready = state_dir.join(format!("{id}.helper-ready"));
    let bg_ready = state_dir.join(format!("{id}.ready"));
    let helper_log = state_dir.join(format!("{id}.log"));
    let _ = fs::remove_file(&helper_ready);
    if daemon_child { let _ = fs::remove_file(&bg_ready); }

    // Bridge for remote direct-storage backends. It is hosted by this process
    // (foreground) or the detached daemon (background) for the helper's
    // lifetime.
    let mut bridge_handle: Option<bridge::BridgeHandle> = None;
    let (endpoint, bridge_token) = match &resolved.source {
        MountSource::Bridge { config_path, remote_path, driver } => {
            let handle = if let Some(state)=args.owned_processor_state.as_ref(){
                #[cfg(windows)] {bridge::start_owned_local(config_path,remote_path,effective.read_only,state,args.enroll_owned_processor)}
                #[cfg(not(windows))] {let _=state;Err(anyhow::anyhow!("owned mounted processor not qualified on this platform"))}
            }else{bridge::start_with_state(config_path, remote_path, &resolved.caps.driver, effective.read_only, state_dir)}
                .with_context(|| format!("start CloudSync storage bridge for {driver}"))?;
            let endpoint = handle.endpoint.clone();
            let token = handle.token.clone();
            bridge_handle = Some(handle);
            (endpoint, token)
        }
        MountSource::WpsBridge { config_path, remote_path } => {
            // Session rotation/login state: `--state <dir>` (for example the
            // WPS sync agent's state directory) when given, otherwise a stable
            // per-user directory under the mount state root so NWAFU logins
            // survive across mounts without sharing cookies between accounts
            // (the client keys its session file by account/config fingerprint).
            let state = match &args.state {
                Some(dir) => dir.clone(),
                None => {
                    // One session file per storage config: two WPS configs for
                    // different accounts must not overwrite each other's
                    // rotated cookie / NWAFU session.
                    let config_key = blake3::hash(config_path.to_string_lossy().as_bytes()).to_hex().to_string();
                    status::state_dir().join("wps-state").join(&config_key[..16])
                }
            };
            if let Err(e) = fs::create_dir_all(&state) {
                bail!("create WPS mount state directory {}: {e}", state.display());
            }
            let handle = wps_bridge::start(config_path, remote_path, Some(&state), effective.read_only)
                .with_context(|| format!("start CloudSync direct WPS mount bridge for {}", config_path.display()))?;
            let endpoint = handle.endpoint.clone();
            let token = handle.token.clone();
            bridge_handle = Some(handle);
            (endpoint, token)
        }
        MountSource::Local { root } => {
            let info = fs::metadata(root).with_context(|| format!("inspect local mount root {}", root.display()))?;
            ensure!(info.is_dir(), "local mount root {} is not a directory", root.display());
            (String::new(), String::new())
        }
    };

    let (backend_kind, root_field, remote_path_field, effective_json) = match &resolved.source {
        MountSource::Local { root } => (
            "local",
            root.to_string_lossy().to_string(),
            resolved.remote.clone(),
            serde_json::to_value(&effective)?,
        ),
        MountSource::Bridge { remote_path, .. } => ("bridge", String::new(), remote_path.clone(), serde_json::to_value(&effective)?),
        MountSource::WpsBridge { .. } => ("bridge", String::new(), String::new(), serde_json::to_value(&effective)?),
    };
    let _ = remote_path_field;
    let config = helper::HelperConfig {
        backend: backend_kind,
        root: &root_field,
        endpoint: &endpoint,
        token: &bridge_token,
        remote_path: "",
        owned_random_writes:args.owned_processor_state.is_some(),
        backend_name: &resolved.caps.driver,
        backend_label: &resolved.caps.label,
        backend_read_only: resolved.caps.read_only,
        mount_point: &mountpoint,
        network_mode: effective.network_mode,
        volname: &effective.volname,
        read_only: effective.read_only,
        debug: args.debug,
        ready_file: &helper_ready.to_string_lossy(),
        state_dir: &state_dir.to_string_lossy(),
        mount_id: &id,
        effective: effective_json,
    };
    let mut child = match helper::spawn_helper(&helper_path, &config, &helper_log, daemon_child) {
        Ok(c) => c,
        Err(e) => {
            if let Some(b) = bridge_handle.take() { b.shutdown(); }
            return Err(e);
        }
    };
    let ready = match helper::wait_ready(&helper_ready, &mut child, Duration::from_secs(25)) {
        Ok(v) => v,
        Err(e) => {
            if let Some(b) = bridge_handle.take() { b.shutdown(); }
            let tail = tail_file(&helper_log, 2000);
            let msg = if tail.is_empty() { format!("{e:#}") } else { format!("{e:#}: {tail}") };
            return Err(anyhow::anyhow!(msg));
        }
    };
    let helper_ok = ready.get("ok").and_then(Value::as_bool).unwrap_or(false);
    if !helper_ok {
        let message = ready.get("error").and_then(Value::as_str).unwrap_or("WinFsp helper failed to mount").to_string();
        let _ = child.wait();
        if let Some(b) = bridge_handle.take() { b.shutdown(); }
        let _ = fs::remove_file(&helper_ready);
        bail!("{message}");
    }
    let pid = ready.get("pid").and_then(Value::as_u64).unwrap_or(0) as u32;
    let control_port = ready.get("control_port").and_then(Value::as_u64).map(|p| p as u16);
    let control_token = ready.get("control_token").and_then(Value::as_str).map(str::to_string);
    if args.owned_processor_state.is_some()&&ready.get("owned_write_version").and_then(Value::as_u64)!=Some(1){
        // This was the helper spawned by this invocation. Only request its
        // normal graceful unmount; never force-kill a possible dirty source.
        let stopped=if let(Some(port),Some(token))=(control_port,control_token.as_deref()){
            helper::control_post(port,token,"/unmount",Duration::from_secs(10)).ok().is_some_and(|v|v.get("ok").and_then(Value::as_bool)==Some(true))
        }else{false};
        if let Some(b)=bridge_handle.take(){b.shutdown();}
        if stopped{let _=fs::remove_file(&helper_ready);bail!("owned write helper did not confirm actual authenticated session capability; graceful unmount requested");}
        bail!("owned write helper did not confirm actual authenticated session capability; graceful unmount unconfirmed, no writable success reported");
    }
    let started_at = status::now_unix();
    let record = MountRecord {
        mountpoint: mountpoint.clone(),
        remote: resolved.remote.clone(),
        backend: resolved.backend.clone(),
        state: "mounted".into(),
        pid,
        network_mode: effective.network_mode,
        drive_type: status::drive_type(&mountpoint),
        volname: effective.volname.clone(),
        read_only: effective.read_only,
        profile: effective.profile.clone(),
        cache_mode: effective.cache_mode.clone(),
        cache_dir: effective.cache_dir.clone(),
        cache_max_size: effective.cache_max_size_label(),
        cache_max_age: effective.cache_max_age_label(),
        read_ahead: effective.read_ahead_label(),
        read_chunk_size: effective.read_chunk_size_label(),
        dir_cache_time: effective.dir_cache_time_label(),
        attr_timeout: effective.attr_timeout_label(),
        started_at,
        error: None,
        control_port,
        control_token: control_token.clone(),
        daemon_pid: if daemon_child { Some(std::process::id()) } else { None },
        effective: Some(serde_json::to_value(&effective)?),
        root: if root_field.is_empty() { None } else { Some(root_field.clone()) },
        driver: Some(resolved.caps.driver.clone()),
    };
    if let Err(e) = status::write_record(state_dir, &record) {
        // Do not leave a live helper without a registry record if writing the
        // record fails (for example a full or read-only state directory).
        if let (Some(port), Some(token)) = (control_port, control_token.as_deref()) {
            let _ = helper::control_post(port, token, "/unmount", Duration::from_secs(10));
        }
        let _ = child.wait();
        if let Some(b) = bridge_handle.take() { b.shutdown(); }
        return Err(e);
    }
    let _ = status::live_status(state_dir);
    #[cfg(windows)]
    let _shell_hints=shell_mount_hints(&record.mountpoint);
    let mount_json = serde_json::to_value(&record)?;
    if daemon_child {
        if let Err(e) = write_json_atomic(&bg_ready, &json!({"version": 1, "ok": true, "mount": mount_json})) {
            let _ = helper::control_post(control_port.unwrap_or(0), control_token.as_deref().unwrap_or(""), "/unmount", Duration::from_secs(10));
            let _ = child.wait();
            if let Some(b) = bridge_handle.take() { b.shutdown(); }
            status::remove_record(state_dir, &id);
            return Err(e);
        }
    } else if args.json {
        println!("{}", serde_json::to_string(&json!({"version": 1, "ok": true, "mount": mount_json}))?);
    } else {
        print_effective_human(&resolved, &mountpoint, &effective, false);
        print_mounted_human(&mount_json);
    }

    // Wait for the helper to exit (unmount via `cloudsync unmount`, another
    // process, or Ctrl+C in a foreground terminal).
    let exit_status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => std::thread::sleep(Duration::from_millis(120)),
            Err(e) => {
                log_wait_error(&e);
                break std::process::ExitStatus::default();
            }
        }
    };
    let _ = fs::remove_file(&helper_ready);
    if let Some(b) = bridge_handle.take() { b.shutdown(); }
    // The helper removes its own record on graceful exit; make sure stale
    // state does not survive a forced/crashed helper either.
    status::remove_record(state_dir, &id);
    let _ = status::live_status(state_dir);
    if daemon_child {
        // Daemon stays quiet; parent already received the ready result.
        if exit_status.success() { Ok(()) } else { bail!("mount helper exited with {exit_status}") }
    } else if args.json {
        println!("{}", serde_json::to_string(&json!({"version": 1, "ok": exit_status.success(), "event": "unmounted", "mountpoint": mountpoint}))?);
        if exit_status.success() { Ok(()) } else { bail!("mount helper exited with {exit_status}") }
    } else if exit_status.success() {
        println!("unmounted {mountpoint}");
        Ok(())
    } else {
        bail!("mount helper exited with {exit_status}; see log {}", helper_log.display())
    }
}

fn log_wait_error(e: &std::io::Error) {
    eprintln!("warning: waiting for mount helper: {e}");
}

pub fn run_unmount(args: UnmountArgs) -> Result<()> {
    let state_dir = status::state_dir();
    let (mp, is_drive) = status::normalize_mountpoint(&args.mountpoint)?;
    let Some((id, record)) = status::find_record_for(&state_dir, &mp) else {
        let accessible = status::mountpoint_accessible(&mp);
        if accessible && (is_drive || Path::new(&mp).exists()) {
            bail!("no CloudSync mount is recorded at {mp}; it may belong to another program");
        }
        let value = json!({"version": 1, "ok": true, "mounted": false, "mountpoint": mp, "event": "unmounted"});
        if args.json { println!("{}", serde_json::to_string(&value)?); } else { println!("{mp} is not mounted (nothing to do)"); }
        return Ok(());
    };
    let alive = status::process_alive_pub(record.pid);
    let mut unmounted_via = "already-gone";
    if alive {
        if let (Some(port), Some(token)) = (record.control_port, record.control_token.as_deref()) {
            match helper::control_post(port, token, "/unmount", Duration::from_secs(20)) {
                Ok(value) => {
                    if value.get("ok").and_then(Value::as_bool) == Some(true) {
                        unmounted_via = "helper";
                    } else {
                        let message = value.get("error").and_then(Value::as_str).unwrap_or("helper reported unmount failure").to_string();
                        if args.json { println!("{}", serde_json::to_string(&json!({"version": 1, "ok": false, "mountpoint": mp, "error": message}))?); }
                        bail!("unmount {mp}: {message}");
                    }
                }
                Err(e) => {
                    let message = format!("could not ask the mount helper to unmount {mp}: {e:#}");
                    if args.json { println!("{}", serde_json::to_string(&json!({"version": 1, "ok": false, "mountpoint": mp, "error": message}))?); }
                    bail!("{message}");
                }
            }
            // Give the helper a moment to finish exiting after its reply.
            let deadline = Instant::now() + Duration::from_secs(6);
            while status::process_alive_pub(record.pid) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(60));
            }
        } else {
            let message = format!("mount helper for {mp} is running (pid {}) but has no control endpoint; terminate it or wait", record.pid);
            if args.json { println!("{}", serde_json::to_string(&json!({"version": 1, "ok": false, "mountpoint": mp, "error": message}))?); }
            bail!("{message}");
        }
    }
    // Fallback for a dead helper whose drive mapping survived: remove a network
    // mapping with net.exe. Local-mode stale drives are reported below.
    if status::mountpoint_accessible(&mp) {
        if record.network_mode && is_drive {
            let _ = std::process::Command::new("net").args(["use", &mp, "/delete", "/y"]).output();
            std::thread::sleep(Duration::from_millis(250));
        }
        if status::mountpoint_accessible(&mp) {
            let message = format!("unmount {mp}: helper pid {} is gone but the mount point is still present; close programs using it or remove it with `net use {mp} /delete` / WinFsp tools", record.pid);
            if args.json { println!("{}", serde_json::to_string(&json!({"version": 1, "ok": false, "mountpoint": mp, "error": message}))?); }
            bail!("{message}");
        }
    }
    status::remove_record(&state_dir, &id);
    let _ = status::live_status(&state_dir);
    let value = json!({"version": 1, "ok": true, "mounted": false, "mountpoint": mp, "event": "unmounted", "via": unmounted_via});
    if args.json { println!("{}", serde_json::to_string(&value)?); } else { println!("unmounted {mp}"); }
    Ok(())
}

pub fn run_status(args: StatusArgs) -> Result<()> {
    let dir = status::state_dir();
    let (mounts, stale) = status::live_status(&dir);
    if args.json {
        println!("{}", serde_json::to_string(&json!({"version": 1, "mounts": mounts, "stale": stale, "updated_at": status::now_unix()}))?);
        return Ok(());
    }
    if mounts.is_empty() && stale.is_empty() {
        println!("No CloudSync mounts.");
        return Ok(());
    }
    for m in &mounts {
        println!("{:<4} {:<8} pid {:<6} {:<8} {}  (profile {}, cache {}, readonly {})", m.mountpoint, m.state, m.pid, m.backend, m.remote, m.profile, m.cache_mode, m.read_only);
    }
    for m in &stale {
        println!("{:<4} {:<8} pid {:<6} {:<8} {}  (stale record; run `cloudsync unmount {}` to clean up)", m.mountpoint, m.state, m.pid, m.backend, m.remote, m.mountpoint);
    }
    Ok(())
}

pub fn run_storage_usage(args: StorageUsageArgs) -> Result<()> {
    run_storage_usage_with_token(args, std::env::var("CLOUDSYNC_TOKEN").ok())
}

pub fn run_storage_usage_with_token(args: StorageUsageArgs, token: Option<String>) -> Result<()> {
    if args.server.is_none()
        && args.restic_repo.is_none()
        && args.storage.is_none()
        && args.root.is_none()
    {
        bail!("storage-usage requires --server <url>, --storage <config.json>, --restic-repo <repo>, or --root <directory>");
    }
    let report = if let Some(server) = args.server.as_deref() {
        capacity::report_server_with_security(server, token.as_deref(), args.root.as_deref(), args.connection_security.into())
    } else if let Some(repo) = args.restic_repo.as_deref() {
        capacity::report_restic(repo, args.storage.as_deref(), args.root.as_deref())
    } else {
        capacity::report_with_state(args.root.as_deref(), args.storage.as_deref(), args.state.as_deref())
    };
    if args.json {
        println!("{}", serde_json::to_string(&report)?);
    } else {
        println!("state: {}", report.state);
        println!("backend: {} ({})", report.backend, report.source);
        if let Some(v) = report.total_bytes { println!("total: {}", options::format_size(v)); }
        if let Some(v) = report.used_bytes { println!("used: {}", options::format_size(v)); }
        if let Some(v) = report.free_bytes { println!("free: {}", options::format_size(v)); }
        if let Some(v) = report.percent_used { println!("percent used: {v:.2}%"); }
        if let Some(v) = report.workspace_bytes { println!("workspace: {}", options::format_size(v)); }
        if !report.detail.is_empty() { println!("detail: {}", report.detail); }
        if let Some(e) = &report.error { println!("error: {e}"); }
    }
    if report.is_error() {
        bail!("{}", report.error.unwrap_or_else(|| "storage usage failed".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(flatten)]
        mount: MountArgs,
    }

    #[derive(Debug, Parser)]
    struct TestUsageCli {
        #[command(flatten)]
        usage: StorageUsageArgs,
    }

    #[test]
    fn storage_usage_flags_parse_all_modes() {
        let a = TestUsageCli::try_parse_from([
            "t", "--server", "http://127.0.0.1:8080", "--json",
        ]).unwrap();
        assert_eq!(a.usage.server.as_deref(), Some("http://127.0.0.1:8080"));
        assert!(a.usage.json);

        let b = TestUsageCli::try_parse_from([
            "t", "--restic-repo", "D:\\backups\\repo", "--json",
        ]).unwrap();
        assert_eq!(b.usage.restic_repo.as_deref(), Some("D:\\backups\\repo"));
        assert!(b.usage.json);

        let c = TestUsageCli::try_parse_from([
            "t", "--storage", "s3.json", "--root", "D:\\sync", "--json",
        ]).unwrap();
        assert_eq!(c.usage.storage, Some(PathBuf::from("s3.json")));
        assert_eq!(c.usage.root, Some(PathBuf::from("D:\\sync")));
    }

    #[test]
    fn network_mode_flag_forms() {
        let a = TestCli::try_parse_from(["t", "local:C:\\x", "R:"]).unwrap();
        assert_eq!(parse_bool_flag(a.mount.network_mode.as_deref(), "nm").unwrap(), None);
        let a = TestCli::try_parse_from(["t", "local:C:\\x", "R:", "--network-mode"]).unwrap();
        assert_eq!(parse_bool_flag(a.mount.network_mode.as_deref(), "nm").unwrap(), Some(true));
        let a = TestCli::try_parse_from(["t", "local:C:\\x", "R:", "--network-mode=false"]).unwrap();
        assert_eq!(parse_bool_flag(a.mount.network_mode.as_deref(), "nm").unwrap(), Some(false));
        let a = TestCli::try_parse_from(["t", "local:C:\\x", "R:", "--network-mode=true"]).unwrap();
        assert_eq!(parse_bool_flag(a.mount.network_mode.as_deref(), "nm").unwrap(), Some(true));
        assert!(parse_bool_flag(Some("maybe"), "nm").is_err());
    }

    #[test]
    fn mount_flags_parse_rclone_style() {
        let a = TestCli::try_parse_from([
            "t", "local:D:\\Docs", "R:", "--vfs-cache-mode", "writes", "--vfs-cache-max-size", "10G",
            "--vfs-cache-max-age", "24h", "--vfs-read-ahead", "16Mi", "--vfs-read-chunk-size", "4Mi",
            "--vfs-read-chunk-size-limit", "64Mi", "--buffer-size", "1Mi", "--dir-cache-time", "1m",
            "--attr-timeout", "1s", "--volname", "MyDisk", "--read-only", "--network-mode=false", "--dry-run",
        ]).unwrap();
        let m = a.mount;
        assert_eq!(m.paths, vec!["local:D:\\Docs", "R:"]);
        assert_eq!(m.vfs_cache_mode.as_deref(), Some("writes"));
        assert_eq!(m.vfs_cache_max_size.as_deref(), Some("10G"));
        assert_eq!(m.vfs_cache_max_age.as_deref(), Some("24h"));
        assert_eq!(m.vfs_read_ahead.as_deref(), Some("16Mi"));
        assert_eq!(m.vfs_read_chunk_size.as_deref(), Some("4Mi"));
        assert_eq!(m.vfs_read_chunk_size_limit.as_deref(), Some("64Mi"));
        assert_eq!(m.buffer_size.as_deref(), Some("1Mi"));
        assert_eq!(m.dir_cache_time.as_deref(), Some("1m"));
        assert_eq!(m.attr_timeout.as_deref(), Some("1s"));
        assert_eq!(m.volname.as_deref(), Some("MyDisk"));
        assert!(m.read_only);
        assert_eq!(parse_bool_flag(m.network_mode.as_deref(), "nm").unwrap(), Some(false));
        assert!(m.dry_run);
    }

    #[test]
    fn storage_flag_takes_single_positional_mountpoint() {
        let a = TestCli::try_parse_from(["t", "--storage", "C:\\cfg\\storage.json", "R:", "--network-mode", "--json"]).unwrap();
        assert_eq!(mountpoint_string(&a.mount).unwrap(), "R:");
        assert!(parse_bool_flag(a.mount.network_mode.as_deref(), "nm").unwrap() == Some(true));
        // A stray remote before --storage is accepted as the mount point; the
        // documented single-positional form is what callers should use.
        let a = TestCli::try_parse_from(["t", "R:", "--storage", "C:\\cfg\\s.json"]).unwrap();
        assert_eq!(a.mount.paths, vec!["R:"]);
        assert_eq!(mountpoint_string(&a.mount).unwrap(), "R:");
    }

    #[test]
    fn bridge_ids_match_local_helper_and_preserve_component_boundaries() {
        assert_eq!(entry_id(&["abc"]), "6437b3ac38465133ffb63b75273a8db5");
        assert_eq!(entry_id(&["a", "bc"]), entry_id(&["a\0bc"]));
        assert_ne!(entry_id(&["ab", "c"]), entry_id(&["a", "bc"]));
    }

    #[test]
    fn remote_path_validation() {
        assert_eq!(validate_rel("/a/b/").unwrap(), "a/b");
        assert_eq!(validate_rel("").unwrap(), "");
        assert!(validate_rel("../x").is_err());
        assert!(validate_rel("a//b").is_err());
        assert!(validate_rel("a:b").is_err());
        assert_eq!(join_rel("a", "b/c"), "a/b/c");
    }

    #[test]
    fn local_remote_resolution_requires_existing_directory() {
        let dir = std::env::temp_dir().join(format!("cs-vfs-resolve-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let args = MountArgs { paths: vec![format!("local:{}", dir.display()), "R:".into()], ..parse_default_mount_args() };
        let (resolved, mp) = resolve_remote(&args, false).unwrap();
        assert_eq!(mp, "R:");
        assert_eq!(resolved.backend, "local");
        assert!(resolved.caps.local);
        let args = MountArgs { paths: vec![format!("local:{}", dir.join("missing").display()), "R:".into()], ..parse_default_mount_args() };
        assert!(resolve_remote(&args, false).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn embedded_subpaths_cannot_escape_mount_root() {
        let root = std::env::temp_dir().join(format!("cs-vfs-escape-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("files/docs")).unwrap();
        let cfg = root.join("storage.json");
        fs::write(&cfg, serde_json::json!({"backend":"local","processor_family":"cloudsync","options":{"root":root.display().to_string()}}).to_string()).unwrap();
        // A valid embedded subpath resolves below <root>/files.
        let args = MountArgs { paths: vec![format!("storage:{}:docs", cfg.display()), "R:".into()], ..parse_default_mount_args() };
        let (resolved, _) = resolve_remote(&args, false).unwrap();
        match resolved.source {
            MountSource::Local { root: mount_root } => {
                assert!(mount_root.ends_with("docs"), "unexpected mount root {}", mount_root.display());
                assert!(mount_root.starts_with(fs::canonicalize(root.join("files")).unwrap()));
            }
            _ => panic!("expected local source"),
        }
        // Embedded `..` in storage:<cfg>:<sub> is rejected.
        let args = MountArgs { paths: vec![format!("storage:{}:../escape", cfg.display()), "R:".into()], ..parse_default_mount_args() };
        let err = resolve_remote(&args, false).unwrap_err().to_string();
        assert!(err.contains("invalid remote path") || err.contains("escapes"), "unexpected error: {err}");
        // --remote-path traversal is rejected.
        let args = MountArgs { paths: vec![format!("storage:{}", cfg.display()), "R:".into()], storage: None, remote_path: Some("../../outside".into()), ..parse_default_mount_args() };
        let err = resolve_remote(&args, false).unwrap_err().to_string();
        assert!(err.contains("invalid remote path") || err.contains("escapes"), "unexpected error: {err}");
        // Registry `path` traversal is rejected before joining.
        let remotes = root.join("remotes.json");
        fs::write(&remotes, serde_json::json!({"bad":{"local":root.display().to_string(),"path":"../outside"}}).to_string()).unwrap();
        let args = MountArgs { paths: vec!["bad:".into(), "R:".into()], config: Some(remotes.clone()), ..parse_default_mount_args() };
        let err = resolve_remote(&args, false).unwrap_err().to_string();
        assert!(err.contains("invalid remote path") || err.contains("escapes"), "unexpected error: {err}");
        // A registry local remote resolves its subpath within the base.
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(&remotes, serde_json::json!({"ok":{"local":root.display().to_string()}}).to_string()).unwrap();
        let args = MountArgs { paths: vec!["ok:sub".into(), "R:".into()], config: Some(remotes), ..parse_default_mount_args() };
        let (resolved, _) = resolve_remote(&args, false).unwrap();
        match resolved.source { MountSource::Local { root: r } => assert!(r.ends_with("sub")), _ => panic!("expected local") }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn wps_storage_without_root_mounts_direct_remote_tree_and_with_root_stays_local() {
        let dir = std::env::temp_dir().join(format!("cs-vfs-wps-resolve-{}-{}", std::process::id(), uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("wps.json");
        fs::write(&cfg, serde_json::json!({"backend":"wps","processor_family":"cloudsync","options":{}}).to_string()).unwrap();
        let workspace = dir.join("workspace");
        fs::create_dir_all(&workspace).unwrap();

        // No --root: direct remote WPS tree, cloud profile, WpsBridge source.
        let args = MountArgs { paths: vec!["R:".into()], storage: Some(cfg.clone()), ..parse_default_mount_args() };
        let (resolved, mp) = resolve_remote(&args, false).unwrap();
        assert_eq!(mp, "R:");
        assert_eq!(resolved.backend, "wps");
        assert!(!resolved.caps.local);
        assert_eq!(resolved.caps.driver, "wps-remote");
        assert!(resolved.caps.range_reads);
        assert!(!resolved.caps.read_only);
        match &resolved.source {
            MountSource::WpsBridge { config_path, remote_path } => {
                assert_eq!(config_path, &cfg);
                assert_eq!(remote_path, "");
            }
            _ => panic!("expected direct WPS bridge source"),
        }

        // Embedded subpath (`wps:<config>:<subpath>`) and --remote-path.
        let args = MountArgs { paths: vec![format!("wps:{}:Team/Docs", cfg.display()), "R:".into()], ..parse_default_mount_args() };
        let (resolved, _) = resolve_remote(&args, true).unwrap();
        assert!(resolved.caps.read_only);
        assert!(!resolved.caps.local);
        match &resolved.source {
            MountSource::WpsBridge { remote_path, .. } => assert_eq!(remote_path, "Team/Docs"),
            _ => panic!("expected direct WPS bridge source"),
        }
        let args = MountArgs { paths: vec![format!("wps:{}", cfg.display()), "R:".into()], remote_path: Some("Team".into()), ..parse_default_mount_args() };
        match &resolve_remote(&args, false).unwrap().0.source {
            MountSource::WpsBridge { remote_path, .. } => assert_eq!(remote_path, "Team"),
            _ => panic!("expected direct WPS bridge source"),
        }
        // Traversal in the subpath is still rejected before any WPS call.
        let args = MountArgs { paths: vec![format!("wps:{}:../escape", cfg.display()), "R:".into()], ..parse_default_mount_args() };
        assert!(resolve_remote(&args, false).is_err());

        // --root keeps the existing local synced-workspace behaviour.
        let args = MountArgs { paths: vec!["R:".into()], storage: Some(cfg.clone()), root: Some(workspace.clone()), ..parse_default_mount_args() };
        let (resolved, _) = resolve_remote(&args, false).unwrap();
        assert!(resolved.caps.local);
        assert_eq!(resolved.caps.driver, "wps-local");
        match resolved.source {
            MountSource::Local { root } => assert_eq!(root, fs::canonicalize(&workspace).unwrap()),
            _ => panic!("expected local WPS workspace source"),
        }

        // Unsupported scope is rejected in the resolver.
        fs::write(&cfg, serde_json::json!({"backend":"wps","processor_family":"cloudsync","options":{"scope":"bogus"}}).to_string()).unwrap();
        let args = MountArgs { paths: vec!["R:".into()], storage: Some(cfg.clone()), ..parse_default_mount_args() };
        assert!(resolve_remote(&args, false).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    fn parse_default_mount_args() -> MountArgs {
        TestCli::try_parse_from(["t", "local:x", "R:"]).unwrap().mount
    }
}
