//! A standalone HTTP gateway over the same storage drivers as Desktop,
//! with optional preprocessing, streaming ZIP, revocable shares, inline
//! preview/editing, search, thumbnails, and quota/info reporting.
use cloudsync_store::remote_store::OpenStore;
mod backend;
mod browser;
mod dav;
#[cfg(windows)]
mod desktop;
mod native;
mod parts;
mod preprocess;
#[cfg(windows)] mod v4_stream_decode;
mod s3;
mod share;
mod stream;
pub mod sync_drive;
mod webdav_ingress_journal;
mod zip_stream;

#[derive(Clone, Copy, clap::ValueEnum, PartialEq)]
enum UploadMode {
    Auto,
    Direct,
    Proxy,
}

#[derive(Clone, Copy, clap::ValueEnum, PartialEq)]
enum DownloadMode {
    Auto,
    Proxy,
    Redirect,
}

use cloudsync_store::remote_store::{Config, Store};
use anyhow::{ensure, Result};
use axum::{
    body::Body,
    extract::{Query, Request, State},
    http::{header, StatusCode as Code},
    response::{Html, IntoResponse, Response},
    Json, Router,
};
use backend::*;
use base64::Engine;
use dav_server::DavHandler;
use s3s::service::{S3Service, S3ServiceBuilder};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};
use subtle::ConstantTimeEq;

#[derive(clap::Args)]
#[command(group(clap::ArgGroup::new("source").required(true).args(["root","storage","profile"])))]
pub struct Args {
    /// Existing local directory to expose publicly.
    #[arg(long)]
    root: Option<PathBuf>,
    /// Direct storage JSON with credential environment references.
    #[arg(long)]
    storage: Option<PathBuf>,
    /// Windows Desktop profile ID (e.g. default).
    #[arg(long)]
    profile: Option<String>,
    /// Relative subtree. Defaults to files for Desktop profiles.
    #[arg(long)]
    prefix: Option<String>,
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: String,
    #[arg(long, default_value = "cloudsync")]
    bucket: String,
    #[arg(long, default_value = "admin", env = "CLOUDSYNC_SERVE_USER")]
    user: String,

    /// Optional explorer-processor-policy.json or route JSON.
    #[arg(long)]
    policy: Option<PathBuf>,
    /// Password for decrypting encrypted objects. Prefer the environment variable.
    #[arg(long, env = "CLOUDSYNC_SERVE_CRYPT_PASSWORD", hide_env_values = true)]
    crypt_password: Option<String>,
    /// Optional salt for encrypted objects. Prefer the environment variable.
    #[arg(long, env = "CLOUDSYNC_SERVE_CRYPT_SALT", hide_env_values = true)]
    crypt_salt: Option<String>,
    /// Transparent decompression codec: off | gzip | zstd.
    #[arg(long)]
    compression: Option<String>,
    /// Non-replayable transformed HTTP writes: bounded-prefix (default) or
    /// always selects compression once, requires exact Content-Length, and
    /// rejects paths without a qualified single-stage route. Exact-adaptive
    /// is recognized but requires an independently replayable source (HOLD
    /// for compressed one-shot requests); it never spools the whole body.
    #[arg(long, value_enum)]
    one_shot_compression: Option<preprocess::OneShotCompression>,
    /// Split/chunk reassembly mode: off | rclone | openlist | v4.
    #[arg(long)]
    split_mode: Option<String>,
    /// Enable packed catalog resolution.
    #[arg(long)]
    pack: Option<bool>,

    /// Browser uploads only. Direct requires native S3 and never relays file data.
    #[arg(
        long,
        value_enum,
        default_value = "auto",
        env = "CLOUDSYNC_SERVE_UPLOAD_MODE"
    )]
    upload_mode: UploadMode,
    /// Web and DAV download policy. Auto uses temporary signed links when available.
    #[arg(long, value_enum, default_value = "auto")]
    download_mode: DownloadMode,
    #[arg(long,default_value_t=900,value_parser=clap::value_parser!(u64).range(60..=604800))]
    link_ttl: u64,
    /// Maximum simultaneous HTTP transfers, including slow downloads.
    #[arg(long,default_value_t=16,value_parser=clap::value_parser!(u32).range(1..=256))]
    transfers: u32,
    /// Budget for transfer buffers, excluding runtime and backend overhead.
    #[arg(long,default_value_t=256,value_parser=clap::value_parser!(u32).range(32..=65536))]
    memory_mib: u32,
    /// Hard limit for persisted fallback multipart data, in MiB.
    #[arg(long, default_value_t = 65536)]
    staging_mib: u64,
    /// Persistent multipart state directory, outside the exported tree.
    #[arg(long)]
    state: Option<PathBuf>,
    /// Optional explicit Sync Drive workspace JSON config (enables /_cloudsync/sync/v1).
    #[arg(long)]
    sync_workspace: Option<PathBuf>,
    /// Temporarily permit authenticated legacy share hash upgrades. Existing
    /// SHA-256 share records are retained but inaccessible by default.
    #[arg(long)]
    upgrade_legacy_share_hashes: bool,
    /// Administrator password and S3 secret. Prefer the environment variable.
    #[arg(long, env = "CLOUDSYNC_SERVE_PASSWORD", hide_env_values = true)]
    password: String,
}

#[derive(Clone)]
struct App {
    db: Backend,
    dav: DavHandler,
    s3: S3Service,
    basic: String,
    sessions: Arc<Mutex<std::collections::HashMap<String, std::time::Instant>>>,
    shares: Arc<share::ShareStore>,
    source_kind: String,
    backend_name: String,
    quota_root: Option<PathBuf>,
    quota_storage: Option<PathBuf>,
    state_dir: PathBuf,
    quota_cache: Arc<Mutex<Option<(std::time::Instant, Option<serde_json::Value>)>>>,
}

// Check the closest existing parent first. A rejected --state argument
// must not leave new directories inside a publicly browsable share.
fn outside_share(shared: &std::path::Path, state: &std::path::Path) -> Result<()> {
    let shared = shared.canonicalize()?;
    let absolute = std::path::absolute(state)?;
    let mut candidate = absolute.as_path();
    loop {
        match candidate.canonicalize() {
            Ok(existing) => {
                ensure!(
                    !existing.starts_with(&shared),
                    "multipart state must be outside shared tree"
                );
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                ensure!(candidate.file_name().is_some(), "invalid multipart state path");
                candidate = candidate.parent().ok_or(e)?;
            }
            Err(e) => return Err(e.into()),
        }
    }
}

pub fn run(a: Args) -> Result<()> {
    ensure!(
        !a.password.trim().is_empty() && !a.user.is_empty() && !a.user.contains([':', '/']),
        "invalid administrator credentials"
    );
    ensure!(
        (3..=63).contains(&a.bucket.len())
            && a.bucket
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !a.bucket.starts_with('-')
            && !a.bucket.ends_with('-'),
        "invalid bucket"
    );
    let prefix = a.prefix.unwrap_or_else(|| {
        if a.profile.is_some() {
            "files".into()
        } else {
            String::new()
        }
    });
    #[cfg(windows)]
    let _lease = a
        .profile
        .as_deref()
        .map(|id| cloudsync_engine::workspaces::Registry::user()?.admit_desktop_auxiliary(id))
        .transpose()?;

    let source_kind: String;
    let mut quota_root: Option<PathBuf> = None;
    let mut quota_storage: Option<PathBuf> = None;
    let mut profile_pp: Option<preprocess::PreprocessOptions> = None;
    let mut profile_state: Option<PathBuf> = None;

    let cfg = if let Some(root) = a.root {
        ensure!(root.is_dir(), "directory required");
        let canon = root.canonicalize()?;
        quota_root = Some(canon.clone());
        source_kind = "root".into();
        Config {
            processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "local".into(),
            options: [(
                "root".into(),
                canon
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("non-Unicode root"))?
                    .into(),
            )]
            .into(),
            credentials: Default::default(),
        }
    } else if let Some(p) = a.storage {
        quota_storage = Some(p.clone());
        source_kind = "storage".into();
        let mut c = Config::read_or_recover(&p, None)?;
        let _ = cloudsync_base::sync_autorepair::auto_repair_storage_config(&p, None, &mut c);
        c
    } else {
        #[cfg(windows)]
        {
            let prof = desktop::load_profile(a.profile.as_deref().unwrap())?;
            source_kind = format!("profile:{}", prof.mode);
            quota_root = prof.root_dir.clone();
            profile_state = prof.state_dir.clone();
            profile_pp = Some(prof.preprocess);
            prof.config
        }
        #[cfg(not(windows))]
        {
            anyhow::bail!("Desktop profiles require Windows. Use --storage with environment variables instead.")
        }
    };
    let backend_name = cfg.backend.clone();
    let store = cloudsync_base::sync_autorepair::open_with_repair_retry(
        &backend_name,
        profile_state.as_deref(),
        3,
        || false,
        |_| cfg.open(),
        |kind, _err, _attempt| {
            matches!(
                kind,
                cloudsync_base::sync_autorepair::ErrorKind::NetworkOrTransport
                    | cloudsync_base::sync_autorepair::ErrorKind::RateLimitOrService
                    | cloudsync_base::sync_autorepair::ErrorKind::IndexBusyOrDiskStaging
                    | cloudsync_base::sync_autorepair::ErrorKind::TransientLocalLockOrRace
            )
        },
    )?;
    ensure!(
        prefix.is_empty() || valid(&prefix) && stat(&store, &prefix)?.is_some_and(|s| !s.file),
        "invalid or missing prefix"
    );
    let direct = a.profile.is_some()
        || ((prefix == "files" || prefix.starts_with("files/"))
            && store.stat(".cloudsync-direct/owner.json")?.is_some());
    let native = native::Native::open(&cfg, &store)?;
    ensure!(
        a.upload_mode != UploadMode::Direct || native.is_some(),
        "--upload-mode direct requires a native S3 backend with signing credentials"
    );
    let namespace = cloudsync_base::model::digest(&serde_json::to_vec(&(
        cfg.destination_fingerprint()?,
        &prefix,
        &a.bucket,
        native.is_some(),
    ))?);
    let base = a
        .state
        .or(profile_state)
        .or_else(|| {
            std::env::var_os(if cfg!(windows) {
                "LOCALAPPDATA"
            } else {
                "HOME"
            })
            .map(|v| PathBuf::from(v).join(".cloudsync-serve"))
        })
        .ok_or_else(|| anyhow::anyhow!("specify --state"))?;
    let state = base.join(&namespace);
    if let Store::Local(root) = &store {
        outside_share(&root.join(&prefix), &state)?;
    }
    std::fs::create_dir_all(&state)?;
    if let Store::Local(root) = &store {
        outside_share(&root.join(&prefix), &state)?;
    }

    // Merge profile preprocessor defaults with explicit CLI flags (CLI wins).
    let mut pp_opts = profile_pp.unwrap_or(preprocess::PreprocessOptions {
        policy_path: None,
        state_dir: None,
        crypt_password: None,
        crypt_salt: None,
        compression: None,
        one_shot_compression: None,
        split_mode: None,
        pack: None,
    });
    if a.policy.is_some() {
        pp_opts.policy_path = a.policy;
    }
    if pp_opts.state_dir.is_none() {
        pp_opts.state_dir = Some(state.clone());
    }
    if a.crypt_password.is_some() {
        pp_opts.crypt_password = a.crypt_password.map(zeroize::Zeroizing::new);
    }
    if a.crypt_salt.is_some() {
        pp_opts.crypt_salt = a.crypt_salt.map(zeroize::Zeroizing::new);
    }
    if a.compression.is_some() {
        pp_opts.compression = a.compression;
    }
    if a.one_shot_compression.is_some() { pp_opts.one_shot_compression=a.one_shot_compression; }
    if a.split_mode.is_some() {
        pp_opts.split_mode = a.split_mode;
    }
    if a.pack.is_some() {
        pp_opts.pack = a.pack;
    }
    let preprocessor = Arc::new(preprocess::Preprocessor::load(&cfg, &pp_opts, &store, &prefix)?);
    let shares = Arc::new(if a.upgrade_legacy_share_hashes {
        share::ShareStore::open_for_legacy_hash_upgrade(&state)?
    } else {
        share::ShareStore::open(&state)?
    });

    #[cfg(windows)]
    let raw_ingress=match &store{
        Store::Local(root)=>match cloudsync_engine::local_ingress_journal::RawJournal::open(&state,root,&prefix,&namespace){Ok(j)=>Some(j),Err(e)=>{eprintln!("durable Local fresh ingress unavailable: {e:#}");None}},
        _=>None,
    };
    let mpu_authority = if native.is_some() {
        match cloudsync_workspace_state::open(&state)
            .and_then(|conn| cloudsync_workspace_state::multipart_authority::MpuAuthorityJournal::open(conn, &namespace))
        {
            Ok(j) => Some(Arc::new(Mutex::new(j))),
            Err(e) => {
                eprintln!("durable S3 MPU authority unavailable (holding qualified S3 MPU route): {e:#}");
                None
            }
        }
    } else {
        None
    };
    let webdav_ingress = if store.direct_webdav_supported() {
        match webdav_ingress_journal::WebdavMoveJournal::open(&state, &namespace) {
            Ok(j) => Some(j),
            Err(e) => {
                eprintln!("durable WebDAV fresh ingress unavailable: {e:#}");
                None
            }
        }
    } else {
        None
    };
    let slots = a.transfers.min(a.memory_mib / 8);
    let transfers = stream::Transfers {
        native,
        upload_mode: a.upload_mode,
        mode: a.download_mode,
        ttl: std::time::Duration::from_secs(a.link_ttl),
        slots: Arc::new(tokio::sync::Semaphore::new(slots as usize)),
        writer: Arc::new(tokio::sync::Mutex::new(())),
        buffers: Arc::new(tokio::sync::Semaphore::new(
            (a.memory_mib - slots * 4) as usize,
        )),
        parts: parts::Journal::open(
            state.clone(),
            a.memory_mib - slots * 4,
            a.staging_mib
                .checked_mul(1 << 20)
                .ok_or_else(|| anyhow::anyhow!("staging quota overflow"))?,
        )?,
        #[cfg(windows)]
        raw_ingress,
        mpu_authority,
        webdav_ingress,
        preprocess: preprocessor,
    };
    let db = Backend(Arc::new(store), prefix, direct, Arc::new(transfers));
    let dav = DavHandler::builder()
        .filesystem(Box::new(db.clone()))
        .strip_prefix("/dav")
        .autoindex(false)
        .read_buf_size(256 * 1024)
        .hide_symlinks(true)
        .build_handler();
    let mut builder = S3ServiceBuilder::new(s3::BucketStore::new(db.clone(), a.bucket.clone()));
    let mut protocol = s3s::config::S3Config::default();
    protocol.put_object_max_size = None;
    protocol.xml_max_body_size = 2 << 20;
    builder.set_config(Arc::new(s3s::config::StaticConfigProvider::new(Arc::new(
        protocol,
    ))));
    let basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", a.user, a.password))
    );
    builder.set_auth(s3s::auth::SimpleAuth::from_single(a.user, a.password));
    let sessions: Arc<Mutex<std::collections::HashMap<String, std::time::Instant>>> =
        Default::default();
    let sync_drive = a
        .sync_workspace
        .as_deref()
        .map(sync_drive::SyncDriveHandle::open)
        .transpose()?;
    let sync_drive_router = sync_drive.as_ref().map(|ws| {
        sync_drive::api::router(sync_drive::api::SyncDriveApiState::new(
            ws.clone(),
            basic.clone(),
            sessions.clone(),
        ))
    });
    let app = App {
        db,
        dav,
        s3: builder.build(),
        basic,
        sessions,
        shares,
        source_kind,
        backend_name,
        quota_root,
        quota_storage,
        state_dir: state,
        quota_cache: Default::default(),
    };
    cloudsync_transfer_io::wait_on(cloudsync_transfer_io::runtime()?, async move {
        let cleaner = app.db.clone();
        let pending = cleaner.3.parts.unfinished()?;
        let tcp = tokio::net::TcpListener::bind(a.listen).await?;
        let address = tcp.local_addr()?;
        // These maintenance jobs belong to this service, not the shared runtime.
        let mut maintenance = tokio::task::JoinSet::new();
        let sweep = cleaner.clone();
        maintenance.spawn(async move {
            if let Some(native) = &sweep.3.native {
                for (key, id) in pending {
                    // Startup blanket abort MUST NEVER clean Armed/Unknown/CompletePositive/
                    // Reserved/Verified MPU authority records in shared state.db.
                    let protected = match &sweep.3.mpu_authority {
                        Some(auth) => auth
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .is_upload_id_protected(&id)
                            .unwrap_or(true),
                        None => false,
                    };
                    if protected {
                        continue;
                    }
                    if native.abort(&key, &id).await.is_ok() {
                        let _ = sweep.3.parts.pending(&key, &id, false);
                    }
                }
            }
        });
        maintenance.spawn(async move {
            loop {
                cleaner.sweep().await;
                tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
            }
        });
        let sync_enabled = sync_drive.is_some();
        eprintln!(
            "CloudSync http://{}/ (public read access) | WebDAV /dav/ | S3 /{}/{}",
            address,
            a.bucket,
            if sync_enabled {
                " | SyncDrive /_cloudsync/sync/v1/"
            } else {
                ""
            }
        );
        // Merge Sync Drive routes ahead of fallback(dispatch) so control/SSE
        // requests never contend with the HTTP transfer concurrency semaphore.
        let mut router = Router::new().fallback(dispatch).with_state(app);
        if let Some(sync_router) = sync_drive_router {
            router = sync_router.merge(router);
        }
        let result = axum::serve(cloudsync_engine::listener::low_latency(tcp), router)
            .with_graceful_shutdown(shutdown_signal())
            .await;
        if let Some(ws) = sync_drive {
            if let Err(err) = ws.shutdown_drain() {
                eprintln!("Sync Drive shutdown drain warning: {err:#}");
            }
        }
        maintenance.shutdown().await;
        result?;
        Ok(())
    })
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[derive(serde::Deserialize)]
struct List {
    #[serde(default)]
    path: String,
}

#[derive(serde::Serialize)]
struct ListItem {
    name: String,
    dir: bool,
    size: u64,
    mtime: u64,
}

async fn list(State(app): State<App>, Query(q): Query<List>) -> Response {
    if temporary(&q.path) {
        return Code::NOT_FOUND.into_response();
    }
    let Ok(p) = app.db.path(&q.path) else {
        return Code::BAD_REQUEST.into_response();
    };
    let pp = app.db.3.preprocess.clone();
    let result = app
        .db
        .call(move |store| {
            if !pp.stat_logical(store, &p)?.is_some_and(|v| !v.file) {
                return Ok(None);
            }
            let entries = pp
                .list_logical(store, &p)?
                .into_iter()
                .map(|(mut key, st)| {
                    if let Some(i) = key.rfind('/') {
                        key.drain(..=i);
                    }
                    ListItem {
                        name: key,
                        dir: !st.file,
                        size: st.size,
                        mtime: time(&st)
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs(),
                    }
                })
                .collect::<Vec<_>>();
            Ok(Some(Json(entries).into_response()))
        })
        .await;
    match result {
        Ok(Some(response)) => response,
        Ok(None) => Code::NOT_FOUND.into_response(),
        Err(_) => Code::BAD_GATEWAY.into_response(),
    }
}

async fn dispatch(State(app): State<App>, req: Request) -> Response {
    let Ok(permit) = app.db.3.slots.clone().try_acquire_owned() else {
        return (Code::SERVICE_UNAVAILABLE, [(header::RETRY_AFTER, "1")]).into_response();
    };
    let r = handle(app, req).await;
    r.map(|body| {
        use futures_util::StreamExt;
        let stream = body.into_data_stream().map(move |frame| {
            let _keep = &permit;
            frame
        });
        Body::from_stream(stream)
    })
}

async fn handle(app: App, req: Request) -> Response {
    let auth_header_count = req.headers().get_all(header::AUTHORIZATION).iter().count();
    let auth = if auth_header_count == 1 {
        req.headers()
            .get(header::AUTHORIZATION)
            .and_then(|h| h.to_str().ok())
            .unwrap_or("")
    } else {
        ""
    };
    let path = req.uri().path().to_owned();
    let method = req.method().as_str().to_owned();
    let signed = auth.starts_with("AWS")
        || req
            .headers()
            .keys()
            .any(|k| k.as_str().starts_with("x-amz-"))
        || req.uri().query().is_some_and(|q| {
            q.split('&')
                .any(|kv| kv.starts_with("X-Amz-") || kv.starts_with("AWSAccessKeyId="))
        });
    let basic = auth_header_count == 1 && bool::from(auth.as_bytes().ct_eq(app.basic.as_bytes()));
    let admin = basic
        || (auth_header_count == 1
            && auth.starts_with("Bearer ")
            && app
                .sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(auth)
                .is_some_and(|t| t.elapsed().as_secs() < 43200));
    let ui = !signed && path == "/" && method == "GET";
    let res = if signed {
        match app.s3.call(req.map(s3s::Body::http_body_unsync)).await {
            Ok(r) => r.map(Body::new),
            Err(_) => Code::BAD_REQUEST.into_response(),
        }
    } else if path == "/" && method == "GET" {
        // Inline once to keep the offline UI and its inline-only CSP intact.
        static UI: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
            include_str!("index.html").replacen(
                "/* CLOUDSYNC_BLAKE3 */",
                concat!("/*\n", include_str!("blake3.LICENSE"), "*/\n", include_str!("blake3.js")),
                1,
            )
        });
        Html(UI.as_str()).into_response()
    } else if path == "/api/list" && method == "GET" {
        match Query::try_from_uri(req.uri()) {
            Ok(q) => list(State(app), q).await,
            Err(_) => Code::BAD_REQUEST.into_response(),
        }
    } else if path == "/api/parts" && method == "POST" {
        if !admin {
            Code::UNAUTHORIZED.into_response()
        } else {
            browser::control(&app.db, req).await
        }
    } else if path == "/api/session" && method == "GET" {
        if admin {
            Code::NO_CONTENT
        } else {
            Code::UNAUTHORIZED
        }
        .into_response()
    } else if path == "/api/login" && method == "POST" {
        if basic {
            let mut sessions = app.sessions.lock().unwrap_or_else(|e| e.into_inner());
            sessions.retain(|_, t| t.elapsed().as_secs() < 43200);
            if sessions.len() >= 128 {
                Code::TOO_MANY_REQUESTS.into_response()
            } else {
                let bearer = format!("Bearer {}", uuid::Uuid::new_v4());
                sessions.insert(bearer.clone(), std::time::Instant::now());
                bearer.into_response()
            }
        } else {
            Code::UNAUTHORIZED.into_response()
        }
    } else if path == "/api/logout" && method == "POST" {
        if auth_header_count == 1 {
            app.sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(auth);
        }
        Code::NO_CONTENT.into_response()
    } else if path == "/_cloudsync/info" && method == "GET" {
        browser::info_handler(&app, admin).await
    } else if path == "/_cloudsync/search" && method == "GET" {
        match Query::<browser::SearchQuery>::try_from_uri(req.uri()) {
            Ok(Query(q)) => browser::search_handler(&app, q).await,
            Err(_) => Code::BAD_REQUEST.into_response(),
        }
    } else if path == "/_cloudsync/file" && method == "GET" {
        match browser::query_value(req.uri(), "path") {
            Some(rel) => browser::text_get_handler(&app, &rel).await,
            None => Code::BAD_REQUEST.into_response(),
        }
    } else if path == "/_cloudsync/file" && method == "PUT" {
        if !admin {
            Code::UNAUTHORIZED.into_response()
        } else {
            match browser::query_value(req.uri(), "path") {
                Some(rel) => browser::text_put_handler(&app, &rel, req).await,
                None => Code::BAD_REQUEST.into_response(),
            }
        }
    } else if path == "/_cloudsync/thumb" && method == "GET" {
        match browser::query_value(req.uri(), "path") {
            Some(rel) => browser::thumb_handler(&app, &rel).await,
            None => Code::BAD_REQUEST.into_response(),
        }
    } else if path == "/_cloudsync/zip" && method == "POST" {
        browser::zip_post_handler(&app, req).await
    } else if path == "/_cloudsync/zip" && method == "GET" {
        let rel = browser::query_value(req.uri(), "path").unwrap_or_default();
        browser::zip_get_handler(&app, &rel).await
    } else if path == "/_cloudsync/share" && method == "POST" {
        if !admin {
            Code::UNAUTHORIZED.into_response()
        } else {
            browser::share_create_handler(&app, req).await
        }
    } else if path == "/_cloudsync/shares" && method == "GET" {
        if !admin {
            Code::UNAUTHORIZED.into_response()
        } else {
            browser::share_list_handler(&app).await
        }
    } else if path == "/_cloudsync/share" && method == "DELETE" {
        if !admin {
            Code::UNAUTHORIZED.into_response()
        } else {
            match browser::query_value(req.uri(), "id") {
                Some(id) => browser::share_delete_handler(&app, &id).await,
                None => Code::BAD_REQUEST.into_response(),
            }
        }
    } else if let Some(rest) = path.strip_prefix("/s/") {
        if !matches!(method.as_str(), "GET" | "HEAD" | "POST") {
            Code::METHOD_NOT_ALLOWED.into_response()
        } else {
            let (token, sub) = rest.split_once('/').unwrap_or((rest, ""));
            browser::share_access_handler(&app, token, sub, req).await
        }
    } else if path == "/dav" || path.starts_with("/dav/") {
        let read = matches!(method.as_str(), "GET" | "HEAD");
        let force_dl = browser::query_value(req.uri(), "download")
            .is_some_and(|v| v == "1" || v == "true");
        if !admin && !read && method != "OPTIONS" {
            (
                Code::UNAUTHORIZED,
                [(
                    header::WWW_AUTHENTICATE,
                    "Basic realm=\"CloudSync\", charset=\"UTF-8\"",
                )],
            )
                .into_response()
        } else if let Ok(key) = percent_encoding::percent_decode_str(&path[4..]).decode_utf8() {
            let key = key.trim_matches('/').to_owned();
            if temporary(&key) && !admin {
                Code::NOT_FOUND.into_response()
            } else if (key.is_empty()
                && !matches!(method.as_str(), "OPTIONS" | "PROPFIND" | "GET" | "HEAD"))
                || (!key.is_empty() && !valid(&key))
            {
                Code::FORBIDDEN.into_response()
            } else {
                let copy_move_err = if matches!(method.as_str(), "COPY" | "MOVE") {
                    let req_host = req
                        .headers()
                        .get(header::HOST)
                        .and_then(|v| v.to_str().ok())
                        .or_else(|| req.uri().authority().map(|a| a.as_str()));
                    let Some(dest) = req
                        .headers()
                        .get("destination")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.parse::<axum::http::Uri>().ok())
                    else {
                        return with_security_headers(Code::BAD_REQUEST.into_response(), false);
                    };
                    if dest.scheme_str().is_some_and(|s| {
                        !s.eq_ignore_ascii_case("http") && !s.eq_ignore_ascii_case("https")
                    }) {
                        Some(Code::BAD_GATEWAY)
                    } else if dest.authority().is_some_and(|auth| {
                        !req_host.is_some_and(|h| auth.as_str().eq_ignore_ascii_case(h))
                    }) {
                        Some(Code::BAD_GATEWAY)
                    } else if let Some(raw) = dest.path().strip_prefix("/dav/") {
                        if let Ok(decoded) = percent_encoding::percent_decode_str(raw).decode_utf8()
                        {
                            let dst = decoded.trim_matches('/');
                            let from = format!("{}/", key.to_lowercase());
                            let to = format!("{}/", dst.to_lowercase());
                            if !valid(dst) || from.starts_with(&to) || to.starts_with(&from) {
                                Some(Code::CONFLICT)
                            } else {
                                None
                            }
                        } else {
                            Some(Code::BAD_REQUEST)
                        }
                    } else {
                        Some(Code::FORBIDDEN)
                    }
                } else {
                    None
                };
                if let Some(status) = copy_move_err {
                    status.into_response()
                } else if method == "GET"
                    && !key.is_empty()
                    && !path.ends_with('/')
                    && !temporary(&key)
                    && app.db.3.mode != DownloadMode::Proxy
                {
                    let Ok(p) = app.db.path(&key) else {
                        return with_security_headers(Code::FORBIDDEN.into_response(), false);
                    };
                    // If in doubt the service reads the file itself, and reports the error.
                    let skip_redirect = !app.db.stored_as_is(&p).await.unwrap_or(false);
                    if skip_redirect {
                        let mut r = app.dav.handle(req).await.map(Body::new);
                        browser::apply_preview_headers(&mut r, &key, force_dl);
                        r
                    } else {
                        match app.db.location(&p).await {
                            Ok(Some(url)) => (
                                Code::FOUND,
                                [
                                    (header::LOCATION, url),
                                    (header::CACHE_CONTROL, "no-store".to_string()),
                                    (header::REFERRER_POLICY, "no-referrer".to_string()),
                                ],
                            )
                                .into_response(),
                            _ if app.db.3.mode == DownloadMode::Redirect => {
                                Code::BAD_GATEWAY.into_response()
                            }
                            _ => {
                                let mut r = app.dav.handle(req).await.map(Body::new);
                                browser::apply_preview_headers(&mut r, &key, force_dl);
                                r
                            }
                        }
                    }
                } else {
                    let mut r = app.dav.handle(req).await.map(Body::new);
                    if read && !key.is_empty() && !path.ends_with('/') {
                        browser::apply_preview_headers(&mut r, &key, force_dl);
                    }
                    r
                }
            }
        } else {
            Code::BAD_REQUEST.into_response()
        }
    } else {
        Code::NOT_FOUND.into_response()
    };
    let is_share_html = path.starts_with("/s/")
        && res
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.starts_with("text/html"));
    let is_thumb = path == "/_cloudsync/thumb" && method == "GET";
    if is_thumb && res.status().is_success() {
        let mut r = res;
        r.headers_mut().insert(
            header::CACHE_CONTROL,
            "private, max-age=300".parse().unwrap(),
        );
        return with_security_headers(r, false);
    }
    if is_share_html {
        let mut r = res;
        r.headers_mut()
            .insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
        r.headers_mut()
            .entry(header::CACHE_CONTROL)
            .or_insert_with(|| "no-store".parse().unwrap());
        r.headers_mut().insert(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
                .parse()
                .unwrap(),
        );
        return r;
    }
    with_security_headers(res, ui)
}

fn with_security_headers(mut res: Response, ui: bool) -> Response {
    res.headers_mut()
        .insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    res.headers_mut()
        .entry(header::CACHE_CONTROL)
        .or_insert_with(|| "no-store".parse().unwrap());

    let policy = if ui {
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self' https: http:; img-src 'self' data:; media-src 'self'; frame-src 'self'; frame-ancestors 'none'; base-uri 'none'"
    } else {
        "default-src 'none'; sandbox"
    };
    res.headers_mut()
        .insert(header::CONTENT_SECURITY_POLICY, policy.parse().unwrap());
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_pending_state_inside_the_share_without_creating_it() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let public = temp.path().join("public");
        std::fs::create_dir(&public)?;
        let state = public.join("state").join("pending");
        assert!(outside_share(&public, &state).is_err());
        assert!(!state.exists());
        outside_share(&public, &temp.path().join("public-other").join("state"))?;
        Ok(())
    }

    #[test]
    fn preview_mime_forces_attachment_for_active_content() {
        for name in ["evil.html", "page.htm", "x.xhtml", "pic.svg", "run.js", "m.mjs"] {
            let (_, safe) = browser::mime_for_path(name);
            assert!(!safe, "{name} must not be served inline");
        }
        assert!(browser::mime_for_path("photo.png").1);
        assert!(browser::mime_for_path("clip.mp4").1);
        assert!(browser::mime_for_path("doc.pdf").1);
        assert!(browser::mime_for_path("notes.md").1);
    }

    #[test]
    fn byte_range_parsing() {
        assert_eq!(browser::parse_byte_range("bytes=1-3", 10), Some((1, 3)));
        assert_eq!(browser::parse_byte_range("bytes=5-", 10), Some((5, 9)));
        assert_eq!(browser::parse_byte_range("bytes=-3", 10), Some((7, 9)));
        assert_eq!(browser::parse_byte_range("bytes=10-12", 10), None);
        assert_eq!(browser::parse_byte_range("bytes=5-3", 10), None);
    }
}
