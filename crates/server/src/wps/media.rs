//! WPS native cloud thumbnails and cloud properties for CloudSync's HTTP API.
//!
//! Requirement 6: CloudSync previously only served local DocumentIndexer
//! thumbnails from `/v1/thumbnail`. It never called WPS's native cloud
//! thumbnail or metadata endpoints. This module adds:
//!
//! * a validated `(group_id, file_id)` mapping from the WPS sync baseline
//!   (`wps-sync.db`), so a local path is only mapped while it still represents
//!   the synced version;
//! * `/v1/thumbnail` source selection: `thumbnail_policy = local` (default,
//!   old behaviour), `cloud`/`cloud_first` (cloud then automatic local
//!   fallback), `local_first` (local, then cloud when local generation is
//!   unavailable for an untransformed stored file; enabled/unknown transforms
//!   exclude the vendor source);
//! * `GET /v1/wps/properties?path=…&modified=…&size=…[&hash=…]` returning the
//!   typed [`CloudFileProperties`] plus flattened cloud attributes for the
//!   synced WPS file without downloading its content.
//!
//! The cloud source is configured with `CLOUDSYNC_WPS_STORAGE=<wps storage
//! config JSON>` on the `server` command. The same storage config's
//! `options.thumbnail_policy` / `options.cloud_thumbnail_preferred` sets the
//! policy; see [`wps365_sdk::cloud_media::ThumbnailPolicy`].
//!
//! Cloud failures (unsupported file type, expired session, network error,
//! invalid/non-image bytes, oversized dimensions or disallowed signed-URL host)
//! are logged without response bodies and degrade to the local thumbnail when
//! the policy allows it. The local DocumentIndexer may be unavailable or unable
//! to read encrypted/compressed content; those cases simply produce a 404/503
//! from the local source; `local_first` can fall through to the cloud only
//! when the exact persisted sync transform marker proves `off`.

use crate::document_indexer::{local_thumbnail, resolve_thumbnail, version_is_current, version_and_identity_are_current, Thumbnail, Version};
use cloudsync_base::model::Entry;
use cloudsync_store::remote_store::Config as StorageConfig;
use crate::server::Server;
use anyhow::{ensure, Context, Result};
use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use wps365_sdk::client::WpsIdentity;
use wps365_sdk::cloud_media::{
    CloudFileProperties, CloudMedia, CloudMediaOptions, ThumbnailPolicy, ThumbnailSource,
    DEFAULT_CLOUD_THUMBNAIL_MAX_EDGE, MAX_CLOUD_THUMBNAIL_MAX_EDGE, MIN_CLOUD_THUMBNAIL_MAX_EDGE,
};

#[path="media_revision.rs"] mod media_revision;
pub(crate) use media_revision::WpsMapping;
use media_revision::same_file_key;

const THUMBNAIL_SOURCE_HEADER: &str = "x-cloudsync-thumbnail-source";

/// The WPS baseline row fields needed to map a local path to a cloud object.
///
/// The baseline keeps local content identity (`hash`, `size`, of the plaintext
/// local file even when transforms are enabled) and the remote stored fields
/// (`remote_size`, `fsha`, `fver`) in the same row. A mapping is used only when
/// the scanned local entry still matches one of those identities.
#[derive(Debug, Clone, Deserialize)]
struct BaselineRow {
    #[serde(default)]
    kind: String,
    #[serde(default)]
    hash: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    group_id: i64,
    #[serde(default)]
    remote_id: i64,
    #[serde(default)]
    fver: i64,
    #[serde(default)]
    remote_size: u64,
    #[serde(default)]
    remote_mtime: i64,
    #[serde(default)]
    fsha: String,
    #[serde(default)]
    local_file_key: String,
    #[serde(default)]
    local_mtime: u64,
    #[serde(default)]
    stored_codec: Option<String>,
}

impl BaselineRow {
    fn mapping_for(&self, entry: &Entry) -> Option<WpsMapping> {
        if self.kind != "file" || entry.kind != "file" || self.group_id <= 0 || self.remote_id <= 0 {
            return None;
        }
        // Already downloaded / synced local file: the baseline records the
        // local content hash and size (plaintext even when transforms are on).
        let downloaded = self.hash == entry.hash && self.size == entry.size;
        // Clean Cloud Filter placeholder: its synthetic identity is derived
        // from the remote revision and must not be hydrated to be recognized.
        let placeholder = self.remote_size == entry.size
            && self.fsha.len() <= 512
            && WpsIdentity::synthetic_hash(self.group_id, self.remote_id, self.fver, self.remote_size, &self.fsha)
                == entry.hash;
        (downloaded || placeholder).then(||WpsMapping {
            group_id:self.group_id,file_id:self.remote_id,fver:self.fver,
            remote_size:self.remote_size,remote_mtime:self.remote_mtime,fsha:self.fsha.clone(),baseline_hash:self.hash.clone(),
            baseline_size:self.size,baseline_file_key:self.local_file_key.clone(),baseline_mtime:self.local_mtime,
        })
    }
}

/// Verify the indexed local file object's metadata without opening its data.
/// Clean WPS Cloud Filter identities are checked as provider revisions, not as
/// plaintext hashes or ordinary timestamps. This is still an observation,
/// not a vendor-side version lease or proof of unobserved remote changes.
fn physical_mapping_is_current(path:&Path,relative:&str,entry:&Entry,mapping:&WpsMapping)->bool{
    let Ok(m)=std::fs::symlink_metadata(path) else{return false};
    if entry.kind!="file"||m.file_type().is_symlink()||m.is_dir(){return false}
    if !same_file_key(&entry.file_key,&cloudsync_base::model::file_key(path,&m)){return false}
    let current=if cloudsync_engine::cloud::is_placeholder(path)&&!cloudsync_engine::cloud::is_resident_placeholder(path){
        cloudsync_engine::cloud::wps_placeholder_at(path,relative).ok().flatten().is_some_and(|id|
            id.group_id==mapping.group_id&&id.file_id==mapping.file_id&&id.fver==mapping.fver&&
            id.size==mapping.remote_size&&id.fsha==mapping.fsha&&id.hash()==entry.hash&&
            id.size==entry.size&&id.modified_nanos()==entry.modified)
    }else{
        #[cfg(windows)]
        let reparse={use std::os::windows::fs::MetadataExt;m.file_attributes()&0x400!=0&&!cloudsync_engine::cloud::is_resident_placeholder(path)};
        #[cfg(not(windows))]
        let reparse=false;
        let modified=m.modified().ok().and_then(|v|v.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|v|v.as_nanos().min(u64::MAX as u128) as u64);
        !reparse&&m.is_file()&&m.len()==entry.size&&modified==Some(entry.modified)
    };
    current&&std::fs::symlink_metadata(path).ok().is_some_and(|after|
        !after.file_type().is_symlink()&&!after.is_dir()&&after.len()==m.len()&&
        after.modified().ok()==m.modified().ok()&&same_file_key(&entry.file_key,&cloudsync_base::model::file_key(path,&after)))
}

/// Cloud thumbnail/properties service attached to the HTTP [`Server`].
///
/// Holds one cookie-authenticated SDK client (including automatic session
/// renewal), the signed-URL/media policy, and the path of the WPS sync
/// baseline database. The baseline is read on demand so a concurrently running
/// `wps` agent is reflected without restarting the server.
pub struct WpsMediaService {
    client: wps365_sdk::WpsClient,
    options: CloudMediaOptions,
    policy: ThumbnailPolicy,
    baseline_db: PathBuf,
    vendor_thumbnail_workers:Arc<tokio::sync::Semaphore>,
}

impl WpsMediaService {
    /// Open a service from a WPS storage configuration JSON and a state dir
    /// containing `wps-sync.db`. No network call is made until a request.
    pub fn open(storage_config: &Path, state: &Path) -> Result<Self> {
        let config = StorageConfig::read(storage_config)
            .with_context(|| format!("read WPS storage config {}", storage_config.display()))?;
        Self::open_qualified_config(storage_config,&config,state,false)
    }
    fn open_qualified_config(storage_config:&Path,config:&StorageConfig,state:&Path,readonly_cache:bool)->Result<Self>{
        config.require_processor_family(cloudsync_base::processor_family::ProcessorFamily::CloudSync)?;
        ensure!(config.backend == "wps", "cloud thumbnail service requires a WPS storage configuration (backend 'wps')");
        let policy = ThumbnailPolicy::from_config(config).context("resolve WPS thumbnail_policy")?;
        let options = CloudMediaOptions::from_config(config).context("resolve WPS cloud thumbnail media options")?;
        let resolve=|cred_key:&str,env_name:&str|cloudsync_base::storage_transforms::resolve_storage_secret(
            Some(storage_config),&config.backend,&config.credentials,cred_key,env_name);
        let client=if readonly_cache{
            // Shared companion may read a positively qualified cached session,
            // but cannot persist refresh/login state or SDK journals into the
            // workspace owned by the active sync agent.
            wps365_sdk::WpsClient::from_config_with_readonly_session_cache_and_secret_resolver(config,state,resolve)
        }else{
            wps365_sdk::WpsClient::from_config_with_secret_resolver(config,Some(state),resolve)
        }.context("initialize WPS client for cloud thumbnails and properties")?;
        // Per-file untransformed verification happens in `lookup_baseline` using
        // each row's persisted `stored_codec` (with legacy `transform_fingerprint`
        // fallback for older rows). When workspace transforms are active, plain
        // files can still use WPS cloud thumbnails while transformed files stay
        // strictly local-only.
        if client.transform_active() {
            eprintln!("WPS transparent transforms are enabled; cloud thumbnails remain restricted to rows proven stored as plain.");
        }
        Ok(Self { client, options, policy, baseline_db: state.join("wps-sync.db"),
            vendor_thumbnail_workers:Arc::new(tokio::sync::Semaphore::new(media_revision::VENDOR_THUMBNAIL_WORKERS)) })
    }

    /// Configured source preference. `local` never calls WPS.
    pub fn policy(&self) -> ThumbnailPolicy {
        self.policy
    }

    /// Resolve a local synced path against `wps-sync.db`.
    ///
    /// Returns `None` when the database is absent/unreadable, the row is
    /// missing or invalid, or the local entry no longer matches the synced
    /// version (so a stale cloud object is not shown for a locally edited
    /// file). Any such case simply leaves the local thumbnail as the source.
    pub(crate) fn lookup(&self, path: &str, entry: &Entry) -> Option<WpsMapping> {
        self.lookup_baseline(path,entry,false)
    }

    // Vendor thumbnails must describe an untransformed object. The media
    // client config is independent of the sync state: require the exact
    // persisted sync marker and selected row in the same SQLite observation.
    // Old/missing/unknown markers never prove untransformed bytes.
    fn lookup_untransformed_thumbnail(&self,path:&str,entry:&Entry)->Option<WpsMapping>{
        if !self.policy.allows_cloud(){return None}
        self.lookup_baseline(path,entry,true)
    }

    fn lookup_baseline(&self,path:&str,entry:&Entry,require_off:bool)->Option<WpsMapping>{
        if !self.baseline_db.is_file() {
            return None;
        }
        let connection = Connection::open_with_flags(
            &self.baseline_db,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .ok()?;
        let _ = connection.busy_timeout(std::time::Duration::from_millis(1000));
        let data: Option<String> = connection
            .query_row("SELECT data FROM wps_base WHERE path=?1", [path], |row| row.get(0))
            .optional()
            .ok()?;
        let row: BaselineRow = serde_json::from_str(&data?).ok()?;
        if require_off {
            match row.stored_codec.as_deref() {
                Some("plain") => {}
                Some(_) => return None,
                None => {
                    let meta_off: bool = connection
                        .query_row(
                            "SELECT (SELECT COUNT(*) FROM wps_meta WHERE key COLLATE BINARY='transform_fingerprint')=1 AND \
                             EXISTS(SELECT 1 FROM wps_meta WHERE key COLLATE BINARY='transform_fingerprint' AND typeof(value)='text' AND value COLLATE BINARY='off')",
                            [],
                            |r| r.get(0),
                        )
                        .unwrap_or(false);
                    if !meta_off {
                        return None;
                    }
                }
            }
        }
        row.mapping_for(entry)
    }

    // An observed current physical file + exact baseline row + transform marker.
    // This is not an atomic remote version or owner lease.
    fn thumbnail_mapping_is_current(&self,workspace:&cloudsync_base::model::Workspace,relative:&str,entry:&Entry,mapping:&WpsMapping)->bool{
        workspace.path(relative).ok().is_some_and(|path|
            physical_mapping_is_current(&path,relative,entry,mapping))&&
        self.lookup_untransformed_thumbnail(relative,entry).as_ref()==Some(mapping)
    }

    /// Perform a blocking cloud thumbnail fetch. Called inside
    /// `spawn_blocking` by the HTTP handler.
    fn fetch_thumbnail(&self, file_id: i64, max_edge: u32, admit:impl FnMut()->Result<()>) -> Result<wps365_sdk::CloudThumbnail> {
        let media = CloudMedia::with_options(&self.client, self.options.clone())?;
        media.thumbnail_with_request_admission(file_id,max_edge,admit)
    }

    fn fetch_properties(&self, group_id: i64, file_id: i64) -> Result<CloudFileProperties> {
        let media = CloudMedia::with_options(&self.client, self.options.clone())?;
        media.properties(group_id, file_id)
    }
}

impl Server {
    /// Enable WPS cloud thumbnails and properties using a WPS storage
    /// configuration JSON. The server's workspace state directory must be the
    /// same `--state` directory used by the WPS sync agent (`wps-sync.db`).
    pub fn with_wps_cloud_media(mut self, storage_config: &Path) -> Result<Self> {
        crate::server::check_thumbnail_source_attachment(self.managed_preview_source().is_some(),self.wps_media.is_some(),false)?;
        let state = self.w.state.clone();
        let service = WpsMediaService::open(storage_config, &state)?;
        eprintln!(
            "WPS cloud media enabled: thumbnail_policy={} (storage config {})",
            service.policy().as_str(),
            storage_config.display()
        );
        self.wps_media = Some(Arc::new(service));
        Ok(self)
    }

    /// Attach the same immutable Config accepted by the shared owner gate.
    /// Do not reopen a mutable JSON path after its route was authenticated.
    pub(crate) fn with_wps_cloud_media_qualified(mut self,storage_config:&Path,config:&StorageConfig)->Result<Self>{
        crate::server::check_thumbnail_source_attachment(self.managed_preview_source().is_some(),self.wps_media.is_some(),false)?;
        self.w.verify()?;
        let service=WpsMediaService::open_qualified_config(storage_config,config,&self.w.state,true)?;
        self.w.verify()?;
        self.wps_media=Some(Arc::new(service));Ok(self)
    }

    /// Enable WPS cloud media when `CLOUDSYNC_WPS_STORAGE` is set. Unset keeps
    /// the original local-only behaviour. The variable is a path to the WPS
    /// storage JSON (never a Cookie value).
    pub fn with_wps_cloud_media_from_env(self) -> Result<Self> {
        match std::env::var_os("CLOUDSYNC_WPS_STORAGE") {
            Some(path) if !path.is_empty() => self.with_wps_cloud_media(Path::new(&path)),
            _ => Ok(self),
        }
    }
}

fn with_source(mut response: Response, source: &'static str) -> Response {
    response.headers_mut().insert(THUMBNAIL_SOURCE_HEADER, HeaderValue::from_static(source));
    response
}

fn stale() -> Response {
    (StatusCode::CONFLICT, "File version unavailable").into_response()
}

/// `GET /v1/thumbnail` handler. Keeps the existing versioned query contract and
/// adds optional `max_edge`; the configured policy decides the source order.
pub(crate) async fn thumbnail(State(server): State<Server>, Query(q): Query<Thumbnail>) -> Response {
    thumbnail_with(server, q).await
}

async fn thumbnail_with(server: Server, q: Thumbnail) -> Response {
    let max_edge = match q.max_edge {
        Some(edge) if !(MIN_CLOUD_THUMBNAIL_MAX_EDGE..=MAX_CLOUD_THUMBNAIL_MAX_EDGE).contains(&edge) => {
            return (
                StatusCode::BAD_REQUEST,
                format!("max_edge must be between {MIN_CLOUD_THUMBNAIL_MAX_EDGE} and {MAX_CLOUD_THUMBNAIL_MAX_EDGE}"),
            )
                .into_response();
        }
        Some(edge) => edge,
        None => DEFAULT_CLOUD_THUMBNAIL_MAX_EDGE,
    };
    let (version, before) = match resolve_thumbnail(&server, &q).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    // An explicitly attached Managed owner is a closed source branch, not
    // vendor/local fallback. No changed defaults for existing unbound servers.
    if let Some(owner)=server.managed_preview_source(){
        let Some(hash)=q.hash.as_ref() else{return StatusCode::BAD_REQUEST.into_response()};
        if q.modified!=version.modified||hash!=&before.hash{return stale();}
        let request=cloudsync_formats::desktop_preview::Request{profile:owner.profile().profile,path:version.path.clone(),
          version:cloudsync_formats::desktop_preview::Version{modified:version.modified.clone(),size:version.size,hash:hash.clone()},max_edge};
        // Busy is unavailable, never a vendor/local fallback for this owner.
        // Preserve admission through both phases, including any blocking work
        // that naturally completes after the caller's HTTP future is dropped.
        let Some(job)=server.try_managed_thumbnail_job() else{return StatusCode::NOT_FOUND.into_response()};
        let reader=owner.clone();let w=server.w.clone();
        let proof=match job.run(move||reader.read(&w,&request)).await{
            Ok(Ok(proof))=>proof,_=>return StatusCode::NOT_FOUND.into_response()
        };
        if !version_is_current(&server,&version,&before).await{return stale();}
        let w=server.w.clone();
        let preview=match job.run(move||owner.finish(&w,proof)).await{
            Ok(Ok(preview))=>preview,_=>return StatusCode::NOT_FOUND.into_response()
        };
        // Expensive validation and final owner observation were done in finish.
        // No authority await or image decode after that observation.
        let mime=match preview.mime.as_str(){"image/png"=>"image/png","image/jpeg"=>"image/jpeg",_=>return StatusCode::NOT_FOUND.into_response()};
        if preview.source!=cloudsync_formats::desktop_preview::Source::Cloud||preview.bytes.is_empty()||
          preview.bytes.len()>cloudsync_formats::desktop_preview::MAX_PREVIEW_BYTES{return StatusCode::NOT_FOUND.into_response();}
        return with_source(([(header::CONTENT_TYPE,mime),(header::CACHE_CONTROL,"private, no-store"),
          (header::X_CONTENT_TYPE_OPTIONS,"nosniff")],Body::from(preview.bytes)).into_response(),"managed");
    }
    let service = server.wps_media.clone();
    let mapping = service
        .as_ref()
        .filter(|service| service.policy.allows_cloud())
        .and_then(|service| service.lookup_untransformed_thumbnail(&version.path, &before));
    let sources: &[ThumbnailSource] = match &service {
        Some(service) => service.policy.sources(mapping.is_some()),
        None => &[ThumbnailSource::Local],
    };

    let mut local_response: Option<Response> = None;
    for source in sources {
        match source {
            ThumbnailSource::Local => {
                // An offline/partially hydrated placeholder must not be opened
                // by the local indexer, even as a fallback after cloud failure.
                if !server.w.path(&version.path).ok().is_some_and(|p|cloudsync_engine::cloud::local_thumbnail_available(&p).unwrap_or(false)){
                    continue;
                }
                let response = local_thumbnail(&server, &version, &before, max_edge).await;
                if response.status().is_success() {
                    return with_source(response, "local");
                }
                if response.status() == StatusCode::CONFLICT {
                    return response;
                }
                local_response = Some(response);
            }
            ThumbnailSource::Cloud => {
                let (Some(service), Some(mapping)) = (service.as_ref(), mapping.as_ref()) else { continue };
                if !version_and_identity_are_current(&server,&version,&before).await{return stale();}
                let Some((wait,job))=media_revision::try_vendor_job(&service.vendor_thumbnail_workers) else{
                    // No waiting queue and no cloud request on saturation.
                    continue;
                };
                let worker=service.clone();
                let worker_mapping=(*mapping).clone();
                let file_id=mapping.file_id;
                let workspace=server.w.clone();let relative=version.path.clone();let expected_entry=before.clone();
                let task=cloudsync_base::transfer::dispatch::spawn(move || -> Result<Option<wps365_sdk::CloudThumbnail>>{
                    let current=||worker.thumbnail_mapping_is_current(&workspace,&relative,&expected_entry,&worker_mapping);
                    job.admit()?;
                    if !current(){return Ok(None)}
                    let thumbnail=media_revision::observed_vendor_thumbnail(&worker_mapping,
                        ||{job.admit()?;worker.client.metadata(file_id)},
                        ||{
                            let thumb=worker.fetch_thumbnail(file_id,max_edge,||job.admit())?;
                            job.admit()?;
                            media_revision::validate_vendor_thumbnail_pixels(&thumb)?;
                            Ok(thumb)
                        });
                    job.admit()?;
                    if !current(){return Ok(None)}
                    thumbnail
                });
                let outcome=tokio::time::timeout(media_revision::VENDOR_THUMBNAIL_RESPONSE_BUDGET,task).await;
                // Dropping the wait guard cannot release the worker permit.
                // A detached running worker observes cancellation at its next
                // admission boundary and cannot begin another logical step.
                drop(wait);
                let Ok(outcome)=outcome else{continue};
                match outcome {
                    Ok(Ok(None))=>return stale(),
                    Ok(Ok(Some(thumb))) => {
                        if !version_and_identity_are_current(&server,&version,&before).await{return stale();}
                        // The final async local index observation may have run
                        // while another sync state changed. Recheck the same
                        // physical item and marker/row *after* that await.
                        // No await or remote operation follows this observation.
                        if !service.thumbnail_mapping_is_current(&server.w,&version.path,&before,mapping){return stale();}
                        let mime = thumb.content_type();
                        let response = (
                            [
                                (header::CONTENT_TYPE, mime),
                                (header::CACHE_CONTROL, "private, no-store"),
                                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                            ],
                            Body::from(thumb.bytes),
                        )
                            .into_response();
                        return with_source(response, "cloud");
                    }
                    Ok(Err(error)) => eprintln!(
                        "WPS cloud thumbnail unavailable for {} (file_id {file_id}); falling back if policy allows: {error:#}",
                        version.path
                    ),
                    Err(error) => eprintln!("WPS cloud thumbnail task failed for {}: {error}", version.path),
                }
            }
        }
    }
    local_response.unwrap_or_else(|| (StatusCode::NOT_FOUND, "Thumbnail or document unavailable").into_response())
}

/// `GET /v1/wps/properties?path=…&modified=…&size=…[&hash=…]` handler.
///
/// Returns [`CloudFileProperties`] as JSON for the synced WPS object mapped to
/// the versioned local path, without downloading the file content. It does not
/// depend on the local thumbnail policy or on DocumentIndexer availability.
pub(crate) async fn properties(State(server): State<Server>, Query(q): Query<Thumbnail>) -> Response {
    properties_with(server, q).await
}

async fn properties_with(server: Server, q: Thumbnail) -> Response {
    let (version, before) = match resolve_thumbnail(&server, &q).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let Some(service) = server.wps_media.clone() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "WPS cloud media is not configured (set CLOUDSYNC_WPS_STORAGE)").into_response();
    };
    let Some(mapping) = service.lookup(&version.path, &before) else {
        return (StatusCode::NOT_FOUND, "No synced WPS cloud mapping for this file").into_response();
    };
    let worker = service.clone();
    let group_id = mapping.group_id;
    let file_id = mapping.file_id;
    let outcome = cloudsync_base::transfer::dispatch::spawn(move || worker.fetch_properties(group_id, file_id)).await;
    match outcome {
        Ok(Ok(props)) => {
            if !version_is_current(&server, &version, &before).await {
                return stale();
            }
            let mut response = Json(props).into_response();
            response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
            response.headers_mut().insert("x-cloudsync-cloud-media-source", HeaderValue::from_static("wps-metadata"));
            response
        }
        Ok(Err(error)) => {
            eprintln!("WPS cloud properties unavailable for {}: {error:#}", version.path);
            (StatusCode::BAD_GATEWAY, "WPS cloud properties unavailable").into_response()
        }
        Err(error) => {
            eprintln!("WPS cloud properties task failed for {}: {error}", version.path);
            (StatusCode::INTERNAL_SERVER_ERROR, "WPS cloud properties task failed").into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(hash: &str, size: u64) -> Entry {
        Entry { kind: "file".into(), hash: hash.to_owned(), size, modified: 1, ..Entry::default() }
    }

    fn baseline(conn: &Connection, path: &str, row: &serde_json::Value) {
        conn.execute("INSERT INTO wps_base(path,data) VALUES(?1,?2)", rusqlite::params![path, row.to_string()]).unwrap();
    }

    fn temp_baseline() -> (tempfile::TempDir, Connection) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wps-sync.db");
        let conn = Connection::open(&path).unwrap();
        conn.execute("CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID", []).unwrap();
        (dir, conn)
    }

    #[test]
    fn mapping_requires_matching_local_or_clean_placeholder_identity() {
        let downloaded_hash = "a".repeat(64);
        let downloaded = serde_json::json!({
            "kind":"file","hash":downloaded_hash,"size":123,"group_id":7,"remote_id":8,
            "fver":2,"remote_size":200,"fsha":"stored-sha1","local_mtime":1
        });
        let placeholder_hash = WpsIdentity::synthetic_hash(7, 9, 3, 456, "remote-sha1");
        let placeholder = serde_json::json!({
            "kind":"file","hash":placeholder_hash,"size":456,"group_id":7,"remote_id":9,
            "fver":3,"remote_size":456,"fsha":"remote-sha1"
        });
        let mismatch = serde_json::json!({
            "kind":"file","hash":"b".repeat(64),"size":55,"group_id":7,"remote_id":10,
            "fver":1,"remote_size":55,"fsha":"x"
        });
        let directory = serde_json::json!({"kind":"dir","hash":"","size":0,"group_id":7,"remote_id":11});
        let invalid_ids = serde_json::json!({"kind":"file","hash":downloaded_hash,"size":123,"group_id":0,"remote_id":8,"fver":2,"remote_size":200,"fsha":"x"});

        let (dir, conn) = temp_baseline();
        baseline(&conn, "photo.jpg", &downloaded);
        baseline(&conn, "placeholder.png", &placeholder);
        baseline(&conn, "edited.jpg", &mismatch);
        baseline(&conn, "folder", &directory);
        baseline(&conn, "bad-ids.jpg", &invalid_ids);
        baseline(&conn, "corrupt.jpg", &serde_json::json!({"kind": 5}));
        conn.execute("INSERT INTO wps_base(path,data) VALUES('broken','not json')", []).unwrap();
        drop(conn);
        let storage = dir.path().join("wps.json");
        let state = dir.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::copy(dir.path().join("wps-sync.db"), state.join("wps-sync.db")).unwrap();
        std::fs::write(&storage, r#"{"backend":"wps","processor_family":"cloudsync","options":{"cookie":"wps_sid=test"},"credentials":{}}"#).unwrap();
        let service = WpsMediaService::open(&storage, &state).expect("open service offline");
        assert_eq!(service.policy(), ThumbnailPolicy::Local);

        let e = entry(&downloaded_hash, 123);
        let before=service.lookup("photo.jpg",&e).unwrap();
        assert_eq!((before.group_id,before.file_id,before.fver,before.remote_size),(7,8,2,200));
        let placeholder=service.lookup("placeholder.png",&entry(&placeholder_hash,456)).unwrap();
        assert_eq!((placeholder.group_id,placeholder.file_id,placeholder.fver,placeholder.remote_size),(7,9,3,456));
        // Mutate only the owned fixture baseline between two observations
        // while local content identity and provider file ID remain unchanged.
        let db=Connection::open(state.join("wps-sync.db")).unwrap();
        for field in ["fver","remote_size","fsha","local_file_key","local_mtime"] {
            let mut next=downloaded.clone();
            next[field]=match field{"fver"=>serde_json::json!(3),"remote_size"=>serde_json::json!(201),
                "local_mtime"=>serde_json::json!(2),_=>serde_json::json!("changed")};
            db.execute("UPDATE wps_base SET data=?1 WHERE path='photo.jpg'",[next.to_string()]).unwrap();
            let observed=service.lookup("photo.jpg",&e).unwrap();
            assert_eq!((observed.group_id,observed.file_id),(before.group_id,before.file_id));
            assert_ne!(observed,before,"changed baseline {field}");
        }
        db.execute("UPDATE wps_base SET data=?1 WHERE path='photo.jpg'",[downloaded.to_string()]).unwrap();
        assert_eq!(service.lookup("photo.jpg",&e),Some(before));
        drop(db);
        assert_eq!(service.lookup("edited.jpg", &e), None, "local content no longer matches the baseline");
        assert_eq!(service.lookup("photo.jpg", &entry(&downloaded_hash, 124)), None, "size mismatch");
        assert_eq!(service.lookup("placeholder.png", &entry(&placeholder_hash, 455)), None, "placeholder size mismatch");
        assert_eq!(service.lookup("folder", &entry(&"c".repeat(64), 0)), None);
        assert_eq!(service.lookup("bad-ids.jpg", &e), None);
        assert_eq!(service.lookup("corrupt.jpg", &e), None);
        assert_eq!(service.lookup("broken", &e), None);
        assert_eq!(service.lookup("missing.jpg", &e), None);

        // Missing baseline file: only the local source, no error.
        let missing = WpsMediaService::open(&storage, &dir.path().join("empty-state")).unwrap();
        assert_eq!(missing.lookup("photo.jpg", &e), None);
    }

    #[test]
    fn local_physical_media_identity_rejects_same_content_replacement(){
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("owned.pdf");
        std::fs::write(&path,b"synthetic media fixture").unwrap();
        let m=std::fs::symlink_metadata(&path).unwrap();
        let e=Entry{kind:"file".into(),size:m.len(),hash:"a".repeat(64),
            modified:m.modified().unwrap().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos().min(u64::MAX as u128) as u64,
            file_key:cloudsync_base::model::file_key(&path,&m),..Entry::default()};
        let map=WpsMapping{group_id:1,file_id:2,fver:3,remote_size:123,remote_mtime:123,fsha:"synthetic".into(),baseline_hash:e.hash.clone(),
            baseline_size:e.size,baseline_file_key:e.file_key.clone(),baseline_mtime:e.modified};
        assert!(!e.file_key.is_empty());assert!(physical_mapping_is_current(&path,"owned.pdf",&e,&map));
        std::fs::rename(&path,dir.path().join("held-old.pdf")).unwrap();
        std::fs::write(&path,b"synthetic media fixture").unwrap();
        let fresh=std::fs::symlink_metadata(&path).unwrap();
        let fresh_id=cloudsync_base::model::file_key(&path,&fresh);
        assert_ne!(fresh_id,e.file_key);
        let mut old_id=e.clone();
        old_id.modified=fresh.modified().unwrap().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos().min(u64::MAX as u128) as u64;
        assert_eq!(fresh.len(),old_id.size);
        assert!(!physical_mapping_is_current(&path,"owned.pdf",&old_id,&map));
    }

    #[test]
    fn final_thumbnail_mapping_observation_refuses_marker_or_row_change(){
        let dir=tempfile::tempdir().unwrap();let root=dir.path().join("files");let state=dir.path().join("state");
        std::fs::create_dir(&root).unwrap();std::fs::write(root.join("photo.jpg"),b"owned fixture only").unwrap();
        let server=Server::open(&root,&state,"owned-fixture-only-token".into()).unwrap();
        let e=server.db.lock().unwrap().entry("photo.jpg").unwrap();let db=Connection::open(state.join("wps-sync.db")).unwrap();
        db.execute_batch("CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID; CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL); INSERT INTO wps_meta VALUES('transform_fingerprint','off');").unwrap();
        let mut row=serde_json::json!({"kind":"file","hash":e.hash,"size":e.size,"group_id":1,"remote_id":2,"fver":3,"remote_size":e.size,"fsha":"fixture"});baseline(&db,"photo.jpg",&row);
        let config=dir.path().join("wps.json");std::fs::write(&config,r#"{"backend":"wps","processor_family":"cloudsync","options":{"cookie":"wps_sid=test","thumbnail_policy":"cloud_first"},"credentials":{}}"#).unwrap();
        let service=WpsMediaService::open(&config,&state).unwrap();let expected=service.lookup_untransformed_thumbnail("photo.jpg",&e).unwrap();
        assert!(service.thumbnail_mapping_is_current(&server.w,"photo.jpg",&e,&expected));
        // Model an intervening observation without a provider request: the
        // captured request is still the same indexed file, but the current
        // marker or baseline row is no longer the one originally observed.
        db.execute("UPDATE wps_meta SET value='transformed' WHERE key='transform_fingerprint'",[]).unwrap();
        assert_eq!(server.db.lock().unwrap().entry("photo.jpg").unwrap(),e);
        assert!(!service.thumbnail_mapping_is_current(&server.w,"photo.jpg",&e,&expected));
        db.execute("UPDATE wps_meta SET value='off' WHERE key='transform_fingerprint'",[]).unwrap();
        row["fver"]=serde_json::json!(4);db.execute("UPDATE wps_base SET data=?1 WHERE path='photo.jpg'",[row.to_string()]).unwrap();
        assert!(!service.thumbnail_mapping_is_current(&server.w,"photo.jpg",&e,&expected));
    }

    #[test]
    fn local_policy_keeps_cloud_disabled_and_policy_is_read_from_storage_config() {
        let dir = tempfile::tempdir().unwrap();
        let storage = dir.path().join("wps.json");
        let state = dir.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(&storage, r#"{"backend":"wps","processor_family":"cloudsync","options":{"cookie":"wps_sid=test","thumbnail_policy":"cloud_first"},"credentials":{}}"#).unwrap();
        let cloud = WpsMediaService::open(&storage, &state).unwrap();
        assert_eq!(cloud.policy(), ThumbnailPolicy::CloudFirst);
        assert_eq!(cloud.policy().sources(true), &[ThumbnailSource::Cloud, ThumbnailSource::Local]);

        // An enabled transform in the current media client keeps the configured
        // policy so rows proven `stored_codec: "plain"` can still serve vendor
        // thumbnails while transformed or unverified rows are rejected per file.
        std::fs::write(&storage, r#"{"backend":"wps","processor_family":"cloudsync","options":{"cookie":"wps_sid=test","thumbnail_policy":"cloud_first","transform_compress":"gzip"},"credentials":{}}"#).unwrap();
        let transformed=WpsMediaService::open(&storage,&state).unwrap();
        assert_eq!(transformed.policy(),ThumbnailPolicy::CloudFirst);
        {
            let db=Connection::open(state.join("wps-sync.db")).unwrap();
            db.execute_batch("CREATE TABLE IF NOT EXISTS wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID; CREATE TABLE IF NOT EXISTS wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL); DELETE FROM wps_base; DELETE FROM wps_meta; INSERT INTO wps_meta VALUES('transform_fingerprint','zstd');").unwrap();
            let plain_e=entry(&"d".repeat(64),100);
            let gzip_e=entry(&"e".repeat(64),100);
            let legacy_e=entry(&"f".repeat(64),100);
            baseline(&db,"plain.jpg",&serde_json::json!({"kind":"file","hash":plain_e.hash,"size":100,"group_id":1,"remote_id":10,"fver":1,"remote_size":100,"fsha":"s1","stored_codec":"plain"}));
            baseline(&db,"gzip.jpg",&serde_json::json!({"kind":"file","hash":gzip_e.hash,"size":100,"group_id":1,"remote_id":11,"fver":1,"remote_size":80,"fsha":"s2","stored_codec":"gzip"}));
            baseline(&db,"enc.jpg",&serde_json::json!({"kind":"file","hash":gzip_e.hash,"size":100,"group_id":1,"remote_id":12,"fver":1,"remote_size":120,"fsha":"s3","stored_codec":"zstd+crypt"}));
            baseline(&db,"legacy.jpg",&serde_json::json!({"kind":"file","hash":legacy_e.hash,"size":100,"group_id":1,"remote_id":13,"fver":1,"remote_size":100,"fsha":"s4"}));
            assert!(transformed.lookup_untransformed_thumbnail("plain.jpg",&plain_e).is_some(),"plain row allowed under active transforms");
            assert!(transformed.lookup_untransformed_thumbnail("gzip.jpg",&gzip_e).is_none(),"gzip row must not use vendor thumbnail");
            assert!(transformed.lookup_untransformed_thumbnail("enc.jpg",&gzip_e).is_none(),"encrypted row must not use vendor thumbnail");
            assert!(transformed.lookup_untransformed_thumbnail("legacy.jpg",&legacy_e).is_none(),"legacy row without stored_codec denied when transform_fingerprint != off");
            db.execute("UPDATE wps_meta SET value='off' WHERE key='transform_fingerprint'",[]).unwrap();
            assert!(transformed.lookup_untransformed_thumbnail("legacy.jpg",&legacy_e).is_some(),"legacy row allowed when transform_fingerprint == off");
        }

        std::fs::write(&storage, r#"{"backend":"wps","processor_family":"cloudsync","options":{"cookie":"wps_sid=test","cloud_thumbnail_preferred":"true"},"credentials":{}}"#).unwrap();
        let preferred = WpsMediaService::open(&storage, &state).unwrap();
        assert_eq!(preferred.policy(), ThumbnailPolicy::CloudFirst);

        std::fs::write(&storage, r#"{"backend":"wps","processor_family":"cloudsync","options":{"cookie":"wps_sid=test","thumbnail_policy":"local_first"},"credentials":{}}"#).unwrap();
        let local_first = WpsMediaService::open(&storage, &state).unwrap();
        assert_eq!(local_first.policy(), ThumbnailPolicy::LocalFirst);
        assert_eq!(local_first.policy().sources(true), &[ThumbnailSource::Local, ThumbnailSource::Cloud]);

        std::fs::write(&storage, r#"{"backend":"wps","processor_family":"cloudsync","options":{"cookie":"wps_sid=test"},"credentials":{}}"#).unwrap();
        assert_eq!(WpsMediaService::open(&storage, &state).unwrap().policy(), ThumbnailPolicy::Local);

        std::fs::write(&storage, r#"{"backend":"wps","processor_family":"cloudsync","options":{"cookie":"wps_sid=test","thumbnail_policy":"nonsense"},"credentials":{}}"#).unwrap();
        assert!(WpsMediaService::open(&storage, &state).is_err());
        std::fs::write(&storage, r#"{"backend":"local","processor_family":"cloudsync","options":{},"credentials":{}}"#).unwrap();
        assert!(WpsMediaService::open(&storage, &state).is_err());
    }
}
