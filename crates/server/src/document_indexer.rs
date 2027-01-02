//! Versioned document index and thumbnail access for the native workspace.
use crate::{indexer_pipe::{Pipe, Reply},server::Server};
use cloudsync_base::model::{Entry, valid_hash, valid_path};
use anyhow::{Context, Result, ensure};
use axum::{body::Body, extract::{Query, State}, http::{StatusCode, header},
    response::{IntoResponse, Response}, Json};
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, sync::Arc, time::Duration};

const MAX_INDEX_RESPONSE: usize = 8 * 1024 * 1024;
const MAX_THUMBNAIL: usize = 1024 * 1024;
#[path = "preview_image.rs"]
mod preview_image;
static PREVIEW_WORKERS: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();

pub(crate) enum DocumentIndexer {
    Http { url: reqwest::Url, token: String, http: reqwest::Client },
    Pipe(Pipe),
}

impl DocumentIndexer {
    fn new(url: &str, token: String) -> Result<Self> {
        let url = reqwest::Url::parse(url)?;
        let loopback = url.host_str().and_then(|s| s.trim_matches(['[', ']']).parse::<IpAddr>().ok())
            .is_some_and(|ip| ip.is_loopback());
        ensure!(loopback && matches!(url.scheme(), "http" | "https")
            && url.path() == "/" && url.query().is_none() && url.fragment().is_none()
            && url.username().is_empty() && url.password().is_none(),
            "DocumentIndexer must use a loopback HTTP(S) origin");
        ensure!(token.len() >= 24, "DocumentIndexer token must contain at least 24 characters");
        let http = reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(2)).timeout(Duration::from_secs(20)).build()?;
        Ok(Self::Http { url, token, http })
    }

    pub(crate) fn uses_pipe(&self) -> bool { matches!(self, Self::Pipe(_)) }

    pub(crate) async fn wait_parent_closed(&self) {
        match self {
            Self::Pipe(pipe) => pipe.wait_closed().await,
            Self::Http { .. } => std::future::pending::<()>().await,
        }
    }

    async fn call(&self, operation: &str, params: serde_json::Value, max: usize) -> Result<Reply> {
        match self {
            Self::Pipe(pipe) => pipe.call(operation, params, max).await,
            Self::Http { url, token, http } => {
                let (method, path) = match operation {
                    "search" => (reqwest::Method::POST, "api/cloud-export/search"),
                    "document" => (reqwest::Method::GET, "api/cloud-export/document"),
                    "thumbnail" => (reqwest::Method::GET, "api/cloud-export/thumbnail"),
                    _ => anyhow::bail!("unknown document operation"),
                };
                let request = http.request(method.clone(), url.join(path)?).bearer_auth(token);
                let request = if method == reqwest::Method::POST {
                    request.json(&params)
                } else {
                    let query: Vec<(String,String)> = params.as_object().context("invalid query")?.iter()
                        .filter(|(_,v)| !v.is_null())
                        .map(|(k,v)| (k.clone(), v.as_str().map(str::to_owned).unwrap_or_else(||v.to_string())))
                        .collect();
                    request.query(&query)
                };
                let response = request.send().await?;
                let status = response.status();
                let mime = match response.headers().get(header::CONTENT_TYPE).and_then(|v|v.to_str().ok()) {
                    Some("application/json") => Some("application/json"),
                    Some("image/png") => Some("image/png"),
                    Some("image/jpeg") => Some("image/jpeg"),
                    _ => None,
                };
                let bytes = limited(response, max).await?;
                Ok(Reply { status, mime, bytes })
            }
        }
    }
}

enum PipeEnv {
    None,
    Pipe { iocp: bool },
}

fn select_pipe_env(
    mode: Option<&std::ffi::OsStr>,
    iocp_endpoint: Option<&std::ffi::OsStr>,
    url: Option<&std::ffi::OsStr>,
) -> Result<PipeEnv> {
    match mode {
        Some(v) if v == std::ffi::OsStr::new("2") => {
            ensure!(url.is_none(), "choose either pipes or a DocumentIndexer URL");
            Ok(PipeEnv::Pipe { iocp: true })
        }
        Some(v) if v == std::ffi::OsStr::new("1") => {
            ensure!(url.is_none(), "choose either pipes or a DocumentIndexer URL");
            ensure!(
                iocp_endpoint.is_none(),
                "DocumentIndexer IOCP endpoint requires PIPE=2"
            );
            Ok(PipeEnv::Pipe { iocp: false })
        }
        Some(_) => anyhow::bail!("invalid CLOUDSYNC_DOCUMENT_INDEXER_PIPE mode; expected 1 or 2"),
        None => {
            ensure!(
                iocp_endpoint.is_none(),
                "DocumentIndexer IOCP endpoint requires PIPE=2"
            );
            Ok(PipeEnv::None)
        }
    }
}

impl Server {
    /// Attach a local DocumentIndexer process indexing this server's workspace.
    pub fn with_document_indexer(mut self, url: &str, token: String) -> Result<Self> {
        self.document_indexer = Some(Arc::new(DocumentIndexer::new(url, token)?));
        Ok(self)
    }
    /// Attach a Windows `PIPE=2` overlapped named-pipe DocumentIndexer endpoint
    /// (`<pid>/<32 hex digits>`).
    #[cfg(windows)]
    pub fn with_document_indexer_iocp(mut self, endpoint: &str) -> Result<Self> {
        self.document_indexer = Some(Arc::new(DocumentIndexer::Pipe(Pipe::new_iocp(endpoint)?)));
        Ok(self)
    }
    pub fn with_document_indexer_from_env(mut self) -> Result<Self> {
        let mode = std::env::var_os("CLOUDSYNC_DOCUMENT_INDEXER_PIPE");
        let iocp_endpoint = std::env::var_os("CLOUDSYNC_DOCUMENT_INDEXER_IOCP_V1");
        let url = std::env::var_os("CLOUDSYNC_DOCUMENT_INDEXER_URL");
        if let PipeEnv::Pipe { iocp } =
            select_pipe_env(mode.as_deref(), iocp_endpoint.as_deref(), url.as_deref())?
        {
            self.document_indexer = Some(Arc::new(DocumentIndexer::Pipe(Pipe::new(iocp)?)));
            return Ok(self);
        }
        match std::env::var("CLOUDSYNC_DOCUMENT_INDEXER_URL") {
            Ok(url) => self.with_document_indexer(&url, std::env::var("CLOUDSYNC_DOCUMENT_INDEXER_TOKEN")
                .context("CLOUDSYNC_DOCUMENT_INDEXER_TOKEN is required")?),
            Err(std::env::VarError::NotPresent) => Ok(self),
            Err(error) => Err(error.into()),
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct Search {
    query: String,
    #[serde(default = "default_limit")]
    limit: usize,
    #[serde(default)]
    directory: Option<String>,
    #[serde(default)]
    recursive: bool,
    #[serde(default)]
    extensions: Vec<String>,
}
fn default_limit() -> usize { 20 }

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Version {
    pub(crate) path: String,
    // Decimal nanoseconds since the Unix epoch, represented as a string.
    pub(crate) modified: String,
    pub(crate) size: u64,
}
impl Version {
    fn valid(&self) -> bool { valid_path(&self.path) && self.modified.parse::<u64>().is_ok() }
    fn matches(&self, e: &Entry) -> bool {
        e.kind == "file" && self.size == e.size && self.modified == e.modified.to_string()
    }
}
#[derive(Debug, Deserialize, Serialize)]
struct Hit {
    #[serde(flatten)]
    version: Version,
    hash: String,
    title: String,
    extension: String,
    text: String,
    snippet: String,
    chunk_index: usize,
    score: f32,
    #[serde(default)]
    visual_source: Option<String>,
}
#[derive(Debug, Deserialize, Serialize)]
struct Hits { hits: Vec<Hit> }
#[derive(Deserialize)]
pub(crate) struct Thumbnail {
    pub(crate) path: String,
    pub(crate) modified: String,
    pub(crate) size: u64,
    pub(crate) hash: Option<String>,
    /// Optional cloud-thumbnail edge length (16..=1024); ignored by the local
    /// DocumentIndexer and by WPS properties requests.
    #[serde(default)]
    pub(crate) max_edge: Option<u32>,
}
#[derive(Deserialize)]
pub(crate) struct Document {
    path: String,
    modified: String,
    size: u64,
    hash: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
    revision: Option<String>,
}
#[derive(Deserialize)]
struct IndexedPage { hash: String, page: serde_json::Value }

fn unavailable() -> Response {
    (StatusCode::SERVICE_UNAVAILABLE, "DocumentIndexer service unavailable").into_response()
}
fn invalid() -> Response { (StatusCode::BAD_REQUEST, "Invalid document request").into_response() }
fn stale() -> Response { (StatusCode::CONFLICT, "File version unavailable").into_response() }
fn missing() -> Response { (StatusCode::NOT_FOUND, "Thumbnail or document unavailable").into_response() }

async fn limited(mut response: reqwest::Response, max: usize) -> Result<Vec<u8>> {
    ensure!(response.content_length().is_none_or(|n| n <= max as u64), "response too large");
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(chunk.len() <= max.saturating_sub(bytes.len()), "response too large");
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
fn in_scope(path: &str, directory: Option<&str>, recursive: bool) -> bool {
    let Some(directory) = directory else { return true };
    let parent = path.rsplit_once('/').map_or("", |(parent, _)| parent);
    if recursive {
        directory.is_empty() || parent == directory ||
            parent.strip_prefix(directory).is_some_and(|p| p.starts_with('/'))
    } else { parent == directory }
}
async fn entry(server: &Server, v: &Version) -> Option<Entry> {
    let server = server.clone();
    let v = v.clone();
    cloudsync_base::transfer::dispatch::indexed(move || {
        let e = server.read_index(|db|db.entry(&v.path)).ok()?;
        v.matches(&e).then_some(e)
    }).await.ok().flatten()
}

// The client's last remote modification time may differ after a metadata-only
// change, which does not create a synchronization journal entry. An existing
// content hash from the synchronization index can identify the same version
// without reading the original file.
async fn resolve(server: &Server, version: Version, hash: Option<String>) -> Option<(Version, Entry)> {
    if !version.valid() || hash.as_ref().is_some_and(|h| !valid_hash(h)) { return None; }
    let server = server.clone();
    cloudsync_base::transfer::dispatch::indexed(move || {
        let e = server.read_index(|db|db.entry(&version.path)).ok()?;
        if e.kind != "file" || e.size != version.size ||
            !hash.as_ref().map_or_else(|| version.matches(&e), |h| h == &e.hash) {
            return None;
        }
        Some((Version { modified: e.modified.to_string(), ..version }, e))
    }).await.ok().flatten()
}

pub(crate) async fn search(State(server): State<Server>, Json(q): Json<Search>) -> Response {
    if q.query.trim().is_empty() || q.query.chars().count() > 8000 || !(1..=50).contains(&q.limit)
        || q.extensions.len() > 100 || q.extensions.iter().any(|e| e.len() > 128)
        || q.directory.as_ref().is_some_and(|p| !p.is_empty() && !valid_path(p)) {
        return invalid();
    }
    let Some(indexer) = &server.document_indexer else { return unavailable() };
    let Some(workspace) = server.w.root.to_str() else { return unavailable() };
    let response = indexer.call("search", serde_json::json!({"workspace": workspace, "query": q.query,
        "limit": q.limit, "directory": q.directory, "recursive": q.recursive, "extensions": q.extensions}), MAX_INDEX_RESPONSE).await;
    let Ok(response) = response else { return unavailable() };
    if !response.status.is_success() { return unavailable() }
    let Ok(mut hits) = serde_json::from_slice::<Hits>(&response.bytes) else { return unavailable() };
    let result = cloudsync_base::transfer::dispatch::indexed(move || -> Result<Hits> {
        server.read_index(|db|{
        hits.hits.retain(|h| h.version.valid() && valid_hash(&h.hash)
            && in_scope(&h.version.path, q.directory.as_deref(), q.recursive)
            && (q.extensions.is_empty() || q.extensions.iter().any(|e| e.trim_start_matches('.').eq_ignore_ascii_case(&h.extension)))
            && db.entry(&h.version.path).is_ok_and(|e| h.version.matches(&e) && e.hash == h.hash));
        hits.hits.truncate(q.limit);
        Ok(hits)
        })
    }).await;
    match result { Ok(Ok(hits)) => Json(hits).into_response(), _ => unavailable() }
}

pub(crate) async fn document(State(server): State<Server>, Query(q): Query<Document>) -> Response {
    let v = Version { path: q.path, modified: q.modified, size: q.size };
    if !v.valid() || q.hash.as_ref().is_some_and(|h| !valid_hash(h)) || !(1..=100_000).contains(&q.limit.unwrap_or(50_000))
        || q.offset.unwrap_or(0) > 32 * 1024 * 1024 { return invalid() }
    let Some(indexer) = &server.document_indexer else { return unavailable() };
    let Some(workspace) = server.w.root.to_str() else { return unavailable() };
    let Some((v, before)) = resolve(&server, v, q.hash).await else { return stale() };
    // The index can lag an ordinary external edit or removal. This is only
    // a metadata/identity check, not a replacement for the source hash.
    let initial=local_document_metadata(&server,&v,&before).await;
    match initial{
        LocalPreviewMetadata::Current|LocalPreviewMetadata::CloudPlaceholder=>{},
        LocalPreviewMetadata::Changed=>return stale(),
        LocalPreviewMetadata::Unverified=>return unavailable(),
    }
    let response = indexer.call("document", serde_json::json!({"workspace":workspace,
        "path":v.path,"modified":v.modified,"size":v.size,"offset":q.offset.unwrap_or(0),
        "limit":q.limit.unwrap_or(50_000),"revision":q.revision}), MAX_INDEX_RESPONSE).await;
    let Ok(response) = response else { return unavailable() };
    if response.status == StatusCode::CONFLICT { return stale() }
    if response.status == StatusCode::NOT_FOUND { return document_no_store(missing()) }
    if !response.status.is_success() { return unavailable() }
    let Ok(page) = serde_json::from_slice::<IndexedPage>(&response.bytes) else { return unavailable() };
    if page.hash != before.hash || !entry(&server, &v).await.is_some_and(|e| e.hash == before.hash) {
        return stale();
    }
    match local_document_metadata(&server,&v,&before).await{
        LocalPreviewMetadata::Current=>{},
        LocalPreviewMetadata::CloudPlaceholder if initial==LocalPreviewMetadata::CloudPlaceholder=>{},
        LocalPreviewMetadata::Changed|LocalPreviewMetadata::CloudPlaceholder=>return stale(),
        LocalPreviewMetadata::Unverified=>return unavailable(),
    }
    document_no_store(Json(page.page).into_response())
}

fn document_no_store(mut response:Response)->Response{
    response.headers_mut().insert(header::CACHE_CONTROL,header::HeaderValue::from_static("private, no-store"));
    response
}

// Exact path index preflight for the native shell. The subsequent thumbnail
// request retains its existing independent version/source/physical checks.
// Never examine file data or enumerate the full index here.
#[derive(Deserialize)]
pub(crate) struct ThumbnailVersionQuery { path: String }

pub(crate) async fn thumbnail_version(State(server): State<Server>, Query(q): Query<ThumbnailVersionQuery>) -> Response {
    if !valid_path(&q.path) { return document_no_store(invalid()); }
    let result=cloudsync_base::transfer::dispatch::indexed(move || -> Result<Entry> {
        server.read_index(|db|db.entry(&q.path))
    }).await;
    let response=match result {
        Ok(Ok(e)) if e.kind=="file" && valid_hash(&e.hash) => (
            [(header::CONTENT_TYPE,"application/vnd.cloudsync.thumbnail-version.v1")],
            format!("{}\n{}\n{}\n",e.hash,e.modified,e.size)
        ).into_response(),
        // Distinguish an unavailable indexed version from the older router's
        // empty unmatched-route 404; never induce a snapshot fallback here.
        Ok(Ok(_)) => stale(),
        _ => unavailable(),
    };
    document_no_store(response)
}

pub(crate) async fn thumbnail(State(server): State<Server>, Query(q): Query<Thumbnail>) -> Response {
    crate::wps::media::thumbnail(State(server), Query(q)).await
}

/// Validate a thumbnail request against the local entry without requiring the
/// local DocumentIndexer. Both local and cloud thumbnail sources are gated on
/// this exact path/modified/size/hash identity.
pub(crate) async fn resolve_thumbnail(server: &Server, q: &Thumbnail) -> std::result::Result<(Version, Entry), Response> {
    let v = Version { path: q.path.clone(), modified: q.modified.clone(), size: q.size };
    if !v.valid() || q.hash.as_ref().is_some_and(|h| !valid_hash(h)) { return Err(invalid()); }
    resolve(server, v, q.hash.clone()).await.ok_or_else(stale)
}

/// Whether the local entry still has the content identity captured before an
/// asynchronous cloud request.
pub(crate) async fn version_is_current(server: &Server, v: &Version, before: &Entry) -> bool {
    entry(server, v).await.is_some_and(|e| e.hash == before.hash)
}

/// The WPS media fetch additionally binds the captured physical index
/// identity. Existing ordinary document/local preview semantics stay intact.
pub(crate) async fn version_and_identity_are_current(server:&Server,v:&Version,before:&Entry)->bool{
    entry(server,v).await.as_ref()==Some(before)
}

// Metadata-only defense for ordinary local previews while filesystem
// observation may lag. It does NOT attest the indexer's source hash,
// nor detect in-place same-metadata edits/ABA. Do not hydrate a placeholder
// or change the existing Cloud Filter/cloud-thumbnail path.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum LocalPreviewMetadata { Current, Changed, Unverified, CloudPlaceholder }

fn preview_file_kind(symlink:bool,dir:bool,file:bool,reparse:bool,cloud:bool)->LocalPreviewMetadata{
    use LocalPreviewMetadata::*;
    if symlink||dir{return Changed}
    // checked_path also accepts a verified CF placeholder that does not
    // present as a regular file to Rust's metadata API.
    if cloud{return CloudPlaceholder}
    if reparse{return Unverified}
    if !file{return Changed}
    Current
}
fn preview_residency(kind:LocalPreviewMetadata,available:bool)->LocalPreviewMetadata{
    use LocalPreviewMetadata::*;
    match kind{
        Current|CloudPlaceholder if !available=>Unverified,
        other=>other,
    }
}

fn preview_residency_if_needed(kind:LocalPreviewMetadata,decode:bool,available:impl FnOnce()->bool)->LocalPreviewMetadata{
    if decode{preview_residency(kind,available())}else{kind}
}
fn ordinary_preview_metadata(w:&cloudsync_base::model::Workspace,v:&Version,before:&Entry)->LocalPreviewMetadata{
    local_version_metadata(w,v,before,true)
}
fn local_version_metadata(w:&cloudsync_base::model::Workspace,v:&Version,before:&Entry,decode:bool)->LocalPreviewMetadata{
    use LocalPreviewMetadata::*;
    let Ok(path)=w.path(&v.path) else{return Unverified};
    let m=match std::fs::symlink_metadata(&path){
        Ok(m)=>m,
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Changed,
        Err(_)=>return Unverified,
    };
    if m.file_type().is_symlink()||m.is_dir(){return Changed}
    #[cfg(windows)]
    let reparse={use std::os::windows::fs::MetadataExt;m.file_attributes()&0x400!=0};
    #[cfg(not(windows))]
    let reparse=false;
    let kind=preview_file_kind(false,false,m.is_file(),reparse,cloudsync_engine::cloud::is_placeholder(&path));
    if !matches!(kind,Current|CloudPlaceholder){return kind}
    // Fresh metadata-only residency check immediately before permitting
    // the local indexer route, including a verified CF placeholder. This
    // cannot guarantee no hydration if residency changes after the check.
    // Indexed document retrieval consumes an existing indexed page, not
    // a file decode. Keep the legitimate offline CF index route without
    // requiring local data residency or probing the original data.
    let kind=preview_residency_if_needed(kind,decode,||matches!(cloudsync_engine::cloud::local_thumbnail_available(&path),Ok(true)));
    if kind!=Current{return kind}
    // Unknown ordinary filesystem identity cannot prove a current preview.
    let Ok(modified)=m.modified() else{return Unverified};
    let Ok(modified)=modified.duration_since(std::time::UNIX_EPOCH) else{return Unverified};
    let modified=modified.as_nanos().min(u64::MAX as u128) as u64;
    let key=cloudsync_base::model::file_key(&path,&m);
    if key.is_empty()||before.file_key.is_empty(){return Unverified}
    if before.kind!="file"||m.len()!=before.size||modified!=before.modified||key!=before.file_key{return Changed}
    Current
}

// Local thumbnail-only observation. Unlike an indexed document page, a
// thumbnail may need a fresh content decode: a provider placeholder must be
// demonstrably clean and resident. Retain its exact returned provider Entry
// separately from the local indexed version (whose local revision/ID may differ).
#[derive(Clone,Debug,PartialEq,Eq)]
enum LocalThumbnailObservation{
    Ordinary,
    CleanPlaceholder{identity:Entry,file_key:String},
}
fn clean_placeholder_thumbnail_observation(before:&Entry,identity:Option<Entry>,physical_key:&str,physical_size:u64,resident:bool)->Result<LocalThumbnailObservation,LocalPreviewMetadata>{
    use LocalPreviewMetadata::*;
    if !resident||physical_key.is_empty()||before.file_key.is_empty(){return Err(Unverified)}
    if before.kind!="file"||before.file_key!=physical_key||before.size!=physical_size{return Err(Changed)}
    let Some(identity)=identity else{return Err(Unverified)};
    if identity.kind!="file"||identity.size!=before.size||identity.hash!=before.hash||identity.modified!=before.modified{return Err(Changed)}
    Ok(LocalThumbnailObservation::CleanPlaceholder{identity,file_key:physical_key.to_owned()})
}
fn local_thumbnail_observation(w:&cloudsync_base::model::Workspace,v:&Version,before:&Entry)->Result<LocalThumbnailObservation,LocalPreviewMetadata>{
    use LocalPreviewMetadata::*;
    match ordinary_preview_metadata(w,v,before){
        Current=>return Ok(LocalThumbnailObservation::Ordinary),
        CloudPlaceholder=>{},
        error=>return Err(error),
    }
    // Metadata only: never open a data stream or use a generic file scan for
    // this check. Dirty/unknown provider identities do not qualify for decode.
    let path=w.path(&v.path).map_err(|_|Unverified)?;
    let metadata=std::fs::symlink_metadata(&path).map_err(|e|if e.kind()==std::io::ErrorKind::NotFound{Changed}else{Unverified})?;
    if metadata.file_type().is_symlink()||metadata.is_dir()||!cloudsync_engine::cloud::is_placeholder(&path){return Err(Changed)}
    let key=cloudsync_base::model::file_key(&path,&metadata);
    // An empty comparison name deliberately disables the sync scanner's
    // same-length namespace-only rename exception. Decode only state-clean
    // provider identities; the requested path itself remains checked above.
    let identity=cloudsync_engine::cloud::placeholder_at(&path,"").map_err(|_|Unverified)?;
    let observation=clean_placeholder_thumbnail_observation(before,identity,&key,metadata.len(),cloudsync_engine::cloud::local_thumbnail_available(&path).unwrap_or(false))?;
    // Reobserve identity and physical object around the residency query. This
    // is a bounded observation, not an atomic CF lease or an original data read.
    let fresh=std::fs::symlink_metadata(&path).map_err(|e|if e.kind()==std::io::ErrorKind::NotFound{Changed}else{Unverified})?;
    if fresh.file_type().is_symlink()||fresh.is_dir()||!cloudsync_engine::cloud::is_placeholder(&path){return Err(Changed)}
    let fresh_key=cloudsync_base::model::file_key(&path,&fresh);
    let fresh_identity=cloudsync_engine::cloud::placeholder_at(&path,"").map_err(|_|Unverified)?;
    let fresh_observation=clean_placeholder_thumbnail_observation(before,fresh_identity,&fresh_key,fresh.len(),cloudsync_engine::cloud::local_thumbnail_available(&path).unwrap_or(false))?;
    recheck_thumbnail_observation(&observation,Ok(fresh_observation))?;
    Ok(observation)
}
fn recheck_thumbnail_observation(initial:&LocalThumbnailObservation,current:Result<LocalThumbnailObservation,LocalPreviewMetadata>)->Result<(),LocalPreviewMetadata>{
    if &current?==initial{Ok(())}else{Err(LocalPreviewMetadata::Changed)}
}
async fn thumbnail_blocking<T:Send+'static>(permit:&Arc<tokio::sync::OwnedSemaphorePermit>,work:impl FnOnce()->T+Send+'static)->Result<T,tokio::task::JoinError>{
    let permit=permit.clone();
    cloudsync_base::transfer::dispatch::indexed(move||{let _permit=permit;work()}).await
}
async fn local_preview_metadata(server:&Server,v:&Version,before:&Entry,permit:&Arc<tokio::sync::OwnedSemaphorePermit>)->Result<LocalThumbnailObservation,LocalPreviewMetadata>{
    let w=server.w.clone();let v=v.clone();let before=before.clone();
    thumbnail_blocking(permit,move||local_thumbnail_observation(&w,&v,&before))
        .await.unwrap_or(Err(LocalPreviewMetadata::Unverified))
}
fn thumbnail_observation_error(error:LocalPreviewMetadata)->Response{
    if error==LocalPreviewMetadata::Changed{stale()}else{unavailable()}
}

async fn local_document_metadata(server:&Server,v:&Version,before:&Entry)->LocalPreviewMetadata{
    let w=server.w.clone();let v=v.clone();let before=before.clone();
    cloudsync_base::transfer::dispatch::indexed(move||local_version_metadata(&w,&v,&before,false))
        .await.unwrap_or(LocalPreviewMetadata::Unverified)
}

/// Local DocumentIndexer thumbnail for an already resolved version.
pub(crate) async fn local_thumbnail(server: &Server, v: &Version, before: &Entry, max_edge: u32) -> Response {
    let Some(indexer) = &server.document_indexer else { return unavailable() };
    let Some(workspace) = server.w.root.to_str() else { return unavailable() };
    // Admit the entire local preview job before metadata IO or an indexer
    // request, rather than fetching potentially large images before the
    // decoder budget can refuse them. No waiting queue or unauthenticated cache.
    // A blocking observation/decoder retains its own shared permit if its
    // caller is cancelled; async transport cancellation remains unchanged.
    let workers=PREVIEW_WORKERS.get_or_init(||Arc::new(tokio::sync::Semaphore::new(2))).clone();
    let Ok(permit)=workers.try_acquire_owned() else{return unavailable()};
    let permit=Arc::new(permit);
    // Require the same physical and provider identity for every local thumbnail
    // observation. Do not let an ordinary/CF transition relax the check.
    let initial=match local_preview_metadata(server,v,before,&permit).await{
        Ok(value)=>value,
        Err(error)=>return thumbnail_observation_error(error),
    };
    // The existing sidecar protocol has no authenticated capability for the
    // optional max_edge request field. Preserve the legacy exact request shape
    // for both HTTP and inherited pipes; a strict older DTO may reject extras.
    // The validated returned image is still resized locally to max_edge below.
    // A future positively negotiated capability may add the field, never an
    // error-driven retry or a caller/config assertion.
    let response = indexer.call("thumbnail", serde_json::json!({"workspace":workspace,
        "path":v.path,"modified":v.modified,"size":v.size}), MAX_THUMBNAIL).await;
    let Ok(response) = response else { return unavailable() };
    if response.status == StatusCode::CONFLICT { return stale() }
    if response.status == StatusCode::NOT_FOUND { return missing() }
    if !response.status.is_success() { return unavailable() }
    let mime = match response.mime {
        Some("image/png") => "image/png",
        Some("image/jpeg") => "image/jpeg",
        _ => return unavailable(),
    };
    let bytes = response.bytes;
    if !version_is_current(server, v, before).await { return stale() }
    if let Err(error)=recheck_thumbnail_observation(&initial,local_preview_metadata(server,v,before,&permit).await){
        return thumbnail_observation_error(error);
    }
    // The admission permit spans fetch, normalization and final observation;
    // its blocking clone also survives task cancellation until decode ends.
    let result = thumbnail_blocking(&permit,move||preview_image::normalize_image(mime,&bytes,max_edge)).await;
    let Ok(Ok((mime, bytes))) = result else { return unavailable() };
    if !version_is_current(server, v, before).await { return stale() }
    if let Err(error)=recheck_thumbnail_observation(&initial,local_preview_metadata(server,v,before,&permit).await){
        return thumbnail_observation_error(error);
    }
    ([(header::CONTENT_TYPE, mime), (header::CACHE_CONTROL, "private, no-store"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff")], Body::from(bytes)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn thumbnail_version_loopback_uses_exact_indexed_path_without_snapshot()->Result<()>{
        let dir=tempfile::tempdir()?;
        let root=dir.path().join("files");
        let state=dir.path().join("state");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(root.join("nested"))?;
        std::fs::write(root.join("nested").join("item space.jpg"),b"synthetic indexed bytes")?;
        std::fs::write(root.join("neighbor.jpg"),b"unrelated fixture")?;
        let token="synthetic-thumbnail-version-token";
        // Server::open reads files via cloudsync_transfer_io::file::Reader,
        // which must run on the synchronous owner boundary (matching main.rs).
        let server=Server::open(&root,&state,token.into())?;
        let expected=server.db.lock().unwrap().entry("nested/item space.jpg")?;
        assert_eq!(expected.hash,cloudsync_base::model::digest(b"synthetic indexed bytes"));
        let app=server.router();
        cloudsync_transfer_io::wait_on(cloudsync_transfer_io::runtime()?, async move {
            let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let origin=format!("http://{}",listener.local_addr()?);
            let (stop,stopped)=tokio::sync::oneshot::channel::<()>();
            let task=tokio::spawn(async move{
                axum::serve(listener,app).with_graceful_shutdown(async {let _=stopped.await;}).await
            });
            let result=async {
                let http=reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(5)).build()?;
                let url=format!("{origin}/v1/thumbnail/version");
                let hit=http.get(&url).bearer_auth(token).query(&[("path","nested/item space.jpg")]).send().await?;
                assert_eq!(hit.status(),StatusCode::OK);
                assert_eq!(hit.headers()[header::CONTENT_TYPE],"application/vnd.cloudsync.thumbnail-version.v1");
                assert_eq!(hit.headers()[header::CACHE_CONTROL],"private, no-store");
                assert_eq!(hit.text().await?,format!("{}\n{}\n{}\n",expected.hash,expected.modified,expected.size));
                for path in ["nested/missing.jpg","nested","nested/ITEM SPACE.JPG"] {
                    let miss=http.get(&url).bearer_auth(token).query(&[("path",path)]).send().await?;
                    assert_eq!(miss.status(),StatusCode::CONFLICT);
                }
                let invalid=http.get(&url).bearer_auth(token).query(&[("path","../neighbor.jpg")]).send().await?;
                assert_eq!(invalid.status(),StatusCode::BAD_REQUEST);
                let denied=http.get(&url).query(&[("path","nested/item space.jpg")]).send().await?;
                assert_eq!(denied.status(),StatusCode::UNAUTHORIZED);
                let absent=http.get(format!("{origin}/v1/thumbnail/version-unimplemented")).bearer_auth(token).send().await?;
                assert_eq!(absent.status(),StatusCode::NOT_FOUND);
                assert!(absent.headers().get(header::CONTENT_TYPE).is_none());
                assert!(absent.bytes().await?.is_empty());
                // An index lookup alone does not open original bytes. It remains
                // an indexed version, not a current-file or preview grant.
                std::fs::remove_file(root.join("nested").join("item space.jpg"))?;
                let still_indexed=http.get(&url).bearer_auth(token).query(&[("path","nested/item space.jpg")]).send().await?;
                assert_eq!(still_indexed.status(),StatusCode::OK);
                assert_eq!(still_indexed.text().await?,format!("{}\n{}\n{}\n",expected.hash,expected.modified,expected.size));
                Ok::<(),anyhow::Error>(())
            }.await;
            let _=stop.send(());
            task.await??;
            result
        })
    }
    #[tokio::test]
    async fn thumbnail_blocking_cancellation_retains_admission_until_work_exits(){
        // Private budget: no global static/semaphore or actual sidecar.
        let budget=Arc::new(tokio::sync::Semaphore::new(2));
        let permit=Arc::new(budget.clone().try_acquire_owned().unwrap());
        let second=budget.clone().try_acquire_owned().unwrap();
        let (started_tx,started_rx)=tokio::sync::oneshot::channel();
        let (release_tx,release_rx)=tokio::sync::oneshot::channel();
        let (finished_tx,finished_rx)=tokio::sync::oneshot::channel();
        let caller=tokio::spawn(async move{
            thumbnail_blocking(&permit,move||{
                started_tx.send(()).unwrap();
                let _=cloudsync_transfer_io::wait(release_rx);
                finished_tx.send(()).unwrap();
            }).await
        });
        let deadline=Duration::from_secs(10);
        tokio::time::timeout(deadline,started_rx).await.unwrap().unwrap();
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        assert!(budget.clone().try_acquire_owned().is_err());
        // Other document index operations retain their independent blocking
        // dispatch and need not wait for thumbnail capacity.
        assert_eq!(tokio::time::timeout(deadline,tokio::task::spawn_blocking(||17)).await.unwrap().unwrap(),17);
        release_tx.send(()).unwrap();
        tokio::time::timeout(deadline,finished_rx).await.unwrap().unwrap();
        let recovered=tokio::time::timeout(deadline,budget.clone().acquire_owned()).await.unwrap().unwrap();
        assert!(budget.clone().try_acquire_owned().is_err());
        drop(recovered);drop(second);
        assert_eq!(budget.available_permits(),2);
        println!("LOCAL_THUMBNAIL_CANCELLATION_PASS held=2 aborted_caller=1 unrelated_blocking=1 released=2");
    }
    #[test]
    fn local_preview_file_classification_and_residency_require_safe_local_route(){
        use LocalPreviewMetadata::*;
        assert_eq!(preview_file_kind(false,false,true,false,false),Current);
        assert_eq!(preview_file_kind(false,false,false,true,true),CloudPlaceholder);
        assert_eq!(preview_file_kind(false,false,true,true,true),CloudPlaceholder);
        assert_eq!(preview_file_kind(true,false,true,true,true),Changed);
        assert_eq!(preview_file_kind(false,true,false,true,true),Changed);
        assert_eq!(preview_file_kind(false,false,true,true,false),Unverified);
        assert_eq!(preview_file_kind(false,false,false,false,false),Changed);
        for kind in [Current,CloudPlaceholder]{
            assert_eq!(preview_residency(kind,true),kind);
            assert_eq!(preview_residency(kind,false),Unverified);
        }
        for kind in [Changed,Unverified]{
            assert_eq!(preview_residency(kind,true),kind);
            assert_eq!(preview_residency(kind,false),kind);
        }
    }
    #[test]
    fn resident_placeholder_thumbnail_requires_same_clean_identity_and_observation(){
        use LocalPreviewMetadata::*;
        let before=Entry{kind:"file".into(),hash:"a".repeat(64),size:12,modified:8,revision:4,object_id:"local-index-id".into(),file_key:"owned-physical-id".into()};
        // The provider object/revision is independently retained, not renamed
        // to the local index's potentially different object/revision.
        let provider=Entry{object_id:"provider-object-id".into(),revision:9,file_key:String::new(),..before.clone()};
        let observe=|identity:Option<Entry>,key:&str,size:u64,resident:bool|clean_placeholder_thumbnail_observation(&before,identity,key,size,resident);
        let initial=observe(Some(provider.clone()),"owned-physical-id",12,true).unwrap();
        assert_eq!(recheck_thumbnail_observation(&initial,observe(Some(provider.clone()),"owned-physical-id",12,true)),Ok(()));
        assert_eq!(observe(None,"owned-physical-id",12,true),Err(Unverified)); // dirty/unknown provider
        assert_eq!(observe(Some(provider.clone()),"owned-physical-id",12,false),Err(Unverified)); // not fully resident
        assert_eq!(observe(Some(provider.clone()),"",12,true),Err(Unverified));
        assert_eq!(observe(Some(provider.clone()),"replaced-physical-id",12,true),Err(Changed));
        assert_eq!(observe(Some(provider.clone()),"owned-physical-id",13,true),Err(Changed));
        let mut stale=provider.clone();stale.hash="b".repeat(64);
        assert_eq!(observe(Some(stale),"owned-physical-id",12,true),Err(Changed));
        let mut stale=provider.clone();stale.modified+=1;assert_eq!(observe(Some(stale),"owned-physical-id",12,true),Err(Changed));
        let mut stale=provider.clone();stale.revision+=1;
        assert_eq!(recheck_thumbnail_observation(&initial,observe(Some(stale),"owned-physical-id",12,true)),Err(Changed));
        let mut stale=provider.clone();stale.object_id="other-provider-id".into();
        assert_eq!(recheck_thumbnail_observation(&initial,observe(Some(stale),"owned-physical-id",12,true)),Err(Changed));
        assert_eq!(recheck_thumbnail_observation(&initial,Ok(LocalThumbnailObservation::Ordinary)),Err(Changed));
        assert_eq!(recheck_thumbnail_observation(&LocalThumbnailObservation::Ordinary,Ok(initial.clone())),Err(Changed));
        assert_eq!(recheck_thumbnail_observation(&initial,Err(Unverified)),Err(Unverified));
        assert_eq!(recheck_thumbnail_observation(&initial,Err(Changed)),Err(Changed));
        let mut no_physical=before.clone();no_physical.file_key.clear();
        assert_eq!(clean_placeholder_thumbnail_observation(&no_physical,Some(provider),"owned-physical-id",12,true),Err(Unverified));
    }

    #[cfg(any(windows,unix))]
    #[test]
    fn ordinary_preview_metadata_detects_identity_change_before_observer_update(){
        let t=tempfile::tempdir().unwrap();let root=t.path().join("files");let state=t.path().join("state");
        std::fs::create_dir(&root).unwrap();
        let path=root.join("picture.txt");std::fs::write(&path,b"ordinary preview fixture").unwrap();
        let w=cloudsync_base::model::Workspace::open(&root,&state).unwrap();
        let old=w.inspect("picture.txt",None,true).unwrap();
        assert!(!old.file_key.is_empty());
        let version=Version{path:"picture.txt".into(),modified:old.modified.to_string(),size:old.size};
        assert_eq!(ordinary_preview_metadata(&w,&version,&old),LocalPreviewMetadata::Current);
        let mut unknown=old.clone();unknown.file_key.clear();
        assert_eq!(ordinary_preview_metadata(&w,&version,&unknown),LocalPreviewMetadata::Unverified);
        // Preserve the old ordinary fixture elsewhere. A replacement at the
        // old path can have the same bytes/size but must not share its ID.
        std::fs::rename(&path,root.join("previous.txt")).unwrap();
        assert_eq!(ordinary_preview_metadata(&w,&version,&old),LocalPreviewMetadata::Changed);
        std::fs::write(&path,b"ordinary preview fixture").unwrap();
        let next=w.inspect("picture.txt",None,true).unwrap();
        assert_ne!(next.file_key,old.file_key);
        assert_eq!(ordinary_preview_metadata(&w,&version,&old),LocalPreviewMetadata::Changed);
        let next_version=Version{path:"picture.txt".into(),modified:next.modified.to_string(),size:next.size};
        assert_eq!(ordinary_preview_metadata(&w,&next_version,&next),LocalPreviewMetadata::Current);
        std::fs::write(&path,b"ordinary changed preview size").unwrap();
        assert_eq!(ordinary_preview_metadata(&w,&next_version,&next),LocalPreviewMetadata::Changed);
    }

    #[test]
    fn indexed_document_does_not_require_placeholder_residency_or_cache_missing_page(){
        use LocalPreviewMetadata::*;
        assert_eq!(preview_residency_if_needed(CloudPlaceholder,false,||panic!("indexed document must not probe residency")),CloudPlaceholder);
        assert_eq!(preview_residency_if_needed(CloudPlaceholder,true,||false),Unverified);
        let missing=document_no_store(missing());
        assert_eq!(missing.status(),StatusCode::NOT_FOUND);
        assert_eq!(missing.headers().get(header::CACHE_CONTROL).unwrap(),"private, no-store");
    }
    #[cfg(any(windows,unix))]
    #[test]
    fn indexed_document_metadata_rejects_removed_or_replaced_ordinary_source(){
        let t=tempfile::tempdir().unwrap();let root=t.path().join("files");let state=t.path().join("state");
        std::fs::create_dir(&root).unwrap();
        let path=root.join("document.txt");std::fs::write(&path,b"synthetic indexed source").unwrap();
        let w=cloudsync_base::model::Workspace::open(&root,&state).unwrap();
        let old=w.inspect("document.txt",None,true).unwrap();
        let v=Version{path:"document.txt".into(),modified:old.modified.to_string(),size:old.size};
        assert_eq!(local_version_metadata(&w,&v,&old,false),LocalPreviewMetadata::Current);
        std::fs::rename(&path,root.join("previous.txt")).unwrap();
        assert_eq!(local_version_metadata(&w,&v,&old,false),LocalPreviewMetadata::Changed);
        std::fs::write(&path,b"synthetic indexed source").unwrap();
        let next=w.inspect("document.txt",None,true).unwrap();
        assert_ne!(next.file_key,old.file_key);
        assert_eq!(local_version_metadata(&w,&v,&old,false),LocalPreviewMetadata::Changed);
        let next_v=Version{path:"document.txt".into(),modified:next.modified.to_string(),size:next.size};
        assert_eq!(local_version_metadata(&w,&next_v,&next,false),LocalPreviewMetadata::Current);
    }
    #[test]
    fn pipe_env_selection_fails_closed() {
        use std::ffi::OsStr;
        assert!(matches!(select_pipe_env(None, None, None).unwrap(), PipeEnv::None));
        assert!(matches!(
            select_pipe_env(Some(OsStr::new("2")), Some(OsStr::new("1/abc")), None).unwrap(),
            PipeEnv::Pipe { iocp: true }
        ));
        assert!(matches!(
            select_pipe_env(Some(OsStr::new("1")), None, None).unwrap(),
            PipeEnv::Pipe { iocp: false }
        ));
        assert!(select_pipe_env(Some(OsStr::new("1")), Some(OsStr::new("1/abc")), None).is_err());
        assert!(select_pipe_env(None, Some(OsStr::new("1/abc")), None).is_err());
        assert!(select_pipe_env(Some(OsStr::new("3")), None, None).is_err());
        assert!(select_pipe_env(Some(OsStr::new("2")), Some(OsStr::new("1/abc")), Some(OsStr::new("http://127.0.0.1:9"))).is_err());
    }
    #[test]
    fn version_and_directory_scope() {
        let v = Version { path: "a/report.pdf".into(), modified: "1234567890123456789".into(), size: 12 };
        let e = Entry { kind: "file".into(), modified: 1234567890123456789, size: 12, ..Entry::default() };
        assert!(v.valid() && v.matches(&e));
        assert!(!v.matches(&Entry { modified: e.modified + 1, ..e }));
        assert!(in_scope("a/sub/file.pdf", Some("a"), true));
        assert!(!in_scope("ab/file.pdf", Some("a"), true));
        assert!(!in_scope("a/sub/file.pdf", Some("a"), false));
        assert!(DocumentIndexer::new("http://127.0.0.1:9140", "a".repeat(24)).is_ok());
        assert!(DocumentIndexer::new("http://192.0.2.1:9140", "a".repeat(24)).is_err());
    }
}
