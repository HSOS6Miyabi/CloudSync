//! Isolated loopback / local acceptance tests covering the unchecked non-WPS
//! decision-review TODOs in `docs/SYNC-ONE-CLICK-RECOVERY-ZH.md`:
//! 1. CloudSync Server (`client.rs`): missing-item & conflict review via
//!    `sync_decision`, non-empty directory protection, disconnect/reconnect.
//! 2. Direct (`direct_bidirectional.rs` / `direct_missing_review.rs`):
//!    - Local bidirectional: conflict resolution (`KeepLatest` including
//!      same-second tie -> keep both) & non-empty directory protection.
//!    - WebDAV bidirectional: hides unsupported overwrite (`can_local=false`)
//!      and delete (`blocked="protected"`) choices; `KeepLocal` never
//!      overwrites remote; `KeepBoth` preserves both versions.
//!    - S3 bidirectional: conditional write (`If-Match`) with strong ETag,
//!      option hiding with weak ETag, and 429/503 transient failure backoff.
//!    - Direct one-way mirror (`direct_missing_review.rs`): exact content hash
//!      match required on restore, never discovers/downloads unrelated target
//!      files, and protects non-Local missing items (`blocked="protected"`).
//! 3. Dual Local (`ordinary_local_pair.rs`): batch same-name conflicts with
//!    left/right/tie `KeepLatest`, non-empty directory protection, and
//!    read-only destination handling.
//! 4. Restic / Snapshot restricted mode: never offers delete/overwrite
//!    decision choices (`conflict-held-v1` / `repair-held-v1` absent).
//!
//! No real cloud accounts, external networks, or personal paths are used.

#![cfg(windows)]

use cloudsync::remote_store::OpenStore;
use anyhow::{ensure, Context, Result};
use axum::{
    body::Body,
    extract::Request,
    http::{header, Method, Response, StatusCode},
    Router,
};
use cloudsync::client::Client;
use cloudsync::direct::{BidirectionalOptions, Direct};
use cloudsync::remote_store::Config;
use cloudsync::restic;
use cloudsync::server::Server;
use cloudsync::sync_protocol::{self, EventKind};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::AsyncReadExt;
use tokio::net::windows::named_pipe::ServerOptions;
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::System::Memory::{
    MapViewOfFile, OpenFileMappingW, UnmapViewOfFile, FILE_MAP_WRITE,
};
use windows_sys::Win32::System::Threading::{OpenEventW, SetEvent, EVENT_MODIFY_STATE};

const SERVER_TOKEN: &str = "non-wps-decision-acceptance-token";

// ---------------------------------------------------------------------------
// Real Windows CSAE v1 Named Event Pipe + Kernel Decision Signal Harness
// ---------------------------------------------------------------------------

struct PipeWatcher {
    child: Child,
    state: PathBuf,
    events: Receiver<(EventKind, Value)>,
    seen: Vec<(EventKind, Value)>,
    reader: Option<JoinHandle<()>>,
    release: Option<tokio::sync::oneshot::Sender<()>>,
}

impl PipeWatcher {
    fn launch(mut cmd: Command, state: &Path) -> Result<Self> {
        let pipe = format!(r"\\.\pipe\cloudsync-events-nonwps-{}", uuid::Uuid::new_v4());
        let pipe_srv = pipe.clone();
        let (ready_tx, ready_rx) = mpsc::sync_channel::<()>(1);
        let (evt_tx, evt_rx) = mpsc::channel::<(EventKind, Value)>();
        let (rel_tx, rel_rx) = tokio::sync::oneshot::channel::<()>();

        let reader = thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let mut server = ServerOptions::new()
                    .first_pipe_instance(true)
                    .reject_remote_clients(true)
                    .create(&pipe_srv)
                    .unwrap();
                ready_tx.send(()).unwrap();
                let mut stop_fut = Box::pin(rel_rx);
                tokio::select! {
                    _ = &mut stop_fut => return,
                    res = server.connect() => {
                        if res.is_err() {
                            return;
                        }
                    }
                }
                loop {
                    let mut hdr = [0u8; sync_protocol::EVENT_HEADER_LEN];
                    tokio::select! {
                        _ = &mut stop_fut => break,
                        res = server.read_exact(&mut hdr) => {
                            if res.is_err() {
                                break;
                            }
                        }
                    }
                    let Ok(parsed) = sync_protocol::decode_header(&hdr) else {
                        break;
                    };
                    let mut body = vec![0u8; parsed.length];
                    if server.read_exact(&mut body).await.is_err() {
                        break;
                    }
                    if let Ok(val) = serde_json::from_slice::<Value>(&body) {
                        if evt_tx.send((parsed.kind, val)).is_err() {
                            break;
                        }
                    }
                }
            });
        });

        ready_rx
            .recv_timeout(Duration::from_secs(10))
            .context("pipe server failed to start")?;

        cmd.env("CLOUDSYNC_EVENT_PIPE", &pipe)
            .env("CLOUDSYNC_USN_ACCESS", "off")
            .env("CLOUDSYNC_CFAPI_TEST", "0")
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());

        let child = cmd.spawn().context("spawn cloudsync child")?;
        Ok(Self {
            child,
            state: state.to_owned(),
            events: evt_rx,
            seen: Vec::new(),
            reader: Some(reader),
            release: Some(rel_tx),
        })
    }

    fn wait_event<F>(&mut self, label: &str, timeout: Duration, mut pred: F) -> Result<Value>
    where
        F: FnMut(EventKind, &Value) -> bool,
    {
        let deadline = Instant::now() + timeout;
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            ensure!(
                !rem.is_zero(),
                "timed out waiting for {label}; saw {} frames (tail: {:?})",
                self.seen.len(),
                &self.seen[self.seen.len().saturating_sub(12)..]
            );
            match self.events.recv_timeout(rem) {
                Ok((kind, val)) => {
                    let matched = pred(kind, &val);
                    self.seen.push((kind, val.clone()));
                    if matched {
                        return Ok(val);
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    anyhow::bail!(
                        "timed out waiting for {label}; saw {} frames (tail: {:?})",
                        self.seen.len(),
                        &self.seen[self.seen.len().saturating_sub(12)..]
                    );
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    anyhow::bail!(
                        "event pipe disconnected waiting for {label}; saw {} frames (tail: {:?})",
                        self.seen.len(),
                        &self.seen[self.seen.len().saturating_sub(12)..]
                    );
                }
            }
        }
    }

    fn wait_sync_ok(&mut self, timeout: Duration) -> Result<()> {
        self.wait_event("SYNC OK", timeout, |kind, val| {
            kind == EventKind::SyncLifecycle && val["event"] == "sync_ok"
        })?;
        Ok(())
    }

    fn wait_sync_error(&mut self, timeout: Duration) -> Result<Value> {
        self.wait_event("SYNC ERROR", timeout, |kind, _| kind == EventKind::SyncError)
    }

    fn wait_provider_notice(&mut self, code: &str, timeout: Duration) -> Result<Value> {
        self.wait_event(code, timeout, |kind, val| {
            kind == EventKind::ProviderNotice && val["code"] == code
        })
    }

    fn stop_clean(&mut self) -> bool {
        if let Ok(Some(status)) = self.child.try_wait() {
            return status.success();
        }
        let _ = fs::write(self.state.join("stop.request"), b"1\n");
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Ok(Some(status)) = self.child.try_wait() {
                return status.success();
            }
            thread::sleep(Duration::from_millis(25));
        }
        false
    }
}

impl Drop for PipeWatcher {
    fn drop(&mut self) {
        if !self.stop_clean() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        if let Some(rel) = self.release.take() {
            let _ = rel.send(());
        }
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

fn notice_data(frame: &Value) -> &Value {
    &frame["payload"]
}

fn signal_event(action: &str, id: &str) -> Result<()> {
    ensure!(
        matches!(
            action,
            "Restore" | "Verify" | "Apply" | "KeepBoth" | "KeepLatest" | "KeepRemote" | "KeepLocal"
        ),
        "unexpected action {action}"
    );
    ensure!(
        id.len() == 32
            && id
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "invalid signal id: {id:?}"
    );
    let name: Vec<u16> = format!(r"Local\CloudSync-{action}-{id}")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    unsafe {
        let h = OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr());
        ensure!(!h.is_null(), "OpenEventW failed for {action}-{id}");
        let ok = SetEvent(h);
        CloseHandle(h);
        ensure!(ok != 0, "SetEvent failed for {action}-{id}");
    }
    Ok(())
}

fn apply_selection(offer_data: &Value, mask: &[u8]) -> Result<()> {
    let id = offer_data["apply"]
        .as_str()
        .context("repair-held-v1 missing apply id")?;
    ensure!(
        id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit()),
        "invalid apply id: {id:?}"
    );
    ensure!(
        offer_data["count"].as_u64() == Some(mask.len() as u64),
        "mask length mismatch"
    );
    let name: Vec<u16> = format!(r"Local\CloudSync-Selection-{id}")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    unsafe {
        let map = OpenFileMappingW(FILE_MAP_WRITE, 0, name.as_ptr());
        ensure!(!map.is_null(), "OpenFileMappingW failed for {id}");
        let view = MapViewOfFile(map, FILE_MAP_WRITE, 0, 0, mask.len());
        if view.Value.is_null() {
            CloseHandle(map);
            anyhow::bail!("MapViewOfFile failed for {id}");
        }
        std::ptr::copy_nonoverlapping(mask.as_ptr(), view.Value.cast::<u8>(), mask.len());
        let ok = UnmapViewOfFile(view);
        CloseHandle(map);
        ensure!(ok != 0, "UnmapViewOfFile failed");
    }
    signal_event("Apply", id)
}

fn find_item<'a>(data: &'a Value, path: &str) -> Option<&'a Value> {
    data["items"]
        .as_array()?
        .iter()
        .find(|item| item["path"].as_str() == Some(path))
}

fn item_index(data: &Value, path: &str) -> Option<usize> {
    data["items"]
        .as_array()?
        .iter()
        .position(|item| item["path"].as_str() == Some(path))
}

fn find_conflict_copy(dir: &Path, stem: &str, ext: &str) -> Option<PathBuf> {
    let prefix = format!("{stem} (conflict ");
    let suffix = format!("){ext}");
    fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(&prefix) && n.ends_with(&suffix))
        })
}

fn set_mtime(path: &Path, secs: u64) -> Result<()> {
    let t = SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
    fs::OpenOptions::new().write(true).open(path)?.set_modified(t)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Loopback CloudSync Server Helper
// ---------------------------------------------------------------------------

struct LoopbackServer {
    url: String,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    worker: Option<JoinHandle<()>>,
}

impl LoopbackServer {
    fn start(root: &Path, state: &Path) -> Result<Self> {
        let server = Server::open(root, state, SERVER_TOKEN.into())?;
        let app = server.router();
        let (tx, rx) = mpsc::channel();
        let (stop, done) = tokio::sync::oneshot::channel();
        let worker = thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                tx.send(format!("http://{}", listener.local_addr().unwrap()))
                    .unwrap();
                axum::serve(cloudsync::listener::low_latency(listener), app)
                    .with_graceful_shutdown(async {
                        let _ = done.await;
                    })
                    .await
                    .unwrap();
            });
        });
        let url = rx.recv_timeout(Duration::from_secs(10))?;
        Ok(Self {
            url,
            stop: Some(stop),
            worker: Some(worker),
        })
    }
}

impl Drop for LoopbackServer {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}

// ---------------------------------------------------------------------------
// Controlled Loopback S3 Server Helper
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct S3Obj {
    bytes: Vec<u8>,
    etag: String,
    last_modified_http: String,
    last_modified_iso: String,
}

#[derive(Default)]
struct ControlledS3State {
    objects: BTreeMap<String, S3Obj>,
    weak_etags: bool,
    fail_status: Option<u16>,
    fail_remaining: usize,
    if_match_puts: usize,
    last_status_errors: usize,
}

fn md5_etag(bytes: &[u8]) -> String {
    use protocol_digest::{Digest, Md5};
    let mut h = Md5::new();
    h.update(bytes);
    format!("\"{}\"", ::hex::encode(h.finalize()))
}

fn xml_esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn parse_query(q: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for pair in q.split('&').filter(|s| !s.is_empty()) {
        if let Some((k, v)) = pair.split_once('=') {
            out.insert(
                percent_encoding::percent_decode_str(k)
                    .decode_utf8_lossy()
                    .into_owned(),
                percent_encoding::percent_decode_str(v)
                    .decode_utf8_lossy()
                    .into_owned(),
            );
        } else {
            out.insert(pair.to_owned(), String::new());
        }
    }
    out
}

struct ControlledS3 {
    endpoint: String,
    state: Arc<Mutex<ControlledS3State>>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    worker: Option<JoinHandle<()>>,
}

impl ControlledS3 {
    fn start(bucket: &str) -> Result<Self> {
        cloudsync::remote_store::initialize_tls();
        let state = Arc::new(Mutex::new(ControlledS3State::default()));
        let b_name = bucket.to_owned();
        let b_root = format!("/{bucket}");
        let b_prefix = format!("/{bucket}/");
        let st_clone = state.clone();
        let (tx, rx) = mpsc::channel();
        let (stop, done) = tokio::sync::oneshot::channel();
        let worker = thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                tx.send(format!("http://{}", listener.local_addr().unwrap()))
                    .unwrap();
                let app = Router::new().fallback(move |req: Request| {
                    let st = st_clone.clone();
                    let b_name = b_name.clone();
                    let b_root = b_root.clone();
                    let b_prefix = b_prefix.clone();
                    async move {
                        let method = req.method().clone();
                        let decoded_path = percent_encoding::percent_decode_str(req.uri().path())
                            .decode_utf8_lossy()
                            .into_owned();
                        let qmap = parse_query(req.uri().query().unwrap_or(""));
                        let if_match = req
                            .headers()
                            .get(header::IF_MATCH)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        let if_none_match = req
                            .headers()
                            .get(header::IF_NONE_MATCH)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        let body = axum::body::to_bytes(req.into_body(), 16 * 1024 * 1024)
                            .await
                            .unwrap_or_default();

                        let mut g = st.lock().unwrap();
                        if g.fail_remaining > 0 && decoded_path.contains("/files/") {
                            if let Some(code) = g.fail_status {
                                g.fail_remaining -= 1;
                                g.last_status_errors += 1;
                                let status = StatusCode::from_u16(code)
                                    .unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
                                let err_xml = if code == 429 {
                                    "<Error><Code>SlowDown</Code><Message>Rate limited</Message></Error>"
                                } else {
                                    "<Error><Code>ServiceUnavailable</Code><Message>Transient error</Message></Error>"
                                };
                                return Response::builder()
                                    .status(status)
                                    .header(header::CONTENT_TYPE, "application/xml")
                                    .header("Retry-After", "1")
                                    .body(Body::from(err_xml))
                                    .unwrap();
                            }
                        }

                        if method == Method::GET
                            && (decoded_path == b_root || decoded_path == format!("{b_root}/"))
                        {
                            let prefix = qmap.get("prefix").cloned().unwrap_or_default();
                            let delimiter = qmap.get("delimiter").cloned().unwrap_or_default();
                            let mut contents = String::new();
                            let mut common_prefixes = std::collections::BTreeSet::new();
                            for (k, obj) in &g.objects {
                                if !k.starts_with(&prefix) {
                                    continue;
                                }
                                let rest = &k[prefix.len()..];
                                if !delimiter.is_empty() {
                                    if let Some(idx) = rest.find(&delimiter) {
                                        common_prefixes
                                            .insert(format!("{prefix}{}", &rest[..=idx]));
                                        continue;
                                    }
                                }
                                let etag = if g.weak_etags {
                                    format!("W/{}", obj.etag)
                                } else {
                                    obj.etag.clone()
                                };
                                contents.push_str(&format!(
                                    "<Contents><Key>{}</Key><LastModified>{}</LastModified><ETag>{}</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass></Contents>",
                                    xml_esc(k),
                                    obj.last_modified_iso,
                                    xml_esc(&etag),
                                    obj.bytes.len()
                                ));
                            }
                            let mut prefixes_xml = String::new();
                            for cp in common_prefixes {
                                prefixes_xml.push_str(&format!(
                                    "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
                                    xml_esc(&cp)
                                ));
                            }
                            let xml = format!(
                                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>{}</Name><Prefix>{}</Prefix><Delimiter>{}</Delimiter><IsTruncated>false</IsTruncated>{contents}{prefixes_xml}</ListBucketResult>",
                                xml_esc(&b_name),
                                xml_esc(&prefix),
                                xml_esc(&delimiter)
                            );
                            return Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "application/xml")
                                .body(Body::from(xml))
                                .unwrap();
                        }

                        let Some(key) = decoded_path.strip_prefix(&b_prefix).map(str::to_owned)
                        else {
                            return Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Body::empty())
                                .unwrap();
                        };

                        match method {
                            Method::HEAD => {
                                let Some(obj) = g.objects.get(&key) else {
                                    return Response::builder()
                                        .status(StatusCode::NOT_FOUND)
                                        .body(Body::empty())
                                        .unwrap();
                                };
                                let etag = if g.weak_etags {
                                    format!("W/{}", obj.etag)
                                } else {
                                    obj.etag.clone()
                                };
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_LENGTH, obj.bytes.len().to_string())
                                    .header(header::ETAG, etag)
                                    .header(header::LAST_MODIFIED, &obj.last_modified_http)
                                    .body(Body::empty())
                                    .unwrap()
                            }
                            Method::GET => {
                                let Some(obj) = g.objects.get(&key) else {
                                    return Response::builder()
                                        .status(StatusCode::NOT_FOUND)
                                        .body(Body::empty())
                                        .unwrap();
                                };
                                let etag = if g.weak_etags {
                                    format!("W/{}", obj.etag)
                                } else {
                                    obj.etag.clone()
                                };
                                if let Some(want) = if_match.as_deref() {
                                    if want != "*" && want != etag && want != obj.etag {
                                        return Response::builder()
                                            .status(StatusCode::PRECONDITION_FAILED)
                                            .body(Body::empty())
                                            .unwrap();
                                    }
                                }
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_LENGTH, obj.bytes.len().to_string())
                                    .header(header::ETAG, etag)
                                    .header(header::LAST_MODIFIED, &obj.last_modified_http)
                                    .body(Body::from(obj.bytes.clone()))
                                    .unwrap()
                            }
                            Method::PUT => {
                                if let Some(want) = if_match.as_deref() {
                                    g.if_match_puts += 1;
                                    match g.objects.get(&key) {
                                        Some(cur) if want == "*" || cur.etag == want => {}
                                        _ => {
                                            return Response::builder()
                                                .status(StatusCode::PRECONDITION_FAILED)
                                                .body(Body::empty())
                                                .unwrap();
                                        }
                                    }
                                }
                                if if_none_match.as_deref() == Some("*")
                                    && g.objects.contains_key(&key)
                                {
                                    return Response::builder()
                                        .status(StatusCode::PRECONDITION_FAILED)
                                        .body(Body::empty())
                                        .unwrap();
                                }
                                let etag = md5_etag(&body);
                                g.objects.insert(
                                    key,
                                    S3Obj {
                                        bytes: body.to_vec(),
                                        etag: etag.clone(),
                                        last_modified_http: "Thu, 31 Dec 2026 10:00:00 GMT".into(),
                                        last_modified_iso: "2026-12-31T10:00:00.000Z".into(),
                                    },
                                );
                                let resp_etag = if g.weak_etags {
                                    format!("W/{etag}")
                                } else {
                                    etag
                                };
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::ETAG, resp_etag)
                                    .body(Body::empty())
                                    .unwrap()
                            }
                            Method::DELETE => {
                                if let Some(want) = if_match.as_deref() {
                                    match g.objects.get(&key) {
                                        Some(cur) if want == "*" || cur.etag == want => {}
                                        _ => {
                                            return Response::builder()
                                                .status(StatusCode::PRECONDITION_FAILED)
                                                .body(Body::empty())
                                                .unwrap();
                                        }
                                    }
                                }
                                g.objects.remove(&key);
                                Response::builder()
                                    .status(StatusCode::NO_CONTENT)
                                    .body(Body::empty())
                                    .unwrap()
                            }
                            _ => Response::builder()
                                .status(StatusCode::METHOD_NOT_ALLOWED)
                                .body(Body::empty())
                                .unwrap(),
                        }
                    }
                });
                axum::serve(cloudsync::listener::low_latency(listener), app)
                    .with_graceful_shutdown(async {
                        let _ = done.await;
                    })
                    .await
                    .unwrap();
            });
        });
        let endpoint = rx.recv_timeout(Duration::from_secs(10))?;
        Ok(Self {
            endpoint,
            state,
            stop: Some(stop),
            worker: Some(worker),
        })
    }

    fn config(&self, bucket: &str, root: &str) -> Config {
        std::env::set_var("NONWPS_S3_SYNTHETIC_AK", "nonwps-synthetic-access");
        std::env::set_var("NONWPS_S3_SYNTHETIC_SK", "nonwps-synthetic-secret");
        Config {
            processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "s3".into(),
            options: BTreeMap::from([
                ("endpoint".into(), self.endpoint.clone()),
                ("bucket".into(), bucket.into()),
                ("root".into(), root.into()),
                ("region".into(), "us-east-1".into()),
                ("enable_virtual_host_style".into(), "false".into()),
                ("disable_config_load".into(), "true".into()),
                ("disable_ec2_metadata".into(), "true".into()),
            ]),
            credentials: BTreeMap::from([
                ("access_key_id".into(), "NONWPS_S3_SYNTHETIC_AK".into()),
                ("secret_access_key".into(), "NONWPS_S3_SYNTHETIC_SK".into()),
            ]),
        }
    }
}

impl Drop for ControlledS3 {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}

// ---------------------------------------------------------------------------
// 1. CloudSync Server: missing review, conflict review, non-empty dir, reconnect
// ---------------------------------------------------------------------------

#[test]
fn server_conflict_missing_review_nonempty_dir_and_reconnect() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let srv_root = tmp.path().join("srv-root");
    let srv_state = tmp.path().join("srv-state");
    let root_a = tmp.path().join("root-a");
    let state_a = tmp.path().join("state-a");
    let root_b = tmp.path().join("root-b");
    let state_b = tmp.path().join("state-b");
    for d in [&srv_root, &root_a, &root_b] {
        fs::create_dir_all(d)?;
    }

    let srv = LoopbackServer::start(&srv_root, &srv_state)?;

    // Seed workspace via Peer A
    fs::create_dir_all(root_a.join("folder"))?;
    fs::write(root_a.join("doc.txt"), b"v0-shared")?;
    fs::write(root_a.join("solo.txt"), b"solo-v0")?;
    fs::write(root_a.join("folder/inside.txt"), b"inside-v0")?;

    let client_cmd = |root: &Path, state: &Path, url: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cloudsync"));
        cmd.env("CLOUDSYNC_TOKEN", SERVER_TOKEN)
            .args(["client", "--root"])
            .arg(root)
            .arg("--state")
            .arg(state)
            .args(["--server", url, "--notify", "poll", "--interval", "1"]);
        cmd
    };

    let mut peer_a = PipeWatcher::launch(client_cmd(&root_a, &state_a, &srv.url), &state_a)?;
    peer_a.wait_sync_ok(Duration::from_secs(20))?;
    assert!(peer_a.stop_clean());
    drop(peer_a);

    // Peer B syncs then edits doc.txt on server side
    {
        let mut peer_b = Client::open(&root_b, &state_b, srv.url.clone(), SERVER_TOKEN.into(), false)?;
        peer_b.sync_once(true)?;
        fs::write(root_b.join("doc.txt"), b"server-edit-v1")?;
        peer_b.sync_once(true)?;
    }

    // While Peer A is disconnected: create conflict on doc.txt and delete solo.txt + non-empty folder/
    fs::write(root_a.join("doc.txt"), b"local-edit-v1")?;
    fs::remove_file(root_a.join("solo.txt"))?;
    fs::remove_dir_all(root_a.join("folder"))?;

    // Reconnect Peer A with desktop event pipe
    let mut peer_a = PipeWatcher::launch(client_cmd(&root_a, &state_a, &srv.url), &state_a)?;

    let conflict_frame = peer_a.wait_provider_notice("conflict-held-v1", Duration::from_secs(20))?;
    let cdata = notice_data(&conflict_frame);
    assert_eq!(cdata["count"].as_u64(), Some(1));
    let doc_item = find_item(cdata, "doc.txt").expect("doc.txt conflict missing");
    assert_eq!(doc_item["can_local"].as_bool(), Some(true));

    let repair_frame = peer_a.wait_provider_notice("repair-held-v1", Duration::from_secs(20))?;
    let rdata = notice_data(&repair_frame);
    let folder_item = find_item(rdata, "folder").expect("folder missing review not emitted");
    assert_eq!(folder_item["file"].as_bool(), Some(false));
    assert_eq!(folder_item["children"].as_u64(), Some(1));
    assert_eq!(folder_item["blocked"].as_str(), Some("nonempty"));
    let solo_item = find_item(rdata, "solo.txt").expect("solo.txt missing review not emitted");
    assert_eq!(solo_item["file"].as_bool(), Some(true));
    assert_eq!(solo_item["blocked"].as_str(), Some(""));

    // Both versions untouched before decision
    assert_eq!(fs::read(root_a.join("doc.txt"))?, b"local-edit-v1");
    assert!(!root_a.join("solo.txt").exists());
    assert!(!root_a.join("folder").exists());

    // Attempting to delete protected non-empty folder (choice=2) must NOT succeed.
    let count = rdata["count"].as_u64().unwrap() as usize;
    let mut mask = vec![0u8; count];
    mask[item_index(rdata, "folder").unwrap()] = 2;
    apply_selection(rdata, &mask)?;
    thread::sleep(Duration::from_millis(1200));
    assert!(
        srv_root.join("folder/inside.txt").is_file(),
        "protected non-empty directory must never be deleted"
    );

    // Wait for next repair-held-v1 offer (fresh apply id), then restore all missing items (mask = all 1s).
    let old_apply = rdata["apply"].as_str().unwrap_or_default().to_owned();
    let repair_frame2 = peer_a.wait_event("fresh repair-held-v1", Duration::from_secs(20), |k, v| {
        k == EventKind::ProviderNotice
            && v["code"] == "repair-held-v1"
            && v["payload"]["apply"].as_str() != Some(old_apply.as_str())
    })?;
    let rdata2 = notice_data(&repair_frame2);
    let restore_mask = vec![1u8; rdata2["count"].as_u64().unwrap() as usize];
    apply_selection(rdata2, &restore_mask)?;

    let deadline = Instant::now() + Duration::from_secs(15);
    while (!root_a.join("solo.txt").is_file() || !root_a.join("folder/inside.txt").is_file())
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(fs::read(root_a.join("solo.txt"))?, b"solo-v0");
    assert_eq!(fs::read(root_a.join("folder/inside.txt"))?, b"inside-v0");

    // Resolve doc.txt conflict with KeepLocal
    let conflict_frame2 = peer_a.wait_provider_notice("conflict-held-v1", Duration::from_secs(20))?;
    let local_sig = notice_data(&conflict_frame2)["local"]
        .as_str()
        .context("missing local signal id")?;
    signal_event("KeepLocal", local_sig)?;

    let deadline = Instant::now() + Duration::from_secs(15);
    while fs::read(srv_root.join("doc.txt")).ok().as_deref() != Some(&b"local-edit-v1"[..])
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(fs::read(srv_root.join("doc.txt"))?, b"local-edit-v1");
    assert!(peer_a.stop_clean());
    drop(peer_a);

    // Reconnect after clean resolution: zero new conflicts/repairs
    let mut peer_a = PipeWatcher::launch(client_cmd(&root_a, &state_a, &srv.url), &state_a)?;
    peer_a.wait_sync_ok(Duration::from_secs(20))?;
    assert!(
        peer_a
            .seen
            .iter()
            .all(|(k, v)| *k != EventKind::ProviderNotice
                || (v["code"] != "conflict-held-v1" && v["code"] != "repair-held-v1")),
        "unexpected pending review after reconnect"
    );
    assert!(peer_a.stop_clean());
    Ok(())
}

// ---------------------------------------------------------------------------
// 2a. Direct Bidirectional Local: KeepLatest (per-file + tie) & non-empty dir
// ---------------------------------------------------------------------------

#[test]
fn direct_bidirectional_local_conflict_latest_and_nonempty_dir_protection() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("root");
    let state = tmp.path().join("state");
    let peer = tmp.path().join("peer");
    for d in [&root, &state, &peer] {
        fs::create_dir_all(d)?;
    }
    let storage = tmp.path().join("local.json");
    let cfg = Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "local".into(),
        options: BTreeMap::from([("root".into(), peer.to_string_lossy().into_owned())]),
        credentials: BTreeMap::new(),
    };
    fs::write(&storage, serde_json::to_vec(&cfg)?)?;

    // Seed baseline
    fs::create_dir_all(root.join("dir"))?;
    fs::write(root.join("keep_local.txt"), b"kl-v0")?;
    fs::write(root.join("keep_remote.txt"), b"kr-v0")?;
    fs::write(root.join("tie.txt"), b"tie-v0")?;
    fs::write(root.join("dir/child.txt"), b"child-v0")?;

    let mut cmd_init = Command::new(env!("CARGO_BIN_EXE_cloudsync"));
    cmd_init
        .args(["direct", "--root"])
        .arg(&root)
        .arg("--state")
        .arg(&state)
        .arg("--storage")
        .arg(&storage)
        .args([
            "--initialize",
            "--sync-bidirectional",
            "--delete-local",
            "--delete-remote",
            "--once",
        ]);
    let out = cmd_init.output()?;
    ensure!(
        out.status.success(),
        "direct init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Create 3 conflicts with explicit whole-second mtimes + delete non-empty dir locally
    let base_secs = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_secs()
        .saturating_sub(60);

    fs::write(root.join("keep_local.txt"), b"kl-local-newer")?;
    fs::write(peer.join("files/keep_local.txt"), b"kl-remote-older")?;
    set_mtime(&root.join("keep_local.txt"), base_secs + 30)?;
    set_mtime(&peer.join("files/keep_local.txt"), base_secs + 10)?;

    fs::write(root.join("keep_remote.txt"), b"kr-local-older")?;
    fs::write(peer.join("files/keep_remote.txt"), b"kr-remote-newer")?;
    set_mtime(&root.join("keep_remote.txt"), base_secs + 10)?;
    set_mtime(&peer.join("files/keep_remote.txt"), base_secs + 30)?;

    fs::write(root.join("tie.txt"), b"tie-local")?;
    fs::write(peer.join("files/tie.txt"), b"tie-remote")?;
    set_mtime(&root.join("tie.txt"), base_secs + 20)?;
    set_mtime(&peer.join("files/tie.txt"), base_secs + 20)?;

    fs::remove_dir_all(root.join("dir"))?;

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cloudsync"));
    cmd.args(["direct", "--root"])
        .arg(&root)
        .arg("--state")
        .arg(&state)
        .arg("--storage")
        .arg(&storage)
        .args([
            "--sync-bidirectional",
            "--delete-local",
            "--delete-remote",
            "--interval",
            "1",
        ]);
    let mut watcher = PipeWatcher::launch(cmd, &state)?;

    let conflict_frame = watcher.wait_provider_notice("conflict-held-v1", Duration::from_secs(20))?;
    let cdata = notice_data(&conflict_frame);
    assert_eq!(cdata["count"].as_u64(), Some(3));
    for name in ["keep_local.txt", "keep_remote.txt", "tie.txt"] {
        assert_eq!(
            find_item(cdata, name).unwrap()["can_local"].as_bool(),
            Some(true)
        );
    }

    let repair_frame = watcher.wait_provider_notice("repair-held-v1", Duration::from_secs(20))?;
    let rdata = notice_data(&repair_frame);
    let dir_item = find_item(rdata, "dir").expect("dir missing review not emitted");
    assert_eq!(dir_item["blocked"].as_str(), Some("nonempty"));
    assert_eq!(dir_item["children"].as_u64(), Some(1));

    // Restore dir first
    apply_selection(rdata, &[1])?;
    let deadline = Instant::now() + Duration::from_secs(15);
    while !root.join("dir/child.txt").is_file() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(fs::read(root.join("dir/child.txt"))?, b"child-v0");

    // Signal KeepLatest
    let conflict_frame2 = watcher.wait_provider_notice("conflict-held-v1", Duration::from_secs(20))?;
    let latest_sig = notice_data(&conflict_frame2)["latest"]
        .as_str()
        .context("missing latest signal id")?;
    signal_event("KeepLatest", latest_sig)?;

    let deadline = Instant::now() + Duration::from_secs(15);
    while (fs::read(peer.join("files/keep_local.txt")).ok().as_deref()
        != Some(&b"kl-local-newer"[..])
        || fs::read(root.join("keep_remote.txt")).ok().as_deref()
            != Some(&b"kr-remote-newer"[..])
        || fs::read(root.join("tie.txt")).ok().as_deref() != Some(&b"tie-remote"[..]))
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(fs::read(peer.join("files/keep_local.txt"))?, b"kl-local-newer");
    assert_eq!(fs::read(root.join("keep_remote.txt"))?, b"kr-remote-newer");
    assert_eq!(fs::read(root.join("tie.txt"))?, b"tie-remote");
    let tie_copy = find_conflict_copy(&root, "tie", ".txt")
        .expect("same-second tie must preserve local version as conflict sibling");
    assert_eq!(fs::read(tie_copy)?, b"tie-local");
    assert!(watcher.stop_clean());
    Ok(())
}

// ---------------------------------------------------------------------------
// 2b. Direct Bidirectional WebDAV: hides unsupported overwrite/delete options
// ---------------------------------------------------------------------------

#[test]
fn direct_bidirectional_webdav_hides_overwrite_and_delete_options() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let srv_root = tmp.path().join("dav-root");
    let srv_state = tmp.path().join("dav-state");
    fs::create_dir_all(&srv_root)?;
    let srv = LoopbackServer::start(&srv_root, &srv_state)?;

    let base_store = Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "webdav".into(),
        options: BTreeMap::from([
            ("endpoint".into(), format!("{}/dav", srv.url)),
            ("username".into(), "cloudsync".into()),
            ("password".into(), SERVER_TOKEN.into()),
        ]),
        credentials: BTreeMap::new(),
    }
    .open()?;
    base_store.mkdir("dav-bidir")?;

    let cfg = Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "webdav".into(),
        options: BTreeMap::from([
            ("endpoint".into(), format!("{}/dav/dav-bidir", srv.url)),
            ("username".into(), "cloudsync".into()),
            ("password".into(), SERVER_TOKEN.into()),
        ]),
        credentials: BTreeMap::new(),
    };
    let storage = tmp.path().join("webdav.json");
    fs::write(&storage, serde_json::to_vec(&cfg)?)?;

    let root = tmp.path().join("root");
    let state = tmp.path().join("state");
    fs::create_dir_all(&root)?;
    fs::write(root.join("note.txt"), b"note-v0")?;
    fs::write(root.join("old.txt"), b"old-v0")?;

    {
        let pre = Direct::preflight_index(&root, &state, true)?;
        let mut d = Direct::open_bidirectional(
            &root,
            &state,
            &cfg,
            true,
            BidirectionalOptions {
                delete_local: false,
                delete_remote: true,
                conflict_copy: false,
            },
            pre,
        )?;
        d.sync(true)?;
    }

    // Create conflict on note.txt and delete old.txt locally
    fs::write(root.join("note.txt"), b"note-local-edit")?;
    fs::write(srv_root.join("dav-bidir/files/note.txt"), b"note-remote-edit")?;
    fs::remove_file(root.join("old.txt"))?;

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cloudsync"));
    cmd.args(["direct", "--root"])
        .arg(&root)
        .arg("--state")
        .arg(&state)
        .arg("--storage")
        .arg(&storage)
        .args([
            "--sync-bidirectional",
            "--delete-remote",
            "--interval",
            "1",
        ]);
    let mut watcher = PipeWatcher::launch(cmd, &state)?;

    let conflict_frame = watcher.wait_provider_notice("conflict-held-v1", Duration::from_secs(20))?;
    let cdata = notice_data(&conflict_frame);
    let note_item = find_item(cdata, "note.txt").expect("note.txt conflict missing");
    assert_eq!(
        note_item["can_local"].as_bool(),
        Some(false),
        "WebDAV must hide KeepLocal/KeepLatest overwrite options"
    );

    let repair_frame = watcher.wait_provider_notice("repair-held-v1", Duration::from_secs(20))?;
    let rdata = notice_data(&repair_frame);
    let old_item = find_item(rdata, "old.txt").expect("old.txt missing review absent");
    assert_eq!(
        old_item["blocked"].as_str(),
        Some("protected"),
        "WebDAV must protect missing remote delete"
    );

    // Even if KeepLocal is forcibly signaled, remote MUST NOT be overwritten.
    // Wait for a fresh conflict-held-v1 offer (new signal id) to prove a full
    // pass completed after consuming KeepLocal.
    let local_sig = cdata["local"].as_str().unwrap().to_owned();
    let old_both_sig = cdata["signal"].as_str().unwrap().to_owned();
    signal_event("KeepLocal", &local_sig)?;
    let conflict_frame2 = watcher.wait_event(
        "fresh conflict-held-v1 after rejected KeepLocal",
        Duration::from_secs(20),
        |k, v| {
            k == EventKind::ProviderNotice
                && v["code"] == "conflict-held-v1"
                && v["payload"]["signal"].as_str() != Some(old_both_sig.as_str())
        },
    )?;
    assert_eq!(
        fs::read(srv_root.join("dav-bidir/files/note.txt"))?,
        b"note-remote-edit"
    );

    // KeepBoth must preserve local edit as sibling and pull remote into note.txt
    let both_sig = notice_data(&conflict_frame2)["signal"].as_str().unwrap().to_owned();
    signal_event("KeepBoth", &both_sig)?;
    let deadline = Instant::now() + Duration::from_secs(15);
    while fs::read(root.join("note.txt")).ok().as_deref() != Some(&b"note-remote-edit"[..])
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(fs::read(root.join("note.txt"))?, b"note-remote-edit");
    let sib = find_conflict_copy(&root, "note", ".txt")
        .expect("KeepBoth must preserve local edit as sibling");
    assert_eq!(fs::read(sib)?, b"note-local-edit");
    assert!(watcher.stop_clean());
    Ok(())
}

// ---------------------------------------------------------------------------
// 2c. Direct Bidirectional S3: conditional write, weak ETag hiding, 429/503
// ---------------------------------------------------------------------------

#[test]
fn direct_bidirectional_s3_conditional_weak_etag_and_rate_limit() -> Result<()> {
    let bucket = "nonwps-s3-bucket";
    let s3 = ControlledS3::start(bucket)?;
    let cfg = s3.config(bucket, "ws");
    let tmp = tempfile::tempdir()?;
    let storage = tmp.path().join("s3.json");
    fs::write(&storage, serde_json::to_vec(&cfg)?)?;

    let root = tmp.path().join("root");
    let state = tmp.path().join("state");
    fs::create_dir_all(&root)?;
    fs::write(root.join("item.txt"), b"s3-v0")?;

    // Initial seed with strong ETags
    {
        let pre = Direct::preflight_index(&root, &state, true)?;
        let mut d = Direct::open_bidirectional(
            &root,
            &state,
            &cfg,
            true,
            BidirectionalOptions {
                delete_local: false,
                delete_remote: true,
                conflict_copy: false,
            },
            pre,
        )?;
        d.sync(true)?;
    }

    // Create remote & local conflict
    fs::write(root.join("item.txt"), b"s3-local-v1")?;
    {
        let mut g = s3.state.lock().unwrap();
        let bytes = b"s3-remote-v1".to_vec();
        let etag = md5_etag(&bytes);
        g.objects.insert(
            "ws/files/item.txt".into(),
            S3Obj {
                bytes,
                etag,
                last_modified_http: "Thu, 31 Dec 2026 10:01:00 GMT".into(),
                last_modified_iso: "2026-12-31T10:01:00.000Z".into(),
            },
        );
    }

    // Sub-case 1: weak ETag hides KeepLocal / KeepLatest
    s3.state.lock().unwrap().weak_etags = true;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cloudsync"));
    cmd.args(["direct", "--root"])
        .arg(&root)
        .arg("--state")
        .arg(&state)
        .arg("--storage")
        .arg(&storage)
        .args([
            "--sync-bidirectional",
            "--delete-remote",
            "--interval",
            "1",
        ]);
    let mut watcher = PipeWatcher::launch(cmd, &state)?;
    let weak_conflict = watcher.wait_provider_notice("conflict-held-v1", Duration::from_secs(20))?;
    assert_eq!(
        find_item(notice_data(&weak_conflict), "item.txt").unwrap()["can_local"].as_bool(),
        Some(false),
        "S3 weak ETag must hide overwrite options"
    );

    // Sub-case 2: transient 429 rate-limit on /files/ object during live sync emits SyncError without corrupting data
    {
        let mut g = s3.state.lock().unwrap();
        g.weak_etags = false;
        g.fail_status = Some(429);
        g.fail_remaining = 6;
    }
    let _err_evt = watcher.wait_sync_error(Duration::from_secs(30))?;
    assert_eq!(fs::read(root.join("item.txt"))?, b"s3-local-v1");
    assert_eq!(
        s3.state.lock().unwrap().objects["ws/files/item.txt"].bytes,
        b"s3-remote-v1"
    );

    // Wait until a pass runs with weak ETag cleared, or check fresh offer after 429 clears.
    let strong_conflict = watcher.wait_event(
        "strong-etag conflict-held-v1",
        Duration::from_secs(25),
        |k, v| {
            k == EventKind::ProviderNotice
                && v["code"] == "conflict-held-v1"
                && find_item(&v["payload"], "item.txt")
                    .is_some_and(|item| item["can_local"].as_bool() == Some(true))
        },
    )?;
    let sdata = notice_data(&strong_conflict);
    assert_eq!(
        find_item(sdata, "item.txt").unwrap()["can_local"].as_bool(),
        Some(true)
    );
    let local_sig = sdata["local"].as_str().unwrap().to_owned();
    signal_event("KeepLocal", &local_sig)?;

    let deadline = Instant::now() + Duration::from_secs(20);
    while s3.state.lock().unwrap().objects["ws/files/item.txt"].bytes != b"s3-local-v1"
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(50));
    }
    {
        let g = s3.state.lock().unwrap();
        assert_eq!(g.objects["ws/files/item.txt"].bytes, b"s3-local-v1");
        assert!(g.if_match_puts >= 1, "S3 update must use conditional If-Match");
        assert!(g.last_status_errors >= 1, "429 fault must have been exercised");
    }
    assert!(watcher.stop_clean());
    Ok(())
}

// ---------------------------------------------------------------------------
// 2d. Direct One-Way Mirror: exact hash match & never discovers unrelated files
// ---------------------------------------------------------------------------

#[test]
fn direct_one_way_mirror_missing_review_exact_hash_and_no_reverse_discovery() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("root");
    let state = tmp.path().join("state");
    let peer = tmp.path().join("peer");
    for d in [&root, &state, &peer] {
        fs::create_dir_all(d)?;
    }
    let cfg = Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "local".into(),
        options: BTreeMap::from([("root".into(), peer.to_string_lossy().into_owned())]),
        credentials: BTreeMap::new(),
    };
    let storage = tmp.path().join("local.json");
    fs::write(&storage, serde_json::to_vec(&cfg)?)?;

    fs::write(root.join("ok.txt"), b"published-ok-12345")?;
    fs::write(root.join("tampered.txt"), b"published-tamper-9")?;

    let mut direct = Direct::open(&root, &state, &cfg, true, false, true)?;
    direct.sync(true)?;
    drop(direct);

    // Add unrelated file directly on target + delete both indexed files locally
    // + tamper tampered.txt on target with SAME byte length, different bytes.
    fs::write(peer.join("files/unrelated.txt"), b"must-not-be-discovered")?;
    fs::write(peer.join("files/tampered.txt"), b"CORRUPTED-TAMPER-9")?;
    fs::remove_file(root.join("ok.txt"))?;
    fs::remove_file(root.join("tampered.txt"))?;

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cloudsync"));
    cmd.args(["direct", "--root"])
        .arg(&root)
        .arg("--state")
        .arg(&state)
        .arg("--storage")
        .arg(&storage)
        .args(["--delete-remote", "--interval", "1"]);
    let mut watcher = PipeWatcher::launch(cmd, &state)?;

    let offer = watcher.wait_provider_notice("repair-held-v1", Duration::from_secs(20))?;
    let data = notice_data(&offer);
    assert!(
        find_item(data, "unrelated.txt").is_none(),
        "one-way mirror must never discover unrelated remote target files"
    );
    assert!(
        !root.join("unrelated.txt").exists(),
        "one-way mirror must never download unrelated remote target files"
    );
    assert!(find_item(data, "ok.txt").is_some());
    assert!(find_item(data, "tampered.txt").is_some());

    // Restore only ok.txt first (mask: 1 for ok.txt, 0 for tampered.txt)
    let mut mask = vec![0u8; data["count"].as_u64().unwrap() as usize];
    mask[item_index(data, "ok.txt").unwrap()] = 1;
    apply_selection(data, &mask)?;

    let deadline = Instant::now() + Duration::from_secs(15);
    while !root.join("ok.txt").is_file() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(fs::read(root.join("ok.txt"))?, b"published-ok-12345");
    assert!(!root.join("unrelated.txt").exists());
    assert!(!root.join("tampered.txt").exists());

    // Now attempt to restore tampered.txt -> exact content hash check MUST reject!
    let old_apply = data["apply"].as_str().unwrap_or_default().to_owned();
    let offer2 = watcher.wait_event("fresh repair-held-v1", Duration::from_secs(20), |k, v| {
        k == EventKind::ProviderNotice
            && v["code"] == "repair-held-v1"
            && v["payload"]["apply"].as_str() != Some(old_apply.as_str())
    })?;
    let data2 = notice_data(&offer2);
    let mut mask2 = vec![0u8; data2["count"].as_u64().unwrap() as usize];
    mask2[item_index(data2, "tampered.txt").unwrap()] = 1;
    apply_selection(data2, &mask2)?;

    let err_evt = watcher.wait_sync_error(Duration::from_secs(20))?;
    let msg = err_evt["message"].as_str().unwrap_or_default();
    assert!(
        msg.contains("mirror copy differs from published version"),
        "unexpected error for tampered mirror restore: {err_evt}"
    );
    assert!(!root.join("tampered.txt").exists());
    assert_eq!(fs::read(peer.join("files/tampered.txt"))?, b"CORRUPTED-TAMPER-9");
    assert!(watcher.stop_clean());
    Ok(())
}

#[test]
fn direct_one_way_mirror_webdav_protects_missing_remote_delete() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let srv_root = tmp.path().join("dav-root");
    let srv_state = tmp.path().join("dav-state");
    fs::create_dir_all(&srv_root)?;
    let srv = LoopbackServer::start(&srv_root, &srv_state)?;

    let base_store = Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "webdav".into(),
        options: BTreeMap::from([
            ("endpoint".into(), format!("{}/dav", srv.url)),
            ("username".into(), "cloudsync".into()),
            ("password".into(), SERVER_TOKEN.into()),
        ]),
        credentials: BTreeMap::new(),
    }
    .open()?;
    base_store.mkdir("dav-mirror")?;

    let cfg = Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "webdav".into(),
        options: BTreeMap::from([
            ("endpoint".into(), format!("{}/dav/dav-mirror", srv.url)),
            ("username".into(), "cloudsync".into()),
            ("password".into(), SERVER_TOKEN.into()),
        ]),
        credentials: BTreeMap::new(),
    };
    let storage = tmp.path().join("webdav.json");
    fs::write(&storage, serde_json::to_vec(&cfg)?)?;

    let root = tmp.path().join("root");
    let state = tmp.path().join("state");
    fs::create_dir_all(&root)?;
    fs::write(root.join("keep.txt"), b"keep-bytes")?;

    let mut d = Direct::open(&root, &state, &cfg, true, false, true)?;
    d.sync(true)?;
    drop(d);

    fs::remove_file(root.join("keep.txt"))?;

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cloudsync"));
    cmd.args(["direct", "--root"])
        .arg(&root)
        .arg("--state")
        .arg(&state)
        .arg("--storage")
        .arg(&storage)
        .args(["--delete-remote", "--interval", "1"]);
    let mut watcher = PipeWatcher::launch(cmd, &state)?;

    let offer = watcher.wait_provider_notice("repair-held-v1", Duration::from_secs(20))?;
    let data = notice_data(&offer);
    let item = find_item(data, "keep.txt").expect("keep.txt missing review absent");
    assert_eq!(item["blocked"].as_str(), Some("protected"));
    assert_eq!(
        fs::read(srv_root.join("dav-mirror/files/keep.txt"))?,
        b"keep-bytes"
    );
    assert!(watcher.stop_clean());
    Ok(())
}

// ---------------------------------------------------------------------------
// 3. Dual Local (`ordinary_local_pair.rs`): batch conflicts, dir, read-only
// ---------------------------------------------------------------------------

#[test]
fn ordinary_local_batch_conflict_nonempty_dir_and_readonly_dest() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let left = tmp.path().join("left");
    let right = tmp.path().join("right");
    let state = tmp.path().join("state");
    for d in [&left, &right, &state] {
        fs::create_dir_all(d)?;
    }

    fs::create_dir_all(left.join("sub"))?;
    fs::write(left.join("a.txt"), b"a-v0")?;
    fs::write(left.join("b.txt"), b"b-v0")?;
    fs::write(left.join("c.txt"), b"c-v0")?;
    fs::write(left.join("sub/nested.txt"), b"nested-v0")?;
    fs::write(left.join("ro.txt"), b"ro-v0")?;

    let init = Command::new(env!("CARGO_BIN_EXE_cloudsync"))
        .args(["ordinary-local", "--root"])
        .arg(&left)
        .arg("--peer")
        .arg(&right)
        .arg("--state")
        .arg(&state)
        .args([
            "--initialize",
            "--once",
            "--delete-local",
            "--delete-remote",
        ])
        .output()?;
    ensure!(
        init.status.success(),
        "ordinary-local init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    // Create batch conflicts across 3 files + delete non-empty dir on left
    let base_secs = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_secs()
        .saturating_sub(60);

    fs::write(left.join("a.txt"), b"a-left-newer")?;
    fs::write(right.join("a.txt"), b"a-right-older")?;
    set_mtime(&left.join("a.txt"), base_secs + 30)?;
    set_mtime(&right.join("a.txt"), base_secs + 10)?;

    fs::write(left.join("b.txt"), b"b-left-older")?;
    fs::write(right.join("b.txt"), b"b-right-newer")?;
    set_mtime(&left.join("b.txt"), base_secs + 10)?;
    set_mtime(&right.join("b.txt"), base_secs + 30)?;

    fs::write(left.join("c.txt"), b"c-left-tie")?;
    fs::write(right.join("c.txt"), b"c-right-tie")?;
    set_mtime(&left.join("c.txt"), base_secs + 20)?;
    set_mtime(&right.join("c.txt"), base_secs + 20)?;

    fs::remove_dir_all(left.join("sub"))?;

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cloudsync"));
    cmd.args(["ordinary-local", "--root"])
        .arg(&left)
        .arg("--peer")
        .arg(&right)
        .arg("--state")
        .arg(&state)
        .args(["--delete-local", "--delete-remote", "--interval", "1"]);
    let mut watcher = PipeWatcher::launch(cmd, &state)?;

    let conflict_frame = watcher.wait_provider_notice("conflict-held-v1", Duration::from_secs(20))?;
    let cdata = notice_data(&conflict_frame);
    assert_eq!(cdata["count"].as_u64(), Some(3));
    for name in ["a.txt", "b.txt", "c.txt"] {
        assert_eq!(
            find_item(cdata, name).unwrap()["can_local"].as_bool(),
            Some(true)
        );
    }

    let repair_frame = watcher.wait_provider_notice("repair-held-v1", Duration::from_secs(20))?;
    let rdata = notice_data(&repair_frame);
    let sub_item = find_item(rdata, "sub").expect("sub missing review absent");
    assert_eq!(sub_item["blocked"].as_str(), Some("nonempty"));
    assert_eq!(sub_item["children"].as_u64(), Some(1));

    // Restore non-empty dir
    apply_selection(rdata, &[1])?;
    let deadline = Instant::now() + Duration::from_secs(15);
    while !left.join("sub/nested.txt").is_file() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(fs::read(left.join("sub/nested.txt"))?, b"nested-v0");

    // Resolve batch with KeepLatest
    let conflict_frame2 = watcher.wait_provider_notice("conflict-held-v1", Duration::from_secs(20))?;
    let latest_sig = notice_data(&conflict_frame2)["latest"].as_str().unwrap().to_owned();
    signal_event("KeepLatest", &latest_sig)?;

    let deadline = Instant::now() + Duration::from_secs(15);
    while (fs::read(right.join("a.txt")).ok().as_deref() != Some(&b"a-left-newer"[..])
        || fs::read(left.join("b.txt")).ok().as_deref() != Some(&b"b-right-newer"[..])
        || fs::read(left.join("c.txt")).ok().as_deref() != Some(&b"c-right-tie"[..]))
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(fs::read(right.join("a.txt"))?, b"a-left-newer");
    assert_eq!(fs::read(left.join("b.txt"))?, b"b-right-newer");
    assert_eq!(fs::read(left.join("c.txt"))?, b"c-right-tie");
    let c_copy = find_conflict_copy(&left, "c", ".txt")
        .expect("same-second tie must preserve left edit as conflict sibling");
    assert_eq!(fs::read(c_copy)?, b"c-left-tie");

    // Read-only destination file handling: mark right/ro.txt readonly, update left/ro.txt,
    // verify safe archival/publication or non-destructive preservation.
    let mut perms = fs::metadata(right.join("ro.txt"))?.permissions();
    perms.set_readonly(true);
    fs::set_permissions(right.join("ro.txt"), perms)?;
    fs::write(left.join("ro.txt"), b"ro-left-v1")?;
    let deadline = Instant::now() + Duration::from_secs(15);
    while fs::read(right.join("ro.txt")).ok().as_deref() != Some(&b"ro-left-v1"[..])
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(50));
    }
    // Restore writable bit so tempdir cleanup succeeds cleanly
    if let Ok(md) = fs::metadata(right.join("ro.txt")) {
        let mut p = md.permissions();
        p.set_readonly(false);
        let _ = fs::set_permissions(right.join("ro.txt"), p);
    }
    assert_eq!(fs::read(left.join("ro.txt"))?, b"ro-left-v1");
    assert!(
        fs::read(right.join("ro.txt"))? == b"ro-left-v1"
            || fs::read(right.join("ro.txt"))? == b"ro-v0",
        "read-only destination must never corrupt bytes"
    );
    assert!(watcher.stop_clean());
    Ok(())
}

// ---------------------------------------------------------------------------
// 4. Restic / Snapshot restricted mode: never offers delete/overwrite choices
// ---------------------------------------------------------------------------

#[test]
fn restic_watch_never_offers_delete_or_overwrite_decisions() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("root");
    let state = tmp.path().join("state");
    let repo = tmp.path().join("repo");
    for d in [&root, &state, &repo] {
        fs::create_dir_all(d)?;
    }
    let cfg = Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::Restic,
        restic_native_compression:None,restic_repository_format:Some(cloudsync::remote_store::ResticRepositoryFormat::ResticSha256),cloudsync_checksum_compatibility_seed:None,
        backend: "local".into(),
        options: BTreeMap::from([("root".into(), repo.to_string_lossy().into_owned())]),
        credentials: BTreeMap::new(),
    };
    let storage = tmp.path().join("restic.json");
    fs::write(&storage, serde_json::to_vec(&cfg)?)?;
    let password = "non-wps-restic-synthetic-pass";
    restic::init(&cfg, password)?;

    fs::write(root.join("history.txt"), b"snapshot-original-bytes")?;

    // Restic workspaces belong to a registered profile; keep its registry here.
    let home = tmp.path().join("home");
    fs::create_dir(&home)?;
    let home = home.canonicalize()?;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cloudsync"));
    cmd.env("RESTIC_PASSWORD", password)
        .env("HOME", &home)
        .env("XDG_STATE_HOME", &home)
        .env("LOCALAPPDATA", &home)
        .args(["--desktop-profile", "restricted-check", "--processor-family", "restic", "--enroll-processor-family"])
        .args(["restic", "--storage"])
        .arg(&storage)
        .args(["watch", "--root"])
        .arg(&root)
        .arg("--state")
        .arg(&state)
        .args([
            "--label",
            "restricted-check",
            "--quiet-seconds",
            "0",
            "--max-delay-seconds",
            "2",
            "--min-interval-seconds",
            "1",
        ]);
    let mut watcher = PipeWatcher::launch(cmd, &state)?;
    watcher.wait_sync_ok(Duration::from_secs(45))?;

    let first_snaps = restic::snapshots(&cfg, password)?;
    assert_eq!(first_snaps.len(), 1);
    let first_id = first_snaps[0].id.clone();

    // Remove the file locally and add a new file -> snapshot mode MUST NOT ask
    // to delete history or overwrite anything.
    fs::remove_file(root.join("history.txt"))?;
    fs::write(root.join("later.txt"), b"second-snapshot-bytes")?;
    watcher.wait_sync_ok(Duration::from_secs(45))?;

    for (kind, val) in &watcher.seen {
        if *kind == EventKind::ProviderNotice {
            let ev = val["code"].as_str().unwrap_or_default();
            assert!(
                !matches!(
                    ev,
                    "conflict-held-v1" | "conflict-items-v1" | "repair-held-v1" | "repair-items-v1"
                ),
                "restricted Restic mode must never emit decision prompt {ev}: {val}"
            );
        }
    }
    assert!(watcher.stop_clean());
    drop(watcher);

    // Original historical bytes remain intact in snapshot 1
    let restored = tmp.path().join("restored-history.txt");
    restic::Session::open(&cfg, password, None)?.export(
        &first_id,
        "workspace/history.txt",
        &restored,
    )?;
    assert_eq!(fs::read(restored)?, b"snapshot-original-bytes");
    Ok(())
}

// ---------------------------------------------------------------------------
// 5. Direct SFTP confinement gate (fail-closed, no transfer or state change)
// ---------------------------------------------------------------------------

#[test]
fn direct_sftp_unconfined_endpoint_fails_closed() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("root");
    let state = tmp.path().join("state");
    fs::create_dir_all(&root)?;
    fs::write(root.join("guard.txt"), b"must-not-sync")?;
    let cfg = Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "sftp".into(),
        options: BTreeMap::from([
            ("endpoint".into(), "sftp://127.0.0.1:1".into()),
            ("username".into(), "synthetic-user".into()),
            ("root".into(), "/synthetic".into()),
        ]),
        credentials: BTreeMap::new(),
    };
    let pre = Direct::preflight_index(&root, &state, true)?;
    let err = match Direct::open_bidirectional(
        &root,
        &state,
        &cfg,
        true,
        BidirectionalOptions::default(),
        pre,
    ) {
        Ok(_) => anyhow::bail!("Direct SFTP must fail closed without trusted confinement"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("SFTP_DIRECT_CONFINEMENT_UNAVAILABLE"),
        "unexpected SFTP admission error: {err:#}"
    );
    assert_eq!(fs::read(root.join("guard.txt"))?, b"must-not-sync");
    Ok(())
}
