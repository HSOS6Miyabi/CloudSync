//! WPS Files-On-Demand tests.
//!
//! `read_range` is covered by an ordinary loopback HTTP fake. The Cloud Filter
//! lifecycle needs the Windows filter driver and a real NTFS workspace, so it
//! runs when `CLOUDSYNC_CFAPI_TEST=1` (matching tests/sync.rs). The fake WPS
//! server implements the small authenticated API surface the client uses.

use cloudsync::remote_store::Config;
use cloudsync::wps::{WpsClient, WpsSync, WpsSyncOptions};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const GROUP: i64 = 7001;
const SEED_COOKIE: &str = "wps_sid=seed; wps_aux=seed";

fn data(seed: u32, len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i as u32 * 31 + seed * 17 + 7) % 251) as u8).collect()
}

fn sha1_hex(bytes: &[u8]) -> String {
    use sha1::Digest;
    let mut hasher = sha1::Sha1::new();
    hasher.update(bytes);
    hasher.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(bytes);
    hasher.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Clone, Debug)]
struct Node {
    id: i64,
    parent_id: i64,
    name: String,
    is_folder: bool,
    content: Vec<u8>,
    fver: i64,
    mtime: i64,
}

impl Node {
    fn fsize(&self) -> i64 {
        self.content.len() as i64
    }
    fn fsha(&self) -> String {
        if self.is_folder { String::new() } else { sha1_hex(&self.content) }
    }
    fn listing_json(&self) -> Value {
        json!({
            "id": self.id, "groupid": GROUP, "parentid": self.parent_id,
            "fname": self.name, "fsize": self.fsize(),
            "ftype": if self.is_folder { "folder" } else { "file" },
            "ctime": self.mtime, "mtime": self.mtime, "fver": self.fver,
            "fsha": self.fsha(), "deleted": false,
        })
    }
    fn metadata_json(&self) -> Value {
        json!({
            "fileid": self.id, "groupid": GROUP, "parentid": self.parent_id,
            "fname": self.name, "fsize": self.fsize(),
            "ftype": if self.is_folder { "folder" } else { "file" },
            "ctime": self.mtime, "mtime": self.mtime, "fver": self.fver,
            "fsha": self.fsha(), "deleted": false,
        })
    }
}

#[derive(Clone, Debug)]
struct PendingUpload {
    token: String,
    parent_id: i64,
    name: String,
    size: usize,
    sha1: String,
    sha256: String,
    existing_id: Option<i64>,
    etag: String,
    uploaded: Option<Vec<u8>>,
}

#[derive(Clone, Debug)]
struct BlobRequest {
    file_id: i64,
    range: Option<String>,
    cookie: Option<String>,
    status: u16,
}

struct State {
    addr: SocketAddr,
    nodes: BTreeMap<i64, Node>,
    next_id: i64,
    next_token: u64,
    clock: i64,
    force_200: bool,
    download_url_requests: u32,
    blob_requests: Vec<BlobRequest>,
    pending: BTreeMap<String, PendingUpload>,
    commits: Vec<(i64, String, i64)>,
    events: BTreeMap<i64, i64>,
    event_requests: u32,
    event_error: bool,
    protocol_errors: Vec<String>,
}

impl State {
    fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            nodes: BTreeMap::new(),
            next_id: 1000,
            next_token: 0,
            clock: 1_700_000_000,
            force_200: false,
            download_url_requests: 0,
            blob_requests: Vec::new(),
            pending: BTreeMap::new(),
            commits: Vec::new(),
            events: BTreeMap::new(),
            event_requests: 0,
            event_error: false,
            protocol_errors: Vec::new(),
        }
    }
    fn add(&mut self, parent_id: i64, name: &str, content: &[u8], is_folder: bool) -> i64 {
        assert!(parent_id == 0 || self.nodes.get(&parent_id).is_some_and(|n| n.is_folder), "mock parent missing");
        assert!(!self.nodes.values().any(|n| n.parent_id == parent_id && n.name == name), "duplicate mock name {name}");
        let id = self.next_id;
        self.next_id += 1;
        self.clock += 1;
        self.nodes.insert(id, Node { id, parent_id, name: name.to_owned(), is_folder, content: content.to_vec(), fver: 1, mtime: self.clock });
        id
    }
}

fn lock(state: &Arc<Mutex<State>>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct MockWps {
    addr: SocketAddr,
    state: Arc<Mutex<State>>,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl MockWps {
    fn start() -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind mock WPS");
        listener.set_nonblocking(true).expect("nonblocking listener");
        let addr = listener.local_addr().expect("mock WPS address");
        let state = Arc::new(Mutex::new(State::new(addr)));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_state = Arc::clone(&state);
        let thread_stop = Arc::clone(&stop);
        let join = thread::Builder::new()
            .name("wps-fod-mock".into())
            .spawn(move || {
                while !thread_stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let state = Arc::clone(&thread_state);
                            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| serve(stream, &state)));
                            if let Ok(Err(error)) = outcome {
                                lock(&state).protocol_errors.push(format!("connection error: {error}"));
                            }
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(2)),
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(error) => {
                            lock(&thread_state).protocol_errors.push(format!("accept error: {error}"));
                            break;
                        }
                    }
                }
            })
            .expect("spawn mock WPS");
        Self { addr, state, stop, join: Some(join) }
    }
    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
    fn add_file(&self, parent: i64, name: &str, content: &[u8]) -> i64 {
        lock(&self.state).add(parent, name, content, false)
    }
    fn add_folder(&self, parent: i64, name: &str) -> i64 {
        lock(&self.state).add(parent, name, &[], true)
    }
    fn content(&self, id: i64) -> Vec<u8> {
        lock(&self.state).nodes.get(&id).expect("mock node").content.clone()
    }
    fn node_name(&self, id: i64) -> Option<String> {
        lock(&self.state).nodes.get(&id).map(|n| n.name.clone())
    }
    fn fixture_update(&self, id: i64, bytes: &[u8]) -> i64 {
        let mut st = lock(&self.state);
        let clock = st.clock + 1;
        st.clock = clock;
        let node = st.nodes.get_mut(&id).expect("mock update node");
        assert!(!node.is_folder);
        node.content = bytes.to_vec();
        node.fver += 1;
        node.mtime = clock;
        node.fver
    }
    fn fixture_rename(&self, id: i64, name: &str) -> i64 {
        let mut st = lock(&self.state);
        let clock = st.clock + 1;
        st.clock = clock;
        let node = st.nodes.get_mut(&id).expect("mock rename node");
        node.name = name.to_owned();
        node.fver += 1;
        node.mtime = clock;
        node.fver
    }
    fn fixture_delete(&self, id: i64) {
        let mut st = lock(&self.state);
        let mut stack = vec![id];
        while let Some(next) = stack.pop() {
            if st.nodes.remove(&next).is_some() {
                stack.extend(st.nodes.values().filter(|n| n.parent_id == next).map(|n| n.id).collect::<Vec<_>>());
            }
        }
    }
    fn blob_requests(&self) -> Vec<BlobRequest> {
        lock(&self.state).blob_requests.clone()
    }
    fn blob_body_downloads(&self) -> usize {
        lock(&self.state).blob_requests.iter().filter(|r| r.range.is_none()).count()
    }
    fn download_url_requests(&self) -> u32 {
        lock(&self.state).download_url_requests
    }
    fn commits(&self) -> Vec<(i64, String, i64)> {
        lock(&self.state).commits.clone()
    }
    fn set_force_200(&self, value: bool) {
        lock(&self.state).force_200 = value;
    }
    fn advance_clock(&self, clock: i64) {
        let mut st = lock(&self.state);
        st.clock = st.clock.max(clock);
    }
    fn set_event(&self, group: i64, event: i64) {
        lock(&self.state).events.insert(group, event);
    }
    fn set_event_error(&self, value: bool) {
        lock(&self.state).event_error = value;
    }
    fn event_requests(&self) -> u32 {
        lock(&self.state).event_requests
    }
    fn errors(&self) -> Vec<String> {
        lock(&self.state).protocol_errors.clone()
    }
}

impl Drop for MockWps {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn config(mock: &MockWps, cloud_files: bool) -> Config {
    let mut options = BTreeMap::new();
    options.insert("cookie".into(), SEED_COOKIE.into());
    options.insert("scope".into(), "drive".into());
    options.insert("cloud_files".into(), cloud_files.to_string());
    options.insert("drive_base".into(), mock.url());
    options.insert("account_base".into(), mock.url());
    options.insert("plus_base".into(), mock.url());
    Config { backend: "wps".into(), options, credentials: BTreeMap::new() }
}

// ---------------------------------------------------------------------------
// Tiny HTTP/1.1 fake
// ---------------------------------------------------------------------------

struct HttpRequest {
    method: String,
    path: String,
    query: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str())
    }
    fn query(&self, name: &str) -> Option<&str> {
        self.query.iter().find(|(key, _)| key == name).map(|(_, value)| value.as_str())
    }
}

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn json(status: u16, value: Value) -> Self {
        Self { status, headers: vec![("Content-Type".into(), "application/json".into())], body: value.to_string().into_bytes() }
    }
    fn ok() -> Self {
        Self::json(200, json!({"result": "ok"}))
    }
    fn bytes(status: u16, body: Vec<u8>) -> Self {
        Self { status, headers: vec![("Content-Type".into(), "application/octet-stream".into())], body }
    }
    fn with_header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_owned(), value.into()));
        self
    }
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).ok().and_then(|v| u8::from_str_radix(v, 16).ok());
                match hex {
                    Some(byte) => { out.push(byte); index += 3; }
                    None => { out.push(b'%'); index += 1; }
                }
            }
            b'+' => { out.push(b' '); index += 1; }
            byte => { out.push(byte); index += 1; }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn read_request(stream: &mut TcpStream) -> std::io::Result<Option<HttpRequest>> {
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        if let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n").map(|pos| pos + 4) {
            break end;
        }
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Ok(None);
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > 2 * 1024 * 1024 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "headers too large"));
        }
    };
    let head = String::from_utf8_lossy(&buffer[..header_end - 4]).into_owned();
    let mut lines = head.split("\r\n");
    let mut fields = lines.next().unwrap_or_default().split_whitespace();
    let method = fields.next().unwrap_or_default().to_ascii_uppercase();
    let target = fields.next().unwrap_or_default().to_owned();
    let (path, query_text) = match target.split_once('?') {
        Some((path, query)) => (path.to_owned(), query),
        None => (target, ""),
    };
    let query = query_text.split('&').filter(|pair| !pair.is_empty()).map(|pair| match pair.split_once('=') {
        Some((key, value)) => (percent_decode(key), percent_decode(value)),
        None => (percent_decode(pair), String::new()),
    }).collect::<Vec<_>>();
    let headers: Vec<(String, String)> = lines.filter_map(|line| line.split_once(':')).map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned())).collect();
    if headers.iter().any(|(name, value)| name == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked")) {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "chunked request body unsupported"));
    }
    if headers.iter().any(|(name, value)| name == "expect" && value.eq_ignore_ascii_case("100-continue")) {
        stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        stream.flush()?;
    }
    let content_length = headers.iter().find(|(name, _)| name == "content-length").and_then(|(_, value)| value.parse::<usize>().ok()).unwrap_or(0);
    let mut body = buffer[header_end..].to_vec();
    while body.len() < content_length {
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "request body ended early"));
        }
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(content_length);
    Ok(Some(HttpRequest { method, path, query, headers, body }))
}

fn write_response(stream: &mut TcpStream, response: HttpResponse) -> std::io::Result<()> {
    let reason = match response.status {
        200 => "OK", 206 => "Partial Content", 400 => "Bad Request", 401 => "Unauthorized",
        404 => "Not Found", 416 => "Range Not Satisfiable", 500 => "Internal Server Error", _ => "Status",
    };
    let mut out = Vec::new();
    out.extend_from_slice(format!("HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n", response.status, reason, response.body.len()).as_bytes());
    for (name, value) in &response.headers {
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&response.body);
    stream.write_all(&out)?;
    stream.flush()
}

fn serve(mut stream: TcpStream, state: &Arc<Mutex<State>>) -> std::io::Result<()> {
    let Some(request) = read_request(&mut stream)? else { return Ok(()) };
    let response = handle(state, &request);
    write_response(&mut stream, response)
}

fn json_body(req: &HttpRequest) -> Result<Value, String> {
    serde_json::from_slice(&req.body).map_err(|error| format!("invalid JSON body: {error}"))
}

fn body_str(body: &Value, key: &str) -> Result<String, String> {
    body.get(key).and_then(Value::as_str).map(str::to_owned).ok_or_else(|| format!("body missing string {key}"))
}

fn body_i64(body: &Value, key: &str) -> Result<i64, String> {
    body.get(key).and_then(|value| value.as_i64().or_else(|| value.as_str()?.parse().ok())).ok_or_else(|| format!("body missing integer {key}"))
}

fn parse_file_id(part: &str) -> Option<i64> {
    part.parse::<i64>().ok()
}

fn handle(state: &Arc<Mutex<State>>, req: &HttpRequest) -> HttpResponse {
    let mut st = lock(state);
    let path = req.path.as_str();
    if let Some(rest) = path.strip_prefix("/blob/") {
        let Some(file_id) = parse_file_id(rest) else { return HttpResponse::json(400, json!({"error": "bad blob"})) };
        let Some(node) = st.nodes.get(&file_id).cloned() else { return HttpResponse::json(404, json!({"error": "missing blob"})) };
        let cookie = req.header("cookie").map(str::to_owned);
        let range = req.header("range").map(str::to_owned);
        if st.force_200 || range.is_none() {
            st.blob_requests.push(BlobRequest { file_id, range, cookie, status: 200 });
            return HttpResponse::bytes(200, node.content);
        }
        let Some(spec) = range.as_deref().and_then(|value| value.strip_prefix("bytes=")) else {
            return HttpResponse::json(400, json!({"error": "unsupported range unit"}));
        };
        let Some((start, end)) = spec.split_once('-') else { return HttpResponse::json(400, json!({"error": "bad range"})) };
        let (Ok(start), Ok(end)) = (start.parse::<usize>(), end.parse::<usize>()) else { return HttpResponse::json(400, json!({"error": "bad range numbers"})) };
        let total = node.content.len();
        if start >= total || start > end {
            st.blob_requests.push(BlobRequest { file_id, range, cookie, status: 416 });
            return HttpResponse::json(416, json!({"error": "range"})).with_header("Content-Range", format!("bytes */{total}"));
        }
        let end = end.min(total - 1);
        st.blob_requests.push(BlobRequest { file_id, range, cookie, status: 206 });
        return HttpResponse::bytes(206, node.content[start..=end].to_vec()).with_header("Content-Range", format!("bytes {start}-{end}/{total}"));
    }
    if let Some(token) = path.strip_prefix("/upload/") {
        let Some(mut pending) = st.pending.get(token).cloned() else { return HttpResponse::json(404, json!({"error": "upload token"})) };
        if pending.uploaded.is_some() || req.body.len() != pending.size {
            return HttpResponse::json(400, json!({"error": "upload size mismatch"}));
        }
        if !req.header("content-type").unwrap_or_default().starts_with("application/octet-stream") {
            return HttpResponse::json(400, json!({"error": "upload content type"}));
        }
        if sha1_hex(&req.body) != pending.sha1 || sha256_hex(&req.body) != pending.sha256 {
            return HttpResponse::json(400, json!({"error": "upload checksum mismatch"}));
        }
        pending.uploaded = Some(req.body.clone());
        let etag = pending.etag.clone();
        let sha1 = pending.sha1.clone();
        st.pending.insert(token.to_owned(), pending);
        return HttpResponse::json(200, json!({"newfilename": sha1, "sha1": sha1, "md5": etag})).with_header("ETag", format!("\"{etag}\"")).with_header("x-obs-save-key", sha1);
    }
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    match (req.method.as_str(), parts.as_slice()) {
        ("GET", ["api", "v3", "islogin"]) => HttpResponse::json(200, json!({"result": "ok", "userid": 1662033382i64, "companyid": 0, "is_company_account": false, "is_plus": false, "loginmode": "normal"})),
        ("POST", ["passport", "secure", "api", "grant_token"]) => HttpResponse::json(200, json!({"result": "ok"})).with_header("Set-Cookie", "wps_sid=rotated; Path=/; Max-Age=3600"),
        ("GET", ["api", "v3", "groups"]) => HttpResponse::json(200, json!({"result": "ok", "groups": [{"id": GROUP, "name": "Team"}]})),
        ("GET", ["api", "v3", "events", "status_info"]) => {
            st.event_requests += 1;
            if st.event_error {
                return HttpResponse::json(200, json!({"result": "error", "msg": "event status unavailable"}));
            }
            let groups: Vec<Value> = st.events.iter().map(|(group, event)| json!({"id": group, "last_event": {"id": event, "groupid": group, "type": 1, "fileid": 0}, "unread": 0})).collect();
            HttpResponse::json(200, json!({"result": "ok", "groups": groups, "last_eventid": st.events.values().copied().max().unwrap_or(0)}))
        }
        ("GET", ["api", "v5", "groups", group, "files"]) if *group == GROUP.to_string() => {
            let parent: i64 = req.query("parentid").and_then(|v| v.parse().ok()).unwrap_or(0);
            let mut files: Vec<Value> = st.nodes.values().filter(|n| n.parent_id == parent).map(Node::listing_json).collect();
            files.sort_by_key(|v| v.get("id").and_then(Value::as_i64).unwrap_or(0));
            HttpResponse::json(200, json!({"result": "ok", "files": files, "next_offset": -1}))
        }
        ("GET", ["api", "v5", "groups", group, "files", file_id, "download"]) if *group == GROUP.to_string() => {
            let Some(id) = parse_file_id(file_id) else { return HttpResponse::json(400, json!({"error": "file id"})) };
            if !st.nodes.get(&id).is_some_and(|n| !n.is_folder) {
                return HttpResponse::json(404, json!({"error": "file"}));
            }
            st.download_url_requests += 1;
            let nonce = st.download_url_requests;
            HttpResponse::json(200, json!({"result": "ok", "url": format!("http://{}/blob/{id}?sig=fresh-{nonce}", st.addr)}))
        }
        ("GET", ["api", "v5", "groups", group, "files", file_id, "metadata"]) if *group == GROUP.to_string() => {
            let Some(id) = parse_file_id(file_id) else { return HttpResponse::json(400, json!({"error": "file id"})) };
            match st.nodes.get(&id) {
                Some(node) => HttpResponse::json(200, json!({"result": "ok", "fileinfo": node.metadata_json()})),
                None => HttpResponse::json(404, json!({"error": "metadata"})),
            }
        }
        ("GET", ["api", "v5", "files", file_id, "metadata"]) => {
            let Some(id) = parse_file_id(file_id) else { return HttpResponse::json(400, json!({"error": "file id"})) };
            match st.nodes.get(&id) {
                Some(node) => HttpResponse::json(200, json!({"result": "ok", "fileinfo": node.metadata_json()})),
                None => HttpResponse::json(404, json!({"error": "metadata"})),
            }
        }
        ("PUT", ["api", "v5", "files", "upload", "create_update"]) => match handle_create_update(&mut st, req) {
            Ok(response) => response,
            Err(error) => { st.protocol_errors.push(format!("create_update: {error}")); HttpResponse::json(400, json!({"result": "error", "msg": error})) }
        },
        ("POST", ["api", "v5", "files", "file"]) => match handle_commit(&mut st, req) {
            Ok(response) => response,
            Err(error) => { st.protocol_errors.push(format!("commit: {error}")); HttpResponse::json(400, json!({"result": "error", "msg": error})) }
        },
        ("POST", ["api", "v5", "files", "folder"]) => match handle_create_folder(&mut st, req) {
            Ok(response) => response,
            Err(error) => { st.protocol_errors.push(format!("folder: {error}")); HttpResponse::json(400, json!({"result": "error", "msg": error})) }
        },
        ("PUT", ["api", "v3", "groups", group, "files", file_id]) if *group == GROUP.to_string() => match handle_rename(&mut st, req, file_id) {
            Ok(response) => response,
            Err(error) => { st.protocol_errors.push(format!("rename: {error}")); HttpResponse::json(400, json!({"result": "error", "msg": error})) }
        },
        ("POST", ["api", "v3", "groups", group, "files", "batch", "delete"]) if *group == GROUP.to_string() => match handle_delete(&mut st, req) {
            Ok(response) => response,
            Err(error) => { st.protocol_errors.push(format!("delete: {error}")); HttpResponse::json(400, json!({"result": "error", "msg": error})) }
        },
        ("POST", ["api", "v3", "groups", group, "files", "batch", "move"]) if *group == GROUP.to_string() => match handle_move(&mut st, req) {
            Ok(response) => response,
            Err(error) => { st.protocol_errors.push(format!("move: {error}")); HttpResponse::json(400, json!({"result": "error", "msg": error})) }
        },
        _ => {
            st.protocol_errors.push(format!("unexpected mock request {} {}", req.method, req.path));
            HttpResponse::json(404, json!({"error": "not found"}))
        }
    }
}

fn handle_create_update(st: &mut State, req: &HttpRequest) -> Result<HttpResponse, String> {
    let body = json_body(req)?;
    let parent_id = body_i64(&body, "parent_id")?;
    let name = body_str(&body, "name")?;
    let size = body_i64(&body, "size")? as usize;
    let sha1 = body_str(&body, "sha1")?;
    let sha256 = body_str(&body, "sha256")?;
    if body_i64(&body, "group_id")? != GROUP {
        return Err("wrong group".into());
    }
    let existing_id = match body.get("file_id").or_else(|| body.get("fileid")).and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse().ok())) {
        Some(id) => {
            let Some(node) = st.nodes.get(&id) else { return Err(format!("update target {id} missing")) };
            if node.is_folder || node.parent_id != parent_id || node.name != name {
                return Err(format!("update target {id} does not match parent/name"));
            }
            Some(id)
        }
        None => {
            if st.nodes.values().any(|n| n.parent_id == parent_id && n.name == name) {
                return Err("new upload collides with existing name".into());
            }
            None
        }
    };
    st.next_token += 1;
    let token = format!("tok{}", st.next_token);
    let etag = format!("etag-{token}");
    st.pending.insert(token.clone(), PendingUpload { token: token.clone(), parent_id, name, size, sha1, sha256, existing_id, etag, uploaded: None });
    Ok(HttpResponse::json(200, json!({
        "result": "ok", "method": "PUT", "url": format!("http://{}/upload/{token}", st.addr), "store": "ks3",
        "request": {"headers": {}},
        "response": {"expect_code": [200], "args_etag": "etag", "args_key": ""},
    })))
}

fn handle_commit(st: &mut State, req: &HttpRequest) -> Result<HttpResponse, String> {
    let body = json_body(req)?;
    let etag = body_str(&body, "etag")?;
    let group = body_i64(&body, "groupid")?;
    let parent_id = body_i64(&body, "parentid")?;
    let name = body_str(&body, "name")?;
    let sha1 = body_str(&body, "sha1")?;
    let size = body_i64(&body, "size")?;
    if group != GROUP {
        return Err("wrong group".into());
    }
    let pending = st.pending.values().find(|p| p.etag == etag && p.uploaded.is_some()).cloned().ok_or("commit etag does not match a completed upload")?;
    if pending.parent_id != parent_id || pending.name != name || pending.size as i64 != size || pending.sha1 != sha1 {
        return Err("commit differs from upload ticket".into());
    }
    let content = pending.uploaded.clone().ok_or("upload missing")?;
    st.clock += 1;
    let mtime = st.clock;
    let id = match (st.nodes.values().find(|n| !n.is_folder && n.parent_id == parent_id && n.name == name).map(|n| n.id), pending.existing_id) {
        (Some(found), Some(expected)) if found == expected => {
            let node = st.nodes.get_mut(&found).expect("node");
            node.content = content;
            node.fver += 1;
            node.mtime = mtime;
            found
        }
        (Some(found), Some(expected)) => return Err(format!("existing id {found} differs from ticket {expected}")),
        (Some(found), None) => return Err(format!("new upload collided with id {found}")),
        (None, Some(expected)) => return Err(format!("update target {expected} missing")),
        (None, None) => st.add(parent_id, &name, &content, false),
    };
    let fver = st.nodes.get(&id).map(|n| n.fver).unwrap_or(0);
    st.commits.push((id, name.clone(), fver));
    st.pending.remove(&pending.token);
    let info = st.nodes.get(&id).expect("node").metadata_json();
    Ok(HttpResponse::json(200, json!({"result": "ok", "fileinfo": info})))
}

fn handle_create_folder(st: &mut State, req: &HttpRequest) -> Result<HttpResponse, String> {
    let body = json_body(req)?;
    let parent_id = body_i64(&body, "parentid")?;
    let name = body_str(&body, "name")?;
    if let Some(existing) = st.nodes.values().find(|n| n.is_folder && n.parent_id == parent_id && n.name == name).cloned() {
        return Ok(HttpResponse::json(200, json!({"result": "ok", "fileinfo": existing.metadata_json()})));
    }
    let id = st.add(parent_id, &name, &[], true);
    let info = st.nodes.get(&id).expect("folder").metadata_json();
    Ok(HttpResponse::json(200, json!({"result": "ok", "fileinfo": info})))
}

fn handle_rename(st: &mut State, req: &HttpRequest, file_id: &str) -> Result<HttpResponse, String> {
    let id = parse_file_id(file_id).ok_or("bad file id")?;
    let body = json_body(req)?;
    let name = body_str(&body, "fname")?;
    let Some(node) = st.nodes.get(&id).cloned() else { return Err(format!("unknown rename target {id}")) };
    if st.nodes.values().any(|n| n.id != id && n.parent_id == node.parent_id && n.name == name) {
        return Err("rename target exists".into());
    }
    st.clock += 1;
    let node = st.nodes.get_mut(&id).expect("rename node");
    node.name = name;
    node.fver += 1;
    node.mtime = st.clock;
    Ok(HttpResponse::ok())
}

fn handle_delete(st: &mut State, req: &HttpRequest) -> Result<HttpResponse, String> {
    let body = json_body(req)?;
    let ids: Vec<i64> = body.get("fileids").and_then(Value::as_array).ok_or("fileids missing")?.iter().filter_map(Value::as_i64).collect();
    for id in ids {
        let mut stack = vec![id];
        while let Some(next) = stack.pop() {
            if st.nodes.remove(&next).is_some() {
                stack.extend(st.nodes.values().filter(|n| n.parent_id == next).map(|n| n.id).collect::<Vec<_>>());
            }
        }
    }
    Ok(HttpResponse::ok())
}

fn handle_move(st: &mut State, req: &HttpRequest) -> Result<HttpResponse, String> {
    let body = json_body(req)?;
    let parent_id = body_i64(&body, "target_parentid")?;
    for id in body.get("fileids").and_then(Value::as_array).ok_or("fileids missing")?.iter().filter_map(Value::as_i64) {
        st.clock += 1;
        let node = st.nodes.get_mut(&id).ok_or("move target missing")?;
        node.parent_id = parent_id;
        node.fver += 1;
        node.mtime = st.clock;
    }
    Ok(HttpResponse::ok())
}

#[test]
fn options_default_to_ordinary_files_and_validate_cloud_files() {
    let mock = MockWps::start();
    let mut cfg = config(&mock, false);
    cfg.options.remove("cloud_files");
    let defaults = WpsSyncOptions::from_config(&cfg).unwrap();
    assert!(!defaults.cloud_files);
    assert_eq!(defaults.conflict_policy, "copy");
    cfg.options.insert("cloud_files".into(), "true".into());
    assert!(WpsSyncOptions::from_config(&cfg).unwrap().cloud_files);
    cfg.options.insert("cloud_files".into(), "sometimes".into());
    assert!(WpsSyncOptions::from_config(&cfg).is_err());
    cfg.options.insert("cloud_files".into(), "false".into());
    for policy in ["latest", "local", "remote", "copy"] {
        cfg.options.insert("conflict_policy".into(), policy.into());
        assert_eq!(WpsSyncOptions::from_config(&cfg).unwrap().conflict_policy, policy);
    }
    cfg.options.insert("conflict_policy".into(), "overwrite-everything".into());
    assert!(WpsSyncOptions::from_config(&cfg).is_err());
}

fn conflict_copies(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    std::fs::read_dir(dir).unwrap().filter_map(|entry| entry.ok().map(|e| e.path())).filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.contains("(conflict copy "))).collect()
}

#[test]
fn conflict_policy_selects_local_remote_or_latest_without_creating_copies() {
    use std::time::{SystemTime, UNIX_EPOCH};
    let scenario = |policy: &str, remote_newer: bool, local_wins: bool, expect_copy: bool| {
        let mock = MockWps::start();
        let base = data(41, 600);
        let remote = data(42, 700);
        let local = data(43, 800);
        let id = mock.add_file(0, "doc.txt", &base);
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let state = temp.path().join("state");
        let mut cfg = config(&mock, false);
        cfg.options.insert("conflict_policy".into(), policy.into());
        let mut sync = WpsSync::open(&root, &state, &cfg).unwrap();
        sync.sync(true).unwrap();
        let path = root.join("Team").join("doc.txt");
        assert_eq!(std::fs::read(&path).unwrap(), base);
        if remote_newer {
            let future = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64 + 3600;
            mock.advance_clock(future);
        }
        mock.fixture_update(id, &remote);
        std::fs::write(&path, &local).unwrap();
        sync.sync(true).unwrap();
        let copies = conflict_copies(&root.join("Team"));
        if expect_copy {
            assert_eq!(policy, "copy");
            assert_eq!(copies.len(), 1, "copy policy keeps one conflict copy");
            assert_eq!(std::fs::read(&path).unwrap(), remote, "copy policy keeps remote canonical");
            assert_eq!(std::fs::read(&copies[0]).unwrap(), local);
        } else {
            assert!(copies.is_empty(), "conflict_policy={policy} must not create a conflict copy");
            if local_wins {
                assert_eq!(mock.content(id), local, "conflict_policy={policy} should upload local content over remote");
                assert_eq!(std::fs::read(&path).unwrap(), local);
            } else {
                assert_eq!(mock.content(id), remote, "conflict_policy={policy} should leave remote unchanged");
                assert_eq!(std::fs::read(&path).unwrap(), remote, "conflict_policy={policy} should download remote over local");
            }
            let commits = mock.commits().len();
            sync.sync(true).unwrap();
            assert_eq!(mock.commits().len(), commits, "the following {policy} pass must be idempotent");
        }
        assert!(mock.errors().is_empty(), "{:?}", mock.errors());
    };
    scenario("copy", false, false, true);
    scenario("local", false, true, false);
    scenario("remote", false, false, false);
    scenario("latest", false, true, false); // local edit now is newer than the 2023 remote timestamp
    scenario("latest", true, false, false); // remote timestamp deliberately newer than the local edit
}

#[test]
fn conflict_policy_local_resolves_initial_same_name_files_without_a_copy() {
    let mock = MockWps::start();
    let remote = data(51, 400);
    let local = data(52, 450);
    let id = mock.add_file(0, "doc.txt", &remote);
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    std::fs::create_dir_all(root.join("Team")).unwrap();
    std::fs::write(root.join("Team").join("doc.txt"), &local).unwrap();
    let mut cfg = config(&mock, false);
    cfg.options.insert("conflict_policy".into(), "local".into());
    let mut sync = WpsSync::open(&root, &temp.path().join("state"), &cfg).unwrap();
    sync.sync(true).unwrap();
    assert!(conflict_copies(&root.join("Team")).is_empty());
    assert_eq!(mock.content(id), local);
    assert_eq!(std::fs::read(root.join("Team").join("doc.txt")).unwrap(), local);
    assert!(mock.errors().is_empty(), "{:?}", mock.errors());
}

#[test]
fn native_event_status_returns_group_cursors_and_reports_api_errors() {
    let mock = MockWps::start();
    mock.set_event(GROUP, 1234);
    mock.set_event(9999, 77);
    let client = WpsClient::from_config(&config(&mock, false), None).unwrap();
    let latest = client.latest_group_events().unwrap();
    assert_eq!(latest.get(&GROUP).copied(), Some(1234));
    assert_eq!(latest.get(&9999).copied(), Some(77));
    assert_eq!(mock.event_requests(), 1);
    mock.set_event_error(true);
    let error = client.latest_group_events().unwrap_err();
    assert!(format!("{error:#}").contains("event status unavailable"), "{error:#}");
    assert!(mock.errors().is_empty(), "{:?}", mock.errors());
}

#[test]
fn signed_range_reads_use_fresh_urls_and_no_cookie_with_206_and_200_fallback() {
    let mock = MockWps::start();
    let content = data(1, 513);
    let id = mock.add_file(0, "blob.bin", &content);
    let client = WpsClient::from_config(&config(&mock, false), None).unwrap();
    assert!(client.read_range(GROUP, id, 0, 0).unwrap().is_empty());
    assert_eq!(client.read_range(GROUP, id, 100, 50).unwrap(), content[100..150]);
    let first = mock.blob_requests();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].status, 206);
    assert_eq!(first[0].range.as_deref(), Some("bytes=100-149"));
    assert_eq!(first[0].cookie, None, "signed storage URL must not receive the WPS cookie");
    assert_eq!(mock.download_url_requests(), 1);
    assert_eq!(client.read_range(GROUP, id, 500, 13).unwrap(), content[500..513]);
    assert_eq!(mock.download_url_requests(), 2, "every range fetch obtains a fresh signed URL");
    assert_eq!(client.read_range(GROUP, id, 0, 513).unwrap(), content);
    mock.set_force_200(true);
    assert_eq!(client.read_range(GROUP, id, 123, 77).unwrap(), content[123..200]);
    let requests = mock.blob_requests();
    assert_eq!(requests.last().unwrap().status, 200);
    assert!(requests.iter().all(|r| r.cookie.is_none()));
    assert_eq!(mock.download_url_requests(), 4);
    assert!(mock.errors().is_empty(), "{:?}", mock.errors());
}

/// Optional live probe against the real WPS API. It is ignored by default so
/// ordinary test runs stay offline. Point `CLOUDSYNC_WPS_LIVE_COOKIE_FILE` at a
/// temporary file containing a fresh Cookie header; the value is never printed.
#[test]
#[ignore = "requires a fresh real WPS session cookie in CLOUDSYNC_WPS_LIVE_COOKIE_FILE"]
fn live_wps_signed_range_read_matches_overlapping_ranges() {
    let path = std::env::var("CLOUDSYNC_WPS_LIVE_COOKIE_FILE").expect("CLOUDSYNC_WPS_LIVE_COOKIE_FILE is required");
    let cookie = std::fs::read_to_string(&path).expect("read WPS cookie file").trim().to_owned();
    assert!(!cookie.is_empty(), "WPS cookie file is empty");
    let mut options = BTreeMap::new();
    options.insert("cookie".into(), cookie);
    options.insert("scope".into(), "drive".into());
    let config = Config { backend: "wps".into(), options, credentials: BTreeMap::new() };
    let client = WpsClient::from_config(&config, None).unwrap();
    let spaces = client.list_spaces().expect("list live WPS spaces");
    let mut target = None;
    for space in &spaces {
        let children = client.list_children(space.group_id, 0).unwrap_or_default();
        if let Some(file) = children.into_iter().find(|f| !f.is_folder() && f.fsize >= 4096) {
            target = Some((space.group_id, file.id, file.fsize as u64));
            break;
        }
    }
    let (group, file, size) = target.expect("no non-empty regular file was available for a read-only live range probe");
    let first = client.read_range(group, file, 0, 256).expect("live WPS range 0-255");
    assert_eq!(first.len(), 256);
    let second = client.read_range(group, file, 64, 64).expect("live WPS range 64-127");
    assert_eq!(second, first[64..128], "overlapping live ranges must agree");
    println!("LIVE WPS RANGE OK group={group} file={file} file_size={size} ranges=256+64");
}

#[test]
fn native_event_hint_wakes_an_idle_agent_before_the_polling_interval() {
    use std::process::Stdio;
    use std::time::Instant;
    let mock = MockWps::start();
    let first = data(61, 300);
    mock.add_file(0, "first.txt", &first);
    mock.set_event(GROUP, 100);
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    std::fs::create_dir(&root).unwrap();
    let state = temp.path().join("state");
    let config_path = temp.path().join("wps-config.json");
    std::fs::write(&config_path, serde_json::to_vec(&config(&mock, false)).unwrap()).unwrap();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_cloudsync"))
        .arg("wps").arg("--root").arg(&root).arg("--state").arg(&state).arg("--storage").arg(&config_path).arg("--interval").arg("60")
        .stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let first_path = root.join("Team").join("first.txt");
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline && (!first_path.exists() || mock.event_requests() == 0) {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("agent exited before seeding the event cursor: {status}");
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(first_path.exists(), "initial full sync did not complete");
    assert!(mock.event_requests() >= 1, "agent did not seed the native event cursor after the first sync");
    // A different WPS client adds a file. With --interval 60 the next ordinary
    // poll would be far away; the native event hint must wake the agent early.
    let hinted = data(62, 420);
    mock.add_file(0, "hinted.txt", &hinted);
    mock.set_event(GROUP, 101);
    let changed = Instant::now();
    let hinted_path = root.join("Team").join("hinted.txt");
    let deadline = Instant::now() + Duration::from_secs(35);
    while Instant::now() < deadline && !hinted_path.exists() {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("agent exited before processing the event hint: {status}");
        }
        thread::sleep(Duration::from_millis(100));
    }
    let elapsed = changed.elapsed();
    assert!(hinted_path.exists(), "native event hint did not trigger a sync within 35s (interval is 60s)");
    assert!(elapsed < Duration::from_secs(35), "event-triggered sync took {elapsed:?}, expected well below the 60s interval");
    assert_eq!(std::fs::read(&hinted_path).unwrap(), hinted);
    assert!(mock.event_requests() >= 2, "agent did not poll native event status while idle");
    std::fs::write(state.join("stop.request"), b"1").unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("agent did not stop");
        }
        thread::sleep(Duration::from_millis(100));
    }
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("SYNC OK"), "stdout={stdout}");
    assert!(mock.errors().is_empty(), "{:?}", mock.errors());
}

#[cfg(windows)]
mod windows_cloud {
    use super::*;
    use std::fs;
    use std::path::{Path, PathBuf};

    fn live() -> bool {
        std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref() == Ok("1")
    }

    fn new_root(temp: &tempfile::TempDir, name: &str) -> (PathBuf, PathBuf) {
        let root = temp.path().join(name);
        fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let state = temp.path().join(format!("{name}-state"));
        (root, state)
    }

    struct Cleanup {
        root: PathBuf,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            if cloudsync::cloud::owned_root(&self.root).unwrap_or(false) {
                let _ = cloudsync::cloud::revert_tree(&self.root, true);
                let _ = cloudsync::cloud::unregister(&self.root);
            }
        }
    }

    fn placeholder_clean(path: &Path, name: &str) -> bool {
        cloudsync::cloud::placeholder_at(path, name).unwrap().is_some()
    }

    #[test]
    fn cloud_files_placeholders_hydrate_update_delete_and_conflict() {
        if !live() {
            return;
        }
        let mock = MockWps::start();
        let report = data(1, 9 * 1024 + 123);
        let notes = data(2, 700);
        let pof = data(3, 555);
        let guide = data(4, 4_200);
        let report_id = mock.add_file(0, "report.txt", &report);
        let notes_id = mock.add_file(0, "notes.txt", &notes);
        let pof_id = mock.add_file(0, "export.pof", &pof);
        let docs = mock.add_folder(0, "docs");
        let guide_id = mock.add_file(docs, "guide.txt", &guide);

        let temp = tempfile::tempdir().unwrap();
        let (root, state) = new_root(&temp, "wps-fod-live");
        let _cleanup = Cleanup { root: root.clone() };
        let cfg = config(&mock, true);
        let mut sync = WpsSync::open(&root, &state, &cfg).unwrap();
        sync.sync(true).unwrap();

        let team = root.join("Team");
        let report_path = team.join("report.txt");
        let notes_path = team.join("notes.txt");
        let guide_path = team.join("docs").join("guide.txt");
        let pof_path = team.join("export.pof");
        assert!(cloudsync::cloud::is_placeholder(&report_path));
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&report_path).unwrap(), Some(0));
        assert!(cloudsync::cloud::is_placeholder(&notes_path));
        assert!(cloudsync::cloud::is_placeholder(&guide_path), "remote-only nested files are placeholders too");
        assert!(!cloudsync::cloud::is_placeholder(&pof_path), ".pof converted files stay ordinary");
        assert_eq!(fs::read(&pof_path).unwrap(), pof);
        assert_eq!(mock.blob_body_downloads(), 1, "creating placeholders must not download regular files");
        assert!(mock.blob_requests().iter().all(|r| r.file_id == pof_id));
        assert!(mock.errors().is_empty(), "{:?}", mock.errors());

        // Crash recovery: a clean placeholder whose baseline row was lost is
        // adopted from its matching remote revision, not treated as a conflict.
        {
            let db = rusqlite::Connection::open(state.join("wps-sync.db")).unwrap();
            assert_eq!(db.execute("DELETE FROM wps_base WHERE path=?1", ["Team/notes.txt"]).unwrap(), 1);
        }
        let before = mock.blob_requests().len();
        sync.sync(true).unwrap();
        assert!(cloudsync::cloud::is_placeholder(&notes_path));
        assert_eq!(mock.blob_requests().len(), before, "adopting an orphaned clean placeholder must not download");
        assert!(conflict_copies(&team).is_empty(), "adopting a clean placeholder must not create a conflict copy");

        // Reading hydrates through the range callback.
        assert_eq!(fs::read(&report_path).unwrap(), report);
        let ranges: Vec<BlobRequest> = mock.blob_requests().into_iter().filter(|r| r.file_id == report_id && r.range.is_some()).collect();
        assert!(!ranges.is_empty(), "Cloud Filter must fetch ranges for the hydrated file");
        assert!(ranges.iter().all(|r| r.cookie.is_none()), "range callbacks must not send WPS cookies to storage");
        assert!(mock.download_url_requests() >= ranges.len() as u32, "each range request gets a fresh signed URL");
        assert!(cloudsync::cloud::placeholder_on_disk_bytes(&report_path).unwrap().unwrap() > 0);

        // An unchanged pass does not download or update placeholders.
        let before = mock.blob_requests().len();
        sync.sync(true).unwrap();
        assert_eq!(mock.blob_requests().len(), before);
        assert!(cloudsync::cloud::is_placeholder(&report_path));

        // Remote change of a clean (here hydrated) placeholder updates its
        // identity and size in place, then dehydrates it again.
        let report_v2 = data(5, 6 * 1024 + 7);
        mock.fixture_update(report_id, &report_v2);
        let before = mock.blob_requests().len();
        sync.sync(true).unwrap();
        assert!(cloudsync::cloud::is_placeholder(&report_path));
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&report_path).unwrap(), Some(0), "clean placeholder update must dehydrate without hydrating");
        assert_eq!(mock.blob_requests().len(), before, "placeholder update must not download the file");
        assert_eq!(fs::read(&report_path).unwrap(), report_v2);

        // Remote change of a never-read, offline placeholder.
        let notes_v2 = data(6, 900);
        mock.fixture_update(notes_id, &notes_v2);
        let before_urls = mock.download_url_requests();
        let before = mock.blob_requests().len();
        sync.sync(true).unwrap();
        assert_eq!(mock.download_url_requests(), before_urls, "no signed download URL is needed for an in-place placeholder update");
        assert_eq!(mock.blob_requests().len(), before);
        assert!(cloudsync::cloud::is_placeholder(&notes_path));
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&notes_path).unwrap(), Some(0));
        assert_eq!(fs::read(&notes_path).unwrap(), notes_v2);

        // Remote delete of a clean placeholder removes it via Cloud Filter, not by downloading.
        let before = mock.blob_requests().len();
        mock.fixture_delete(guide_id);
        sync.sync(true).unwrap();
        assert!(!guide_path.exists(), "deleted remote placeholder should be removed locally");
        assert!(!cloudsync::cloud::is_placeholder(&guide_path));
        assert_eq!(mock.blob_requests().len(), before);
        // The deleted path is no longer reported and the pass stays stable.
        sync.sync(true).unwrap();
        assert!(!guide_path.exists());

        // Remote rename updates the placeholder identity without downloading.
        let before = mock.blob_requests().len();
        mock.fixture_rename(notes_id, "notes-renamed.txt");
        sync.sync(true).unwrap();
        let renamed = team.join("notes-renamed.txt");
        assert!(!notes_path.exists());
        assert!(renamed.exists());
        assert!(cloudsync::cloud::is_placeholder(&renamed));
        assert!(placeholder_clean(&renamed, "notes-renamed.txt"), "renamed handler placeholder should still be recognized as clean");
        assert_eq!(mock.blob_requests().len(), before, "remote rename should not need data");
        assert_eq!(fs::read(&renamed).unwrap(), notes_v2);

        // Local rename of a placeholder calls WPS rename and re-identifies the
        // placeholder in place; no upload or download is needed.
        let move_content = data(13, 1_500);
        let move_id = mock.add_file(0, "local-rename.txt", &move_content);
        sync.sync(true).unwrap();
        let move_old = team.join("local-rename.txt");
        let move_new = team.join("local-renamed.txt");
        assert!(cloudsync::cloud::is_placeholder(&move_old));
        let before = mock.blob_requests().len();
        fs::rename(&move_old, &move_new).unwrap();
        sync.sync(true).unwrap();
        assert!(!move_old.exists());
        assert!(move_new.exists());
        assert_eq!(mock.node_name(move_id).as_deref(), Some("local-renamed.txt"), "local rename must use WPS rename on the same file id");
        assert!(cloudsync::cloud::is_placeholder(&move_new));
        assert!(placeholder_clean(&move_new, "Team/local-renamed.txt"));
        assert_eq!(mock.blob_requests().len(), before, "local rename must not download or upload content");
        assert_eq!(fs::read(&move_new).unwrap(), move_content);

        // Local edit on a placeholder: write marks it dirty; the next pass
        // uploads the actual content and either re-marks it clean or restores
        // an ordinary file. A real-hash baseline is never left for a clean
        // placeholder, so a following pass is stable.
        let local_edit = data(7, 1_234);
        fs::write(&report_path, &local_edit).unwrap();
        let before_commits = mock.commits().len();
        sync.sync(true).unwrap();
        assert_eq!(mock.content(report_id), local_edit, "local placeholder edit must be uploaded");
        assert_eq!(mock.commits().len(), before_commits + 1);
        assert_eq!(fs::read(&report_path).unwrap(), local_edit);
        let remark_clean = placeholder_clean(&report_path, "report.txt");
        println!("local placeholder edit after upload: clean placeholder = {remark_clean}");
        let after_commit = mock.commits().len();
        sync.sync(true).unwrap();
        assert_eq!(mock.commits().len(), after_commit, "post-upload pass must be idempotent");
        assert_eq!(fs::read(&report_path).unwrap(), local_edit);

        // Remote update after the local edit: placeholders update in place,
        // an ordinary fallback file is replaced by a verified download.
        let report_v3 = data(8, 1_100);
        mock.fixture_update(report_id, &report_v3);
        let before = mock.blob_requests().len();
        sync.sync(true).unwrap();
        if remark_clean {
            assert!(cloudsync::cloud::is_placeholder(&report_path));
            assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&report_path).unwrap(), Some(0));
            assert_eq!(mock.blob_requests().len(), before);
        }
        assert_eq!(fs::read(&report_path).unwrap(), report_v3);

        // Conflict on a locally edited placeholder: canonical remote stays at
        // the original path; the local edit is preserved as a conflict copy
        // and uploaded on the following pass. Nothing loops afterwards.
        let conflict_base = data(9, 800);
        let conflict_id = mock.add_file(0, "conflict.txt", &conflict_base);
        sync.sync(true).unwrap();
        let conflict_path = team.join("conflict.txt");
        assert!(cloudsync::cloud::is_placeholder(&conflict_path));
        let remote_edit = data(10, 950);
        let local_edit = data(11, 777);
        mock.fixture_update(conflict_id, &remote_edit);
        fs::write(&conflict_path, &local_edit).unwrap();
        sync.sync(true).unwrap();
        assert_eq!(fs::read(&conflict_path).unwrap(), remote_edit, "remote version stays canonical at the original path");
        let mut copies: Vec<PathBuf> = fs::read_dir(&team).unwrap().filter_map(|entry| entry.ok().map(|e| e.path())).filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("conflict (conflict copy "))).collect();
        assert_eq!(copies.len(), 1, "local placeholder edit should be preserved as one conflict copy");
        let copy = copies.pop().unwrap();
        assert_eq!(fs::read(&copy).unwrap(), local_edit);
        let before_commits = mock.commits().len();
        sync.sync(true).unwrap();
        assert_eq!(mock.commits().len(), before_commits + 1, "conflict copy is uploaded on the next pass");
        let copy_name = copy.file_name().unwrap().to_str().unwrap().to_owned();
        let uploaded_copy = lock(&mock.state).nodes.values().find(|n| n.parent_id == 0 && n.name == copy_name).cloned().expect("uploaded conflict copy");
        assert_eq!(uploaded_copy.content, local_edit);
        let after = mock.commits().len();
        sync.sync(true).unwrap();
        assert_eq!(mock.commits().len(), after, "conflict upload pass must be stable");
        assert_eq!(fs::read(&conflict_path).unwrap(), remote_edit);
        assert_eq!(mock.content(conflict_id), remote_edit);

        // Remote update of an excluded converted type remains an ordinary download.
        let pof_v2 = data(12, 640);
        mock.fixture_update(pof_id, &pof_v2);
        sync.sync(true).unwrap();
        assert_eq!(fs::read(&pof_path).unwrap(), pof_v2);
        assert!(!cloudsync::cloud::is_placeholder(&pof_path));

        // Live detach restores every remaining placeholder and removes the root.
        let pre_detach = fs::read(&conflict_path).unwrap();
        sync.detach().unwrap();
        assert!(!cloudsync::cloud::owned_root(&root).unwrap());
        assert!(!cloudsync::cloud::is_placeholder(&conflict_path));
        assert!(!cloudsync::cloud::is_placeholder(&report_path));
        assert!(!cloudsync::cloud::is_placeholder(&renamed));
        assert_eq!(fs::read(&conflict_path).unwrap(), pre_detach);
        assert_eq!(fs::read(&renamed).unwrap(), notes_v2);
        assert!(mock.errors().is_empty(), "{:?}", mock.errors());
    }

    #[test]
    fn wps_detach_restores_offline_placeholders_without_a_running_agent() {
        if !live() {
            return;
        }
        let mock = MockWps::start();
        let content = data(21, 5_500);
        mock.add_file(0, "offline.txt", &content);
        let temp = tempfile::tempdir().unwrap();
        let (root, state) = new_root(&temp, "wps-fod-detach");
        let _cleanup = Cleanup { root: root.clone() };
        let cfg = config(&mock, true);
        let config_path = temp.path().join("wps-config.json");
        fs::write(&config_path, serde_json::to_vec(&cfg).unwrap()).unwrap();
        let mut sync = WpsSync::open(&root, &state, &cfg).unwrap();
        sync.sync(true).unwrap();
        let offline_path = root.join("Team").join("offline.txt");
        assert!(cloudsync::cloud::is_placeholder(&offline_path));
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&offline_path).unwrap(), Some(0));
        // Simulate the agent stopping while online-only placeholders remain.
        drop(sync);
        assert!(cloudsync::cloud::owned_root(&root).unwrap());
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_cloudsync"))
            .arg("wps-detach").arg("--root").arg(&root).arg("--state").arg(&state).arg("--storage").arg(&config_path)
            .env_remove("CLOUDSYNC_WPS_COOKIE")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "wps-detach failed: stdout={stdout} stderr={stderr}");
        assert!(stdout.contains("DETACH OK"), "stdout={stdout} stderr={stderr}");
        assert!(!cloudsync::cloud::owned_root(&root).unwrap());
        assert!(!cloudsync::cloud::is_placeholder(&offline_path));
        assert_eq!(fs::read(&offline_path).unwrap(), content);
        assert!(mock.blob_requests().iter().any(|r| r.range.is_some() && r.cookie.is_none()));
        assert!(mock.errors().is_empty(), "{:?}", mock.errors());
        // A second detach with no registration is an idempotent success.
        let again = std::process::Command::new(env!("CARGO_BIN_EXE_cloudsync"))
            .arg("wps-detach").arg("--root").arg(&root).arg("--state").arg(&state).arg("--storage").arg(&config_path)
            .env_remove("CLOUDSYNC_WPS_COOKIE")
            .output()
            .unwrap();
        assert!(again.status.success(), "{}", String::from_utf8_lossy(&again.stderr));
        assert!(String::from_utf8_lossy(&again.stdout).contains("DETACH OK"));
    }

    #[test]
    fn wps_agent_run_handles_detach_request_and_restores_files() {
        if !live() {
            return;
        }
        use std::process::Stdio;
        use std::time::Instant;
        let mock = MockWps::start();
        let content = data(31, 3_000);
        mock.add_file(0, "online.txt", &content);
        let temp = tempfile::tempdir().unwrap();
        let (root, state) = new_root(&temp, "wps-fod-agent");
        let _cleanup = Cleanup { root: root.clone() };
        let cfg = config(&mock, true);
        let config_path = temp.path().join("wps-config.json");
        fs::write(&config_path, serde_json::to_vec(&cfg).unwrap()).unwrap();
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_cloudsync"))
            .arg("wps").arg("--root").arg(&root).arg("--state").arg(&state).arg("--storage").arg(&config_path).arg("--interval").arg("10")
            .stdout(Stdio::piped()).stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let online = root.join("Team").join("online.txt");
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if online.exists() && cloudsync::cloud::is_placeholder(&online) {
                break;
            }
            if let Some(status) = child.try_wait().unwrap() {
                panic!("WPS agent exited before creating a placeholder: {status}");
            }
            thread::sleep(Duration::from_millis(100));
        }
        assert!(online.exists() && cloudsync::cloud::is_placeholder(&online), "persistent WPS agent did not create the placeholder");
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&online).unwrap(), Some(0));
        fs::write(state.join("detach.request"), b"1").unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() > deadline {
                let _ = child.kill();
                panic!("WPS agent did not process detach.request");
            }
            thread::sleep(Duration::from_millis(100));
        }
        let output = child.wait_with_output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "agent failed: stdout={stdout} stderr={stderr}");
        assert!(stdout.contains("SYNC OK"), "agent did not complete a sync: stdout={stdout} stderr={stderr}");
        assert!(stdout.contains("DETACH START") && stdout.contains("DETACH OK"), "stdout={stdout} stderr={stderr}");
        assert!(!cloudsync::cloud::owned_root(&root).unwrap());
        assert!(!cloudsync::cloud::is_placeholder(&online));
        assert_eq!(fs::read(&online).unwrap(), content);
        assert!(mock.errors().is_empty(), "{:?}", mock.errors());
    }
}
