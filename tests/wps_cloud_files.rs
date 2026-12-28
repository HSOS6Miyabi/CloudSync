//! WPS Files-On-Demand tests.
//! Upload cases need --features owned-wps-loopback-fixture. Only the owned
//! listener may receive object writes. Ordinary configured URLs must fail closed.
//!
//! `read_range` is covered by an ordinary loopback HTTP fake. The Cloud Filter
//! lifecycle needs the Windows filter driver and a real NTFS workspace, so it
//! runs when `CLOUDSYNC_CFAPI_TEST=1` (matching tests/sync.rs). The fake WPS
//! server implements the small authenticated API surface the client uses.

use cloudsync::remote_store::Config;
use cloudsync::wps::{WpsClient, WpsSync, WpsSyncOptions};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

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
    login_userid: i64,
    download_url_requests: u32,
    blob_requests: Vec<BlobRequest>,
    pending: BTreeMap<String, PendingUpload>,
    commits: Vec<(i64, String, i64)>,
    events: BTreeMap<i64, i64>,
    event_requests: u32,
    event_error: bool,
    list_page_size: Option<usize>,
    list_overlap: bool,
    list_empty_nonterminal: bool,
    list_repeat_offset_at: Option<i64>,
    list_missing_next: bool,
    list_requests: u32,
    omit_content_range: bool,
    delete_report_failed: bool,
    delete_ignored: bool,
    delete_requests: u32,
    blob_full_206: bool,
    blob_truncate: bool,
    blob_corrupt: bool,
    bump_revision_on_blob: Option<i64>,
    blob_response_delay_ms: u64,
    upload_response_delay_ms: u64,
    upload_read_delay_ms: u64,
    observation_gate: Option<Arc<ObservationGate>>,
    commit_bad_fsha: bool,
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
            login_userid: 1662033382i64,
            download_url_requests: 0,
            blob_requests: Vec::new(),
            pending: BTreeMap::new(),
            commits: Vec::new(),
            events: BTreeMap::new(),
            event_requests: 0,
            event_error: false,
            list_page_size: None,
            list_overlap: false,
            list_empty_nonterminal: false,
            list_repeat_offset_at: None,
            list_missing_next: false,
            list_requests: 0,
            omit_content_range: false,
            delete_report_failed: false,
            delete_ignored: false,
            delete_requests: 0,
            blob_full_206: false,
            blob_truncate: false,
            blob_corrupt: false,
            bump_revision_on_blob: None,
            blob_response_delay_ms: 0,
            upload_response_delay_ms: 0,
            upload_read_delay_ms: 0,
            observation_gate: None,
            commit_bad_fsha: false,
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

// Test harness only. A supervisor may acknowledge a named observation stage
// through this test process's stdin. No command drives product state; every
// wait has a fixed deadline and a missed acknowledgement is visual HOLD.
struct ObservationGate {
    commands: Mutex<Option<std::sync::mpsc::Receiver<String>>>,
    incomplete: AtomicBool,
    upload_waited: AtomicBool,
    upload_held: AtomicBool,
    native_during_hold: AtomicBool,
}

impl ObservationGate {
    fn new(commands: std::sync::mpsc::Receiver<String>) -> Self {
        Self {
            commands: Mutex::new(Some(commands)),
            incomplete: AtomicBool::new(false),
            upload_waited: AtomicBool::new(false),
            upload_held: AtomicBool::new(false),
            native_during_hold: AtomicBool::new(false),
        }
    }

    fn from_stdin() -> Arc<Self> {
        use std::io::BufRead;
        let (tx,rx)=std::sync::mpsc::sync_channel(8);
        // The input helper is intentionally detached: the exact isolated test
        // process may exit even if its supervisor keeps the stdin pipe open.
        thread::spawn(move || {
            for line in std::io::stdin().lock().lines() {
                let Ok(line)=line else {break};
                if tx.send(line).is_err(){break;}
            }
        });
        Arc::new(Self::new(rx))
    }

    fn wait(&self,stage:&str,budget:Duration)->bool {
        let deadline=Instant::now()+budget;
        let expected=format!("continue {stage}");
        eprintln!("OBSERVE_READY {stage} (bounded)");
        // Take the test receiver briefly, then release the mutex before
        // waiting. Stage ownership is sequential, including the body gate.
        let commands=self.commands.lock().unwrap().take();
        let acknowledged=if let Some(commands)=commands {
            let acknowledged=loop {
                let Some(remaining)=deadline.checked_duration_since(Instant::now()) else {break false};
                match commands.recv_timeout(remaining) {
                    Ok(command) if command==expected=>break true,
                    Ok(_)=>{},
                    Err(_)=>break false,
                }
            };
            *self.commands.lock().unwrap()=Some(commands);
            acknowledged
        }else{false};
        if acknowledged{
            eprintln!("OBSERVE_ACK {stage}");
            return true;
        }
        self.incomplete.store(true,Ordering::SeqCst);
        eprintln!("VISUAL_HOLD {stage}: acknowledgement unavailable");
        false
    }
}

#[test]
fn owned_observation_gate_requires_exact_stage_and_releases_on_timeout() {
    let (tx,rx)=std::sync::mpsc::channel();
    let gate=ObservationGate::new(rx);
    tx.send("continue other".to_owned()).unwrap();
    tx.send("continue excluded".to_owned()).unwrap();
    assert!(gate.wait("excluded",Duration::from_secs(1)));
    assert!(!gate.incomplete.load(Ordering::SeqCst));
    tx.send("continue excluded".to_owned()).unwrap();
    assert!(!gate.wait("rename",Duration::from_millis(10)));
    assert!(gate.incomplete.load(Ordering::SeqCst));
    tx.send("continue rename".to_owned()).unwrap();
    tx.send("continue close".to_owned()).unwrap();
    assert!(gate.wait("close",Duration::from_secs(1)));
    assert!(gate.incomplete.load(Ordering::SeqCst));
    drop(tx);
    assert!(!gate.wait("eof",Duration::from_secs(1)));
}

struct MockWps {
    #[cfg(feature = "owned-wps-loopback-fixture")]
    fixture_listener: TcpListener,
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
        #[cfg(feature = "owned-wps-loopback-fixture")]
        let fixture_listener = listener.try_clone().expect("retain owned mock WPS listener");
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
        Self {
            #[cfg(feature = "owned-wps-loopback-fixture")]
            fixture_listener,
            addr, state, stop, join: Some(join),
        }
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
    fn set_login_userid(&self, value: i64) {
        lock(&self.state).login_userid = value;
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
    fn configure_list(&self, page_size: usize, overlap: bool) {
        let mut st = lock(&self.state);
        st.list_page_size = Some(page_size);
        st.list_overlap = overlap;
    }
    fn break_list(&self, empty_nonterminal: bool, repeat_offset_at: Option<i64>, missing_next: bool) {
        let mut st = lock(&self.state);
        st.list_empty_nonterminal = empty_nonterminal;
        st.list_repeat_offset_at = repeat_offset_at;
        st.list_missing_next = missing_next;
    }
    fn list_requests(&self) -> u32 {
        lock(&self.state).list_requests
    }
    fn set_omit_content_range(&self, value: bool) {
        lock(&self.state).omit_content_range = value;
    }
    fn set_delete_behavior(&self, report_failed: bool, ignored: bool) {
        let mut st = lock(&self.state);
        st.delete_report_failed = report_failed;
        st.delete_ignored = ignored;
    }
    fn set_blob_behavior(&self, full_206: bool, truncate: bool, corrupt: bool) {
        let mut st = lock(&self.state);
        st.blob_full_206 = full_206;
        st.blob_truncate = truncate;
        st.blob_corrupt = corrupt;
    }
    fn set_blob_response_delay(&self, delay_ms: u64) {
        lock(&self.state).blob_response_delay_ms = delay_ms;
    }
    fn set_upload_response_delay(&self, delay_ms:u64){
        lock(&self.state).upload_response_delay_ms=delay_ms;
    }
    fn set_upload_read_delay(&self,delay_ms:u64){
        lock(&self.state).upload_read_delay_ms=delay_ms;
    }
    fn set_commit_bad_fsha(&self, value: bool) {
        lock(&self.state).commit_bad_fsha = value;
    }
    fn shared(&self) -> Arc<Mutex<State>> {
        Arc::clone(&self.state)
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
    declared_length: Option<usize>,
}

impl HttpResponse {
    fn json(status: u16, value: Value) -> Self {
        Self { status, headers: vec![("Content-Type".into(), "application/json".into())], body: value.to_string().into_bytes(), declared_length: None }
    }
    fn ok() -> Self {
        Self::json(200, json!({"result": "ok"}))
    }
    fn bytes(status: u16, body: Vec<u8>) -> Self {
        Self { status, headers: vec![("Content-Type".into(), "application/octet-stream".into())], body, declared_length: None }
    }
    fn with_header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_owned(), value.into()));
        self
    }
    fn with_declared_length(mut self, length: usize) -> Self {
        self.declared_length = Some(length);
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

fn read_request(stream: &mut TcpStream,upload_delay_ms:u64,observation:Option<&ObservationGate>) -> std::io::Result<Option<HttpRequest>> {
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
        // Only the exact synthetic 8 MiB PUT in the opted-in owned fixture.
        // This is real TCP backpressure, not a synthetic Shell progress write.
        if method=="PUT"&&path.starts_with("/upload/")&&content_length==8*1024*1024&&body.len()>=64*1024&&body.len()<content_length{
            if let Some(gate)=observation {
                // The only mock listener thread processes requests serially.
                if !gate.upload_waited.load(Ordering::SeqCst) {
                    // SDK request explicitly allows 600 seconds (client.rs);
                    // the fixture read timeout is 30 seconds. Keep this
                    // one-shot pause much shorter than either.
                    gate.upload_held.store(true,Ordering::SeqCst);
                    gate.upload_waited.store(true,Ordering::SeqCst);
                    gate.wait("upload",Duration::from_secs(8));
                    gate.upload_held.store(false,Ordering::SeqCst);
                }
            }
        }
        if upload_delay_ms>0&&path.starts_with("/upload/"){
            thread::sleep(Duration::from_millis(upload_delay_ms));
        }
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
    let declared = response.declared_length.unwrap_or(response.body.len());
    out.extend_from_slice(format!("HTTP/1.1 {} {}\r\nContent-Length: {declared}\r\nConnection: close\r\n", response.status, reason).as_bytes());
    for (name, value) in &response.headers {
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&response.body);
    stream.write_all(&out)?;
    stream.flush()
}

fn serve(mut stream: TcpStream, state: &Arc<Mutex<State>>) -> std::io::Result<()> {
    let (upload_delay,observation)={
        let st=lock(state);
        (st.upload_read_delay_ms,st.observation_gate.clone())
    };
    // Do not hold the mock State mutex across the observation pause.
    let Some(request) = read_request(&mut stream,upload_delay,observation.as_deref())? else { return Ok(()) };
    let response = handle(state, &request);
    if request.path.starts_with("/blob/") {
        // Deterministically race the selected revision after constructing
        // the bytes but before allowing the client to receive them.
        let delay = {
            let mut st=lock(state);
            if let Some(id)=st.bump_revision_on_blob.take() {
                st.nodes.get_mut(&id).unwrap().fver+=1;
            }
            st.blob_response_delay_ms
        };
        if delay > 0 {
            thread::sleep(Duration::from_millis(delay));
        }
    }else if request.path.starts_with("/upload/"){
        let delay=lock(state).upload_response_delay_ms;
        if delay>0{thread::sleep(Duration::from_millis(delay));}
    }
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
            let status = if st.blob_full_206 { 206 } else { 200 };
            let total = node.content.len();
            let mut body = node.content;
            if st.blob_corrupt && !body.is_empty() {
                body[0] ^= 0xff;
            }
            let mut declared = None;
            if st.blob_truncate {
                declared = Some(body.len());
                body.truncate(body.len() / 2);
            }
            let served = body.len();
            st.blob_requests.push(BlobRequest { file_id, range, cookie, status });
            let mut response = HttpResponse::bytes(status, body);
            if let Some(length) = declared {
                response = response.with_declared_length(length);
            }
            if status == 206 {
                response = response.with_header("Content-Range", format!("bytes 0-{}/{total}", served.saturating_sub(1)));
            }
            return response;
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
        let response = HttpResponse::bytes(206, node.content[start..=end].to_vec());
        return if st.omit_content_range { response } else { response.with_header("Content-Range", format!("bytes {start}-{end}/{total}")) };
    }
    if let Some(token) = path.strip_prefix("/upload/") {
        #[cfg(feature = "owned-wps-loopback-fixture")]
        if req.method != "PUT" || req.header("cookie").is_some() {
            st.protocol_errors.push("expected cookie-free object PUT".into());
            return HttpResponse::json(400, json!({"error": "invalid object request"}));
        }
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
        ("GET", ["api", "v3", "islogin"]) => HttpResponse::json(200, json!({"result": "ok", "userid": st.login_userid, "companyid": 0, "is_company_account": false, "is_plus": false, "loginmode": "normal"})),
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
            st.list_requests += 1;
            let all: Vec<Node> = {
                let mut nodes: Vec<Node> = st.nodes.values().filter(|n| n.parent_id == parent).cloned().collect();
                nodes.sort_by_key(|n| n.id);
                nodes
            };
            let offset: usize = req.query("offset").and_then(|v| v.parse().ok()).unwrap_or(0);
            let requested: usize = req.query("count").and_then(|v| v.parse().ok()).unwrap_or(200);
            let page_size = st.list_page_size.unwrap_or(requested).max(1);
            if st.list_empty_nonterminal {
                return HttpResponse::json(200, json!({"result": "ok", "files": [], "next_offset": offset as i64 + 1}));
            }
            if st.list_missing_next {
                let end = (offset + page_size).min(all.len());
                let files: Vec<Value> = all[offset.min(all.len())..end].iter().map(Node::listing_json).collect();
                return HttpResponse::json(200, json!({"result": "ok", "files": files}));
            }
            let end = (offset + page_size).min(all.len());
            let files: Vec<Value> = all[offset.min(all.len())..end].iter().map(Node::listing_json).collect();
            if st.list_repeat_offset_at == Some(offset as i64) {
                return HttpResponse::json(200, json!({"result": "ok", "files": files, "next_offset": offset as i64}));
            }
            let next = if end < all.len() { if st.list_overlap { (end - 1) as i64 } else { end as i64 } } else { -1 };
            HttpResponse::json(200, json!({"result": "ok", "files": files, "next_offset": next}))
        }
        ("GET", ["api", "v5", "groups", group, "files", file_id, "download"]) if *group == GROUP.to_string() => {
            let Some(id) = parse_file_id(file_id) else { return HttpResponse::json(400, json!({"error": "file id"})) };
            if !st.nodes.get(&id).is_some_and(|n| !n.is_folder) {
                return HttpResponse::json(404, json!({"error": "file"}));
            }
            st.download_url_requests += 1;
            let nonce = st.download_url_requests;
            let url = if cfg!(feature = "owned-wps-loopback-fixture") && req.header("cookie").unwrap_or("").contains("kso_sid=fixture-fixed") {
                format!("http://{}/blob/{id}", st.addr)
            } else {
                format!("http://{}/blob/{id}?sig=fresh-{nonce}", st.addr)
            };
            HttpResponse::json(200, json!({"result": "ok", "url": url}))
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
        ("GET", ["api", "v5", "files", "rapidupload"]) => HttpResponse::json(403, json!({"result": "fileNotExists", "msg": "not cached"})),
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
            #[cfg(feature = "owned-wps-loopback-fixture")]
            if body_i64(&body, "file_id")? != id || body_i64(&body, "fileid")? != id
                || body_i64(&body, "file_version")? != node.fver || body_i64(&body, "fver")? != node.fver
                || body_str(&body, "file_sha1")? != node.fsha()
            {
                return Err(format!("update preconditions differ from file {id}"));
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
        "response": {
            "expect_code": [200],
            "args_etag": if cfg!(feature = "owned-wps-loopback-fixture") { "header.ETag" } else { "etag" },
            "args_key": if cfg!(feature = "owned-wps-loopback-fixture") { "header.x-obs-save-key" } else { "" },
        },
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
    #[cfg(feature = "owned-wps-loopback-fixture")]
    if body_str(&body, "store")? != "ks3" || body_str(&body, "key")? != pending.sha1
        || body_str(&body, "storekey")? != pending.sha1
    {
        return Err("commit store or object keys differ from upload ticket".into());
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
    let mut info = st.nodes.get(&id).expect("node").metadata_json();
    if st.commit_bad_fsha {
        info["fsha"] = json!("0".repeat(40));
    }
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
    st.delete_requests += 1;
    let body = json_body(req)?;
    let ids: Vec<i64> = body.get("fileids").and_then(Value::as_array).ok_or("fileids missing")?.iter().filter_map(Value::as_i64).collect();
    if ids.is_empty() {
        return Err("fileids is empty".into());
    }
    if st.delete_report_failed {
        return Ok(HttpResponse::json(200, json!({"result": "ok", "failed": [{"id": ids[0], "msg": "busy"}]})));
    }
    if st.delete_ignored {
        return Ok(HttpResponse::ok());
    }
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

fn baseline_paths(state: &std::path::Path) -> Vec<String> {
    let db = rusqlite::Connection::open(state.join("wps-sync.db")).unwrap();
    let mut query = db.prepare("SELECT path FROM wps_base ORDER BY path").unwrap();
    query.query_map([], |row| row.get::<_, String>(0)).unwrap().map(|row| row.unwrap()).collect()
}

#[test]
fn remote_excluded_and_hidden_items_are_untouched_and_not_baselined() {
    let mock = MockWps::start();
    let keep = mock.add_file(0, "keep.txt", &data(71, 300));
    let temp = mock.add_file(0, "notes.tmp", &data(72, 120));
    let docs = mock.add_folder(0, "docs");
    let guide = mock.add_file(docs, "guide.txt", &data(73, 400));
    let hidden = mock.add_file(0, ".hidden.txt", &data(74, 90));
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    std::fs::create_dir(&root).unwrap();
    let state = dir.path().join("state");
    let mut sync = WpsSync::open(&root, &state, &config(&mock, false)).unwrap();
    sync.sync(true).unwrap();
    let team = root.join("Team");
    assert_eq!(std::fs::read(team.join("keep.txt")).unwrap(), data(71, 300));
    assert!(team.join("docs").join("guide.txt").exists());
    assert!(!team.join("notes.tmp").exists(), "default *.tmp exclusion must not download remotely");
    assert!(!team.join(".hidden.txt").exists(), "dot-prefixed remote entries stay cloud-only");
    let baseline = baseline_paths(&state);
    assert!(baseline.iter().any(|p| p == "Team/keep.txt"));
    assert!(baseline.iter().any(|p| p == "Team/docs/guide.txt"));
    assert!(!baseline.iter().any(|p| p.contains("notes.tmp") || p.contains(".hidden")), "{baseline:?}");
    // A second pass must not turn the skipped remote items into remote deletions.
    sync.sync(true).unwrap();
    assert_eq!(mock.content(temp), data(72, 120));
    assert_eq!(mock.content(hidden), data(74, 90));
    assert_eq!(mock.content(keep), data(71, 300));
    assert!(!team.join("notes.tmp").exists());

    // Excluding an already-synced directory leaves both sides untouched and
    // removes its baseline rows. Re-including later reconciles equal content
    // without a conflict copy.
    std::fs::write(state.join("exclusions.txt"), "Team/docs\n").unwrap();
    sync.sync(true).unwrap();
    assert_eq!(std::fs::read(team.join("docs").join("guide.txt")).unwrap(), data(73, 400), "excluded local tree stays untouched");
    assert_eq!(mock.content(guide), data(73, 400), "excluded remote tree stays untouched");
    assert!(!baseline_paths(&state).iter().any(|p| p.starts_with("Team/docs")), "{:?}", baseline_paths(&state));
    std::fs::write(state.join("exclusions.txt"), "").unwrap();
    sync.sync(true).unwrap();
    assert_eq!(std::fs::read(team.join("docs").join("guide.txt")).unwrap(), data(73, 400));
    assert_eq!(mock.content(guide), data(73, 400));
    assert!(conflict_copies(&team).is_empty(), "re-included equal content must not create a conflict copy");
    assert!(mock.errors().is_empty(), "{:?}", mock.errors());
}

#[test]
fn pagination_dedupes_overlaps_requires_terminal_marker_and_enforces_budget() {
    let mock = MockWps::start();
    let client = WpsClient::from_config(&config(&mock, false), None).unwrap();
    for index in 0..5 {
        mock.add_file(0, &format!("f{index}.txt"), &data(80 + index, 10 + index as usize));
    }
    mock.configure_list(2, false);
    let files = client.list_children(GROUP, 0).unwrap();
    assert_eq!(files.len(), 5);
    assert_eq!(mock.list_requests(), 3, "5 items at 2/page need 3 terminal pages");
    mock.configure_list(2, true);
    let before = mock.list_requests();
    let files = client.list_children(GROUP, 0).unwrap();
    assert_eq!(files.len(), 5, "overlapping pages must be de-duplicated by file id");
    assert_eq!(files.iter().map(|file| file.id).collect::<BTreeSet<_>>().len(), 5);
    assert!(mock.list_requests() - before > 3, "overlapping pagination must actually be exercised");

    mock.configure_list(2, false);
    mock.break_list(true, None, false);
    let error = client.list_children(GROUP, 0).unwrap_err();
    assert!(format!("{error:#}").contains("empty non-terminal page"), "{error:#}");
    mock.break_list(false, Some(2), false);
    let error = client.list_children(GROUP, 0).unwrap_err();
    assert!(format!("{error:#}").contains("repeated pagination offset 2"), "{error:#}");
    mock.break_list(false, None, true);
    let error = client.list_children(GROUP, 0).unwrap_err();
    assert!(format!("{error:#}").contains("omitted next_offset"), "{error:#}");
    mock.break_list(false, None, false);

    // More than 100 pages must succeed; exceeding the 500-page budget must fail
    // closed instead of returning a partial listing.
    for index in 0..100 {
        mock.add_file(0, &format!("p{index}.txt"), b"p");
    }
    mock.configure_list(1, false);
    let before = mock.list_requests();
    let files = client.list_children(GROUP, 0).unwrap();
    assert_eq!(files.len(), 105);
    assert_eq!(mock.list_requests() - before, 105);
    for index in 0..400 {
        mock.add_file(0, &format!("q{index}.txt"), b"q");
    }
    mock.configure_list(1, false);
    let before = mock.list_requests();
    let error = client.list_children(GROUP, 0).unwrap_err();
    assert!(format!("{error:#}").contains("exceeded 500 pages"), "{error:#}");
    assert_eq!(mock.list_requests() - before, 500, "budget exhaustion must be detected at the page limit");
    assert!(mock.errors().is_empty(), "{:?}", mock.errors());
}

#[test]
fn configured_loopback_is_not_an_owned_upload_fixture() {
    let mock = MockWps::start();
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("workspace");
    let state = temp.path().join("state");
    std::fs::create_dir_all(root.join("Team")).unwrap();
    let file = root.join("Team/local.txt");
    std::fs::write(&file, b"ordinary fixture").unwrap();
    let mut sync = WpsSync::open(&root, &state, &config(&mock, false)).unwrap();
    let error = sync.sync(true).expect_err("ordinary config must not authorize a mock upload");
    assert!(format!("{error:#}").contains("WPS rapid lookup endpoint unavailable"), "{error:#}");
    assert!(mock.commits().is_empty() && lock(&mock.state).pending.is_empty());
    assert_eq!(std::fs::read(&file).unwrap(), b"ordinary fixture");
    assert!(baseline_paths(&state).is_empty());
}

fn open_drive_test(temp: &tempfile::TempDir, mock: &MockWps, policy: &str) -> WpsSync {
    std::fs::create_dir_all(temp.path().join("state")).unwrap();
    #[cfg(feature = "owned-wps-loopback-fixture")]
    { WpsSync::open_owned_drive_fixture(temp, &mock.fixture_listener, false, policy).unwrap() }
    #[cfg(not(feature = "owned-wps-loopback-fixture"))]
    {
        let mut cfg = config(mock, false);
        cfg.options.insert("conflict_policy".into(), policy.into());
        WpsSync::open(&temp.path().join("workspace"), &temp.path().join("state"), &cfg).unwrap()
    }
}

#[test]
#[cfg_attr(not(feature = "owned-wps-loopback-fixture"), ignore = "requires an owned loopback upload listener (--features owned-wps-loopback-fixture)")]
fn conflict_policy_selects_local_remote_or_latest_without_creating_copies() {
    use std::time::{SystemTime, UNIX_EPOCH};
    let scenario = |policy: &str, remote_newer: bool, local_wins: bool, expect_copy: bool| {
        let mock = MockWps::start();
        let base = data(41, 600);
        let remote = data(42, 700);
        let local = data(43, 800);
        let id = mock.add_file(0, "doc.txt", &base);
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("workspace");
        std::fs::create_dir(&root).unwrap();
        let mut sync = open_drive_test(&temp, &mock, policy);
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
#[cfg_attr(not(feature = "owned-wps-loopback-fixture"), ignore = "requires an owned loopback upload listener (--features owned-wps-loopback-fixture)")]
fn conflict_policy_local_resolves_initial_same_name_files_without_a_copy() {
    let mock = MockWps::start();
    let remote = data(51, 400);
    let local = data(52, 450);
    let id = mock.add_file(0, "doc.txt", &remote);
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("workspace");
    std::fs::create_dir_all(root.join("Team")).unwrap();
    std::fs::write(root.join("Team").join("doc.txt"), &local).unwrap();
    let mut sync = open_drive_test(&temp, &mock, "local");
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
    mock.set_force_200(false);
    assert_eq!(client.read_range_with_size(GROUP, id, 100, 50, Some(513)).unwrap(), content[100..150]);
    assert!(client.read_range_with_size(GROUP, id, 100, 50, Some(512)).is_err(), "206 total must equal the expected size");
    mock.set_force_200(true);
    assert_eq!(client.read_range_with_size(GROUP, id, 123, 77, Some(513)).unwrap(), content[123..200]);
    assert!(client.read_range_with_size(GROUP, id, 123, 77, Some(512)).is_err(), "200 fallback must have the expected complete length");
    mock.set_force_200(false);
    mock.set_omit_content_range(true);
    assert!(client.read_range(GROUP, id, 100, 50).is_err(), "206 without Content-Range must be rejected");
    mock.set_omit_content_range(false);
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

#[test]
fn delete_item_failures_and_unconfirmed_deletes_keep_baseline_until_confirmed() {
    let mock = MockWps::start();
    let content = data(95, 300);
    let id = mock.add_file(0, "gone.txt", &content);
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("workspace");
    std::fs::create_dir(&root).unwrap();
    let state = temp.path().join("state");
    let mut sync = open_drive_test(&temp,&mock,"copy");
    sync.sync(true).unwrap();
    let path = root.join("Team").join("gone.txt");
    assert_eq!(std::fs::read(&path).unwrap(), content);

    // Local deletion -> batch delete. A per-item failure must not drop baseline.
    std::fs::remove_file(&path).unwrap();
    mock.set_delete_behavior(true, false);
    let error = sync.sync(true).unwrap_err();
    if !cfg!(feature="owned-wps-loopback-fixture") {
        assert!(format!("{error:#}").contains("ordinary control endpoint unavailable"),"{error:#}");
        assert_eq!(lock(&mock.state).delete_requests,0);
        assert!(baseline_paths(&state).iter().any(|p| p=="Team/gone.txt"));
        assert_eq!(mock.content(id),content);
        return;
    }
    assert!(format!("{error:#}").contains("acknowledgement failure"), "{error:#}");
    assert!(baseline_paths(&state).iter().any(|p| p == "Team/gone.txt"), "baseline must survive a failed delete");
    assert_eq!(mock.content(id), content);
    mock.set_delete_behavior(false, false);
    sync.sync(true).expect_err("failed delete must not be automatically resubmitted");
    assert_eq!(lock(&mock.state).delete_requests,1);
    mock.fixture_delete(id);
    sync.sync(true).unwrap();
    assert!(!baseline_paths(&state).iter().any(|p| p == "Team/gone.txt"));
    assert!(lock(&mock.state).nodes.get(&id).is_none());

    // Acknowledged but not yet effective deletion: poll listing before dropping
    // the baseline, and fail explicitly if it is still listed.
    let lag = data(96, 120);
    let lag_id = mock.add_file(0, "lag.txt", &lag);
    sync.sync(true).unwrap();
    let lag_path = root.join("Team").join("lag.txt");
    assert!(lag_path.exists());
    std::fs::remove_file(&lag_path).unwrap();
    mock.set_delete_behavior(false, true);
    let error = sync.sync(true).unwrap_err();
    assert!(format!("{error:#}").contains("still listed"), "{error:#}");
    assert!(baseline_paths(&state).iter().any(|p| p == "Team/lag.txt"), "unconfirmed delete must retain its baseline");
    assert_eq!(mock.content(lag_id), lag);
    mock.set_delete_behavior(false, false);
    sync.sync(true).expect_err("delayed acknowledgement must not trigger a retry");
    assert_eq!(lock(&mock.state).delete_requests,2);
    mock.fixture_delete(lag_id);
    sync.sync(true).unwrap();
    assert_eq!(lock(&mock.state).delete_requests,2);
    assert!(!baseline_paths(&state).iter().any(|p| p == "Team/lag.txt"));
    assert!(lock(&mock.state).nodes.get(&lag_id).is_none());
    assert!(mock.errors().is_empty(), "{:?}", mock.errors());
}

#[test]
fn downloads_require_complete_200_and_verified_size_sha1() {
    let mock = MockWps::start();
    let content = data(97, 500);
    let id = mock.add_file(0, "f.bin", &content);
    let work = tempfile::tempdir().unwrap();
    let client = WpsClient::from_config(&config(&mock, false), None).unwrap();
    mock.set_blob_behavior(true, false, false);
    let error = client.download_to(GROUP, id, work.path()).unwrap_err();
    assert!(format!("{error:#}").contains("expected a complete 200"), "{error:#}");
    mock.set_blob_behavior(false, true, false);
    let error = client.download_to(GROUP, id, work.path()).unwrap_err();
    assert!(format!("{error:#}").contains("truncated"), "{error:#}");
    mock.set_blob_behavior(false, false, true);
    let downloaded = client.download_to(GROUP, id, work.path()).unwrap();
    assert_eq!(downloaded.size, content.len() as u64);
    assert_ne!(downloaded.sha1, sha1_hex(&content), "mock corrupts one byte for the checksum test");

    // End-to-end: apply_download verifies the listing's sha1 before replacing
    // anything locally.
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    std::fs::create_dir(&root).unwrap();
    let state = temp.path().join("state");
    let mut sync = WpsSync::open(&root, &state, &config(&mock, false)).unwrap();
    let error = sync.sync(true).unwrap_err();
    assert!(format!("{error:#}").contains("sha1 mismatch"), "{error:#}");
    let path = root.join("Team").join("f.bin");
    assert!(!path.exists(), "a corrupt download must not be installed");
    assert!(baseline_paths(&state).is_empty());
    mock.set_blob_behavior(false, false, false);
    sync.sync(true).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), content);
    assert!(mock.errors().is_empty(), "{:?}", mock.errors());
}

#[test]
#[cfg_attr(not(feature = "owned-wps-loopback-fixture"), ignore = "requires an owned loopback upload listener (--features owned-wps-loopback-fixture)")]
fn upload_commit_metadata_is_verified_before_baseline() {
    let mock = MockWps::start();
    let content = data(98, 777);
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("workspace");
    std::fs::create_dir_all(root.join("Team")).unwrap();
    std::fs::write(root.join("Team").join("new.txt"), &content).unwrap();
    let state = temp.path().join("state");
    let mut sync = open_drive_test(&temp, &mock, "copy");
    mock.set_commit_bad_fsha(true);
    let error = sync.sync(true).unwrap_err();
    assert_eq!(error.root_cause().to_string(), "saved-seed explicit commit hint mismatched; retain unconfirmed revision");
    let id = lock(&mock.state).nodes.values().find(|n| n.name == "new.txt").map(|n| n.id).expect("server committed the upload");
    assert_eq!(mock.content(id), content);
    assert_eq!(std::fs::read(root.join("Team").join("new.txt")).unwrap(), content);
    assert!(baseline_paths(&state).is_empty(), "baseline must wait for a verified commit");
    let pending = || {
        let db = rusqlite::Connection::open(state.join("wps-sync.db")).unwrap();
        db.query_row("SELECT id FROM wps_upload_revision WHERE path='Team/new.txt' AND confirmed_id IS NULL AND confirmed_ver IS NULL", [], |row| row.get::<_, String>(0)).unwrap()
    };
    let revision = pending();
    mock.set_commit_bad_fsha(false);
    drop(sync);
    let mut reopened = open_drive_test(&temp, &mock, "copy");
    let held = reopened.sync(true).expect_err("a later listing cannot attest the original commit");
    assert!(format!("{held:#}").contains("Unconfirmed WPS upload requires reconciliation"), "{held:#}");
    assert_eq!(pending(), revision);
    assert_eq!(mock.commits().len(), 1, "rechecking evidence must not duplicate a committed upload");
    assert_eq!(mock.content(id), content);
    assert!(conflict_copies(&root.join("Team")).is_empty());
    assert!(baseline_paths(&state).is_empty(), "unverified commit cannot become a baseline after restart");
    assert_eq!(std::fs::read(root.join("Team/new.txt")).unwrap(), content);
    assert!(mock.errors().is_empty(), "{:?}", mock.errors());
}

#[test]
fn download_does_not_overwrite_local_edits_made_after_scan() {
    let mock = MockWps::start();
    let base = data(100, 600);
    let remote = data(101, 700);
    let local = data(102, 800);
    let id = mock.add_file(0, "race.txt", &base);
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    std::fs::create_dir(&root).unwrap();
    let state = temp.path().join("state");
    let mut sync = WpsSync::open(&root, &state, &config(&mock, false)).unwrap();
    sync.sync(true).unwrap();
    let path = root.join("Team").join("race.txt");
    assert_eq!(std::fs::read(&path).unwrap(), base);
    mock.fixture_update(id, &remote);
    mock.set_blob_response_delay(400);
    let before = lock(&mock.state).blob_requests.iter().filter(|r| r.range.is_none()).count();
    let shared = mock.shared();
    let local_path = path.clone();
    let local_for_writer = local.clone();
    let writer = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let current = lock(&shared).blob_requests.iter().filter(|r| r.range.is_none()).count();
            if current > before {
                std::fs::write(&local_path, &local_for_writer).unwrap();
                break;
            }
            if Instant::now() > deadline {
                panic!("remote download did not start in time");
            }
            thread::sleep(Duration::from_millis(5));
        }
    });
    let error = sync.sync(true).unwrap_err();
    writer.join().unwrap();
    assert!(format!("{error:#}").contains("local file changed since scan"), "{error:#}");
    assert_eq!(std::fs::read(&path).unwrap(), local, "the in-flight local edit must survive the aborted download");
    assert_eq!(mock.content(id), remote);
    mock.set_blob_response_delay(0);
    sync.sync(true).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), remote, "next pass keeps the remote version canonical");
    let copies = conflict_copies(&root.join("Team"));
    assert_eq!(copies.len(), 1, "the local edit is preserved as a conflict copy");
    assert_eq!(std::fs::read(&copies[0]).unwrap(), local);
    assert_eq!(mock.content(id), remote);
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

    fn upload_root(temp: &tempfile::TempDir) -> (PathBuf, PathBuf) {
        let root = temp.path().join("workspace");
        let state = temp.path().join("state");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&state).unwrap();
        (root.canonicalize().unwrap(), state)
    }

    #[cfg(feature = "owned-wps-loopback-fixture")]
    fn open_upload(temp: &tempfile::TempDir, mock: &MockWps, cloud: bool) -> WpsSync {
        WpsSync::open_owned_drive_fixture(temp, &mock.fixture_listener, cloud, "copy").unwrap()
    }

    #[cfg(not(feature = "owned-wps-loopback-fixture"))]
    fn open_upload(temp: &tempfile::TempDir, mock: &MockWps, cloud: bool) -> WpsSync {
        WpsSync::open(&temp.path().join("workspace"), &temp.path().join("state"), &config(mock, cloud)).unwrap()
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

    // This specific status fixture can have a partially registered root on
    // failure. Never let TempDir recursively delete unknown registration or
    // failed-detach evidence. Only the explicit successful test tail may opt
    // back into ordinary cleanup.
    fn retained_cloud_status_temp() -> tempfile::TempDir {
        let mut temp=tempfile::Builder::new().prefix("cloudsync-owned-fod-status-").tempdir().unwrap();
        temp.disable_cleanup(true);
        temp
    }

    #[test]
    fn status_fixture_retains_owned_evidence_when_dropped_without_success(){
        let temp=retained_cloud_status_temp();
        let path=temp.path().to_owned();
        let marker=path.join("synthetic-evidence.bin");
        fs::write(&marker,b"owned fixture only").unwrap();
        drop(temp);
        assert_eq!(fs::read(&marker).unwrap(),b"owned fixture only");
        // Pure test, no provider or registration: remove only our exact file
        // and empty directory after proving the failure-retention behavior.
        fs::remove_file(&marker).unwrap();
        fs::remove_dir(&path).unwrap();
    }

    fn placeholder_clean(path: &Path, name: &str) -> bool {
        cloudsync::cloud::placeholder_at(path, name).unwrap().is_some()
    }

    #[test]
    #[cfg_attr(not(feature = "owned-wps-loopback-fixture"), ignore = "requires an owned loopback upload listener (--features owned-wps-loopback-fixture)")]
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
        let (root, state) = upload_root(&temp);
        let _cleanup = Cleanup { root: root.clone() };
        let mut sync = open_upload(&temp, &mock, true);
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

        // A same-size replacement must not populate a stale offline placeholder.
        let stale_id=mock.add_file(0,"stale.txt",&data(19,800));
        sync.sync(true).unwrap();
        let stale_path=team.join("stale.txt");
        let newer=data(20,800);
        mock.fixture_update(stale_id,&newer);
        let requests=mock.blob_requests().len();
        assert!(fs::read(&stale_path).is_err());
        assert_eq!(mock.blob_requests().len(),requests);
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&stale_path).unwrap(),Some(0));
        sync.sync(true).unwrap();
        assert_eq!(fs::read(&stale_path).unwrap(),newer);

        // Conflict on a locally edited placeholder: canonical remote stays at
        // the original path; the local edit is preserved as a conflict copy
        // and uploaded on the following pass. Nothing loops afterwards.
        let conflict_base = data(9, 800);
        let conflict_id = mock.add_file(0, "conflict.txt", &conflict_base);
        sync.sync(true).unwrap();
        let conflict_path = team.join("conflict.txt");
        assert!(cloudsync::cloud::is_placeholder(&conflict_path));
        // The editor must have read the original version before an independent
        // remote writer commits. The next pass must retain both sets of bytes.
        assert_eq!(fs::read(&conflict_path).unwrap(),conflict_base);
        let remote_edit = data(10, 800);
        let local_edit = data(11, 777);
        mock.fixture_update(conflict_id, &remote_edit);
        fs::write(&conflict_path, &local_edit).unwrap();
        sync.sync(true).unwrap_or_else(|error| panic!("conflict sync failed: {error:#}"));
        assert_eq!(fs::read(&conflict_path).unwrap(), remote_edit, "remote version stays canonical at the original path");
        let mut copies: Vec<PathBuf> = fs::read_dir(&team).unwrap().filter_map(|entry| entry.ok().map(|e| e.path())).filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("conflict (conflict copy "))).collect();
        assert_eq!(copies.len(), 1, "local placeholder edit should be preserved as one conflict copy");
        let copy = copies.pop().unwrap();
        let status=cloudsync::cloud::shell_read_sync_flags(&copy).unwrap().unwrap_or_default();
        assert_eq!(status & (0x80|0x04),0x80,"conflict copy must warn without stale transfer");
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
    fn uninstall_preflights_offline_files_before_any_detach() {
        if !live() { return; }
        // Never point the registry at the signed-in desktop. Run this single
        // case in a child with an empty, private LocalAppData.
        let app = std::env::current_dir().unwrap().join("uninstall-test-app");
        if std::env::var_os("CS_UNINSTALL_FIXTURE_CHILD").is_none() {
            let temp = tempfile::tempdir().unwrap();
            let dir = temp.path().canonicalize().unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact","windows_cloud::uninstall_preflights_offline_files_before_any_detach",
                       "--nocapture","--test-threads=1"])
                .current_dir(&dir)
                .env("CS_UNINSTALL_FIXTURE_CHILD","1")
                .env("LOCALAPPDATA",dir.join("uninstall-test-app"))
                .env_remove("CLOUDSYNC_WPS_COOKIE")
                .status().unwrap();
            assert!(status.success(), "isolated uninstall test failed");
            assert_eq!(fs::read(dir.join("uninstall-test-app/verified")).unwrap(),b"ok");
            return;
        }
        let local = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap());
        assert_eq!(local.file_name().unwrap(),"uninstall-test-app");
        fs::create_dir(&app).unwrap();
        assert_eq!(local.canonicalize().unwrap(),app.canonicalize().unwrap());
        let registry = cloudsync::workspaces::Registry::user().unwrap();
        let temp = tempfile::tempdir().unwrap();
        for profile in ["first","second"] {
            let (root,state) = new_root(&temp,profile);
            registry.register(profile,&root,&state,"wps",true).unwrap();
        }
        let records = registry.list().unwrap();
        assert_eq!(records.len(),2);
        let first = &records[0];
        let _first_cleanup = Cleanup { root:first.root.clone() };
        let last = &records[1];
        let _cleanup = Cleanup { root:last.root.clone() };
        let mock = MockWps::start();
        let a = data(14,6112);
        let b = data(17,8999);
        mock.add_file(0,"a-resident.txt",&a);
        mock.add_file(0,"z-offline.txt",&b);
        let cfg = config(&mock,true);
        let first_file = first.root.join("Team/a-resident.txt");
        let first_other = first.root.join("Team/z-offline.txt");
        let mut first_sync = WpsSync::open(&first.root,&first.state,&cfg).unwrap();
        first_sync.sync(true).unwrap();
        assert_eq!(fs::read(&first_file).unwrap(),a);
        assert_eq!(fs::read(&first_other).unwrap(),b);
        drop(first_sync);
        let mut sync = WpsSync::open(&last.root,&last.state,&cfg).unwrap();
        sync.sync(true).unwrap();
        let resident = last.root.join("Team/a-resident.txt");
        let offline = last.root.join("Team/z-offline.txt");
        assert_eq!(fs::read(&resident).unwrap(),a);
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&offline).unwrap(),Some(0));
        drop(sync);
        let downloads = mock.blob_requests().len();
        let saved = || records.iter().map(|r|fs::read(app.join("CloudSync/Workspaces")
            .join(format!("{}.json",r.profile))).unwrap()).collect::<Vec<_>>();
        let before = saved();
        let refused = registry.prepare_uninstall().expect_err("offline uninstall succeeded");
        assert!(saved()==before,"preflight changed an earlier profile");
        assert!(cloudsync::cloud::owned_root(&first.root).unwrap());
        assert!(cloudsync::cloud::is_placeholder(&first_file));
        assert!(cloudsync::cloud::is_placeholder(&resident),"earlier placeholder reverted");
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&offline).unwrap(),Some(0));
        assert!(cloudsync::cloud::owned_root(&last.root).unwrap());
        assert_eq!(mock.blob_requests().len(),downloads);
        assert!(format!("{refused:#}").contains("cannot revert locally"),"{refused:#}");
        let sync = WpsSync::open(&last.root,&last.state,&cfg).unwrap();
        assert_eq!(fs::read(&offline).unwrap(),b);
        drop(sync);
        let downloads = mock.blob_requests().len();
        // A reader allows metadata queries, but prevents exclusive reversion.
        let reader = fs::File::open(&offline).unwrap();
        let busy = registry.prepare_uninstall().expect_err("busy uninstall succeeded");
        assert!(saved()==before,"busy file caused partial uninstall");
        assert!(cloudsync::cloud::owned_root(&first.root).unwrap());
        assert!(cloudsync::cloud::is_placeholder(&first_file));
        assert!(cloudsync::cloud::owned_root(&last.root).unwrap());
        assert!(cloudsync::cloud::is_placeholder(&resident));
        assert!(format!("{busy:#}").contains("cannot revert locally"),"{busy:#}");
        drop(reader);
        registry.prepare_uninstall().unwrap();
        assert!(registry.list().unwrap().iter().all(|r|!r.cloud));
        assert!(!cloudsync::cloud::owned_root(&first.root).unwrap());
        assert!(!cloudsync::cloud::is_placeholder(&first_file));
        assert!(!cloudsync::cloud::is_placeholder(&first_other));
        assert_eq!(fs::read(&first_file).unwrap(),a);
        assert_eq!(fs::read(&first_other).unwrap(),b);
        assert!(!cloudsync::cloud::owned_root(&last.root).unwrap());
        assert!(!cloudsync::cloud::is_placeholder(&resident));
        assert!(!cloudsync::cloud::is_placeholder(&offline));
        assert_eq!(fs::read(&resident).unwrap(),a);
        assert_eq!(fs::read(&offline).unwrap(),b);
        assert_eq!(mock.blob_requests().len(),downloads);
        assert!(mock.errors().is_empty());
        fs::write(app.join("verified"),b"ok").unwrap();
    }

    #[test]
    fn wps_detach_cannot_treat_a_lockless_existing_index_as_unstarted() {
        if !live() { return; }
        let mock = MockWps::start();
        let temp = tempfile::tempdir().unwrap();
        let (root,state) = new_root(&temp,"lockless-history");
        fs::create_dir(&state).unwrap();
        let db_path = state.join("wps-sync.db");
        let db = rusqlite::Connection::open(&db_path).unwrap();
        db.execute_batch("CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
            INSERT INTO wps_meta VALUES('binding','existing-workspace')").unwrap();
        drop(db);
        let before = fs::read(&db_path).unwrap();
        let cfg = config(&mock, true);
        assert!(cloudsync::wps::detach(&root,&state,&cfg).is_err(),
            "missing both locks must not be treated as a first launch when an index exists");
        assert_eq!(fs::read(&db_path).unwrap(),before);
        assert!(!root.join(cloudsync::model::WORK).exists());
        assert!(!state.join("instance.lock").exists());
        assert!(mock.blob_requests().is_empty());
    }

    #[test]
    fn wps_detach_plain_unstarted_workspace_does_not_create_metadata() {
        if !live() { return; }
        let mock = MockWps::start();
        let temp = tempfile::tempdir().unwrap();
        let (root,state) = new_root(&temp,"unstarted");
        fs::create_dir(&state).unwrap();
        let cfg = config(&mock, true);
        cloudsync::wps::detach(&root,&state,&cfg).unwrap();
        assert!(!root.join(cloudsync::model::WORK).exists());
        assert_eq!(fs::read_dir(&state).unwrap().count(),0);
        fs::write(state.join("instance.lock"),b"").unwrap();
        assert!(cloudsync::wps::detach(&root,&state,&cfg).is_err());
        assert!(mock.blob_requests().is_empty());
    }

    #[test]
    fn resident_wps_detach_needs_no_online_session_or_new_download() {
        if !live() { return; }
        let mock = MockWps::start();
        let content = data(77, 6831);
        mock.add_file(0, "resident.txt", &content);
        let temp = tempfile::tempdir().unwrap();
        let (root, state) = new_root(&temp, "wps-fod-resident-detach");
        let _cleanup = Cleanup { root: root.clone() };
        let cfg = config(&mock, true);
        let mut sync = WpsSync::open(&root, &state, &cfg).unwrap();
        sync.sync(true).unwrap();
        let file = root.join("Team").join("resident.txt");
        assert_eq!(fs::read(&file).unwrap(), content);
        assert!(cloudsync::cloud::is_placeholder(&file));
        drop(sync);
        let downloads = mock.blob_requests().len();
        let mut offline = cfg.clone();
        offline.options.remove("cookie");
        offline.credentials.clear();
        // Even with every byte resident and the provider disconnected, a live
        // workspace or index owner must prevent standalone unregistration.
        for lock in [root.join(cloudsync::model::WORK).join("instance.lock"), state.join("instance.lock")] {
            let held = fs::OpenOptions::new().read(true).write(true).open(lock).unwrap();
            fs2::FileExt::try_lock_exclusive(&held).unwrap();
            let err = cloudsync::wps::detach(&root, &state, &offline).expect_err("detached a busy workspace");
            assert!(format!("{err:#}").contains("workspace or index is active"), "{err:#}");
            assert!(cloudsync::cloud::owned_root(&root).unwrap());
            assert!(cloudsync::cloud::is_placeholder(&file));
            assert_eq!(mock.blob_requests().len(), downloads);
        }
        cloudsync::wps::detach(&root, &state, &offline).unwrap();
        assert!(!cloudsync::cloud::owned_root(&root).unwrap());
        assert!(!cloudsync::cloud::is_placeholder(&file));
        assert_eq!(fs::read(&file).unwrap(), content);
        assert_eq!(mock.blob_requests().len(), downloads);
        assert!(mock.errors().is_empty());
    }

    #[test]
    fn desktop_wps_detach_preflights_profile_and_index_before_hydration() {
        if !live() {
            return;
        }
        let mock = MockWps::start();
        let content = data(22, 5_700);
        mock.add_file(0, "preflight.txt", &content);
        let temp = tempfile::tempdir().unwrap();
        let (root, state) = new_root(&temp, "wps-fod-desktop-detach-preflight");
        let _cleanup = Cleanup { root: root.clone() };
        let cfg = config(&mock, true);
        let config_path = temp.path().join("wps-config.json");
        fs::write(&config_path, serde_json::to_vec(&cfg).unwrap()).unwrap();
        let mut sync = WpsSync::open(&root, &state, &cfg).unwrap();
        sync.sync(true).unwrap();
        let file = root.join("Team").join("preflight.txt");
        assert!(cloudsync::cloud::is_placeholder(&file));
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&file).unwrap(), Some(0));
        drop(sync);

        // The subprocesses use a private desktop registry, so this lifecycle
        // test cannot inspect or modify the developer's real profile records.
        let local_app_data = temp.path().join("isolated-localappdata");
        let registry = local_app_data.join("CloudSync").join("Workspaces");
        fs::create_dir_all(&registry).unwrap();
        fs::write(registry.join("registry.lock"), []).unwrap();
        let register = |profile: &str, registered_root: &Path, registered_state: &Path, mode: &str, cloud: bool| {
            fs::write(
                registry.join(format!("{profile}.json")),
                serde_json::to_vec(&json!({
                    "profile": profile,
                    "root": registered_root.canonicalize().unwrap(),
                    "state": registered_state.canonicalize().unwrap(),
                    "mode": mode,
                    "cloud": cloud,
                    "root_id": cloudsync::cloud::file_id(registered_root).unwrap(),
                    "state_id": cloudsync::cloud::file_id(registered_state).unwrap(),
                })).unwrap(),
            ).unwrap();
        };
        register("wps-preflight", &root, &state, "wps", true);
        let invoke = |args: &[&std::ffi::OsStr]| {
            std::process::Command::new(env!("CARGO_BIN_EXE_cloudsync"))
                .args(args)
                .env("LOCALAPPDATA", &local_app_data)
                .env_remove("CLOUDSYNC_WPS_COOKIE")
                .output()
                .unwrap()
        };
        let desktop = std::ffi::OsStr::new("--desktop-profile");
        let profile = std::ffi::OsStr::new("wps-preflight");
        let command = std::ffi::OsStr::new("wps-detach");

        // A caller-supplied index must match the active registered index.
        let wrong_state = temp.path().join("wrong-index");
        fs::create_dir(&wrong_state).unwrap();
        let rejected_index = invoke(&[
            command, desktop, profile, std::ffi::OsStr::new("--root"), root.as_os_str(),
            std::ffi::OsStr::new("--state"), wrong_state.as_os_str(),
            std::ffi::OsStr::new("--storage"), config_path.as_os_str(),
        ]);
        assert!(!rejected_index.status.success(), "mismatched registered index was accepted");
        assert!(String::from_utf8_lossy(&rejected_index.stderr).contains("target differs from registered workspace"));
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&file).unwrap(), Some(0), "index preflight must happen before hydration");

        // A profile without its own record cannot claim an already bound tree.
        let rejected_profile = invoke(&[
            command, desktop, std::ffi::OsStr::new("other-profile"),
            std::ffi::OsStr::new("--root"), root.as_os_str(),
            std::ffi::OsStr::new("--state"), state.as_os_str(),
            std::ffi::OsStr::new("--storage"), config_path.as_os_str(),
        ]);
        assert!(!rejected_profile.status.success(), "overlapping wrong profile was accepted");
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&file).unwrap(), Some(0), "profile preflight must happen before hydration");
        assert!(String::from_utf8_lossy(&rejected_profile.stderr).contains("overlaps another desktop workspace"));

        // The native detach command must reject a WPS profile before touching
        // its online-only placeholder.
        let native_detach = invoke(&[
            std::ffi::OsStr::new("detach"), desktop, profile,
            std::ffi::OsStr::new("--root"), root.as_os_str(),
        ]);
        assert!(!native_detach.status.success(), "native detach accepted a WPS profile");
        assert!(String::from_utf8_lossy(&native_detach.stderr).contains("target differs from registered workspace"));
        assert!(cloudsync::cloud::owned_root(&root).unwrap());
        assert!(mock.blob_requests().is_empty());
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&file).unwrap(), Some(0), "mode preflight must happen before hydration");

        // A short download must leave the original claim intact across processes.
        let registration = registry.join("wps-preflight.json");
        let before = fs::read(&registration).unwrap();
        let untracked = root.join("not-yet-synced.txt");
        fs::write(&untracked, b"before failure").unwrap();
        let detach = || invoke(&[
            command, desktop, profile, std::ffi::OsStr::new("--root"), root.as_os_str(),
            std::ffi::OsStr::new("--state"), state.as_os_str(),
            std::ffi::OsStr::new("--storage"), config_path.as_os_str(),
        ]);

        // The default build must also check restore history, even without
        // an intent table or any credentials needed for local hydration.
        let index = rusqlite::Connection::open(state.join("wps-sync.db")).unwrap();
        index.execute_batch("CREATE TABLE wps_local_restore_verified_v1(path TEXT)").unwrap();
        let damaged = detach();
        assert!(!damaged.status.success());
        assert!(String::from_utf8_lossy(&damaged.stderr).contains("WPS restore history schema differs"));
        assert!(cloudsync::cloud::owned_root(&root).unwrap());
        assert!(mock.blob_requests().is_empty());
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&file).unwrap(), Some(0));
        assert_eq!(fs::read(&registration).unwrap(), before);
        index.execute_batch("DROP TABLE wps_local_restore_verified_v1").unwrap();
        drop(index);

        // Account identity is checked before detach hydrates any content.
        mock.set_login_userid(1662033383i64);
        let wrong_account = detach();
        assert!(!wrong_account.status.success(), "changed WPS account was accepted");
        assert!(cloudsync::cloud::owned_root(&root).unwrap());
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&file).unwrap(), Some(0));
        assert!(mock.blob_requests().is_empty(), "account preflight must not request blobs");
        assert_eq!(fs::read(&registration).unwrap(), before);
        mock.set_login_userid(1662033382i64);

        // A changed WPS scope is also rejected before hydration.
        let mut folders_cfg = cfg.clone();
        folders_cfg.options.insert("scope".into(), "folders".into());
        folders_cfg.options.insert("folders".into(), format!("{GROUP}:0"));
        fs::write(&config_path, serde_json::to_vec(&folders_cfg).unwrap()).unwrap();
        let wrong_scope = detach();
        assert!(!wrong_scope.status.success(), "changed WPS scope was accepted");
        assert!(cloudsync::cloud::owned_root(&root).unwrap());
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&file).unwrap(), Some(0));
        assert!(mock.blob_requests().is_empty(), "scope preflight must not request blobs");
        assert_eq!(fs::read(&registration).unwrap(), before);
        fs::write(&config_path, serde_json::to_vec(&cfg).unwrap()).unwrap();

        // Same-size remote content with a new revision must leave the claim
        // intact. Restore the complete original mock row so the valid detach
        // that follows still sees the registered revision.
        let original_node = lock(&mock.state).nodes.values().find(|node| node.name == "preflight.txt").unwrap().clone();
        let replacement = data(23, content.len());
        mock.fixture_update(original_node.id, &replacement);
        let wrong_revision = detach();
        assert!(!wrong_revision.status.success(), "changed remote revision was accepted");
        assert!(cloudsync::cloud::owned_root(&root).unwrap());
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&file).unwrap(), Some(0));
        assert!(mock.blob_requests().is_empty(), "revision preflight must not request blobs");
        assert_eq!(fs::read(&registration).unwrap(), before);
        lock(&mock.state).nodes.insert(original_node.id, original_node.clone());
        lock(&mock.state).bump_revision_on_blob=Some(original_node.id);
        let raced=detach();
        assert!(!raced.status.success(), "version changed during range fetch");
        assert!(cloudsync::cloud::owned_root(&root).unwrap());
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&file).unwrap(),Some(0));
        assert_eq!(fs::read(&registration).unwrap(),before);
        assert!(lock(&mock.state).bump_revision_on_blob.is_none());
        let before_short=mock.blob_requests().len();
        assert!(before_short>0);
        lock(&mock.state).nodes.insert(original_node.id,original_node);

        mock.set_force_200(true);
        mock.set_blob_behavior(false, true, false);
        let failed = detach();
        assert!(!failed.status.success());
        assert!(!String::from_utf8_lossy(&failed.stdout).contains("DETACH OK"));
        assert!(mock.blob_requests().len()>before_short, "failure must be during hydration");
        assert!(cloudsync::cloud::owned_root(&root).unwrap());
        assert!(cloudsync::cloud::is_placeholder(&file));
        assert_eq!(fs::read(&registration).unwrap(), before);
        assert_eq!(fs::read(&untracked).unwrap(), b"before failure");
        fs::write(&untracked, b"edited while disconnected").unwrap();
        mock.set_blob_behavior(false, false, false);
        mock.set_force_200(false);
        let detached = detach();
        assert!(detached.status.success(), "correct-profile wps-detach failed: {}", String::from_utf8_lossy(&detached.stderr));
        assert_eq!(fs::read(&file).unwrap(), content);
        assert!(!cloudsync::cloud::is_placeholder(&file));
        assert_eq!(fs::read(&untracked).unwrap(), b"edited while disconnected");
        let repeated = detach();
        assert!(!cloudsync::cloud::owned_root(&root).unwrap());
        assert!(String::from_utf8_lossy(&detached.stdout).contains("DETACH OK"));
        let record: serde_json::Value=serde_json::from_slice(&fs::read(registry.join("wps-preflight.json")).unwrap()).unwrap();
        assert_eq!(record["cloud"],false);
        assert!(repeated.status.success(), "repeat wps-detach failed: {}", String::from_utf8_lossy(&repeated.stderr));
        assert_eq!(fs::read(&file).unwrap(), content);
        assert!(mock.errors().is_empty(), "{:?}", mock.errors());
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
        cloudsync::cloud::expose_placeholders().unwrap();
        let isolated = temp.path().join("isolated-app");
        fs::create_dir(&isolated).unwrap();
        let launch = || std::process::Command::new(env!("CARGO_BIN_EXE_cloudsync"))
            .env("LOCALAPPDATA", &isolated)
            .env_remove("CLOUDSYNC_WPS_COOKIE")
            .arg("wps").arg("--root").arg(&root).arg("--state").arg(&state).arg("--storage").arg(&config_path).arg("--interval").arg("10")
            .stdout(Stdio::piped()).stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut child = launch();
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
        // A visible request is not owned until the agent can consume it.
        use std::os::windows::fs::OpenOptionsExt;
        use std::io::Write;
        let marker = state.join("detach.request");
        let mut writer = fs::OpenOptions::new().create_new(true).write(true)
            .share_mode(3 /* FILE_SHARE_READ | FILE_SHARE_WRITE */).open(&marker).unwrap();
        writer.write_all(b"1").unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("agent failed to report locked detach marker");
            }
            thread::sleep(Duration::from_millis(100));
        }
        let refused = child.wait_with_output().unwrap();
        assert!(!refused.status.success(), "agent detached without consuming the locked marker");
        assert!(!String::from_utf8_lossy(&refused.stdout).contains("DETACH START"));
        assert!(String::from_utf8_lossy(&refused.stdout).contains("SYNC OK"));
        assert!(cloudsync::cloud::owned_root(&root).unwrap());
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&online).unwrap(), Some(0));
        assert!(mock.blob_requests().is_empty());
        drop(writer);
        assert_eq!(fs::read(&marker).unwrap(), b"1");
        fs::remove_file(&marker).unwrap();
        let mut child = launch();
        fs::write(&marker, b"1").unwrap();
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
        assert!(!marker.exists(), "successful detach left a stale marker");
        assert!(stdout.contains("DETACH START") && stdout.contains("DETACH OK"), "stdout={stdout} stderr={stderr}");
        assert!(!cloudsync::cloud::owned_root(&root).unwrap());
        assert!(!cloudsync::cloud::is_placeholder(&online));
        assert_eq!(fs::read(&online).unwrap(), content);
        assert!(mock.errors().is_empty(), "{:?}", mock.errors());
    }

    fn set_attrib(path: &Path, flags: &[&str]) {
        let status = std::process::Command::new("attrib.exe").args(flags).arg(path).status().unwrap();
        assert!(status.success(), "attrib {:?} failed for {}", flags, path.display());
    }

    #[test]
    #[cfg_attr(not(feature = "owned-wps-loopback-fixture"), ignore = "requires an owned loopback upload listener (--features owned-wps-loopback-fixture)")]
    fn wps_fod_uploaded_ordinary_files_become_in_sync_placeholders_and_pins_reconcile() {
        if !live() {
            return;
        }
        let mock = MockWps::start();
        let existing = data(40, 1_200);
        let remote_id = mock.add_file(0, "remote.txt", &existing);
        let temp = tempfile::tempdir().unwrap();
        let (root, _state) = upload_root(&temp);
        let _cleanup = Cleanup { root: root.clone() };
        let mut sync = open_upload(&temp, &mock, true);
        sync.sync(true).unwrap();
        let team = root.join("Team");
        let remote_path = team.join("remote.txt");
        assert!(cloudsync::cloud::is_placeholder(&remote_path));
        assert!(!cloudsync::cloud::local_thumbnail_available(&remote_path).unwrap(),"offline thumbnail must not open file data");
        // Ordinary local files (a JPG plus a new nested folder/file) are uploaded
        // after the agent starts. Both must become in-sync placeholders (the
        // green-check state) instead of remaining ordinary "pending" files.
        let photo = data(41, 7_300);
        let document = data(42, 2_100);
        let photo_path = team.join("photo.jpg");
        let folder = team.join("album");
        let document_path = folder.join("note.txt");
        fs::write(&photo_path, &photo).unwrap();
        fs::create_dir(&folder).unwrap();
        fs::write(&document_path, &document).unwrap();
        let before_commits = mock.commits().len();
        sync.sync(true).unwrap();
        assert_eq!(mock.commits().len(), before_commits + 2, "ordinary files are uploaded once");
        for (path, name, content) in [(&photo_path, "photo.jpg", photo.as_slice()), (&document_path, "note.txt", document.as_slice())] {
            assert!(cloudsync::cloud::is_placeholder(path), "{name} should be converted to a placeholder after upload");
            assert!(placeholder_clean(path, &format!("Team/{name}")), "{name} must be in-sync (green check state)");
            assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(path).unwrap(), Some(content.len() as u64), "{name} keeps its uploaded bytes locally");
            assert_eq!(fs::read(path).unwrap(), content);
        }
        // A following unchanged pass neither uploads nor downloads anything.
        let commits = mock.commits().len();
        let blobs = mock.blob_requests().len();
        sync.sync(true).unwrap();
        assert_eq!(mock.commits().len(), commits, "in-sync placeholders must not be re-uploaded");
        assert_eq!(mock.blob_requests().len(), blobs, "an unchanged pass must not hydrate");
        // Explorer "Free up space" only sets the Unpinned attribute. The next
        // reconcile must dehydrate the clean in-sync placeholder.
        set_attrib(&photo_path, &["-P", "+U"]);
        sync.sync(true).unwrap();
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&photo_path).unwrap(), Some(0), "unpinned uploaded placeholder is dehydrated");
        assert!(!cloudsync::cloud::local_thumbnail_available(&photo_path).unwrap());
        assert!(cloudsync::cloud::is_placeholder(&photo_path));
        assert!(placeholder_clean(&photo_path, "Team/photo.jpg"));
        assert_eq!(fs::read(&photo_path).unwrap(), photo, "online-only placeholder hydrates on read");
        assert!(cloudsync::cloud::placeholder_on_disk_bytes(&photo_path).unwrap().unwrap() > 0);
        assert!(cloudsync::cloud::local_thumbnail_available(&photo_path).unwrap(),"hydrated file should prefer local thumbnail");
        // Reading an unpinned file must leave it locally available; the periodic
        // reconciler must not immediately send it back online-only.
        let stats = cloudsync::cloud::reconcile_pin_states(&root).unwrap();
        assert_eq!(stats.dehydrated, 0, "freshly hydrated file stays locally available");
        // Unpin it again and dehydrate through the reconcile entry point.
        set_attrib(&photo_path, &["-P", "+U"]);
        let stats = cloudsync::cloud::reconcile_pin_states(&root).unwrap();
        assert_eq!((stats.dehydrated, stats.errors), (1, 0), "{stats:?}");
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&photo_path).unwrap(), Some(0));
        // Explorer "Always keep on this device" sets Pinned on the still-offline
        // placeholder; reconciliation must hydrate it and keep the pin.
        set_attrib(&photo_path, &["+P", "-U"]);
        assert_eq!(cloudsync::cloud::placeholder_is_pinned(&photo_path).unwrap(), Some(true));
        let stats = cloudsync::cloud::reconcile_pin_states(&root).unwrap();
        assert_eq!((stats.hydrated, stats.errors), (1, 0), "{stats:?}");
        assert_eq!(cloudsync::cloud::placeholder_is_pinned(&photo_path).unwrap(), Some(true));
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&photo_path).unwrap(), Some(photo.len() as u64));
        assert_eq!(fs::read(&photo_path).unwrap(), photo);
        // Already full+pinned is a no-op.
        let stats = cloudsync::cloud::reconcile_pin_states(&root).unwrap();
        assert_eq!((stats.hydrated, stats.dehydrated), (0, 0));
        // The other uploaded file is independent: unpinning it releases only it.
        set_attrib(&document_path, &["-P", "+U"]);
        let stats = cloudsync::cloud::reconcile_pin_states(&root).unwrap();
        assert_eq!((stats.dehydrated, stats.errors), (1, 0), "{stats:?}");
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&document_path).unwrap(), Some(0));
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&photo_path).unwrap(), Some(photo.len() as u64));
        // Detach restores both files as ordinary local bytes.
        sync.detach().unwrap();
        assert!(!cloudsync::cloud::is_placeholder(&photo_path));
        assert!(!cloudsync::cloud::is_placeholder(&document_path));
        assert_eq!(fs::read(&photo_path).unwrap(), photo);
        assert_eq!(fs::read(&document_path).unwrap(), document);
        assert_eq!(mock.content(remote_id), existing);
        assert!(mock.errors().is_empty(), "{:?}", mock.errors());
    }

    #[test]
    #[cfg_attr(not(feature = "owned-wps-loopback-fixture"), ignore = "requires an owned loopback upload listener (--features owned-wps-loopback-fixture)")]
    fn wps_fod_exclusion_and_folder_operations_preserve_real_files() {
        if !live() { return; }
        let mock=MockWps::start();
        let observation=if cfg!(feature="owned-wps-loopback-fixture")
            &&std::env::var("CLOUDSYNC_CFAPI_OBSERVE").as_deref()==Ok("1") {
            Some(ObservationGate::from_stdin())
        }else{None};
        lock(&mock.state).observation_gate=observation.clone();
        let checkpoint=|stage:&str|{
            if let Some(gate)=&observation {gate.wait(stage,Duration::from_secs(45));}
        };
        let remote_bytes=data(60,8192);
        let remote_id=mock.add_file(0,"excluded-remote.bin",&remote_bytes);
        let mut temp=retained_cloud_status_temp();
        eprintln!("Owned CFAPI status fixture (retained on failure): {}",temp.path().display());
        let (root,state)=upload_root(&temp);
        let id=|p:&Path|cloudsync::cloud::file_id(p).unwrap();
        let temp_id=id(temp.path());let root_id=id(&root);let state_id=id(&state);
        assert!(!cloudsync::cloud::owned_root(&root).unwrap());
        assert!(!cloudsync::cloud::explorer_registered(&root).unwrap());
        let mut sync = open_upload(&temp, &mock, true);
        sync.sync(true).unwrap();
        let team=root.join("Team");
        let remote=team.join("excluded-remote.bin");
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&remote).unwrap(),Some(0));
        let blobs=mock.blob_requests().len();
        let commits=mock.commits().len();
        let first=team.join("first");
        fs::create_dir(&first).unwrap();
        let local=first.join("excluded-local.txt");
        let bytes=data(61,2345);
        fs::write(&local,&bytes).unwrap();
        fs::write(state.join("exclusions.txt"),"path:Team/excluded-remote.bin\npath:Team/first/excluded-local.txt\n").unwrap();
        sync.sync(true).unwrap();
        // SYNC_TRANSFER_STATUS (shobjidl_core.h): STS_EXCLUDED = 0x100.
        // A correct CF pin alone does not prove the Shell status column.
        // Require an actual UInt32 property, never treat unavailable as clear.
        const STS_EXCLUDED:u32=0x100;
        let check_shell_exclusion=|p:&Path,expected:bool,label:&str|{
            match cloudsync::cloud::shell_read_sync_flags(p){
                Ok(Some(flags))=>assert_eq!(flags&STS_EXCLUDED!=0,expected,"{label}: unexpected native STS_EXCLUDED (flags={flags:#x})"),
                Ok(None)=>panic!("{label}: HOLD, native SyncTransferStatus property unavailable"),
                Err(error)=>panic!("{label}: HOLD, native SyncTransferStatus read failed: {error:#}"),
            }
        };
        assert_eq!(cloudsync::cloud::placeholder_is_excluded(&remote).unwrap(),Some(true));
        check_shell_exclusion(&remote,true,"excluded online-only file");
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&remote).unwrap(),Some(0),"excluding online-only must not fetch");
        assert_eq!(cloudsync::cloud::placeholder_is_excluded(&local).unwrap(),Some(true));
        check_shell_exclusion(&local,true,"excluded local file");
        assert_eq!(fs::read(&local).unwrap(),bytes);
        assert_eq!(mock.blob_requests().len(),blobs);
        assert_eq!(mock.commits().len(),commits,"excluded local file must not upload");
        checkpoint("excluded");
        let normal=first.join("copy.txt");
        fs::copy(&local,&normal).unwrap();
        let other=first.join("second.txt");
        let other_bytes=data(62,8*1024*1024);
        fs::write(&other,&other_bytes).unwrap();
        // Actual loopback object writes, held briefly at the response boundary
        // so the native file/directory status store can be observed mid-sync.
        mock.set_upload_response_delay(750);
        mock.set_upload_read_delay(2);
        let observed_file=other.clone();
        let observed_folder=first.clone();
        let file_total=other_bytes.len() as u64;
        let folder_total=file_total+bytes.len() as u64;
        for p in [&other,&first] {
            let set=cloudsync::cloud::shell_transfer_progress(p,1,4,true);
            let got=cloudsync::cloud::shell_read_transfer_progress(p);
            let clear=cloudsync::cloud::shell_transfer_progress(p,0,0,false);
            eprintln!("Shell explicit property roundtrip: set={set:?} read={got:?} clear={clear:?}");
        }
        let observed_gate=observation.clone();
        let observer=thread::spawn(move||{
            let until=Instant::now()+Duration::from_secs(45);
            let mut last=String::new();
            let mut genuine_progress=false;
            while Instant::now()<until{
                let held_before=observed_gate.as_ref().is_some_and(|gate|gate.upload_held.load(Ordering::SeqCst));
                let file=cloudsync::cloud::shell_read_transfer_progress(&observed_file);
                let folder=cloudsync::cloud::shell_read_transfer_progress(&observed_folder);
                let status=format!("file={file:?} folder={folder:?}"); if status!=last{eprintln!("Shell property observer: {status}");last=status;}
                if matches!(file,Ok(Some((done,total))) if done>0&&done<total&&total==file_total)
                    &&matches!(folder,Ok(Some((done,total))) if done>0&&done<total&&total==folder_total){
                    genuine_progress=true;
                    if let Some(gate)=&observed_gate {
                        if held_before&&gate.upload_held.load(Ordering::SeqCst){
                            gate.native_during_hold.store(true,Ordering::SeqCst);
                            eprintln!("OBSERVE_PROGRESS_READY: concurrent genuine intermediate file/folder values");
                            return true;
                        }
                    }else{return true;}
                }
                if genuine_progress&&observed_gate.as_ref().is_some_and(|gate|
                    gate.upload_waited.load(Ordering::SeqCst)&&!gate.upload_held.load(Ordering::SeqCst)){
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
            genuine_progress
        });
        sync.sync(true).unwrap();
        let progress_observed=observer.join().unwrap();
        mock.set_upload_response_delay(0);
        mock.set_upload_read_delay(0);
        assert_eq!(fs::read(&other).unwrap(),other_bytes);
        assert_eq!(cloudsync::cloud::shell_read_transfer_progress(&other).unwrap(),None);
        assert_eq!(cloudsync::cloud::shell_read_transfer_progress(&normal).unwrap(),None);
        assert_eq!(cloudsync::cloud::shell_read_transfer_progress(&first).unwrap(),None);
        assert!(placeholder_clean(&normal,"Team/first/copy.txt"));
        assert_eq!(fs::read(&normal).unwrap(),bytes);
        let second=team.join("second");
        fs::create_dir(&second).unwrap();
        sync.sync(true).unwrap();
        let moved=second.join("copy.txt");
        fs::rename(&normal,&moved).unwrap();
        sync.sync(true).unwrap();
        assert!(!normal.exists());
        assert!(placeholder_clean(&moved,"Team/second/copy.txt"));
        let renamed=second.join("renamed.txt");
        fs::rename(&moved,&renamed).unwrap();
        sync.sync(true).unwrap();
        assert!(!moved.exists());
        assert!(placeholder_clean(&renamed,"Team/second/renamed.txt"));
        checkpoint("rename");
        fs::remove_file(&renamed).unwrap();
        sync.sync(true).unwrap();
        assert!(!baseline_paths(&state).iter().any(|p|p.starts_with("Team/second/")));
        let second_id = lock(&mock.state).nodes.values().find(|n| n.is_folder && n.name == "second").unwrap().id;
        fs::remove_dir(&second).unwrap();
        // A filtered snapshot cannot authorize recursive provider deletion.
        let hold = sync.sync(true).unwrap_err();
        assert!(hold.root_cause().to_string().contains("recursive remote directory deletion is not qualified"), "{hold:#}");
        assert!(!second.exists());
        assert_eq!(mock.node_name(second_id).as_deref(), Some("second"));
        assert!(baseline_paths(&state).iter().any(|p|p=="Team/second"));
        fs::create_dir(&second).unwrap();
        sync.sync(true).unwrap();
        assert_eq!(fs::read(&local).unwrap(),bytes,"unrelated excluded file remains unchanged");
        // Inclusion restores the ordinary file's upload eligibility while the
        // online WPS placeholder keeps its original remote identity and data.
        fs::write(state.join("exclusions.txt"),"").unwrap();
        sync.sync(true).unwrap();
        assert_eq!(cloudsync::cloud::placeholder_is_excluded(&remote).unwrap(),Some(false));
        check_shell_exclusion(&remote,false,"re-included online-only file");
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&remote).unwrap(),Some(0));
        assert_eq!(cloudsync::cloud::placeholder_is_excluded(&local).unwrap(),Some(false));
        check_shell_exclusion(&local,false,"re-included local file");
        assert!(placeholder_clean(&local,"Team/first/excluded-local.txt"));
        assert_eq!(mock.content(remote_id),remote_bytes);
        checkpoint("included");
        checkpoint("close");
        sync.detach().unwrap();
        assert!(!cloudsync::cloud::owned_root(&root).unwrap());
        assert!(!cloudsync::cloud::is_placeholder(&local));
        assert_eq!(fs::read(&local).unwrap(),bytes);
        assert_eq!(fs::read(&remote).unwrap(),remote_bytes);
        assert!(mock.errors().is_empty(),"{:?}",mock.errors());
        assert!(progress_observed,"expected actual transfer progress in native file/folder Shell property store");
        // detach() is the normal checked hydrate/disconnect/revert/unregister
        // path. Do not call unregister from a destructor on failure.
        drop(sync);
        assert_eq!(id(temp.path()),temp_id);
        assert_eq!(id(&root),root_id);
        assert_eq!(id(&state),state_id);
        assert!(!cloudsync::cloud::owned_root(&root).unwrap());
        assert!(!cloudsync::cloud::explorer_registered(&root).unwrap());
        cloudsync::cloud::ensure_plain_tree(temp.path()).unwrap();
        // A failure anywhere above leaves this exact fixture intact for
        // owner-qualified recovery; only full success permits cleanup.
        // Visual HOLD is not a native test failure, but keep its own evidence
        // even after a successful strict detach. Acknowledgement is not proof
        // that Explorer actually displayed anything.
        if let Some(gate)=&observation {
            if gate.incomplete.load(Ordering::SeqCst)||!gate.native_during_hold.load(Ordering::SeqCst) {
                eprintln!("VISUAL_HOLD: native fixture detached; observation evidence retained");
                return;
            }
        }
        temp.disable_cleanup(false);
    }

    #[test]
    fn wps_fod_thumbnail_metadata_check_does_not_hydrate_real_png(){
        if !live(){return;}
        let mock=MockWps::start();
        let png=include_bytes!("fixtures/cloud_thumbnail_test.png");
        let id=mock.add_file(0,"synthetic.png",png);
        let temp=tempfile::tempdir().unwrap();
        let (root,state)=new_root(&temp,"wps-fod-thumbnail-metadata");
        let _cleanup=Cleanup{root:root.clone()};
        let mut sync=WpsSync::open(&root,&state,&config(&mock,true)).unwrap();
        sync.sync(true).unwrap();
        let photo=root.join("Team").join("synthetic.png");
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&photo).unwrap(),Some(0));
        let before=mock.blob_requests().len();
        assert!(!cloudsync::cloud::local_thumbnail_available(&photo).unwrap());
        assert_eq!(mock.blob_requests().len(),before,"metadata-only thumbnail availability must not download");
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&photo).unwrap(),Some(0));
        // Deliberately read the synthetic file as an explicit user-like
        // hydration, then the thumbnail should use the resident data.
        assert_eq!(fs::read(&photo).unwrap(),png);
        let after=mock.blob_requests().len();
        assert!(after>before);
        assert!(cloudsync::cloud::local_thumbnail_available(&photo).unwrap());
        assert_eq!(mock.blob_requests().len(),after);
        sync.detach().unwrap();
        assert!(!cloudsync::cloud::owned_root(&root).unwrap());
        assert_eq!(mock.content(id),png);
        assert!(mock.errors().is_empty(),"{:?}",mock.errors());
    }

    #[test]
    #[cfg(feature="owned-wps-loopback-fixture")]
    fn wps_fod_internal_index_restart_upload_and_detach(){
        if !live(){return;}
        let mock=MockWps::start();
        mock.add_file(0,"remote.bin",&data(17,4096));
        mock.add_folder(0,"Settled");
        let temp=tempfile::tempdir().unwrap();
        let root=temp.path().join("workspace");
        let _cleanup=Cleanup{root:root.clone()};
        let state=root.join(cloudsync::model::WORK).join(cloudsync::model::INTERNAL_INDEX);
        let cfg=config(&mock,true);
        let mut sync=WpsSync::open_owned_internal_drive_fixture(&temp,&mock.fixture_listener).unwrap();
        sync.sync(true).unwrap();
        let local=root.join("Team").join("CloudSyncShell.dll");
        let bytes=data(18,8192);
        fs::write(&local,&bytes).unwrap();
        sync.sync(false).unwrap();
        assert!(!mock.commits().is_empty());
        assert!(cloudsync::cloud::is_placeholder(&root.join("Team/Settled")));
        drop(sync);
        let mut sync=WpsSync::open_owned_internal_drive_fixture(&temp,&mock.fixture_listener).unwrap();
        sync.sync(false).unwrap();
        drop(sync);
        cloudsync::wps::sync::detach(&root,&state,&cfg).unwrap();
        assert_eq!(fs::read(local).unwrap(),bytes);
        assert!(!cloudsync::cloud::owned_root(&root).unwrap());
    }

    #[test]
    fn wps_fod_internal_index_is_hidden_and_never_synchronized(){
        if !live(){return;}
        use std::os::windows::fs::MetadataExt;
        let mock=MockWps::start();
        let preserved=mock.add_folder(0,".cloudsync-work");
        let preserved_contents=data(70,1024);
        let preserved_file=mock.add_file(preserved,"remote-user-data.bin",&preserved_contents);
        let temp=tempfile::tempdir().unwrap();
        let (root,_)=new_root(&temp,"wps-fod-internal-index");
        let work=root.join(cloudsync::model::WORK);
        let state=work.join(cloudsync::model::INTERNAL_INDEX);
        let _cleanup=Cleanup{root:root.clone()};
        assert!(!cloudsync::cloud::owned_root(&root).unwrap());
        let mut sync=WpsSync::open(&root,&state,&config(&mock,true)).unwrap();
        sync.sync(true).unwrap();
        assert_eq!(fs::metadata(&work).unwrap().file_attributes()&2,2);
        assert_eq!(fs::metadata(&state).unwrap().file_attributes()&2,2);
        assert!(!cloudsync::cloud::is_placeholder(&state));
        assert!(!root.join("Team").join(".cloudsync-work").exists());
        assert!(baseline_paths(&state).iter().all(|p|!p.contains(".cloudsync-work")));
        let sentinel=state.join("local-only-test.bin");
        let local=data(71,2345);
        fs::write(&sentinel,&local).unwrap();
        let commits=mock.commits().len();
        let blobs=mock.blob_requests().len();
        sync.sync(true).unwrap();
        assert_eq!(mock.commits().len(),commits);
        assert_eq!(mock.blob_requests().len(),blobs);
        assert_eq!(mock.node_name(preserved),Some(".cloudsync-work".into()));
        assert_eq!(mock.content(preserved_file),preserved_contents);
        assert_eq!(fs::read(&sentinel).unwrap(),local);
        assert!(!cloudsync::cloud::is_placeholder(&sentinel));
        assert_eq!(cloudsync::cloud::shell_read_transfer_progress(&state).ok().flatten(),None);
        sync.detach().unwrap();
        assert!(!cloudsync::cloud::owned_root(&root).unwrap());
        assert_eq!(fs::read(&sentinel).unwrap(),local);
        assert!(mock.errors().is_empty(),"{:?}",mock.errors());
    }

    #[test]
    #[cfg_attr(not(feature = "owned-wps-loopback-fixture"), ignore = "requires an owned loopback upload listener (--features owned-wps-loopback-fixture)")]
    fn wps_fod_retrofits_existing_synced_ordinary_files_without_reupload() {
        if !live() {
            return;
        }
        let mock = MockWps::start();
        let temp = tempfile::tempdir().unwrap();
        let (root, state) = upload_root(&temp);
        let _cleanup = Cleanup { root: root.clone() };
        let team = root.join("Team");
        fs::create_dir_all(&team).unwrap();
        let photo = data(51, 5_600);
        let notes = data(52, 1_200);
        let pof = data(53, 800);
        let dirty_old = data(54, 900);
        let dirty_new = data(55, 901);
        let excluded = b"private local bytes";
        fs::create_dir_all(&state).unwrap();
        fs::write(team.join("photo.jpg"), &photo).unwrap();
        fs::write(team.join("notes.txt"), &notes).unwrap();
        fs::write(team.join("export.pof"), &pof).unwrap();
        fs::write(team.join("dirty.txt"), &dirty_old).unwrap();
        fs::write(team.join("excluded.txt"), excluded).unwrap();
        fs::write(state.join("exclusions.txt"), "Team/excluded.txt\n").unwrap();
        // Build the pre-fix workspace with FOD off: local files are uploaded and
        // remain ordinary, with real-content-hash baselines.
        {
            let mut old = open_upload(&temp, &mock, false);
            old.sync(true).unwrap();
        }
        let commits = mock.commits().len();
        let blobs = mock.blob_requests().len();
        assert_eq!(commits, 4, "photo, notes, export.pof and dirty were uploaded once");
        for path in [&team.join("photo.jpg"), &team.join("notes.txt"), &team.join("export.pof"), &team.join("dirty.txt")] {
            assert!(!cloudsync::cloud::is_placeholder(path), "pre-fix upload stayed an ordinary file");
        }
        // Now a local edit happens before the upgrade: it is dirty and must be
        // uploaded normally, not marked against stale baseline bytes.
        fs::write(team.join("dirty.txt"), &dirty_new).unwrap();
        // Upgrade the same workspace to FOD. The first pass retrofits already
        // synced clean ordinary files from the current remote revision without
        // re-uploading or downloading; dirty files go through the normal upload.
        {
            let mut sync = open_upload(&temp, &mock, true);
            sync.sync(true).unwrap();
            assert_eq!(mock.commits().len(), commits + 1, "only the dirty file is uploaded; clean files are retrofitted");
            assert_eq!(mock.blob_requests().len(), blobs, "retrofit and the dirty upload must not download file content");
            for (path, name, content) in [(&team.join("photo.jpg"), "photo.jpg", photo.as_slice()), (&team.join("notes.txt"), "notes.txt", notes.as_slice())] {
                assert!(cloudsync::cloud::is_placeholder(path), "existing uploaded {name} becomes a placeholder");
                assert!(placeholder_clean(path, &format!("Team/{name}")), "retrofitted {name} must be in-sync");
                assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(path).unwrap(), Some(content.len() as u64));
                assert_eq!(fs::read(path).unwrap(), content);
            }
            let dirty_path = team.join("dirty.txt");
            assert!(cloudsync::cloud::is_placeholder(&dirty_path), "edited uploaded file becomes an in-sync placeholder after its upload");
            assert!(placeholder_clean(&dirty_path, "Team/dirty.txt"));
            assert_eq!(fs::read(&dirty_path).unwrap(), dirty_new);
            let dirty_id = lock(&mock.state).nodes.values().find(|n| n.name == "dirty.txt").unwrap().id;
            assert_eq!(mock.content(dirty_id), dirty_new, "dirty local edit was uploaded to WPS");
            // Converted .pof stays ordinary. Excluded local files get the
            // existing WPS exclusion marker placeholder (pin EXCLUDED), are not
            // uploaded, and keep their local-only bytes.
            assert!(!cloudsync::cloud::is_placeholder(&team.join("export.pof")), ".pof keeps ordinary conversion semantics");
            assert_eq!(fs::read(team.join("export.pof")).unwrap(), pof);
            assert!(cloudsync::cloud::excluded_placeholder(&team.join("excluded.txt")).unwrap(), "excluded local file gets the exclusion marker");
            assert_eq!(cloudsync::cloud::placeholder_is_excluded(&team.join("excluded.txt")).unwrap(), Some(true));
            assert_eq!(fs::read(team.join("excluded.txt")).unwrap(), excluded);
            assert!(lock(&mock.state).nodes.values().all(|n| n.name != "excluded.txt"), "excluded local file stays local");
            // The retrofitted baseline is synthetic; another pass is a stable no-op.
            let commits = mock.commits().len();
            let blobs = mock.blob_requests().len();
            sync.sync(true).unwrap();
            assert_eq!(mock.commits().len(), commits, "retrofit pass must be idempotent");
            assert_eq!(mock.blob_requests().len(), blobs);
            assert!(conflict_copies(&team).is_empty(), "retrofit must not create conflict copies");
            // Existing uploaded files now also respond to the Explorer actions.
            set_attrib(&team.join("notes.txt"), &["-P", "+U"]);
            sync.sync(true).unwrap();
            assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&team.join("notes.txt")).unwrap(), Some(0));
            set_attrib(&team.join("notes.txt"), &["+P", "-U"]);
            sync.sync(true).unwrap();
            assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&team.join("notes.txt")).unwrap(), Some(notes.len() as u64));
            assert_eq!(fs::read(team.join("notes.txt")).unwrap(), notes);
            sync.detach().unwrap();
        }
        let photo_id = lock(&mock.state).nodes.values().find(|n| n.name == "photo.jpg").unwrap().id;
        assert_eq!(mock.content(photo_id), photo);
        assert!(mock.errors().is_empty(), "{:?}", mock.errors());
    }

    #[test]
    fn wps_pause_third_party_reads_respect_hydration_policy_and_resident_bytes() {
        if !live() {
            return;
        }
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};
        use std::sync::mpsc;

        let mock = MockWps::start();
        let resident_bytes = data(71, 4_096);
        let cold_reject_bytes = data(72, 4_096);
        let cold_allow_bytes = data(73, 4_096);
        let paused_remote_bytes = data(74, 2_048);
        mock.add_file(0, "resident.bin", &resident_bytes);
        mock.add_file(0, "cold-reject.bin", &cold_reject_bytes);
        mock.add_file(0, "cold-allow.bin", &cold_allow_bytes);

        let temp = tempfile::tempdir().unwrap();
        let (root, state) = new_root(&temp, "wps-fod-pause-read");
        let _cleanup = Cleanup { root: root.clone() };
        let cfg = config(&mock, true);
        let config_path = temp.path().join("wps-pause-config.json");
        fs::write(&config_path, serde_json::to_vec(&cfg).unwrap()).unwrap();
        cloudsync::cloud::expose_placeholders().unwrap();
        let isolated = temp.path().join("isolated-app");
        fs::create_dir(&isolated).unwrap();

        struct AgentGuard(std::process::Child);
        impl Drop for AgentGuard {
            fn drop(&mut self) {
                if self.0.try_wait().ok().flatten().is_none() {
                    let _ = self.0.kill();
                    let _ = self.0.wait();
                }
            }
        }

        let spawn_agent = |policy: &str| {
            let mut child = Command::new(env!("CARGO_BIN_EXE_cloudsync"))
                .env("LOCALAPPDATA", &isolated)
                .env_remove("CLOUDSYNC_WPS_COOKIE")
                .args(["wps", "--root"])
                .arg(&root)
                .arg("--state")
                .arg(&state)
                .arg("--storage")
                .arg(&config_path)
                .args(["--interval", "10", "--pause-hydration", policy])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let stdout = child.stdout.take().unwrap();
            let (tx, rx) = mpsc::channel::<String>();
            let reader = thread::spawn(move || {
                for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                    let _ = tx.send(line);
                }
            });
            (AgentGuard(child), rx, reader)
        };

        let wait_stdout = |rx: &mpsc::Receiver<String>, needle: &str, timeout: Duration| {
            let deadline = Instant::now() + timeout;
            while Instant::now() < deadline {
                let rem = deadline.saturating_duration_since(Instant::now());
                match rx.recv_timeout(rem.min(Duration::from_millis(250))) {
                    Ok(line) if line.contains(needle) => return,
                    Ok(_) => continue,
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            panic!("timed out waiting for WPS agent stdout containing {needle:?}");
        };

        // Only this owned reader may be terminated on a fixture timeout.
        // Use private ordinary files so pipe backpressure cannot conceal a hang.
        let third_party_read = |target: &Path, expected: Option<&str>, budget: Duration| {
            use std::io::Read;
            let probe = tempfile::tempdir_in(temp.path()).unwrap();
            let stdout_path = probe.path().join("stdout.raw");
            let stderr_path = probe.path().join("stderr.raw");
            let create = |path: &Path| {
                fs::OpenOptions::new().write(true).create_new(true).open(path).unwrap()
            };
            let plain = target.to_string_lossy().strip_prefix(r"\\?\").unwrap_or(&target.to_string_lossy()).to_owned();
            let began = Instant::now();
            let mut reader = Command::new("pwsh")
                .env("CS_READ_TARGET", &plain)
                .args([
                    "-NoLogo", "-NoProfile", "-NonInteractive",
                    "-Command",
                    r#"$ErrorActionPreference='Stop'; try { $b=[IO.File]::ReadAllBytes($env:CS_READ_TARGET) } catch { $e=$_.Exception; while ($null -ne $e.InnerException) { $e=$e.InnerException }; if ($e.HResult -eq -2147024503) { [Console]::Error.WriteLine('CLOUD_READ_ABORTED:80070189'); exit 23 }; [Console]::Error.WriteLine(('CLOUD_READ_OTHER:{0:X8}' -f $e.HResult)); exit 24 }; [Console]::WriteLine([BitConverter]::ToString([Security.Cryptography.SHA256]::HashData($b)).Replace('-','').ToLowerInvariant()); exit 0"#,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::from(create(&stdout_path)))
                .stderr(Stdio::from(create(&stderr_path)))
                .spawn().expect("spawn external third-party reader");
            let pid = reader.id();
            let deadline = began + budget;
            let mut observed = None;
            let mut observation_error = None;
            loop {
                match reader.try_wait() {
                    Ok(Some(status)) => { observed = Some(status); break; }
                    Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
                    Ok(None) => break,
                    Err(error) => { observation_error = Some(error); break; }
                }
            }
            let elapsed = began.elapsed();
            let natural = observed.is_some() && observation_error.is_none();
            if observed.is_none() {
                // A timeout is a failed observation, never a rejection PASS.
                // Use the retained Child handle only, never PID enumeration.
                let kill = reader.kill();
                let cleanup_deadline = Instant::now() + Duration::from_secs(5);
                while Instant::now() < cleanup_deadline {
                    match reader.try_wait() {
                        Ok(Some(status)) => { observed = Some(status); break; }
                        Ok(None) => thread::sleep(Duration::from_millis(20)),
                        Err(_) => break,
                    }
                }
                eprintln!("owned third-party reader incomplete observation pid={pid}, error={observation_error:?}, kill={kill:?}, terminal={observed:?}");
            }
            let raw = |path: &Path| {
                let mut bytes = Vec::new();
                fs::File::open(path).unwrap().take(4097).read_to_end(&mut bytes).unwrap();
                bytes
            };
            let stdout = raw(&stdout_path);
            let stderr = raw(&stderr_path);
            eprintln!("third-party reader pid={pid} natural={natural} elapsed={elapsed:?} budget={budget:?} terminal={observed:?} stdout={stdout:?} stderr={stderr:?}");
            assert!(natural && elapsed <= budget, "third-party read did not naturally finish within {budget:?}");
            assert!(stdout.len() <= 4096 && stderr.len() <= 4096, "third-party reader output exceeded bound");
            let code = observed.unwrap().code();
            if let Some(digest) = expected {
                assert_eq!(code, Some(0), "expected successful third-party read");
                assert!(stderr.is_empty(), "unexpected successful reader diagnostic");
                assert_eq!(std::str::from_utf8(&stdout).unwrap().trim_end_matches(['\r','\n']), digest);
            } else {
                // ERROR_CLOUD_FILE_REQUEST_ABORTED (WinError.h 393),
                // HRESULT_FROM_WIN32=0x80070189. Wrong path, tool failure,
                // unrelated exceptions and timeouts are not accepted.
                assert_eq!(code, Some(23), "expected exact native cloud request abortion");
                assert!(stdout.is_empty(), "aborted read unexpectedly produced bytes");
                assert_eq!(std::str::from_utf8(&stderr).unwrap().trim_end_matches(['\r','\n']), "CLOUD_READ_ABORTED:80070189");
            }
        };

        let team = root.join("Team");
        let resident = team.join("resident.bin");
        let cold_reject = team.join("cold-reject.bin");
        let cold_allow = team.join("cold-allow.bin");
        let while_paused = team.join("while-paused.bin");

        // Phase 1: --pause-hydration reject
        let (mut child, rx, reader) = spawn_agent("reject");
        wait_stdout(&rx, "SYNC OK", Duration::from_secs(30));
        for p in [&resident, &cold_reject, &cold_allow] {
            assert!(cloudsync::cloud::is_placeholder(p));
            assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(p).unwrap(), Some(0));
        }
        third_party_read(&resident, Some(&sha256_hex(&resident_bytes)), Duration::from_secs(30));
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&resident).unwrap(), Some(resident_bytes.len() as u64));
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&cold_reject).unwrap(), Some(0));

        let pause_marker = state.join("pause.request");
        fs::write(&pause_marker, b"0\n").unwrap();
        wait_stdout(&rx, "SYNC PAUSED", Duration::from_secs(15));
        let blobs_at_pause = mock.blob_requests().len();
        mock.add_file(0, "while-paused.bin", &paused_remote_bytes);

        // Resident placeholder stays readable by a third-party process with zero network traffic.
        third_party_read(&resident, Some(&sha256_hex(&resident_bytes)), Duration::from_secs(30));
        assert_eq!(mock.blob_requests().len(), blobs_at_pause);

        // Unhydrated online-only placeholder is rejected cleanly while paused under Policy::Reject.
        third_party_read(&cold_reject, None, Duration::from_secs(10));
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&cold_reject).unwrap(), Some(0));
        assert_eq!(mock.blob_requests().len(), blobs_at_pause);
        assert!(!while_paused.exists(), "background sync must not pull new remote items while paused");

        // Resume: background sync pulls while-paused.bin and third-party hydration succeeds again.
        fs::remove_file(&pause_marker).unwrap();
        wait_stdout(&rx, "SYNC RESUMED", Duration::from_secs(15));
        wait_stdout(&rx, "SYNC OK", Duration::from_secs(30));
        assert!(while_paused.exists() && cloudsync::cloud::is_placeholder(&while_paused));
        third_party_read(&cold_reject, Some(&sha256_hex(&cold_reject_bytes)), Duration::from_secs(30));
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&cold_reject).unwrap(), Some(cold_reject_bytes.len() as u64));

        fs::write(state.join("stop.request"), b"1").unwrap();
        assert!(child.0.wait().unwrap().success());
        reader.join().unwrap();

        // Phase 2: --pause-hydration allow allows on-demand third-party reads while sync is paused.
        let (mut child, rx, reader) = spawn_agent("allow");
        wait_stdout(&rx, "SYNC OK", Duration::from_secs(30));
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&cold_allow).unwrap(), Some(0));
        fs::write(&pause_marker, b"0\n").unwrap();
        wait_stdout(&rx, "SYNC PAUSED", Duration::from_secs(15));
        third_party_read(&cold_allow, Some(&sha256_hex(&cold_allow_bytes)), Duration::from_secs(30));
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&cold_allow).unwrap(), Some(cold_allow_bytes.len() as u64));

        fs::remove_file(&pause_marker).unwrap();
        wait_stdout(&rx, "SYNC RESUMED", Duration::from_secs(15));
        fs::write(state.join("detach.request"), b"1").unwrap();
        wait_stdout(&rx, "DETACH OK", Duration::from_secs(30));
        assert!(child.0.wait().unwrap().success());
        reader.join().unwrap();
        assert!(!cloudsync::cloud::owned_root(&root).unwrap());
        assert_eq!(fs::read(&resident).unwrap(), resident_bytes);
        assert_eq!(fs::read(&cold_reject).unwrap(), cold_reject_bytes);
        assert_eq!(fs::read(&cold_allow).unwrap(), cold_allow_bytes);
        assert_eq!(fs::read(&while_paused).unwrap(), paused_remote_bytes);
        assert!(mock.errors().is_empty(), "{:?}", mock.errors());
    }
}
