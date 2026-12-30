//! Deterministic local mock-server integration tests for `WpsSync`.
//! Run `cargo test --test wps_mock` to verify custom-origin upload refusal.
//! Run `cargo test --features owned-wps-loopback-fixture --test wps_mock`
//! to exercise successful writes using a retained listener and inert session.
//!
//! Every test owns its loopback `TcpListener` on an OS-assigned ephemeral port
//! and its own temporary workspace/state directories, so tests are parallel
//! safe and never touch the live WPS service or a real cookie. The cookie is a
//! synthetic fixture; the mock validates upload tickets, commit bodies and the
//! exact cookie header sent on each authenticated request.
//!
//! The mock follows the payload shapes the client expects: metadata uses
//! `fileinfo.fileid`, listings use `files[].id`, and an upload is three steps
//! (create_update ticket -> PUT object bytes with ETag -> commit).

use cloudsync::remote_store::Config;
#[cfg(feature="owned-wps-loopback-fixture")]
use cloudsync::wps::sync::OwnedSyncFixture;
use cloudsync::wps::{ops, WpsClient, WpsSync};
use serde_json::{json, Value};
use sha1::Digest as _;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tempfile::TempDir;

const INITIAL_COOKIE: &str = "wps_sid=test; exp=60; nexp=60";
const USER_ID: i64 = 10001;
const COMPANY_ID: i64 = 1001;
const GROUP_ID: i64 = 100;
const ROOT_ID: i64 = 200;
const OTHER_ROOT_ID: i64 = 210;
// Explicit opt-in synthetic rapid object, never an actual WPS account.
const RAPID_CONNECTION_TEST_NONCE: &str = "0123456789abcdef0000000000000001";
const RAPID_FIXTURE_BYTES: &[u8] = b"CloudSync owned rapid fixture v1\n";
const RAPID_FIXTURE_MD5: &str = "cbaeba05221f355e6d11b3bccb620c0b";
const RAPID_CONNECTION_TEST_BYTES: &[u8] = b"CloudSync WPS storage connection test\nnonce=0123456789abcdef0000000000000001\n";
const RAPID_CONNECTION_TEST_MD5: &str = "13a06135104d68f6f7f9739a604c0003";

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn sha1_hex(bytes: &[u8]) -> String {
    hex(&sha1::Sha1::digest(bytes))
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&sha2::Sha256::digest(bytes))
}

// ---------------------------------------------------------------------------
// In-memory WPS fixture and mock HTTP server
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Node {
    id: i64,
    group_id: i64,
    parent_id: i64,
    name: String,
    is_folder: bool,
    content: Vec<u8>,
    fver: i64,
    ctime: i64,
    mtime: i64,
}

impl Node {
    fn fsize(&self) -> i64 {
        self.content.len() as i64
    }

    fn fsha(&self) -> String {
        if self.is_folder {
            String::new()
        } else {
            sha1_hex(&self.content)
        }
    }

    /// Listing entries in the real API use `id`.
    fn listing_json(&self) -> Value {
        json!({
            "id": self.id,
            "groupid": self.group_id,
            "parentid": self.parent_id,
            "fname": self.name,
            "fsize": self.fsize(),
            "ftype": if self.is_folder { "folder" } else { "file" },
            "ctime": self.ctime,
            "mtime": self.mtime,
            "fver": self.fver,
            "fsha": self.fsha(),
            "deleted": false,
        })
    }

    /// Metadata `fileinfo` objects use `fileid` (the client's `WpsFile::id` alias).
    fn metadata_json(&self) -> Value {
        json!({
            "fileid": self.id,
            "groupid": self.group_id,
            "parentid": self.parent_id,
            "fname": self.name,
            "fsize": self.fsize(),
            "ftype": if self.is_folder { "folder" } else { "file" },
            "ctime": self.ctime,
            "mtime": self.mtime,
            "fver": self.fver,
            "fsha": self.fsha(),
            "deleted": false,
        })
    }
}

#[derive(Clone, Debug)]
struct RecordedRequest {
    method: String,
    path: String,
    query: Vec<(String, String)>,
    cookie: Option<String>,
}

#[derive(Clone, Debug)]
struct PendingUpload {
    requester_kso:Option<String>,
    token: String,
    group_id: i64,
    parent_id: i64,
    name: String,
    size: usize,
    sha1: String,
    sha256: String,
    existing_id: Option<i64>,
    etag: String,
    store: String,
    uploaded: Option<Vec<u8>>,
}

#[derive(Clone, Debug)]
struct CommitRecord {
    id: i64,
    name: String,
    parent_id: i64,
    fver: i64,
    updated: bool,
}

#[derive(Clone, Debug)]
struct CreateTicket {
    group_id: i64,
    parent_id: i64,
    name: String,
    size: usize,
    sha1: String,
    sha256: String,
    existing_id: Option<i64>,
}

// A deliberate no-CAS fixture for two independently running normal
// clients. It never adds a conditional commit primitive that the actual
// protocol lacks. Both final metadata reads see the old version; the
// second unconditional commit is delayed until the first client exits.
struct CommitRace {
    file_id:i64,
    late_sha1:String,
    state:Mutex<(usize,bool)>,
    changed:Condvar,
}
impl CommitRace {
    fn new(file_id:i64,late_sha1:String)->Self{Self{file_id,late_sha1,state:Mutex::new((0,false)),changed:Condvar::new()}}
    fn precheck(&self)->bool{
        let mut state=self.state.lock().unwrap();
        if state.0>=2{return true;}
        state.0+=1;self.changed.notify_all();
        let (state,_)=self.changed.wait_timeout_while(state,Duration::from_secs(12),|s|s.0<2).unwrap();
        state.0>=2
    }
    fn late_commit(&self)->bool{
        let state=self.state.lock().unwrap();
        let (state,_)=self.changed.wait_timeout_while(state,Duration::from_secs(20),|s|!s.1).unwrap();
        state.1
    }
    fn release_late(&self){let mut state=self.state.lock().unwrap();state.1=true;self.changed.notify_all();}
    fn prechecks(&self)->usize{self.state.lock().unwrap().0}
}
struct MockState {
    rapid_fixture_enabled: bool,
    rapid_fixture_connection_test: bool,
    rapid_fixture_lookup_accepted:bool,
    body_selector_fixture:bool,
    known_header_selector_fixture:bool,
    contradictory_selector_fixture:bool,
    upload_read_delay_ms:u64,
    chunked_blob_fixture:Option<(i64,bool)>, // exact owned blob id, optionally short
    interrupt_chunked_once: Option<i64>,
    corrupt_blob_once: Option<i64>,
    omit_listing_sha:bool, verification_blob_unavailable:bool, receipt_interrupted_fault:bool, receipt_failed_blobs:Vec<i64>,
    omit_commit_identity_once:Option<String>,
    #[cfg(feature="owned-wps-loopback-fixture")]
    commit_503_after_apply_once:Option<String>,
    #[cfg(feature="owned-wps-loopback-fixture")]
    commit_disconnect_after_apply_once:Option<String>,
    empty_checksum_target:Option<String>,
    alias_folder_metadata:bool,
    multiple_sessions:bool,
    issued_kso:BTreeSet<String>,
    race:Option<Arc<CommitRace>>,
    addr: SocketAddr,
    nodes: BTreeMap<i64, Node>,
    next_id: i64,
    clock: i64,
    pending: BTreeMap<String, PendingUpload>,
    next_token: u64,
    userid: i64,
    companyid: i64,
    userid_after_grant: Option<i64>,
    rot: u64,
    current_kso: Option<String>,
    requests: Vec<RecordedRequest>,
    protocol_errors: Vec<String>,
    auth_rejections: Vec<String>,
    mutations: Vec<String>,
    commits: Vec<CommitRecord>,
    blob_downloads: Vec<i64>,
    download_urls: Vec<i64>,
    create_update_bodies: Vec<Value>,
    commit_bodies: Vec<Value>,
    folder_bodies: Vec<Value>,
    rename_requests: Vec<(i64, i64, Value)>,
    move_requests: Vec<Value>,
    delete_requests: Vec<Value>,
    #[cfg(feature="owned-wps-loopback-fixture")]
    defer_single_leaf_delete_ack: bool,
    #[cfg(feature="owned-wps-loopback-fixture")]
    synthetic_fresh_scope_arm: Option<&'static str>,
    #[cfg(feature="owned-wps-loopback-fixture")]
    sdk_delete_wrong_parent_after_ack: bool,
    #[cfg(feature="owned-wps-loopback-fixture")]
    sdk_delete_wrong_parent_once: bool,
    #[cfg(feature="owned-wps-loopback-fixture")]
    sdk_delete_503_once: bool,
    #[cfg(feature="owned-wps-loopback-fixture")]
    namespace_rename_503_after_apply: bool,
    #[cfg(feature="owned-wps-loopback-fixture")]
    namespace_duplicate_result_after_apply: bool,
    #[cfg(feature="owned-wps-loopback-fixture")]
    namespace_omit_renamed_listing_once: bool,
    #[cfg(feature="owned-wps-loopback-fixture")]
    omit_hello_once: bool,
}

impl MockState {
    /// A fixture with only the root folders, for scenarios that create all
    /// file content themselves (e.g. transparently transformed uploads).
    fn empty(addr: SocketAddr) -> Self {
        let mut state = Self::new(addr);
        state.nodes.retain(|id, _| *id == ROOT_ID || *id == OTHER_ROOT_ID);
        state
    }

    fn new(addr: SocketAddr) -> Self {
        let mut nodes = BTreeMap::new();
        let mut add = |id: i64, group_id: i64, parent_id: i64, name: &str, is_folder: bool, content: &[u8], fver: i64, mtime: i64| {
            nodes.insert(
                id,
                Node {
                    id,
                    group_id,
                    parent_id,
                    name: name.to_owned(),
                    is_folder,
                    content: content.to_vec(),
                    fver,
                    ctime: mtime,
                    mtime,
                },
            );
        };
        add(ROOT_ID, GROUP_ID, 0, "Root", true, b"", 5, 1_700_000_000);
        add(201, GROUP_ID, ROOT_ID, "hello.txt", false, b"hello from remote\n", 3, 1_700_000_100);
        add(202, GROUP_ID, ROOT_ID, "docs", true, b"", 2, 1_700_000_150);
        add(203, GROUP_ID, 202, "nested.txt", false, b"nested remote content\n", 4, 1_700_000_300);
        add(OTHER_ROOT_ID, GROUP_ID, 0, "Other", true, b"", 1, 1_700_000_400);
        add(211, GROUP_ID, OTHER_ROOT_ID, "outside.txt", false, b"outside the selected root\n", 1, 1_700_000_500);
        Self {
            addr,
            rapid_fixture_enabled:false,
            rapid_fixture_connection_test:false,
            rapid_fixture_lookup_accepted:false,
            body_selector_fixture:false,
            known_header_selector_fixture:false,
            contradictory_selector_fixture:false,
            upload_read_delay_ms:0,
            chunked_blob_fixture:None,
            interrupt_chunked_once: None,
            corrupt_blob_once: None,
            omit_listing_sha:false, verification_blob_unavailable:false, receipt_interrupted_fault:false, receipt_failed_blobs:Vec::new(),
            omit_commit_identity_once:None,
            #[cfg(feature="owned-wps-loopback-fixture")]
            commit_503_after_apply_once:None,
            #[cfg(feature="owned-wps-loopback-fixture")]
            commit_disconnect_after_apply_once:None,
            empty_checksum_target:None,
            alias_folder_metadata:false,
            multiple_sessions:false,
            issued_kso:BTreeSet::new(),
            race:None,
            nodes,
            next_id: 1000,
            clock: 1_700_001_000,
            pending: BTreeMap::new(),
            next_token: 0,
            userid: USER_ID,
            companyid: COMPANY_ID,
            userid_after_grant: None,
            rot: 0,
            current_kso: None,
            requests: Vec::new(),
            protocol_errors: Vec::new(),
            auth_rejections: Vec::new(),
            mutations: Vec::new(),
            commits: Vec::new(),
            blob_downloads: Vec::new(),
            download_urls: Vec::new(),
            create_update_bodies: Vec::new(),
            commit_bodies: Vec::new(),
            folder_bodies: Vec::new(),
            rename_requests: Vec::new(),
            move_requests: Vec::new(),
            delete_requests: Vec::new(),
            #[cfg(feature="owned-wps-loopback-fixture")]
            defer_single_leaf_delete_ack: false,
            #[cfg(feature="owned-wps-loopback-fixture")]
            synthetic_fresh_scope_arm: None,
            #[cfg(feature="owned-wps-loopback-fixture")]
            sdk_delete_wrong_parent_after_ack: false,
            #[cfg(feature="owned-wps-loopback-fixture")]
            sdk_delete_wrong_parent_once: false,
            #[cfg(feature="owned-wps-loopback-fixture")]
            sdk_delete_503_once: false,
            #[cfg(feature="owned-wps-loopback-fixture")]
            namespace_rename_503_after_apply: false,
            #[cfg(feature="owned-wps-loopback-fixture")]
            namespace_duplicate_result_after_apply: false,
            #[cfg(feature="owned-wps-loopback-fixture")]
            namespace_omit_renamed_listing_once: false,
            #[cfg(feature="owned-wps-loopback-fixture")]
            omit_hello_once: false,
        }
    }
}

fn state_lock(state: &Arc<Mutex<MockState>>) -> MutexGuard<'_, MockState> {
    state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct MockWps {
    addr: SocketAddr,
    #[cfg(feature="owned-wps-loopback-fixture")]
    fixture_listener:TcpListener,
    state: Arc<Mutex<MockState>>,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl MockWps {
    fn start() -> Self {
        Self::start_with(false)
    }

    fn start_empty() -> Self {
        Self::start_with(true)
    }

    fn start_with(empty: bool) -> Self {Self::start_mode(empty,false)}
    fn start_concurrent() -> Self {Self::start_mode(false,true)}
    fn start_mode(empty:bool, parallel:bool)->Self{
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind mock WPS listener on an ephemeral loopback port");
        listener.set_nonblocking(true).expect("nonblocking mock WPS listener");
        let addr = listener.local_addr().expect("mock WPS local address");
        #[cfg(feature="owned-wps-loopback-fixture")]
        let fixture_listener=listener.try_clone().expect("retain mock WPS owned listener");
        let state = Arc::new(Mutex::new(if empty { MockState::empty(addr) } else { MockState::new(addr) }));
        if parallel{state_lock(&state).multiple_sessions=true;}
        let stop = Arc::new(AtomicBool::new(false));
        let thread_state = Arc::clone(&state);
        let thread_stop = Arc::clone(&stop);
        let join = thread::Builder::new()
            .name("mock-wps-server".into())
            .spawn(move || {
                let mut workers=Vec::new();
                while !thread_stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            // On Windows an accepted socket can inherit the
                            // listener's non-blocking mode; force blocking reads
                            // so a request whose bytes arrive just after accept
                            // is never mistaken for a closed connection.
                            let _ = stream.set_nonblocking(false);
                            let connection_state = Arc::clone(&thread_state);
                            let handle=move||{
                            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                serve_connection(stream, Arc::clone(&connection_state))
                            }));
                            match outcome {
                                Ok(Ok(())) => {}
                                Ok(Err(error)) => {
                                    state_lock(&connection_state).protocol_errors.push(format!("mock connection I/O error: {error}"));
                                }
                                Err(_) => {
                                    state_lock(&connection_state).protocol_errors.push("mock connection handler panicked".into());
                                }
                            }
                            };
                            if parallel{workers.push(thread::spawn(handle));}else{handle();}
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(2)),
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(error) => {
                            state_lock(&thread_state).protocol_errors.push(format!("accept failed: {error}"));
                            break;
                        }
                    }
                }
                for worker in workers{let _=worker.join();}
            })
            .expect("spawn mock WPS server thread");
        Self { addr, #[cfg(feature="owned-wps-loopback-fixture")] fixture_listener, state, stop, join: Some(join) }
    }

    fn node(&self, id: i64) -> Option<Node> {
        state_lock(&self.state).nodes.get(&id).cloned()
    }

    fn child(&self, parent_id: i64, name: &str) -> Option<Node> {
        state_lock(&self.state).nodes.values().find(|n| n.parent_id == parent_id && n.name == name).cloned()
    }

    fn children(&self, parent_id: i64) -> Vec<Node> {
        state_lock(&self.state).nodes.values().filter(|n| n.parent_id == parent_id).cloned().collect()
    }

    fn remote_tree(&self, root_id: i64, root_name: &str) -> BTreeMap<String, Vec<u8>> {
        let st = state_lock(&self.state);
        let mut out = BTreeMap::new();
        collect_remote_files(&st.nodes, root_id, root_name, &mut out);
        out
    }

    fn mutations(&self) -> Vec<String> {
        state_lock(&self.state).mutations.clone()
    }

    fn protocol_errors(&self) -> Vec<String> {
        state_lock(&self.state).protocol_errors.clone()
    }

    fn auth_rejections(&self) -> Vec<String> {
        state_lock(&self.state).auth_rejections.clone()
    }

    fn requests(&self) -> Vec<RecordedRequest> {
        state_lock(&self.state).requests.clone()
    }

    fn cookies_for(&self, path_suffix: &str) -> Vec<String> {
        state_lock(&self.state)
            .requests
            .iter()
            .filter(|r| r.path == path_suffix)
            .filter_map(|r| r.cookie.clone())
            .collect()
    }

    fn blob_downloads(&self) -> Vec<i64> {
        state_lock(&self.state).blob_downloads.clone()
    }

    fn commits(&self) -> Vec<CommitRecord> {
        state_lock(&self.state).commits.clone()
    }

    fn create_updates(&self) -> Vec<Value> {
        state_lock(&self.state).create_update_bodies.clone()
    }

    fn commit_bodies(&self) -> Vec<Value> {
        state_lock(&self.state).commit_bodies.clone()
    }

    fn folder_requests(&self) -> Vec<Value> {
        state_lock(&self.state).folder_bodies.clone()
    }

    fn delete_requests(&self) -> Vec<Value> {
        state_lock(&self.state).delete_requests.clone()
    }

    fn move_requests(&self) -> Vec<Value> {
        state_lock(&self.state).move_requests.clone()
    }

    fn rename_requests(&self) -> Vec<(i64, i64, Value)> {
        state_lock(&self.state).rename_requests.clone()
    }

    fn rot(&self) -> u64 {
        state_lock(&self.state).rot
    }

    fn set_userid(&self, userid: i64) {
        state_lock(&self.state).userid = userid;
    }

    fn change_userid_on_next_grant(&self, userid: i64) {
        state_lock(&self.state).userid_after_grant = Some(userid);
    }

    // Fixture-side remote edits (what another WPS client would do); these do
    // not appear in `mutations()`, which records client-driven sync writes.
    fn fixture_update(&self, id: i64, bytes: &[u8]) -> i64 {
        let mut st = state_lock(&self.state);
        let mtime = st.clock + 1;
        st.clock = mtime;
        let node = st.nodes.get_mut(&id).expect("fixture update of an existing node");
        assert!(!node.is_folder, "fixture_update targets files");
        node.content = bytes.to_vec();
        node.fver += 1;
        node.mtime = mtime;
        node.fver
    }

    fn fixture_rename(&self, id: i64, new_name: &str) -> i64 {
        let mut st = state_lock(&self.state);
        let mtime = st.clock + 1;
        st.clock = mtime;
        let node = st.nodes.get_mut(&id).expect("fixture rename of an existing node");
        node.name = new_name.to_owned();
        node.fver += 1;
        node.mtime = mtime;
        node.fver
    }

    fn fixture_move(&self, id: i64, parent_id: i64) {
        let mut st = state_lock(&self.state);
        let mtime = st.clock + 1;
        st.clock = mtime;
        let node = st.nodes.get_mut(&id).expect("fixture move of an existing node");
        node.parent_id = parent_id;
        node.fver += 1;
        node.mtime = mtime;
    }

    fn fixture_delete(&self, id: i64) {
        let mut st = state_lock(&self.state);
        let mut doomed = BTreeSet::new();
        let mut stack = vec![id];
        while let Some(next) = stack.pop() {
            if doomed.insert(next) {
                stack.extend(st.nodes.values().filter(|n| n.parent_id == next).map(|n| n.id).collect::<Vec<_>>());
            }
        }
        for id in doomed {
            st.nodes.remove(&id);
        }
    }

    fn fixture_add_file(&self, parent_id: i64, name: &str, bytes: &[u8]) -> i64 {
        let mut st=state_lock(&self.state);
        assert!(st.nodes.get(&parent_id).is_some_and(|node|node.is_folder),"fixture parent must be an existing folder");
        let id=st.next_id;
        st.next_id+=1;
        let mtime=st.clock+1;
        st.clock=mtime;
        st.nodes.insert(id,Node{id,group_id:GROUP_ID,parent_id,name:name.to_owned(),is_folder:false,
            content:bytes.to_vec(),fver:1,ctime:mtime,mtime});
        id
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

fn collect_remote_files(nodes: &BTreeMap<i64, Node>, parent_id: i64, prefix: &str, out: &mut BTreeMap<String, Vec<u8>>) {
    for node in nodes.values().filter(|n| n.parent_id == parent_id) {
        let path = format!("{prefix}/{}", node.name);
        if node.is_folder {
            collect_remote_files(nodes, node.id, &path, out);
        } else {
            out.insert(path, node.content.clone());
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal HTTP/1.1 server plumbing (one request per connection, `Connection: close`)
// ---------------------------------------------------------------------------

#[derive(Debug)]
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

    fn cookie(&self) -> Option<&str> {
        self.header("cookie")
    }

    fn query(&self, name: &str) -> Option<&str> {
        self.query.iter().find(|(key, _)| key == name).map(|(_, value)| value.as_str())
    }
}

struct HttpResponse {
    disconnect_before_response: bool,
    chunked:bool,
    interrupt_chunked: bool,
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn json(status: u16, value: Value) -> Self {
        Self {
            disconnect_before_response:false,
            chunked:false,
            interrupt_chunked: false,
            status,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: value.to_string().into_bytes(),
        }
    }

    fn ok() -> Self {
        Self::json(200, json!({"result": "ok"}))
    }

    fn with_header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_owned(), value.into()));
        self
    }
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n").map(|pos| pos + 4)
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
                    Some(byte) => {
                        out.push(byte);
                        index += 3;
                    }
                    None => {
                        out.push(b'%');
                        index += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn read_request(stream: &mut TcpStream,upload_read_delay_ms:u64) -> std::io::Result<Option<HttpRequest>> {
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        if let Some(end) = find_header_end(&buffer) {
            break end;
        }
        if buffer.len() > 2 * 1024 * 1024 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "request headers too large"));
        }
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Ok(None);
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    let head = String::from_utf8_lossy(&buffer[..header_end - 4]).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut fields = request_line.split_whitespace();
    let method = fields.next().unwrap_or_default().to_ascii_uppercase();
    let target = fields.next().unwrap_or_default().to_owned();
    let (path, query_text) = match target.split_once('?') {
        Some((path, query)) => (path.to_owned(), query),
        None => (target, ""),
    };
    let query = query_text
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((key, value)) => (percent_decode(key), percent_decode(value)),
            None => (percent_decode(pair), String::new()),
        })
        .collect::<Vec<_>>();
    let headers = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect::<Vec<_>>();
    if headers.iter().any(|(name, value)| name == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked")) {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "chunked request bodies are not supported by this mock"));
    }
    let expects_continue = headers.iter().any(|(name, value)| name == "expect" && value.eq_ignore_ascii_case("100-continue"));
    if expects_continue {
        stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        stream.flush()?;
    }
    let content_length = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = buffer[header_end..].to_vec();
    while body.len() < content_length {
        if method=="PUT"&&upload_read_delay_ms>0{thread::sleep(Duration::from_millis(upload_read_delay_ms));}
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
    // The handler has consumed the request and applied its synthetic mutation.
    // Close the owned TCP stream before any status line or response bytes.
    if response.disconnect_before_response{
        return stream.shutdown(std::net::Shutdown::Write);
    }
    let reason = match response.status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Status",
    };
    let mut out = Vec::new();
    out.extend_from_slice(format!("HTTP/1.1 {} {}\r\n", response.status, reason).as_bytes());
    if response.chunked{out.extend_from_slice(b"Transfer-Encoding: chunked\r\nConnection: close\r\n");}
    else{out.extend_from_slice(format!("Content-Length: {}\r\nConnection: close\r\n", response.body.len()).as_bytes());}
    for (name, value) in &response.headers {
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    if response.chunked{
        // Preserve tiny frame coverage for small fixtures. Stream large
        // bodies directly so the mock never builds a second framed copy.
        stream.write_all(&out)?;
        let frame = if response.body.len() > 65536 { 65536 } else { 7 };
        for part in response.body.chunks(frame) {
            write!(stream, "{:x}\r\n", part.len())?;
            stream.write_all(part)?;
            stream.write_all(b"\r\n")?;
        }
        if !response.interrupt_chunked {
            stream.write_all(b"0\r\n\r\n")?;
        }
        return stream.flush();
    }else{out.extend_from_slice(&response.body);}
    stream.write_all(&out)?;
    stream.flush()
}

fn serve_connection(mut stream: TcpStream, state: Arc<Mutex<MockState>>) -> std::io::Result<()> {
    let delay=state_lock(&state).upload_read_delay_ms;
    let request = match read_request(&mut stream,delay)? {
        Some(request) => request,
        None => return Ok(()),
    };
    let (addr, _) = {
        let mut st = state_lock(&state);
        st.requests.push(RecordedRequest {
            method: request.method.clone(),
            path: request.path.clone(),
            query: request.query.clone(),
            cookie: request.cookie().map(str::to_owned),
        });
        (st.addr, ())
    };
    let race=state_lock(&state).race.clone();
    if let Some(gate)=&race{
        if request.method=="POST"&&request.path=="/api/v5/files/file"&&
           serde_json::from_slice::<Value>(&request.body).ok().and_then(|v|v.get("sha1").and_then(Value::as_str).map(str::to_owned)).as_deref()==Some(gate.late_sha1.as_str()){
            if !gate.late_commit(){return Err(std::io::Error::new(std::io::ErrorKind::TimedOut,"synthetic late commit gate timed out"));}
        }
    }
    let response = handle_request(&state, addr, &request);
    if let Some(gate)=&race{
        let target=format!("/api/v5/files/{}/metadata",gate.file_id);
        let requester=cookie_value(request.cookie().unwrap_or(""),"kso_sid");
        let completed_ticket={
            let st=state_lock(&state);
            requester.is_some()&&st.pending.values().any(|p|p.existing_id==Some(gate.file_id)&&p.uploaded.is_some()&&p.requester_kso.as_deref()==requester)
        };
        if request.method=="GET"&&request.path==target&&response.status==200&&completed_ticket{
            if !gate.precheck(){return Err(std::io::Error::new(std::io::ErrorKind::TimedOut,"synthetic paired metadata gate timed out"));}
        }
    }
    write_response(&mut stream, response)
}

// ---------------------------------------------------------------------------
// Mock endpoint handlers and protocol validation
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum AuthKind {
    None,
    Account,
    Drive,
}

fn cookie_value<'a>(cookie: &'a str, name: &str) -> Option<&'a str> {
    cookie.split(';').filter_map(|part| {
        let (key, value) = part.trim().split_once('=')?;
        (key.trim() == name).then_some(value.trim())
    }).next()
}

fn check_auth(st: &mut MockState, req: &HttpRequest, kind: AuthKind) -> Option<HttpResponse> {
    match kind {
        AuthKind::None => None,
        AuthKind::Account => {
            if cookie_value(req.cookie().unwrap_or(""), "wps_sid") == Some("test") {
                None
            } else {
                let result = if req.path == "/api/v3/islogin" { "userNotLogin" } else { "InvalidGrant" };
                st.auth_rejections.push(format!("account auth failed for {} {}: {:?}", req.method, req.path, req.cookie()));
                Some(HttpResponse::json(401, json!({"result": result, "msg": "test session cookie is missing"})))
            }
        }
        AuthKind::Drive => {
            let cookie = req.cookie().unwrap_or("");
            let valid = cookie_value(cookie, "wps_sid") == Some("test")
                && if st.multiple_sessions{cookie_value(cookie,"kso_sid").is_some_and(|want|st.issued_kso.contains(want))}else{st.current_kso.as_deref().is_some_and(|want|cookie_value(cookie,"kso_sid")==Some(want))};
            if valid {
                None
            } else {
                st.auth_rejections.push(format!(
                    "stale/missing drive cookie for {} {}: {:?}; expected kso_sid={:?}",
                    req.method, req.path, cookie, st.current_kso
                ));
                Some(HttpResponse::json(401, json!({"result": "InvalidWpssid", "msg": "stale or missing WPS session"})))
            }
        }
    }
}

fn handle_request(state: &Arc<Mutex<MockState>>, _addr: SocketAddr, req: &HttpRequest) -> HttpResponse {
    let mut st = state_lock(state);
    let auth_kind = if req.path.starts_with("/blob/") || req.path.starts_with("/upload/") {
        AuthKind::None
    } else if req.path == "/api/v3/islogin" || req.path == "/passport/secure/api/grant_token" {
        AuthKind::Account
    } else {
        AuthKind::Drive
    };
    if let Some(response) = check_auth(&mut st, req, auth_kind) {
        return response;
    }
    let parts: Vec<&str> = req.path.trim_start_matches('/').split('/').collect();
    let outcome: Result<HttpResponse, String> = match (req.method.as_str(), parts.as_slice()) {
        ("GET", ["api", "v3", "islogin"]) => handle_islogin(&mut st),
        ("GET", ["api", "v3", "events", "status_info"]) => {
            // The real agent seeds its event cursor on first successful
            // upload. The normal Drive auth gate above still applies.
            if req.query.is_empty(){
                Ok(HttpResponse::json(200,json!({"result":"ok","groups":[{"id":GROUP_ID,"last_event":st.clock}]})))
            }else{Err("unexpected query on event status".into())}
        }
        ("POST", ["passport", "secure", "api", "grant_token"]) => handle_grant_token(&mut st),
        ("GET", ["3rd", "plus", "groups", "v1", "companies", company, "users", "self", "groups", "private"]) => {
            parse_id(company).and_then(|company| handle_private_groups(&mut st, company))
        }
        ("GET", ["api", "v5", "groups"]) => handle_team_groups(&mut st, req),
        ("GET", ["api", "v3", "groups"]) => handle_personal_groups(&mut st),
        ("GET", ["api", "v5", "files", file_id, "metadata"]) => {
            parse_id(file_id).and_then(|file_id| handle_metadata(&mut st, req, file_id))
        }
        ("GET", ["api", "v5", "groups", group, "files"]) => {
            parse_id(group).and_then(|group| handle_list_files(&mut st, req, group))
        }
        ("GET", ["api", "v5", "groups", group, "files", file_id, "download"]) => {
            match (parse_id(group), parse_id(file_id)) {
                (Ok(group), Ok(file_id)) => handle_download_url(&mut st, req, group, file_id),
                (Err(error), _) | (_, Err(error)) => Err(error),
            }
        }
        ("GET", ["blob", file_id]) => parse_id(file_id).and_then(|file_id| handle_blob(&mut st, file_id)),
        ("GET", ["api", "v5", "files", "rapidupload"]) => handle_rapid_lookup(&mut st, req),
        ("PUT", ["api", "v5", "files", "upload", "create_update"]) => handle_create_update(&mut st, req),
        ("PUT", ["upload", token]) => handle_upload(&mut st, req, token),
        ("POST", ["api", "v5", "files", "file"]) => handle_commit(&mut st, req),
        ("POST", ["api", "v5", "files", "folder"]) => handle_create_folder(&mut st, req),
        ("PUT", ["api", "v3", "groups", group, "files", file_id]) => match (parse_id(group), parse_id(file_id)) {
            (Ok(group), Ok(file_id)) => handle_rename(&mut st, req, group, file_id),
            (Err(error), _) | (_, Err(error)) => Err(error),
        },
        ("POST", ["api", "v3", "groups", group, "files", "batch", "move"]) => {
            parse_id(group).and_then(|group| handle_move(&mut st, req, group))
        }
        ("POST", ["api", "v3", "groups", group, "files", "batch", "delete"]) => {
            parse_id(group).and_then(|group| handle_delete(&mut st, req, group))
        }
        _ => Err(format!("unexpected mock endpoint {} {}", req.method, req.path)),
    };
    match outcome {
        Ok(response) => response,
        Err(message) => {
            st.protocol_errors.push(format!("{} {}: {}", req.method, req.path, message));
            HttpResponse::json(400, json!({"result": "InvalidArgument", "msg": message}))
        }
    }
}

fn parse_id(text: &str) -> Result<i64, String> {
    text.parse::<i64>().map_err(|_| format!("path segment {text:?} is not an integer id"))
}

fn req_json_str(body: &Value, key: &str) -> Result<String, String> {
    body.get(key).and_then(Value::as_str).map(str::to_owned).ok_or_else(|| format!("missing string field {key:?}"))
}

fn req_json_i64(body: &Value, key: &str) -> Result<i64, String> {
    body.get(key).and_then(Value::as_i64).ok_or_else(|| format!("missing integer field {key:?}"))
}

fn req_str_int(body: &Value, key: &str) -> Result<i64, String> {
    let value = req_json_str(body, key)?;
    value.parse::<i64>().map_err(|_| format!("field {key:?} is not an integer: {value:?}"))
}

fn json_object(req: &HttpRequest) -> Result<Value, String> {
    let value: Value = serde_json::from_slice(&req.body).map_err(|error| format!("body is not JSON: {error}"))?;
    if !value.is_object() {
        return Err("body is not a JSON object".into());
    }
    Ok(value)
}

fn validate_file_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.starts_with('.') || name.contains('/') || name.contains('\\') {
        return Err(format!("invalid WPS file name {name:?}"));
    }
    Ok(())
}

fn handle_islogin(st: &mut MockState) -> Result<HttpResponse, String> {
    Ok(HttpResponse::json(
        200,
        json!({
            "result": "ok",
            "userid": st.userid,
            "companyid": st.companyid,
            "account_num": st.userid,
            "is_company_account": true,
            "is_plus": true,
            "loginmode": "company",
        }),
    ))
}

fn handle_grant_token(st: &mut MockState) -> Result<HttpResponse, String> {
    if let Some(userid) = st.userid_after_grant.take() {
        st.userid = userid;
    }
    st.rot += 1;
    let rot = st.rot;
    let kso = format!("rot{rot}");
    st.current_kso = Some(kso.clone());
    if st.multiple_sessions{st.issued_kso.insert(kso.clone());}
    let exp = 60 + 60 * rot;
    let nexp = 120 + 60 * rot;
    Ok(HttpResponse::json(200, json!({"result": "ok"}))
        .with_header("Set-Cookie", format!("kso_sid={kso}; Path=/; HttpOnly"))
        .with_header("Set-Cookie", format!("exp={exp}; Path=/; Max-Age={exp}"))
        .with_header("Set-Cookie", format!("nexp={nexp}; Path=/; Max-Age={nexp}")))
}

fn handle_private_groups(st: &mut MockState, company: i64) -> Result<HttpResponse, String> {
    if company != st.companyid {
        return Err(format!("private groups requested for company {company}, expected {}", st.companyid));
    }
    Ok(HttpResponse::json(200, json!({"result": "ok", "groups": []})))
}

fn handle_team_groups(st: &mut MockState, req: &HttpRequest) -> Result<HttpResponse, String> {
    let company = req.query("companyid").map(parse_id).transpose()?.ok_or("team groups request is missing companyid")?;
    if company != st.companyid {
        return Err(format!("team groups requested for company {company}, expected {}", st.companyid));
    }
    if req.query("with_external_type") != Some("true") {
        return Err(format!("team groups request must set with_external_type=true, got {:?}", req.query("with_external_type")));
    }
    let offset = req.query("offset").map(parse_id).transpose()?.unwrap_or(0);
    let groups = if offset == 0 {
        json!([{
            "id": GROUP_ID,
            "group_id": GROUP_ID,
            "corpid": st.companyid,
            "company_id": st.companyid,
            "name": "Mock Team",
            "type": "team",
            "group_type": "team",
        }])
    } else {
        json!([])
    };
    Ok(HttpResponse::json(200, json!({"result": "ok", "groups": groups})))
}

fn handle_personal_groups(_st: &mut MockState) -> Result<HttpResponse, String> {
    Ok(HttpResponse::json(200, json!({"result": "ok", "groups": [{"id": GROUP_ID, "name": "Mock Team"}]})))
}

fn handle_metadata(st: &mut MockState, req: &HttpRequest, file_id: i64) -> Result<HttpResponse, String> {
    if req.query("include") != Some("group") {
        return Err(format!("metadata must request include=group, got {:?}", req.query("include")));
    }
    let node = st.nodes.get(&file_id).ok_or_else(|| format!("metadata for unknown file {file_id}"))?;
    let mut info = node.metadata_json();
    if !node.is_folder&&st.empty_checksum_target.as_deref()==Some(node.name.as_str()){info["fsha"]=json!("");}
    if st.alias_folder_metadata&&node.is_folder{
        let object=info.as_object_mut().unwrap();
        for (old,new) in [("fileid","FileId"),("groupid","GroupId"),("parentid","ParentId"),("fname","Name")]{
            let value=object.remove(old).unwrap();
            object.insert(new.into(),value);
        }
        object.remove("ftype");
        object.insert("filetype".into(),json!("Folder"));
    }
    info["groupname"] = json!("Mock Team");
    Ok(HttpResponse::json(200, json!({"result": "ok", "fileinfo": info})))
}

fn handle_list_files(st: &mut MockState, req: &HttpRequest, group: i64) -> Result<HttpResponse, String> {
    if group != GROUP_ID {
        return Err(format!("list files for unknown group {group}"));
    }
    let parent = req.query("parentid").map(parse_id).transpose()?.ok_or("list files request is missing parentid")?;
    let offset = req.query("offset").map(parse_id).transpose()?.unwrap_or(0);
    #[cfg(feature="owned-wps-loopback-fixture")]
    if st.sdk_delete_wrong_parent_once&&parent==ROOT_ID&&offset==0{
        st.sdk_delete_wrong_parent_once=false;
        let wrong=st.nodes.get(&203).ok_or("sdk delete wrong-parent fixture missing")?;
        if wrong.group_id!=group||wrong.parent_id==parent{return Err("sdk delete wrong-parent scope invalid".into())}
        return Ok(HttpResponse::json(200,json!({"result":"ok","files":[wrong.listing_json()],"next_offset":-1})));
    }
    #[cfg(feature="owned-wps-loopback-fixture")]
    if st.omit_hello_once && offset == 0 && parent == ROOT_ID {
        st.omit_hello_once = false;
        let files: Vec<_> = st.nodes.values()
            .filter(|n| n.group_id == group && n.parent_id == parent && n.name != "hello.txt")
            .map(Node::listing_json).collect();
        return Ok(HttpResponse::json(200, json!({"result":"ok","files":files,"next_offset":-1})));
    }
    #[cfg(feature="owned-wps-loopback-fixture")]
    if st.namespace_omit_renamed_listing_once&&offset==0&&parent==ROOT_ID&&
        st.nodes.values().any(|n|n.group_id==group&&n.parent_id==parent&&n.name=="rename-uncertain.txt"){
        st.namespace_omit_renamed_listing_once=false;
        let files:Vec<Value>=st.nodes.values().filter(|n|n.group_id==group&&n.parent_id==parent&&n.name!="rename-uncertain.txt").map(Node::listing_json).collect();
        return Ok(HttpResponse::json(200,json!({"result":"ok","files":files,"next_offset":-1})));
    }
    let files: Vec<Value> = if offset == 0 {
        st.nodes.values().filter(|n| n.group_id == group && n.parent_id == parent).map(|node|{let mut v=node.listing_json();if !node.is_folder&&(st.omit_listing_sha||st.empty_checksum_target.as_deref()==Some(node.name.as_str())||(st.receipt_interrupted_fault&&node.parent_id==ROOT_ID&&node.name=="receipt-interrupted.txt")){v["fsha"]=json!("")}v}).collect()
    } else {
        Vec::new()
    };
    Ok(HttpResponse::json(200, json!({"result": "ok", "files": files, "next_offset": -1})))
}

fn handle_download_url(st: &mut MockState, req: &HttpRequest, group: i64, file_id: i64) -> Result<HttpResponse, String> {
    if req.query("support_checksums") != Some("sha1") {
        return Err(format!("download must request support_checksums=sha1, got {:?}", req.query("support_checksums")));
    }
    let node = st.nodes.get(&file_id).ok_or_else(|| format!("download URL for unknown file {file_id}"))?;
    if node.is_folder {
        return Err(format!("download URL requested for folder {file_id}"));
    }
    if node.group_id != group {
        return Err(format!("file {file_id} belongs to group {}, not {group}", node.group_id));
    }
    st.download_urls.push(file_id);
    Ok(HttpResponse::json(200, json!({"result": "ok", "url": format!("http://{}/blob/{file_id}", st.addr)})))
}

fn handle_blob(st: &mut MockState, file_id: i64) -> Result<HttpResponse, String> {
    if st.verification_blob_unavailable{return Ok(HttpResponse::json(503,json!({"result":"temporarily unavailable"})))}
    let node = st.nodes.get(&file_id).ok_or_else(|| format!("blob for unknown file {file_id}"))?;
    if node.is_folder {
        return Err(format!("blob requested for folder {file_id}"));
    }
    if st.receipt_interrupted_fault&&node.parent_id==ROOT_ID&&node.name=="receipt-interrupted.txt"{st.receipt_failed_blobs.push(file_id);return Ok(HttpResponse::json(503,json!({"result":"temporarily unavailable"})))}
    st.blob_downloads.push(file_id);
    let fixture=st.chunked_blob_fixture.filter(|(id,_)|*id==file_id);
    let mut body=node.content.clone();
    if fixture.is_some_and(|(_,short)|short){body.pop();}
    if st.corrupt_blob_once == Some(file_id) {
        st.corrupt_blob_once = None;
        *body.last_mut().ok_or("empty corrupt blob fixture")? ^= 1;
    }
    let interrupted = fixture.is_some() && st.interrupt_chunked_once == Some(file_id);
    if interrupted {
        st.interrupt_chunked_once = None;
        body.truncate(1024 * 1024);
    }
    Ok(HttpResponse {
        disconnect_before_response:false,
        chunked:fixture.is_some(),
        interrupt_chunked: interrupted,
        status: 200,
        headers: vec![("Content-Type".into(), "application/octet-stream".into())],
        body,
    })
}

fn validate_create_update(st: &MockState, body: &Value) -> Result<CreateTicket, String> {
    let group_id = req_str_int(body, "group_id")?;
    let parent_id = req_str_int(body, "parent_id")?;
    if group_id != GROUP_ID {
        return Err(format!("unexpected upload group_id {group_id}"));
    }
    let parent = st.nodes.get(&parent_id).ok_or_else(|| format!("upload parent {parent_id} does not exist"))?;
    if !parent.is_folder || parent.group_id != group_id {
        return Err(format!("upload parent {parent_id} is not a folder in group {group_id}"));
    }
    let name = req_json_str(body, "name")?;
    validate_file_name(&name)?;
    let size = req_str_int(body, "size")?;
    if size < 0 {
        return Err(format!("negative upload size {size}"));
    }
    let sha1 = req_json_str(body, "sha1")?;
    let sha256 = req_json_str(body, "sha256")?;
    if sha1.len() != 40 || sha1.bytes().any(|byte| !byte.is_ascii_digit() && !(b'a'..=b'f').contains(&byte)) {
        return Err(format!("invalid lowercase sha1 {sha1:?}"));
    }
    if sha256.len() != 64 || sha256.bytes().any(|byte| !byte.is_ascii_digit() && !(b'a'..=b'f').contains(&byte)) {
        return Err(format!("invalid lowercase sha256 {sha256:?}"));
    }
    let existing = st.nodes.values().find(|n| !n.is_folder && n.group_id == group_id && n.parent_id == parent_id && n.name == name).cloned();
    let existing_id = match (&existing, body.get("file_id")) {
        (Some(file), Some(_)) => {
            let file_id = req_str_int(body, "file_id")?;
            let fileid = req_str_int(body, "fileid")?;
            let file_version = req_str_int(body, "file_version")?;
            let fver = req_str_int(body, "fver")?;
            if file_id != file.id || fileid != file.id {
                return Err(format!("update ids ({file_id}, {fileid}) do not match existing file id {}", file.id));
            }
            if file_version != file.fver || fver != file.fver {
                return Err(format!("update versions ({file_version}, {fver}) do not match existing fver {}", file.fver));
            }
            let file_sha1 = req_json_str(body, "file_sha1")?;
            if file_sha1 != file.fsha() {
                return Err(format!("update file_sha1 {file_sha1} does not match existing fsha {}", file.fsha()));
            }
            Some(file.id)
        }
        (Some(file), None) => return Err(format!("new upload {name:?} collides with existing file id {}", file.id)),
        (None, Some(_)) => return Err(format!("update for missing file {name:?}")),
        (None, None) => None,
    };
    Ok(CreateTicket { group_id, parent_id, name, size: size as usize, sha1, sha256, existing_id })
}

fn rapid_fixture_object(st:&MockState)->(&'static [u8],&'static str){
    if st.rapid_fixture_connection_test{(RAPID_CONNECTION_TEST_BYTES,RAPID_CONNECTION_TEST_MD5)}
    else{(RAPID_FIXTURE_BYTES,RAPID_FIXTURE_MD5)}
}

fn handle_rapid_lookup(st:&mut MockState,req:&HttpRequest)->Result<HttpResponse,String>{
    if !st.rapid_fixture_enabled{
        return Ok(HttpResponse::json(403,json!({"result":"fileNotExists","msg":"not cached"})));
    }
    let (rapid_bytes,rapid_md5)=rapid_fixture_object(st);
    let size=rapid_bytes.len().to_string();
    let sha1=sha1_hex(rapid_bytes);
    let sha256=sha256_hex(rapid_bytes);
    if req.query.len()!=4||req.query("size")!=Some(size.as_str())||req.query("md5")!=Some(rapid_md5)||
        req.query("sha1")!=Some(sha1.as_str())||req.query("sha256")!=Some(sha256.as_str()){
        return Err("rapid fixture lookup checksum/size differs".into());
    }
    st.rapid_fixture_lookup_accepted=true;
    Ok(HttpResponse::json(200,json!({"result":"ok","store":"obscn","etag":rapid_md5,"key":sha1})))
}

fn handle_create_update(st: &mut MockState, req: &HttpRequest) -> Result<HttpResponse, String> {
    let body = json_object(req)?;
    st.create_update_bodies.push(body.clone());
    let ticket = validate_create_update(st, &body)?;
    st.next_token += 1;
    let token = format!("tok{}", st.next_token);
    let rapid=st.rapid_fixture_enabled&&st.rapid_fixture_lookup_accepted;
    st.rapid_fixture_lookup_accepted=false;
    let (rapid_bytes,rapid_md5)=rapid_fixture_object(st);
    if rapid&&(ticket.existing_id.is_some()||ticket.size!=rapid_bytes.len()||
        ticket.sha1!=sha1_hex(rapid_bytes)||ticket.sha256!=sha256_hex(rapid_bytes)||
        body.get("md5").and_then(Value::as_str)!=Some(rapid_md5)||
        body.get("with_rapid").and_then(Value::as_bool)!=Some(true)){
        return Err("rapid fixture create context differs".into());
    }
    let etag=if rapid{rapid_md5.to_owned()}else{format!("etag-{token}")};
    st.pending.insert(
        token.clone(),
        PendingUpload {
            requester_kso:cookie_value(req.cookie().unwrap_or(""),"kso_sid").map(str::to_owned),
            token: token.clone(),
            group_id: ticket.group_id,
            parent_id: ticket.parent_id,
            name: ticket.name,
            size: ticket.size,
            sha1: ticket.sha1,
            sha256: ticket.sha256,
            existing_id: ticket.existing_id,
            etag: etag.clone(),
            store: if rapid{"obscn".into()}else{"ks3".into()},
            uploaded: if rapid{Some(rapid_bytes.to_vec())}else{None},
        },
    );
    if rapid{return Ok(HttpResponse::json(200,json!({"result":"ok"})));}
    Ok(HttpResponse::json(
        200,
        json!({
            "result": "ok",
            "method": "PUT",
            "url": format!("http://{}/upload/{}", st.addr, token),
            "store": "ks3",
            "request": {"headers": {}},
            "response": {
                "expect_code": [200],
                "args_etag": if st.body_selector_fixture{"body.md5"}else{"header.ETag"},
                "args_key": if st.body_selector_fixture{"body.newfilename"}else if st.known_header_selector_fixture{"header.x-obs-save-key"}else{"header.newfilename"},
            },
        }),
    ))
}

fn handle_upload(st: &mut MockState, req: &HttpRequest, token: &str) -> Result<HttpResponse, String> {
    let pending = st.pending.get(token).cloned().ok_or_else(|| format!("unknown upload token {token}"))?;
    if pending.uploaded.is_some() {
        return Err(format!("upload token {token} used twice"));
    }
    let content_type = req.header("content-type").unwrap_or_default();
    if !content_type.starts_with("application/octet-stream") {
        return Err(format!("object upload Content-Type must be application/octet-stream, got {content_type:?}"));
    }
    if req.body.len() != pending.size {
        return Err(format!("uploaded {} bytes, ticket expected {}", req.body.len(), pending.size));
    }
    let got_sha1 = sha1_hex(&req.body);
    let got_sha256 = sha256_hex(&req.body);
    if got_sha1 != pending.sha1 {
        return Err(format!("uploaded sha1 {got_sha1} differs from ticket {}", pending.sha1));
    }
    if got_sha256 != pending.sha256 {
        return Err(format!("uploaded sha256 {got_sha256} differs from ticket {}", pending.sha256));
    }
    let etag = pending.etag.clone();
    let sha1 = pending.sha1.clone();
    st.pending.get_mut(token).expect("pending token exists").uploaded = Some(req.body.clone());
    let response=HttpResponse::json(200,json!({"newfilename":sha1,"sha1":sha1,"md5":etag}));
    if st.body_selector_fixture{if st.contradictory_selector_fixture{Ok(response.with_header("ETag","different-synthetic-etag"))}else{Ok(response)}}else{
        Ok(response.with_header("ETag",format!("\"{etag}\"")).with_header("x-obs-save-key",sha1))
    }
}

fn handle_commit(st: &mut MockState, req: &HttpRequest) -> Result<HttpResponse, String> {
    let body = json_object(req)?;
    st.commit_bodies.push(body.clone());
    let etag = req_json_str(&body, "etag")?;
    let group_id = req_json_i64(&body, "groupid")?;
    let key = req_json_str(&body, "key")?;
    let name = req_json_str(&body, "name")?;
    let parent_id = req_json_i64(&body, "parentid")?;
    let sha1 = req_json_str(&body, "sha1")?;
    let size = req_json_i64(&body, "size")?;
    let store = req_json_str(&body, "store")?;
    let storekey = req_json_str(&body, "storekey")?;
    let pending = st
        .pending
        .values()
        .find(|p| p.etag == etag && p.uploaded.is_some())
        .cloned()
        .ok_or_else(|| format!("commit etag {etag:?} does not match a completed upload ticket"))?;
    if group_id != pending.group_id || parent_id != pending.parent_id || name != pending.name {
        return Err(format!(
            "commit target ({group_id}, {parent_id}, {name:?}) differs from ticket ({}, {}, {:?})",
            pending.group_id, pending.parent_id, pending.name
        ));
    }
    if size < 0 || size as usize != pending.size {
        return Err(format!("commit size {size} differs from ticket size {}", pending.size));
    }
    if sha1 != pending.sha1 {
        return Err(format!("commit sha1 {sha1} differs from ticket sha1 {}", pending.sha1));
    }
    if store != pending.store {
        return Err("commit store differs from exact ticket store".into());
    }
    if key != pending.sha1 || storekey != pending.sha1 {
        return Err(format!("commit key/storekey ({key:?}, {storekey:?}) should both be ticket sha1 {}", pending.sha1));
    }
    let bytes = pending.uploaded.clone().ok_or("uploaded bytes missing from completed ticket")?;
    let existing = st.nodes.values().find(|n| !n.is_folder && n.group_id == group_id && n.parent_id == parent_id && n.name == name).cloned();
    let (id, fver, updated) = match (&existing, pending.existing_id) {
        (Some(file), Some(expected)) if file.id == expected => (file.id, file.fver + 1, true),
        (Some(file), Some(expected)) => return Err(format!("existing file id {} differs from ticket id {expected}", file.id)),
        (Some(file), None) => return Err(format!("new upload collides with existing file id {}", file.id)),
        (None, Some(expected)) => return Err(format!("update target id {expected} no longer exists")),
        (None, None) => {
            let id = st.next_id;
            st.next_id += 1;
            (id, 1, false)
        }
    };
    let mtime = st.clock + 1;
    st.clock = mtime;
    if updated {
        let node = st.nodes.get_mut(&id).expect("existing node");
        node.content = bytes;
        node.fver = fver;
        node.mtime = mtime;
    } else {
        st.nodes.insert(
            id,
            Node { id, group_id, parent_id, name: name.clone(), is_folder: false, content: bytes, fver: 1, ctime: mtime, mtime },
        );
    }
    let mut info = st.nodes.get(&id).expect("committed node").metadata_json();
    if st.empty_checksum_target.as_deref()==Some(name.as_str()){info["fsha"]=json!("");}
    let bytes_len = st.nodes.get(&id).expect("committed node").content.len();
    st.commits.push(CommitRecord { id, name: name.clone(), parent_id, fver, updated });
    st.mutations.push(format!("commit:{}:{name}:{id}:fver{fver}", if updated { "update" } else { "new" }));
    st.pending.remove(&pending.token);
    debug_assert_eq!(bytes_len, pending.size);
    // A single synthetic fault *after* true object commit. Never change the
    // usual response or its identity except for the expressly selected leaf.
    #[cfg(feature="owned-wps-loopback-fixture")]
    if st.commit_503_after_apply_once.as_deref()==Some(name.as_str()){
        st.commit_503_after_apply_once.take();
        return Ok(HttpResponse::json(503,json!({"result":"serviceUnavailable"})));
    }
    #[cfg(feature="owned-wps-loopback-fixture")]
    if st.commit_disconnect_after_apply_once.as_deref()==Some(name.as_str()){
        st.commit_disconnect_after_apply_once.take();
        let mut response=HttpResponse::ok();
        response.disconnect_before_response=true;
        return Ok(response);
    }
    if st.omit_commit_identity_once.as_deref()==Some(name.as_str()){
        st.omit_commit_identity_once.take();
        return Ok(HttpResponse::json(200,json!({"result":"ok"})));
    }
    Ok(HttpResponse::json(200, json!({"result": "ok", "fileinfo": info})))
}

fn handle_create_folder(st: &mut MockState, req: &HttpRequest) -> Result<HttpResponse, String> {
    let body = json_object(req)?;
    st.folder_bodies.push(body.clone());
    let group_id = req_json_i64(&body, "groupid")?;
    let parent_id = req_json_i64(&body, "parentid")?;
    let name = req_json_str(&body, "name")?;
    if group_id != GROUP_ID {
        return Err(format!("unexpected folder groupid {group_id}"));
    }
    #[cfg(feature="owned-wps-loopback-fixture")]
    let fresh=st.synthetic_fresh_scope_arm;
    #[cfg(not(feature="owned-wps-loopback-fixture"))]
    let fresh:Option<&str>=None;
    if fresh.is_some(){
        let o=body.as_object().ok_or("fresh fixture body must be object")?;
        if o.len()!=3||!["groupid","parentid","name"].iter().all(|k|o.contains_key(*k)){
            return Err("fresh fixture accepts documented fields only".into())
        }
    }else if body.get("retrieve_existent").and_then(Value::as_bool) != Some(true) {
        return Err("folder request must set retrieve_existent=true".into());
    }
    validate_file_name(&name)?;
    let parent = st.nodes.get(&parent_id).ok_or_else(|| format!("folder parent {parent_id} does not exist"))?;
    if !parent.is_folder || parent.group_id != group_id {
        return Err(format!("folder parent {parent_id} is not a folder in group {group_id}"));
    }
    if fresh==Some("prior-id"){
        let prior=st.nodes.get(&202).ok_or("missing own prior folder")?;
        return Ok(HttpResponse::json(200,json!({"result":"ok","fileinfo":prior.metadata_json()})));
    }
    if let Some(existing) = st.nodes.values().find(|n| n.is_folder && n.group_id == group_id && n.parent_id == parent_id && n.name == name).cloned() {
        return Ok(HttpResponse::json(200, json!({"result": "ok", "fileinfo": existing.metadata_json()})));
    }
    let id = st.next_id;
    st.next_id += 1;
    let mtime = st.clock + 1;
    st.clock = mtime;
    let node = Node { id, group_id, parent_id, name: name.clone(), is_folder: true, content: Vec::new(), fver: 1, ctime: mtime, mtime };
    let info = node.metadata_json();
    st.nodes.insert(id, node);
    st.mutations.push(format!("mkdir:{name}:{id}"));
    if fresh==Some("unknown"){return Ok(HttpResponse::json(200,json!({"result":"ok"})));}
    if fresh==Some("id-only"){return Ok(HttpResponse::json(200,json!({"result":"ok","id":id})));}
    if fresh==Some("file-only-child"){
        let child=st.next_id;st.next_id+=1;
        st.nodes.insert(child,Node{id:child,group_id,parent_id:id,name:"synthetic.bin".into(),is_folder:false,
            content:b"own mock file".to_vec(),fver:1,ctime:mtime,mtime});
    }
    Ok(HttpResponse::json(200, json!({"result": "ok", "fileinfo": info})))
}

fn handle_rename(st: &mut MockState, req: &HttpRequest, group: i64, file_id: i64) -> Result<HttpResponse, String> {
    let body = json_object(req)?;
    st.rename_requests.push((group, file_id, body.clone()));
    let new_name = req_json_str(&body, "fname")?;
    validate_file_name(&new_name)?;
    let node = st.nodes.get(&file_id).cloned().ok_or_else(|| format!("rename of unknown file {file_id}"))?;
    if node.group_id != group {
        return Err(format!("file {file_id} belongs to group {}, not {group}", node.group_id));
    }
    if st.nodes.values().any(|n| n.id != file_id && n.group_id == group && n.parent_id == node.parent_id && n.name == new_name) {
        return Err(format!("rename target {new_name:?} already exists in parent {}", node.parent_id));
    }
    if node.name != new_name {
        let mtime = st.clock + 1;
        st.clock = mtime;
        let node = st.nodes.get_mut(&file_id).expect("rename node");
        node.name = new_name.clone();
        node.fver += 1;
        node.mtime = mtime;
        st.mutations.push(format!("rename:{file_id}:{new_name}"));
    }
    #[cfg(feature="owned-wps-loopback-fixture")]
    if st.namespace_rename_503_after_apply {
        st.namespace_rename_503_after_apply=false;
        return Ok(HttpResponse::json(503,json!({"result":"serviceUnavailable"})));
    }
    #[cfg(feature="owned-wps-loopback-fixture")]
    if st.namespace_duplicate_result_after_apply {
        st.namespace_duplicate_result_after_apply=false;
        let mut response=HttpResponse::ok();
        response.body=br#"{"result":"fileTaskDuplicated","result":"ok"}"#.to_vec();
        return Ok(response);
    }
    Ok(HttpResponse::ok())
}

fn handle_move(st: &mut MockState, req: &HttpRequest, group: i64) -> Result<HttpResponse, String> {
    let body = json_object(req)?;
    st.move_requests.push(body.clone());
    let fileids = body
        .get("fileids")
        .and_then(Value::as_array)
        .ok_or("move request is missing the fileids array")?
        .iter()
        .map(|value| value.as_i64().ok_or_else(|| "move fileids must be integers".to_owned()))
        .collect::<Result<Vec<_>, _>>()?;
    if fileids.is_empty() {
        return Err("move fileids is empty".into());
    }
    let target_group = req_json_i64(&body, "target_groupid")?;
    let target_parent = req_json_i64(&body, "target_parentid")?;
    if target_group != GROUP_ID {
        return Err(format!("unexpected move target_groupid {target_group}"));
    }
    let parent = st.nodes.get(&target_parent).ok_or_else(|| format!("move target parent {target_parent} does not exist"))?;
    if !parent.is_folder || parent.group_id != target_group {
        return Err(format!("move target parent {target_parent} is not a folder in group {target_group}"));
    }
    for id in &fileids {
        let node = st.nodes.get(id).ok_or_else(|| format!("move of unknown file {id}"))?;
        if node.group_id != group {
            return Err(format!("file {id} belongs to group {}, not {group}", node.group_id));
        }
        if *id == target_parent {
            return Err("cannot move a folder into itself".into());
        }
    }
    for id in fileids {
        let mtime = st.clock + 1;
        st.clock = mtime;
        let node = st.nodes.get_mut(&id).expect("move node");
        node.group_id = target_group;
        node.parent_id = target_parent;
        node.fver += 1;
        node.mtime = mtime;
        st.mutations.push(format!("move:{id}:{target_parent}"));
    }
    Ok(HttpResponse::ok())
}

fn handle_delete(st: &mut MockState, req: &HttpRequest, group: i64) -> Result<HttpResponse, String> {
    let body = json_object(req)?;
    st.delete_requests.push(body.clone());
    let fileids = body
        .get("fileids")
        .and_then(Value::as_array)
        .ok_or("delete request is missing the fileids array")?
        .iter()
        .map(|value| value.as_i64().ok_or_else(|| "delete fileids must be integers".to_owned()))
        .collect::<Result<Vec<_>, _>>()?;
    if fileids.is_empty() {
        return Err("delete fileids is empty".into());
    }
    #[cfg(feature="owned-wps-loopback-fixture")]
    if st.defer_single_leaf_delete_ack {
        // Explicit own mock fault: acknowledge exactly one existing regular
        // fixture leaf, but leave it visible in every subsequent listing.
        // No default/mock behavior change unless this test sets the flag.
        if let [id]=fileids.as_slice(){
            let node=st.nodes.get(id).ok_or("deferred fixture leaf missing")?;
            if node.group_id!=group||node.is_folder||st.nodes.values().any(|n|n.parent_id==*id){
                return Err("deferred mock acknowledgement only supports an exact fixture leaf".into());
            }
            if st.sdk_delete_503_once{
                st.sdk_delete_503_once=false;
                return Ok(HttpResponse::json(503,json!({"result":"serviceUnavailable"})));
            }
            if st.sdk_delete_wrong_parent_after_ack{
                st.sdk_delete_wrong_parent_after_ack=false;
                st.sdk_delete_wrong_parent_once=true;
            }
            return Ok(HttpResponse::ok());
        }
        return Err("deferred mock acknowledgement requires exactly one fixture leaf".into());
    }
    let mut doomed = BTreeSet::new();
    let mut stack = fileids;
    while let Some(id) = stack.pop() {
        let node = st.nodes.get(&id).ok_or_else(|| format!("delete of unknown file {id}"))?;
        if node.group_id != group {
            return Err(format!("file {id} belongs to group {}, not {group}", node.group_id));
        }
        if doomed.insert(id) {
            let children: Vec<i64> = st.nodes.values().filter(|n| n.parent_id == id).map(|n| n.id).collect();
            stack.extend(children);
        }
    }
    for id in doomed {
        st.nodes.remove(&id);
        st.mutations.push(format!("delete:{id}"));
    }
    Ok(HttpResponse::ok())
}

// ---------------------------------------------------------------------------
// Test harness and helpers
// ---------------------------------------------------------------------------

struct Harness {
    server: MockWps,
    temp: TempDir,
    root: PathBuf,
    state: PathBuf,
    config: Config,
}

impl Harness {
    fn new() -> Self {
        Self::with_server(MockWps::start())
    }

    /// No pre-existing remote files, only the pinned root folder.
    fn empty() -> Self {
        Self::with_server(MockWps::start_empty())
    }

    fn with_server(server: MockWps) -> Self {
        Self::with_server_in(server, tempfile::tempdir().expect("temporary test directory"))
    }

    fn with_server_in(server: MockWps, temp: TempDir) -> Self {
        let root = temp.path().join("workspace");
        let state = temp.path().join("state");
        fs::create_dir_all(&root).expect("create workspace root");
        fs::create_dir_all(&state).expect("create state directory");
        let base = format!("http://{}", server.addr);
        let mut options = BTreeMap::new();
        options.insert("drive_base".into(), base.clone());
        options.insert("account_base".into(), base.clone());
        options.insert("plus_base".into(), base);
        options.insert("scope".into(), "folders".into());
        options.insert("folders".into(), "100:200".into());
        options.insert("delete_remote".into(), "true".into());
        options.insert("delete_local".into(), "true".into());
        options.insert("cookie".into(), INITIAL_COOKIE.into());
        let config = Config { backend: "wps".into(), options, credentials: BTreeMap::new() };
        Self { server, temp, root, state, config }
    }

    fn config_with_folders(&self, folders: &str) -> Config {
        let mut config = self.config.clone();
        config.options.insert("folders".into(), folders.into());
        config
    }

    fn open(&self) -> WpsSync {
        WpsSync::open(&self.root, &self.state, &self.config).expect("WpsSync::open with local mock server")
    }

    fn open_upload(&self)->WpsSync{
        #[cfg(feature="owned-wps-loopback-fixture")]
        {open_fixed_owned_deletion_fixture(self)}
        #[cfg(not(feature="owned-wps-loopback-fixture"))]
        {self.open()}
    }

    fn try_open(&self, config: &Config) -> anyhow::Result<WpsSync> {
        WpsSync::open(&self.root, &self.state, config)
    }

    fn write_local(&self, relative: &str, bytes: &[u8]) {
        let path = self.root.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create local parent directories");
        }
        fs::write(&path, bytes).expect("write local fixture file");
    }

    fn read_local(&self, relative: &str) -> Vec<u8> {
        fs::read(self.root.join(relative)).unwrap_or_else(|error| panic!("read local file {relative}: {error}"))
    }

    fn session_path(&self) -> PathBuf {
        self.state.join("wps-session.json")
    }
}

#[cfg(feature="owned-wps-loopback-fixture")]
fn owned_rapid_or_raw_upload_and_cleanup(rapid:bool){
    let h=Harness::empty();
    {let mut st=state_lock(&h.server.state);st.rapid_fixture_enabled=rapid;st.current_kso=Some("fixture-fixed".into());}
    let observer=WpsClient::from_owned_loopback_fixture(&h.server.fixture_listener).unwrap();
    let data=if rapid{RAPID_FIXTURE_BYTES.to_vec()}else{
        format!("CloudSync owned raw fixture {}\n",uuid::Uuid::new_v4().simple()).into_bytes()
    };
    let name=if rapid{"owned-rapid-test.txt"}else{"owned-raw-test.txt"};
    let input=h.temp.path().join("own-input.bin");
    fs::write(&input,&data).unwrap();
    assert!(h.server.child(ROOT_ID,name).is_none());
    let outcome=observer.upload_file_observed_with_stats(GROUP_ID,ROOT_ID,name,&input,None).unwrap();
    let hint=outcome.commit_identity_hint.expect("positive actual commit response identity");
    let file=outcome.file.expect("positive actual file response");
    let committed=h.server.child(ROOT_ID,name).expect("one actual committed fixture object");
    let digest=sha1_hex(&data);
    assert_eq!((file.id,file.fver,hint.file_id,hint.version),(committed.id,1,committed.id,1));
    assert_eq!((hint.group_id,hint.parent_id,hint.name.as_deref(),hint.size,hint.sha1.as_deref()),
        (Some(GROUP_ID),Some(ROOT_ID),Some(name),Some(data.len() as u64),Some(digest.as_str())));
    assert_eq!(committed.content,data);
    let requests=h.server.requests();
    assert_eq!(requests.iter().filter(|x|x.method=="GET"&&x.path=="/api/v5/files/rapidupload").count(),1);
    assert_eq!(requests.iter().filter(|x|x.method=="PUT"&&x.path=="/api/v5/files/upload/create_update").count(),1);
    assert_eq!(requests.iter().filter(|x|x.method=="POST"&&x.path=="/api/v5/files/file").count(),1);
    assert_eq!(requests.iter().filter(|x|x.method=="PUT"&&x.path.starts_with("/upload/")).count(),if rapid{0}else{1});
    let creates=h.server.create_updates();assert_eq!(creates.len(),1);
    assert_eq!(creates[0]["with_rapid"],true);
    assert_eq!(creates[0]["sha1"],digest);
    assert_eq!(creates[0]["sha256"],sha256_hex(&data));
    let bodies=h.server.commit_bodies();assert_eq!(bodies.len(),1);
    assert_eq!(bodies[0]["store"],if rapid{"obscn"}else{"ks3"});
    if rapid{assert_eq!(bodies[0]["etag"],RAPID_FIXTURE_MD5);}
    assert_eq!(bodies[0]["key"],digest);assert_eq!(bodies[0]["storekey"],digest);
    let observed=observer.observe_commit_metadata_exact(GROUP_ID,committed.id).unwrap();
    assert_eq!((observed.file_id,observed.version,observed.group_id,observed.parent_id),(committed.id,1,GROUP_ID,Some(ROOT_ID)));
    assert_eq!(observed.name.as_deref(),Some(name));assert_eq!(observed.size,Some(data.len() as u64));
    assert_eq!(observed.sha1.as_deref(),Some(digest.as_str()));assert_eq!(observed.kind.as_deref(),Some("file"));
    assert_eq!(observed.deleted,Some(false));
    let readback=tempfile::tempdir_in(h.temp.path()).unwrap();
    let downloaded=observer.download_to(GROUP_ID,committed.id,readback.path()).unwrap();
    assert_eq!(downloaded.size,data.len() as u64);assert_eq!(downloaded.sha1,digest);
    assert_eq!(downloaded.hash,cloudsync::model::digest(&data));assert_eq!(fs::read(downloaded.file.path()).unwrap(),data);
    assert_eq!(observer.observe_commit_metadata_exact(GROUP_ID,committed.id).unwrap(),observed);
    drop(downloaded);
    observer.delete_node(GROUP_ID,committed.id).unwrap();
    assert!(h.server.node(committed.id).is_none());assert!(h.server.child(ROOT_ID,name).is_none());
    assert!(h.server.node(ROOT_ID).is_some()&&h.server.node(OTHER_ROOT_ID).is_some());
    assert_eq!(h.server.commits().len(),1);assert_eq!(h.server.delete_requests().len(),1);
    assert!(state_lock(&h.server.state).pending.is_empty());
    assert!(h.server.protocol_errors().is_empty());assert!(h.server.auth_rejections().is_empty());
}
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_rapid_hit_commits_without_raw_put_and_readbacks(){
    owned_rapid_or_raw_upload_and_cleanup(true);
}
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_unique_content_uses_one_raw_put_and_cleanup(){
    owned_rapid_or_raw_upload_and_cleanup(false);
}

// Exercise the exact normal Test Access write implementation (nonce, positive
// commit identity, byte verification, one acknowledged cleanup, branch label).
// No normal production endpoint or credential override is introduced.
#[cfg(feature="owned-wps-loopback-fixture")]
fn owned_connection_test_write_branch(rapid:bool) {
    let h=Harness::empty();
    {let mut st=state_lock(&h.server.state);st.rapid_fixture_enabled=rapid;st.rapid_fixture_connection_test=true;st.current_kso=Some("fixture-fixed".into());}
    let nonce=if rapid{RAPID_CONNECTION_TEST_NONCE}else{"fedcba98765432100000000000000002"};
    let name=format!("cloudsync-connection-test-{}.txt",&nonce[..16]);
    assert!(h.server.child(ROOT_ID,&name).is_none());
    let label=ops::owned_loopback_connection_test_write(&h.server.fixture_listener,GROUP_ID,ROOT_ID,nonce).unwrap();
    assert_eq!(label,if rapid{"rapid-hit"}else{"raw-put"});
    let requests=h.server.requests();
    assert_eq!(requests.iter().filter(|x|x.method=="GET"&&x.path=="/api/v5/files/rapidupload").count(),1);
    assert_eq!(requests.iter().filter(|x|x.method=="PUT"&&x.path=="/api/v5/files/upload/create_update").count(),1);
    assert_eq!(requests.iter().filter(|x|x.method=="POST"&&x.path=="/api/v5/files/file").count(),1);
    assert_eq!(requests.iter().filter(|x|x.method=="PUT"&&x.path.starts_with("/upload/")).count(),if rapid{0}else{1});
    assert_eq!(h.server.commits().len(),1);
    assert_eq!(h.server.delete_requests().len(),1);
    assert_eq!(h.server.commit_bodies()[0]["name"],name);
    let payload=format!("CloudSync WPS storage connection test\nnonce={nonce}\n");
    assert_eq!(h.server.commit_bodies()[0]["sha1"],sha1_hex(payload.as_bytes()));
    assert!(h.server.child(ROOT_ID,&name).is_none());
    assert!(h.server.node(ROOT_ID).is_some()&&h.server.node(OTHER_ROOT_ID).is_some());
    assert!(state_lock(&h.server.state).pending.is_empty());
    assert!(h.server.protocol_errors().is_empty()&&h.server.auth_rejections().is_empty());
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_connection_test_write_reports_rapid_hit(){owned_connection_test_write_branch(true);}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_connection_test_write_reports_raw_put(){owned_connection_test_write_branch(false);}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_connection_test_disabled_rapid_uses_raw_put_even_when_cached(){
    let h=Harness::empty();
    {let mut st=state_lock(&h.server.state);st.rapid_fixture_enabled=true;st.rapid_fixture_connection_test=true;st.current_kso=Some("fixture-fixed".into());}
    let nonce=RAPID_CONNECTION_TEST_NONCE;
    let name=format!("cloudsync-connection-test-{}.txt",&nonce[..16]);
    assert!(h.server.child(ROOT_ID,&name).is_none());
    let label=ops::owned_loopback_connection_test_write_with_rapid(&h.server.fixture_listener,GROUP_ID,ROOT_ID,nonce,false).unwrap();
    assert_eq!(label,"raw-put");
    let requests=h.server.requests();
    assert_eq!(requests.iter().filter(|x|x.method=="GET"&&x.path=="/api/v5/files/rapidupload").count(),0);
    assert_eq!(requests.iter().filter(|x|x.method=="PUT"&&x.path=="/api/v5/files/upload/create_update").count(),1);
    assert_eq!(requests.iter().filter(|x|x.method=="POST"&&x.path=="/api/v5/files/file").count(),1);
    assert_eq!(requests.iter().filter(|x|x.method=="PUT"&&x.path.starts_with("/upload/")).count(),1);
    let creates=h.server.create_updates();assert_eq!(creates.len(),1);
    assert!(creates[0].get("with_rapid").is_none()&&creates[0].get("md5").is_none());
    assert_eq!(h.server.commit_bodies()[0]["sha1"],sha1_hex(RAPID_CONNECTION_TEST_BYTES));
    assert_eq!(h.server.commits().len(),1);assert_eq!(h.server.delete_requests().len(),1);
    assert!(h.server.child(ROOT_ID,&name).is_none()&&h.server.node(ROOT_ID).is_some()&&h.server.node(OTHER_ROOT_ID).is_some());
    assert!(state_lock(&h.server.state).pending.is_empty());
    assert!(h.server.protocol_errors().is_empty()&&h.server.auth_rejections().is_empty());
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_connection_test_repeated_raw_body_selectors_and_ambiguous_cleanup(){
    // One owned mock scope; two distinct payloads and complete cleanup.
    let h=Harness::empty();
    {let mut st=state_lock(&h.server.state);st.body_selector_fixture=true;st.current_kso=Some("fixture-fixed".into());}
    for (i,nonce) in ["0123456789abcdef0000000000000011","0123456789abcdee0000000000000012"].into_iter().enumerate(){
        if i==1{let mut st=state_lock(&h.server.state);st.body_selector_fixture=false;st.known_header_selector_fixture=true;}
        let name=format!("cloudsync-connection-test-{}.txt",&nonce[..16]);
        assert_eq!(ops::owned_loopback_connection_test_write_with_rapid(&h.server.fixture_listener,GROUP_ID,ROOT_ID,nonce,false).unwrap(),"raw-put");
        assert!(h.server.child(ROOT_ID,&name).is_none());
    }
    let creates=h.server.create_updates();assert_eq!(creates.len(),2);assert_ne!(creates[0]["sha1"],creates[1]["sha1"]);
    assert_eq!(h.server.commits().len(),2);assert_eq!(h.server.delete_requests().len(),2);
    assert!(h.server.protocol_errors().is_empty()&&h.server.auth_rejections().is_empty());

    // Contradictory storage response identities: one raw transfer, no commit.
    let h=Harness::empty();let nonce="0123456789abcdef0000000000000013";
    let name=format!("cloudsync-connection-test-{}.txt",&nonce[..16]);
    {let mut st=state_lock(&h.server.state);st.current_kso=Some("fixture-fixed".into());st.body_selector_fixture=true;st.contradictory_selector_fixture=true;}
    let error=ops::owned_loopback_connection_test_write_with_rapid(&h.server.fixture_listener,GROUP_ID,ROOT_ID,nonce,false).unwrap_err().to_string();
    assert!(error.contains("selector-contradiction")&&error.contains(&name));assert!(!error.contains("different-synthetic-etag"));
    assert!(h.server.child(ROOT_ID,&name).is_none());assert!(h.server.commits().is_empty()&&h.server.delete_requests().is_empty());

    // Ambiguous positive upload response: no inferred cleanup or second commit.
    let h=Harness::empty();let nonce="0123456789abcdef0000000000000021";
    let name=format!("cloudsync-connection-test-{}.txt",&nonce[..16]);
    {let mut st=state_lock(&h.server.state);st.current_kso=Some("fixture-fixed".into());st.omit_commit_identity_once=Some(name.clone());}
    let error=ops::owned_loopback_connection_test_write_with_rapid(&h.server.fixture_listener,GROUP_ID,ROOT_ID,nonce,false).unwrap_err().to_string();
    assert!(error.contains("stage=upload-or-commit")&&error.contains(&name)&&error.contains("verify cleanup before another test"));
    assert!(h.server.child(ROOT_ID,&name).is_some());assert_eq!(h.server.commits().len(),1);assert!(h.server.delete_requests().is_empty());

    // A verified upload followed by one unacknowledged delete: no retry.
    let h=Harness::empty();let nonce="0123456789abcdef0000000000000031";
    let name=format!("cloudsync-connection-test-{}.txt",&nonce[..16]);
    {let mut st=state_lock(&h.server.state);st.current_kso=Some("fixture-fixed".into());st.defer_single_leaf_delete_ack=true;st.sdk_delete_503_once=true;}
    let error=ops::owned_loopback_connection_test_write_with_rapid(&h.server.fixture_listener,GROUP_ID,ROOT_ID,nonce,false).unwrap_err().to_string();
    assert!(error.contains("stage=delete-ack")&&error.contains(&name)&&error.contains("verify cleanup before another test"));
    assert!(!error.contains("serviceUnavailable"));assert!(h.server.child(ROOT_ID,&name).is_some());
    assert_eq!(h.server.commits().len(),1);assert_eq!(h.server.delete_requests().len(),1);
}

/// Developer opt-in: exercise the actual Windows desktop first-use wizard and
/// taskbar on a wholly synthetic, single-root loopback WPS profile.
#[cfg(windows)]
#[test]
fn desktop_first_use_wps_loopback_uploads_real_bytes() {
    use std::process::{Command, Stdio};
    use std::time::Instant;
    let Some(exe) = std::env::var_os("CLOUDSYNC_DESKTOP_TEST_EXE") else { return; };
    let exe = PathBuf::from(exe);
    assert!(exe.is_absolute() && exe.is_file());
    let h = Harness::empty();
    {let mut state=state_lock(&h.server.state);state.upload_read_delay_ms=4;state.alias_folder_metadata=true;} // only this synthetic real GUI fixture
    let profile = format!("dot-first-use-test-wps-{}", h.temp.path().file_name().unwrap().to_string_lossy().trim_start_matches('.').to_ascii_lowercase());
    assert!(profile.len() <= 64 && profile.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'));
    let appdata = h.temp.path().join("appdata");
    let storage = appdata.join("CloudSync").join("Storage").join(&profile);
    fs::create_dir_all(&storage).unwrap();
    let config_path = storage.join("wps-fixture.json");
    let mut config = h.config.clone();
    for name in ["delete_remote", "delete_local", "cloud_files"] { config.options.insert(name.into(), "false".into()); }
    fs::write(&config_path, serde_json::to_vec(&config).unwrap()).unwrap();
    let bytes: Vec<u8> = (0..8*1024*1024).map(|i| ((i*31usize+i/251)%256) as u8).collect();
    h.write_local("Root/first-wps-upload.bin", &bytes);
    let index = h.root.join(".cloudsync-work/index");
    assert!(!index.exists());
    let pending = json!({"config":config_path,"root":h.root,"state":index,"polling":"60"}).to_string();
    let key = format!(r"HKCU\Software\CloudSync\Desktop\Profiles\{profile}");
    let status = Command::new("reg.exe").args(["query", &key]).stdout(Stdio::null()).stderr(Stdio::null()).status().unwrap();
    assert!(!status.success(), "unique desktop test profile already exists");
    let status = Command::new("reg.exe").args(["add", &key, "/v", "SetupWizardPendingWps", "/t", "REG_SZ", "/d", &pending, "/f"]).stdout(Stdio::null()).status().unwrap();
    assert!(status.success(), "cannot create isolated desktop test profile");
    let result = h.temp.path().join("desktop-result.txt");
    let trace = h.temp.path().join("desktop-trace.txt");
    let mut child = Command::new(&exe)
        .args(["--profile", &profile, "--first-use-wps-loopback-test"])
        .env("LOCALAPPDATA", &appdata)
        .env("CLOUDSYNC_UI_TEST_RESULT", &result)
        .env("CLOUDSYNC_UI_TEST_TRACE", &trace)
        .spawn().expect("start isolated real desktop test");
    let deadline = Instant::now()+Duration::from_secs(120);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() { break status; }
        if Instant::now() >= deadline {
            eprintln!("isolated desktop profile timed out; retaining fixture at {}", h.temp.path().display());
            std::mem::forget(h);
            panic!("desktop test failed to stop itself");
        }
        thread::sleep(Duration::from_millis(100));
    };
    let report = fs::read_to_string(&result).unwrap_or_else(|_| "no GUI result".into());
    let trace = fs::read_to_string(&trace).unwrap_or_default();
    let cleanup = Command::new("reg.exe").args(["delete", &key, "/f"]).stdout(Stdio::null()).status().unwrap();
    assert!(cleanup.success(), "cannot remove the exact isolated desktop profile");
    assert!(status.success() && report.starts_with("PASS:"), "{report}
{trace}");
    eprintln!("{report}");
    assert_eq!(h.server.child(ROOT_ID,"first-wps-upload.bin").unwrap().content, bytes);
    assert_eq!(h.read_local("Root/first-wps-upload.bin"), bytes);
    let errors=h.server.protocol_errors();assert!(errors.is_empty(),"synthetic protocol errors: {errors:#?}");
    assert!(index.is_dir());
}

fn check_wps_root_replacement(legacy: bool) {
    let h = Harness::empty();
    h.server.fixture_add_file(ROOT_ID, "a.txt", b"first");
    h.server.fixture_add_file(ROOT_ID, "b.txt", b"second");
    sync_ok(&h, &mut h.open_upload());
    let original = h.server.remote_tree(ROOT_ID, "Root");
    assert_eq!(local_files(&h.root), original);
    let downloads = h.server.blob_downloads();
    let db = rusqlite::Connection::open(h.state.join("wps-sync.db")).unwrap();
    let baseline = || {
        let mut q = db.prepare("SELECT path,data FROM wps_base ORDER BY path").unwrap();
        let rows = q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).unwrap();
        rows.collect::<rusqlite::Result<Vec<_>>>().unwrap()
    };
    let before = baseline();
    assert_eq!(before.len(), 2);
    if legacy {
        assert_eq!(db.execute("DELETE FROM wps_meta WHERE key='local_root_v1'", []).unwrap(), 1);
    }
    let saved = h.temp.path().join("original");
    fs::rename(&h.root, &saved).unwrap();
    fs::create_dir(&h.root).unwrap();
    reset_requests(&h);
    // The owned listener also permits actual delete submissions to the mock.
    #[cfg(feature="owned-wps-loopback-fixture")]
    let reopened = WpsSync::open_owned_loopback_fixture(&h.temp, &h.server.fixture_listener);
    #[cfg(not(feature="owned-wps-loopback-fixture"))]
    let reopened = h.try_open(&h.config);
    let error = match reopened {
        Err(error) => format!("{error:#}"),
        Ok(mut wrong) => {
            let pass = wrong.sync(true);
            panic!("replacement accepted: {pass:?}, remote deletes: {:?}", h.server.delete_requests());
        }
    };
    assert!(error.contains("local folder") && error.contains("new index directory"), "{error}");
    assert_eq!(fs::read_dir(&h.root).unwrap().count(), 0);
    assert_eq!(baseline(), before);
    assert!(h.server.requests().iter().all(|r| r.method == "GET" || r.path == "/passport/secure/api/grant_token"));
    assert_eq!(h.server.remote_tree(ROOT_ID, "Root"), original);
    let bound = || db.query_row("SELECT EXISTS(SELECT 1 FROM wps_meta WHERE key='local_root_v1')", [], |r| r.get::<_, bool>(0)).unwrap();
    assert_eq!(bound(), !legacy);

    fs::remove_dir(&h.root).unwrap();
    fs::rename(&saved, &h.root).unwrap();
    sync_ok(&h, &mut h.open_upload());
    assert!(bound());
    assert_eq!(baseline(), before);
    assert_eq!(local_files(&h.root), original);
    assert_eq!(h.server.blob_downloads(), downloads);
    assert!(h.server.delete_requests().is_empty());
    assert_no_remote_write(&h);
}

#[test]
fn wps_host_root_rejects_empty_replacement_and_resumes_original() {
    check_wps_root_replacement(false);
}

#[test]
fn wps_host_root_legacy_requires_tracked_item_before_adoption() {
    check_wps_root_replacement(true);
}

#[test]
fn wps_host_root_legacy_checks_tracked_items_not_just_nonempty_root() {
    let h = Harness::new();
    sync_ok(&h, &mut h.open());
    let db = rusqlite::Connection::open(h.state.join("wps-sync.db")).unwrap();
    assert_eq!(db.execute("DELETE FROM wps_meta WHERE key='local_root_v1'", []).unwrap(), 1);
    fs::rename(h.root.join("Root"), h.temp.path().join("saved")).unwrap();
    h.write_local("Root/untracked.txt", b"unrelated");
    let error = h.try_open(&h.config).err().expect("no tracked items remain");
    assert!(format!("{error:#}").contains("no tracked items"));
    // A single tracked directory suffices, even without either file.
    fs::create_dir(h.root.join("Root/docs")).unwrap();
    drop(h.open());
    assert_eq!(db.query_row("SELECT COUNT(*) FROM wps_meta WHERE key='local_root_v1'", [], |r| r.get::<_, i64>(0)).unwrap(), 1);
    assert_no_remote_write(&h);
}

#[test]
fn wps_host_root_fresh_index_follows_directory_rename() {
    let h = Harness::empty();
    let mut sync = h.open();
    let db = rusqlite::Connection::open(h.state.join("wps-sync.db")).unwrap();
    let binding = || {
        let raw: String = db.query_row("SELECT value FROM wps_meta WHERE key='local_root_v1'", [], |r| r.get(0)).unwrap();
        serde_json::from_str::<Value>(&raw).unwrap()
    };
    let first = binding();
    assert!(!first["identity"].as_str().unwrap().is_empty());
    assert_eq!(first["path"], json!(h.root.canonicalize().unwrap()));
    assert!(baseline_rows(&h.state).is_empty());
    sync_ok(&h, &mut sync);
    drop(sync);
    // A missing selection under the same root is still recreated normally.
    fs::remove_dir(h.root.join("Root")).unwrap();
    let id = h.server.fixture_add_file(ROOT_ID, "a.txt", b"first");
    sync_ok(&h, &mut h.open());
    let moved = h.temp.path().join("renamed");
    fs::rename(&h.root, &moved).unwrap();
    sync_ok(&h, &mut WpsSync::open(&moved, &h.state, &h.config).unwrap());
    assert_eq!(binding()["identity"], first["identity"]);
    assert_eq!(binding()["path"], json!(moved.canonicalize().unwrap()));
    assert_eq!(fs::read(moved.join("Root/a.txt")).unwrap(), b"first");
    assert_eq!(h.server.blob_downloads(), vec![id]);
    assert_no_remote_write(&h);
}

#[test]
fn wps_host_root_cli_rejects_replacement_even_with_lock_and_tracked_names() {
    let h = Harness::new();
    sync_ok(&h, &mut h.open());
    fs::rename(&h.root, h.temp.path().join("original")).unwrap();
    h.write_local(".cloudsync-work/instance.lock", b"");
    h.write_local("Root/hello.txt", b"hello from remote\n");
    let storage = h.temp.path().join("storage.json");
    fs::write(&storage, serde_json::to_vec(&h.config).unwrap()).unwrap();
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_cloudsync"))
        .arg("wps").arg("--root").arg(&h.root).arg("--state").arg(&h.state)
        .arg("--storage").arg(storage).arg("--once").env_remove("CLOUDSYNC_WPS_COOKIE").output().unwrap();
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(!result.status.success());
    assert!(stderr.contains("binding-invalid") && stderr.contains("Nothing was changed") && stderr.contains("new index directory"), "{stderr}");
    assert!(!stderr.contains(h.temp.path().file_name().unwrap().to_str().unwrap()));
    assert_no_remote_write(&h);
}

#[test]
fn wps_host_root_write_failure_rolls_back_first_binding() {
    let h = Harness::empty();
    let db = rusqlite::Connection::open(h.state.join("wps-sync.db")).unwrap();
    db.execute_batch("CREATE TABLE wps_meta(key TEXT PRIMARY KEY CHECK(key!='local_root_v1'),value TEXT NOT NULL)").unwrap();
    let error = h.try_open(&h.config).err().expect("root binding insert must fail");
    assert!(format!("{error:#}").contains("CHECK constraint failed"));
    assert_eq!(db.query_row("SELECT COUNT(*) FROM wps_meta", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
    assert!(!h.root.join("Root").exists());
    assert_no_remote_write(&h);
}

/// A desktop-profile CLI registration must remain bound to the original
/// workspace directory identity across disconnects. Replacing that directory
/// at the same path must fail at startup before the ordinary WPS sync can
/// interpret the replacement as local deletions.
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn wps_desktop_cli_rejects_replaced_registered_root_without_remote_delete() {
    use std::process::{Command, Stdio};

    let h = Harness::new();
    let suffix: String = h.temp.path().file_name().unwrap().to_string_lossy()
        .chars().filter(|ch| ch.is_ascii_alphanumeric()).map(|ch| ch.to_ascii_lowercase()).collect();
    let profile = format!("wps-root-binding-{suffix}");
    assert!(profile.len() <= 64 && profile.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'));
    let local_app_data = h.temp.path().join("isolated-localappdata");
    fs::create_dir_all(&local_app_data).unwrap();
    let storage = h.temp.path().join("desktop-root-binding-storage.json");
    fs::write(&storage, serde_json::to_vec(&h.config).unwrap()).unwrap();
    let registration = local_app_data.join("CloudSync").join("Workspaces").join(format!("{profile}.json"));
    let exe = env!("CARGO_BIN_EXE_cloudsync");
    let run = || {
        Command::new(exe)
            .args(["--desktop-profile", &profile, "wps", "--root"])
            .arg(&h.root)
            .arg("--state").arg(&h.state)
            .arg("--storage").arg(&storage)
            .args(["--once"])
            .env("LOCALAPPDATA", &local_app_data)
            .env_remove("CLOUDSYNC_WPS_COOKIE")
            .stdout(Stdio::piped()).stderr(Stdio::piped()).output().unwrap()
    };

    let first = run();
    assert!(first.status.success(), "first desktop-profile sync failed: {}", String::from_utf8_lossy(&first.stderr));
    assert_eq!(local_files(&h.root), initial_remote_files());
    // A second scan records the local file ID for a freshly downloaded directory.
    assert!(run().status.success(), "ordinary reconnect must settle directory IDs");
    let original_registration = fs::read(&registration).expect("first sync publishes desktop registration");
    let registration_json: Value = serde_json::from_slice(&original_registration).unwrap();
    assert_eq!(registration_json["profile"], profile);
    assert_eq!(registration_json["root"], json!(h.root.canonicalize().unwrap()));
    assert_eq!(registration_json["state"], json!(h.state.canonicalize().unwrap()));
    let original_files = local_files(&h.root);
    let original_remote = h.server.remote_tree(ROOT_ID, "Root");
    let original_baseline = baseline_rows(&h.state);
    let original_mutations = h.server.mutations();
    let original_deletes = h.server.delete_requests();

    let moved_root = h.temp.path().join("workspace-original");
    fs::rename(&h.root, &moved_root).expect("move the original registered workspace aside");
    fs::create_dir(&h.root).expect("make an empty replacement at the registered path");
    assert!(local_files(&h.root).is_empty());
    assert_eq!(local_files(&moved_root), original_files);

    let refused = run();
    assert!(!refused.status.success(), "desktop CLI accepted a replacement root at the same path, {} delete requests",h.server.delete_requests().len());
    assert!(fs::read(&registration).unwrap() == original_registration, "failed reconnect must preserve the original registration");
    assert_eq!(fs::read_dir(&h.root).unwrap().count(), 0, "reconnect created metadata in replacement");
    assert_eq!(local_files(&moved_root), original_files, "failed reconnect must preserve original workspace bytes");
    assert!(local_files(&h.root).is_empty(), "failed reconnect must not populate or alter the replacement root");
    assert_eq!(h.server.delete_requests(), original_deletes, "reconnect must be refused before any remote delete");
    assert_eq!(h.server.mutations(), original_mutations, "reconnect must not mutate the remote tree");
    assert_eq!(h.server.remote_tree(ROOT_ID, "Root"), original_remote);
    assert_eq!(baseline_rows(&h.state), original_baseline);

    fs::remove_dir(&h.root).expect("remove only the empty replacement directory");
    fs::rename(&moved_root, &h.root).expect("restore the original workspace directory identity");
    let restored = run();
    assert!(restored.status.success(), "reconnect after restoring the registered root failed: {}", String::from_utf8_lossy(&restored.stderr));
    assert_eq!(fs::read(&registration).unwrap(), original_registration, "restored reconnect must retain the original registration");
    assert_eq!(local_files(&h.root), original_files);
    assert_eq!(baseline_rows(&h.state), original_baseline);
    assert_eq!(h.server.delete_requests(), original_deletes);
    assert_eq!(h.server.mutations(), original_mutations);
    assert_eq!(h.server.remote_tree(ROOT_ID, "Root"), original_remote);
    assert!(h.server.protocol_errors().is_empty(), "synthetic protocol errors: {:?}", h.server.protocol_errors());
}

// The startup error envelope must report only fixed safe diagnostics and
// preserve the exact folder/group authorization checks. Real CLI, synthetic
// loopback account and existing ordinary file metadata, no user profile.
#[test]
fn wps_startup_rejects_file_and_wrong_group_with_safe_typed_stage(){
    use std::process::Command;
    for (folders,expected) in [
        ("100:201","selection-not-folder"),
        ("101:200","selection-group-mismatch")
    ] {
        let h=Harness::new();
        let cfg=h.config_with_folders(folders);
        let storage=h.temp.path().join("startup-negative.json");
        fs::write(&storage,serde_json::to_vec(&cfg).unwrap()).unwrap();
        let output=Command::new(env!("CARGO_BIN_EXE_cloudsync"))
            .arg("wps").arg("--root").arg(&h.root).arg("--state").arg(&h.state)
            .arg("--storage").arg(&storage).arg("--once").output().unwrap();
        let stdout=String::from_utf8_lossy(&output.stdout);
        let stderr=String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(),"invalid selection connected");
        let typed=stdout.lines().chain(stderr.lines()).find_map(|line|{
            line.strip_prefix("STARTUP ERROR ").and_then(|raw|serde_json::from_str::<Value>(raw).ok())
        }).expect("fixed STARTUP ERROR envelope");
        assert_eq!(typed.get("backend").and_then(Value::as_str),Some("wps"),"wrong backend");
        assert_eq!(typed.get("stage").and_then(Value::as_str),Some("scope"),"wrong stage");
        assert_eq!(typed.get("code").and_then(Value::as_str),Some(expected),"wrong safe code");
        assert!(!stdout.contains(INITIAL_COOKIE)&&!stderr.contains(INITIAL_COOKIE),"synthetic session value leaked in startup diagnostics");
        assert!(h.server.commits().is_empty(),"invalid scope must never upload");
        assert!(h.server.protocol_errors().is_empty(),"{:?}",h.server.protocol_errors());
    }
}
// Explicit serious no-CAS just-before-commit race. Run this regression
// independently until ordinary provider coordination is implemented; never
// count an ignored or failing run as a passing regular WPS suite.
#[test]
fn wps_no_cas_two_clients_preserve_conflicting_versions(){
    use std::process::{Command,Stdio};
    let exe=std::env::var_os("CLOUDSYNC_CONCURRENCY_CLI")
        .map(PathBuf::from).unwrap_or_else(||PathBuf::from(env!("CARGO_BIN_EXE_cloudsync")));
    if let Some(expected)=std::env::var_os("CLOUDSYNC_CONCURRENCY_CLI_SHA256"){
        assert_eq!(sha256_hex(&fs::read(&exe).unwrap()),expected.to_string_lossy().to_ascii_lowercase());
    }
    let h=Harness::with_server(MockWps::start_concurrent());
    let b_temp=tempfile::tempdir().unwrap();
    let b_root=b_temp.path().join("workspace");let b_state=b_temp.path().join("state");
    fs::create_dir(&b_root).unwrap();fs::create_dir(&b_state).unwrap();
    let config=h.temp.path().join("concurrent-storage.json");
    let mut cfg=h.config.clone();cfg.options.insert("delete_remote".into(),"false".into());cfg.options.insert("delete_local".into(),"false".into());
    fs::write(&config,serde_json::to_vec(&cfg).unwrap()).unwrap();
    let once=|temp:&tempfile::TempDir|->anyhow::Result<()>{
        #[cfg(feature="owned-wps-loopback-fixture")]
        if std::env::var_os("CLOUDSYNC_CONCURRENCY_CLI").is_none(){
            let (session,mode)=if temp.path()==b_temp.path(){
                ("fixture-second",OwnedSyncFixture::ReportedSecond)
            }else{("fixture-fixed",OwnedSyncFixture::Reported)};
            state_lock(&h.server.state).issued_kso.insert(session.into());
            return WpsSync::open_owned_sync_fixture(temp,&h.server.fixture_listener,mode)?.sync(true);
        }
        let result=Command::new(&exe).arg("wps").arg("--root").arg(temp.path().join("workspace"))
            .arg("--state").arg(temp.path().join("state")).arg("--storage").arg(&config).arg("--once")
            .stdout(Stdio::piped()).stderr(Stdio::piped()).output()?;
        anyhow::ensure!(result.status.success(),"CLI cycle failed: {}",String::from_utf8_lossy(&result.stderr));
        Ok(())
    };
    once(&h.temp).expect("initial A");
    once(&b_temp).expect("initial B");
    assert_eq!(h.read_local("Root/hello.txt"),b"hello from remote\n");
    assert_eq!(fs::read(b_root.join("Root/hello.txt")).unwrap(),b"hello from remote\n");
    // Both clients are stopped after their normal --once cycle. Editing
    // actual local files while stopped is independent of the mock timing.
    let a_data=b"synthetic client A changed while stopped";
    let b_data=b"synthetic client B changed while stopped, independent revision";
    h.write_local("Root/hello.txt",a_data);
    fs::write(b_root.join("Root/hello.txt"),b_data).unwrap();
    let race=Arc::new(CommitRace::new(201,sha1_hex(b_data)));
    state_lock(&h.server.state).race=Some(race.clone());
    let prior=h.server.commits().len();
    let (a_result,b_result)=thread::scope(|scope|{
        let a=scope.spawn(||once(&h.temp));
        let b=scope.spawn(||once(&b_temp));
        let first=a.join();
        race.release_late();
        (first.unwrap(),b.join().unwrap())
    });
    state_lock(&h.server.state).race=None;
    if !cfg!(feature="owned-wps-loopback-fixture") {
        for result in [a_result,b_result]{
            let err=result.unwrap_err().to_string();
            assert!(err.contains("synchronization-failed"),"{err}");
        }
        assert_eq!(race.prechecks(),0);
        assert_no_remote_write(&h);
        assert_eq!(h.read_local("Root/hello.txt"),a_data);
        assert_eq!(fs::read(b_root.join("Root/hello.txt")).unwrap(),b_data);
        assert_eq!(h.server.node(201).unwrap().content,b"hello from remote\n");
        return;
    }
    assert_eq!(race.prechecks(),2,"paired final version checks did not both reach the simulated no-CAS provider");
    a_result.expect("A commit failed before race was reproduced");
    b_result.expect("B commit failed before race was reproduced");
    assert_eq!(h.server.commits().len(),prior+2,"expected exactly two distinct commits");
    assert_eq!(h.server.remote_tree(ROOT_ID,"Root").get("Root/hello.txt").map(Vec::as_slice),Some(b_data.as_slice()),"late canonical commit must be the last one on this no-CAS provider");
    assert_eq!(h.read_local("Root/hello.txt"),a_data);
    assert_eq!(fs::read(b_root.join("Root/hello.txt")).unwrap(),b_data);
    // The exact acknowledged bytes must be independently durable before the
    // next reconciliation, not merely still present in the mutable local file.
    let receipt_a=baseline_rows(&h.state)["Root/hello.txt"]["upload_revision"].clone();
    let receipt_b=baseline_rows(&b_state)["Root/hello.txt"]["upload_revision"].clone();
    let read_archive=|state:&Path,receipt:&Value|{let id=receipt["id"].as_str().expect("durable upload id");fs::read(state.join("wps-upload-history-v1").join(format!("{id}.revision"))).unwrap()};
    assert_eq!(read_archive(&h.state,&receipt_a),a_data);assert_eq!(read_archive(&b_state,&receipt_b),b_data);
    // Ordinary reconciling clients must not silently erase the previously
    // acknowledged A revision when they observe B's later canonical update.
    once(&h.temp).expect("post-conflict reconciliation A");
    once(&b_temp).expect("post-conflict reconciliation B");
    assert!(h.server.protocol_errors().is_empty(),"{:?}",h.server.protocol_errors());
    let remote=h.server.remote_tree(ROOT_ID,"Root");
    let local_a=local_files(&h.root);let local_b=local_files(&b_root);
    let a_preserved=remote.values().chain(local_a.values()).chain(local_b.values()).any(|bytes|bytes.as_slice()==a_data);
    let b_preserved=remote.values().chain(local_a.values()).chain(local_b.values()).any(|bytes|bytes.as_slice()==b_data);
    eprintln!("no-CAS actual two clients: paired checks={}, commits={}, A revision preserved={a_preserved}, B revision preserved={b_preserved}",race.prechecks(),h.server.commits().len()-prior);
    assert!(a_preserved&&b_preserved,"acknowledged concurrent revision lost; ordinary provider needs cooperative coordination or durable conflict preservation");
    assert_eq!(h.read_local("Root/hello.txt"),b_data,"canonical must follow latest confirmed provider version");
    let copies:Vec<_>=local_a.iter().filter(|(p,data)|p.contains("conflict copy upload")&&data.as_slice()==a_data).collect();assert_eq!(copies.len(),1,"retain exactly one earlier acknowledged revision");
    assert_eq!(read_archive(&h.state,&receipt_a),a_data,"visible copy is not a mutable alias for archive");
    for _ in 0..2{once(&h.temp).unwrap();once(&b_temp).unwrap();}
    let final_remote=h.server.remote_tree(ROOT_ID,"Root");assert_eq!(final_remote.get("Root/hello.txt").map(Vec::as_slice),Some(b_data.as_slice()));assert_eq!(h.server.commits().len(),prior+2,"retained historical copy is local-only, never an echo upload");assert_eq!(local_files(&h.root).values().filter(|data|data.as_slice()==a_data).count(),1,"exactly one visible retained revision after convergence");
    let quiet=h.server.commits().len();once(&h.temp).unwrap();once(&b_temp).unwrap();assert_eq!(h.server.commits().len(),quiet,"stable reconciliation must not repeat uploads");
}
#[cfg(windows)]
#[test]
fn desktop_wps_diagnostic_preserves_invalid_pending_scope_and_local_bytes(){
    use std::process::{Command,Stdio};
    use std::time::Instant;
    let Some(exe)=std::env::var_os("CLOUDSYNC_DESKTOP_DIAGNOSTIC_TEST_EXE")else{return;};
    let exe=PathBuf::from(exe);assert!(exe.is_absolute()&&exe.is_file());
    for (folders,expected) in [("100:201","selection-not-folder"),("101:200","selection-group-mismatch")]{
        let h=Harness::new();
        let profile=format!("dot-first-use-test-wps-{}",h.temp.path().file_name().unwrap().to_string_lossy().trim_start_matches('.').to_ascii_lowercase());
        assert!(profile.len()<=64&&profile.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-'));
        let appdata=h.temp.path().join("appdata");
        let storage=appdata.join("CloudSync").join("Storage").join(&profile);
        fs::create_dir_all(&storage).unwrap();
        let config_path=storage.join("wps-diagnostic-fixture.json");
        let mut config=h.config_with_folders(folders);
        for name in ["delete_remote","delete_local","cloud_files"]{config.options.insert(name.into(),"false".into());}
        fs::write(&config_path,serde_json::to_vec(&config).unwrap()).unwrap();
        let bytes=vec![0x4b;1024*1024+17];
        h.write_local("Root/first-wps-upload.bin",&bytes);
        let index=h.root.join(".cloudsync-work/index");assert!(!index.exists());
        let pending=json!({"config":config_path,"root":h.root,"state":index,"polling":"60"}).to_string();
        let key=format!(r"HKCU\Software\CloudSync\Desktop\Profiles\{profile}");
        let exists=Command::new("reg.exe").args(["query",&key]).stdout(Stdio::null()).stderr(Stdio::null()).status().unwrap();
        assert!(!exists.success(),"unique test profile already exists");
        let created=Command::new("reg.exe").args(["add",&key,"/v","SetupWizardPendingWps","/t","REG_SZ","/d",&pending,"/f"]).stdout(Stdio::null()).status().unwrap();
        assert!(created.success(),"cannot create isolated synthetic diagnostic profile");
        let result=h.temp.path().join("desktop-result.txt");let trace=h.temp.path().join("desktop-trace.txt");
        let mut child=Command::new(&exe).args(["--profile",&profile,"--first-use-wps-diagnostic-test"])
            .env("LOCALAPPDATA",&appdata).env("CLOUDSYNC_UI_TEST_RESULT",&result).env("CLOUDSYNC_UI_TEST_TRACE",&trace)
            .env("CLOUDSYNC_WPS_DIAGNOSTIC_EXPECT",expected).spawn().unwrap();
        let deadline=Instant::now()+Duration::from_secs(120);
        let status=loop{
            if let Some(status)=child.try_wait().unwrap(){break status;}
            if Instant::now()>=deadline{std::mem::forget(h);panic!("diagnostic desktop did not stop itself; keeping isolated fixture");}
            thread::sleep(Duration::from_millis(100));
        };
        let report=fs::read_to_string(&result).unwrap_or_else(|_|"no GUI result".into());
        let trace=fs::read_to_string(&trace).unwrap_or_default();
        let cleanup=Command::new("reg.exe").args(["delete",&key,"/f"]).stdout(Stdio::null()).status().unwrap();
        assert!(cleanup.success(),"cannot remove exact synthetic test profile");
        assert!(status.success()&&report.starts_with("PASS:"),"{expected}: {report}\n{trace}");
        eprintln!("{expected}: {report}");
        assert_eq!(h.read_local("Root/first-wps-upload.bin"),bytes);
        assert!(!index.join("wps-sync.db").exists(),"invalid scope must not create sync database");
        assert!(h.server.commits().is_empty(),"invalid scope must not upload");
        assert!(h.server.protocol_errors().is_empty(),"{:?}",h.server.protocol_errors());
    }
}
fn assert_no_remote_write(h:&Harness){
    assert!(h.server.mutations().is_empty());
    assert!(h.server.commits().is_empty());
    assert!(h.server.protocol_errors().is_empty());
    assert!(!h.server.requests().iter().any(|r|r.path.starts_with("/upload/")
        ||r.path.starts_with("/api/v5/files/upload/")||r.path=="/api/v5/files/rapidupload"
        ||(r.path=="/api/v5/files/file"&&r.method=="POST")));
}

fn assert_custom_upload_denied(h:&Harness,sync:&mut WpsSync,path:&str,bytes:&[u8]){
    let error=sync.sync(false).expect_err("custom origin must not accept uploads");
    assert!(error.chain().any(|cause|cause.to_string()=="WPS rapid lookup endpoint unavailable"),"{error:#}");
    assert_no_remote_write(h);
    assert_eq!(h.read_local(path),bytes);
    assert!(!baseline_rows(&h.state).contains_key(path));
}

fn sync_ok(harness: &Harness, sync: &mut WpsSync) {
    let result = sync.sync(false);
    let errors = harness.server.protocol_errors();
    if !errors.is_empty() {
        panic!("mock WPS saw protocol violations before/during sync: {errors:#?}; sync result: {result:?}");
    }
    if let Err(error) = result {
        panic!("sync failed: {error:#}");
    }
}

fn local_files(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let mut entries: Vec<_> = fs::read_dir(dir).expect("read local directory").map(|entry| entry.expect("directory entry")).collect();
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path).expect("local metadata");
            if metadata.is_dir() {
                if name != ".cloudsync-work" {
                    walk(base, &path, out);
                }
            } else {
                let relative = path.strip_prefix(base).expect("local path is under root").to_string_lossy().replace('\\', "/");
                out.insert(relative, fs::read(&path).expect("read local file"));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn baseline_rows(state: &Path) -> BTreeMap<String, Value> {
    let db = rusqlite::Connection::open(state.join("wps-sync.db")).expect("open WPS sync state database");
    let mut statement = db.prepare("SELECT path,data FROM wps_base ORDER BY path").expect("prepare WPS baseline query");
    let rows = statement.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))).expect("query WPS baseline");
    let mut out = BTreeMap::new();
    for row in rows {
        let (path, data) = row.expect("WPS baseline row");
        out.insert(path, serde_json::from_str(&data).expect("WPS baseline JSON"));
    }
    out
}

fn read_session(state: &Path) -> Value {
    let bytes = fs::read(state.join("wps-session.json")).expect("read persisted WPS session");
    serde_json::from_slice(&bytes).expect("WPS session JSON")
}

/// The mock's cookie jar after rotation `rot`: Set-Cookie updates `kso_sid` and
/// both advertised TTL fields, and the client merges them in the original order.
fn expected_cookie(rot: u64) -> String {
    format!("wps_sid=test; exp={}; nexp={}; kso_sid=rot{rot}", 60 + 60 * rot, 120 + 60 * rot)
}

fn is_drive_path(path: &str) -> bool {
    path != "/api/v3/islogin" && path != "/passport/secure/api/grant_token" && !path.starts_with("/blob/") && !path.starts_with("/upload/")
}

fn initial_remote_files() -> BTreeMap<String, Vec<u8>> {
    BTreeMap::from([
        ("Root/docs/nested.txt".to_string(), b"nested remote content\n".to_vec()),
        ("Root/hello.txt".to_string(), b"hello from remote\n".to_vec()),
    ])
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[path = "support/watch.rs"]
mod watch;

fn launch_wps_watch(root: &Path, state: &Path, storage: &Path) -> watch::Watch {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_cloudsync"));
    cmd.arg("wps").arg("--root").arg(root).arg("--state").arg(state)
        .arg("--storage").arg(storage).args(["--interval", "10"])
        .env_remove("CLOUDSYNC_WPS_COOKIE");
    watch::Watch::launch(&mut cmd, state)
}

fn assert_wps_marker_unchanged(path: &Path, expected: &[u8], duration: Duration) {
    let deadline = Instant::now() + duration;
    loop {
        assert_eq!(fs::read(path).expect("read retained WPS marker"), expected, "WPS marker changed while paused");
        if Instant::now() >= deadline { break; }
        thread::sleep(Duration::from_millis(50));
    }
}

/// The persistent WPS CLI must retain a manual sync request through pause and
/// process restart, then honor it after resume and download the new mock file.
#[test]
fn wps_cli_pause_ack_keeps_pending_sync_request_across_restart() {
    let h = Harness::new();
    let storage = h.temp.path().join("pause-reconnect-storage.json");
    let mut config = h.config.clone();
    config.options.insert("delete_remote".into(), "false".into());
    config.options.insert("delete_local".into(), "false".into());
    fs::write(&storage, serde_json::to_vec(&config).unwrap()).expect("write private loopback WPS fixture config");

    let pause = h.state.join("pause.request");
    let sync_request = h.state.join("sync.request");
    let (new_id, new_bytes) = ("pause-reconnect-new.txt", b"downloaded after WPS resume\n" as &[u8]);
    let mut watch = launch_wps_watch(&h.root, &h.state, &storage);
    watch.wait_for("SYNC OK", Duration::from_secs(15));
    assert_eq!(h.read_local("Root/hello.txt"), b"hello from remote\n");
    let prior_blob_downloads = h.server.blob_downloads().len();

    fs::write(&pause, b"0\n").expect("pause WPS CLI");
    watch.wait_for("SYNC PAUSED", Duration::from_secs(5));
    let remote_id = h.server.fixture_add_file(ROOT_ID, new_id, new_bytes);
    fs::write(&sync_request, b"manual-sync\n").expect("queue manual sync while paused");
    let request_bytes = b"manual-sync\n";
    assert_wps_marker_unchanged(&sync_request, request_bytes, Duration::from_millis(1500));
    assert_eq!(fs::read(&pause).unwrap(), b"0\n");
    assert!(!h.root.join("Root").join(new_id).exists(), "paused WPS pass downloaded a new remote file");
    assert_eq!(h.server.blob_downloads().len(), prior_blob_downloads, "paused WPS pass fetched remote bytes");

    assert!(watch.stop(), "paused WPS CLI did not stop gracefully");
    assert_wps_marker_unchanged(&sync_request, request_bytes, Duration::from_millis(1500));
    assert_eq!(fs::read(&pause).unwrap(), b"0\n", "disconnect must preserve the pause marker");
    assert_eq!(h.server.blob_downloads().len(), prior_blob_downloads, "disconnect fetched a file while paused");
    drop(watch);

    let mut restarted = launch_wps_watch(&h.root, &h.state, &storage);
    restarted.wait_for("SYNC PAUSED", Duration::from_secs(5));
    assert_wps_marker_unchanged(&sync_request, request_bytes, Duration::from_millis(1500));
    assert_eq!(fs::read(&pause).unwrap(), b"0\n", "restart must preserve the pause marker");
    assert!(!h.root.join("Root").join(new_id).exists(), "pending request ran before explicit resume");
    assert_eq!(h.server.blob_downloads().len(), prior_blob_downloads, "pending request fetched a file before resume");

    fs::remove_file(&pause).expect("resume WPS CLI");
    restarted.wait_for("SYNC RESUMED", Duration::from_secs(5));
    restarted.wait_for("SYNC OK", Duration::from_secs(15));
    assert!(!sync_request.exists(), "manual sync request should be consumed by the resumed pass");
    assert_eq!(h.read_local(&format!("Root/{new_id}")), new_bytes);
    assert!(h.server.blob_downloads().contains(&remote_id), "new remote file was not fetched from loopback mock");
    assert!(restarted.stop(), "resumed WPS CLI did not stop gracefully");
    assert!(h.server.protocol_errors().is_empty(), "mock WPS protocol errors: {:?}", h.server.protocol_errors());
}

/// (1) The first pass materializes only the selected folder (`Root`), including
/// its nested directory, and an unchanged second pass is a no-op.
#[test]
fn initial_sync_downloads_selected_root_and_second_pass_is_stable() {
    let h = Harness::new();
    // A sibling of the selected root changes before the first sync; it must stay
    // out of the local tree because the selection is folder 100:200.
    h.server.fixture_update(211, b"outside changed before the first sync\n");

    let mut sync = h.open();
    sync_ok(&h, &mut sync);

    assert!(h.root.join("Root").is_dir(), "selected folder must exist as the local sync root");
    assert!(h.root.join("Root/docs").is_dir());
    assert_eq!(local_files(&h.root), initial_remote_files());
    assert!(!h.root.join("Other").exists(), "a sibling folder outside the selection must not be materialized");
    assert_eq!(h.server.node(211).expect("outside fixture").content, b"outside changed before the first sync\n");
    assert!(h.server.mutations().is_empty(), "downloading must not mutate the remote tree");
    assert!(h.server.auth_rejections().is_empty(), "all drive requests must carry the rotated cookie: {:?}", h.server.auth_rejections());
    assert_eq!(h.server.blob_downloads(), vec![203, 201], "both remote files are downloaded, nested first");
    let list_requests: Vec<_> = h.server.requests().into_iter().filter(|request| request.path == "/api/v5/groups/100/files").collect();
    assert_eq!(list_requests.len(), 2, "only the selected root and its remote subfolder are listed");
    assert!(list_requests.iter().all(|request| request.method == "GET"));
    assert_eq!(
        list_requests.iter().map(|request| request.query.iter().find(|(key, _)| key == "parentid").map(|(_, value)| value.as_str())).collect::<Vec<_>>(),
        vec![Some("200"), Some("202")],
        "folder scoping must list children of 200 and then its subfolder 202, never the group root 0"
    );

    let rows = baseline_rows(&h.state);
    assert_eq!(rows.keys().cloned().collect::<Vec<_>>(), vec!["Root/docs", "Root/docs/nested.txt", "Root/hello.txt"]);
    let hello = &rows["Root/hello.txt"];
    assert_eq!(hello["remote_id"], 201);
    assert_eq!(hello["group_id"], 100);
    assert_eq!(hello["parent_id"], 200);
    assert_eq!(hello["remote_name"], "hello.txt");
    assert_eq!(hello["fver"], 3);
    assert_eq!(hello["hash"], cloudsync::model::digest(b"hello from remote\n"));
    assert_eq!(hello["fsha"], sha1_hex(b"hello from remote\n"));
    assert_eq!(rows["Root/docs/nested.txt"]["remote_id"], 203);

    // Unchanged pass: no downloads, uploads, deletes or baseline changes.
    sync_ok(&h, &mut sync);
    assert!(h.server.mutations().is_empty());
    assert_eq!(h.server.blob_downloads(), vec![203, 201]);
    assert_eq!(local_files(&h.root), initial_remote_files());
    // File baselines are untouched; the directory baseline only refreshes its
    // cached local metadata (mtime/file key), and is stable from here on.
    let rows_after = baseline_rows(&h.state);
    for path in ["Root/docs/nested.txt", "Root/hello.txt"] {
        assert_eq!(rows_after[path], rows[path], "file baseline {path} must not drift on an unchanged pass");
    }
    assert_eq!(rows_after["Root/docs"]["remote_id"], 202);
    sync_ok(&h, &mut sync);
    assert_eq!(baseline_rows(&h.state), rows_after);
    assert_eq!(h.server.blob_downloads(), vec![203, 201]);
    assert!(h.server.mutations().is_empty());
}

/// (2) Local creates (file, folder, nested file), local edit as same-id/fver+1
/// update, and a remote fixture edit all converge through the mock's validated
/// upload ticket + commit protocol.
#[test]
fn local_create_update_and_remote_edit_round_trip() {
    let h = Harness::new();
    #[cfg(feature="owned-wps-loopback-fixture")]
    let mut sync = {
        // This one explicit fixture uses an inert pre-issued synthetic
        // session. Existing mock tests keep their real rotation model.
        state_lock(&h.server.state).current_kso=Some("fixture-fixed".into());
        WpsSync::open_owned_loopback_fixture(&h.temp,&h.server.fixture_listener).expect("open explicit owned loopback fixture")
    };
    #[cfg(not(feature="owned-wps-loopback-fixture"))]
    let mut sync = h.open();
    sync_ok(&h, &mut sync);
    let blobs_after_initial = h.server.blob_downloads();

    h.write_local("Root/local-new.txt", b"created locally\n");
    if !cfg!(feature="owned-wps-loopback-fixture"){
        assert_custom_upload_denied(&h,&mut sync,"Root/local-new.txt",b"created locally\n");
        return;
    }
    h.write_local("Root/docs/local-note.txt", b"nested local note\n");
    h.write_local("Root/newdir/inside.txt", b"inside new local directory\n");
    sync_ok(&h, &mut sync);

    let local_new = h.server.child(200, "local-new.txt").expect("local-new.txt was created remotely");
    assert_eq!(local_new.content, b"created locally\n");
    assert_eq!(local_new.fver, 1);
    assert_eq!(local_new.fsize(), b"created locally\n".len() as i64);
    assert_eq!(local_new.fsha(), sha1_hex(b"created locally\n"));
    let note = h.server.child(202, "local-note.txt").expect("nested local file uploaded into the existing remote folder");
    assert_eq!(note.content, b"nested local note\n");
    assert_eq!(note.parent_id, 202);
    let newdir = h.server.child(200, "newdir").expect("local directory created remotely");
    assert!(newdir.is_folder);
    assert_eq!(newdir.fver, 1);
    let inside = h.server.child(newdir.id, "inside.txt").expect("file uploaded inside the newly created remote folder");
    assert_eq!(inside.content, b"inside new local directory\n");
    assert_eq!(inside.parent_id, newdir.id);
    assert_eq!(h.server.folder_requests().len(), 1, "exactly one folder creation request");
    assert_eq!(h.server.folder_requests()[0]["name"], "newdir");
    assert_eq!(h.server.commits().len(), 3);
    assert!(h.server.create_updates().iter().all(|body| body.get("file_id").is_none()), "new uploads must not carry update identity");

    let mut expected = initial_remote_files();
    expected.insert("Root/local-new.txt".into(), b"created locally\n".to_vec());
    expected.insert("Root/docs/local-note.txt".into(), b"nested local note\n".to_vec());
    expected.insert("Root/newdir/inside.txt".into(), b"inside new local directory\n".to_vec());
    assert_eq!(local_files(&h.root), expected);
    let rows = baseline_rows(&h.state);
    assert_eq!(rows["Root/local-new.txt"]["remote_id"], local_new.id);
    assert_eq!(rows["Root/local-new.txt"]["hash"], cloudsync::model::digest(b"created locally\n"));
    assert_eq!(rows["Root/newdir"]["remote_id"], newdir.id);
    assert_eq!(rows["Root/newdir"]["kind"], "dir");
    assert_eq!(rows["Root/newdir/inside.txt"]["remote_id"], inside.id);
    assert_eq!(rows["Root/docs/local-note.txt"]["remote_id"], note.id);

    // Unchanged pass: no more remote work and no baseline drift.
    let mutations = h.server.mutations();
    sync_ok(&h, &mut sync);
    assert_eq!(h.server.mutations(), mutations);
    assert_eq!(h.server.blob_downloads(), blobs_after_initial);
    assert_eq!(local_files(&h.root), expected);

    // Local edit -> update ticket carries the existing id/fver/fsha; commit keeps
    // the id and bumps fver rather than creating a second remote file.
    let edited_bytes = b"edited local content with a different length\n";
    h.write_local("Root/local-new.txt", edited_bytes);
    sync_ok(&h, &mut sync);
    let updates = h.server.create_updates();
    let edit = updates.last().expect("update ticket");
    assert_eq!(edit["name"], "local-new.txt");
    assert_eq!(edit["file_id"], local_new.id.to_string());
    assert_eq!(edit["fileid"], local_new.id.to_string());
    assert_eq!(edit["file_version"], "1");
    assert_eq!(edit["fver"], "1");
    assert_eq!(edit["file_sha1"], local_new.fsha());
    assert_eq!(edit["sha1"], sha1_hex(edited_bytes));
    assert_eq!(edit["sha256"], sha256_hex(edited_bytes));
    let updated = h.server.node(local_new.id).expect("the same remote id exists after the update");
    assert_eq!(updated.content, edited_bytes);
    assert_eq!(updated.fver, 2, "existing remote id must get a bumped fver");
    assert_eq!(updated.parent_id, 200);
    assert_eq!(h.server.children(200).iter().filter(|node| node.name == "local-new.txt").count(), 1);
    assert!(
        h.server.commits().iter().any(|commit| {
            commit.id == local_new.id && commit.name == "local-new.txt" && commit.parent_id == ROOT_ID && commit.fver == 2 && commit.updated
        }),
        "commit log must show an in-place update of the existing remote id: {:?}",
        h.server.commits()
    );
    let commit = h.server.commit_bodies().pop().expect("commit body for the update");
    assert_eq!(commit["name"], "local-new.txt");
    assert_eq!(commit["groupid"], GROUP_ID);
    assert_eq!(commit["parentid"], ROOT_ID);
    assert_eq!(commit["size"], json!(edited_bytes.len()));
    assert_eq!(commit["sha1"], sha1_hex(edited_bytes));
    assert_eq!(commit["store"], "ks3");
    assert_eq!(commit["etag"], "etag-tok4");
    assert_eq!(commit["key"], sha1_hex(edited_bytes));
    assert_eq!(commit["storekey"], sha1_hex(edited_bytes));
    let rows = baseline_rows(&h.state);
    assert_eq!(rows["Root/local-new.txt"]["remote_id"], local_new.id);
    assert_eq!(rows["Root/local-new.txt"]["fver"], 2);
    assert_eq!(rows["Root/local-new.txt"]["hash"], cloudsync::model::digest(edited_bytes));
    expected.insert("Root/local-new.txt".into(), edited_bytes.to_vec());
    assert_eq!(local_files(&h.root), expected);
    let mutations = h.server.mutations();
    sync_ok(&h, &mut sync);
    assert_eq!(h.server.mutations(), mutations);
    assert_eq!(h.server.blob_downloads(), blobs_after_initial);

    // Remote fixture edit -> downloaded, baseline tracks the new fver/hash, and
    // the remote is not rewritten.
    let remote_bytes = b"remote fixture edit downloaded\n";
    let bumped = h.server.fixture_update(201, remote_bytes);
    assert_eq!(bumped, 4);
    let mutations = h.server.mutations();
    sync_ok(&h, &mut sync);
    assert_eq!(h.server.mutations(), mutations, "a download must not mutate the remote");
    expected.insert("Root/hello.txt".into(), remote_bytes.to_vec());
    assert_eq!(local_files(&h.root), expected);
    assert_eq!(h.server.blob_downloads().last(), Some(&201));
    let rows = baseline_rows(&h.state);
    assert_eq!(rows["Root/hello.txt"]["remote_id"], 201);
    assert_eq!(rows["Root/hello.txt"]["fver"], 4);
    assert_eq!(rows["Root/hello.txt"]["hash"], cloudsync::model::digest(remote_bytes));
    let blobs = h.server.blob_downloads().len();
    sync_ok(&h, &mut sync);
    assert_eq!(h.server.blob_downloads().len(), blobs);
    assert_eq!(h.server.mutations(), mutations);
    #[cfg(feature="owned-wps-loopback-fixture")]
    assert!(h.server.cookies_for("/passport/secure/api/grant_token").is_empty(),"fixed fixture must never renew");
}

/// (3) Simultaneous edits keep the remote version at the original path, move
/// the local edit to a conflict copy, upload that copy next pass and then stop.
#[test]
fn simultaneous_edit_keeps_remote_canonical_and_uploads_conflict_copy_without_loop() {
    let h = Harness::new();
    let mut sync = h.open_upload();
    sync_ok(&h, &mut sync);
    let initial_rows = baseline_rows(&h.state);
    assert_eq!(initial_rows["Root/hello.txt"]["fver"], 3);

    let local_edit = b"local concurrent edit\n";
    let remote_edit = b"remote concurrent edit wins\n";
    h.write_local("Root/hello.txt", local_edit);
    let remote_fver = h.server.fixture_update(201, remote_edit);
    assert_eq!(remote_fver, 4);
    let mutations_before = h.server.mutations();
    let blobs_before = h.server.blob_downloads().len();

    sync_ok(&h, &mut sync);
    assert_eq!(h.server.mutations(), mutations_before, "resolving a conflict only downloads the canonical remote body");
    assert_eq!(h.server.blob_downloads().len(), blobs_before + 1);
    assert_eq!(h.read_local("Root/hello.txt"), remote_edit, "remote content replaces the original local path");

    let tree = local_files(&h.root);
    let conflict_paths: Vec<String> = tree.keys().filter(|path| path.starts_with("Root/hello (conflict copy ") && path.ends_with(".txt")).cloned().collect();
    assert_eq!(conflict_paths.len(), 1, "exactly one local conflict copy expected, got {tree:?}");
    let conflict_path = conflict_paths[0].clone();
    assert_eq!(tree[&conflict_path], local_edit, "the conflict copy holds the local edit");
    let rows = baseline_rows(&h.state);
    assert_eq!(rows["Root/hello.txt"]["remote_id"], 201);
    assert_eq!(rows["Root/hello.txt"]["fver"], 4);
    assert_eq!(rows["Root/hello.txt"]["hash"], cloudsync::model::digest(remote_edit));
    assert!(!rows.contains_key(&conflict_path), "conflict copy is not in the baseline until it is uploaded");
    let conflict_name = conflict_path.strip_prefix("Root/").expect("conflict copy lives under the selected root").to_owned();
    assert!(h.server.child(200, &conflict_name).is_none(), "conflict copy upload is deferred to the next pass");

    // Next pass uploads the preserved local edit as a brand-new remote file.
    if !cfg!(feature="owned-wps-loopback-fixture"){
        assert_custom_upload_denied(&h,&mut sync,&conflict_path,local_edit);
        return;
    }
    sync_ok(&h, &mut sync);
    let uploaded = h.server.child(200, &conflict_name).expect("conflict copy uploaded on the next pass");
    assert_eq!(uploaded.content, local_edit);
    assert_eq!(uploaded.fver, 1);
    assert_ne!(uploaded.id, 201);
    assert_eq!(h.server.children(200).iter().filter(|node| node.name == conflict_name).count(), 1);
    let original = h.server.node(201).expect("canonical remote file remains");
    assert_eq!(original.content, remote_edit);
    assert_eq!(original.fver, 4, "uploading the copy must not modify the canonical remote revision");
    assert_eq!(local_files(&h.root), tree);
    let rows = baseline_rows(&h.state);
    assert_eq!(rows[&conflict_path]["remote_id"], uploaded.id);
    assert_eq!(rows[&conflict_path]["hash"], cloudsync::model::digest(local_edit));
    assert_eq!(rows["Root/hello.txt"]["remote_id"], 201);

    // Converged: further passes create no new conflict copies, downloads, commits or deletes.
    let mutations = h.server.mutations();
    let blobs = h.server.blob_downloads().len();
    let commits = h.server.commits().len();
    sync_ok(&h, &mut sync);
    sync_ok(&h, &mut sync);
    assert_eq!(h.server.mutations(), mutations);
    assert_eq!(h.server.commits().len(), commits);
    assert_eq!(h.server.blob_downloads().len(), blobs);
    assert_eq!(local_files(&h.root), tree);
    assert_eq!(tree.keys().filter(|path| path.starts_with("Root/hello (conflict copy ")).count(), 1);
    assert_eq!(h.server.children(200).len(), 3, "hello.txt, docs folder and the conflict copy");
}

#[test]
#[cfg(feature="owned-wps-loopback-fixture")]
fn owned_local_delete_rechecks_one_scan_remote_omission() {
    let h = Harness::new();
    let mut sync = open_fixed_owned_deletion_fixture(&h);
    sync_ok(&h, &mut sync);
    let path = "Root/hello.txt";
    let baseline = owned_fixture_baseline_raw(&h, path);
    let bytes = local_files(&h.root);
    let mutations = h.server.mutations();
    let downloads = h.server.blob_downloads().len();
    state_lock(&h.server.state).omit_hello_once = true;
    let err = sync.sync(false).expect_err("second listing must veto local deletion");
    assert!(format!("{err:#}").contains("remote object or name still present"), "{err:#}");
    assert!(!state_lock(&h.server.state).omit_hello_once);
    assert_eq!(local_files(&h.root), bytes);
    assert_eq!(owned_fixture_baseline_raw(&h, path), baseline);
    drop(sync);
    let mut reopened = open_fixed_owned_deletion_fixture(&h);
    sync_ok(&h, &mut reopened);
    assert_eq!(local_files(&h.root), bytes);
    assert_eq!(owned_fixture_baseline_raw(&h, path), baseline);
    assert_eq!(h.server.mutations(), mutations);
    assert_eq!(h.server.blob_downloads().len(), downloads);
}

/// (4) Local delete removes the remote file (delete_remote=true); remote delete
/// removes the local file (delete_local=true); both settle into a stable state.
#[test]
fn local_and_remote_deletes_are_propagated() {
    let h = Harness::new();
    let mut sync = h.open_upload();
    sync_ok(&h, &mut sync);

    h.write_local("Root/doomed.txt", b"delete me locally\n");
    if !cfg!(feature="owned-wps-loopback-fixture"){
        assert_custom_upload_denied(&h,&mut sync,"Root/doomed.txt",b"delete me locally\n");
        return;
    }
    sync_ok(&h, &mut sync);
    let doomed_id = h.server.child(200, "doomed.txt").expect("doomed.txt uploaded").id;
    let nested_id = h.server.child(202, "nested.txt").expect("nested fixture").id;
    assert_eq!(nested_id, 203);
    assert_eq!(h.server.mutations().len(), 1);

    fs::remove_file(h.root.join("Root/doomed.txt")).expect("delete local fixture file");
    sync_ok(&h, &mut sync);
    assert!(h.server.node(doomed_id).is_none(), "local delete must remove the remote file");
    assert!(h.server.child(200, "doomed.txt").is_none());
    assert_eq!(h.server.delete_requests().len(), 1);
    assert_eq!(h.server.delete_requests()[0]["fileids"], json!([doomed_id]));
    assert!(!h.root.join("Root/doomed.txt").exists());
    assert!(!baseline_rows(&h.state).contains_key("Root/doomed.txt"));
    let mutations = h.server.mutations();
    assert!(mutations.iter().any(|entry| entry == &format!("delete:{doomed_id}")), "mutation log: {mutations:?}");
    sync_ok(&h, &mut sync);
    assert_eq!(h.server.mutations(), mutations);

    // Remote fixture deletion: local file and baseline disappear; empty folder remains.
    h.server.fixture_delete(nested_id);
    sync_ok(&h, &mut sync);
    assert!(!h.root.join("Root/docs/nested.txt").exists(), "remote delete must remove the local file");
    assert!(h.root.join("Root/docs").is_dir(), "the still-existing remote folder stays materialized");
    let rows = baseline_rows(&h.state);
    assert!(!rows.contains_key("Root/docs/nested.txt"));
    assert!(rows.contains_key("Root/docs"));
    let expected = BTreeMap::from([("Root/hello.txt".to_string(), b"hello from remote\n".to_vec())]);
    assert_eq!(local_files(&h.root), expected);

    let mutations = h.server.mutations();
    let blobs = h.server.blob_downloads().len();
    sync_ok(&h, &mut sync);
    assert_eq!(h.server.mutations(), mutations);
    assert_eq!(h.server.blob_downloads().len(), blobs);
    assert_eq!(local_files(&h.root), expected);
}

/// (5) The selected folder is pinned by numeric id: a changed selection (or a
/// changed account id) is rejected for an existing state, while a fresh state
/// accepts and maps the other folder.
#[test]
fn folder_selection_is_pinned_and_binding_rejects_changes() {
    let h = Harness::new();
    {
        let mut sync = h.open();
        sync_ok(&h, &mut sync);
        assert!(h.root.join("Root").is_dir());
        assert_eq!(local_files(&h.root), initial_remote_files());
        assert!(!h.root.join("Other").exists());
    }

    for (label, config) in [("other folder", h.config_with_folders("100:210")), ("group root", h.config_with_folders("100:0"))] {
        let error = match h.try_open(&config) {
            Ok(_) => panic!("changed selection ({label}) must be rejected for an existing state"),
            Err(error) => format!("{error:#}"),
        };
        assert!(error.contains("different account or folder selection"), "unexpected {label} binding error: {error}");
    }

    // Changing the account id also invalidates the existing binding.
    h.server.set_userid(10002);
    let error = match h.try_open(&h.config) {
        Ok(_) => panic!("a different account id must be rejected for an existing state"),
        Err(error) => format!("{error:#}"),
    };
    assert!(error.contains("different account or folder selection"), "unexpected account binding error: {error}");
    h.server.set_userid(USER_ID);

    // Original selection still opens and stays converged.
    {
        let mut sync = h.open();
        sync_ok(&h, &mut sync);
        assert!(h.server.mutations().is_empty());
        assert_eq!(local_files(&h.root), initial_remote_files());
    }
    assert!(h.server.auth_rejections().is_empty(), "reopening via the persisted cookie must not produce stale auth: {:?}", h.server.auth_rejections());

    // A fresh state with another selection is valid and maps that folder to its own root.
    let other_root = h.temp.path().join("workspace-other");
    let other_state = h.temp.path().join("state-other");
    fs::create_dir_all(&other_root).expect("create second workspace");
    let other_config = h.config_with_folders("100:210");
    let mut other = WpsSync::open(&other_root, &other_state, &other_config).expect("fresh state accepts the other folder selection");
    sync_ok(&h, &mut other);
    assert_eq!(
        local_files(&other_root),
        BTreeMap::from([("Other/outside.txt".to_string(), b"outside the selected root\n".to_vec())])
    );
    assert!(other_root.join("Other").is_dir());
    assert!(!other_root.join("Root").exists());
    assert!(h.server.auth_rejections().is_empty());
}

/// The real host sync entry must never persist or send Drive requests with
/// a renewed session whose observed account differs from the original one.
#[test]
fn bound_sync_account_changed_on_initial_renewal_refuses_before_scope() {
    let h=Harness::new();
    h.server.change_userid_on_next_grant(USER_ID + 1);
    let err=match h.try_open(&h.config) {
        Ok(_) => panic!("changed account unexpectedly opened a workspace"),
        Err(e) => e,
    };
    assert!(format!("{err:#}").contains("renewed account identity differs"));
    assert_eq!(h.server.rot(),1);
    assert_eq!(h.server.cookies_for("/passport/secure/api/grant_token"),vec![INITIAL_COOKIE.to_string()]);
    assert!(h.server.cookies_for("/api/v3/islogin").iter().any(|v|v==&expected_cookie(1)),
        "the new cookie must be independently checked before it can be activated");
    assert!(!h.server.requests().iter().any(|r|is_drive_path(&r.path)));
    assert!(h.server.mutations().is_empty());
    assert!(!h.state.join("wps-session.json").exists());
    assert!(!h.state.join("wps-sync.db").exists());
    assert!(h.server.protocol_errors().is_empty());
}

/// Exercise renewal of an already-bound workspace after another same-account
/// client rotates the fixture session. The next grant returns a new identity;
/// preserve the prior cache, baseline, local files and refuse all subsequent work.
#[test]
fn bound_sync_account_changed_on_later_renewal_retains_workspace() {
    let h=Harness::new();
    let mut sync=h.open();
    sync_ok(&h,&mut sync);
    let prior=baseline_rows(&h.state);
    let files=local_files(&h.root);
    let replay=WpsClient::from_config(&h.config,Some(&h.state)).expect("same-account legacy client");
    replay.refresh_session().expect("rotate fixture session independently");
    drop(replay);
    let old_cache=fs::read(h.state.join("wps-session.json")).expect("prior matching cache");
    h.server.change_userid_on_next_grant(USER_ID + 1);
    assert!(sync.sync(false).is_err());
    assert_eq!(h.server.rot(),3);
    assert_eq!(fs::read(h.state.join("wps-session.json")).unwrap(),old_cache);
    assert_eq!(baseline_rows(&h.state),prior);
    assert_eq!(local_files(&h.root),files);
    assert!(h.server.mutations().is_empty());
    assert!(h.server.requests().iter().all(|r|!is_drive_path(&r.path) ||
        r.cookie.as_deref()!=Some(expected_cookie(3).as_str())));
    // A second pass is not a second renewal/transfer attempt.
    let requests=h.server.requests().len();
    assert!(sync.sync(false).is_err());
    assert_eq!(h.server.requests().len(),requests);
    assert_eq!(h.server.rot(),3);
    assert!(h.server.protocol_errors().is_empty());
}

/// (6) Cookie refresh is persisted, a stale in-memory session recovers via 401
/// + grant_token, later requests use the new cookie, and the SQLite baseline
/// does not store the cookie.
#[test]
fn cookie_rotation_is_persisted_and_stale_session_recovers() {
    let h = Harness::new();
    let mut sync = h.open();
    assert_eq!(h.server.rot(), 1);
    let session = read_session(&h.state);
    assert_eq!(session["cookie"], expected_cookie(1));
    let source_hash = blake3::hash(INITIAL_COOKIE.as_bytes()).to_hex().to_string();
    assert_eq!(session["source_hash"], source_hash);
    assert_ne!(session["source_hash"], INITIAL_COOKIE);
    assert_eq!(h.server.cookies_for("/passport/secure/api/grant_token"), vec![INITIAL_COOKIE.to_string()]);
    assert!(h.server.requests().iter().filter(|request| request.path == "/passport/secure/api/grant_token").all(|request| request.method == "POST"));

    sync_ok(&h, &mut sync);
    assert!(h.server.auth_rejections().is_empty(), "{:?}", h.server.auth_rejections());
    let drive_cookies: Vec<String> = h.server.requests().into_iter().filter(|request| is_drive_path(&request.path)).filter_map(|request| request.cookie).collect();
    assert!(!drive_cookies.is_empty());
    assert!(drive_cookies.iter().all(|cookie| cookie == &expected_cookie(1)), "all drive requests must carry the merged rotated cookie: {drive_cookies:?}");

    // Another client loads the persisted cookie and rotates the server's session.
    let replay = WpsClient::from_config(&h.config, Some(&h.state)).expect("load WPS client from persisted state");
    assert_eq!(replay.cookie_header(), expected_cookie(1));
    replay.refresh_session().expect("manual renewal from persisted cookie");
    assert_eq!(replay.cookie_header(), expected_cookie(2));
    assert_eq!(read_session(&h.state)["cookie"], expected_cookie(2));
    drop(replay);
    assert_eq!(h.server.rot(), 2);

    // The running sync still has rot1 in memory: its next request is rejected
    // with InvalidWpssid, it grants a new token with the old cookie and retries.
    sync_ok(&h, &mut sync);
    assert_eq!(h.server.rot(), 3);
    assert_eq!(h.server.auth_rejections().len(), 1, "exactly one stale-session rejection expected: {:?}", h.server.auth_rejections());
    assert_eq!(read_session(&h.state)["cookie"], expected_cookie(3));
    let last_drive = h.server.requests().into_iter().rev().find(|request| is_drive_path(&request.path)).expect("drive requests were made");
    assert_eq!(last_drive.cookie.as_deref(), Some(expected_cookie(3).as_str()), "requests after recovery use the refreshed cookie");
    assert_eq!(
        h.server.cookies_for("/passport/secure/api/grant_token"),
        vec![INITIAL_COOKIE.to_string(), expected_cookie(1), expected_cookie(1)],
        "grant_token is called with the original fixture cookie, then the persisted rot1 cookie, then rot1 again on recovery"
    );
    assert!(h.server.mutations().is_empty());

    // The following pass is accepted with rot3 and needs no further refresh.
    sync_ok(&h, &mut sync);
    assert_eq!(h.server.rot(), 3);
    assert_eq!(h.server.auth_rejections().len(), 1);
    assert_eq!(h.server.blob_downloads(), vec![203, 201]);

    // A fresh WpsSync loads rot3 from the session file and rotates again on open.
    drop(sync);
    let mut next = h.open();
    assert_eq!(h.server.rot(), 4);
    assert_eq!(read_session(&h.state)["cookie"], expected_cookie(4));
    assert_eq!(h.server.cookies_for("/passport/secure/api/grant_token").last(), Some(&expected_cookie(3)));
    sync_ok(&h, &mut next);
    assert_eq!(h.server.rot(), 4);
    assert_eq!(h.server.auth_rejections().len(), 1);
    let late_drive = h.server.requests().into_iter().filter(|request| is_drive_path(&request.path)).filter_map(|request| request.cookie).collect::<Vec<_>>();
    assert!(late_drive.iter().any(|cookie| cookie == &expected_cookie(4)), "new session requests use rot4");
    assert_eq!(local_files(&h.root), initial_remote_files());
    assert!(h.server.mutations().is_empty());
    drop(next);

    // Baseline storage is plain JSON with remote ids/hashes, never the cookie.
    let rows = baseline_rows(&h.state);
    assert!(!rows.is_empty());
    let serialized = serde_json::to_string(&rows).expect("serialize baseline rows");
    assert!(!serialized.contains("wps_sid"));
    assert!(!serialized.contains("kso_sid"));
    let mut db_bytes = fs::read(h.state.join("wps-sync.db")).expect("read WPS sync state DB");
    if let Ok(wal) = fs::read(h.state.join("wps-sync.db-wal")) {
        db_bytes.extend_from_slice(&wal);
    }
    let db_text = String::from_utf8_lossy(&db_bytes);
    assert!(!db_text.contains("wps_sid=test"), "the SQLite state files should not contain the session cookie");
    assert!(!db_text.contains("kso_sid=rot"));
    let session_text = fs::read_to_string(h.session_path()).expect("read WPS session file");
    assert!(session_text.contains("wps_sid=test"));
    assert!(session_text.contains("kso_sid=rot4"));
    assert!(session_text.contains(&format!("\"source_hash\":\"{source_hash}\"")));
}

/// (7) Remote renames/moves are applied by renaming local files in place;
/// local renames/moves use PUT rename and POST batch/move on the existing
/// remote id. Neither path re-uploads content or downloads it again.
#[test]
fn renames_and_moves_keep_remote_id_and_do_not_reupload() {
    let h = Harness::new();
    let mut sync = h.open_upload();
    sync_ok(&h, &mut sync);
    let blobs = h.server.blob_downloads().len();

    // Another WPS client renames hello.txt and moves+renames nested.txt to the root.
    let hello_fver = h.server.fixture_rename(201, "hello-renamed.txt");
    assert_eq!(hello_fver, 4);
    h.server.fixture_move(203, ROOT_ID);
    h.server.fixture_rename(203, "nested-moved.txt");
    sync_ok(&h, &mut sync);
    let after_remote_rename = BTreeMap::from([
        ("Root/hello-renamed.txt".to_string(), b"hello from remote\n".to_vec()),
        ("Root/nested-moved.txt".to_string(), b"nested remote content\n".to_vec()),
    ]);
    assert_eq!(local_files(&h.root), after_remote_rename, "old local paths must not survive or be re-downloaded");
    assert_eq!(h.server.blob_downloads().len(), blobs, "remote rename/move is applied by a local rename, not a download");
    assert!(h.server.mutations().is_empty(), "remote rename/move must not be echoed back as client writes");
    let rows = baseline_rows(&h.state);
    assert!(!rows.contains_key("Root/hello.txt"));
    assert!(!rows.contains_key("Root/docs/nested.txt"));
    assert_eq!(rows["Root/hello-renamed.txt"]["remote_id"], 201);
    assert_eq!(rows["Root/hello-renamed.txt"]["fver"], 4);
    assert_eq!(rows["Root/nested-moved.txt"]["remote_id"], 203);
    assert_eq!(rows["Root/nested-moved.txt"]["parent_id"], ROOT_ID);
    assert_eq!(h.server.node(201).expect("hello node").fver, 4);

    // Local rename: the same content hash is paired with the old baseline, so
    // the existing remote id is renamed in place (PUT rename), no upload.
    let commits_before = h.server.commits().len();
    #[cfg(not(feature="owned-wps-loopback-fixture"))]
    let raw_state=||{
        // Read only while the fixture's WpsSync remains open; no repair,
        // checkpoint, restart, or removal of the pending namespace witness.
        let db=rusqlite::Connection::open_with_flags(h.state.join("wps-sync.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY|rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX).unwrap();
        let mut q=db.prepare("SELECT path,data FROM wps_base ORDER BY path").unwrap();
        let raw=q.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))).unwrap()
            .collect::<rusqlite::Result<BTreeMap<String,String>>>().unwrap();
        let meta=|key:&str|db.query_row("SELECT value FROM wps_meta WHERE key=?1",[key],|r|r.get::<_,String>(0)).unwrap();
        (raw,meta("binding"),meta("transform_fingerprint"))
    };
    #[cfg(not(feature="owned-wps-loopback-fixture"))]
    let before=raw_state();
    fs::rename(h.root.join("Root/hello-renamed.txt"), h.root.join("Root/hello-local-renamed.txt")).expect("local rename");
    #[cfg(not(feature="owned-wps-loopback-fixture"))]
    {
        // A configurable ordinary mock origin does not authorize the new
        // one-attempt host namespace route. Preserve the earlier remote-only
        // positive assertions, then prove no remote write and retain intent.
        let error=sync.sync(false).expect_err("unqualified ordinary origin accepted namespace mutation");
        assert!(error.chain().any(|e|e.to_string()=="WPS ordinary control endpoint unavailable"),"{error:#}");
        assert_no_remote_write(&h);
        assert_eq!(h.server.commits().len(),commits_before);
        assert!(h.server.rename_requests().is_empty()&&h.server.move_requests().is_empty());
        assert!(!h.server.requests().iter().any(|r|
            (r.method=="PUT"&&r.path==format!("/api/v3/groups/{GROUP_ID}/files/201"))
            ||(r.method=="POST"&&r.path==format!("/api/v3/groups/{GROUP_ID}/files/batch/move"))));
        assert_eq!(h.server.blob_downloads().len(),blobs);
        assert_eq!(h.server.remote_tree(ROOT_ID,"Root"),after_remote_rename);
        let remote=h.server.node(201).expect("old remote identity");
        assert_eq!((remote.id,remote.group_id,remote.parent_id,remote.fver),(201,GROUP_ID,ROOT_ID,4));
        assert_eq!(remote.name,"hello-renamed.txt");
        let mut local_expected=after_remote_rename.clone();
        let content=local_expected.remove("Root/hello-renamed.txt").unwrap();
        local_expected.insert("Root/hello-local-renamed.txt".into(),content);
        assert_eq!(local_files(&h.root),local_expected);
        assert_eq!(raw_state(),before,"refused namespace operation changed old baseline or binding");
        let db=rusqlite::Connection::open_with_flags(h.state.join("wps-sync.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY|rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX).unwrap();
        let intent:String=db.query_row("SELECT value FROM wps_meta WHERE key='remote_namespace_intent_v1'",[],|r|r.get(0)).unwrap();
        let intent:Value=serde_json::from_str(&intent).unwrap();
        assert_eq!(intent,json!({
            "old":"Root/hello-renamed.txt","new":"Root/hello-local-renamed.txt",
            "baseline":serde_json::from_str::<Value>(&before.0["Root/hello-renamed.txt"]).unwrap(),
            "binding":before.1,"transform":before.2,"target_group":GROUP_ID,
            "target_parent":ROOT_ID,"target_name":"hello-local-renamed.txt"
        }));
        // No second sync, intent clearing, or recovery is attempted here.
    }
    #[cfg(feature="owned-wps-loopback-fixture")]
    {
    sync_ok(&h, &mut sync);
    let renamed = h.server.node(201).expect("id preserved after local rename");
    assert_eq!(renamed.name, "hello-local-renamed.txt");
    assert_eq!(renamed.parent_id, ROOT_ID);
    assert_eq!(renamed.fver, 5);
    assert_eq!(h.server.commits().len(), commits_before, "a local rename must not upload a new object");
    assert_eq!(h.server.blob_downloads().len(), blobs);
    let rename_calls = h.server.rename_requests();
    let rename_call = rename_calls.last().expect("PUT rename request");
    assert_eq!((rename_call.0, rename_call.1), (GROUP_ID, 201));
    assert_eq!(rename_call.2["fname"], "hello-local-renamed.txt");
    let rows = baseline_rows(&h.state);
    assert_eq!(rows["Root/hello-local-renamed.txt"]["remote_id"], 201);
    assert_eq!(rows["Root/hello-local-renamed.txt"]["fver"], 5);
    assert!(!rows.contains_key("Root/hello-renamed.txt"));

    // Local rename + move into docs: PUT rename then POST batch/move, same id.
    fs::rename(h.root.join("Root/hello-local-renamed.txt"), h.root.join("Root/docs/hello-moved.txt")).expect("local move");
    sync_ok(&h, &mut sync);
    let moved = h.server.node(201).expect("id preserved after local move");
    assert_eq!(moved.name, "hello-moved.txt");
    assert_eq!(moved.parent_id, 202);
    assert_eq!(moved.fver, 7, "rename bumps fver once and move bumps it once");
    let move_calls = h.server.move_requests();
    let move_call = move_calls.last().expect("POST batch/move request");
    assert_eq!(move_call["fileids"], json!([201]));
    assert_eq!(move_call["target_groupid"], GROUP_ID);
    assert_eq!(move_call["target_parentid"], 202);
    assert_eq!(h.server.commits().len(), commits_before);
    assert_eq!(h.server.blob_downloads().len(), blobs);
    assert!(h.server.children(ROOT_ID).iter().all(|node| node.id != 201));
    assert!(h.server.children(202).iter().any(|node| node.id == 201 && node.name == "hello-moved.txt"));
    let expected = BTreeMap::from([
        ("Root/docs/hello-moved.txt".to_string(), b"hello from remote\n".to_vec()),
        ("Root/nested-moved.txt".to_string(), b"nested remote content\n".to_vec()),
    ]);
    assert_eq!(local_files(&h.root), expected);
    let rows = baseline_rows(&h.state);
    assert_eq!(rows["Root/docs/hello-moved.txt"]["remote_id"], 201);
    assert_eq!(rows["Root/docs/hello-moved.txt"]["parent_id"], 202);
    assert_eq!(rows["Root/docs/hello-moved.txt"]["fver"], 7);

    // Converged; the local tree and the remote tree agree.
    let mutations = h.server.mutations();
    sync_ok(&h, &mut sync);
    assert_eq!(h.server.mutations(), mutations);
    assert_eq!(h.server.blob_downloads().len(), blobs);
    assert_eq!(local_files(&h.root), h.server.remote_tree(ROOT_ID, "Root"));
    }
}

/// (8) Transparent compress-then-encrypt pipeline end to end through WpsSync:
/// WPS only stores ciphertext, local files/baselines keep plaintext identity,
/// uploads, downloads, remote updates and local updates stay converged, and a
/// wrong crypt password fails closed without publishing a partial file.
#[test]
fn transparent_compress_then_encrypt_roundtrips_through_wps_sync() {
    use wps365_sdk::transform::{gzip_decompress, CompressMode, RcloneCrypt, TransformConfig, CRYPT_MAGIC};
    use wps365_sdk::Transform;

    let h = Harness::empty();
    let mut config = h.config.clone();
    config.options.insert("transform_encrypt".into(), "true".into());
    config.options.insert("transform_compress".into(), "gzip".into());
    config.options.insert("transform_crypt_password".into(), "pipeline-password".into());
    config.options.insert("transform_crypt_password2".into(), "pipeline-salt".into());

    let plain = b"transparent transform payload; ".repeat(4000);
    h.write_local("Root/secret.txt", &plain);
    #[cfg(feature="owned-wps-loopback-fixture")]
    let mut up = {
        state_lock(&h.server.state).current_kso=Some("fixture-fixed".into());
        WpsSync::open_owned_sync_fixture(&h.temp,&h.server.fixture_listener,OwnedSyncFixture::Transform(&config)).unwrap()
    };
    #[cfg(not(feature="owned-wps-loopback-fixture"))]
    let mut up = WpsSync::open(&h.root, &h.state, &config).expect("open transformed WPS sync");
    if !cfg!(feature="owned-wps-loopback-fixture"){
        assert_custom_upload_denied(&h,&mut up,"Root/secret.txt",&plain);
        return;
    }
    sync_ok(&h, &mut up);

    let node = h.server.child(ROOT_ID, "secret.txt").expect("uploaded transformed node");
    assert!(node.content.starts_with(CRYPT_MAGIC), "WPS must receive rclone crypt ciphertext, not plaintext");
    assert_ne!(node.content, plain);
    assert!(node.content.len() < plain.len() + 128, "compression must happen before encryption (ciphertext must not grow like uncompressed input)");
    // Peel the layers in the inverse pipeline order: decrypt, then gunzip.
    let crypt = RcloneCrypt::new("pipeline-password", Some("pipeline-salt")).unwrap();
    let mut inner = Vec::new();
    crypt.decrypt(&node.content[..], &mut inner).unwrap();
    assert_eq!(&inner[..2], &[0x1f, 0x8b], "after decrypting, the stored body must be gzip (compress first)");
    let mut recovered = Vec::new();
    gzip_decompress(&inner[..], &mut recovered).unwrap();
    assert_eq!(recovered, plain);

    // Baseline: local identity is plaintext, remote identity is the stored ciphertext.
    let rows = baseline_rows(&h.state);
    let base = &rows["Root/secret.txt"];
    assert_eq!(base["size"], plain.len());
    assert_eq!(base["hash"], *blake3::hash(&plain).to_hex().to_string());
    assert_eq!(base["remote_size"], node.content.len());
    assert_eq!(base["fsha"], sha1_hex(&node.content));
    assert_eq!(h.server.mutations().len(), 1, "exactly one commit");

    // A second pass must be a no-op (stored vs logical sizes are not confused).
    let mutations = h.server.mutations();
    let downloads = h.server.blob_downloads();
    sync_ok(&h, &mut up);
    assert_eq!(h.server.mutations(), mutations, "converged pass must not re-upload");
    assert_eq!(h.server.blob_downloads(), downloads, "converged pass must not re-download");

    // A fresh workspace downloads and transparently decrypts/decompresses.
    let temp2=tempfile::tempdir().unwrap();
    let root2=temp2.path().join("workspace");
    let state2=temp2.path().join("state");
    fs::create_dir_all(&root2).unwrap();
    fs::create_dir_all(&state2).unwrap();
    #[cfg(feature="owned-wps-loopback-fixture")]
    let mut down=WpsSync::open_owned_sync_fixture(&temp2,&h.server.fixture_listener,OwnedSyncFixture::Transform(&config)).unwrap();
    #[cfg(not(feature="owned-wps-loopback-fixture"))]
    let mut down=WpsSync::open(&root2,&state2,&config).unwrap();
    sync_ok(&h, &mut down);
    assert_eq!(local_files(&root2).get("Root/secret.txt").map(Vec::as_slice), Some(plain.as_slice()), "download must yield plaintext");
    let rows2 = baseline_rows(&state2);
    assert_eq!(rows2["Root/secret.txt"]["size"], plain.len());
    assert_eq!(rows2["Root/secret.txt"]["remote_size"], node.content.len());
    let downloads = h.server.blob_downloads();
    sync_ok(&h, &mut down);
    assert_eq!(h.server.blob_downloads(), downloads, "downloader's converged pass must not re-download");

    // Remote update written by "another client" as new ciphertext.
    let transform = Transform::new(TransformConfig {
        encrypt: true,
        compress: CompressMode::Gzip,
        crypt_password: "pipeline-password".into(),
        crypt_password2: Some("pipeline-salt".into()),
        gzip_level: 6,
    })
    .unwrap();
    let plain2 = b"remote changed payload; ".repeat(500);
    let stored2 = transform.encode_bytes(&plain2).unwrap();
    h.server.fixture_update(node.id, &stored2);
    sync_ok(&h, &mut down);
    assert_eq!(fs::read(root2.join("Root/secret.txt")).unwrap(), plain2, "remote ciphertext update must decode to new plaintext");
    assert_eq!(baseline_rows(&state2)["Root/secret.txt"]["remote_size"], stored2.len());
    // The uploader also converges to the new remote plaintext by downloading it.
    sync_ok(&h, &mut up);
    assert_eq!(h.read_local("Root/secret.txt"), plain2);
    let mutations = h.server.mutations();
    sync_ok(&h, &mut up);
    assert_eq!(h.server.mutations(), mutations, "remote-update convergence must not echo an upload");
    assert!(local_files(&h.root).iter().any(|(p,b)|p.starts_with(".cloudsync-retained/")&&b==&plain),"earlier acknowledged encrypted upload remains recoverable locally without echo upload");

    // Local edit: the upload path compresses then encrypts the replacement.
    let plain3 = b"local edit after remote change; ".repeat(700);
    fs::write(h.root.join("Root/secret.txt"), &plain3).unwrap();
    sync_ok(&h, &mut up);
    let updated = h.server.node(node.id).expect("updated node");
    assert!(updated.content.starts_with(CRYPT_MAGIC));
    assert_ne!(updated.content, plain3);
    let mut inner = Vec::new();
    crypt.decrypt(&updated.content[..], &mut inner).unwrap();
    assert_eq!(&inner[..2], &[0x1f, 0x8b]);
    let mut recovered = Vec::new();
    gzip_decompress(&inner[..], &mut recovered).unwrap();
    assert_eq!(recovered, plain3);
    assert_eq!(baseline_rows(&h.state)["Root/secret.txt"]["size"], plain3.len());
    assert_eq!(baseline_rows(&h.state)["Root/secret.txt"]["remote_size"], updated.content.len());
    let mutations = h.server.mutations();
    sync_ok(&h, &mut up);
    assert_eq!(h.server.mutations(), mutations, "the updated file must converge without another upload");

    // Wrong password: decoding fails closed and no file is published.
    let mut wrong = config.clone();
    wrong.options.insert("transform_crypt_password".into(), "wrong-password".into());
    let temp3=tempfile::tempdir().unwrap();
    let root3=temp3.path().join("workspace");
    let state3=temp3.path().join("state");
    fs::create_dir_all(&root3).unwrap();
    fs::create_dir_all(&state3).unwrap();
    #[cfg(feature="owned-wps-loopback-fixture")]
    let mut bad=WpsSync::open_owned_sync_fixture(&temp3,&h.server.fixture_listener,OwnedSyncFixture::Transform(&wrong)).unwrap();
    #[cfg(not(feature="owned-wps-loopback-fixture"))]
    let mut bad=WpsSync::open(&root3,&state3,&wrong).unwrap();
    let error = bad.sync(false).expect_err("wrong crypt password must fail");
    let message = format!("{error:#}");
    assert!(message.contains("authentication failed") || message.contains("bad magic"), "unexpected error: {message}");
    assert!(!root3.join("Root/secret.txt").exists(), "a failed decode must not publish plaintext or ciphertext");
    assert!(h.server.protocol_errors().is_empty(), "mock protocol errors: {:?}", h.server.protocol_errors());
}

// ---------------------------------------------------------------------------
// Lazy WPS folder inspection (setup wizard root + scoped child listing)
// ---------------------------------------------------------------------------

fn add_mock_folder(state: &Arc<Mutex<MockState>>, id: i64, parent_id: i64, name: &str) {
    let mut st = state_lock(state);
    st.nodes.insert(
        id,
        Node {
            id,
            group_id: GROUP_ID,
            parent_id,
            name: name.to_owned(),
            is_folder: true,
            content: Vec::new(),
            fver: 1,
            ctime: 1_700_000_000,
            mtime: 1_700_000_000,
        },
    );
}

/// `parentid` values of every `/files` listing call seen so far.
fn listed_parents(harness: &Harness) -> Vec<String> {
    state_lock(&harness.server.state)
        .requests
        .iter()
        .filter(|request| request.method == "GET" && request.path.ends_with("/files"))
        .map(|request| {
            request
                .query
                .iter()
                .find(|(key, _)| key == "parentid")
                .map(|(_, value)| value.clone())
                .expect("list call without parentid")
        })
        .collect()
}

fn folder_names(value: &Value) -> Vec<String> {
    value["folders"]
        .as_array()
        .expect("folders array")
        .iter()
        .map(|folder| folder["name"].as_str().unwrap_or_default().to_owned())
        .collect()
}

fn reset_requests(harness: &Harness) {
    state_lock(&harness.server.state).requests.clear();
}

/// Seed a deeper tree so lazy listing can be checked against eager traversal:
/// Mock Team / Root / docs / deep / deeper, plus Root's own direct folders.
fn seeded_lazy_tree() -> Harness {
    let harness = Harness::new();
    add_mock_folder(&harness.server.state, 204, 202, "deep");
    add_mock_folder(&harness.server.state, 205, 204, "deeper");
    add_mock_folder(&harness.server.state, 206, 200, "A/B:C*?");
    add_mock_folder(&harness.server.state, 207, 200, "Beta");
    add_mock_folder(&harness.server.state, 208, 200, "alpha");
    harness
}

#[test]
fn wps_inspect_preserves_high_folder_identity_in_decimal_companion() {
    let harness=seeded_lazy_tree();
    let folder_id=9_007_199_254_740_993i64;
    add_mock_folder(&harness.server.state,folder_id,200,"Synthetic high ID");
    reset_requests(&harness);
    let children=ops::inspect_children(&harness.config,GROUP_ID,200,"Mock Team/Root",1,2000).expect("ordinary scoped listing");
    assert_eq!(children["version"],1);
    for row in children["folders"].as_array().unwrap() {
        for key in ["group_id","file_id","parent_id"] {
            let decimal=format!("{key}_decimal");
            assert_eq!(row[decimal.as_str()].as_str().unwrap().parse::<i64>().unwrap(),row[key].as_i64().unwrap());
        }
    }
    let row=children["folders"].as_array().unwrap().iter().find(|f|f["name"]=="Synthetic high ID").unwrap();
    assert_eq!(row["file_id"].as_i64(),Some(folder_id));
    assert_eq!(row["file_id_decimal"].as_str(),Some("9007199254740993"));
    assert_eq!(row["parent_id_decimal"].as_str(),Some("200"));
    assert_eq!(row["group_id_decimal"].as_str().unwrap().parse::<i64>().unwrap(),GROUP_ID);
    assert_eq!(listed_parents(&harness),vec!["200"]);
    assert!(harness.server.protocol_errors().is_empty());
}

#[test]
fn wps_inspect_shallow_root_lists_only_spaces_and_first_level_folders() {
    let harness = seeded_lazy_tree();
    reset_requests(&harness);
    let root = ops::inspect(&harness.config, 1, 2000).expect("shallow root inspection");
    assert_eq!(root["version"], 1);
    assert_eq!(root["account"]["userid"], USER_ID);
    assert_eq!(root["spaces"].as_array().unwrap().len(), 1);
    assert_eq!(root["spaces"][0]["name"], "Mock Team");
    assert_eq!(root["truncated"], false);
    // Only the space and its direct children are returned; no depth>=2 rows.
    assert_eq!(folder_names(&root), vec!["Mock Team", "Other", "Root"]);
    for folder in root["folders"].as_array().unwrap() {
        assert!(folder["depth"].as_i64().unwrap() <= 1, "{folder}");
    }
    // Shallow root only lists the group root (parentid=0), never nested parents.
    assert_eq!(listed_parents(&harness), vec!["0"]);
    // The existing eager contract still walks the whole bounded tree.
    let full = ops::inspect(&harness.config, 8, 2000).expect("eager inspection");
    let names = folder_names(&full);
    for expected in ["Root", "docs", "deep", "deeper", "A/B:C*?"] {
        assert!(names.iter().any(|name| name == expected), "eager inspection omitted {expected}: {names:?}");
    }
    assert!(harness.server.protocol_errors().is_empty(), "mock protocol errors: {:?}", harness.server.protocol_errors());
}

#[test]
fn wps_inspect_children_lists_only_the_requested_parent() {
    let harness = seeded_lazy_tree();
    reset_requests(&harness);
    let children = ops::inspect_children(&harness.config, GROUP_ID, 200, "Mock Team/Root", 1, 2000).expect("scoped child listing");
    assert_eq!(children["version"], 1);
    assert_eq!(children["account"]["userid"], USER_ID);
    assert_eq!(children["account"]["companyid"], COMPANY_ID);
    assert_eq!(children["spaces"][0]["group_id"], GROUP_ID);
    assert_eq!(children["truncated"], false);
    // Sorted case-insensitively; label syntax is sanitized in paths only.
    assert_eq!(folder_names(&children), vec!["A/B:C*?", "alpha", "Beta", "docs"]);
    for folder in children["folders"].as_array().unwrap() {
        assert_eq!(folder["kind"], "folder");
        assert_eq!(folder["root_kind"], "team");
        assert_eq!(folder["group_id"], GROUP_ID);
        assert_eq!(folder["parent_id"], 200);
        assert_eq!(folder["depth"], 1);
        assert!(folder["path"].as_str().unwrap().starts_with("Mock Team/Root/"), "{folder}");
    }
    let label_row = children["folders"]
        .as_array()
        .unwrap()
        .iter()
        .find(|folder| folder["name"] == "A/B:C*?")
        .expect("sanitized-label child");
    assert_eq!(label_row["path"], "Mock Team/Root/A_B_C__");
    // Exactly one list_children call, against the requested parent only.
    assert_eq!(listed_parents(&harness), vec!["200"]);

    // A parent with no subfolders is a clean empty result, still one listing.
    reset_requests(&harness);
    let empty = ops::inspect_children(&harness.config, GROUP_ID, 210, "Mock Team/Other", 1, 2000).expect("leaf listing");
    assert_eq!(empty["folders"].as_array().unwrap().len(), 0);
    assert_eq!(empty["truncated"], false);
    assert_eq!(listed_parents(&harness), vec!["210"]);
    assert!(harness.server.protocol_errors().is_empty(), "mock protocol errors: {:?}", harness.server.protocol_errors());
}

#[test]
fn wps_inspect_children_honours_depth_node_caps_and_validation() {
    let harness = seeded_lazy_tree();
    reset_requests(&harness);
    let two_levels = ops::inspect_children(&harness.config, GROUP_ID, 200, "Mock Team/Root", 2, 2000).expect("two-level scoped listing");
    assert_eq!(folder_names(&two_levels), vec!["A/B:C*?", "alpha", "Beta", "docs", "deep"]);
    let deep = two_levels["folders"].as_array().unwrap().last().unwrap();
    assert_eq!(deep["parent_id"], 202);
    assert_eq!(deep["depth"], 2);
    assert_eq!(deep["path"], "Mock Team/Root/docs/deep");
    // Only parents 200 and 202 were listed; 204 (depth 3) was never touched.
    let parents = listed_parents(&harness);
    assert!(parents.contains(&"200".to_owned()) && parents.contains(&"202".to_owned()), "unexpected listings: {parents:?}");
    assert!(!parents.contains(&"204".to_owned()), "two-level listing descended into depth 3: {parents:?}");
    assert!(!parents.contains(&"0".to_owned()), "scoped listing walked the group root: {parents:?}");

    // Node cap: one folder per call, and the partial result is marked truncated.
    let capped = ops::inspect_children(&harness.config, GROUP_ID, 200, "Mock Team/Root", 2, 1).expect("node-capped listing");
    assert_eq!(folder_names(&capped), vec!["A/B:C*?"]);
    assert_eq!(capped["truncated"], true);

    // A cap reached exactly at a parent with children must also set truncated.
    let boundary = ops::inspect_children(&harness.config, GROUP_ID, 200, "Mock Team/Root", 2, 4).expect("boundary-capped listing");
    assert_eq!(folder_names(&boundary), vec!["A/B:C*?", "alpha", "Beta", "docs"]);
    assert_eq!(boundary["truncated"], true);

    // Validation fails closed with clear errors.
    assert!(ops::inspect_children(&harness.config, GROUP_ID, 200, "Mock Team/Root", 0, 10).is_err());
    assert!(ops::inspect_children(&harness.config, GROUP_ID, 200, "Mock Team/Root", 1, 0).is_err());
    assert!(ops::inspect_children(&harness.config, 0, 200, "Mock Team/Root", 1, 10).is_err());
    assert!(ops::inspect_children(&harness.config, 999, 200, "Mock Team/Root", 1, 10).is_err());

    // Empty parent path falls back to the sanitized space name for a space root.
    let root = ops::inspect_children(&harness.config, GROUP_ID, 0, "", 1, 2000).expect("space-root listing without path");
    let root_folder = root["folders"].as_array().unwrap().iter().find(|folder| folder["name"] == "Root").expect("Root row");
    assert_eq!(root_folder["path"], "Mock Team/Root");
}

#[test]
fn wps_inspect_cli_exposes_shallow_and_scoped_listing_flags() {
    let harness = seeded_lazy_tree();
    let config_path = harness.temp.path().join("wps-lazy-cli.json");
    fs::write(&config_path, serde_json::to_vec(&harness.config).unwrap()).unwrap();
    let run = |extra: &[&str]| {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_cloudsync"))
            .arg("wps-inspect")
            .arg("--storage")
            .arg(&config_path)
            .args(extra)
            .output()
            .expect("run cloudsync wps-inspect");
        assert!(output.status.success(), "wps-inspect failed: {}", String::from_utf8_lossy(&output.stderr));
        serde_json::from_slice::<Value>(&output.stdout).expect("wps-inspect JSON output")
    };

    // Initial wizard verify: shallow root.
    let shallow = run(&["--max-depth", "1", "--max-nodes", "2000"]);
    assert_eq!(folder_names(&shallow), vec!["Mock Team", "Other", "Root"]);
    // Expand a folder: only that parent's direct children are listed.
    reset_requests(&harness);
    let children = run(&["--parent-group", &GROUP_ID.to_string(), "--parent-id", "200", "--parent-path", "Mock Team/Root", "--max-depth", "1", "--max-nodes", "2000"]);
    assert_eq!(folder_names(&children), vec!["A/B:C*?", "alpha", "Beta", "docs"]);
    assert_eq!(listed_parents(&harness), vec!["200"]);
    assert_eq!(children["account"]["userid"], USER_ID);

    // Parent flags without a group are rejected rather than silently eager.
    let failed = std::process::Command::new(env!("CARGO_BIN_EXE_cloudsync"))
        .args(["wps-inspect", "--storage"])
        .arg(&config_path)
        .args(["--parent-id", "200"])
        .output()
        .expect("run invalid wps-inspect");
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("--parent-group"));
    assert!(harness.server.protocol_errors().is_empty(), "mock protocol errors: {:?}", harness.server.protocol_errors());
}

#[test]
fn wps_missing_checksum_verifies_bytes_and_restart_keeps_receipt(){
    let h=Harness::new();let mut sync=h.open_upload();sync_ok(&h,&mut sync);
    let path="Root/receipt-fixture.txt";let data=b"synthetic receipt content";
    let before=h.server.blob_downloads().len();
    state_lock(&h.server.state).omit_listing_sha=true;
    h.write_local(path,data);
    if !cfg!(feature="owned-wps-loopback-fixture"){
        assert_custom_upload_denied(&h,&mut sync,path,data);
        return;
    }
    sync_ok(&h,&mut sync);
    assert!(h.server.blob_downloads().len()>before,"listing without checksum needs full read-back");
    let receipt=baseline_rows(&h.state)[path]["upload_revision"].clone();
    let id=receipt["id"].as_str().expect("confirmed receipt");
    assert_eq!(fs::read(h.state.join("wps-upload-history-v1").join(format!("{id}.revision"))).unwrap(),data);
    let commits=h.server.commits().len();drop(sync);
    state_lock(&h.server.state).omit_listing_sha=false;
    let mut restarted=h.open_upload();sync_ok(&h,&mut restarted);
    assert_eq!(h.server.commits().len(),commits);assert_eq!(h.read_local(path),data);
}

#[test]
fn wps_unavailable_receipt_readback_preserves_pending_and_requires_reconciliation_without_echo(){
    let h=Harness::new();let mut sync=h.open_upload();sync_ok(&h,&mut sync);
    let path="Root/receipt-interrupted.txt";let data=b"synthetic pending receipt bytes";
    {
        // Omit the digest from the commit and metadata as well as the listing.
        // Otherwise a verified metadata response can confirm this revision.
        let mut st=state_lock(&h.server.state);
        st.empty_checksum_target=Some("receipt-interrupted.txt".into());
        st.receipt_interrupted_fault=true;
    }
    let before=h.server.commits().len();h.write_local(path,data);
    if !cfg!(feature="owned-wps-loopback-fixture"){
        assert_custom_upload_denied(&h,&mut sync,path,data);
        return;
    }
    let error=sync.sync(false).expect_err("confirmation failure must surface");
    assert!(format!("{error:#}").contains("WPS readback storage status unverified"),"{error:#}");
    let commits=h.server.commits();assert_eq!(commits.len(),before+1);let confirmed=&commits[before];assert_eq!(confirmed.name,"receipt-interrupted.txt");assert_eq!(confirmed.parent_id,ROOT_ID);let failed=state_lock(&h.server.state).receipt_failed_blobs.clone();assert!(!failed.is_empty(),"target verification fault must trigger");assert!(failed.iter().all(|id|*id==confirmed.id),"fault must match committed target");assert_eq!(h.server.remote_tree(ROOT_ID,"Root").get(path).map(Vec::as_slice),Some(data.as_slice()));assert_eq!(h.read_local(path),data);
    assert!(baseline_rows(&h.state).get(path).is_none(),"unconfirmed bytes cannot advance baseline");
    let archive=h.state.join("wps-upload-history-v1");
    let files:Vec<_>=fs::read_dir(&archive).unwrap().map(|e|fs::read(e.unwrap().path()).unwrap()).collect();
    assert_eq!(files.iter().filter(|v|v.as_slice()==data).count(),1,"pending archived original retained");
    let pending=||{
        let db=rusqlite::Connection::open_with_flags(h.state.join("wps-sync.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let mut query=db.prepare("SELECT id,group_id,parent_id,remote_name,expected_id,expected_ver,hash,size,confirmed_id,confirmed_ver FROM wps_upload_revision WHERE path=?1").unwrap();
        let rows=query.query_map([path],|r|{
            let row:(String,i64,i64,String,i64,i64,String,u64,Option<i64>,Option<i64>)=
                (r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?,r.get(9)?);
            Ok(row)
        }).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
        assert_eq!(rows.len(),1);
        rows.into_iter().next().unwrap()
    };
    let old=pending();
    assert_eq!((old.1,old.2,old.3.as_str(),old.4,old.5),(GROUP_ID,ROOT_ID,"receipt-interrupted.txt",0,0));
    assert_eq!(old.6,blake3::hash(data).to_hex().to_string());
    assert_eq!((old.7,old.8,old.9),(data.len() as u64,None,None));
    drop(sync);
    {
        let mut st=state_lock(&h.server.state);
        st.receipt_interrupted_fault=false;
        st.empty_checksum_target=None;
    }
    // A later matching checksum does not prove which request committed.
    // Ordinary startup must retain the original until explicit reconciliation.
    let mut restarted=h.open_upload();
    let error=restarted.sync(false).expect_err("uncertain commit must remain pending");
    assert!(format!("{error:#}").contains("reconciliation-required"),"{error:#}");
    assert_eq!(h.server.commits().len(),before+1,"do not repeat an uncertain committed upload");
    assert_eq!(h.read_local(path),data);
    assert_eq!(pending(),old);
    assert_eq!(fs::read(archive.join(format!("{}.revision",old.0))).unwrap(),data);
    assert!(!baseline_rows(&h.state).contains_key(path));
    assert_eq!(h.server.node(confirmed.id).unwrap().content,data);
    assert!(h.server.protocol_errors().is_empty());
}

/// Real fixed CLI subprocess + existing loopback WPS fixture; no desktop,
/// global registration, live cloud, or external account is involved.
#[test]
fn wps_transfer_direction_matches_real_file_actions() {
    use std::process::{Command, Stdio};
    let exe=std::env::var_os("CLOUDSYNC_CONCURRENCY_CLI")
        .map(PathBuf::from).unwrap_or_else(||PathBuf::from(env!("CARGO_BIN_EXE_cloudsync")));
    if let Some(expected)=std::env::var_os("CLOUDSYNC_CONCURRENCY_CLI_SHA256") {
        assert_eq!(sha256_hex(&fs::read(&exe).unwrap()),expected.to_string_lossy().to_ascii_lowercase());
    }
    let h=Harness::new();
    let up:Vec<u8>=(0..(2*1024*1024+31)).map(|i|((i*17+i/251)%256) as u8).collect();
    let down:Vec<u8>=(0..(2*1024*1024+17)).map(|i|((i*23+i/239)%256) as u8).collect();
    // The feature build runs all three passes in one test subprocess so
    // the client retains the actual listening socket throughout each pass.
    #[cfg(feature="owned-wps-loopback-fixture")]
    let owned=std::env::var_os("CLOUDSYNC_CONCURRENCY_CLI").is_none();
    #[cfg(not(feature="owned-wps-loopback-fixture"))]
    let owned=false;
    let (first,events,quiet)=if owned {
        #[cfg(feature="owned-wps-loopback-fixture")]
        if std::env::var_os("WPS_DIRECTION_CHILD").is_some(){
            state_lock(&h.server.state).current_kso=Some("fixture-fixed".into());
            let pass=||{
                println!("\nBEGIN_WPS_PASS");
                WpsSync::open_owned_sync_fixture(&h.temp,&h.server.fixture_listener,OwnedSyncFixture::Reported).unwrap().sync(true).unwrap();
                println!("END_WPS_PASS");
            };
            pass();
            h.server.fixture_update(201,&down);
            h.write_local("Root/direction-upload.bin",&up);
            pass();
            assert_eq!(h.server.child(ROOT_ID,"direction-upload.bin").unwrap().content,up);
            assert_eq!(h.read_local("Root/hello.txt"),down);
            assert!(h.server.auth_rejections().is_empty());
            pass();
            return;
        }
        let output=Command::new(std::env::current_exe().unwrap())
            .args(["--exact","wps_transfer_direction_matches_real_file_actions","--nocapture"])
            .env("WPS_DIRECTION_CHILD","1").output().unwrap();
        assert!(output.status.success(),"fixture child failed: {}",String::from_utf8_lossy(&output.stderr));
        let stdout=String::from_utf8(output.stdout).unwrap();
        let mut passes=stdout.split("BEGIN_WPS_PASS").skip(1).map(|section|
            section.split_once("END_WPS_PASS").unwrap().0.lines().filter_map(|line|line.strip_prefix("TRANSFER "))
                .map(|line|serde_json::from_str::<Value>(line).unwrap()).collect::<Vec<_>>());
        let result=(passes.next().unwrap(),passes.next().unwrap(),passes.next().unwrap());
        assert!(passes.next().is_none());
        result
    }else{
    let config=h.temp.path().join("direction-storage.json");
    let mut cfg=h.config.clone();
    for name in ["delete_remote","delete_local","cloud_files"] {cfg.options.insert(name.into(),"false".into());}
    fs::write(&config,serde_json::to_vec(&cfg).unwrap()).unwrap();
    let step=|expect_denied:bool| {
        let result=Command::new(&exe).arg("wps").arg("--root").arg(&h.root)
            .arg("--state").arg(&h.state).arg("--storage").arg(&config).arg("--once")
            .stdout(Stdio::piped()).stderr(Stdio::piped()).output().unwrap();
        if expect_denied{
            assert!(!result.status.success());
            let stderr=String::from_utf8_lossy(&result.stderr);
            assert!(stderr.contains("synchronization-failed"),"{stderr}");
            assert_no_remote_write(&h);
            assert_eq!(h.read_local("Root/direction-upload.bin"),up);
            return Vec::new();
        }
        assert!(result.status.success(),"fixture CLI did not complete: {}",String::from_utf8_lossy(&result.stderr));
        String::from_utf8(result.stdout).unwrap().lines().filter_map(|line|line.strip_prefix("TRANSFER "))
            .map(|line|serde_json::from_str::<Value>(line).expect("typed transfer event")).collect::<Vec<_>>()
    };
    let first=step(false);
    h.server.fixture_update(201,&down);
    h.write_local("Root/direction-upload.bin",&up);
    if !cfg!(feature="owned-wps-loopback-fixture"){
        assert!(first.iter().any(|e|e["direction"]=="download"));
        step(true);
        return;
    }
    let events=step(false);
    assert_eq!(h.server.child(ROOT_ID,"direction-upload.bin").unwrap().content,up);
    assert_eq!(h.read_local("Root/hello.txt"),down);
    assert!(h.server.auth_rejections().is_empty());
    (first,events,step(false))
    };
    assert!(first.iter().any(|e|e["direction"]=="download"));
    for (path,direction,bytes) in [("Root/direction-upload.bin","upload",up.len()),("Root/hello.txt","download",down.len())] {
        let own:Vec<_>=events.iter().filter(|e|e["path"].as_str().is_some_and(|s|s.replace('\\',"/")==path)).collect();
        assert!(!own.is_empty(),"missing real transfer event for {path}");
        assert_eq!(own[0]["phase"],"start"); assert_eq!(own[0]["completed_bytes"],0);
        assert_eq!(own.last().unwrap()["phase"],"complete");
        assert!(own.iter().all(|e| e["direction"]==direction),"direction drift for {path}");
        let mut previous=0; let mut positive=false;
        for e in own.iter().filter(|e|e["phase"]=="progress") {
            let done=e["completed_bytes"].as_u64().expect("real byte count");
            let total=e["total_bytes"].as_u64().expect("real total");
            assert!(done>=previous&&done<=total);positive|=done>0;previous=done;
        }
        assert!(positive,"missing positive observed bytes for {path}");
        assert_eq!(own.last().unwrap()["completed_bytes"].as_u64(),Some(bytes as u64));
        assert_eq!(own.last().unwrap()["total_bytes"].as_u64(),Some(bytes as u64));
    }
    assert!(quiet.is_empty(),"unchanged third pass must not invent transfer events");
}

// Explicit debug-feature-only, wholly synthetic test fixtures. They use
// the same owned retained loopback listener and fixed inert session as the
// selected upload/download roundtrip. No default test or CLI is altered.
#[cfg(feature="owned-wps-loopback-fixture")]
fn open_fixed_owned_deletion_fixture(h:&Harness)->WpsSync{
    state_lock(&h.server.state).current_kso=Some("fixture-fixed".into());
    WpsSync::open_owned_loopback_fixture(&h.temp,&h.server.fixture_listener).expect("open owned deletion fixture")
}
#[cfg(feature="owned-wps-loopback-fixture")]
fn open_owned_sdk_syncer(h:&Harness)->wps365_sdk::Syncer{
    state_lock(&h.server.state).current_kso=Some("fixture-fixed".into());
    let client=Arc::new(WpsClient::from_owned_loopback_fixture(&h.server.fixture_listener).expect("open owned SDK client"));
    wps365_sdk::Syncer::open(&h.root,&h.state,client,wps365_sdk::SyncScope::folder(GROUP_ID,ROOT_ID),wps365_sdk::SyncOptions::default())
        .expect("open SDK Syncer on owned loopback fixture")
}
#[cfg(feature="owned-wps-loopback-fixture")]
fn owned_sdk_baseline_raw(h:&Harness,path:&str)->String{
    let db=rusqlite::Connection::open_with_flags(h.state.join("wps-sdk-sync.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY|rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX).expect("open SDK baseline read-only");
    db.query_row("SELECT data FROM sync_base WHERE path=?1",[path],|row|row.get(0)).expect("SDK baseline row")
}
#[cfg(all(windows,feature="owned-wps-loopback-fixture"))]
#[test]
fn owned_loopback_empty_checksum_with_positive_commit_requires_same_id_readback(){
    let h=Harness::new();let mut sync=open_fixed_owned_deletion_fixture(&h);sync_ok(&h,&mut sync);
    let name="empty-sha-confirmation.bin";let path="Root/empty-sha-confirmation.bin";
    let data:Vec<u8>=(0..65_537).map(|i|((i*13+i/251)%256) as u8).collect();
    let commits=h.server.commits().len();let bodies=h.server.commit_bodies().len();
    let before_blobs=h.server.blob_downloads().len();let before_deletes=h.server.delete_requests().len();
    state_lock(&h.server.state).empty_checksum_target=Some(name.into());
    h.write_local(path,&data);
    sync_ok(&h,&mut sync);
    let after=h.server.commits();assert_eq!(after.len(),commits+1);assert_eq!(h.server.commit_bodies().len(),bodies+1);
    let original=&after[commits];assert_eq!(original.name,name);assert_eq!(original.parent_id,ROOT_ID);
    assert!(original.id>0&&original.fver>0&&!original.updated);
    assert_eq!(&h.server.blob_downloads()[before_blobs..],&[original.id]);
    let node=h.server.node(original.id).unwrap();assert_eq!(node.content,data);
    let baseline=baseline_rows(&h.state);let row=&baseline[path];
    assert_eq!(row["remote_id"],json!(original.id));assert_eq!(row["fver"],json!(original.fver));assert_eq!(row["fsha"],json!(""));
    let archive_id=row["upload_revision"]["id"].as_str().unwrap();
    assert!(archive_id.len()==32&&archive_id.bytes().all(|v|v.is_ascii_hexdigit()));
    assert_eq!(fs::read(h.state.join("wps-upload-history-v1").join(format!("{archive_id}.revision"))).unwrap(),data);
    let db=rusqlite::Connection::open_with_flags(h.state.join("wps-sync.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let evidence:(Option<i64>,Option<i64>,String,u64)=db.query_row("SELECT confirmed_id,confirmed_ver,hash,size FROM wps_upload_revision WHERE id=?1",[archive_id],
        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
    assert_eq!(evidence,(Some(original.id),Some(original.fver),blake3::hash(&data).to_hex().to_string(),data.len() as u64));
    drop(db);drop(sync);
    let mut restarted=open_fixed_owned_deletion_fixture(&h);sync_ok(&h,&mut restarted);
    assert_eq!(h.server.commits().len(),commits+1);assert_eq!(h.server.commit_bodies().len(),bodies+1);
    assert_eq!(h.server.delete_requests().len(),before_deletes);assert_eq!(h.read_local(path),data);
    assert!(h.server.protocol_errors().is_empty());
}
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_missing_commit_identity_readback_retains_pending_across_restart(){
    let h=Harness::new();
    let mut sync=open_fixed_owned_deletion_fixture(&h);
    sync_ok(&h,&mut sync);
    let name="missing-commit-identity.bin";
    let path="Root/missing-commit-identity.bin";
    let data:Vec<u8>=(0..131_073).map(|i|((i*31+i/251)%256) as u8).collect();
    let expect_hash=blake3::hash(&data).to_hex().to_string();
    let expect_sha=sha1_hex(&data);
    let previous_commits=h.server.commits().len();
    let previous_bodies=h.server.commit_bodies().len();
    let previous_deletes=h.server.delete_requests().len();
    state_lock(&h.server.state).omit_commit_identity_once=Some(name.into());
    h.write_local(path,&data);
    assert!(sync.sync(false).is_err(),"200 commit with no positive object identity must not advance baseline");
    let commits=h.server.commits();assert_eq!(commits.len(),previous_commits+1);
    assert_eq!(h.server.commit_bodies().len(),previous_bodies+1);
    let committed=&commits[previous_commits];
    assert_eq!(committed.name,name);assert_eq!(committed.parent_id,ROOT_ID);
    assert!(committed.id>0&&committed.fver>0&&!committed.updated);
    assert!(state_lock(&h.server.state).omit_commit_identity_once.is_none());
    let before=h.server.node(committed.id).unwrap();
    assert_eq!(before.content,data);
    assert!(!baseline_rows(&h.state).contains_key(path));
    let load_pending=||{
        let db=rusqlite::Connection::open_with_flags(h.state.join("wps-sync.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let count:i64=db.query_row("SELECT COUNT(*) FROM wps_upload_revision WHERE path=?1",[path],|r|r.get(0)).unwrap();
        assert_eq!(count,1);
        let row:(String,i64,i64,String,i64,i64,String,u64,Option<i64>,Option<i64>)=db.query_row(
            "SELECT id,group_id,parent_id,remote_name,expected_id,expected_ver,hash,size,confirmed_id,confirmed_ver FROM wps_upload_revision WHERE path=?1",[path],
            |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?,r.get(9)?))).unwrap();
        row
    };
    let pending=load_pending();
    assert_eq!((pending.1,pending.2,pending.3.as_str()),(GROUP_ID,ROOT_ID,name));
    assert_eq!((pending.4,pending.5,pending.8,pending.9),(0,0,None,None));
    assert_eq!(pending.6,expect_hash);assert_eq!(pending.7,data.len() as u64);
    assert!(pending.0.len()==32&&pending.0.bytes().all(|c|c.is_ascii_hexdigit()));
    let archive=h.state.join("wps-upload-history-v1").join(format!("{}.revision",pending.0));
    assert_eq!(fs::read(&archive).unwrap(),data);
    drop(sync);
    // Independently verify one actual GET from the owned server and exact
    // before/after known positive metadata. This is *content* proof, not the
    // missing original response identity; no receipt or baseline is adopted.
    let observer=WpsClient::from_owned_loopback_fixture(&h.server.fixture_listener).unwrap();
    let observed=observer.observe_commit_metadata_exact(GROUP_ID,committed.id).unwrap();
    assert_eq!((observed.file_id,observed.version,observed.group_id,observed.parent_id),(committed.id,committed.fver,GROUP_ID,Some(ROOT_ID)));
    assert_eq!(observed.name.as_deref(),Some(name));
    assert_eq!(observed.size,Some(data.len() as u64));
    assert_eq!(observed.sha1.as_deref(),Some(expect_sha.as_str()));
    assert_eq!(observed.kind.as_deref(),Some("file"));assert_eq!(observed.deleted,Some(false));
    let readback=tempfile::tempdir_in(h.temp.path()).unwrap();
    let prior_blobs=h.server.blob_downloads().len();
    let downloaded=observer.download_to(GROUP_ID,committed.id,readback.path()).unwrap();
    assert_eq!(downloaded.size,data.len() as u64);assert_eq!(downloaded.hash,expect_hash);
    assert_eq!(downloaded.sha1,expect_sha);assert_eq!(fs::read(downloaded.file.path()).unwrap(),data);
    assert_eq!(observer.observe_commit_metadata_exact(GROUP_ID,committed.id).unwrap(),observed);
    assert_eq!(&h.server.blob_downloads()[prior_blobs..],&[committed.id]);
    drop(downloaded);drop(observer);
    // New WpsSync instance on the same owned state: still HOLD, not another
    // create/update, a conflict move, implicit adoption or delete.
    let mut restarted=open_fixed_owned_deletion_fixture(&h);
    assert!(restarted.sync(false).is_err());
    assert_eq!(h.server.commits().len(),previous_commits+1);
    assert_eq!(h.server.commit_bodies().len(),previous_bodies+1);
    assert_eq!(h.server.delete_requests().len(),previous_deletes);
    assert_eq!(load_pending(),pending);
    assert!(!baseline_rows(&h.state).contains_key(path));
    assert_eq!(h.read_local(path),data);assert_eq!(fs::read(archive).unwrap(),data);
    let after=h.server.node(committed.id).unwrap();
    assert_eq!((after.id,after.fver,after.content),(before.id,before.fver,before.content));
    assert!(h.server.protocol_errors().is_empty());
}
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_leaf_delete_both_directions_preserves_other_fixture_objects(){
    let h=Harness::new();
    let mut sync=open_fixed_owned_deletion_fixture(&h);
    sync_ok(&h,&mut sync);
    h.write_local("Root/leaf-delete.bin",b"own small leaf fixture");
    sync_ok(&h,&mut sync);
    let leaf=h.server.child(200,"leaf-delete.bin").expect("owned small file uploaded");
    assert_eq!(leaf.content,b"own small leaf fixture");
    let leaf_id=leaf.id;
    let nested_id=h.server.child(202,"nested.txt").expect("owned nested fixture").id;
    // Moving this one own synthetic file outside selected workspace makes
    // it absent locally without discarding its original bytes.
    let preserved=h.temp.path().join("leaf-preserved.bin");
    fs::rename(h.root.join("Root/leaf-delete.bin"),&preserved).expect("preserve own leaf");
    let before=h.server.delete_requests().len();
    sync_ok(&h,&mut sync);
    assert!(h.server.node(leaf_id).is_none());
    let requests=h.server.delete_requests();
    assert_eq!(requests.len(),before+1);
    assert_eq!(requests[before]["fileids"],json!([leaf_id]));
    assert_eq!(fs::read(&preserved).unwrap(),b"own small leaf fixture");
    assert!(!baseline_rows(&h.state).contains_key("Root/leaf-delete.bin"));
    // Independent remote fixture deletion: only the known synthetic leaf,
    // with existing directory and other fixture objects retained.
    h.server.fixture_delete(nested_id);
    sync_ok(&h,&mut sync);
    assert!(!h.root.join("Root/docs/nested.txt").exists());
    assert!(h.root.join("Root/docs").is_dir());
    assert!(h.server.child(200,"docs").is_some());
    assert_eq!(fs::read(h.root.join("Root/hello.txt")).unwrap(),b"hello from remote\n");
    assert_eq!(h.server.delete_requests().len(),before+1);
    assert!(!baseline_rows(&h.state).contains_key("Root/docs/nested.txt"));
    assert!(baseline_rows(&h.state).contains_key("Root/docs"));
}
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_recursive_remote_directory_delete_holds_without_request(){
    let h=Harness::new();
    let mut sync=open_fixed_owned_deletion_fixture(&h);
    sync_ok(&h,&mut sync);
    let docs=h.server.child(200,"docs").expect("owned docs fixture");
    let nested=h.server.child(docs.id,"nested.txt").expect("owned nested fixture");
    let saved=h.temp.path().join("docs-preserved");
    // Move an owned synthetic directory as fixture setup; do NOT recursively
    // delete it. The host must refuse the planned remote directory delete.
    fs::rename(h.root.join("Root/docs"),&saved).expect("preserve own subtree");
    let deletes=h.server.delete_requests().len();
    let err=sync.sync(false).expect_err("recursive remote delete must HOLD");
    assert!(format!("{err:#}").contains("WPS recursive remote directory deletion is not qualified"));
    assert!(h.server.protocol_errors().is_empty());
    assert_eq!(h.server.delete_requests().len(),deletes);
    assert!(h.server.node(docs.id).is_some());
    assert_eq!(h.server.node(nested.id).unwrap().content,nested.content);
    assert_eq!(fs::read(saved.join("nested.txt")).unwrap(),nested.content);
    let rows=baseline_rows(&h.state);
    assert!(rows.contains_key("Root/docs")&&rows.contains_key("Root/docs/nested.txt"));
}
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_recursive_local_directory_delete_retains_hidden_and_visible_fixture(){
    let h=Harness::new();
    let mut sync=open_fixed_owned_deletion_fixture(&h);
    sync_ok(&h,&mut sync);
    let docs=h.server.child(200,"docs").expect("own docs fixture");
    let before=fs::read(h.root.join("Root/docs/nested.txt")).unwrap();
    h.write_local("Root/docs/.owned-hidden-sentinel",b"own hidden retained bytes");
    let deletes=h.server.delete_requests().len();
    h.server.fixture_delete(docs.id); // in-memory mock only
    let err=sync.sync(false).expect_err("recursive local deletion must HOLD");
    assert!(format!("{err:#}").contains("WPS recursive action intersects excluded, hidden or unmapped local entry"));
    assert!(h.server.protocol_errors().is_empty());
    assert_eq!(h.server.delete_requests().len(),deletes);
    assert!(h.root.join("Root/docs").is_dir());
    assert_eq!(fs::read(h.root.join("Root/docs/nested.txt")).unwrap(),before);
    assert_eq!(fs::read(h.root.join("Root/docs/.owned-hidden-sentinel")).unwrap(),b"own hidden retained bytes");
    assert_eq!(fs::read(h.root.join("Root/hello.txt")).unwrap(),b"hello from remote\n");
    let rows=baseline_rows(&h.state);
    assert!(rows.contains_key("Root/docs")&&rows.contains_key("Root/docs/nested.txt"));
}
#[cfg(feature="owned-wps-loopback-fixture")]
fn owned_fixture_baseline_raw(h:&Harness,path:&str)->String{
    let db=rusqlite::Connection::open_with_flags(h.state.join("wps-sync.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY|rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX).expect("own fixture read-only baseline");
    db.query_row("SELECT data FROM wps_base WHERE path=?1",[path],|r|r.get(0)).expect("own fixture exact baseline row")
}
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_sdk_single_delete_ack_and_strict_parent_readback_are_independent(){
    // No WpsSync host or DB migration. Each arm owns a fresh in-process
    // loopback fixture and uses only the fixed synthetic fixture session.
    for scenario in ["still-listed-wrong-parent","503","positive-absence"]{
        let h=Harness::new();
        {let mut st=state_lock(&h.server.state);st.current_kso=Some("fixture-fixed".into());
            st.defer_single_leaf_delete_ack=scenario!="positive-absence";
            st.sdk_delete_wrong_parent_after_ack=scenario=="still-listed-wrong-parent";
            st.sdk_delete_503_once=scenario=="503";
        }
        let client=WpsClient::from_owned_loopback_fixture(&h.server.fixture_listener).unwrap();
        let before=h.server.node(201).unwrap();let sibling=h.server.node(203).unwrap();
        let posts=h.server.delete_requests().len();
        let ack=client.delete_node_once_acknowledged(GROUP_ID,201);
        match scenario{
            "still-listed-wrong-parent"=>{
                assert!(ack.is_ok());
                assert!(client.single_delete_parent_observed_absent(GROUP_ID,ROOT_ID,201).is_err());
                assert!(!client.single_delete_parent_observed_absent(GROUP_ID,ROOT_ID,201).unwrap());
            }
            "503"=>{
                assert!(ack.is_err());
                assert!(!client.single_delete_parent_observed_absent(GROUP_ID,ROOT_ID,201).unwrap());
            }
            _=>{
                assert!(ack.is_ok());
                assert!(client.single_delete_parent_observed_absent(GROUP_ID,ROOT_ID,201).unwrap());
            }
        }
        let requests=h.server.delete_requests();
        assert_eq!(requests.len(),posts+1);
        assert_eq!(requests[posts]["fileids"],json!([201]));
        if scenario=="positive-absence"{assert!(h.server.node(201).is_none());}
        else{let after=h.server.node(201).unwrap();assert_eq!((after.id,after.fver,after.content),(before.id,before.fver,before.content));}
        let after_sibling=h.server.node(203).unwrap();
        assert_eq!((after_sibling.id,after_sibling.fver,after_sibling.content),(sibling.id,sibling.fver,sibling.content));
        assert!(h.server.protocol_errors().is_empty());
    }
}
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn sdk_syncer_commit_rollback_reopens_without_repeating_remote_delete(){
    let h=Harness::new();
    let mut sync=open_owned_sdk_syncer(&h);
    sync.sync_once().unwrap();
    let before=owned_sdk_baseline_raw(&h,"hello.txt");
    let db=rusqlite::Connection::open(h.state.join("wps-sdk-sync.db")).unwrap();
    db.execute_batch("CREATE TRIGGER fail_settlement BEFORE DELETE ON sync_base
        WHEN OLD.path='hello.txt' BEGIN SELECT RAISE(ABORT,'settlement fault'); END;").unwrap();
    fs::rename(h.root.join("hello.txt"),h.temp.path().join("saved-hello")).unwrap();
    let err=sync.sync_once().unwrap_err();
    assert!(format!("{err:#}").contains("settlement fault"),"{err:#}");
    assert!(h.server.child(ROOT_ID,"hello.txt").is_none());
    assert_eq!(h.server.delete_requests().len(),1);
    assert_eq!(owned_sdk_baseline_raw(&h,"hello.txt"),before);
    let pending=||db.query_row("SELECT count(*) FROM sync_meta WHERE key='remote_delete_v1'",[],|r|r.get::<_,i64>(0)).unwrap();
    assert_eq!(pending(),1);
    drop(sync);
    db.execute_batch("DROP TRIGGER fail_settlement").unwrap();
    let mut reopened=open_owned_sdk_syncer(&h);
    reopened.sync_once().unwrap();
    assert_eq!(pending(),0);
    assert_eq!(h.server.delete_requests().len(),1);
    assert_eq!(reopened.baseline_len().unwrap(),2);
    assert!(h.server.protocol_errors().is_empty());
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn sdk_syncer_refuses_replaced_directory_at_same_path(){
    let h=Harness::new();
    let mut sync=open_owned_sdk_syncer(&h);
    sync.sync_once().unwrap();
    let before=owned_sdk_baseline_raw(&h,"hello.txt");
    let original=h.root.join("hello.txt");
    let bytes=fs::read(&original).unwrap();
    let saved=h.temp.path().join("moved-workspace");
    #[cfg(windows)]
    assert!(fs::rename(&h.root,&saved).is_err(),"live sync must retain the root");
    #[cfg(unix)]
    {
        fs::rename(&h.root,&saved).unwrap();
        fs::create_dir(&h.root).unwrap();
        assert!(sync.sync_once().is_err());
        assert!(h.server.delete_requests().is_empty());
        fs::remove_dir(&h.root).unwrap();
        fs::rename(&saved,&h.root).unwrap();
    }
    drop(sync);
    fs::rename(&h.root,&saved).unwrap();
    let client=Arc::new(WpsClient::from_owned_loopback_fixture(&h.server.fixture_listener).unwrap());
    let missing=wps365_sdk::Syncer::open(&h.root,&h.state,client,wps365_sdk::SyncScope::folder(GROUP_ID,ROOT_ID),wps365_sdk::SyncOptions::default());
    assert!(missing.err().unwrap().to_string().contains("local root identity"));
    assert!(!h.root.exists(),"a missing root must not be recreated");
    fs::create_dir(&h.root).unwrap();
    let client=Arc::new(WpsClient::from_owned_loopback_fixture(&h.server.fixture_listener).unwrap());
    let result=wps365_sdk::Syncer::open(&h.root,&h.state,client,wps365_sdk::SyncScope::folder(GROUP_ID,ROOT_ID),wps365_sdk::SyncOptions::default());
    if let Ok(mut wrong)=result{
        let _=wrong.sync_once();
        panic!("replacement accepted, remote delete requests: {}",h.server.delete_requests().len());
    }
    assert!(result.err().unwrap().to_string().contains("local root identity"));
    assert_eq!(fs::read(saved.join("hello.txt")).unwrap(),bytes);
    assert!(h.server.delete_requests().is_empty());
    assert_eq!(owned_sdk_baseline_raw(&h,"hello.txt"),before);
    fs::remove_dir(&h.root).unwrap();
    fs::rename(&saved,&h.root).unwrap();
    assert!(!open_owned_sdk_syncer(&h).sync_once().unwrap().changed());
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn sdk_syncer_legacy_index_does_not_adopt_empty_replacement(){
    let h=Harness::new();
    let mut sync=open_owned_sdk_syncer(&h);
    sync.sync_once().unwrap();
    drop(sync);
    let db=rusqlite::Connection::open(h.state.join("wps-sdk-sync.db")).unwrap();
    assert_eq!(db.execute("DELETE FROM sync_meta WHERE key='local_root_id_v1'",[]).unwrap(),1);
    let saved=h.temp.path().join("old-root");
    fs::rename(&h.root,&saved).unwrap();
    fs::create_dir(&h.root).unwrap();
    let client=Arc::new(WpsClient::from_owned_loopback_fixture(&h.server.fixture_listener).unwrap());
    let result=wps365_sdk::Syncer::open(&h.root,&h.state,client,wps365_sdk::SyncScope::folder(GROUP_ID,ROOT_ID),wps365_sdk::SyncOptions::default());
    assert!(result.err().unwrap().to_string().contains("no tracked items"));
    let count=||db.query_row("SELECT count(*) FROM sync_meta WHERE key='local_root_id_v1'",[],|r|r.get::<_,i64>(0)).unwrap();
    assert_eq!(count(),0);
    fs::remove_dir(&h.root).unwrap();
    fs::rename(&saved,&h.root).unwrap();
    assert!(!open_owned_sdk_syncer(&h).sync_once().unwrap().changed());
    assert_eq!(count(),1);
    assert!(h.server.delete_requests().is_empty());
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn sdk_syncer_rejects_second_writer_and_different_local_root(){
    let h=Harness::new();
    let mut sync=open_owned_sdk_syncer(&h);
    sync.sync_once().unwrap();
    let open=|root:&std::path::Path|{
        let client=Arc::new(WpsClient::from_owned_loopback_fixture(&h.server.fixture_listener).unwrap());
        wps365_sdk::Syncer::open(root,&h.state,client,wps365_sdk::SyncScope::folder(GROUP_ID,ROOT_ID),wps365_sdk::SyncOptions::default())
    };
    assert!(open(&h.root).err().unwrap().to_string().contains("already in use"));
    drop(sync);
    let empty=h.temp.path().join("another-local-root");
    fs::create_dir(&empty).unwrap();
    assert!(open(&empty).err().unwrap().to_string().contains("different local root"));
    assert!(h.server.delete_requests().is_empty());
    assert!(!open(&h.root).unwrap().sync_once().unwrap().changed());
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn sdk_syncer_only_deletes_confirmed_leaves_and_empty_folders(){
    let h=Harness::new();
    let mut sync=open_owned_sdk_syncer(&h);
    sync.sync_once().unwrap();
    assert!(!sync.sync_once().unwrap().changed());
    let docs=h.server.child(ROOT_ID,"docs").unwrap();
    let hidden=h.server.fixture_add_file(docs.id,".keep",b"not part of the sync plan");
    let before=h.server.delete_requests().len();
    fs::rename(h.root.join("docs"),h.temp.path().join("saved-docs")).unwrap();
    let err=sync.sync_once().expect_err("filtered child prevents recursive deletion");
    assert!(format!("{err:#}").contains("nonempty directory"),"{err:#}");
    assert_eq!(h.server.delete_requests().len(),before+1);
    assert!(h.server.child(docs.id,"nested.txt").is_none());
    assert!(h.server.node(docs.id).is_some());
    assert_eq!(h.server.node(hidden).unwrap().content,b"not part of the sync plan");
    h.server.fixture_delete(hidden);
    assert_eq!(sync.sync_once().unwrap().deleted_remote,1);
    assert!(h.server.node(docs.id).is_none());
    assert_eq!(h.server.delete_requests().len(),before+2);
    assert!(!sync.sync_once().unwrap().changed());
    assert!(h.server.protocol_errors().is_empty());
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn sdk_syncer_ambiguous_delete_503_is_not_replayed_after_reopen_and_settles_on_absence(){
    let h=Harness::new();
    let mut sync=open_owned_sdk_syncer(&h);
    let initial=sync.sync_once().expect("SDK Syncer downloads the initial remote tree");
    assert_eq!(initial.downloaded,2,"hello.txt and docs/nested.txt are downloaded from the initial mock tree");
    let path="hello.txt";
    let leaf=h.server.child(ROOT_ID,path).expect("initial mock leaf");
    let baseline=owned_sdk_baseline_raw(&h,path);
    let original=fs::read(h.root.join(path)).expect("read SDK-downloaded target");
    let saved=h.temp.path().join("sdk-hello-preserved-503.bin");
    fs::rename(h.root.join(path),&saved).expect("preserve local file while simulating its deletion");
    {
        let mut st=state_lock(&h.server.state);
        st.defer_single_leaf_delete_ack=true;
        st.sdk_delete_503_once=true;
    }
    let old_deletes=h.server.delete_requests().len();
    let old_mutations=h.server.mutations();

    let first_err=sync.sync_once().expect_err("ambiguous SDK 503 must keep the delete unresolved");
    assert!(h.server.protocol_errors().is_empty(),"mock protocol remained valid: {first_err:#}");
    assert_eq!(h.server.delete_requests().len(),old_deletes+1);
    assert_eq!(h.server.delete_requests()[old_deletes]["fileids"],json!([leaf.id]));
    assert_eq!(h.server.node(leaf.id).unwrap().content,leaf.content);
    assert_eq!(owned_sdk_baseline_raw(&h,path),baseline);
    assert_eq!(h.server.mutations(),old_mutations);
    assert_eq!(fs::read(&saved).unwrap(),original);

    let next_err=sync.sync_once().expect_err("same still-listed object stays held after the ambiguous 503");
    assert_eq!(h.server.delete_requests().len(),old_deletes+1,"same-object reconciliation must not replay the delete");
    assert_eq!(h.server.node(leaf.id).unwrap().content,leaf.content);
    assert_eq!(owned_sdk_baseline_raw(&h,path),baseline);
    assert_eq!(h.server.mutations(),old_mutations);
    assert!(h.server.protocol_errors().is_empty(),"mock protocol remained valid: {next_err:#}");
    drop(sync);

    let mut reopened=open_owned_sdk_syncer(&h);
    let reopen_err=reopened.sync_once().expect_err("same still-listed object stays held after reopen");
    assert_eq!(h.server.delete_requests().len(),old_deletes+1,"reopen must not replay the ambiguous delete");
    assert_eq!(h.server.node(leaf.id).unwrap().content,leaf.content);
    assert_eq!(owned_sdk_baseline_raw(&h,path),baseline);
    assert_eq!(h.server.mutations(),old_mutations);
    assert_eq!(fs::read(&saved).unwrap(),original);
    assert!(h.server.protocol_errors().is_empty(),"mock protocol remained valid: {reopen_err:#}");

    // A later terminal listing with the exact original id absent settles the
    // durable intent observationally, without another delete request.
    h.server.fixture_delete(leaf.id);
    reopened.sync_once().expect("exact original absence settles the pending delete");
    assert!(h.server.node(leaf.id).is_none());
    assert_eq!(h.server.delete_requests().len(),old_deletes+1,"absence settlement must not submit another delete");
    assert!(rusqlite::Connection::open_with_flags(h.state.join("wps-sdk-sync.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap().query_row("SELECT COUNT(*) FROM sync_base WHERE path=?1",[path],|row|row.get::<_,i64>(0)).unwrap()==0);
    assert!(!h.root.join(path).exists());
    assert_eq!(fs::read(&saved).unwrap(),original);
    assert_eq!(h.server.mutations(),old_mutations);
    assert!(h.server.protocol_errors().is_empty());
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn sdk_syncer_ambiguous_delete_keeps_same_name_replacement_held(){
    let h=Harness::new();
    let mut sync=open_owned_sdk_syncer(&h);
    sync.sync_once().expect("SDK Syncer downloads the initial remote tree");
    let path="hello.txt";
    let leaf=h.server.child(ROOT_ID,path).expect("initial mock leaf");
    let baseline=owned_sdk_baseline_raw(&h,path);
    let original=fs::read(h.root.join(path)).expect("read SDK-downloaded target");
    let saved=h.temp.path().join("sdk-hello-preserved-replacement.bin");
    fs::rename(h.root.join(path),&saved).expect("preserve local file while simulating its deletion");
    {
        let mut st=state_lock(&h.server.state);
        st.defer_single_leaf_delete_ack=true;
        st.sdk_delete_503_once=true;
    }
    let old_deletes=h.server.delete_requests().len();
    let old_mutations=h.server.mutations();
    sync.sync_once().expect_err("ambiguous SDK 503 must keep the delete unresolved");
    assert_eq!(h.server.delete_requests().len(),old_deletes+1);
    assert_eq!(h.server.node(leaf.id).unwrap().content,leaf.content);
    drop(sync);

    let mut reopened=open_owned_sdk_syncer(&h);
    h.server.fixture_delete(leaf.id);
    let replacement_bytes=b"synthetic same-name SDK replacement";
    let replacement_id=h.server.fixture_add_file(ROOT_ID,path,replacement_bytes);
    assert_ne!(replacement_id,leaf.id);
    let replacement_err=reopened.sync_once().expect_err("same-name replacement must remain held behind the unresolved original intent");
    assert!(h.server.node(leaf.id).is_none());
    let replacement=h.server.node(replacement_id).expect("same-name replacement retained remotely");
    assert_eq!(replacement.content.as_slice(),replacement_bytes);
    assert_eq!(h.server.delete_requests().len(),old_deletes+1,"replacement reconciliation must not replay the old delete");
    assert_eq!(owned_sdk_baseline_raw(&h,path),baseline);
    assert_eq!(h.server.mutations(),old_mutations);
    assert!(!h.root.join(path).exists(),"replacement is not adopted while original delete intent is unresolved");
    assert_eq!(fs::read(&saved).unwrap(),original);
    assert!(h.server.protocol_errors().is_empty(),"mock protocol remained valid: {replacement_err:#}");
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_leaf_delete_ack_still_listed_retains_exact_baseline_once(){
    let h=Harness::new();
    let mut sync=open_fixed_owned_deletion_fixture(&h);
    sync_ok(&h,&mut sync);
    let leaf=h.server.child(200,"hello.txt").expect("owned hello leaf");
    // Record the freshly created directory file key before capturing stable peers.
    sync_ok(&h,&mut sync);
    let initial_rows=baseline_rows(&h.state);
    let prior=initial_rows.get("Root/hello.txt").expect("old fixture baseline").clone();
    let other_baselines:BTreeMap<_,_>=initial_rows.into_iter().filter(|(path,_)|path!="Root/hello.txt").collect();
    let original=fs::read(h.root.join("Root/hello.txt")).unwrap();
    let nested_before=h.server.child(202,"nested.txt").expect("other owned fixture leaf");
    let nested_local=h.read_local("Root/docs/nested.txt");
    let saved=h.temp.path().join("hello-preserved.bin");
    fs::rename(h.root.join("Root/hello.txt"),&saved).expect("preserve own local leaf");
    state_lock(&h.server.state).defer_single_leaf_delete_ack=true;
    let old_deletes=h.server.delete_requests().len();
    let old_requests=h.server.requests().len();
    let prior_raw=owned_fixture_baseline_raw(&h,"Root/hello.txt");
    let old_mutations=h.server.mutations();
    let err=sync.sync(false).expect_err("acknowledged-but-listed leaf must not settle");
    let text=format!("{err:#}");
    assert!(text.contains("was acknowledged but file")&&text.contains("is still listed under parent"));
    assert!(h.server.protocol_errors().is_empty());
    let requests=h.server.delete_requests();
    assert_eq!(requests.len(),old_deletes+1,"one mutation request during this pass, not repeated by confirmation polling");
    assert_eq!(requests[old_deletes]["fileids"],json!([leaf.id]));
    let recorded=h.server.requests();
    let pass=&recorded[old_requests..];
    let post=pass.iter().position(|r|r.method=="POST"&&r.path=="/api/v3/groups/100/files/batch/delete").expect("own fixture delete request");
    let polling=&pass[post+1..];
    assert_eq!(polling.len(),6,"one own terminal page for each bounded confirmation poll");
    assert!(polling.iter().all(|r|r.method=="GET"&&r.path=="/api/v5/groups/100/files"&&
        r.query.iter().any(|(k,v)|k=="parentid"&&v=="200")));
    assert_eq!(owned_fixture_baseline_raw(&h,"Root/hello.txt"),prior_raw);
    assert_eq!(h.server.mutations(),old_mutations);
    assert_eq!(h.server.node(leaf.id).unwrap().content,leaf.content);
    assert_eq!(fs::read(&saved).unwrap(),original);
    assert_eq!(baseline_rows(&h.state).get("Root/hello.txt"),Some(&prior));

    let _second_err=sync.sync(false).expect_err("still-listed acknowledged leaf must remain held on next sync");
    assert_eq!(h.server.delete_requests().len(),old_deletes+1,"next sync must not replay the acknowledged delete");
    assert_eq!(owned_fixture_baseline_raw(&h,"Root/hello.txt"),prior_raw);
    assert_eq!(baseline_rows(&h.state).get("Root/hello.txt"),Some(&prior));
    assert_eq!(h.server.mutations(),old_mutations);
    assert_eq!(h.server.node(leaf.id).unwrap().content,leaf.content);
    assert_eq!(fs::read(&saved).unwrap(),original);

    drop(sync);
    let mut restarted=open_fixed_owned_deletion_fixture(&h);
    let _restart_err=restarted.sync(false).expect_err("still-listed acknowledged leaf must remain held after reopen");
    assert_eq!(h.server.delete_requests().len(),old_deletes+1,"reopen must not replay the acknowledged delete");
    assert_eq!(owned_fixture_baseline_raw(&h,"Root/hello.txt"),prior_raw);
    assert_eq!(baseline_rows(&h.state).get("Root/hello.txt"),Some(&prior));
    assert_eq!(h.server.mutations(),old_mutations);
    assert_eq!(h.server.node(leaf.id).unwrap().content,leaf.content);
    assert_eq!(fs::read(&saved).unwrap(),original);

    // Once the exact synthetic target is absent, settle from read-only state:
    // remove its baseline without sending another delete or disturbing peers.
    h.server.fixture_delete(leaf.id);
    sync_ok(&h,&mut restarted);
    assert!(h.server.node(leaf.id).is_none());
    assert_eq!(h.server.delete_requests().len(),old_deletes+1,"absence settlement must not send another delete");
    assert_eq!(h.server.mutations(),old_mutations);
    assert_eq!(fs::read(&saved).unwrap(),original);
    assert!(!baseline_rows(&h.state).contains_key("Root/hello.txt"));
    assert_eq!(baseline_rows(&h.state),other_baselines);
    let nested_after=h.server.child(202,"nested.txt").expect("other fixture leaf preserved");
    assert_eq!((nested_after.id,nested_after.parent_id,nested_after.name.as_str(),nested_after.is_folder,nested_after.fver,nested_after.content.as_slice()),
        (nested_before.id,nested_before.parent_id,nested_before.name.as_str(),nested_before.is_folder,nested_before.fver,nested_before.content.as_slice()));
    assert_eq!(h.read_local("Root/docs/nested.txt"),nested_local);
    assert!(!h.root.join("Root/hello.txt").exists());
    assert!(h.server.protocol_errors().is_empty());
}
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_leaf_delete_503_is_not_replayed_after_reopen(){
    let h=Harness::new();
    let mut sync=open_fixed_owned_deletion_fixture(&h);
    sync_ok(&h,&mut sync);
    let leaf=h.server.child(200,"hello.txt").expect("owned hello leaf");
    let prior=baseline_rows(&h.state).get("Root/hello.txt").expect("old fixture baseline").clone();
    let prior_raw=owned_fixture_baseline_raw(&h,"Root/hello.txt");
    let original=fs::read(h.root.join("Root/hello.txt")).unwrap();
    let saved=h.temp.path().join("hello-preserved-503.bin");
    fs::rename(h.root.join("Root/hello.txt"),&saved).expect("preserve own local leaf");
    {
        let mut st=state_lock(&h.server.state);
        st.defer_single_leaf_delete_ack=true;
        st.sdk_delete_503_once=true;
    }
    let old_deletes=h.server.delete_requests().len();
    let old_mutations=h.server.mutations();

    let first_err=sync.sync(false).expect_err("one-shot SDK 503 must leave delete unsettled");
    assert!(h.server.protocol_errors().is_empty(),"mock protocol remained valid: {first_err:#}");
    assert_eq!(h.server.delete_requests().len(),old_deletes+1);
    assert_eq!(h.server.delete_requests()[old_deletes]["fileids"],json!([leaf.id]));
    assert_eq!(h.server.node(leaf.id).unwrap().content,leaf.content);
    assert_eq!(owned_fixture_baseline_raw(&h,"Root/hello.txt"),prior_raw);
    assert_eq!(baseline_rows(&h.state).get("Root/hello.txt"),Some(&prior));
    assert_eq!(h.server.mutations(),old_mutations);
    assert_eq!(fs::read(&saved).unwrap(),original);

    let next_err=sync.sync(false).expect_err("still-listed target after SDK 503 must remain held");
    assert_eq!(h.server.delete_requests().len(),old_deletes+1,"next sync must not replay after SDK 503");
    assert_eq!(h.server.node(leaf.id).unwrap().content,leaf.content);
    assert_eq!(owned_fixture_baseline_raw(&h,"Root/hello.txt"),prior_raw);
    assert_eq!(baseline_rows(&h.state).get("Root/hello.txt"),Some(&prior));
    assert_eq!(h.server.mutations(),old_mutations);
    assert_eq!(fs::read(&saved).unwrap(),original);
    assert!(h.server.protocol_errors().is_empty(),"mock protocol remained valid: {next_err:#}");

    drop(sync);
    let mut restarted=open_fixed_owned_deletion_fixture(&h);
    let restart_err=restarted.sync(false).expect_err("still-listed target after SDK 503 must remain held after reopen");
    assert_eq!(h.server.delete_requests().len(),old_deletes+1,"reopen must not replay after SDK 503");
    assert_eq!(h.server.node(leaf.id).unwrap().content,leaf.content);
    assert_eq!(owned_fixture_baseline_raw(&h,"Root/hello.txt"),prior_raw);
    assert_eq!(baseline_rows(&h.state).get("Root/hello.txt"),Some(&prior));
    assert_eq!(h.server.mutations(),old_mutations);
    assert_eq!(fs::read(&saved).unwrap(),original);
    assert!(h.server.protocol_errors().is_empty(),"mock protocol remained valid: {restart_err:#}");

    // A different same-name remote id cannot be mistaken for the deletion
    // target or adopted while the original delete outcome remains unresolved.
    h.server.fixture_delete(leaf.id);
    let replacement_bytes=b"own replacement with the same synthetic name";
    let replacement_id=h.server.fixture_add_file(ROOT_ID,"hello.txt",replacement_bytes);
    assert_ne!(replacement_id,leaf.id);
    let replacement_err=restarted.sync(false).expect_err("same-name replacement must remain held after an ambiguous delete");
    assert!(h.server.node(leaf.id).is_none());
    assert_eq!(h.server.node(replacement_id).unwrap().content.as_slice(),replacement_bytes);
    assert_eq!(h.server.delete_requests().len(),old_deletes+1,"same-name replacement check must not replay the old delete");
    assert_eq!(owned_fixture_baseline_raw(&h,"Root/hello.txt"),prior_raw);
    assert_eq!(baseline_rows(&h.state).get("Root/hello.txt"),Some(&prior));
    assert_eq!(h.server.mutations(),old_mutations);
    assert_eq!(fs::read(&saved).unwrap(),original);
    assert!(!h.root.join("Root/hello.txt").exists());
    assert!(h.server.protocol_errors().is_empty(),"mock protocol remained valid: {replacement_err:#}");
}
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_pending_delete_same_id_moved_alias_remains_held_after_reopen(){
    let h=Harness::new();
    let mut sync=open_fixed_owned_deletion_fixture(&h);
    sync_ok(&h,&mut sync);
    sync_ok(&h,&mut sync);
    let original_path="Root/hello.txt";
    let alias_path="Root/docs/hello.txt";
    let peer_path="Root/docs/nested.txt";
    let leaf=h.server.child(ROOT_ID,"hello.txt").expect("owned original leaf");
    let docs=h.server.child(ROOT_ID,"docs").expect("owned destination directory");
    assert!(docs.is_folder);
    assert!(h.server.child(docs.id,"hello.txt").is_none());
    let prior=owned_fixture_baseline_raw(&h,original_path);
    let peer_prior=owned_fixture_baseline_raw(&h,peer_path);
    let peer_bytes=h.read_local(peer_path);
    let original=h.read_local(original_path);
    let saved=h.temp.path().join("owned-moved-alias-original.bin");
    fs::rename(h.root.join(original_path),&saved).unwrap();
    let pending=||{
        let db=rusqlite::Connection::open_with_flags(h.state.join("wps-sync.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY|rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX).unwrap();
        let count:i64=db.query_row("SELECT COUNT(*) FROM main.wps_meta WHERE key='remote_delete_intent_v1'",[],|r|r.get(0)).unwrap();
        assert_eq!(count,1);
        db.query_row("SELECT value FROM main.wps_meta WHERE key='remote_delete_intent_v1'",[],|r|r.get::<_,String>(0)).unwrap()
    };
    {
        let mut st=state_lock(&h.server.state);
        st.defer_single_leaf_delete_ack=true;
        st.sdk_delete_503_once=true;
    }
    let old_deletes=h.server.delete_requests().len();
    let old_mutations=h.server.mutations();
    sync.sync(false).expect_err("uncertain mock deletion must leave pending intent");
    assert_eq!(h.server.delete_requests().len(),old_deletes+1);
    assert_eq!(h.server.delete_requests()[old_deletes]["fileids"],json!([leaf.id]));
    let raw=pending();
    assert_eq!(owned_fixture_baseline_raw(&h,original_path),prior);
    assert_eq!(h.server.mutations(),old_mutations);
    assert_eq!(h.server.node(leaf.id).unwrap().content,leaf.content);
    // This direct fixture edit simulates another device moving the *same*
    // ID, not an application mutation. No real provider/file is involved.
    h.server.fixture_move(leaf.id,docs.id);
    let moved=h.server.child(docs.id,"hello.txt").expect("owned moved alias");
    assert_eq!((moved.id,moved.group_id,moved.parent_id,moved.name.as_str(),moved.content.as_slice()),
        (leaf.id,leaf.group_id,docs.id,leaf.name.as_str(),leaf.content.as_slice()));
    assert!(moved.fver>leaf.fver);
    assert!(h.server.child(ROOT_ID,"hello.txt").is_none());
    for attempt in 0..2 {
        let err=sync.sync(false).expect_err("same-ID moved alias cannot settle absent old location");
        assert!(format!("{err:#}").contains("Unconfirmed WPS deletion requires reconciliation"),"{err:#}");
        assert_eq!(pending(),raw);
        assert_eq!(owned_fixture_baseline_raw(&h,original_path),prior);
        assert_eq!(owned_fixture_baseline_raw(&h,peer_path),peer_prior);
        assert!(!baseline_rows(&h.state).contains_key(alias_path));
        assert!(!h.root.join(original_path).exists()&&!h.root.join(alias_path).exists());
        assert_eq!(h.read_local(peer_path),peer_bytes);
        assert_eq!(fs::read(&saved).unwrap(),original);
        assert_eq!(h.server.delete_requests().len(),old_deletes+1);
        assert_eq!(h.server.mutations(),old_mutations);
        assert!(h.server.child(ROOT_ID,"hello.txt").is_none());
        let after=h.server.child(docs.id,"hello.txt").unwrap();
        assert_eq!((after.id,after.group_id,after.parent_id,after.name.as_str(),after.fver,after.mtime,after.content.as_slice()),
            (moved.id,moved.group_id,moved.parent_id,moved.name.as_str(),moved.fver,moved.mtime,moved.content.as_slice()));
        assert!(h.server.protocol_errors().is_empty());
        if attempt==0 {
            drop(sync);
            sync=open_fixed_owned_deletion_fixture(&h);
        }
    }
}

#[cfg(all(feature="owned-wps-loopback-fixture",windows))]
#[test]
fn owned_loopback_remote_leaf_delete_held_no_share_delete_preserves_baseline(){
    let h=Harness::new();
    let mut sync=open_fixed_owned_deletion_fixture(&h);
    sync_ok(&h,&mut sync);
    let leaf=h.server.child(200,"hello.txt").expect("owned hello leaf");
    let path=h.root.join("Root/hello.txt");
    use std::os::windows::fs::{MetadataExt,OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_FLAG_OPEN_REPARSE_POINT};
    let initial=fs::symlink_metadata(&path).unwrap();
    assert!(initial.is_file()&&!initial.file_type().is_symlink()&&initial.file_attributes()&0x400==0);
    let initial_key=cloudsync::cloud::file_id(&path).unwrap();
    let original=fs::read(&path).unwrap();
    let prior=baseline_rows(&h.state).get("Root/hello.txt").expect("old fixture baseline").clone();
    let prior_raw=owned_fixture_baseline_raw(&h,"Root/hello.txt");
    // A readonly attribute alone is not a Windows unlink-denial contract.
    // Keep this exact fixture file open without FILE_SHARE_DELETE so an
    // attempted legacy unlink must fail while normal reads are still allowed.
    let held=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path).unwrap();
    assert!(held.metadata().unwrap().is_file());
    h.server.fixture_delete(leaf.id); // in-memory mock only
    let before=h.server.delete_requests().len();
    let result=sync.sync(false);
    let current=fs::symlink_metadata(&path).expect("no-share-delete fixture retained");
    assert!(current.is_file()&&!current.file_type().is_symlink()&&current.file_attributes()&0x400==0);
    assert_eq!(cloudsync::cloud::file_id(&path).unwrap(),initial_key);
    let preserved=fs::read(&path).unwrap();
    let err=result.expect_err("ordinary held file local leaf removal must refuse");
    assert!(format!("{err:#}").contains("DeleteLocalFile"),"expected actual local deletion action error");
    assert!(err.chain().any(|e|e.downcast_ref::<std::io::Error>().is_some_and(|io|matches!(io.raw_os_error(),Some(32)|Some(5)))),
        "expected actual own held fixture sharing or access denial");
    assert_eq!(preserved,original);
    assert_eq!(owned_fixture_baseline_raw(&h,"Root/hello.txt"),prior_raw);
    assert_eq!(baseline_rows(&h.state).get("Root/hello.txt"),Some(&prior));
    assert_eq!(h.server.delete_requests().len(),before);
    assert!(h.server.protocol_errors().is_empty());
    drop(held);
}
#[cfg(all(windows,feature="owned-wps-loopback-fixture"))]
#[test]
fn owned_loopback_positive_commit_readback_failure_keeps_pending_across_restart(){
    let h=Harness::new();let mut sync=open_fixed_owned_deletion_fixture(&h);
    sync_ok(&h,&mut sync);
    let name="receipt-interrupted.txt";let path="Root/receipt-interrupted.txt";
    let data:Vec<u8>=(0..65_539).map(|i|((i*17+i/251)%256) as u8).collect();
    let hash=blake3::hash(&data).to_hex().to_string();let digest=sha1_hex(&data);
    let prior_commits=h.server.commits().len();let prior_bodies=h.server.commit_bodies().len();
    let prior_deletes=h.server.delete_requests().len();let prior_blobs=h.server.blob_downloads().len();
    {
        let mut st=state_lock(&h.server.state);
        st.empty_checksum_target=Some(name.into());
        st.receipt_interrupted_fault=true;
    }
    h.write_local(path,&data);
    let error=sync.sync(false).expect_err("positive commit without verified readback must HOLD");
    assert!(format!("{error:#}").contains("WPS readback storage status unverified"));
    let commits=h.server.commits();assert_eq!(commits.len(),prior_commits+1);
    let actual=&commits[prior_commits];
    assert_eq!((actual.name.as_str(),actual.parent_id),(name,ROOT_ID));
    assert!(actual.id>0&&actual.fver>0&&!actual.updated);
    assert_eq!(h.server.commit_bodies().len(),prior_bodies+1);
    assert_eq!(state_lock(&h.server.state).receipt_failed_blobs.as_slice(),&[actual.id]);
    assert_eq!(h.server.blob_downloads().len(),prior_blobs);
    let node=h.server.node(actual.id).unwrap();assert_eq!(node.content,data);
    assert!(!baseline_rows(&h.state).contains_key(path));
    let pending=||{
        let db=rusqlite::Connection::open_with_flags(h.state.join("wps-sync.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let count:i64=db.query_row("SELECT COUNT(*) FROM wps_upload_revision WHERE path=?1",[path],|r|r.get(0)).unwrap();
        assert_eq!(count,1);
        let raw:(String,i64,i64,String,i64,i64,String,u64,Option<i64>,Option<i64>)=db.query_row(
            "SELECT id,group_id,parent_id,remote_name,expected_id,expected_ver,hash,size,confirmed_id,confirmed_ver FROM wps_upload_revision WHERE path=?1",[path],
            |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?,r.get(9)?))).unwrap();
        raw
    };
    let old=pending();
    assert_eq!((old.1,old.2,old.3.as_str(),old.4,old.5),(GROUP_ID,ROOT_ID,name,0,0));
    assert_eq!((old.8,old.9),(None,None));
    assert_eq!(old.6,hash);assert_eq!(old.7,data.len() as u64);
    assert!(old.0.len()==32&&old.0.bytes().all(|v|v.is_ascii_hexdigit()));
    let archive=h.state.join("wps-upload-history-v1").join(format!("{}.revision",old.0));
    assert_eq!(fs::read(&archive).unwrap(),data);
    drop(sync);
    // The old candidate becomes readable again, but this is only current
    // same-ID content evidence; it does not settle the lost verification.
    state_lock(&h.server.state).receipt_interrupted_fault=false;
    let observer=WpsClient::from_owned_loopback_fixture(&h.server.fixture_listener).unwrap();
    let m=observer.observe_commit_metadata_exact(GROUP_ID,actual.id).unwrap();
    assert_eq!((m.file_id,m.version,m.group_id,m.parent_id),(actual.id,actual.fver,GROUP_ID,Some(ROOT_ID)));
    assert_eq!(m.name.as_deref(),Some(name));assert_eq!(m.size,Some(data.len() as u64));
    assert_eq!(m.sha1.as_deref(),Some(""));assert_eq!(m.kind.as_deref(),Some("file"));assert_eq!(m.deleted,Some(false));
    let readback=tempfile::tempdir_in(h.temp.path()).unwrap();
    let downloaded=observer.download_to(GROUP_ID,actual.id,readback.path()).unwrap();
    assert_eq!(downloaded.size,data.len() as u64);assert_eq!(downloaded.hash,hash);
    assert_eq!(downloaded.sha1,digest);assert_eq!(fs::read(downloaded.file.path()).unwrap(),data);
    assert_eq!(&h.server.blob_downloads()[prior_blobs..],&[actual.id]);
    assert_eq!(observer.observe_commit_metadata_exact(GROUP_ID,actual.id).unwrap(),m);
    drop(downloaded);drop(observer);
    let mut restarted=open_fixed_owned_deletion_fixture(&h);
    assert!(restarted.sync(false).is_err(),"unsettled committed upload must not auto-adopt or replay");
    assert_eq!(h.server.commits().len(),prior_commits+1);
    assert_eq!(h.server.commit_bodies().len(),prior_bodies+1);
    assert_eq!(h.server.delete_requests().len(),prior_deletes);
    assert_eq!(pending(),old);
    assert!(!baseline_rows(&h.state).contains_key(path));
    assert_eq!(h.read_local(path),data);assert_eq!(fs::read(archive).unwrap(),data);
    let final_node=h.server.node(actual.id).unwrap();
    assert_eq!((final_node.id,final_node.fver,final_node.content),(node.id,node.fver,node.content));
    assert!(h.server.protocol_errors().is_empty());
}
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_pending_file_allows_unrelated_download_and_conflict_but_holds_original(){
    let h=Harness::new();let mut sync=open_fixed_owned_deletion_fixture(&h);
    sync_ok(&h,&mut sync);
    let name="a-pending-download-fence.bin";let path="Root/a-pending-download-fence.bin";
    let data=b"own original committed without returned identity";
    let commits_before=h.server.commits().len();let bodies_before=h.server.commit_bodies().len();
    let deletes_before=h.server.delete_requests().len();
    state_lock(&h.server.state).omit_commit_identity_once=Some(name.into());
    h.write_local(path,data);
    assert!(sync.sync(false).is_err());
    let commits=h.server.commits();assert_eq!(commits.len(),commits_before+1);
    let original=&commits[commits_before];
    assert_eq!((original.name.as_str(),original.parent_id),(name,ROOT_ID));
    assert!(original.id>0&&original.fver>0&&!original.updated);
    let original_node=h.server.node(original.id).unwrap();assert_eq!(original_node.content,data);
    let pending=||{
        let db=rusqlite::Connection::open_with_flags(h.state.join("wps-sync.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let count:i64=db.query_row("SELECT COUNT(*) FROM wps_upload_revision WHERE path=?1",[path],|r|r.get(0)).unwrap();
        assert_eq!(count,1);
        let row:(String,i64,i64,String,i64,i64,String,u64,Option<i64>,Option<i64>)=db.query_row(
            "SELECT id,group_id,parent_id,remote_name,expected_id,expected_ver,hash,size,confirmed_id,confirmed_ver FROM wps_upload_revision WHERE path=?1",[path],
            |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?,r.get(9)?))).unwrap();
        row
    };
    let old=pending();
    assert_eq!((old.1,old.2,old.3.as_str(),old.4,old.5),(GROUP_ID,ROOT_ID,name,0,0));
    assert_eq!((old.8,old.9),(None,None));
    assert_eq!(old.6,blake3::hash(data).to_hex().to_string());assert_eq!(old.7,data.len() as u64);
    assert!(old.0.len()==32&&old.0.bytes().all(|c|c.is_ascii_hexdigit()));
    let archive=h.state.join("wps-upload-history-v1").join(format!("{}.revision",old.0));
    assert_eq!(fs::read(&archive).unwrap(),data);
    assert!(!baseline_rows(&h.state).contains_key(path));
    drop(sync);
    let download_path="Root/docs/nested.txt";let download=b"own independent newer remote download";
    let conflict_path="Root/hello.txt";let local_edit=b"own independent local conflict bytes";
    let remote_edit=b"own independent canonical remote conflict bytes";
    let download_rev=h.server.fixture_update(203,download);
    h.write_local(conflict_path,local_edit);
    let conflict_rev=h.server.fixture_update(201,remote_edit);
    let prior_blobs=h.server.blob_downloads().len();let mutations=h.server.mutations();
    let mut restarted=open_fixed_owned_deletion_fixture(&h);
    let error=restarted.sync(false).expect_err("original pending must keep overall pass incomplete");
    assert!(format!("{error:#}").contains("Unconfirmed WPS upload requires reconciliation"));
    assert_eq!(h.read_local(download_path),download);
    assert_eq!(h.read_local(conflict_path),remote_edit);
    let tree=local_files(&h.root);
    let copies:Vec<_>=tree.keys().filter(|p|p.starts_with("Root/hello (conflict copy ")&&p.ends_with(".txt")).collect();
    assert_eq!(copies.len(),1);assert_eq!(tree[copies[0]],local_edit);
    let rows=baseline_rows(&h.state);
    assert!(!rows.contains_key(path));assert!(!rows.contains_key(copies[0]));
    assert_eq!(rows[download_path]["remote_id"],json!(203));
    assert_eq!(rows[download_path]["fver"],json!(download_rev));
    assert_eq!(rows[download_path]["hash"],json!(cloudsync::model::digest(download)));
    assert_eq!(rows[conflict_path]["remote_id"],json!(201));
    assert_eq!(rows[conflict_path]["fver"],json!(conflict_rev));
    assert_eq!(rows[conflict_path]["hash"],json!(cloudsync::model::digest(remote_edit)));
    let blobs=h.server.blob_downloads();
    let reads=&blobs[prior_blobs..];
    assert_eq!(reads.len(),2);assert!(reads.contains(&203)&&reads.contains(&201));
    assert!(!reads.contains(&original.id));
    assert_eq!(h.server.mutations(),mutations);
    assert_eq!(h.server.commits().len(),commits_before+1);
    assert_eq!(h.server.commit_bodies().len(),bodies_before+1);
    assert_eq!(h.server.delete_requests().len(),deletes_before);
    assert_eq!(pending(),old);assert_eq!(h.read_local(path),data);assert_eq!(fs::read(archive).unwrap(),data);
    let original_after=h.server.node(original.id).unwrap();
    assert_eq!((original_after.id,original_after.fver,original_after.content),(original_node.id,original_node.fver,original_node.content));
    assert!(h.server.protocol_errors().is_empty());
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_pending_file_conflict_allows_unrelated_sibling_upload_but_holds_original(){
    let h=Harness::new();let mut sync=open_fixed_owned_deletion_fixture(&h);
    sync_ok(&h,&mut sync);
    let name="a-pending-sibling-fence.bin";let path="Root/a-pending-sibling-fence.bin";
    let data=b"own original committed without returned identity";
    let sibling_name="z-unrelated-sibling.bin";let sibling_path="Root/z-unrelated-sibling.bin";
    let sibling=b"own separately verified sibling bytes";
    let commits_before=h.server.commits().len();let bodies_before=h.server.commit_bodies().len();
    let deletes_before=h.server.delete_requests().len();
    state_lock(&h.server.state).omit_commit_identity_once=Some(name.into());
    h.write_local(path,data);
    assert!(sync.sync(false).is_err());
    let commits=h.server.commits();assert_eq!(commits.len(),commits_before+1);
    let original=&commits[commits_before];
    assert_eq!((original.name.as_str(),original.parent_id),(name,ROOT_ID));
    assert!(original.id>0&&original.fver>0&&!original.updated);
    let original_node=h.server.node(original.id).unwrap();assert_eq!(original_node.content,data);
    let pending=||{
        let db=rusqlite::Connection::open_with_flags(h.state.join("wps-sync.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let count:i64=db.query_row("SELECT COUNT(*) FROM wps_upload_revision WHERE path=?1",[path],|r|r.get(0)).unwrap();
        assert_eq!(count,1);
        let row:(String,i64,i64,String,i64,i64,String,u64,Option<i64>,Option<i64>)=db.query_row(
            "SELECT id,group_id,parent_id,remote_name,expected_id,expected_ver,hash,size,confirmed_id,confirmed_ver FROM wps_upload_revision WHERE path=?1",[path],
            |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?,r.get(9)?))).unwrap();
        row
    };
    let old=pending();
    assert_eq!((old.1,old.2,old.3.as_str(),old.4,old.5),(GROUP_ID,ROOT_ID,name,0,0));
    assert_eq!((old.8,old.9),(None,None));
    assert_eq!(old.6,blake3::hash(data).to_hex().to_string());assert_eq!(old.7,data.len() as u64);
    assert!(old.0.len()==32&&old.0.bytes().all(|c|c.is_ascii_hexdigit()));
    let archive=h.state.join("wps-upload-history-v1").join(format!("{}.revision",old.0));
    assert_eq!(fs::read(&archive).unwrap(),data);
    assert!(!baseline_rows(&h.state).contains_key(path));
    drop(sync);
    h.write_local(sibling_path,sibling);
    let prior_blobs=h.server.blob_downloads().len();
    let mut restarted=open_fixed_owned_deletion_fixture(&h);
    let err=restarted.sync(false).expect_err("overall pass remains incomplete for original pending file");
    assert!(format!("{err:#}").contains("Unconfirmed WPS upload requires reconciliation"));
    let now=h.server.commits();assert_eq!(now.len(),commits_before+2);
    let sibling_receipt=&now[commits_before+1];
    assert_eq!((sibling_receipt.name.as_str(),sibling_receipt.parent_id),(sibling_name,ROOT_ID));
    assert!(sibling_receipt.id>0&&sibling_receipt.id!=original.id&&sibling_receipt.fver>0&&!sibling_receipt.updated);
    assert_eq!(h.server.node(sibling_receipt.id).unwrap().content,sibling);
    let rows=baseline_rows(&h.state);
    assert!(!rows.contains_key(path));assert_eq!(rows[sibling_path]["remote_id"],json!(sibling_receipt.id));
    assert_eq!(h.server.commit_bodies().len(),bodies_before+2);
    assert_eq!(h.server.delete_requests().len(),deletes_before);
    assert!(!h.server.blob_downloads()[prior_blobs..].contains(&original.id));
    assert_eq!(pending(),old);assert_eq!(h.read_local(path),data);assert_eq!(fs::read(archive).unwrap(),data);
    let original_after=h.server.node(original.id).unwrap();
    assert_eq!((original_after.id,original_after.fver,original_after.content),(original_node.id,original_node.fver,original_node.content));
    assert!(h.server.protocol_errors().is_empty());
}
#[cfg(feature="owned-wps-loopback-fixture")]
#[path="fixtures/wps_fresh_scope_contract.rs"]
mod fresh_scope_contract;
#[cfg(feature="owned-wps-loopback-fixture")]
#[path="fixtures/wps_process_restart.rs"]
mod process_restart;
#[cfg(feature="owned-wps-loopback-fixture")]
#[path="fixtures/wps_large_download.rs"]
mod large_download;
#[cfg(feature="owned-wps-loopback-fixture")]
#[path="fixtures/wps_restore_conflict.rs"]
mod restore_conflict;

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_leaf_delete_settlement_rollback_reopens_without_post() {
    let h=Harness::new();
    state_lock(&h.server.state).current_kso=Some("fixture-fixed".into());
    let mut sync=WpsSync::open_owned_sync_fixture(&h.temp,&h.server.fixture_listener,OwnedSyncFixture::RemoteDeleteSettlementFailure)
        .expect("open owned deletion settlement-fault fixture");
    sync_ok(&h,&mut sync);
    let path="Root/hello.txt";
    let leaf=h.server.child(ROOT_ID,"hello.txt").unwrap();
    let prior=owned_fixture_baseline_raw(&h,path);
    let saved=h.temp.path().join("saved-before-settlement.bin");
    fs::rename(h.root.join(path),&saved).unwrap();
    let db=rusqlite::Connection::open(h.state.join("wps-sync.db")).unwrap();
    let err=sync.sync(false).expect_err("remote success must not hide a failed local commit");
    assert!(format!("{err:#}").contains("fixture settlement interrupted"),"{err:#}");
    assert!(h.server.node(leaf.id).is_none());
    assert_eq!(h.server.delete_requests().len(),1);
    assert_eq!(owned_fixture_baseline_raw(&h,path),prior);
    let count=||db.query_row("SELECT count(*) FROM wps_meta WHERE key='remote_delete_intent_v1'",[],|r|r.get::<_,i64>(0)).unwrap();
    assert_eq!(count(),1,"intent and baseline must roll back together");
    drop(sync);
    h.write_local(path,b"restored during recovery");
    let mut resumed=open_fixed_owned_deletion_fixture(&h);
    resumed.sync(false).expect_err("restored local file must remain held");
    assert_eq!(count(),1);
    assert_eq!(fs::read(h.root.join(path)).unwrap(),b"restored during recovery");
    assert!(h.server.child(ROOT_ID,"hello.txt").is_none());
    fs::rename(h.root.join(path),h.temp.path().join("restored.bin")).unwrap();
    sync_ok(&h,&mut resumed);
    assert_eq!(count(),0);
    assert!(!baseline_rows(&h.state).contains_key(path));
    assert_eq!(h.server.delete_requests().len(),1);
    assert_eq!(fs::read(saved).unwrap(),leaf.content);
    assert!(h.server.protocol_errors().is_empty());
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_leaf_delete_hold_allows_independent_sibling_upload() {
    let h=Harness::new();
    let mut sync=open_fixed_owned_deletion_fixture(&h);
    sync_ok(&h,&mut sync);
    let original=owned_fixture_baseline_raw(&h,"Root/hello.txt");
    fs::rename(h.root.join("Root/hello.txt"),h.temp.path().join("saved-leaf.bin")).unwrap();
    {
        let mut st=state_lock(&h.server.state);
        st.defer_single_leaf_delete_ack=true;
        st.sdk_delete_503_once=true;
    }
    sync.sync(false).expect_err("uncertain delete must be held");
    h.write_local("Root/independent.txt",b"independent sibling");
    sync.sync(false).expect_err("pending deletion still needs reconciliation");
    assert_eq!(h.server.child(ROOT_ID,"independent.txt").unwrap().content,b"independent sibling");
    assert_eq!(h.server.delete_requests().len(),1);
    assert_eq!(owned_fixture_baseline_raw(&h,"Root/hello.txt"),original);
    assert!(h.server.protocol_errors().is_empty());
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_leaf_delete_requires_durable_intent_before_post() {
    let h=Harness::new();
    state_lock(&h.server.state).current_kso=Some("fixture-fixed".into());
    let mut sync=WpsSync::open_owned_sync_fixture(&h.temp,&h.server.fixture_listener,OwnedSyncFixture::RemoteDeleteArmFailure)
        .expect("open owned deletion arm-fault fixture");
    sync_ok(&h,&mut sync);
    let path="Root/hello.txt";
    let leaf=h.server.child(ROOT_ID,"hello.txt").unwrap();
    let prior=owned_fixture_baseline_raw(&h,path);
    fs::rename(h.root.join(path),h.temp.path().join("saved-before-submit.bin")).unwrap();
    let db=rusqlite::Connection::open(h.state.join("wps-sync.db")).unwrap();
    let err=sync.sync(false).unwrap_err();
    assert!(format!("{err:#}").contains("intent write failed"),"{err:#}");
    let intent_rows:i64=db.query_row("SELECT count(*) FROM wps_meta WHERE key='remote_delete_intent_v1'",[],|r|r.get(0)).unwrap();
    assert_eq!(intent_rows,0,"uncommitted delete intent must roll back cleanly");
    assert!(h.server.delete_requests().is_empty());
    assert_eq!(owned_fixture_baseline_raw(&h,path),prior);
    assert_eq!(h.server.node(leaf.id).unwrap().content,leaf.content);
    assert!(h.server.protocol_errors().is_empty());
}


// Characterize the current ordinary remote->local rename recovery, not a
// durable local move journal. A failed SQLite settle must retain the old raw
// row in that pass. On restart the equal-byte destination can be reobserved
// through the existing conflict/adoption path, without mutating the provider.
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_remote_rename_sql_failure_reobserves_equal_bytes_without_remote_mutation(){
    let mut h=Harness::new();h.temp.disable_cleanup(true);
    state_lock(&h.server.state).current_kso=Some("fixture-fixed".into());
    let mut sync=WpsSync::open_owned_sync_fixture(&h.temp,&h.server.fixture_listener,OwnedSyncFixture::RemoteLocalSettlementFailure).unwrap();
    sync_ok(&h,&mut sync);
    let old="Root/hello.txt";let new="Root/hello-remote-moved.txt";
    let raw=owned_fixture_baseline_raw(&h,old);
    let before=fs::read(h.root.join(old)).unwrap();
    let original=h.server.node(201).unwrap();assert_eq!(original.content,before);
    let mut expected_files=local_files(&h.root);assert_eq!(expected_files.remove(old),Some(before.clone()));
    assert!(expected_files.insert(new.to_owned(),before.clone()).is_none());
    let blob_count=h.server.blob_downloads().len();
    let mutation_count=h.server.mutations().len();
    let renamed_fver=h.server.fixture_rename(201,"hello-remote-moved.txt");
    assert_eq!(renamed_fver,original.fver+1);
    let renamed=h.server.node(201).unwrap();
    assert_eq!((renamed.id,renamed.group_id,renamed.parent_id,renamed.fver),(original.id,original.group_id,original.parent_id,renamed_fver));
    assert_eq!(renamed.name,"hello-remote-moved.txt");assert_eq!(renamed.content,before);
    let error=sync.sync(false).expect_err("synthetic settlement failure must not report success");
    assert!(format!("{error:#}").contains("fixture remote local rename settlement interrupted"));
    assert!(!h.root.join(old).exists());assert_eq!(fs::read(h.root.join(new)).unwrap(),before);
    assert_eq!(owned_fixture_baseline_raw(&h,old),raw);
    assert!(!baseline_rows(&h.state).contains_key(new));assert_eq!(local_files(&h.root),expected_files);
    assert_eq!(h.server.mutations().len(),mutation_count);
    assert_eq!(h.server.blob_downloads().len(),blob_count);
    drop(sync);
    state_lock(&h.server.state).current_kso=Some("fixture-fixed".into());
    let mut restarted=WpsSync::open_owned_loopback_fixture(&h.temp,&h.server.fixture_listener).unwrap();
    sync_ok(&h,&mut restarted);
    assert!(!h.root.join(old).exists());assert_eq!(fs::read(h.root.join(new)).unwrap(),before);
    let rows=baseline_rows(&h.state);assert!(!rows.contains_key(old));
    let base=&rows[new];
    assert_eq!(base["remote_id"],renamed.id);assert_eq!(base["group_id"],renamed.group_id);
    assert_eq!(base["parent_id"],renamed.parent_id);assert_eq!(base["remote_name"],renamed.name);
    assert_eq!(base["fver"],renamed_fver);assert_eq!(base["remote_mtime"],renamed.mtime);
    assert_eq!(base["remote_size"],renamed.fsize());assert_eq!(base["fsha"],renamed.fsha());
    assert_eq!(base["size"],before.len() as u64);assert_eq!(base["hash"],blake3::hash(&before).to_hex().to_string());
    let final_node=h.server.node(renamed.id).unwrap();
    assert_eq!((final_node.id,final_node.group_id,final_node.parent_id,final_node.fver,final_node.mtime),(renamed.id,renamed.group_id,renamed.parent_id,renamed_fver,renamed.mtime));
    assert_eq!(final_node.name,renamed.name);assert_eq!(final_node.content,renamed.content);assert_eq!(final_node.fsha(),renamed.fsha());
    assert_eq!(local_files(&h.root),expected_files);
    assert_eq!(h.server.mutations().len(),mutation_count);
    assert!(h.server.blob_downloads().len()>blob_count,"restart re-observes bytes; not a replay-free durable local rename receipt");
    drop(restarted);h.temp.disable_cleanup(false);
}

// A failed local transaction after actual rename+move must not replay either
// submission, even if the destination metadata was already observed.
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_namespace_settlement_rollback_refuses_replay() {
    let h=Harness::new();
    state_lock(&h.server.state).current_kso=Some("fixture-fixed".into());
    let mut sync=WpsSync::open_owned_sync_fixture(&h.temp,&h.server.fixture_listener,OwnedSyncFixture::NamespaceSettlementFailure).unwrap();
    sync_ok(&h,&mut sync);
    let old="Root/hello.txt";
    let target="Root/docs/renamed-by-fixture.txt";
    let prior=owned_fixture_baseline_raw(&h,old);
    let leaf=h.server.child(ROOT_ID,"hello.txt").unwrap();
    fs::rename(h.root.join(old),h.root.join(target)).unwrap();
    let db=rusqlite::Connection::open(h.state.join("wps-sync.db")).unwrap();
    let result=sync.sync(false).expect_err("cannot report success after failed settlement");
    assert!(format!("{result:#}").contains("fixture namespace settlement interrupted"),"{result:#}");
    assert_eq!(h.server.rename_requests().len(),1);
    assert_eq!(h.server.move_requests().len(),1);
    assert_eq!(h.server.node(leaf.id).unwrap().parent_id,202);
    assert_eq!(owned_fixture_baseline_raw(&h,old),prior);
    let count=||db.query_row("SELECT count(*) FROM wps_meta WHERE key='remote_namespace_intent_v1'",[],|r|r.get::<_,i64>(0)).unwrap();
    assert_eq!(count(),1);
    assert!(h.root.join(target).is_file());
    sync.sync(false).expect_err("same process cannot replay");
    drop(sync);
    state_lock(&h.server.state).current_kso=Some("fixture-fixed".into());
    assert!(WpsSync::open_owned_loopback_fixture(&h.temp,&h.server.fixture_listener).is_err(),"restart must hold unresolved namespace journal");
    assert_eq!(count(),1);
    assert_eq!(h.server.rename_requests().len(),1);
    assert_eq!(h.server.move_requests().len(),1);
    assert_eq!(owned_fixture_baseline_raw(&h,old),prior);
    assert!(h.root.join(target).is_file());
}


#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_namespace_arm_failure_sends_no_mutation() {
    let h=Harness::new();
    state_lock(&h.server.state).current_kso=Some("fixture-fixed".into());
    let mut sync=WpsSync::open_owned_sync_fixture(&h.temp,&h.server.fixture_listener,OwnedSyncFixture::NamespaceArmFailure).unwrap();
    sync_ok(&h,&mut sync);
    let old="Root/hello.txt";
    let target="Root/docs/rename-not-dispatched.txt";
    let prior=owned_fixture_baseline_raw(&h,old);
    fs::rename(h.root.join(old),h.root.join(target)).unwrap();
    let db=rusqlite::Connection::open(h.state.join("wps-sync.db")).unwrap();
    let err=sync.sync(false).expect_err("no submission without durable arm");
    assert!(format!("{err:#}").contains("fixture namespace arm interrupted"),"{err:#}");
    let count:i64=db.query_row("SELECT count(*) FROM wps_meta WHERE key='remote_namespace_intent_v1'",[],|r|r.get(0)).unwrap();
    assert_eq!(count,0,"failed arm must roll back the uncommitted row");
    assert!(h.server.rename_requests().is_empty());
    assert!(h.server.move_requests().is_empty());
    assert_eq!(owned_fixture_baseline_raw(&h,old),prior);
    assert!(h.root.join(target).is_file());
}


#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_namespace_rename_503_after_apply_holds_move_and_replay() {
    owned_namespace_ambiguous_rename_holds_move(0);
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_namespace_duplicate_ack_holds_move_and_replay(){
    owned_namespace_ambiguous_rename_holds_move(1);
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_namespace_metadata_without_live_listing_holds_move(){
    owned_namespace_ambiguous_rename_holds_move(2);
}

#[cfg(feature="owned-wps-loopback-fixture")]
fn owned_namespace_ambiguous_rename_holds_move(fault:u8){
    let h=Harness::new();
    let mut sync=open_fixed_owned_deletion_fixture(&h);
    sync_ok(&h,&mut sync);
    let old="Root/hello.txt";
    let target="Root/docs/rename-uncertain.txt";
    let prior=owned_fixture_baseline_raw(&h,old);
    let leaf=h.server.child(ROOT_ID,"hello.txt").unwrap();
    fs::rename(h.root.join(old),h.root.join(target)).unwrap();
    {
        let mut st=state_lock(&h.server.state);
        match fault{
            0=>st.namespace_rename_503_after_apply=true,
            1=>st.namespace_duplicate_result_after_apply=true,
            2=>st.namespace_omit_renamed_listing_once=true,
            _=>panic!("unknown owned fixture fault"),
        }
    }
    sync.sync(false).expect_err("rename response is ambiguous");
    {
        let st=state_lock(&h.server.state);
        assert!(!st.namespace_duplicate_result_after_apply&&!st.namespace_rename_503_after_apply&&!st.namespace_omit_renamed_listing_once);
    }
    assert_eq!(h.server.node(leaf.id).unwrap().name,"rename-uncertain.txt");
    assert_eq!(h.server.node(leaf.id).unwrap().parent_id,ROOT_ID);
    assert_eq!(h.server.rename_requests().len(),1);
    assert!(h.server.move_requests().is_empty());
    sync.sync(false).expect_err("pending intent must block further dispatch");
    drop(sync);
    state_lock(&h.server.state).current_kso=Some("fixture-fixed".into());
    assert!(WpsSync::open_owned_loopback_fixture(&h.temp,&h.server.fixture_listener).is_err());
    assert_eq!(h.server.rename_requests().len(),1);
    assert!(h.server.move_requests().is_empty());
    assert_eq!(owned_fixture_baseline_raw(&h,old),prior);
    assert!(h.root.join(target).is_file());
}


// Ordinary host synchronization with the rapid switch explicitly OFF. The
// cached object is available in the fixture, so zero lookup is distinguishable
// from the existing "lookup missed" path. On an applied commit followed by a
// 503, neither the body nor the business commit may be submitted again.
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_host_rapid_disabled_commit_503_retains_revision_no_replay(){
    owned_host_rapid_disabled_uncertain_commit(false);
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_host_rapid_disabled_commit_disconnect_retains_revision_no_replay(){
    owned_host_rapid_disabled_uncertain_commit(true);
}

#[cfg(feature="owned-wps-loopback-fixture")]
fn owned_host_rapid_disabled_uncertain_commit(disconnect:bool){
    for existing in [false,true]{
        let h=Harness::new();
        {let mut st=state_lock(&h.server.state);st.current_kso=Some("fixture-fixed".into());st.rapid_fixture_enabled=true;}
        let open=||WpsSync::open_owned_sync_fixture(&h.temp,&h.server.fixture_listener,OwnedSyncFixture::OrdinaryNoRapid).unwrap();
        let mut sync=open();
        sync_ok(&h,&mut sync);
        let name=if existing{"hello.txt"}else{"host-rapid-disabled-uncertain.txt"};
        let path=format!("Root/{name}");
        let previous=baseline_rows(&h.state).get(&path).cloned();
        let old=h.server.child(ROOT_ID,name);
        assert_eq!(old.is_some(),existing);
        let before=h.server.requests().len();
        let count_before=h.server.commits().len();
        h.write_local(&path,RAPID_FIXTURE_BYTES);
        {
            let mut fixture=state_lock(&h.server.state);
            if disconnect{fixture.commit_disconnect_after_apply_once=Some(name.into());}
            else{fixture.commit_503_after_apply_once=Some(name.into());}
        }
        sync.sync(false).expect_err("applied commit with unconfirmed result must hold");
        {
            let fixture=state_lock(&h.server.state);
            assert!(fixture.commit_disconnect_after_apply_once.is_none()&&fixture.commit_503_after_apply_once.is_none(),"requested post-commit fault not reached");
        }
        let requests=h.server.requests();
        let attempts=&requests[before..];
        assert_eq!(attempts.iter().filter(|x|x.method=="GET"&&x.path=="/api/v5/files/rapidupload").count(),0);
        assert_eq!(attempts.iter().filter(|x|x.method=="PUT"&&x.path=="/api/v5/files/upload/create_update").count(),1);
        assert_eq!(attempts.iter().filter(|x|x.method=="PUT"&&x.path.starts_with("/upload/")).count(),1);
        assert_eq!(attempts.iter().filter(|x|x.method=="POST"&&x.path=="/api/v5/files/file").count(),1);
        let creates=h.server.create_updates();
        assert!(creates.last().unwrap().get("with_rapid").is_none()&&creates.last().unwrap().get("md5").is_none());
        assert_eq!(h.server.commits().len(),count_before+1);
        let remote=h.server.child(ROOT_ID,name).unwrap();
        assert_eq!(remote.content,RAPID_FIXTURE_BYTES);
        if let Some(old)=old{assert_eq!(remote.id,old.id);assert_eq!(remote.fver,old.fver+1);}
        assert_eq!(baseline_rows(&h.state).get(&path).cloned(),previous);
        let db=rusqlite::Connection::open_with_flags(h.state.join("wps-sync.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let pending=||db.query_row("SELECT id,hash,size,confirmed_id,confirmed_ver FROM wps_upload_revision WHERE path=?1",[&path],
            |r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,u64>(2)?,r.get::<_,Option<i64>>(3)?,r.get::<_,Option<i64>>(4)?))).unwrap();
        let row=pending();assert_eq!(row.1,blake3::hash(RAPID_FIXTURE_BYTES).to_hex().to_string());
        assert_eq!(row.2,RAPID_FIXTURE_BYTES.len() as u64);assert_eq!((row.3,row.4),(None,None));
        assert_eq!(fs::read(h.state.join("wps-upload-history-v1").join(format!("{}.revision",row.0))).unwrap(),RAPID_FIXTURE_BYTES);
        let before_retry=h.server.requests().len();
        sync.sync(false).expect_err("same-process pending revision must remain held");
        drop(sync);
        let mut restarted=open();
        restarted.sync(false).expect_err("restart pending revision must remain held");
        assert_eq!(pending(),row);
        assert_eq!(baseline_rows(&h.state).get(&path).cloned(),previous);
        assert_eq!(fs::read(h.root.join(&path)).unwrap(),RAPID_FIXTURE_BYTES);
        let requests=h.server.requests();
        assert!(!requests[before_retry..].iter().any(|x|x.method=="POST"||x.method=="PUT"),"unconfirmed target must not be submitted again");
        assert_eq!(h.server.commits().len(),count_before+1);
        assert!(h.server.protocol_errors().is_empty()&&h.server.auth_rejections().is_empty());
    }
}


#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_host_rapid_disabled_cached_upload_settles_ordinary_baseline(){
    let h=Harness::empty();
    {let mut st=state_lock(&h.server.state);st.current_kso=Some("fixture-fixed".into());st.rapid_fixture_enabled=true;}
    let mut sync=WpsSync::open_owned_sync_fixture(&h.temp,&h.server.fixture_listener,OwnedSyncFixture::OrdinaryNoRapid).unwrap();
    sync_ok(&h,&mut sync);
    let name="host-rapid-disabled-cached.bin";
    let path=format!("Root/{name}");
    h.write_local(&path,RAPID_FIXTURE_BYTES);
    sync_ok(&h,&mut sync);
    let requests=h.server.requests();
    assert_eq!(requests.iter().filter(|r|r.method=="GET"&&r.path=="/api/v5/files/rapidupload").count(),0);
    assert_eq!(requests.iter().filter(|r|r.method=="PUT"&&r.path=="/api/v5/files/upload/create_update").count(),1);
    assert_eq!(requests.iter().filter(|r|r.method=="PUT"&&r.path.starts_with("/upload/")).count(),1);
    assert_eq!(requests.iter().filter(|r|r.method=="POST"&&r.path=="/api/v5/files/file").count(),1);
    let creates=h.server.create_updates();assert_eq!(creates.len(),1);
    assert!(creates[0].get("with_rapid").is_none()&&creates[0].get("md5").is_none());
    let remote=h.server.child(ROOT_ID,name).unwrap();assert_eq!(remote.content,RAPID_FIXTURE_BYTES);
    let base=baseline_rows(&h.state);assert_eq!(base[&path]["remote_id"],remote.id);assert_eq!(base[&path]["fver"],remote.fver);
    assert_eq!(base[&path]["hash"],blake3::hash(RAPID_FIXTURE_BYTES).to_hex().to_string());
    sync_ok(&h,&mut sync);
    assert_eq!(h.server.commits().len(),1);
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_ordinary_chunked_listing_progress_and_size_rejection(){
    let h=Harness::empty();
    let bytes=b"owned ordinary chunked progress body";
    let id=h.server.fixture_add_file(ROOT_ID,"chunked.bin",bytes);
    {let mut st=state_lock(&h.server.state);st.current_kso=Some("fixture-fixed".into());st.chunked_blob_fixture=Some((id,false));}
    let client=WpsClient::from_owned_loopback_fixture(&h.server.fixture_listener).unwrap();
    let work=tempfile::tempdir().unwrap();
    let observations=Arc::new(Mutex::new(Vec::<(u64,u64)>::new()));
    let callback:wps365_sdk::client::TransferProgress={let captured=observations.clone();Arc::new(move|done,total|captured.lock().unwrap().push((done,total)))};
    let size=bytes.len() as u64;
    // Legacy SDK method retains its existing no-Content-Length callback behavior.
    let legacy=client.download_to_with_progress(GROUP_ID,id,work.path(),Some(&callback)).unwrap();
    assert_eq!(legacy.stored_size,size);assert!(observations.lock().unwrap().is_empty());
    // The same callback reused by fresh transfer attempts must start from zero.
    // Owned client permits one HTTP attempt per call; no retry gate is relaxed.
    for _ in 0..2{
        let prior=observations.lock().unwrap().len();
        let download=client.download_ordinary_with_listing_progress(GROUP_ID,id,work.path(),size,Some(&callback)).unwrap();
        assert_eq!(download.stored_size,size);
        assert_eq!(fs::read(download.file.path()).unwrap(),bytes);
        assert_eq!(download.hash,blake3::hash(bytes).to_hex().to_string());
        let current=observations.lock().unwrap();let actual=&current[prior..];
        assert_eq!(actual.first(),Some(&(0,size)));assert_eq!(actual.last(),Some(&(size,size)));
        assert!(actual.iter().all(|(d,t)|*t==size&&*d<=size));
    }
    let mut sync=WpsSync::open_owned_sync_fixture(&h.temp,&h.server.fixture_listener,OwnedSyncFixture::OrdinaryNoRapid).unwrap();
    sync_ok(&h,&mut sync);
    assert_eq!(h.read_local("Root/chunked.bin"),bytes);
    let original=baseline_rows(&h.state);
    assert_eq!(original["Root/chunked.bin"]["hash"],blake3::hash(bytes).to_hex().to_string());
    let short_id=h.server.fixture_add_file(ROOT_ID,"short.bin",bytes);
    {state_lock(&h.server.state).chunked_blob_fixture=Some((short_id,true));}
    let error=sync.sync(false).unwrap_err();
    assert!(format!("{error:#}").contains("downloaded file size mismatch for Root/short.bin"));
    assert!(!h.root.join("Root/short.bin").exists());
    assert_eq!(baseline_rows(&h.state),original);
    assert_eq!(h.read_local("Root/chunked.bin"),bytes);
    assert!(h.server.mutations().is_empty());
    assert!(h.server.protocol_errors().is_empty());
    println!("OWNED_WPS_CHUNKED_PROGRESS_PASS new_size_progress=2 fresh_start_reset=2 legacy_unchanged=1 exact_host_download=1 short_body_denied=1 no_baseline_change=1");
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_batch_offline_restart_and_changed_version_delete_preservation() {
    let h = Harness::empty();
    let mut sync = open_fixed_owned_deletion_fixture(&h);
    sync_ok(&h, &mut sync);

    // Every object and metadata field in the owned mock, not just path/bytes.
    let remote_nodes = || -> BTreeMap<i64, (Value, Vec<u8>)> {
        state_lock(&h.server.state).nodes.iter().map(|(&id, node)|
            (id, (node.listing_json(), node.content.clone()))).collect()
    };
    let initial_roots = remote_nodes();
    assert_eq!(initial_roots.len(), 2);
    assert!(initial_roots.contains_key(&ROOT_ID) && initial_roots.contains_key(&OTHER_ROOT_ID));

    // 1. Batch multi-file + nested folder + 512 KiB payload upload & byte-exact verification.
    let mut expected: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for idx in 0..20usize {
        let folder = if idx % 2 == 0 { "batch/even" } else { "batch/odd" };
        let rel = format!("Root/{folder}/small-{idx:02}.bin");
        let payload = format!("CloudSync batch item {idx:02} sha-seed={}\n", idx * 7919).into_bytes();
        h.write_local(&rel, &payload);
        expected.insert(rel, payload);
    }
    let medium_bytes: Vec<u8> = (0..(512 * 1024 + 37)).map(|i| ((i * 31 + 17) & 0xff) as u8).collect();
    h.write_local("Root/batch/medium-512k.bin", &medium_bytes);
    expected.insert("Root/batch/medium-512k.bin".into(), medium_bytes.clone());

    sync_ok(&h, &mut sync);
    assert_eq!(local_files(&h.root), expected);
    assert_eq!(h.server.remote_tree(ROOT_ID, "Root"), expected, "all 21 uploaded files must match remote bytes");
    let batch_folder = h.server.child(ROOT_ID, "batch").expect("remote batch dir");
    let medium_node = h.server.child(batch_folder.id, "medium-512k.bin").expect("remote medium file");
    assert_eq!(medium_node.content, medium_bytes);

    let even_folder = h.server.child(batch_folder.id, "even").expect("remote even dir");
    let odd_folder = h.server.child(batch_folder.id, "odd").expect("remote odd dir");
    let node_00 = h.server.child(even_folder.id, "small-00.bin").unwrap();
    let node_01 = h.server.child(odd_folder.id, "small-01.bin").unwrap();
    let node_02 = h.server.child(even_folder.id, "small-02.bin").unwrap();
    let node_03 = h.server.child(odd_folder.id, "small-03.bin").unwrap();
    let directory_ids = [ROOT_ID, OTHER_ROOT_ID, batch_folder.id, even_folder.id, odd_folder.id];
    assert_eq!(directory_ids.into_iter().collect::<BTreeSet<_>>().len(), directory_ids.len());
    let mut expected_ids = BTreeMap::new();
    for idx in 0..20usize {
        let (folder, parent) = if idx % 2 == 0 { ("even", even_folder.id) } else { ("odd", odd_folder.id) };
        let name = format!("small-{idx:02}.bin");
        let node = h.server.child(parent, &name).expect("uploaded remote child");
        let path = format!("Root/batch/{folder}/{name}");
        assert!(!node.is_folder);
        assert_eq!(&node.content, &expected[&path]);
        assert!(expected_ids.insert(path, node.id).is_none());
    }
    expected_ids.insert("Root/batch/medium-512k.bin".to_owned(), medium_node.id);
    let original_ids: BTreeSet<_> = expected_ids.values().copied().collect();
    assert_eq!(original_ids.len(), 21);
    assert!(directory_ids.iter().all(|id| !original_ids.contains(id)));
    assert_eq!(remote_nodes().len(), directory_ids.len() + original_ids.len());

    // 2. Drop/reopen WpsSync in this same test process and apply offline
    // bilateral modifications. This is not an actual process restart.
    drop(sync);
    let deletes_before = h.server.delete_requests().len();

    // (a) Local offline edit on small-00.bin
    let edited_00 = b"offline local edit on small-00 while agent stopped\n".to_vec();
    h.write_local("Root/batch/even/small-00.bin", &edited_00);
    expected.insert("Root/batch/even/small-00.bin".into(), edited_00.clone());

    // (b) Local offline rename on small-01.bin -> small-01-renamed.bin (must keep remote ID)
    let moved_01 = expected.remove("Root/batch/odd/small-01.bin").unwrap();
    fs::rename(
        h.root.join("Root/batch/odd/small-01.bin"),
        h.root.join("Root/batch/odd/small-01-renamed.bin"),
    ).unwrap();
    expected.insert("Root/batch/odd/small-01-renamed.bin".into(), moved_01);
    let renamed_id = expected_ids.remove("Root/batch/odd/small-01.bin").unwrap();
    assert_eq!(renamed_id, node_01.id);
    expected_ids.insert("Root/batch/odd/small-01-renamed.bin".into(), renamed_id);

    // (c) Local offline deletion of small-02.bin WHILE remote small-02.bin advanced to fver+1:
    //     Remote version change MUST prevent remote deletion, restore newer remote bytes,
    //     and retain the prior uploaded history archive under `.cloudsync-retained/`.
    let original_02 = expected.get("Root/batch/even/small-02.bin").cloned().unwrap();
    fs::remove_file(h.root.join("Root/batch/even/small-02.bin")).unwrap();
    let remote_newer_02 = b"remote fver+1 update must not be deleted by stale local removal\n".to_vec();
    let new_fver_02 = h.server.fixture_update(node_02.id, &remote_newer_02);
    assert_eq!(new_fver_02, node_02.fver + 1);
    expected.insert("Root/batch/even/small-02.bin".into(), remote_newer_02.clone());

    // (d) Remote offline deletion of small-03.bin WHILE local small-03.bin was modified:
    //     Local unuploaded modification MUST prevent local deletion and upload modified bytes!
    h.server.fixture_delete(node_03.id);
    assert_eq!(expected_ids.remove("Root/batch/odd/small-03.bin"), Some(node_03.id));
    let local_newer_03 = b"local offline edit must survive remote deletion and re-upload\n".to_vec();
    h.write_local("Root/batch/odd/small-03.bin", &local_newer_03);
    expected.insert("Root/batch/odd/small-03.bin".into(), local_newer_03.clone());

    // (e) Both new local offline file and new remote offline file
    let local_new = b"created offline locally\n".to_vec();
    h.write_local("Root/batch/offline-local-new.bin", &local_new);
    expected.insert("Root/batch/offline-local-new.bin".into(), local_new);
    let remote_new = b"created offline remotely\n".to_vec();
    let remote_new_id = h.server.fixture_add_file(batch_folder.id, "offline-remote-new.bin", &remote_new);
    expected_ids.insert("Root/batch/offline-remote-new.bin".into(), remote_new_id);
    expected.insert("Root/batch/offline-remote-new.bin".into(), remote_new);

    // 3. Reopen WpsSync in the same process and reconcile; verify second pass.
    let mut restarted = open_fixed_owned_deletion_fixture(&h);
    sync_ok(&h, &mut restarted);
    let mut actual = local_files(&h.root);
    let retained: Vec<(String, Vec<u8>)> = actual
        .keys()
        .filter(|k| k.starts_with(".cloudsync-retained/"))
        .cloned()
        .collect::<Vec<_>>()
        .into_iter()
        .map(|k| {
            let v = actual.remove(&k).unwrap();
            (k, v)
        })
        .collect();
    assert_eq!(retained.len(), 1, "prior uploaded archive copy must be preserved under .cloudsync-retained");
    assert!(retained[0].0.starts_with(".cloudsync-retained/Root/batch/even/small-02 (conflict copy upload "));
    assert_eq!(retained[0].1, original_02);
    assert_eq!(actual, expected);
    assert_eq!(h.server.delete_requests().len(), deletes_before, "changed remote fver must not issue remote delete");
    assert_eq!(h.server.node(node_02.id).unwrap().content, remote_newer_02);
    assert_eq!(h.server.node(node_00.id).unwrap().content, edited_00);
    let renamed_remote_01 = h.server.child(odd_folder.id, "small-01-renamed.bin").unwrap();
    assert_eq!(renamed_remote_01.id, node_01.id, "offline rename must preserve remote file ID");
    assert_eq!(h.server.child(odd_folder.id, "small-03.bin").unwrap().content, local_newer_03);

    assert!(h.server.child(odd_folder.id, "small-01.bin").is_none());
    assert!(h.server.node(node_03.id).is_none(), "deleted old object must not be revived");
    assert!(h.server.child(ROOT_ID, ".cloudsync-retained").is_none(), "retained history must never echo to provider");
    assert_eq!(h.server.remote_tree(ROOT_ID, "Root"), expected, "entire remote tree after reconcile");
    assert_eq!(h.server.child(ROOT_ID, "batch").unwrap().id, batch_folder.id);
    assert_eq!(h.server.child(batch_folder.id, "even").unwrap().id, even_folder.id);
    assert_eq!(h.server.child(batch_folder.id, "odd").unwrap().id, odd_folder.id);
    for (path, &id) in &expected_ids {
        let (parent_path, name) = path.rsplit_once('/').unwrap();
        let parent = match parent_path {
            "Root/batch" => batch_folder.id,
            "Root/batch/even" => even_folder.id,
            "Root/batch/odd" => odd_folder.id,
            _ => panic!("unexpected synthetic path"),
        };
        let node = h.server.child(parent, name).expect("expected remote identity");
        assert_eq!(node.id, id, "identity changed for {path}");
        assert_eq!(&node.content, &expected[path]);
        assert!(!node.is_folder);
        if id == node_02.id { assert_eq!(node.fver, new_fver_02); }
    }
    let replacement_03_id = h.server.child(odd_folder.id, "small-03.bin").unwrap().id;
    let local_new_id = h.server.child(batch_folder.id, "offline-local-new.bin").unwrap().id;
    assert_ne!(replacement_03_id, local_new_id);
    assert!(!original_ids.contains(&replacement_03_id) && !original_ids.contains(&local_new_id));
    assert_ne!(replacement_03_id, remote_new_id);
    assert_ne!(local_new_id, remote_new_id);
    expected_ids.insert("Root/batch/odd/small-03.bin".into(), replacement_03_id);
    expected_ids.insert("Root/batch/offline-local-new.bin".into(), local_new_id);
    assert_eq!(expected_ids.keys().collect::<Vec<_>>(), expected.keys().collect::<Vec<_>>());
    let exact_ids: BTreeSet<_> = expected_ids.values().copied().chain(directory_ids).collect();
    assert_eq!(exact_ids.len(), expected.len() + directory_ids.len());
    let remote_after_recovery = remote_nodes();
    assert_eq!(remote_after_recovery.keys().copied().collect::<BTreeSet<_>>(), exact_ids);
    assert_eq!(remote_after_recovery[&OTHER_ROOT_ID], initial_roots[&OTHER_ROOT_ID]);

    // Read only the owned synthetic repository's logical SQLite state (not
    // raw database/WAL bytes). No trigger, write, or external path.
    let logical_index = || -> Vec<Vec<Vec<rusqlite::types::Value>>> {
        let db = rusqlite::Connection::open_with_flags(h.state.join("wps-sync.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        ["SELECT path,data FROM wps_base ORDER BY path",
         "SELECT key,value FROM wps_meta ORDER BY key",
         "SELECT id,path,group_id,parent_id,remote_name,expected_id,expected_ver,hash,size,confirmed_id,confirmed_ver FROM wps_upload_revision ORDER BY id"]
            .iter().map(|sql| {
                let mut query = db.prepare(sql).unwrap();
                let columns = query.column_count();
                let rows = query.query_map([], |row| (0..columns).map(|i| row.get(i)).collect::<rusqlite::Result<Vec<rusqlite::types::Value>>>()).unwrap();
                rows.collect::<rusqlite::Result<Vec<_>>>().unwrap()
            }).collect()
    };
    let local_after_recovery = local_files(&h.root);
    let index_after_recovery = logical_index();
    let mutation_log = h.server.mutations();
    let request_logs = (h.server.commits().len(), h.server.folder_requests(), h.server.delete_requests(),
        h.server.move_requests(), h.server.rename_requests(), h.server.create_updates(), h.server.commit_bodies());
    sync_ok(&h, &mut restarted);
    assert_eq!(local_files(&h.root), local_after_recovery);
    assert_eq!(h.server.remote_tree(ROOT_ID, "Root"), expected);
    assert_eq!(remote_nodes(), remote_after_recovery);
    assert_eq!(logical_index(), index_after_recovery);
    assert_eq!(h.server.mutations(), mutation_log);
    assert_eq!((h.server.commits().len(), h.server.folder_requests(), h.server.delete_requests(),
        h.server.move_requests(), h.server.rename_requests(), h.server.create_updates(), h.server.commit_bodies()), request_logs,
        "steady-state object-reopen pass must not issue a mutation request");
    assert!(h.server.protocol_errors().is_empty());
}