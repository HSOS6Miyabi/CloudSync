//! WPS Files-On-Demand tests.
//! Upload cases need --features owned-wps-loopback-fixture. Only the owned
//! listener may receive object writes. Ordinary configured URLs must fail closed.
//!
//! `read_range` is covered by an ordinary loopback HTTP fake. The Cloud Filter
//! lifecycle needs the Windows filter driver and a real NTFS workspace, so it
//! runs when `CLOUDSYNC_CFAPI_TEST=1` (matching tests/sync.rs). The fake WPS
//! server implements the small authenticated API surface the client uses.

#[cfg(all(windows, feature = "owned-wps-loopback-fixture"))]
#[path = "support/wps_repair_pipe.rs"]
mod wps_repair_pipe;

#[cfg(windows)]
#[path = "support/wps_custom_owned_replacement_512.rs"]
mod wps_custom_owned_replacement_512;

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

#[cfg(windows)] use cloudsync::workspaces::RegistryRetirement;
const GROUP: i64 = 7001;
const SEED_COOKIE: &str = "wps_sid=seed; wps_aux=seed";

fn data(seed: u32, len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i as u32 * 31 + seed * 17 + 7) % 251) as u8).collect()
}

fn sha1_hex(bytes: &[u8]) -> String {
    use protocol_digest::Digest;
    let mut hasher = protocol_digest::Sha1::new();
    hasher.update(bytes);
    hasher.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    use protocol_digest::Digest;
    let mut hasher = protocol_digest::Sha256::new();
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
    // Opt in only for an immutable synthetic object. Otherwise recompute
    // after every mutation, including deliberate test-side corruption.
    fixed_metadata_sha1: Option<(i64, String)>,
}

impl Node {
    fn fsize(&self) -> i64 {
        self.content.len() as i64
    }
    fn fsha(&self) -> String {
        if let Some((_,sha1)) = self.fixed_metadata_sha1.as_ref().filter(|(v,_)|*v==self.fver) {
            return sha1.clone();
        }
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
    blob_body_pace_ms: u64,
    upload_response_delay_ms: u64,
    upload_read_delay_ms: u64,
    observation_gate: Option<Arc<ObservationGate>>,
    commit_bad_fsha: bool,
    reject_direct_headers: bool,
    refuse_ticket_before_allocation: bool,
    refused_ticket_requests: u64,
    object_upload_requests: u64,
    omit_current_sha1: bool,
    inconsistent_metadata_name: Option<String>,
    protocol_errors: Vec<String>,
    /// Earlier versions, and whether the server still lists them.
    older: BTreeMap<i64, Vec<Node>>,
    forget_older: bool,
}

impl State {
    fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            nodes: BTreeMap::new(),
            older: BTreeMap::new(),
            forget_older: false,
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
            blob_body_pace_ms: 0,
            upload_response_delay_ms: 0,
            upload_read_delay_ms: 0,
            observation_gate: None,
            commit_bad_fsha: false,
            reject_direct_headers: false,
            refuse_ticket_before_allocation: false,
            refused_ticket_requests: 0,
            object_upload_requests: 0,
            omit_current_sha1: false,
            inconsistent_metadata_name: None,
            protocol_errors: Vec::new(),
        }
    }
    fn add(&mut self, parent_id: i64, name: &str, content: &[u8], is_folder: bool) -> i64 {
        assert!(parent_id == 0 || self.nodes.get(&parent_id).is_some_and(|n| n.is_folder), "mock parent missing");
        assert!(!self.nodes.values().any(|n| n.parent_id == parent_id && n.name == name), "duplicate mock name {name}");
        let id = self.next_id;
        self.next_id += 1;
        self.clock += 1;
        self.nodes.insert(id, Node { id, parent_id, name: name.to_owned(), is_folder, content: content.to_vec(), fver: 1, mtime: self.clock, fixed_metadata_sha1: None });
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

#[cfg(windows)]
struct ActivitySample {
    baseline: BTreeSet<u32>,
    seen: BTreeSet<u32>,
    observer_seen: BTreeSet<u32>,
    allowed_pids: BTreeSet<u32>,
    allowlisted: BTreeSet<String>,
    wait: usize,
    app_starting: usize,
    waits: u32,
    app_starts: u32,
}

#[cfg(windows)]
#[repr(C)]
struct CursorInfo { size:u32, flags:u32, cursor:*mut std::ffi::c_void, x:i32, y:i32 }
#[cfg(windows)]
#[repr(C)]
struct ProcessEntry32W {
    size:u32, usage:u32, pid:u32, heap:usize, module:u32, threads:u32,
    parent:u32, priority:i32, flags:u32, name:[u16;260],
}
#[cfg(windows)]
#[link(name="user32")]
unsafe extern "system" {
    fn GetCursorInfo(info:*mut CursorInfo)->i32;
    fn LoadCursorW(instance:*mut std::ffi::c_void,name:*const u16)->*mut std::ffi::c_void;
}
#[cfg(windows)]
#[link(name="kernel32")]
unsafe extern "system" {
    fn CreateToolhelp32Snapshot(flags:u32,pid:u32)->*mut std::ffi::c_void;
    fn Process32FirstW(snapshot:*mut std::ffi::c_void,entry:*mut ProcessEntry32W)->i32;
    fn Process32NextW(snapshot:*mut std::ffi::c_void,entry:*mut ProcessEntry32W)->i32;
    fn CloseHandle(handle:*mut std::ffi::c_void)->i32;
}

#[cfg(windows)]
fn process_snapshot()->Vec<(u32,String)> {
    let handle=unsafe{CreateToolhelp32Snapshot(2,0)};
    if handle.is_null()||handle as isize == -1{return Vec::new();}
    let mut row=ProcessEntry32W{size:std::mem::size_of::<ProcessEntry32W>() as u32,usage:0,pid:0,heap:0,module:0,threads:0,parent:0,priority:0,flags:0,name:[0;260]};
    let mut result=Vec::new();
    let mut more=unsafe{Process32FirstW(handle,&mut row)}!=0;
    while more {
        let end=row.name.iter().position(|c|*c==0).unwrap_or(row.name.len());
        result.push((row.pid,String::from_utf16_lossy(&row.name[..end]).to_ascii_lowercase()));
        more=unsafe{Process32NextW(handle,&mut row)}!=0;
    }
    unsafe{CloseHandle(handle);}
    result
}

#[cfg(windows)]
impl ActivitySample {
    fn new()->Self {
        let wait=unsafe{LoadCursorW(std::ptr::null_mut(),32514usize as *const u16)} as usize;
        let app_starting=unsafe{LoadCursorW(std::ptr::null_mut(),32650usize as *const u16)} as usize;
        Self{baseline:process_snapshot().into_iter().map(|(pid,_)|pid).collect(),seen:BTreeSet::new(),observer_seen:BTreeSet::new(),allowed_pids:BTreeSet::new(),
            allowlisted:BTreeSet::new(),wait,app_starting,waits:0,app_starts:0}
    }
    fn sample(&mut self) {
        let mut cursor=CursorInfo{size:std::mem::size_of::<CursorInfo>() as u32,flags:0,cursor:std::ptr::null_mut(),x:0,y:0};
        if unsafe{GetCursorInfo(&mut cursor)}!=0&&cursor.flags&1!=0 {
            if cursor.cursor as usize==self.wait&&self.wait!=0 {self.waits=self.waits.saturating_add(1);}
            if cursor.cursor as usize==self.app_starting&&self.app_starting!=0 {self.app_starts=self.app_starts.saturating_add(1);}
        }
        const ALLOWED:&[&str]=&["cloudsync.exe","cloudsyncdesktop.exe","explorer.exe","dllhost.exe","searchindexer.exe","msedgewebview2.exe"];
        const OBSERVER:&[&str]=&["powershell.exe","cfapi_explorerbrowser_host.exe","cfapi_progress_read_and_notify.exe"];
        for (pid,name) in process_snapshot() {
            if OBSERVER.contains(&name.as_str()) {
                if !self.baseline.contains(&pid) {self.observer_seen.insert(pid);}
                continue;
            }
            if !self.baseline.contains(&pid)&&self.seen.insert(pid)&&ALLOWED.contains(&name.as_str()) {
                self.allowed_pids.insert(pid);self.allowlisted.insert(name);
            }
        }
    }
    fn report(self,stage:&str) {
        eprintln!("OBSERVE_SYSTEM_ACTIVITY {stage} wait_cursor_samples={} appstarting_samples={} new_processes={} observer_processes_excluded={} allowed_new_basenames={:?} other_new_processes={}",
            self.waits,self.app_starts,self.seen.len(),self.observer_seen.len(),self.allowlisted,self.seen.len().saturating_sub(self.allowed_pids.len()));
    }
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

    fn forward_commands(reader: impl std::io::BufRead, tx: std::sync::mpsc::SyncSender<String>) {
        // Windows PowerShell can emit a UTF-8 preamble just by creating its
        // redirected writer. Strip one at byte zero, never inside a command.
        for (index, line) in reader.lines().enumerate() {
            let Ok(mut line) = line else { break };
            if index == 0 && line.starts_with('\u{feff}') {
                line.remove(0);
            }
            if tx.send(line).is_err() { break; }
        }
    }

    fn from_stdin() -> Arc<Self> {
        let (tx,rx)=std::sync::mpsc::sync_channel(8);
        // The input helper is intentionally detached: the exact isolated test
        // process may exit even if its supervisor keeps the stdin pipe open.
        thread::spawn(move || Self::forward_commands(std::io::stdin().lock(), tx));
        Arc::new(Self::new(rx))
    }

    fn wait(&self,stage:&str,budget:Duration)->bool {
        let deadline=Instant::now()+budget;
        let expected=format!("continue {stage}");
        #[cfg(windows)]
        let mut activity=if stage=="upload"&&std::env::var("CLOUDSYNC_CFAPI_OBSERVE_ACTIVITY").as_deref()==Ok("1") {
            Some(ActivitySample::new())
        }else{None};
        let file_ack=if stage=="upload" {
            std::env::var_os("CLOUDSYNC_CFAPI_OBSERVE_UPLOAD_ACK_FILE").map(std::path::PathBuf::from)
        }else{None};
        eprintln!("OBSERVE_READY {stage} (bounded)");
        // Take the test receiver briefly, then release the mutex before
        // waiting. Stage ownership is sequential, including the body gate.
        let commands=self.commands.lock().unwrap().take();
        let acknowledged=if let Some(commands)=commands {
            let acknowledged=loop {
                let Some(remaining)=deadline.checked_duration_since(Instant::now()) else {break false};
                #[cfg(windows)]
                if let Some(sample)=activity.as_mut(){sample.sample();}
                if file_ack.as_ref().and_then(|path|std::fs::read_to_string(path).ok())
                    .is_some_and(|command|command.trim()==expected) {break true;}
                #[cfg(windows)]
                let interval=if file_ack.is_some()||activity.is_some(){remaining.min(Duration::from_millis(100))}else{remaining};
                #[cfg(not(windows))]
                let interval=file_ack.as_ref().map_or(remaining,|_|remaining.min(Duration::from_millis(100)));
                match commands.recv_timeout(interval) {
                    Ok(command) if command==expected=>break true,
                    Ok(_)=>{},
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) if file_ack.is_some()=>{},
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) if file_ack.is_some()=>{},
                    Err(_)=>break false,
                }
            };
            *self.commands.lock().unwrap()=Some(commands);
            acknowledged
        }else{false};
        if acknowledged{
            #[cfg(windows)]
            if let Some(sample)=activity.take(){sample.report(stage);}
            eprintln!("OBSERVE_ACK {stage}");
            return true;
        }
        #[cfg(windows)]
        if let Some(sample)=activity.take(){sample.report(stage);}
        self.incomplete.store(true,Ordering::SeqCst);
        eprintln!("VISUAL_HOLD {stage}: acknowledgement unavailable");
        false
    }
}

#[test]
fn owned_observation_gate_requires_exact_stage_and_releases_on_timeout() {
    let (writer, input) = std::sync::mpsc::sync_channel(2);
    ObservationGate::forward_commands("\u{feff}continue retry\r\n\u{feff}continue held\r\n".as_bytes(), writer);
    let piped = ObservationGate::new(input);
    assert!(piped.wait("retry", Duration::from_secs(1)));
    assert!(!piped.wait("held", Duration::from_secs(1)));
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
        let older = node.clone();
        node.content = bytes.to_vec();
        node.fver += 1;
        node.mtime = clock;
        let version = node.fver;
        st.older.entry(id).or_default().insert(0, older);
        version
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
    #[cfg(feature="owned-wps-loopback-fixture")]
    fn ticket_census(&self)->(u64,usize,u64,usize,usize,u64){
        let st=lock(&self.state);
        (st.next_token,st.pending.len(),st.object_upload_requests,st.commits.len(),st.nodes.len(),st.refused_ticket_requests)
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
    // Test-only: pace small range bodies after the unchanged HTTP headers.
    // Cap both delay and body size to preserve the fixture's bounded lease.
    fn set_blob_body_pace(&self, delay_ms: u64) {
        assert!(delay_ms <= 400);
        lock(&self.state).blob_body_pace_ms = delay_ms;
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
    Config { processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync, restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None, backend: "wps".into(), options, credentials: BTreeMap::new() }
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
        // Stop after 45% has crossed the loopback socket so Explorer can show
        // a useful mid-transfer status; this is real TCP backpressure, not a
        // synthetic Shell progress write.
        if method=="PUT"&&path.starts_with("/upload/")&&content_length==8*1024*1024
            &&body.len()>=content_length*45/100&&body.len()<content_length{
            if let Some(gate)=observation {
                // The only mock listener thread processes requests serially.
                if !gate.upload_waited.load(Ordering::SeqCst) {
                    // Hold briefly for the already-running local observer;
                    // a missed visual ACK releases this mock request promptly.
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
    write_response_paced(stream, response, 0)
}

fn write_response_paced(stream: &mut TcpStream, response: HttpResponse, body_pace_ms: u64) -> std::io::Result<()> {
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
    // Only an explicitly paced, small successful range can be streamed slowly.
    // All ordinary replies and size/truncation fixtures retain their exact old path.
    if body_pace_ms > 0 && response.status == 206 &&
        response.body.len() <= 256 * 1024 && declared == response.body.len() {
        stream.set_nodelay(true)?;
        stream.write_all(&out)?;
        let mut chunks = response.body.chunks(16 * 1024).peekable();
        while let Some(chunk) = chunks.next() {
            stream.write_all(chunk)?;
            stream.flush()?;
            if chunks.peek().is_some() {
                thread::sleep(Duration::from_millis(body_pace_ms));
            }
        }
        return Ok(());
    }
    // Independently paced full body for native replacement (explicit test opt-in only).
    if body_pace_ms > 0 && response.status == 200 && declared == response.body.len()
        && response.body.len() == 512 * 1024 * 1024 {
        stream.write_all(&out)?;
        for chunk in response.body.chunks(1024 * 1024) {
            stream.write_all(chunk)?;
            thread::sleep(Duration::from_millis(body_pace_ms));
        }
        return stream.flush();
    }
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
    let mut body_pace_ms = 0;
    if request.path.starts_with("/blob/") {
        // Deterministically race the selected revision after constructing
        // the bytes but before allowing the client to receive them.
        let delay = {
            let mut st=lock(state);
            if let Some(id)=st.bump_revision_on_blob.take() {
                st.nodes.get_mut(&id).unwrap().fver+=1;
            }
            body_pace_ms = st.blob_body_pace_ms;
            st.blob_response_delay_ms
        };
        if delay > 0 {
            thread::sleep(Duration::from_millis(delay));
        }
    }else if request.path.starts_with("/upload/"){
        let delay=lock(state).upload_response_delay_ms;
        if delay>0{thread::sleep(Duration::from_millis(delay));}
    }
    write_response_paced(&mut stream, response, body_pace_ms)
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
        let Some(node) = st.nodes.get(&file_id) else { return HttpResponse::json(404, json!({"error": "missing blob"})) };
        let cookie = req.header("cookie").map(str::to_owned);
        let range = req.header("range").map(str::to_owned);
        if st.force_200 || range.is_none() {
            let status = if st.blob_full_206 { 206 } else { 200 };
            let total = node.content.len();
            let mut body = node.content.clone();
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
        // Clone only the requested range, not the whole synthetic large object.
        let body = node.content[start..=end].to_vec();
        st.blob_requests.push(BlobRequest { file_id, range, cookie, status: 206 });
        let response = HttpResponse::bytes(206, body);
        return if st.omit_content_range { response } else { response.with_header("Content-Range", format!("bytes {start}-{end}/{total}")) };
    }
    if let Some(token) = path.strip_prefix("/upload/") {
        st.object_upload_requests+=1;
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
                Some(node) => {
                    let mut info = node.metadata_json();
                    if st.omit_current_sha1 { info["fsha"] = json!(""); }
                    if st.inconsistent_metadata_name.as_deref() == Some(&node.name) {
                        info["fver"] = json!(node.fver + 1);
                    }
                    HttpResponse::json(200, json!({"result": "ok", "fileinfo": info}))
                },
                None => HttpResponse::json(404, json!({"error": "metadata"})),
            }
        }
        ("GET", ["api", "v3", "files", file_id, "histories"]) => {
            let Some(id) = parse_file_id(file_id) else { return HttpResponse::json(400, json!({"error": "file id"})) };
            let Some(node) = st.nodes.get(&id) else { return HttpResponse::json(404, json!({"error": "histories"})) };
            let older = st.older.get(&id).into_iter().flatten().filter(|_| !st.forget_older);
            let offset = req.query("offset").and_then(|v| v.parse().ok()).unwrap_or(0);
            let list: Vec<_> = std::iter::once(node).chain(older).skip(offset).map(|v| json!({
                "id": if v.fver == node.fver { 0 } else { 1000 + v.fver }, "fver": v.fver, "fsha": v.fsha(), "fsize": v.fsize(), "deleted": false,
            })).collect();
            HttpResponse::json(200, json!({"result": "ok", "histories": list}))
        }
        ("GET", ["api", "v5", "files", file_id, "metadata"]) => {
            let Some(id) = parse_file_id(file_id) else { return HttpResponse::json(400, json!({"error": "file id"})) };
            match st.nodes.get(&id) {
                Some(node) => {
                    let mut info = node.metadata_json();
                    if st.omit_current_sha1 { info["fsha"] = json!(""); }
                    if st.inconsistent_metadata_name.as_deref() == Some(&node.name) {
                        info["fver"] = json!(node.fver + 1);
                    }
                    HttpResponse::json(200, json!({"result": "ok", "fileinfo": info}))
                },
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
    // Owned mock only: an ordinary service failure before even reserving
    // a ticket. No allocation, object PUT, file publication or uncertain
    // response can be attributed to this request.
    if st.refuse_ticket_before_allocation {
        st.refused_ticket_requests+=1;
        return Ok(HttpResponse::json(503,json!({"result":"temporarily unavailable"})));
    }
    st.next_token += 1;
    let token = format!("tok{}", st.next_token);
    let etag = format!("etag-{token}");
    st.pending.insert(token.clone(), PendingUpload { token: token.clone(), parent_id, name, size, sha1, sha256, existing_id, etag, uploaded: None });
    Ok(HttpResponse::json(200, json!({
        "result": "ok", "method": "PUT", "url": format!("http://{}/upload/{token}", st.addr), "store": "ks3",
        "request": {"headers": if st.reject_direct_headers { json!({"x-fixture-unknown":"1"}) } else { json!({}) }},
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
    let dot_config = mock.add_file(0, ".config", &data(75, 64));
    let dot_jpg = mock.add_file(0, ".jpg", &data(76, 80));
    let temp = mock.add_file(0, "notes.tmp", &data(72, 120));
    let docs = mock.add_folder(0, "docs");
    let guide = mock.add_file(docs, "guide.txt", &data(73, 400));
    let hidden = mock.add_file(0, ".cloudsync-tmp", &data(74, 90));
    let dir = tempfile::tempdir().unwrap();
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&dir).unwrap();
    let root = dir.path().join("root");
    std::fs::create_dir(&root).unwrap();
    let state = dir.path().join("state");
    let mut sync = WpsSync::open_test_registered(&dir,&fixture_family,&root,&state, &config(&mock, false)).unwrap();
    sync.sync(true).unwrap();
    let team = root.join("Team");
    assert_eq!(std::fs::read(team.join("keep.txt")).unwrap(), data(71, 300));
    assert_eq!(std::fs::read(team.join(".config")).unwrap(), data(75, 64), "extension-only dotfiles must sync");
    assert_eq!(std::fs::read(team.join(".jpg")).unwrap(), data(76, 80), "extension-only dotfiles must sync");
    assert!(team.join("docs").join("guide.txt").exists());
    assert!(!team.join("notes.tmp").exists(), "default *.tmp exclusion must not download remotely");
    assert!(!team.join(".cloudsync-tmp").exists(), "reserved .cloudsync-* remote entries stay cloud-only");
    let baseline = baseline_paths(&state);
    assert!(baseline.iter().any(|p| p == "Team/keep.txt"));
    assert!(baseline.iter().any(|p| p == "Team/.config"));
    assert!(baseline.iter().any(|p| p == "Team/.jpg"));
    assert!(baseline.iter().any(|p| p == "Team/docs/guide.txt"));
    assert!(!baseline.iter().any(|p| p.contains("notes.tmp") || p.contains(".cloudsync-tmp")), "{baseline:?}");
    // A second pass must not turn the skipped remote items into remote deletions.
    sync.sync(true).unwrap();
    assert_eq!(mock.content(temp), data(72, 120));
    assert_eq!(mock.content(hidden), data(74, 90));
    assert_eq!(mock.content(keep), data(71, 300));
    assert_eq!(mock.content(dot_config), data(75, 64));
    assert_eq!(mock.content(dot_jpg), data(76, 80));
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
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
    let root = temp.path().join("workspace");
    let state = temp.path().join("state");
    std::fs::create_dir_all(root.join("Team")).unwrap();
    let file = root.join("Team/local.txt");
    std::fs::write(&file, b"ordinary fixture").unwrap();
    let mut sync = WpsSync::open_test_registered(&temp,&fixture_family,&root,&state, &config(&mock, false)).unwrap();
    let error = sync.sync(true).expect_err("ordinary config must not authorize a mock upload");
    assert!(format!("{error:#}").contains("WPS rapid lookup endpoint unavailable"), "{error:#}");
    assert!(mock.commits().is_empty() && lock(&mock.state).pending.is_empty());
    assert_eq!(std::fs::read(&file).unwrap(), b"ordinary fixture");
    assert!(baseline_paths(&state).is_empty());
}

fn open_drive_test(temp: &tempfile::TempDir, family:&cloudsync::wps::sync::OwnedWpsFixtureFamily, mock: &MockWps, policy: &str) -> WpsSync {
    std::fs::create_dir_all(temp.path().join("state")).unwrap();
    #[cfg(feature = "owned-wps-loopback-fixture")]
    { WpsSync::open_owned_drive_fixture(temp,family, &mock.fixture_listener, false, policy).unwrap() }
    #[cfg(not(feature = "owned-wps-loopback-fixture"))]
    {
        let mut cfg = config(mock, false);
        cfg.options.insert("conflict_policy".into(), policy.into());
        WpsSync::open_test_registered(temp,family,&temp.path().join("workspace"), &temp.path().join("state"), &cfg).unwrap()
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
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
        let root = temp.path().join("workspace");
        std::fs::create_dir(&root).unwrap();
        let mut sync = open_drive_test(&temp,&fixture_family, &mock, policy);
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
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
    let root = temp.path().join("workspace");
    std::fs::create_dir_all(root.join("Team")).unwrap();
    std::fs::write(root.join("Team").join("doc.txt"), &local).unwrap();
    let mut sync = open_drive_test(&temp,&fixture_family, &mock, "local");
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
    let config = Config { processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync, restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None, backend: "wps".into(), options, credentials: BTreeMap::new() };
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
    let local_app_data = temp.path().join("isolated-localappdata");
    std::fs::create_dir_all(&local_app_data).unwrap();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_cloudsync"))
        .args(["--processor-family", "cloudsync", "--desktop-profile", "native-event-hint", "--enroll-processor-family"])
        .arg("wps").arg("--root").arg(&root).arg("--state").arg(&state).arg("--storage").arg(&config_path).arg("--interval").arg("60")
        .env("LOCALAPPDATA", &local_app_data)
        .env_remove("CLOUDSYNC_WPS_COOKIE")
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
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
    let root = temp.path().join("workspace");
    std::fs::create_dir(&root).unwrap();
    let state = temp.path().join("state");
    let mut sync = open_drive_test(&temp,&fixture_family,&mock,"copy");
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
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
    let root = temp.path().join("root");
    std::fs::create_dir(&root).unwrap();
    let state = temp.path().join("state");
    let mut sync = WpsSync::open_test_registered(&temp,&fixture_family,&root,&state, &config(&mock, false)).unwrap();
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
#[cfg(feature="owned-wps-loopback-fixture")]
fn ordinary_upload_ticket_severity_faults_are_distinct_and_never_send_body_before_recovery(){
    use std::fs;
    // Actual ordinary registered owned loopback, no CF or Explorer setup.
    let mock=MockWps::start();let temp=tempfile::tempdir().unwrap();
    let family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
    let root=temp.path().join("workspace");let state=temp.path().join("state");
    fs::create_dir_all(root.join("Team")).unwrap();
    let first=root.join("Team/transient-ticket.bin");let second=root.join("Team/invalid-ticket.bin");
    let first_bytes=data(149,8192);let second_bytes=data(150,8201);
    let mut sync=open_drive_test(&temp,&family,&mock,"copy");
    sync.sync(true).unwrap();
    fs::write(&first,&first_bytes).unwrap();
    let before=mock.ticket_census();
    lock(&mock.state).refuse_ticket_before_allocation=true;
    let transient=sync.sync(true).expect_err("service refusal must not publish");
    assert!(wps365_sdk::client::is_unpublished_upload_error(&transient));
    assert!(wps365_sdk::client::upload_ticket_fault_diagnostic(&transient).is_none());
    let fault=transient.downcast_ref::<wps365_sdk::client::UploadFault>().expect("typed pre-allocation service fault");
    assert_eq!((fault.stage,fault.reason,fault.http),("upload-ticket","service-unavailable",503));
    assert_eq!(mock.ticket_census(),(before.0,before.1,before.2,before.3,before.4,before.5+1));
    assert_eq!(fs::read(&first).unwrap(),first_bytes);
    assert!(!baseline_paths(&state).iter().any(|p|p=="Team/transient-ticket.bin"));
    lock(&mock.state).refuse_ticket_before_allocation=false;
    sync.sync(true).unwrap();
    let after=mock.ticket_census();
    assert_eq!(after.0,before.0+1);assert_eq!(after.1,before.1);assert_eq!(after.2,before.2+1);
    assert_eq!(after.3,before.3+1);assert_eq!(after.4,before.4+1);assert_eq!(after.5,before.5+1);
    fs::write(&second,&second_bytes).unwrap();
    lock(&mock.state).reject_direct_headers=true;
    let invalid=sync.sync(true).expect_err("incompatible ticket contract must not transmit body");
    assert!(wps365_sdk::client::is_pre_upload_ticket_fault(&invalid));
    assert!(wps365_sdk::client::upload_ticket_fault_diagnostic(&invalid).is_some());
    assert_eq!(mock.ticket_census(),(after.0+1,after.1+1,after.2,after.3,after.4,after.5));
    assert_eq!(fs::read(&second).unwrap(),second_bytes);
    assert!(!baseline_paths(&state).iter().any(|p|p=="Team/invalid-ticket.bin"));
    lock(&mock.state).reject_direct_headers=false;
    sync.sync(true).unwrap();sync.sync(true).unwrap();
    let final_census=mock.ticket_census();
    assert_eq!(final_census,(after.0+2,after.1+1,after.2+1,after.3+1,after.4+1,after.5));
    assert_eq!(fs::read(&first).unwrap(),first_bytes);assert_eq!(fs::read(&second).unwrap(),second_bytes);
    assert_eq!(mock.content(mock.commits()[before.3].0),first_bytes);assert_eq!(mock.content(mock.commits()[after.3].0),second_bytes);
    assert!(baseline_paths(&state).iter().any(|p|p=="Team/transient-ticket.bin"));
    assert!(baseline_paths(&state).iter().any(|p|p=="Team/invalid-ticket.bin"));
    assert!(mock.errors().is_empty(),"{:?}",mock.errors());
}

#[test]
#[cfg_attr(not(feature = "owned-wps-loopback-fixture"), ignore = "requires an owned loopback upload listener (--features owned-wps-loopback-fixture)")]
fn upload_commit_metadata_is_verified_before_baseline() {
    let mock = MockWps::start();
    let content = data(98, 777);
    let temp = tempfile::tempdir().unwrap();
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
    let root = temp.path().join("workspace");
    std::fs::create_dir_all(root.join("Team")).unwrap();
    std::fs::write(root.join("Team").join("new.txt"), &content).unwrap();
    let state = temp.path().join("state");
    let mut sync = open_drive_test(&temp,&fixture_family, &mock, "copy");
    mock.set_commit_bad_fsha(true);
    let error = sync.sync(true).unwrap_err();
    assert_eq!(error.root_cause().to_string(), "WPS actual response identity unknown; preserve durable pending");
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
    let mut reopened = open_drive_test(&temp,&fixture_family, &mock, "copy");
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
#[cfg(feature="owned-wps-loopback-fixture")]
fn explicit_upload_clear_does_not_resubmit_identical_content_under_local_policy() {
    let mock=MockWps::start();
    let temp=tempfile::tempdir().unwrap();
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
    let root=temp.path().join("workspace");
    let state=temp.path().join("state");
    std::fs::create_dir_all(root.join("Team")).unwrap();
    let path=root.join("Team").join("image.jpg");
    let bytes=data(39,111111);
    std::fs::write(&path,&bytes).unwrap();
    mock.set_commit_bad_fsha(true);
    let mut sync=open_drive_test(&temp,&fixture_family,&mock,"local");
    sync.sync(true).expect_err("mismatched upload receipt must hold");
    drop(sync);
    assert_eq!(mock.commits().len(),1);
    assert!(baseline_paths(&state).is_empty());
    // Exercise the actual desktop/CLI contract using only this temporary
    // workspace. A displayed digest by itself must never authorize deletion.
    let pending_cli=|command:&str, arguments:&[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_cloudsync"))
            .arg(command).arg("--root").arg(&root).arg("--state").arg(&state)
            .args(arguments).env_remove("CLOUDSYNC_EVENT_PIPE")
            .stdin(std::process::Stdio::null()).output().unwrap()
    };
    let inspect=pending_cli("wps-pending-inspect",&["--json"]);
    assert!(inspect.status.success(),"{:?}",inspect.status);
    let review:serde_json::Value=serde_json::from_slice(&inspect.stdout).unwrap();
    let digest=review["review_digest"].as_str().unwrap();
    assert_eq!(digest.len(),64);
    let denied=pending_cli("wps-pending-clear",&["--kind","all-unconfirmed","--review-digest",digest]);
    assert!(!denied.status.success());
    assert_eq!(cloudsync::wps::sync::inspect_pending_reconciliation(&root,&state).unwrap(),review);
    let db=rusqlite::Connection::open(state.join("wps-sync.db")).unwrap();
    db.execute("INSERT INTO wps_meta(key,value) VALUES('remote_namespace_intent_v1','{}')",[]).unwrap();
    let stale=cloudsync::wps::sync::clear_reviewed_pending_reconciliation(
        &root,&state,"all-unconfirmed",true,Some(digest)).unwrap_err();
    assert!(stale.to_string().contains("changed"),"{stale:#}");
    let current=cloudsync::wps::sync::inspect_pending_reconciliation(&root,&state).unwrap();
    assert_eq!(current["count"],2,"a stale confirmation must leave both records untouched");
    assert_ne!(current["review_digest"],review["review_digest"]);
    db.execute("DELETE FROM wps_meta WHERE key='remote_namespace_intent_v1'",[]).unwrap();
    // A late receipt changes the evidence even if the visible items are
    // identical. A dialog opened earlier must no longer authorize deletion.
    let (key,marker):(String,String)=db.query_row(
        "SELECT key,value FROM wps_meta WHERE key GLOB 'upload_attempt_v1_*'",[],
        |r|Ok((r.get(0)?,r.get(1)?))).unwrap();
    db.execute("UPDATE wps_meta SET value=value||' ' WHERE key=?1",[&key]).unwrap();
    let changed=cloudsync::wps::sync::inspect_pending_reconciliation(&root,&state).unwrap();
    assert_eq!(review["items"],changed["items"]);
    let stale=cloudsync::wps::sync::clear_reviewed_pending_reconciliation(
        &root,&state,"upload-revision",true,Some(digest)).unwrap_err();
    assert!(stale.to_string().contains("changed"),"{stale:#}");
    assert_eq!(db.execute("UPDATE wps_meta SET value=?1 WHERE key=?2",[&marker,&key]).unwrap(),1);
    drop(db);
    let clear=pending_cli("wps-pending-clear",&["--kind","all-unconfirmed","--review-digest",digest,
        "--confirm-user-decision"]);
    assert!(clear.status.success(),"{:?}",clear.status);
    let result:serde_json::Value=serde_json::from_slice(&clear.stdout).unwrap();
    assert_eq!(result["cleared_upload_revisions"],1);
    mock.set_commit_bad_fsha(false);
    lock(&mock.state).omit_current_sha1=true;
    let mut reopened=open_drive_test(&temp,&fixture_family,&mock,"local");
    reopened.sync(true).unwrap();
    reopened.sync(true).unwrap();
    assert_eq!(mock.commits().len(),1,"same version must not be re-submitted");
    assert_eq!(mock.blob_body_downloads(),1,"missing live digest requires one exact readback");
    lock(&mock.state).omit_current_sha1=false;
    assert_eq!(std::fs::read(&path).unwrap(),bytes);
    assert_eq!(mock.content(mock.commits()[0].0),bytes);
    assert!(baseline_paths(&state).iter().any(|p|p=="Team/image.jpg"));
    // A real local change of the same length must still update the object.
    let changed=data(40,111111);
    std::fs::write(&path,&changed).unwrap();
    reopened.sync(true).unwrap();
    assert_eq!(mock.commits().len(),2);
    assert_eq!(mock.content(mock.commits()[0].0),changed);
    assert!(mock.errors().is_empty(),"{:?}",mock.errors());
}

#[test]
fn download_does_not_overwrite_local_edits_made_after_scan() {
    let mock = MockWps::start();
    let base = data(100, 600);
    let remote = data(101, 700);
    let local = data(102, 800);
    let id = mock.add_file(0, "race.txt", &base);
    let temp = tempfile::tempdir().unwrap();
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
    let root = temp.path().join("root");
    std::fs::create_dir(&root).unwrap();
    let state = temp.path().join("state");
    let mut sync = WpsSync::open_test_registered(&temp,&fixture_family,&root,&state, &config(&mock, false)).unwrap();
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

    fn require_cloud_files() {
        assert_eq!(std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref(), Ok("1"), "set CLOUDSYNC_CFAPI_TEST=1");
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
    fn open_upload(temp: &tempfile::TempDir, family:&cloudsync::wps::sync::OwnedWpsFixtureFamily, mock: &MockWps, cloud: bool) -> WpsSync {
        WpsSync::open_owned_drive_fixture(temp,family, &mock.fixture_listener, cloud, "copy").unwrap()
    }

    #[cfg(not(feature = "owned-wps-loopback-fixture"))]
    fn open_upload(temp: &tempfile::TempDir, family:&cloudsync::wps::sync::OwnedWpsFixtureFamily, mock: &MockWps, cloud: bool) -> WpsSync {
        WpsSync::open_test_registered(temp,family,&temp.path().join("workspace"), &temp.path().join("state"), &config(mock, cloud)).unwrap()
    }

    /// The first 32 bytes of a new file show whether it is encrypted or
    /// compressed. Every other request fetches content.
    fn content_requests(mock: &MockWps) -> Vec<BlobRequest> {
        mock.blob_requests().into_iter().filter(|r| r.range.as_deref() != Some("bytes=0-31")).collect()
    }

    /// The command line with its own workspace registry. Every start names a
    /// registered profile; only the first one may create the registration.
    fn cli(app: &Path, profile: &str, first: bool) -> std::process::Command {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_cloudsync"));
        command.env("LOCALAPPDATA", app)
            .env_remove("CLOUDSYNC_WPS_COOKIE")
            .env_remove("CLOUDSYNC_DESKTOP_PROFILE")
            .args(["--processor-family", "cloudsync", "--desktop-profile", profile]);
        if first {
            command.arg("--enroll-processor-family");
        }
        command
    }

    /// One pass of a new on-demand workspace, then the agent is gone.
    fn first_pass(app: &Path, profile: &str, root: &Path, state: &Path, storage: &Path) {
        fs::create_dir(app).unwrap();
        cloudsync::cloud::expose_placeholders().unwrap();
        let output = cli(app, profile, true)
            .arg("wps").arg("--root").arg(root).arg("--state").arg(state).arg("--storage").arg(storage).arg("--once")
            .output().unwrap();
        assert!(output.status.success(), "first pass failed: {}", String::from_utf8_lossy(&output.stderr));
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

    /// Uploaded from here, unchanged, and newer in the cloud. With the version
    /// in the WPS history the placeholder is updated in place; without it the
    /// file first becomes a visible copy.
    #[cfg(feature = "owned-wps-loopback-fixture")]
    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn a_newer_version_of_an_own_upload_arrives_in_an_on_demand_folder() {
        require_cloud_files();
        for forget in [false, true] {
            let mock = MockWps::start();
            let other = mock.add_file(0, "other.txt", b"other");
            let temp = tempfile::tempdir().unwrap();
            let family = cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
            let (root, state) = upload_root(&temp);
            let _cleanup = Cleanup { root: root.clone() };
            let mut sync = open_upload(&temp, &family, &mock, true);
            sync.sync(true).unwrap();
            let mine = root.join("Team/mine.txt");
            fs::write(&mine, data(61, 900)).unwrap();
            sync.sync(true).unwrap();
            assert!(placeholder_clean(&mine, "Team/mine.txt"));
            let id = mock.commits().last().unwrap().0;
            assert_ne!(id, other);
            mock.fixture_update(id, &data(62, 1_200));
            lock(&mock.state).forget_older = forget;
            for pass in 0..2 {
                sync.sync(true).unwrap_or_else(|error| panic!("forget={forget} refresh_pass={pass}: {error:#}"));
            }
            assert!(placeholder_clean(&mine, "Team/mine.txt"), "forget={forget}");
            assert_eq!(fs::read(&mine).unwrap(), data(62, 1_200), "forget={forget}");
            let rows = serde_json::to_value(cloudsync::wps::sync::replaced_versions(&state).unwrap()).unwrap();
            assert_eq!(rows.as_array().unwrap().len(), 1, "{rows}");
            assert_eq!((&rows[0]["in_wps_history"], &rows[0]["finished"]), (&json!(!forget), &json!(true)));
            if forget {
                assert_eq!(fs::read(root.join(rows[0]["kept_at"].as_str().unwrap())).unwrap(), data(61, 900));
            } else {
                assert!(rows[0]["kept_at"].is_null());
            }
            assert_eq!(mock.commits().len(), 1, "the copy is not uploaded");
            assert!(mock.errors().is_empty(), "{:?}", mock.errors());
        }
    }

    #[test]
    #[cfg_attr(not(feature = "owned-wps-loopback-fixture"), ignore = "requires an owned loopback upload listener (--features owned-wps-loopback-fixture)")]
    fn cloud_files_placeholders_hydrate_update_delete_and_conflict() {
        require_cloud_files();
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
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
        let (root, state) = upload_root(&temp);
        let _cleanup = Cleanup { root: root.clone() };
        let mut sync = open_upload(&temp,&fixture_family, &mock, true);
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
        assert!(content_requests(&mock).iter().all(|r| r.file_id == pof_id));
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

    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn wps_detach_restores_offline_placeholders_without_a_running_agent() {
        require_cloud_files();
        let mock = MockWps::start();
        let content = data(21, 5_500);
        mock.add_file(0, "offline.txt", &content);
        let temp = tempfile::tempdir().unwrap();
        let (root, state) = new_root(&temp, "wps-fod-detach");
        let _cleanup = Cleanup { root: root.clone() };
        let cfg = config(&mock, true);
        let config_path = temp.path().join("wps-config.json");
        fs::write(&config_path, serde_json::to_vec(&cfg).unwrap()).unwrap();
        // The agent stops while online-only placeholders remain.
        let app = temp.path().join("app");
        first_pass(&app, "offline-detach", &root, &state, &config_path);
        let offline_path = root.join("Team").join("offline.txt");
        assert!(cloudsync::cloud::is_placeholder(&offline_path));
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&offline_path).unwrap(), Some(0));
        assert!(cloudsync::cloud::owned_root(&root).unwrap());
        let output = cli(&app, "offline-detach", false)
            .arg("wps-detach").arg("--root").arg(&root).arg("--state").arg(&state).arg("--storage").arg(&config_path)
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
        let again = cli(&app, "offline-detach", false)
            .arg("wps-detach").arg("--root").arg(&root).arg("--state").arg(&state).arg("--storage").arg(&config_path)
            .output()
            .unwrap();
        assert!(again.status.success(), "{}", String::from_utf8_lossy(&again.stderr));
        assert!(String::from_utf8_lossy(&again.stdout).contains("DETACH OK"));
    }

    #[cfg(feature = "owned-wps-loopback-fixture")]
    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn wps_renaming_online_only_files_and_folders_downloads_nothing() {
        require_cloud_files();
        let mock = MockWps::start();
        let folder = mock.add_folder(0, "folder");
        let content = data(7, 300_000);
        let file = mock.add_file(0, "file.bin", &content);
        mock.add_file(folder, "inside.zip", &content);
        let other = mock.add_folder(0, "other");
        mock.add_file(other, "inside.zip", &content);
        let temp = tempfile::tempdir().unwrap();
        let family = cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
        let (root, _) = upload_root(&temp);
        let _cleanup = Cleanup { root: root.clone() };
        let team = root.join("Team");
        let mut sync = open_upload(&temp, &family, &mock, true);
        sync.sync(true).unwrap();
        let online = |names: [&str; 3]| for name in names {
            assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&team.join(name)).unwrap(), Some(0), "{name} was downloaded");
        };
        online(["file.bin", "folder/inside.zip", "other/inside.zip"]);
        fs::rename(team.join("file.bin"), team.join("local.bin")).unwrap();
        sync.sync(true).unwrap();
        online(["local.bin", "folder/inside.zip", "other/inside.zip"]);
        assert_eq!(lock(&mock.state).nodes[&file].name, "local.bin");
        for (id, name) in [(file, "cloud.bin"), (folder, "cloud")] {
            let mut state = lock(&mock.state);
            let node = state.nodes.get_mut(&id).unwrap_or_else(|| panic!("{name} lost its cloud item"));
            node.name = name.into();
            node.mtime += 5;
        }
        sync.sync(true).unwrap();
        online(["cloud.bin", "cloud/inside.zip", "other/inside.zip"]);
        fs::rename(team.join("other"), team.join("local")).unwrap();
        sync.sync(true).unwrap();
        online(["cloud.bin", "cloud/inside.zip", "local/inside.zip"]);
        assert!(content_requests(&mock).is_empty(), "{:?}", content_requests(&mock));
        assert!(mock.commits().is_empty());
        sync.detach().unwrap();
        assert_eq!(fs::read(team.join("cloud.bin")).unwrap(), content);
        assert_eq!(fs::read(team.join("cloud/inside.zip")).unwrap(), content);
        assert_eq!(fs::read(team.join("local/inside.zip")).unwrap(), content);
    }

    #[cfg(feature = "owned-wps-loopback-fixture")]
    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn wps_cloud_changes_respect_pinned_edited_and_open_files() {
        require_cloud_files();
        use std::os::windows::fs::MetadataExt;
        const PINNED: u32 = 0x80000;
        let mock = MockWps::start();
        let [pinned, unused, edited, open] = ["pinned.bin", "unused.bin", "edited.bin", "open.bin"]
            .map(|name| mock.add_file(0, name, &data(7, 300_000)));
        let folder = mock.add_folder(0, "folder");
        for name in ["also open.bin", "beside.bin"] { mock.add_file(folder, name, &data(7, 300_000)); }
        let temp = tempfile::tempdir().unwrap();
        let family = cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
        let (root, _) = upload_root(&temp);
        let _cleanup = Cleanup { root: root.clone() };
        let team = root.join("Team");
        let mut sync = open_upload(&temp, &family, &mock, true);
        sync.sync(true).unwrap();
        assert!(std::process::Command::new("attrib.exe").args(["+P", "-U"]).arg(team.join("pinned.bin")).status().unwrap().success());
        sync.sync(true).unwrap();
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&team.join("pinned.bin")).unwrap(), Some(300_000));

        // A pinned file is replaced, downloaded again and stays pinned.
        let newer = data(8, 310_000);
        mock.fixture_update(pinned, &newer);
        sync.sync(true).unwrap();
        sync.sync(true).unwrap();
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&team.join("pinned.bin")).unwrap(), Some(310_000));
        assert_eq!(fs::read(team.join("pinned.bin")).unwrap(), newer);
        assert_ne!(fs::metadata(team.join("pinned.bin")).unwrap().file_attributes() & PINNED, 0);

        // The cloud deletes three files and a folder. What is open waits with
        // the folder around it. Everything else goes in the same pass.
        fs::write(team.join("edited.bin"), b"my edit").unwrap();
        // Downloaded first: what was never here cannot be read after the deletion.
        assert_eq!(fs::read(team.join("open.bin")).unwrap(), data(7, 300_000));
        assert_eq!(fs::read(team.join("folder/also open.bin")).unwrap(), data(7, 300_000));
        let readers = ["open.bin", "folder/also open.bin"].map(|name| fs::File::open(team.join(name)).unwrap());
        for id in [unused, edited, open, folder] { mock.fixture_delete(id); }
        let refused = format!("{:#}", sync.sync(true).expect_err("an open file cannot follow the cloud yet"));
        assert!(refused.contains("open.bin") && refused.contains("0x80070020"), "{refused}");
        assert!(!team.join("unused.bin").exists() && !team.join("folder/beside.bin").exists());
        assert_eq!(fs::read(team.join("folder/also open.bin")).unwrap(), data(7, 300_000));
        assert_eq!(fs::read(team.join("edited.bin")).unwrap(), b"my edit");
        assert_eq!(fs::read(team.join("open.bin")).unwrap(), data(7, 300_000));
        drop(readers);
        sync.sync(true).unwrap();
        assert!(!team.join("open.bin").exists() && !team.join("folder").exists(), "what is no longer open must follow the cloud");
        assert_eq!(fs::read(team.join("edited.bin")).unwrap(), b"my edit");
        sync.detach().unwrap();
    }

    // Every start is a new process, which sees placeholder marks only after it
    // has asked Windows for them. A test inside one process cannot show that.
    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn wps_program_starts_again_and_detaches_with_the_index_inside_the_folder() {
        require_cloud_files();
        let mock = MockWps::start();
        mock.add_file(0, "online.txt", b"stays online until detach");
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("workspace");
        fs::create_dir(&root).unwrap();
        let _cleanup = Cleanup { root: root.clone() };
        let state = root.join(cloudsync::model::WORK).join(cloudsync::model::INTERNAL_INDEX);
        let storage = temp.path().join("wps-config.json");
        fs::write(&storage, serde_json::to_vec(&config(&mock, true)).unwrap()).unwrap();
        let app = temp.path().join("app");
        first_pass(&app, "inside", &root, &state, &storage);
        let file = root.join("Team").join("online.txt");
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&file).unwrap(), Some(0));
        assert!(cloudsync::cloud::excluded_placeholder(&state).unwrap());

        let run = |command: &str, extra: &[&str]| {
            let output = cli(&app, "inside", false).arg(command).arg("--root").arg(&root)
                .arg("--state").arg(&state).arg("--storage").arg(&storage).args(extra).output().unwrap();
            assert!(output.status.success(), "{command}: {}", String::from_utf8_lossy(&output.stderr));
        };
        run("wps", &["--once"]);
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&file).unwrap(), Some(0));
        run("wps-detach", &[]);
        assert!(!cloudsync::cloud::owned_root(&root).unwrap());
        assert_eq!(fs::read(&file).unwrap(), b"stays online until detach");
        assert!(!cloudsync::cloud::is_placeholder(&state) && state.join("wps-sync.db").is_file());
        assert!(mock.errors().is_empty(), "{:?}", mock.errors());
    }

    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn wps_program_turns_on_demand_on_again_after_a_detach() {
        require_cloud_files();
        turns_on_demand_on_again(tempfile::tempdir().unwrap(), true);
        // Windows registers no folder below AppData with Explorer. Files
        // On-Demand works there without it, the first time and every time.
        let local = std::env::var_os("LOCALAPPDATA").unwrap();
        turns_on_demand_on_again(tempfile::Builder::new().prefix("cloudsync-test-").tempdir_in(local).unwrap(), false);
    }

    fn turns_on_demand_on_again(temp: tempfile::TempDir, explorer: bool) {
        let mock = MockWps::start();
        mock.add_file(0, "online.txt", b"kept by the detach");
        let (root, state) = new_root(&temp, "again");
        let _cleanup = Cleanup { root: root.clone() };
        let storage = temp.path().join("wps-config.json");
        fs::write(&storage, serde_json::to_vec(&config(&mock, true)).unwrap()).unwrap();
        let app = temp.path().join("app");
        first_pass(&app, "again", &root, &state, &storage);
        assert_eq!(cloudsync::cloud::explorer_registered(&root).unwrap(), explorer);
        let run = |command: &str, extra: &[&str]| cli(&app, "again", false).arg(command).arg("--root").arg(&root)
            .arg("--state").arg(&state).arg("--storage").arg(&storage).args(extra).output().unwrap();
        let succeeds = |command: &str, extra: &[&str]| {
            let output = run(command, extra);
            assert!(output.status.success(), "{command} {extra:?}: {}", String::from_utf8_lossy(&output.stderr));
        };
        // What the desktop asks before it connects.
        let reconnect = |cloud: &str| {
            let output = std::process::Command::new(env!("CARGO_BIN_EXE_cloudsync")).env("LOCALAPPDATA", &app)
                .args(["workspace-check-reconnect", "--profile", "again", "--root"]).arg(&root).arg("--state").arg(&state).args(["--cloud-files", cloud]).output().unwrap();
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
            String::from_utf8(output.stdout).unwrap()
        };
        assert_eq!([reconnect("true"), reconnect("false")], ["workspace-reconnect-ok-v1", "workspace-reconnect-changes-cloud-v1"]);
        succeeds("wps-detach", &[]);
        assert_eq!([reconnect("true"), reconnect("false")], ["workspace-reconnect-changes-cloud-v1", "workspace-reconnect-ok-v1"]);

        // A start by itself, such as a scheduled one, leaves the files ordinary.
        let refused = run("wps", &["--once"]);
        assert!(!refused.status.success());
        assert!(String::from_utf8_lossy(&refused.stderr).contains("--transition-cloud-mode"), "{}", String::from_utf8_lossy(&refused.stderr));
        let file = root.join("Team").join("online.txt");
        assert!(!cloudsync::cloud::owned_root(&root).unwrap() && !cloudsync::cloud::is_placeholder(&file));

        succeeds("wps", &["--once", "--transition-cloud-mode"]);
        assert_eq!(cloudsync::cloud::explorer_registered(&root).unwrap(), explorer);
        assert!(cloudsync::cloud::owned_root(&root).unwrap() && cloudsync::cloud::is_placeholder(&file));
        succeeds("wps", &["--once"]);
        assert_eq!(fs::read(&file).unwrap(), b"kept by the detach");
        succeeds("wps-detach", &[]);
        assert!(mock.commits().is_empty() && mock.errors().is_empty(), "{:?}", mock.errors());
    }

    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn native_program_turns_on_demand_on_again_after_a_detach() {
        require_cloud_files();
        let temp = tempfile::tempdir().unwrap();
        let [served, served_state, root, app] = ["server", "server-state", "workspace", "app"].map(|name| {
            let dir = temp.path().join(name);
            fs::create_dir(&dir).unwrap();
            dir
        });
        let _cleanup = Cleanup { root: root.clone() };
        fs::write(served.join("online.txt"), b"native").unwrap();
        let token = "native-reconnect-fixture-token";
        let server = cloudsync::server::Server::open(&served, &served_state, token.into()).unwrap();
        let (sender, address) = std::sync::mpsc::channel();
        thread::spawn(move || tokio::runtime::Runtime::new().unwrap().block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            sender.send(format!("http://{}", listener.local_addr().unwrap())).unwrap();
            axum::serve(cloudsync::listener::low_latency(listener), server.router()).await.unwrap();
        }));
        let address = address.recv().unwrap();
        cloudsync::cloud::expose_placeholders().unwrap();
        let state = root.join(cloudsync::model::WORK).join(cloudsync::model::INTERNAL_INDEX);
        let run = |command: &str, first: bool, extra: &[&str]| {
            let output = cli(&app, "native", first).env("CLOUDSYNC_TOKEN", token).arg(command).arg("--root").arg(&root)
                .arg("--state").arg(&state).arg("--server").arg(&address).args(extra).output().unwrap();
            (output.status.success(), String::from_utf8_lossy(&output.stderr).into_owned())
        };
        let on = || cloudsync::cloud::owned_root(&root).unwrap();
        let (ok, error) = run("client", true, &["--cloud-files", "--once"]);
        assert!(ok && on(), "{error}");
        let (ok, error) = run("detach", false, &[]);
        assert!(ok && !on(), "{error}");
        let (ok, error) = run("client", false, &["--cloud-files", "--once"]);
        assert!(!ok && !on() && error.contains("--transition-cloud-mode"), "{error}");
        for extra in [&["--cloud-files", "--once", "--transition-cloud-mode"][..], &["--cloud-files", "--once"]] {
            let (ok, error) = run("client", false, extra);
            assert!(ok && on(), "{extra:?}: {error}");
        }
        let (ok, error) = run("detach", false, &[]);
        assert!(ok && !on(), "{error}");
        assert_eq!(fs::read(root.join("online.txt")).unwrap(), b"native");
    }

    /// Everything a renamed folder can hold, renamed here or in the cloud.
    #[cfg(feature = "owned-wps-loopback-fixture")]
    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn wps_folder_renames_carry_everything_inside() {
        require_cloud_files();
        use std::os::windows::fs::OpenOptionsExt;
        let content = data(7, 300_000);
        for here in [true, false] {
            for state in ["online", "downloaded", "mixed", "edited", "open", "extra", "nested", "empty", "case", "moved", "reused"] {
                let mock = MockWps::start();
                let folder = mock.add_folder(0, "folder");
                let target = mock.add_folder(0, "target");
                let (mut a, mut sub, mut b) = (0, 0, 0);
                if state != "empty" {
                    a = mock.add_file(folder, "a.bin", &content);
                    sub = mock.add_folder(folder, "sub");
                    b = mock.add_file(sub, "b.bin", &content);
                }
                let temp = tempfile::tempdir().unwrap();
                let family = cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
                let (root, _) = upload_root(&temp);
                let _cleanup = Cleanup { root: root.clone() };
                let team = root.join("Team");
                let mut sync = open_upload(&temp, &family, &mock, true);
                sync.sync(true).unwrap();
                let inside = team.join("folder");
                let read: &[&str] = match state { "online" | "nested" | "empty" | "case" | "moved" | "reused" => &[], "mixed" | "edited" => &["a.bin"], _ => &["a.bin", "sub/b.bin"] };
                for name in read { assert_eq!(fs::read(inside.join(name)).unwrap(), content); }
                sync.sync(true).unwrap();
                if state == "edited" { fs::write(inside.join("a.bin"), b"my edit").unwrap(); }
                if state == "extra" { fs::write(inside.join("mine.txt"), b"not synced yet").unwrap(); }
                let new = match state { "case" => "Folder", "moved" => "target/new", _ => "new" };
                let new_sub = if state == "nested" { "newsub" } else { "sub" };
                let open = |path: PathBuf| fs::OpenOptions::new().read(true).share_mode(3).open(path).unwrap();
                let mut holder = None;
                if here {
                    // Right after a download Windows can refuse this for a moment.
                    let started = std::time::Instant::now();
                    while let Err(error) = fs::rename(&inside, team.join(new)) {
                        assert!(started.elapsed().as_secs() < 10, "{state}: {error}");
                        thread::sleep(std::time::Duration::from_millis(50));
                    }
                    if state == "nested" { fs::rename(team.join(new).join("sub"), team.join(new).join(new_sub)).unwrap(); }
                    if state == "reused" { fs::create_dir(&inside).unwrap(); }
                    if state == "open" { holder = Some(open(team.join(new).join("a.bin"))); }
                } else {
                    if state == "moved" { lock(&mock.state).nodes.get_mut(&folder).unwrap().parent_id = target; }
                    mock.fixture_rename(folder, new.rsplit('/').next().unwrap());
                    if state == "nested" { mock.fixture_rename(sub, new_sub); }
                    if state == "reused" { mock.add_folder(0, "folder"); }
                    if state == "open" { holder = Some(open(inside.join("a.bin"))); }
                }
                let requests = content_requests(&mock).len();
                let commits = mock.commits().len();
                let mut passes = Vec::new();
                for pass in 0..5 {
                    if pass == 2 { holder = None; }
                    passes.push(sync.sync(true).err().map(|e| { let e = format!("{e:#}"); e.chars().take(170).collect::<String>() }));
                }
                drop(holder);
                let mut local: Vec<String> = walkdir::WalkDir::new(&team).min_depth(1).into_iter().flatten()
                    .map(|e| e.path().strip_prefix(&team).unwrap().display().to_string().replace('\\', "/")).collect();
                local.sort();
                let (mut cloud, same) = {
                    let st = lock(&mock.state);
                    let name = |mut id: i64| { let mut out = Vec::new(); while let Some(n) = st.nodes.get(&id) { out.push(n.name.clone()); id = n.parent_id; } out.reverse(); out.join("/") };
                    (st.nodes.keys().map(|id| name(*id)).collect::<Vec<_>>(), [folder, a, sub, b].iter().all(|id| *id == 0 || st.nodes.contains_key(id)))
                };
                cloud.sort();
                let edit = (state == "edited").then(|| fs::read(team.join(new).join("a.bin")).ok().as_deref() == Some(b"my edit"));
                let requests = content_requests(&mock).len() - requests;
                let commits = mock.commits().len() - commits;
                let mut expected = vec![new.to_owned(), "target".into()];
                if state != "empty" { expected.extend([format!("{new}/a.bin"), format!("{new}/{new_sub}"), format!("{new}/{new_sub}/b.bin")]); }
                if state == "extra" { expected.push(format!("{new}/mine.txt")); }
                if state == "reused" { expected.push("folder".into()); }
                expected.sort();
                assert_eq!((&local, &cloud), (&expected, &expected), "{here} {state}");
                assert!(same && passes[4].is_none() && mock.errors().is_empty(), "{here} {state}: {passes:?} {:?}", mock.errors());
                assert_eq!((requests, commits), (0, usize::from(matches!(state, "edited" | "extra"))), "{here} {state}");
                assert_ne!(edit, Some(false), "{here} {state}");
                let waited = passes[0].as_ref().is_some_and(|error| error.contains("WPS folder Team/folder keeps its name for now"));
                assert_eq!(waited, !here && state == "open", "{here} {state}: {passes:?}");
                sync.detach().unwrap();
            }
        }
    }

    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn uninstall_preflights_offline_files_before_any_detach() {
        require_cloud_files();
        // Never point the registry at the signed-in desktop. Run this single
        // case in a child with an empty, private LocalAppData.
        let app = std::env::current_dir().unwrap().join("uninstall-test-app");
        if std::env::var_os("CS_UNINSTALL_FIXTURE_CHILD").is_none() {
            let temp = tempfile::tempdir().unwrap();
            let dir = temp.path().canonicalize().unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact","--include-ignored","windows_cloud::uninstall_preflights_offline_files_before_any_detach",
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
        let mock=MockWps::start();
        let cfg=config(&mock,true);
        for profile in ["first","second"] {
            let (root,state) = new_root(&temp,profile);
            let route=cloudsync::processor_family_gate::RegisteredWorkspaceRoute::preflight(
                profile,&root,&state,"wps",true,cloudsync::processor_family::ProcessorFamily::CloudSync,&cfg,true).unwrap();
            drop(route.open(&cfg).unwrap());
        }
        let records = registry.list().unwrap();
        assert_eq!(records.len(),2);
        let first = &records[0];
        let _first_cleanup = Cleanup { root:first.root.clone() };
        let last = &records[1];
        let _cleanup = Cleanup { root:last.root.clone() };

        let a = data(14,6112);
        let b = data(17,8999);
        mock.add_file(0,"a-resident.txt",&a);
        mock.add_file(0,"z-offline.txt",&b);
        let open=|record:&cloudsync::workspaces::Registration|{
            let route=cloudsync::processor_family_gate::RegisteredWorkspaceRoute::preflight(
                &record.profile,&record.root,&record.state,"wps",true,cloudsync::processor_family::ProcessorFamily::CloudSync,&cfg,false).unwrap();
            WpsSync::open_registered(&record.root,&record.state,&cfg,None,route,false,cloudsync::pause_hydration::Policy::Allow)
        };
        let first_file = first.root.join("Team/a-resident.txt");
        let first_other = first.root.join("Team/z-offline.txt");
        let mut first_sync = open(first).unwrap();
        first_sync.sync(true).unwrap();
        assert_eq!(fs::read(&first_file).unwrap(),a);
        assert_eq!(fs::read(&first_other).unwrap(),b);
        drop(first_sync);
        let mut sync = open(last).unwrap();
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
        let sync = open(last).unwrap();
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

    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn wps_detach_cannot_treat_a_lockless_existing_index_as_unstarted() {
        require_cloud_files();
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

    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn wps_detach_unregistered_plain_workspace_refuses_without_metadata() {
        require_cloud_files();
        let mock = MockWps::start();
        let temp = tempfile::tempdir().unwrap();
        let (root,state) = new_root(&temp,"unstarted");
        fs::create_dir(&state).unwrap();
        let cfg = config(&mock, true);
        assert!(cloudsync::wps::detach(&root,&state,&cfg).is_err());
        assert!(!root.join(cloudsync::model::WORK).exists());
        assert_eq!(fs::read_dir(&state).unwrap().count(),0);
        fs::write(state.join("instance.lock"),b"").unwrap();
        assert!(cloudsync::wps::detach(&root,&state,&cfg).is_err());
        assert!(mock.blob_requests().is_empty());
    }

    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn resident_wps_detach_needs_no_online_session_or_new_download() {
        require_cloud_files();
        let mock = MockWps::start();
        let content = data(77, 6831);
        mock.add_file(0, "resident.txt", &content);
        let temp = tempfile::tempdir().unwrap();
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
        let (root, state) = new_root(&temp, "wps-fod-resident-detach");
        let _cleanup = Cleanup { root: root.clone() };
        let cfg = config(&mock, true);
        let mut sync = WpsSync::open_test_registered(&temp,&fixture_family,&root,&state, &cfg).unwrap();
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
            let err = fixture_family.detach_registered_fixture(&temp,&root,&state,&offline).expect_err("detached a busy workspace");
            assert!(format!("{err:#}").contains("workspace or index already in use"), "{err:#}");
            assert!(cloudsync::cloud::owned_root(&root).unwrap());
            assert!(cloudsync::cloud::is_placeholder(&file));
            assert_eq!(mock.blob_requests().len(), downloads);
        }
        fixture_family.detach_registered_fixture(&temp,&root,&state,&offline).unwrap();
        assert!(!cloudsync::cloud::owned_root(&root).unwrap());
        assert!(!cloudsync::cloud::is_placeholder(&file));
        assert_eq!(fs::read(&file).unwrap(), content);
        assert_eq!(mock.blob_requests().len(), downloads);
        assert!(mock.errors().is_empty());
    }

    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn desktop_wps_detach_preflights_profile_and_index_before_hydration() {
        require_cloud_files();
        let mock = MockWps::start();
        let content = data(22, 5_700);
        mock.add_file(0, "preflight.txt", &content);
        let temp = tempfile::tempdir().unwrap();
        let (root, state) = new_root(&temp, "wps-fod-desktop-detach-preflight");
        let _cleanup = Cleanup { root: root.clone() };
        let cfg = config(&mock, true);
        let config_path = temp.path().join("wps-config.json");
        fs::write(&config_path, serde_json::to_vec(&cfg).unwrap()).unwrap();
        // The subprocesses use a private desktop registry, so this lifecycle
        // test cannot inspect or modify the developer's real profile records.
        let local_app_data = temp.path().join("isolated-localappdata");
        let registry = local_app_data.join("CloudSync").join("Workspaces");
        first_pass(&local_app_data, "wps-preflight", &root, &state, &config_path);
        let file = root.join("Team").join("preflight.txt");
        assert!(cloudsync::cloud::is_placeholder(&file));
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&file).unwrap(), Some(0));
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
        assert!(String::from_utf8_lossy(&rejected_index.stderr).contains("registered family physical owner mismatch"), "{}", String::from_utf8_lossy(&rejected_index.stderr));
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
        assert!(String::from_utf8_lossy(&rejected_profile.stderr).contains("registered family unavailable"), "{}", String::from_utf8_lossy(&rejected_profile.stderr));

        // The native detach command must reject a WPS profile before touching
        // its online-only placeholder.
        let native_detach = invoke(&[
            std::ffi::OsStr::new("detach"), desktop, profile,
            std::ffi::OsStr::new("--root"), root.as_os_str(),
            std::ffi::OsStr::new("--state"), state.as_os_str(),
            std::ffi::OsStr::new("--server"), std::ffi::OsStr::new("http://127.0.0.1:9"),
        ]);
        assert!(!native_detach.status.success(), "native detach accepted a WPS profile");
        assert!(String::from_utf8_lossy(&native_detach.stderr).contains("registered runtime kind differs"), "{}", String::from_utf8_lossy(&native_detach.stderr));
        assert!(cloudsync::cloud::owned_root(&root).unwrap());
        assert!(content_requests(&mock).is_empty());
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
        assert!(content_requests(&mock).is_empty());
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
        assert!(content_requests(&mock).is_empty(), "account preflight must not request blobs");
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
        assert!(content_requests(&mock).is_empty(), "scope preflight must not request blobs");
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
        assert!(content_requests(&mock).is_empty(), "revision preflight must not request blobs");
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

    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn wps_agent_run_handles_detach_request_and_restores_files() {
        require_cloud_files();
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
        let launch = |first: bool| cli(&isolated, "detach-request", first)
            .arg("wps").arg("--root").arg(&root).arg("--state").arg(&state).arg("--storage").arg(&config_path).arg("--interval").arg("10")
            .stdout(Stdio::piped()).stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut child = launch(true);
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
        let requests = content_requests(&mock);
        assert!(requests.is_empty(), "content was requested: {requests:?}");
        drop(writer);
        assert_eq!(fs::read(&marker).unwrap(), b"1");
        fs::remove_file(&marker).unwrap();
        let mut child = launch(false);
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
        require_cloud_files();
        let mock = MockWps::start();
        let existing = data(40, 1_200);
        let remote_id = mock.add_file(0, "remote.txt", &existing);
        let temp = tempfile::tempdir().unwrap();
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
        let (root, _state) = upload_root(&temp);
        let _cleanup = Cleanup { root: root.clone() };
        let mut sync = open_upload(&temp,&fixture_family, &mock, true);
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
        // Explorer's release-space action must survive a provider restart.
        // Reopening the download surface must not immediately pin the file
        // again; only a real read is allowed to hydrate it.
        drop(sync);
        let mut sync = open_upload(&temp,&fixture_family, &mock, true);
        sync.sync(true).unwrap();
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&photo_path).unwrap(), Some(0), "restart must preserve online-only residency");
        assert!(placeholder_clean(&photo_path, "Team/photo.jpg"));
        assert_eq!(cloudsync::cloud::shell_read_sync_flags(&photo_path).unwrap().map(|f| f & (0x10 | 0x80 | 0x04)), Some(0));
        assert_eq!(cloudsync::cloud::shell_read_transfer_progress(&photo_path).unwrap(), None);
        // An intentionally online-only item is sparse (1), not locally in-sync
        // (2); the blue cloud remains visible until the user actually reads it.
        assert_eq!(cloudsync::cloud::shell_read_item_properties(&photo_path).unwrap().provider_state, Some(1));
        assert!(!cloudsync::cloud::local_thumbnail_available(&photo_path).unwrap());
        assert!(cloudsync::cloud::is_placeholder(&photo_path));
        assert!(placeholder_clean(&photo_path, "Team/photo.jpg"));
        assert_eq!(fs::read(&photo_path).unwrap(), photo, "online-only placeholder hydrates on read");
        assert!(cloudsync::cloud::placeholder_on_disk_bytes(&photo_path).unwrap().unwrap() > 0);
        assert_eq!(cloudsync::cloud::shell_read_item_properties(&photo_path).unwrap().provider_state, Some(2), "hydration must restore local in-sync state");
        assert!(cloudsync::cloud::local_thumbnail_available(&photo_path).unwrap(),"hydrated file should prefer local thumbnail");
        // Reading an unpinned file must leave it locally available; the periodic
        // reconciler must not immediately send it back online-only.
        let stats = cloudsync::cloud::reconcile_pin_states(&root).unwrap();
        assert_eq!(stats.dehydrated, 0, "freshly hydrated file stays locally available");
        sync.sync(true).unwrap();
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&photo_path).unwrap(), Some(photo.len() as u64), "a read-back file must not be immediately dehydrated after sync resumes");
        assert_eq!(cloudsync::cloud::shell_read_transfer_progress(&photo_path).unwrap(), None);
        // Unpin it again and dehydrate through the reconcile entry point.
        set_attrib(&photo_path, &["-P", "+U"]);
        let stats = cloudsync::cloud::reconcile_pin_states(&root).unwrap();
        eprintln!("CFAPI_CACHE_RECONCILE operation=dehydrate file=photo.jpg stats={stats:?} resident_bytes={:?}",cloudsync::cloud::placeholder_on_disk_bytes(&photo_path).unwrap());
        assert_eq!((stats.dehydrated, stats.errors), (1, 0), "{stats:?}");
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&photo_path).unwrap(), Some(0));
        // Explorer "Always keep on this device" sets Pinned on the still-offline
        // placeholder; reconciliation must hydrate it and keep the pin.
        set_attrib(&photo_path, &["+P", "-U"]);
        assert_eq!(cloudsync::cloud::placeholder_is_pinned(&photo_path).unwrap(), Some(true));
        let stats = cloudsync::cloud::reconcile_pin_states(&root).unwrap();
        eprintln!("CFAPI_CACHE_RECONCILE operation=hydrate file=photo.jpg stats={stats:?} resident_bytes={:?}",cloudsync::cloud::placeholder_on_disk_bytes(&photo_path).unwrap());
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
        eprintln!("CFAPI_CACHE_RECONCILE operation=dehydrate file=document.pdf stats={stats:?} resident_bytes={:?}",cloudsync::cloud::placeholder_on_disk_bytes(&document_path).unwrap());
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
        require_cloud_files();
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
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
        eprintln!("Owned CFAPI status fixture (retained on failure): {}",temp.path().display());
        let (root,state)=upload_root(&temp);
        let id=|p:&Path|cloudsync::cloud::file_id(p).unwrap();
        let temp_id=id(temp.path());let root_id=id(&root);let state_id=id(&state);
        assert!(!cloudsync::cloud::owned_root(&root).unwrap());
        assert!(!cloudsync::cloud::explorer_registered(&root).unwrap());
        let mut sync = open_upload(&temp,&fixture_family, &mock, true);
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
        let excluded_folder=team.join("excluded-folder");
        fs::create_dir(&excluded_folder).unwrap();
        let excluded_child=excluded_folder.join("kept-local.txt");
        let excluded_child_bytes=data(63,3210);
        fs::write(&excluded_child,&excluded_child_bytes).unwrap();
        fs::write(state.join("exclusions.txt"),"path:Team/excluded-remote.bin\npath:Team/first/excluded-local.txt\npath:Team/excluded-folder\n").unwrap();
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
            let shell=cloudsync::cloud::shell_read_item_properties(p).unwrap_or_else(|error|panic!("{label}: Shell properties unavailable: {error:#}"));
            let badges=shell.custom_states.iter().filter(|state|state.id==9001).collect::<Vec<_>>();
            if expected {
                let [badge]=badges.as_slice() else {panic!("{label}: expected exactly one excluded badge: {shell:?}")};
                assert_eq!(badge.value,"已排除","{label}: exclusion label differs");
                assert!(badge.icon_reference.ends_with("CloudSyncDesktop.exe,-231"),"{label}: exclusion icon must use the branded application resource, got {}",badge.icon_reference);
            }else{
                assert!(badges.is_empty(),"{label}: stale exclusion badge remains: {shell:?}");
            }
        };
        assert_eq!(cloudsync::cloud::placeholder_is_excluded(&remote).unwrap(),Some(true));
        check_shell_exclusion(&remote,true,"excluded online-only file");
        assert_eq!(cloudsync::cloud::placeholder_on_disk_bytes(&remote).unwrap(),Some(0),"excluding online-only must not fetch");
        assert_eq!(cloudsync::cloud::placeholder_is_excluded(&local).unwrap(),Some(true));
        check_shell_exclusion(&local,true,"excluded local file");
        assert_eq!(fs::read(&local).unwrap(),bytes);
        assert_eq!(cloudsync::cloud::placeholder_is_excluded(&excluded_folder).unwrap(),Some(true));
        check_shell_exclusion(&excluded_folder,true,"excluded directory");
        assert!(cloudsync::cloud::is_placeholder(&excluded_child)
            &&cloudsync::cloud::placeholder_is_excluded(&excluded_child).unwrap()==Some(true),
            "excluded folder child must retain the exclusion pin");
        assert_eq!(fs::read(&excluded_child).unwrap(),excluded_child_bytes);
        assert!(lock(&mock.state).nodes.values().all(|n|n.name!="kept-local.txt"),"excluded directory child must not upload");
        assert_eq!(mock.blob_requests().len(),blobs);
        assert_eq!(mock.commits().len(),commits,"excluded local file must not upload");
        // Re-including only this folder removes its provider badge and sends
        // its child through the ordinary verified upload path.
        fs::write(state.join("exclusions.txt"),"path:Team/excluded-remote.bin\npath:Team/first/excluded-local.txt\n").unwrap();
        sync.sync(true).unwrap();
        check_shell_exclusion(&excluded_folder,false,"re-included directory");
        assert_eq!(cloudsync::cloud::placeholder_is_excluded(&excluded_folder).unwrap(),Some(false));
        assert!(placeholder_clean(&excluded_child,"Team/excluded-folder/kept-local.txt"));
        assert_eq!(fs::read(&excluded_child).unwrap(),excluded_child_bytes);
        assert_eq!(mock.commits().len(),commits+1,"re-including the folder uploads its child once");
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
        let require_progress_badge=std::env::var("CLOUDSYNC_CFAPI_REQUIRE_PROGRESS_BADGE").as_deref()==Ok("1");
        let progress_badge_seen=Arc::new(AtomicBool::new(false));
        let observed_badge_seen=progress_badge_seen.clone();
        let observer=thread::spawn(move||{
            // Leave time to reconcile and detach before the mock session expires,
            // even when the Shell never publishes the expected progress.
            let until=Instant::now()+Duration::from_secs(if observed_gate.is_some(){45}else{20});
            let mut last=String::new();
            let mut genuine_progress=false;
            #[cfg(windows)]
            let mut standalone_activity=if observed_gate.is_none()
                &&std::env::var("CLOUDSYNC_CFAPI_OBSERVE_ACTIVITY").as_deref()==Ok("1") {
                Some(ActivitySample::new())
            }else{None};
            while Instant::now()<until{
                #[cfg(windows)]
                if let Some(sample)=standalone_activity.as_mut(){sample.sample();}
                let held_before=observed_gate.as_ref().is_some_and(|gate|gate.upload_held.load(Ordering::SeqCst));
                let file=cloudsync::cloud::shell_read_transfer_progress(&observed_file);
                let folder=cloudsync::cloud::shell_read_transfer_progress(&observed_folder);
                let status=format!("file={file:?} folder={folder:?}"); if status!=last{eprintln!("Shell property observer: {status}");last=status;}
                if matches!(file.as_ref(),Ok(Some((done,total))) if *done>0&&*done<*total&&*total==file_total)
                    &&matches!(folder.as_ref(),Ok(Some((done,total))) if *done>0&&*done<*total&&*total==folder_total){
                    genuine_progress=true;
                    if let Ok(shell)=cloudsync::cloud::shell_read_item_properties(&observed_file) {
                        eprintln!("OBSERVE_PROGRESS_SHELL: placeholder_status={:?} provider_state={:?} sync_transfer_status={:?} transfer_progress={:?} fqid_present={} fqid_cloudsync_prefix={} custom_state_ids={:?}",
                            shell.placeholder_status,shell.provider_state,shell.sync_transfer_status,shell.transfer_progress,
                            !shell.custom_provider_fqid.is_empty(),shell.custom_provider_fqid.starts_with("CloudSync!"),
                            shell.custom_states.iter().map(|state|state.id).collect::<Vec<_>>());
                        for badge in shell.custom_states.iter().filter(|state|state.id==9002) {
                            let resource_id=badge.icon_reference.rsplit_once(",-")
                                .and_then(|(_,value)|value.parse::<u32>().ok());
                            eprintln!("OBSERVE_PROGRESS_BADGE: id={} value={:?} resource_id={resource_id:?}",badge.id,badge.value);
                            if badge.value.contains('%')&&resource_id.is_some_and(|id|(250..=259).contains(&id)) {
                                observed_badge_seen.store(true,Ordering::SeqCst);
                            }
                        }
                    }
                    if let Some(gate)=&observed_gate {
                        if held_before&&gate.upload_held.load(Ordering::SeqCst){
                            gate.native_during_hold.store(true,Ordering::SeqCst);
                            eprintln!("OBSERVE_PROGRESS_READY: concurrent genuine intermediate file/folder values");
                            return true;
                        }
                    }else if !require_progress_badge||observed_badge_seen.load(Ordering::SeqCst){
                        #[cfg(windows)]
                        if let Some(sample)=standalone_activity.take(){sample.report("upload-no-gate");}
                        return true;
                    }
                }
                if require_progress_badge&&genuine_progress&&matches!(&file,Ok(None)){break;}
                if genuine_progress&&observed_gate.as_ref().is_some_and(|gate|
                    gate.upload_waited.load(Ordering::SeqCst)&&!gate.upload_held.load(Ordering::SeqCst)){
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
            #[cfg(windows)]
            if let Some(sample)=standalone_activity.take(){sample.report("upload-no-gate");}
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
        for (path,label) in [(&other,"uploaded file"),(&first,"containing folder")] {
            let shell=cloudsync::cloud::shell_read_item_properties(path).unwrap();
            assert!(shell.custom_states.iter().all(|state|state.id!=9002),
                "completed {label} retains upload-progress badge 9002: {shell:?}");
        }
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
        // This directory and its child were observed during ordinary sync;
        // once the last child is removed, the same watcher can safely remove
        // the empty remote directory. Nonempty, unobserved, and out-of-scope
        // deletion cases remain guarded by their dedicated coverage.
        sync.sync(true).unwrap();
        assert!(!second.exists());
        assert_eq!(mock.node_name(second_id), None, "observed empty remote directory should be removed");
        assert!(!baseline_paths(&state).iter().any(|p|p=="Team/second"));
        assert_eq!(fs::read(&local).unwrap(),bytes,"unrelated excluded file remains unchanged");
        assert_eq!(mock.content(remote_id),remote_bytes,"unrelated remote file remains unchanged");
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
        let read_flags=|stage:&str| {
            let flags=cloudsync::cloud::shell_read_sync_flags(&remote).ok().flatten();
            let shell=cloudsync::cloud::shell_read_item_properties(&remote).ok();
            eprintln!("CFAPI_PIN_STATUS stage={stage} flags={flags:?} provider_state={:?} progress={:?} custom_ids={:?}",shell.as_ref().and_then(|value|value.provider_state),shell.as_ref().and_then(|value|value.transfer_progress),shell.as_ref().map(|value|value.custom_states.iter().map(|entry|entry.id).collect::<Vec<_>>()));
            flags
        };
        let reinclude_flags=read_flags("after-reinclusion");
        checkpoint("included");
        checkpoint("close");
        // Pin/release the online-only WPS placeholder through the production
        // async CFAPI path. Reconcile counts advance only after the native
        // completion callback returns success.
        set_attrib(&remote,&["+P","-U"]);
        let pin_before_flags=read_flags("after-pin-before-reconcile");
        let hydrated_result=cloudsync::cloud::reconcile_pin_states(&root);
        let hydrated_bytes_result=cloudsync::cloud::placeholder_on_disk_bytes(&remote);
        let pinned_shell_result=cloudsync::cloud::shell_read_item_properties(&remote);
        read_flags("hydrate-returned-before-read");
        let hydrated=hydrated_result.as_ref().ok().cloned();
        let hydrated_bytes=hydrated_bytes_result.as_ref().ok().copied().flatten();
        let pinned_shell=pinned_shell_result.as_ref().ok().cloned();
        let content_matches=hydrated_bytes==Some(remote_bytes.len() as u64)&&fs::read(&remote).is_ok_and(|bytes|bytes==remote_bytes);
        let read_shell_result=cloudsync::cloud::shell_read_item_properties(&remote);
        let readback_flags=read_flags("after-complete-content-read");
        let readback_shell=read_shell_result.as_ref().ok().cloned();
        let active_mask=0x27|0x10|0x80;
        let settle_flags=|stage:&str,initial:Option<u32>| {
            let started=Instant::now();
            let mut final_flags=read_flags(stage);
            while final_flags.is_some_and(|flags|flags&active_mask!=0)&&started.elapsed()<Duration::from_secs(3) {
                thread::sleep(Duration::from_millis(75));
                final_flags=cloudsync::cloud::shell_read_sync_flags(&remote).ok().flatten();
            }
            eprintln!("CFAPI_PIN_STATUS_SETTLE stage={stage} initial={initial:?} final={final_flags:?} elapsed_ms={} incomplete_initial={} incomplete_final={}",started.elapsed().as_millis(),initial.is_some_and(|flags|flags&0x200!=0),final_flags.is_some_and(|flags|flags&0x200!=0));
            final_flags
        };
        let pinned_settled_flags=settle_flags("hydrate",readback_flags);
        set_attrib(&remote,&["-P","+U"]);
        let release_before_flags=read_flags("after-release-space-before-reconcile");
        let dehydrated_result=cloudsync::cloud::reconcile_pin_states(&root);
        let dehydrated_bytes_result=cloudsync::cloud::placeholder_on_disk_bytes(&remote);
        let release_shell_result=cloudsync::cloud::shell_read_item_properties(&remote);
        let release_return_flags=read_flags("release-space-returned");
        let dehydrated=dehydrated_result.as_ref().ok().cloned();
        let dehydrated_bytes=dehydrated_bytes_result.as_ref().ok().copied().flatten();
        let release_shell=release_shell_result.as_ref().ok().cloned();
        let release_settled_flags=settle_flags("release-space",release_return_flags);
        let detach_result=sync.detach();
        let detached_owned=cloudsync::cloud::owned_root(&root).ok();
        let detached_registered=cloudsync::cloud::explorer_registered(&root).ok();
        let detached_local_plain=!cloudsync::cloud::is_placeholder(&local);
        let detached_local_bytes=fs::read(&local).ok();
        let detached_remote_bytes=fs::read(&remote).ok();
        assert!(detach_result.is_ok(),"normal detach failed after hydrate/release observations: {detach_result:?}");
        assert_eq!(detached_owned,Some(false),"normal detach left CloudSync ownership behind");
        assert_eq!(detached_registered,Some(false),"normal detach left Explorer registration behind");
        assert!(detached_local_plain,"normal detach did not restore the excluded local file");
        assert_eq!(detached_local_bytes,Some(bytes.clone()));
        assert_eq!(detached_remote_bytes,Some(remote_bytes.clone()));
        let hydrated=hydrated.expect("async CFAPI hydrate failed");
        assert_eq!((hydrated.hydrated,hydrated.errors),(1,0),"async CFAPI hydrate did not complete cleanly: {hydrated:?}");
        assert_eq!(hydrated_bytes,Some(remote_bytes.len() as u64));
        assert!(content_matches,"full local bytes after hydration must equal the mock WPS object");
        let pinned_shell=pinned_shell.expect("pinned Shell property read failed");
        let readback_shell=readback_shell.expect("post-read Shell property read failed");
        assert_eq!(pinned_shell.provider_state,Some(3),"pinned files report STORAGEPROVIDERSTATE_PINNED");
        assert_eq!(readback_shell.provider_state,Some(3),"pinned readback must retain STORAGEPROVIDERSTATE_PINNED");
        assert!(pinned_shell.custom_states.is_empty()&&pinned_shell.transfer_progress.is_none(),"pinned hydrated file must have no custom warning or progress: {pinned_shell:?}");
        assert!(readback_shell.custom_states.is_empty()&&readback_shell.transfer_progress.is_none(),"pinned readback must have no custom warning or progress: {readback_shell:?}");
        // A newly requested pin or release can legitimately be queued until
        // reconcile_pin_states services it. Only the completed state must be idle.
        for (stage,flags) in [("pin",pin_before_flags),("release",release_before_flags)] {
            assert!(flags.is_some_and(|value|value&(0x80|0x10)==0),"{stage}: warning/error before reconciliation: {flags:?}");
        }
        for (stage,flags) in [("re-inclusion",reinclude_flags),("after-content-read",pinned_settled_flags)] {
            assert!(flags.is_some_and(|value|value&active_mask==0),"{stage}: active/warning/error flags did not settle within 3s; 0x200 INCOMPLETE is recorded separately: {flags:?}");
        }
        let dehydrated=dehydrated.expect("async CFAPI dehydrate failed");
        assert_eq!((dehydrated.dehydrated,dehydrated.errors),(1,0),"async CFAPI dehydrate did not complete cleanly: {dehydrated:?}");
        assert_eq!(dehydrated_bytes,Some(0));
        let release_shell=release_shell.expect("release-space Shell property read failed");
        assert_eq!(release_shell.provider_state,Some(1),"released file must be sparse/online-only");
        assert!(release_shell.custom_states.is_empty()&&release_shell.transfer_progress.is_none(),"released file must have no custom warning or progress: {release_shell:?}");
        assert!(release_settled_flags.is_some_and(|value|value&active_mask==0),"release-space active flags did not settle within 3s: {release_settled_flags:?}");
        assert!(mock.errors().is_empty(),"{:?}",mock.errors());
        assert!(progress_observed,"expected actual transfer progress in native file/folder Shell property store");
        if require_progress_badge {
            assert!(progress_badge_seen.load(Ordering::SeqCst),
                "resource-verified run did not observe a percent-labeled 9002 badge from CloudSyncDesktop.exe,-250..-259");
        }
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
        // A missing visual acknowledgement is reported as a test failure only
        // after normal detach, so the assertion cannot strand a test root.
        if let Some(gate)=&observation {
            if gate.incomplete.load(Ordering::SeqCst)||!gate.native_during_hold.load(Ordering::SeqCst) {
                panic!("visual upload status was not observed and acknowledged before the bounded gate; native fixture already detached");
            }
        }
        temp.disable_cleanup(false);
    }

    #[cfg(feature="owned-wps-loopback-fixture")]
    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn wps_fod_refreshes_previously_uploaded_exes_before_unrelated_upload_failure() -> anyhow::Result<()> {
        use rusqlite::Connection;
        use std::os::windows::fs::OpenOptionsExt;
        require_cloud_files();
        for hold_read in [false,true] {
            let mock=MockWps::start();
            let mut temp=retained_cloud_status_temp();
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
            eprintln!("Owned pre-FOD executable refresh fixture (read-holder={hold_read}): {}",temp.path().display());
            let (root,state)=upload_root(&temp);
            let team=root.join("Team");
            fs::create_dir(&team)?;
            let first=team.join("legacy-viewer.exe");
            let second=team.join("legacy-indexer.exe");
            let first_bytes=data(143,17_321);
            let second_bytes=data(144,23_017);
            fs::write(&first,&first_bytes)?;
            fs::write(&second,&second_bytes)?;
            let mut old=open_upload(&temp,&fixture_family,&mock,false);
            old.sync(true)?;
            anyhow::ensure!(!cloudsync::cloud::is_placeholder(&first)&&!cloudsync::cloud::is_placeholder(&second),
                "pre-FOD files unexpectedly became placeholders");
            let old_commits=mock.commits().len();
            anyhow::ensure!(old_commits==2,"pre-FOD pass must commit exactly the two EXEs: {old_commits}");
            let db=Connection::open_with_flags(state.join("wps-sync.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            let mut old_ids=Vec::new();
            for (relative,bytes) in [("Team/legacy-viewer.exe",first_bytes.as_slice()),("Team/legacy-indexer.exe",second_bytes.as_slice())] {
                let raw:String=db.query_row("SELECT data FROM wps_base WHERE path=?1",[relative],|row|row.get(0))?;
                let baseline:Value=serde_json::from_str(&raw)?;
                anyhow::ensure!(baseline["hash"]==blake3::hash(bytes).to_hex().to_string()
                    &&baseline["size"]==bytes.len() as u64,"pre-FOD baseline did not retain exact BLAKE3/size: {relative}");
                old_ids.push(baseline["remote_id"].as_i64().ok_or_else(||anyhow::anyhow!("old remote id absent"))?);
            }
            drop(db);
            drop(old);
            anyhow::ensure!(!cloudsync::cloud::owned_root(&root)?&&!cloudsync::cloud::explorer_registered(&root)?,
                "FOD-disabled upload unexpectedly registered a Cloud Files root");
            let failing=team.join("new-upload-fails-once.exe");
            let failing_bytes=data(145,4_097);
            fs::write(&failing,&failing_bytes)?;
            fixture_family.request_cloud_mode_transition(true)?;
            let mut upgraded=open_upload(&temp,&fixture_family,&mock,true);
            let mut read_holder=if hold_read {Some(fs::OpenOptions::new().read(true).share_mode(0x1).open(&first)?)} else {None};
            let test_result=(||->anyhow::Result<()> {
                // Publish stale transfer witnesses only once the upgraded
                // provider is registered and connected, before its first
                // startup reconciliation pass.
                for (path,bytes) in [(&first,&first_bytes),(&second,&second_bytes)] {
                    cloudsync::cloud::shell_transfer_progress(path,3,bytes.len() as u64,true)?;
                    anyhow::ensure!(cloudsync::cloud::shell_read_transfer_progress(path)?.is_some(),"registered provider did not retain stale transfer marker for {}",path.display());
                }
                lock(&mock.state).reject_direct_headers=true;
                let failed=upgraded.sync(true);
                anyhow::ensure!(failed.is_err(),"the unrelated fresh upload should fail once");
                eprintln!("Pre-FOD refresh: read-holder={hold_read}; unrelated upload error={failed:?}");
                for (path,relative,bytes) in [
                    (&first,"Team/legacy-viewer.exe",first_bytes.as_slice()),
                    (&second,"Team/legacy-indexer.exe",second_bytes.as_slice()),
                ] {
                    anyhow::ensure!(cloudsync::cloud::is_placeholder(path)&&placeholder_clean(path,relative),"old file not upgraded to clean WPS placeholder: {relative}");
                    anyhow::ensure!(fs::read(path)?==bytes,"old EXE bytes changed: {relative}");
                    let flags=cloudsync::cloud::shell_read_sync_flags(path)?.ok_or_else(||anyhow::anyhow!("Shell flags unavailable: {relative}"))?;
                    anyhow::ensure!(flags&(0x27|0x10|0x80)==0&&cloudsync::cloud::shell_read_transfer_progress(path)?.is_none(),
                        "stale queued transfer did not clear for {relative}: flags={flags:#x}");
                    let shell=cloudsync::cloud::shell_read_item_properties(path)?;
                    anyhow::ensure!(shell.provider_state==Some(2)&&shell.custom_states.is_empty()&&shell.transfer_progress.is_none(),"old EXE Shell state did not settle: {relative}: {shell:?}");
                }
                anyhow::ensure!(mock.commits().len()==old_commits,"an old EXE was uploaded again before the unrelated failure");
                for (id,bytes) in old_ids.iter().zip([&first_bytes,&second_bytes]) {
                    anyhow::ensure!(mock.content(*id)==*bytes,"pre-FOD remote bytes changed for id {id}");
                }
                drop(read_holder.take());
                lock(&mock.state).reject_direct_headers=false;
                upgraded.sync(true)?;
                anyhow::ensure!(mock.commits().len()==old_commits+1,"retry should commit only the fresh EXE");
                anyhow::ensure!(cloudsync::cloud::is_placeholder(&failing)&&placeholder_clean(&failing,"Team/new-upload-fails-once.exe"),"fresh EXE did not settle after retry");
                anyhow::ensure!(fs::read(&failing)?==failing_bytes,"fresh EXE bytes changed during retry");
                for (id,bytes) in old_ids.iter().zip([&first_bytes,&second_bytes]) {
                    anyhow::ensure!(mock.content(*id)==*bytes,"retry re-uploaded or changed old remote id {id}");
                }
                Ok(())
            })();
            drop(read_holder);
            lock(&mock.state).reject_direct_headers=false;
            let detach_result=upgraded.detach();
            drop(upgraded);
            if let Err(test_error)=test_result {
                if let Err(detach_error)=detach_result {
                    return Err(anyhow::anyhow!("{test_error:#}; normal detach also failed: {detach_error:#}"));
                }
                return Err(test_error);
            }
            detach_result?;
            anyhow::ensure!(!cloudsync::cloud::owned_root(&root)?&&!cloudsync::cloud::explorer_registered(&root)?,"normal detach left pre-FOD fixture registered");
            cloudsync::cloud::ensure_plain_tree(temp.path())?;
            anyhow::ensure!(fs::read(&first)?==first_bytes&&fs::read(&second)?==second_bytes&&fs::read(&failing)?==failing_bytes,
                "normal detach changed synthetic executable bytes");
            temp.disable_cleanup(false);
        }
        Ok(())
    }

    #[cfg(feature="owned-wps-loopback-fixture")]
    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn wps_fod_restart_clears_stale_queue_after_dirty_placeholder_write_and_retrofits_legacy() -> anyhow::Result<()> {
        require_cloud_files();
        let mock=MockWps::start();
        let mut temp=retained_cloud_status_temp();
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
        eprintln!("Owned stale-queue restart fixture (retained on failure): {}",temp.path().display());
        let (root,state)=upload_root(&temp);
        let initial=(cloudsync::cloud::file_id(temp.path())?,cloudsync::cloud::file_id(&root)?,cloudsync::cloud::file_id(&state)?);
        let team=root.join("Team");
        fs::create_dir(&team)?;
        let legacy=team.join("legacy.jpg");
        let legacy_bytes=data(118,234_567);
        fs::write(&legacy,&legacy_bytes)?;

        // The first generation left a clean ordinary file plus a real-hash
        // baseline. The Files-On-Demand upgrade must retrofit it after
        // reopening without a remote upload.
        {
            let mut old=open_upload(&temp,&fixture_family,&mock,false);
            old.sync(true)?;
            anyhow::ensure!(!cloudsync::cloud::is_placeholder(&legacy),"legacy pre-FOD file unexpectedly became a placeholder");
        }
        let commits=mock.commits().len();
        {
            fixture_family.request_cloud_mode_transition(true)?;
            let mut upgraded=open_upload(&temp,&fixture_family,&mock,true);
            upgraded.sync(true)?;
            anyhow::ensure!(cloudsync::cloud::is_placeholder(&legacy)&&placeholder_clean(&legacy,"Team/legacy.jpg"),"ordinary legacy file was not retrofitted as the current WPS placeholder");
            let flags=cloudsync::cloud::shell_read_sync_flags(&legacy)?.ok_or_else(||anyhow::anyhow!("legacy Shell sync status unavailable after retrofit"))?;
            // Shell may retain STS_INCOMPLETE (0x200) on a completed item;
            // it is not itself a blue-cloud/active-transfer indicator. Check
            // the queued/transfer/error/warning bits and the actual provider
            // state below, alongside the badge and byte assertions.
            anyhow::ensure!(flags&(0x27|0x10|0x80)==0,"legacy retrofit left stale active flags: {flags:#x}");
            anyhow::ensure!(cloudsync::cloud::shell_read_transfer_progress(&legacy)?.is_none(),"legacy retrofit left active byte progress");
            let shell=cloudsync::cloud::shell_read_item_properties(&legacy)?;
            anyhow::ensure!(shell.provider_state==Some(2)&&shell.custom_states.is_empty()&&shell.transfer_progress.is_none(),"legacy retrofit did not settle the Shell item: {shell:?}");
            anyhow::ensure!(fs::read(&legacy)?==legacy_bytes,"legacy retrofit changed local bytes");
            anyhow::ensure!(mock.commits().len()==commits,"retrofit must not issue another remote commit");
            upgraded.detach()?;
        }
        anyhow::ensure!(!cloudsync::cloud::owned_root(&root)?&&!cloudsync::cloud::explorer_registered(&root)?);

        // A separately opened CFAPI provider now exercises the interrupted
        // dirty-placeholder path, including the case where the placeholder's
        // in-sync state was cleared by a local write. Restoring the exact
        // verified bytes must settle the stale queue without another upload.
        let stable_id=mock.add_file(0,"restart.jpg",&data(119,17));
        let restart=root.join("Team").join("restart.jpg");
        // Add the remote fixture before opening the provider so the first
        // attach creates a normal in-sync Cloud Files placeholder.
        let restart_bytes=mock.content(stable_id);
        // Detaching recorded ordinary files; on-demand needs the explicit change back.
        fixture_family.request_cloud_mode_transition(true)?;
        let mut sync=open_upload(&temp,&fixture_family,&mock,true);
        sync.sync(true)?;
        anyhow::ensure!(placeholder_clean(&restart,"Team/restart.jpg"),"restart fixture did not start in sync");
        // Establish residency while the provider and loopback listener are
        // active. A later local edit must start from verified bytes, never
        // rely on a stopped provider to satisfy an implicit hydration read.
        anyhow::ensure!(fs::read(&restart)?==restart_bytes,"restart placeholder did not hydrate to its verified remote bytes while connected");
        anyhow::ensure!(cloudsync::cloud::placeholder_on_disk_bytes(&restart)?==Some(restart_bytes.len() as u64),
            "restart fixture must be fully resident before the provider is dropped");
        let before_commits=mock.commits().len();
        drop(sync);
        let edited=data(120,restart_bytes.len());
        fs::write(&restart,&edited)?;
        fs::write(&restart,&restart_bytes)?;
        anyhow::ensure!(cloudsync::cloud::is_placeholder(&restart),"local edit unexpectedly replaced the owned placeholder");
        cloudsync::cloud::shell_transfer_progress(&restart,3,restart_bytes.len() as u64,true)?;
        let before=cloudsync::cloud::shell_read_item_properties(&restart)?;
        anyhow::ensure!(before.transfer_progress.is_some(),"dirty placeholder did not retain an interrupted Shell transfer");
        let mut reopened=open_upload(&temp,&fixture_family,&mock,true);
        reopened.sync(true)?;
        anyhow::ensure!(placeholder_clean(&restart,"Team/restart.jpg"),"restart did not restore the verified placeholder identity");
        let flags=cloudsync::cloud::shell_read_sync_flags(&restart)?.ok_or_else(||anyhow::anyhow!("restarted Shell sync status unavailable"))?;
        anyhow::ensure!(flags&(0x27|0x10|0x80)==0,"reopened provider left stale active flags: {flags:#x}");
        anyhow::ensure!(cloudsync::cloud::shell_read_transfer_progress(&restart)?.is_none(),"reopened provider left transfer progress");
        let shell=cloudsync::cloud::shell_read_item_properties(&restart)?;
        anyhow::ensure!(shell.provider_state==Some(2)&&shell.custom_states.is_empty()&&shell.transfer_progress.is_none(),"restarted placeholder did not settle to the normal Shell state: {shell:?}");
        anyhow::ensure!(fs::read(&restart)?==restart_bytes,"restart changed verified bytes");
        anyhow::ensure!(mock.commits().len()==before_commits,"restart recovery re-uploaded unchanged content");
        anyhow::ensure!(mock.content(stable_id)==restart_bytes,"restart changed the loopback remote bytes");
        anyhow::ensure!(cloudsync::cloud::file_id(temp.path())?==initial.0&&cloudsync::cloud::file_id(&root)?==initial.1&&cloudsync::cloud::file_id(&state)?==initial.2,"owned fixture identity changed");
        reopened.detach()?;
        drop(reopened);
        anyhow::ensure!(!cloudsync::cloud::owned_root(&root)?&&!cloudsync::cloud::explorer_registered(&root)?,"normal provider detach left the owned fixture registered");
        cloudsync::cloud::ensure_plain_tree(temp.path())?;
        anyhow::ensure!(fs::read(&legacy)?==legacy_bytes&&fs::read(&restart)?==restart_bytes);
        anyhow::ensure!(mock.errors().is_empty(),"loopback mock reported errors: {:?}",mock.errors());
        temp.disable_cleanup(false);
        Ok(())
    }

    #[cfg(feature="owned-wps-loopback-fixture")]
    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn wps_fod_restart_repairs_old_exe_keys_and_same_version_legacy_receipt_before_peer_failure() -> anyhow::Result<()> {
        use anyhow::Context;
        use rusqlite::{params, Connection};
        require_cloud_files();

        let mock=MockWps::start();
        let mut temp=retained_cloud_status_temp();
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
        eprintln!("Owned old-EXE startup reconciliation fixture (retained on failure): {}",temp.path().display());
        let (root,state)=upload_root(&temp);
        let team=root.join("Team");
        fs::create_dir(&team)?;
        let receipt_exe=team.join("legacy-receipt.exe");
        let key_exe=team.join("legacy-key.exe");
        let receipt_bytes=data(151,31_337);
        let key_bytes=data(152,42_019);
        fs::write(&receipt_exe,&receipt_bytes)?;
        fs::write(&key_exe,&key_bytes)?;

        // Seed ordinary pre-FOD BLAKE3 baselines and real loopback WPS objects.
        {
            let mut old=open_upload(&temp,&fixture_family,&mock,false);
            old.sync(true)?;
        }
        let original_commits=mock.commits();
        anyhow::ensure!(original_commits.len()==2,"pre-FOD seed should upload exactly two EXEs: {original_commits:?}");
        let receipt_id=original_commits.iter().find(|(_,name,_)|name=="legacy-receipt.exe")
            .map(|(id,_,_)|*id).context("receipt EXE seed missing")?;
        let key_id=original_commits.iter().find(|(_,name,_)|name=="legacy-key.exe")
            .map(|(id,_,_)|*id).context("key EXE seed missing")?;
        let before_upgrade=Connection::open_with_flags(state.join("wps-sync.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        for (relative,bytes) in [("Team/legacy-receipt.exe",receipt_bytes.as_slice()),("Team/legacy-key.exe",key_bytes.as_slice())] {
            let raw:String=before_upgrade.query_row("SELECT data FROM wps_base WHERE path=?1",[relative],|r|r.get(0))?;
            let base:Value=serde_json::from_str(&raw)?;
            anyhow::ensure!(base["hash"]==blake3::hash(bytes).to_hex().to_string()
                &&base["fsha"]==sha1_hex(bytes)&&base["size"]==bytes.len() as u64,
                "pre-FOD baseline lost exact local hash, WPS fsha, or size for {relative}: {base}");
        }
        drop(before_upgrade);

        // Reproduce the machine's legacy startup shape: files are still
        // ordinary local files, but their saved hash is the synthetic WPS
        // identity. Their bytes and WPS fsha remain unchanged. One old journal
        // has an empty local key; its sibling has a stale nonempty key.
        fs::write(&receipt_exe,&receipt_bytes)?;
        fs::write(&key_exe,&key_bytes)?;
        let db=Connection::open(state.join("wps-sync.db"))?;
        let mut receipt_raw:String=db.query_row("SELECT data FROM wps_base WHERE path='Team/legacy-receipt.exe'",[],|r|r.get(0))?;
        let mut receipt_base:Value=serde_json::from_str(&receipt_raw)?;
        let expected_parent=receipt_base["parent_id"].as_i64().context("receipt EXE baseline parent missing")?;
        let expected_version=receipt_base["fver"].as_i64().context("receipt EXE baseline version missing")?;
        let receipt_fsha=receipt_base["fsha"].as_str().context("receipt EXE fsha missing")?.to_owned();
        anyhow::ensure!(receipt_base["remote_id"]==receipt_id&&expected_version>0,
            "same-version test requires the exact current remote object and version: {receipt_base}");
        let receipt_identity=wps365_sdk::client::WpsIdentity::synthetic_hash(GROUP,receipt_id,expected_version,
            receipt_bytes.len() as u64,&receipt_fsha);
        receipt_base["hash"]=json!(receipt_identity);
        receipt_base["local_file_key"]=json!("");
        receipt_raw=serde_json::to_string(&receipt_base)?;
        db.execute("UPDATE wps_base SET data=?1 WHERE path='Team/legacy-receipt.exe'",[receipt_raw])?;
        let mut key_raw:String=db.query_row("SELECT data FROM wps_base WHERE path='Team/legacy-key.exe'",[],|r|r.get(0))?;
        let mut key_base:Value=serde_json::from_str(&key_raw)?;
        let key_version=key_base["fver"].as_i64().context("key EXE baseline version missing")?;
        anyhow::ensure!(key_base["remote_id"]==key_id&&key_version>0,
            "stale-key test requires the exact current remote object and version: {key_base}");
        key_base["hash"]=json!(wps365_sdk::client::WpsIdentity::synthetic_hash(GROUP,key_id,key_version,
            key_bytes.len() as u64,key_base["fsha"].as_str().context("key EXE fsha missing")?));
        key_base["local_file_key"]=json!("fixture-stale-file-key");
        key_raw=serde_json::to_string(&key_base)?;
        db.execute("UPDATE wps_base SET data=?1 WHERE path='Team/legacy-key.exe'",[key_raw])?;

        const LEGACY_REVISION:&str="9d6c4a2e8f104b73a5c9012e6d8f4b10";
        let archive_dir=state.join("wps-upload-history-v1");
        if !archive_dir.exists() {
            cloudsync_base::managed_local_security::create_private(&archive_dir)?;
        }
        let archive=archive_dir.join(format!("{LEGACY_REVISION}.revision"));
        fs::write(&archive,&receipt_bytes)?;
        db.execute("INSERT INTO wps_upload_revision(id,path,group_id,parent_id,remote_name,expected_id,expected_ver,hash,size,confirmed_id,confirmed_ver)
                    VALUES(?1,'Team/legacy-receipt.exe',?2,?3,'legacy-receipt.exe',?4,?5,?6,?7,NULL,NULL)",
            params![LEGACY_REVISION,GROUP,expected_parent,receipt_id,expected_version,
                blake3::hash(&receipt_bytes).to_hex().to_string(),receipt_bytes.len() as u64])?;
        let marker:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM wps_meta WHERE key=?1)",
            [format!("upload_attempt_v1_{LEGACY_REVISION}")],|r|r.get(0))?;
        anyhow::ensure!(!marker,"legacy test row must not have a newer upload-attempt marker");
        drop(db);
        anyhow::ensure!(fs::read(&archive)?==receipt_bytes&&sha1_hex(&fs::read(&archive)?)==receipt_fsha,
            "legacy journal archive must exactly match the current EXE and WPS fsha");
        anyhow::ensure!(mock.content(receipt_id)==receipt_bytes&&mock.content(key_id)==key_bytes,
            "loopback objects changed before restart");

        let failing=team.join("unrelated-upload-fails-once.exe");
        let failing_bytes=data(153,5_013);
        fs::write(&failing,&failing_bytes)?;
        fixture_family.request_cloud_mode_transition(true)?;
        let mut reopened=open_upload(&temp,&fixture_family,&mock,true);
        let mut event_pipe_lease:Option<wps_repair_pipe::EventPipeLease>=None;
        let test_result=(||->anyhow::Result<()> {
            // The provider is now connected while the original EXEs remain
            // ordinary and resident. Publish stale Shell transfer witnesses
            // before its first restart reconciliation pass.
            for (path,size) in [(&receipt_exe,receipt_bytes.len()),(&key_exe,key_bytes.len())] {
                cloudsync::cloud::shell_transfer_progress(path,3,size as u64,true)?;
                anyhow::ensure!(cloudsync::cloud::shell_read_transfer_progress(path)?.is_some(),
                    "connected provider did not retain stale marker for {}",path.display());
            }
            lock(&mock.state).reject_direct_headers=true;
            let reads_before=mock.blob_body_downloads();
            let activities=Arc::new(Mutex::new(Vec::<Value>::new()));
            let sync_error=Arc::new(AtomicBool::new(false));
            let captured=Arc::clone(&activities);
            let captured_error=Arc::clone(&sync_error);
            event_pipe_lease=Some(wps_repair_pipe::watch_with_timeout_keep_pipe(&mut reopened,&state,Duration::from_secs(30),move |kind,value| {
                if kind==cloudsync::sync_protocol::EventKind::Activity {
                    captured.lock().unwrap().push(value.clone());
                }
                if kind==cloudsync::sync_protocol::EventKind::SyncError {
                    captured_error.store(true,Ordering::SeqCst);
                }
                kind==cloudsync::sync_protocol::EventKind::SyncError
                    || (kind==cloudsync::sync_protocol::EventKind::SyncLifecycle && value["event"]=="sync_ok")
            }));
            let activity_rows=activities.lock().unwrap().clone();
            let full_reads=mock.blob_body_downloads()-reads_before;
            anyhow::ensure!(sync_error.load(Ordering::SeqCst),"unrelated new EXE failure did not produce a SyncError event");

            for (path,relative,bytes) in [
                (&receipt_exe,"Team/legacy-receipt.exe",receipt_bytes.as_slice()),
                (&key_exe,"Team/legacy-key.exe",key_bytes.as_slice()),
            ] {
                anyhow::ensure!(placeholder_clean(path,relative)&&fs::read(path)?==bytes,
                    "old EXE did not settle as the exact resident placeholder: {relative}");
                let flags=cloudsync::cloud::shell_read_sync_flags(path)?.ok_or_else(||anyhow::anyhow!("Shell flags absent: {relative}"))?;
                anyhow::ensure!(flags&(0x27|0x10|0x80)==0&&cloudsync::cloud::shell_read_transfer_progress(path)?.is_none(),
                    "old EXE retained queued, warning/error, or transfer state: {relative}; flags={flags:#x}");
                let shell=cloudsync::cloud::shell_read_item_properties(path)?;
                anyhow::ensure!(shell.provider_state==Some(2)&&shell.custom_states.is_empty()&&shell.transfer_progress.is_none(),
                    "old EXE Shell state did not settle: {relative}: {shell:?}");
            }
            anyhow::ensure!(mock.commits().len()==2,"startup reconciliation uploaded an old EXE before the unrelated failure: {:?}",mock.commits());
            anyhow::ensure!(!placeholder_clean(&failing,"Team/unrelated-upload-fails-once.exe"),
                "the unrelated upload unexpectedly completed during the failure pass");
            let failed_flags=cloudsync::cloud::shell_read_sync_flags(&failing)?.ok_or_else(||anyhow::anyhow!("unrelated failed upload Shell flags unavailable"))?;
            anyhow::ensure!(failed_flags&0x10!=0,"unrelated EXE failure did not retain its error state: {failed_flags:#x}");
            anyhow::ensure!(mock.content(receipt_id)==receipt_bytes&&mock.content(key_id)==key_bytes,
                "old WPS objects changed during startup");
            anyhow::ensure!(full_reads==1,"same-version legacy pending row must use one full readback, got {full_reads}");
            let pending:i64=Connection::open_with_flags(state.join("wps-sync.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?
                .query_row("SELECT COUNT(*) FROM wps_upload_revision WHERE confirmed_id IS NULL OR confirmed_ver IS NULL",[],|r|r.get(0))?;
            anyhow::ensure!(pending==0,"verified same-version legacy row was not converted to observed provenance");
            let verified_count=activity_rows.iter().filter(|v|v["path"]=="Team/legacy-receipt.exe"
                &&v["action"]=="wps-upload-verified").count();
            anyhow::ensure!(verified_count==1,"legacy same-version readback should emit one verified-observation event, got {verified_count}: {activity_rows:?}");
            anyhow::ensure!(activity_rows.iter().filter(|v|v["path"]=="Team/legacy-receipt.exe")
                    .all(|v|v["action"]=="wps-upload-verified"),
                "old EXE emitted a false upload activity: {activity_rows:?}");
            anyhow::ensure!(activity_rows.iter().all(|v|v["path"]!="Team/legacy-key.exe"),
                "key-only Explorer repair emitted transfer activity: {activity_rows:?}");
            Ok(())
        })();
        lock(&mock.state).reject_direct_headers=false;
        match test_result {
            Ok(())=>{},
            Err(error)=>{
                let detach=reopened.detach();
                drop(reopened);
                drop(event_pipe_lease.take());
                return match detach {Ok(())=>Err(error),Err(detach_error)=>Err(anyhow::anyhow!("{error:#}; normal detach also failed: {detach_error:#}"))};
            }
        }
        let retry=reopened.sync(true);
        let retry_settled=placeholder_clean(&failing,"Team/unrelated-upload-fails-once.exe")&&fs::read(&failing)?==failing_bytes;
        let before_detach=reopened.detach();
        drop(reopened);
        drop(event_pipe_lease.take());
        before_detach?;
        retry?;
        anyhow::ensure!(mock.commits().len()==3,"retry should upload exactly the unrelated new EXE");
        let committed=mock.commits();
        anyhow::ensure!(committed.iter().filter(|(_,name,_)|name=="legacy-receipt.exe"||name=="legacy-key.exe").count()==2,
            "retry re-uploaded an old EXE: {committed:?}");
        anyhow::ensure!(mock.commits().last().is_some_and(|(_,name,_)|name=="unrelated-upload-fails-once.exe"),
            "successful retry did not upload only the unrelated EXE: {committed:?}");
        anyhow::ensure!(retry_settled,
            "unrelated EXE did not settle as the exact placeholder before normal detach");
        anyhow::ensure!(!cloudsync::cloud::is_placeholder(&failing)&&fs::read(&failing)?==failing_bytes,
            "normal detach did not restore the exact unrelated EXE bytes");
        anyhow::ensure!(!cloudsync::cloud::owned_root(&root)?&&!cloudsync::cloud::explorer_registered(&root)?,
            "normal provider detach left the v12 fixture registered");
        cloudsync::cloud::ensure_plain_tree(temp.path())?;
        anyhow::ensure!(fs::read(&receipt_exe)?==receipt_bytes&&fs::read(&key_exe)?==key_bytes&&fs::read(&failing)?==failing_bytes,
            "normal detach changed synthetic EXE bytes");
        anyhow::ensure!(mock.errors().is_empty(),"loopback mock errors: {:?}",mock.errors());
        temp.disable_cleanup(false);
        Ok(())
    }

    #[cfg(feature="owned-wps-loopback-fixture")]
    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn wps_fod_restart_repairs_unsynced_directory_chain_without_reupload() -> anyhow::Result<()> {
        require_cloud_files();
        use std::os::windows::{fs::OpenOptionsExt,io::AsRawHandle};
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS,FILE_FLAG_OPEN_REPARSE_POINT,FILE_READ_ATTRIBUTES,FILE_SHARE_DELETE,FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_WRITE_ATTRIBUTES,WRITE_DAC};
        #[link(name="cldapi")]
        unsafe extern "system" { fn CfSetInSyncState(handle:windows_sys::Win32::Foundation::HANDLE,state:i32,flags:u32,usn:*mut i64)->i32; }
        let mark_not_in_sync=|path:&Path|->anyhow::Result<()> {
            let file=std::fs::OpenOptions::new().read(true).write(true)
                .access_mode(FILE_READ_ATTRIBUTES|FILE_WRITE_ATTRIBUTES|WRITE_DAC)
                .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS).open(path)?;
            let hr=unsafe{CfSetInSyncState(file.as_raw_handle() as _,0,0,std::ptr::null_mut())};
            anyhow::ensure!(hr>=0,"CfSetInSyncState(NOT_IN_SYNC) failed: 0x{:08X}",hr as u32);Ok(())
        };
        let mock=MockWps::start();
        let online_bytes=data(174,8192);mock.add_file(0,"online-only.bin",&online_bytes);
        let mut temp=retained_cloud_status_temp();
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
        eprintln!("Owned directory-chain fixture (retained on failure): {}",temp.path().display());
        let (root,state)=upload_root(&temp);let team=root.join("Team");
        let branch_a=team.join("branch-a");let branch_b=team.join("branch-b");
        fs::create_dir_all(&branch_a)?;fs::create_dir_all(&branch_b)?;
        let a=branch_a.join("a.exe");let a_bytes=data(171,4097);fs::write(&a,&a_bytes)?;
        let b=branch_b.join("b.exe");let b_bytes=data(172,6171);fs::write(&b,&b_bytes)?;
        let excluded=branch_b.join("excluded-local.txt");let excluded_bytes=data(173,3333);fs::write(&excluded,&excluded_bytes)?;
        fs::write(state.join("exclusions.txt"),"path:Team/branch-b/excluded-local.txt\n")?;
        let mut sync=open_upload(&temp,&fixture_family,&mock,true);
        if let Err(error)=sync.sync(true){let detach=sync.detach();anyhow::ensure!(detach.is_ok(),"initial sync failed ({error:#}) and normal detach failed: {detach:?}");return Err(error.into());}
        let setup_files_clean=placeholder_clean(&a,"Team/branch-a/a.exe")&&placeholder_clean(&b,"Team/branch-b/b.exe");
        let excluded_shell=cloudsync::cloud::shell_read_item_properties(&excluded).ok();
        let excluded_flags=cloudsync::cloud::shell_read_sync_flags(&excluded).ok().flatten();
        let excluded_state=cloudsync::cloud::placeholder_is_excluded(&excluded).ok().flatten();
        let excluded_bytes_before=fs::read(&excluded).ok();
        let excluded_not_uploaded=lock(&mock.state).nodes.values().all(|node|node.name!="excluded-local.txt");
        eprintln!("V12_DIRECTORY_EXCLUDED state={excluded_state:?} flags={excluded_flags:?} custom_ids={:?} bytes_match={} remote_absent={excluded_not_uploaded}",excluded_shell.as_ref().map(|shell|shell.custom_states.iter().map(|item|item.id).collect::<Vec<_>>()),excluded_bytes_before.as_deref()==Some(excluded_bytes.as_slice()));
        let online=team.join("online-only.bin");
        let online_resident_before=cloudsync::cloud::placeholder_on_disk_bytes(&online).ok().flatten();
        let commits=mock.commits().len();let aid=cloudsync::cloud::file_id(&a)?;let bid=cloudsync::cloud::file_id(&b)?;
        let blobs_before_restart=mock.blob_requests().len();
        let progress_set=(cloudsync::cloud::shell_transfer_progress(&team,25,100,true),cloudsync::cloud::shell_transfer_progress(&branch_a,30,100,true),cloudsync::cloud::shell_transfer_progress(&branch_b,40,100,true));
        // The Shell projects the volatile tuple only once CFAPI marks the
        // directory dirty. Probe the native bit separately from Explorer's
        // choice of a cloud (online children) or checkmark (resident) icon.
        let native_synced = |path:&Path| -> Option<bool> {
            use std::os::windows::ffi::OsStrExt;
            unsafe extern "C" {
                fn cs_query(p:*const u16,b:*mut u8,cap:u32,len:*mut u32,state:*mut i32,
                    size:*mut u64,on_disk:*mut u64,pinned:*mut i32)->i32;
            }
            let w:Vec<u16>=path.as_os_str().encode_wide().chain(Some(0)).collect();
            let mut identity=[0u8;4096];
            let (mut n,mut state,mut size,mut disk,mut pin)=(0,0,0,0,0);
            let hr=unsafe{cs_query(w.as_ptr(),identity.as_mut_ptr(),identity.len() as u32,
                &mut n,&mut state,&mut size,&mut disk,&mut pin)};
            (hr==0 && n>0 && pin!=3).then_some(state==1)
        };
        let native_chain=|| [native_synced(&team),native_synced(&branch_a),native_synced(&branch_b)];
        let mark_sample=|stage:&str,path:&Path|{
            let flags=cloudsync::cloud::shell_read_sync_flags(path).ok().flatten();let shell=cloudsync::cloud::shell_read_item_properties(path).ok();
            eprintln!("V12_DIRECTORY_CHAIN stage={stage} path={} flags={flags:?} provider_state={:?} progress={:?}",path.strip_prefix(&root).unwrap_or(path).display(),shell.as_ref().and_then(|x|x.provider_state),shell.as_ref().and_then(|x|x.transfer_progress));(flags,shell)
        };
        let injected=(mark_not_in_sync(&branch_a),mark_not_in_sync(&branch_b),mark_not_in_sync(&team));
        let dirty_a=mark_sample("branch-a-not-in-sync",&branch_a);let dirty_b=mark_sample("branch-b-not-in-sync",&branch_b);let dirty_team=mark_sample("Team-not-in-sync",&team);
        let progress_before=[&dirty_team,&dirty_a,&dirty_b].map(|sample|sample.1.as_ref().and_then(|s|s.transfer_progress));
        let native_dirty=native_chain();
        drop(sync);let mut restarted=open_upload(&temp,&fixture_family,&mock,true);let restart_result=restarted.sync(true);
        let active=0x27|0x10|0x80|0x100|0x8;
        let settle=|stage:&str,path:&Path|{
            let start=Instant::now();let mut flags=cloudsync::cloud::shell_read_sync_flags(path).ok().flatten();
            while flags.is_some_and(|value|value&active!=0)&&start.elapsed()<Duration::from_secs(3){thread::sleep(Duration::from_millis(75));flags=cloudsync::cloud::shell_read_sync_flags(path).ok().flatten();}
            let shell=cloudsync::cloud::shell_read_item_properties(path).ok();eprintln!("V12_DIRECTORY_CHAIN_SETTLED stage={stage} path={} flags={flags:?} provider_state={:?} progress={:?} elapsed_ms={} incomplete={}",path.strip_prefix(&root).unwrap_or(path).display(),shell.as_ref().and_then(|x|x.provider_state),shell.as_ref().and_then(|x|x.transfer_progress),start.elapsed().as_millis(),flags.is_some_and(|value|value&0x200!=0));(flags,shell)
        };
        let fixed_a=settle("restart",&branch_a);let fixed_b=settle("restart",&branch_b);let fixed_team=settle("restart",&team);
        let native_fixed=native_chain();
        eprintln!("V12_DIRECTORY_CFAPI before={native_dirty:?} after={native_fixed:?}");
        // Launch the same read-only snapshot path as the media companion
        // while the real Cloud Files provider owns its DB and workspace lock.
        // Only this opt-in process may set the sentinel. No sidecar or server
        // is started, no account is loaded and no service port is opened.
        let media_view = if std::env::var("CLOUDSYNC_CFAPI_MEDIA_VIEW").as_deref() == Ok("1") {
            (|| -> anyhow::Result<()> {
                anyhow::ensure!(std::env::var("CLOUDSYNC_WPS_STORAGE").as_deref() == Ok("__cloudsync_owned_readonly_media_test__"),
                    "use only the isolated media-view sentinel");
                let view = cloudsync::server::Server::open_with_policy_mode(
                    &root, &state, "owned-loopback-readonly-test".into(),
                    cloudsync::storage::Policy::default(), true,
                )?;
                view.refresh(true)?;
                eprintln!("WPS_CFAPI_SHARED_MEDIA_OK existing owner accepted; no network listener");
                Ok(())
            })()
        } else {
            Ok(())
        };
        let commits_after=mock.commits().len();let blobs_after=mock.blob_requests().len();let online_resident=cloudsync::cloud::placeholder_on_disk_bytes(&online).ok().flatten();let a_after=fs::read(&a).ok();let b_after=fs::read(&b).ok();
        let detach=restarted.detach();let owned=cloudsync::cloud::owned_root(&root).ok();let registered=cloudsync::cloud::explorer_registered(&root).ok();
        let plain_a=!cloudsync::cloud::is_placeholder(&a);let plain_b=!cloudsync::cloud::is_placeholder(&b);
        let plain_a_bytes=fs::read(&a).ok();let plain_b_bytes=fs::read(&b).ok();let online_plain=fs::read(&online).ok();
        anyhow::ensure!(detach.is_ok()&&owned==Some(false)&&registered==Some(false),"normal detach failed/left root registered: result={detach:?} owned={owned:?} registered={registered:?}");
        anyhow::ensure!(plain_a&&plain_b&&plain_a_bytes.as_deref()==Some(a_bytes.as_slice())&&plain_b_bytes.as_deref()==Some(b_bytes.as_slice())&&online_plain.as_deref()==Some(online_bytes.as_slice())&&fs::read(&excluded).ok().as_deref()==Some(excluded_bytes.as_slice()),"normal detach changed synthetic files");
        let clean=|value:&(Option<u32>,Option<cloudsync::cloud::ShellItemProperties>)|value.0.is_some_and(|flags|flags&active==0)&&value.1.as_ref().is_some_and(|shell|matches!(shell.provider_state,Some(1 | 2))&&shell.custom_states.is_empty()&&shell.transfer_progress.is_none());
        anyhow::ensure!(restart_result.is_ok(),"WPS restart sync failed: {restart_result:?}");
        media_view?;
        anyhow::ensure!(setup_files_clean,"setup files were not verified placeholders");
        anyhow::ensure!(excluded_state==Some(true)&&excluded_flags.is_some_and(|f|f&0x100!=0)&&excluded_shell.as_ref().is_some_and(|shell|shell.custom_states.iter().any(|item|item.id==9001))&&excluded_bytes_before.as_deref()==Some(excluded_bytes.as_slice())&&excluded_not_uploaded,"excluded child lost its Excluded state, bytes, or remote scope");
        anyhow::ensure!(online_resident_before==Some(0),"online-only setup item was unexpectedly hydrated: {online_resident_before:?}");
        anyhow::ensure!(progress_set.0.is_ok()&&progress_set.1.is_ok()&&progress_set.2.is_ok()&&progress_before==[Some([25,100]),Some([30,100]),Some([40,100])],"volatile progress did not round-trip: set={progress_set:?} read={progress_before:?}");
        anyhow::ensure!(injected.0.is_ok()&&injected.1.is_ok()&&injected.2.is_ok(),"NOT_IN_SYNC injection failed: {injected:?}");
        anyhow::ensure!(dirty_a.0.is_some_and(|f|f&0x4!=0)&&dirty_b.0.is_some_and(|f|f&0x4!=0)&&dirty_team.0.is_some_and(|f|f&0x4!=0),"NOT_IN_SYNC injection was not visible on Team and both siblings");
        anyhow::ensure!(native_dirty==[Some(false);3] && native_fixed==[Some(true);3],"CFAPI state did not transition on every directory: {native_dirty:?} -> {native_fixed:?}");
        anyhow::ensure!(clean(&fixed_a)&&clean(&fixed_b)&&clean(&fixed_team),"restart did not settle the two sibling directories and Team: a={fixed_a:?} b={fixed_b:?} Team={fixed_team:?}");
        anyhow::ensure!(commits_after==commits,"directory repair re-uploaded unchanged files: {commits}->{commits_after}");
        anyhow::ensure!(blobs_after==blobs_before_restart&&online_resident==Some(0),"restart hydrated online-only item: blobs {blobs_before_restart}->{blobs_after} resident={online_resident:?}");
        anyhow::ensure!(a_after.as_deref()==Some(a_bytes.as_slice())&&b_after.as_deref()==Some(b_bytes.as_slice())&&cloudsync::cloud::file_id(&a)?==aid&&cloudsync::cloud::file_id(&b)?==bid,"restart changed file bytes or identity");
        anyhow::ensure!(mock.errors().is_empty(),"loopback errors: {:?}",mock.errors());temp.disable_cleanup(false);Ok(())
    }

    #[cfg(feature="owned-wps-loopback-fixture")]
    include!("support/wps_scope_shortcut.rs");

    #[cfg(feature="owned-wps-loopback-fixture")]
    include!("support/wps_desktop_reconnect.rs");

    #[cfg(feature="owned-wps-loopback-fixture")]
    include!("support/wps_shell_overlap_preflight.rs");

    #[cfg(feature="owned-wps-loopback-fixture")]
    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn wps_fod_selected_team_scope_badges_outside_entries_then_clears_on_move() -> anyhow::Result<()> {
        require_cloud_files();
        use cloudsync::cloud;
        let mock=MockWps::start();
        let team_id=mock.add_folder(0,"Team");
        let mut temp=retained_cloud_status_temp();
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
        eprintln!("Owned selected-Team scope fixture (retained on failure): {}",temp.path().display());
        let root=temp.path().join("workspace");
        let state=temp.path().join("state");
        fs::create_dir(&root)?;
        fs::create_dir(&state)?;
        let outside_file=root.join("unselected.exe");
        let outside_bytes=data(131,4096);
        fs::write(&outside_file,&outside_bytes)?;
        let outside_folder=root.join("unselected-folder");
        fs::create_dir(&outside_folder)?;
        let outside_child=outside_folder.join("inside.exe");
        let child_bytes=data(132,2049);
        fs::write(&outside_child,&child_bytes)?;
        // Ordinary WpsSync::open has no private SDK upload-control fixture.
        // Use the feature-gated owned selected-folder loopback constructor so
        // the test cannot fall back to an account/profile or user endpoint.
        let mut sync=WpsSync::open_owned_selected_folder_fixture(&temp,&fixture_family,&mock.fixture_listener,GROUP,team_id)?;
        sync.sync(true)?;
        let team=root.join("Team");
        let check_scope_badge=|path:&Path,expected:bool,label:&str|->anyhow::Result<()> {
            let shell=cloud::shell_read_item_properties(path)?;
            let badges=shell.custom_states.iter().filter(|entry|entry.id==9001).collect::<Vec<_>>();
            if expected {
                let [badge]=badges.as_slice() else {anyhow::bail!("{label}: expected one out-of-scope badge, got {shell:?}")};
                anyhow::ensure!(badge.value=="未在同步范围内"&&badge.icon_reference.ends_with("CloudSyncDesktop.exe,-231"),
                    "{label}: out-of-scope label or branded icon differs: {badge:?}");
                let flags=cloud::shell_read_sync_flags(path)?.ok_or_else(||anyhow::anyhow!("{label}: Shell flags unavailable"))?;
                anyhow::ensure!(flags&0x100!=0,"{label}: STS_EXCLUDED missing ({flags:#x})");
            }else{
                anyhow::ensure!(badges.is_empty(),"{label}: stale out-of-scope icon remains: {shell:?}");
                let flags=cloud::shell_read_sync_flags(path)?.ok_or_else(||anyhow::anyhow!("{label}: Shell flags unavailable"))?;
                anyhow::ensure!(flags&0x100==0,"{label}: STS_EXCLUDED remains ({flags:#x})");
            }
            Ok(())
        };
        check_scope_badge(&outside_file,true,"ordinary file outside selected Team")?;
        check_scope_badge(&outside_folder,true,"directory outside selected Team")?;
        anyhow::ensure!(fs::read(&outside_file)?==outside_bytes&&fs::read(&outside_child)?==child_bytes);
        anyhow::ensure!(lock(&mock.state).nodes.values().all(|node|node.name!="unselected.exe"&&node.name!="unselected-folder"&&node.name!="inside.exe"),
            "out-of-scope local entries reached WPS");
        let commits=mock.commits().len();
        let inside_file=team.join("unselected.exe");
        let inside_folder=team.join("unselected-folder");
        fs::rename(&outside_file,&inside_file)?;
        fs::rename(&outside_folder,&inside_folder)?;
        sync.sync(true)?;
        check_scope_badge(&inside_file,false,"file moved into selected Team")?;
        check_scope_badge(&inside_folder,false,"directory moved into selected Team")?;
        let inside_child=inside_folder.join("inside.exe");
        anyhow::ensure!(placeholder_clean(&inside_file,"Team/unselected.exe"),"moved file did not become a verified WPS placeholder");
        anyhow::ensure!(placeholder_clean(&inside_child,"Team/unselected-folder/inside.exe"),"moved directory child did not become a verified WPS placeholder");
        anyhow::ensure!(fs::read(&inside_file)?==outside_bytes&&fs::read(&inside_child)?==child_bytes);
        anyhow::ensure!(mock.commits().len()==commits+2,"only the in-scope file and child should upload");
        let nodes=lock(&mock.state).nodes.clone();
        let remote_folder=nodes.values().find(|node|node.is_folder&&node.name=="unselected-folder").ok_or_else(||anyhow::anyhow!("moved folder missing from WPS"))?;
        anyhow::ensure!(nodes.values().any(|node|node.parent_id==remote_folder.id&&node.name=="inside.exe"&&node.content==child_bytes),
            "moved child bytes were not published below the selected Team folder");
        anyhow::ensure!(nodes.values().any(|node|!node.is_folder&&node.name=="unselected.exe"&&node.content==outside_bytes),
            "moved file bytes were not published under the selected Team folder");
        sync.detach()?;
        drop(sync);
        anyhow::ensure!(!cloud::owned_root(&root)?&&!cloud::explorer_registered(&root)?);
        cloud::ensure_plain_tree(temp.path())?;
        anyhow::ensure!(fs::read(&inside_file)?==outside_bytes&&fs::read(&inside_child)?==child_bytes);
        anyhow::ensure!(mock.errors().is_empty(),"loopback mock reported errors: {:?}",mock.errors());
        temp.disable_cleanup(false);
        Ok(())
    }

    /// Turns an unconfirmed upload into what version 0.1.0 left: the row and a
    /// private copy of the bytes, without any newer evidence.
    #[cfg(feature="owned-wps-loopback-fixture")]
    fn as_version_0_1_0_recorded(state:&Path,path:&str,bytes:&[u8])->anyhow::Result<usize>{
        let index=rusqlite::Connection::open(state.join("wps-sync.db"))?;
        let id:String=index.query_row("SELECT id FROM wps_upload_revision WHERE path=?1 AND confirmed_id IS NULL AND confirmed_ver IS NULL",[path],|r|r.get(0))?;
        let removed=index.execute("DELETE FROM wps_meta WHERE key='upload_attempt_v1_'||?1",[&id])?;
        anyhow::ensure!(index.execute("DELETE FROM wps_meta WHERE key='upload_source_v2_'||?1",[&id])?==1,"the upload left no source record");
        anyhow::ensure!(rusqlite::Connection::open(state.join("state.db"))?.execute("DELETE FROM transfer_intent WHERE op=?1",[&id])?==1,"the upload left no journal entry");
        let archive=state.join("wps-upload-history-v1");
        if !archive.exists(){cloudsync_base::managed_local_security::create_private(&archive)?;}
        fs::write(archive.join(format!("{id}.revision")),bytes)?;
        Ok(removed)
    }

    #[cfg(feature="owned-wps-loopback-fixture")]
    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn wps_fod_failure_severity_restart_and_recovery_clear_transfer() -> anyhow::Result<()> {
        require_cloud_files();
        let mock=MockWps::start();
        let mut temp=retained_cloud_status_temp();
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
        eprintln!("Owned CFAPI failure fixture (retained on failure): {}",temp.path().display());
        let observation=(std::env::var("CLOUDSYNC_CFAPI_OBSERVE").as_deref()==Ok("1"))
            .then(ObservationGate::from_stdin);
        let checkpoint=|stage:&str|{
            if let Some(gate)=&observation {
                if !gate.incomplete.load(Ordering::SeqCst){gate.wait(stage,Duration::from_secs(45));}
            }
        };
        let (root,state)=upload_root(&temp);
        let ids=|| -> anyhow::Result<_> { Ok((cloudsync::cloud::file_id(temp.path())?,
            cloudsync::cloud::file_id(&root)?,cloudsync::cloud::file_id(&state)?)) };
        let initial_ids=ids()?;
        assert!(!cloudsync::cloud::owned_root(&root)? && !cloudsync::cloud::explorer_registered(&root)?);
        let mut sync=open_upload(&temp,&fixture_family,&mock,true);
        // Only detach through the provider of this exact fixture. Keep
        // partially registered or unresolved evidence on any failed detach.
        let pass = |sync: &mut WpsSync| -> anyhow::Result<()> {
            if let Err(error) = sync.sync(true) {
                if ids()? == initial_ids && cloudsync::cloud::owned_root(&root)? {
                    if let Err(detach) = sync.detach() {
                        eprintln!("Owned fixture retained after failed detach: {detach:#}");
                    }
                }
                return Err(error);
            }
            Ok(())
        };
        pass(&mut sync)?;
        anyhow::ensure!(cloudsync::cloud::owned_root(&root)?, "CFAPI fixture did not register");
        let file=root.join("Team").join("photo.jpg");
        let team=root.join("Team");
        let bytes=data(103,123456);
        // Collect failures now, report them only after normal detach. Shell
        // badges are a separate contract from the volatile transfer flags.
        let desktop=std::env::current_exe()?.with_file_name("CloudSyncDesktop.exe");
        let status=|target:&Path, label:&str, expected:Option<(&str,u32)>| -> anyhow::Result<_> {
            let flags=cloudsync::cloud::shell_read_sync_flags(target)?;
            let progress=cloudsync::cloud::shell_read_transfer_progress(target)?;
            let shell=cloudsync::cloud::shell_read_item_properties(target)?;
            eprintln!("{label}: flags={flags:?}, progress={progress:?}, provider_state={:?}, custom_states={:?}",
                shell.provider_state,shell.custom_states);
            // An observed primary severity must not be duplicated by ID 2.
            // The real Details view is checked separately at each checkpoint.
            let primary=match expected {
                Some((_,232))=>Some(7),
                Some(_)=>Some(8),
                None=>None,
            };
            if let Some((text,icon))=expected.filter(|_|shell.provider_state!=primary) {
                let [badge]=shell.custom_states.as_slice() else {
                    anyhow::bail!("{label}: expected one status badge");
                };
                let resource=if desktop.is_file(){
                    format!("CloudSyncDesktop.exe,-{icon}")
                }else if icon==232{"imageres.dll,-98".into()}else{"imageres.dll,-84".into()};
                anyhow::ensure!(badge.id==2 && badge.value==text && badge.icon_reference.ends_with(&resource),
                    "{label}: status text or severity icon differs");
            } else {
                anyhow::ensure!(shell.custom_states.is_empty(),"{label}: duplicate or stale status badge");
            }
            anyhow::ensure!(shell.transfer_progress.is_none(),"{label}: active byte progress remains");
            // STS_INCOMPLETE (0x200) may remain set after completed sync and
            // is not enough to indicate a blue cloud. Require all actionable
            // queued/transfer/error/warning bits clear and provider_state=2.
            Ok((flags.map(|v|v&(0x27|0x10|0x80)),progress,shell.provider_state))
        };
        // An incompatible signed contract is a permanent error, not
        // service pressure. Use a separate new file, preserve the genuine
        // pre-PUT rejection assertion, then independently verify recovery.
        let invalid_file=team.join("invalid-ticket.jpg");
        let invalid_bytes=data(151,8193);fs::write(&invalid_file,&invalid_bytes)?;
        let invalid_before=mock.ticket_census();
        lock(&mock.state).reject_direct_headers=true;
        let invalid_ticket=sync.sync(true);
        let invalid_census=mock.ticket_census();
        let invalid_status=status(&invalid_file,"invalid ticket permanent",Some(("同步错误",232)));
        let team_invalid=cloudsync::cloud::shell_read_item_properties(&team)?;
        lock(&mock.state).reject_direct_headers=false;
        pass(&mut sync)?;
        let invalid_recovered=status(&invalid_file,"invalid ticket recovered",None);
        let team_invalid_recovered=cloudsync::cloud::shell_read_item_properties(&team)?;
        let invalid_recovery_census=mock.ticket_census();
        let invalid_clean=placeholder_clean(&invalid_file,"Team/invalid-ticket.jpg");
        // Now use a genuine ordinary service refusal before allocation to
        // independently require yellow temporary-warning feedback.
        fs::write(&file,&bytes)?;
        let transient_before=mock.ticket_census();
        lock(&mock.state).refuse_ticket_before_allocation=true;
        let retry=sync.sync(true);
        let transient_refused=mock.ticket_census();
        let retry_status=status(&file,"retry",Some(("同步暂时中断",234)));
        let team_retry=cloudsync::cloud::shell_read_item_properties(&team)?;
        checkpoint("retry");
        lock(&mock.state).refuse_ticket_before_allocation=false;
        let before=mock.commits().len();
        // Require private readback while the root is a CFAPI reparse point.
        let readbacks_before_retry=mock.blob_body_downloads();
        lock(&mock.state).omit_current_sha1=true;
        pass(&mut sync)?;
        lock(&mock.state).omit_current_sha1=false;
        let recovered_status=status(&file,"recovered retry",None);
        let team_recovered=cloudsync::cloud::shell_read_item_properties(&team)?;
        checkpoint("recovered");
        let retry_readbacks=mock.blob_body_downloads()-readbacks_before_retry;
        // Exercise the same publish + refresh sequence as terminal_feedback.
        cloudsync::cloud::shell_sync_status(&file,cloudsync::cloud::ShellSyncState::Conflict);
        cloudsync::cloud::notify_sync_result(&file);
        let conflict_status=status(&file,"conflict",Some(("同步冲突",233)));
        let team_conflict=cloudsync::cloud::shell_read_item_properties(&team)?;
        checkpoint("conflict");
        // Mirror the actual right-click command. Its status update and
        // subsequent item/parent invalidation are both required.
        let clear_warning = || {
            std::process::Command::new(env!("CARGO_BIN_EXE_cloudsync"))
                .arg("shell-clear-warning").arg("--path").arg(&file)
                .env_remove("CLOUDSYNC_EVENT_PIPE")
                .env_remove("CLOUDSYNC_PROGRESS_PIPE")
                .output()
        };
        let conflict_clear = clear_warning();
        let conflict_resolved=status(&file,"resolved conflict",None);
        let team_conflict_resolved=cloudsync::cloud::shell_read_item_properties(&team)?;
        checkpoint("conflict-cleared");
        let first_commits=mock.commits().len();

        // Modify an existing placeholder to exercise the update path too.
        let edit=data(108,234567);
        fs::write(&file,&edit)?;
        mock.set_commit_bad_fsha(true);
        let held=sync.sync(true);
        let held_status=status(&file,"commit held",Some(("同步错误",232)));
        let team_held=cloudsync::cloud::shell_read_item_properties(&team)?;
        checkpoint("held");
        let severe_clear = clear_warning();
        let still_held=status(&file,"clearing a warning must not clear a blocking error",Some(("同步错误",232)));
        let team_still_held=cloudsync::cloud::shell_read_item_properties(&team)?;
        mock.set_commit_bad_fsha(false);
        drop(sync);
        let mut reopened=open_upload(&temp,&fixture_family,&mock,true);
        let restart=reopened.sync(true);
        let restart_status=status(&file,"restart",Some(("同步错误",232)));
        let team_restart=cloudsync::cloud::shell_read_item_properties(&team)?;
        checkpoint("restart");
        drop(reopened);
        let clear=cloudsync::wps::sync::clear_pending_reconciliation(&root,&state,"upload-revision",true)?;
        let mut resolved=open_upload(&temp,&fixture_family,&mock,true);
        pass(&mut resolved)?;
        let settled=status(&file,"settled",None);
        let team_settled=cloudsync::cloud::shell_read_item_properties(&team)?;
        checkpoint("settled");
        let last_commits=mock.commits().len();
        let in_sync=placeholder_clean(&file,"Team/photo.jpg");

        // The Team directory has now been converted to a Cloud Files
        // directory. Recreate an older unmarked journal on this fixture.
        // Complete the normal explicit fallback before detach if the
        // observation failed, and assert the actual result afterwards.
        let old=root.join("Team").join("legacy.jpg");
        let old_bytes=data(78,91_811);
        let old_edit=data(79,92_052);
        let mut history=Vec::new();
        // First a new resident file, then an edit of the exact placeholder
        // from that verified version. No other data or registration is used.
        for contents in [&old_bytes,&old_edit] {
            fs::write(&old,contents)?;
            let original=cloudsync::cloud::wps_identity_at(&old);
            mock.set_commit_bad_fsha(true);
            let fault=resolved.sync(true);
            let issue=status(&old,"legacy held",Some(("同步错误",232)));
            if history.is_empty() {checkpoint("held-new");}
            mock.set_commit_bad_fsha(false);
            drop(resolved);
            let removed=as_version_0_1_0_recorded(&state,"Team/legacy.jpg",contents)?;
            let mut recovered=open_upload(&temp,&fixture_family,&mock,true);
            let before_get=mock.blob_body_downloads();
            let recheck=recovered.sync(true);
            let clean=cloudsync::cloud::placeholder_at(&old,"Team/legacy.jpg");
            let recovered_status=status(&old,"legacy settled",None);
            if history.is_empty() {checkpoint("settled-new");checkpoint("close");}
            let commits=mock.commits().len();
            let readbacks=mock.blob_body_downloads()-before_get;
            let failed=recheck.is_err();
            history.push((fault,removed,recheck,clean,issue,recovered_status,commits,readbacks,original,fs::read(&old)));
            resolved=if failed {
                drop(recovered);
                anyhow::ensure!(ids()?==initial_ids,"owned root changed before fixture fallback");
                cloudsync::wps::sync::clear_pending_reconciliation(&root,&state,"upload-revision",true)?;
                let mut fallback=open_upload(&temp,&fixture_family,&mock,true);
                pass(&mut fallback)?;
                fallback
            }else{recovered};
        }
        resolved.detach()?;
        drop(resolved);
        assert_eq!(initial_ids,ids()?);
        assert!(!cloudsync::cloud::owned_root(&root)? && !cloudsync::cloud::explorer_registered(&root)?);
        cloudsync::cloud::ensure_plain_tree(temp.path())?;
        let invalid=invalid_ticket.expect_err("incompatible signed ticket must not result in a PUT");
        assert!(wps365_sdk::client::is_pre_upload_ticket_fault(&invalid),"{invalid:#}");
        assert!(wps365_sdk::client::upload_ticket_fault_diagnostic(&invalid).is_some());
        assert_eq!(invalid_census,(invalid_before.0+1,invalid_before.1+1,invalid_before.2,invalid_before.3,invalid_before.4,invalid_before.5));
        assert_eq!(invalid_recovery_census,(invalid_before.0+2,invalid_before.1+1,invalid_before.2+1,invalid_before.3+1,invalid_before.4+1,invalid_before.5));
        let invalid_status=invalid_status?;
        assert_eq!(invalid_status.1,None,"{invalid_status:?}");
        assert!(matches!(invalid_status.2,Some(4|7)),"{invalid_status:?}");
        assert_eq!(invalid_status.0.unwrap_or_default()&0x90,0x10,"{invalid_status:?}");
        assert_eq!(team_invalid.provider_state,Some(7),"a malformed ticket is a blocking error: {team_invalid:?}");
        assert_eq!(invalid_recovered?,(Some(0),None,Some(2)));
        assert_eq!(team_invalid_recovered.provider_state,Some(2),"verified recovery must clear the separate ticket error");
        assert!(invalid_clean);assert_eq!(fs::read(&invalid_file)?,invalid_bytes);
        let retry=retry.expect_err("pre-allocation service refusal must not result in a PUT");
        assert!(wps365_sdk::client::is_unpublished_upload_error(&retry),"{retry:#}");
        assert!(wps365_sdk::client::upload_ticket_fault_diagnostic(&retry).is_none());
        let fault=retry.downcast_ref::<wps365_sdk::client::UploadFault>().expect("typed pre-allocation service fault");
        assert_eq!((fault.stage,fault.reason,fault.http),("upload-ticket","service-unavailable",503));
        assert_eq!(transient_refused,(transient_before.0,transient_before.1,transient_before.2,transient_before.3,transient_before.4,transient_before.5+1));
        let held=held.expect_err("an invalid receipt must stay unconfirmed");
        let restart=restart.expect_err("restart cannot validate a contradictory receipt");
        // A new ordinary file may still project PENDING_UPLOAD (4) until
        // conversion. In that case status() requires an exact supplemental
        // badge. Placeholders must show the primary error (7) or warning (8).
        let retry_status=retry_status?;
        // Windows may add low status bits during a live item update. Preserve
        // the primary warning and the exact provider state while requiring no
        // active byte progress; status() separately verifies the precise badge.
        assert_eq!(retry_status.1,None,"{retry_status:?}");
        assert!(matches!(retry_status.2,Some(4|8)),"{retry_status:?}");
        assert_eq!(retry_status.0.unwrap_or_default()&0x80,0x80,"{retry_status:?}");
        assert_eq!(retry_readbacks,1);
        assert_eq!(recovered_status?,(Some(0),None,Some(2)));
        assert_eq!(conflict_status?,(Some(0x80),None,Some(8)));
        for output in [conflict_clear?, severe_clear?] {
            assert!(output.status.success(), "clear warning failed: {:?}", output.status);
            assert_eq!(serde_json::from_slice::<Value>(&output.stdout)?, json!({"status":"ok"}));
        }
        assert_eq!(conflict_resolved?,(Some(0),None,Some(2)));
        assert_eq!((before,first_commits,last_commits),(1,2,3));
        assert!(format!("{held:#}").contains("reconciliation-required"),"{held:#}");
        assert!(format!("{restart:#}").contains("reconciliation-required"),"{restart:#}");
        // Windows may add low status bits during a live item update; require
        // the blocking error and exact primary state, with no byte progress.
        for (label,observed) in [
            ("held",held_status?),
            ("still held after warning clear",still_held?),
            ("restart",restart_status?),
        ] {
            assert_eq!(observed.1,None,"{label}: {observed:?}");
            assert_eq!(observed.2,Some(7),"{label}: {observed:?}");
            assert_eq!(observed.0.unwrap_or_default()&0x10,0x10,"{label}: {observed:?}");
        }
        assert_eq!(team_retry.provider_state,Some(8),"a real retry failure must reach the selected Team folder: {team_retry:?}");
        assert_eq!(team_recovered.provider_state,Some(2),"verified recovery must clear the Team warning: {team_recovered:?}");
        assert_eq!(team_conflict.provider_state,Some(8),"a real conflict must reach the selected Team folder: {team_conflict:?}");
        assert_eq!(team_conflict_resolved.provider_state,Some(2),"confirmed conflict resolution must clear Team feedback: {team_conflict_resolved:?}");
        assert_eq!(team_held.provider_state,Some(7),"a blocking receipt error must reach Team: {team_held:?}");
        assert_eq!(team_still_held.provider_state,Some(7),"warning clear must not hide Team's blocking error: {team_still_held:?}");
        assert_eq!(team_restart.provider_state,Some(7),"restart must retain the Team error until reconciliation: {team_restart:?}");
        assert_eq!(team_settled.provider_state,Some(2),"verified receipt recovery must clear Team's blocking error: {team_settled:?}");
        assert_eq!(clear["cleared_upload_revisions"],1);
        assert_eq!(settled?,(Some(0),None,Some(2)));
        assert!(in_sync,"the verified edit must be marked clean after reconciliation");
        assert_eq!(fs::read(file)?,edit);
        for (index,(fault,removed,recheck,clean,issue,recovered,commits,readbacks,original,local)) in history.into_iter().enumerate() {
            assert!(fault.is_err() && removed==1);
            assert_eq!(original?.is_some(),index==1,"exercise both ordinary file and existing placeholder");
            recheck?;
            assert!(clean?.is_some(),"legacy upload must settle under a synced team directory");
            let issue=issue?;
            let expected_state=if index==0{4}else{7};
            assert_eq!(issue.1,None,"legacy {index}: {issue:?}");
            assert_eq!(issue.2,Some(expected_state),"legacy {index}: {issue:?}");
            assert_eq!(issue.0.unwrap_or_default()&0x10,0x10,"legacy {index}: {issue:?}");
            assert_eq!(recovered?,(Some(0),None,Some(2)));
            assert_eq!(commits,4+index);
            assert_eq!(readbacks,1);
            assert_eq!(local?.as_slice(),if index==0{old_bytes.as_slice()}else{old_edit.as_slice()});
        }
        assert_eq!(fs::read(old)?,old_edit);
        assert!(mock.errors().is_empty(),"{:?}",mock.errors());
        if observation.is_some_and(|gate|gate.incomplete.load(Ordering::SeqCst)) {
            eprintln!("VISUAL_HOLD: fixture detached, retained without a complete visual observation");
            return Ok(());
        }
        temp.disable_cleanup(false);
        Ok(())
    }

    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn wps_fod_thumbnail_metadata_check_does_not_hydrate_real_png(){
        require_cloud_files();
        let mock=MockWps::start();
        let png=include_bytes!("fixtures/cloud_thumbnail_test.png");
        let id=mock.add_file(0,"synthetic.png",png);
        let temp=tempfile::tempdir().unwrap();
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
        let (root,state)=new_root(&temp,"wps-fod-thumbnail-metadata");
        let _cleanup=Cleanup{root:root.clone()};
        let mut sync=WpsSync::open_test_registered(&temp,&fixture_family,&root,&state,&config(&mock,true)).unwrap();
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

    // Exercise the default in-root index under a real Cloud Filter root.
    // Unlike the visual fixture, keep a valid receipt and recover on the
    // next complete snapshot, without a manual clear or a second upload.
    #[cfg(feature = "owned-wps-loopback-fixture")]
    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn wps_fod_internal_index_rechecks_receipt_and_finishes_siblings() -> anyhow::Result<()> {
        check_internal_index_recovery(false)
    }

    #[cfg(feature = "owned-wps-loopback-fixture")]
    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn wps_fod_batch_latest_three_files_stable_after_two_rescans() -> anyhow::Result<()> {
        require_cloud_files();
        if !wps_repair_pipe::child(
            "windows_cloud::wps_fod_batch_latest_three_files_stable_after_two_rescans",
        ) {
            return Ok(());
        }
        use cloudsync::{cloud, sync_protocol::EventKind};
        let mock = MockWps::start();
        let names = ["newer-local.txt", "newer-remote.txt", "same-second.txt"];
        let ids = names.map(|name| mock.add_file(0, name, b"initial"));
        let mut temp = retained_cloud_status_temp();
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
        eprintln!("Owned latest fixture retained on failure: {}", temp.path().display());
        let root = temp.path().join("workspace");
        fs::create_dir(&root)?;
        let root_id = cloud::file_id(&root)?;
        let state = root.join(cloudsync::model::WORK).join(cloudsync::model::INTERNAL_INDEX);
        let team = root.join("Team");
        anyhow::ensure!(!cloud::owned_root(&root)? && !cloud::explorer_registered(&root)?);
        let mut watcher = WpsSync::open_owned_internal_drive_fixture(&temp,&fixture_family, &mock.fixture_listener)?;
        watcher.sync(true)?;
        anyhow::ensure!(cloud::file_id(&root)? == root_id && cloud::owned_root(&root)?);
        for (i, name) in names.iter().enumerate() {
            let file = team.join(name);
            assert!(placeholder_clean(&file, &format!("Team/{name}")));
            assert_eq!(fs::read(&file)?, b"initial");
            mock.fixture_update(ids[i], b"remote version");
            let time = lock(&mock.state).nodes.get(&ids[i]).unwrap().mtime;
            let when = (time + [10, -10, 0][i]) as u64;
            fs::write(&file, b"local version")?;
            fs::File::options().write(true).open(&file)?
                .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(when))?;
        }
        let manual = state.join("sync.request");
        let server = mock.state.clone();
        let mut pass = 0;
        let mut latest = None;
        let mut counts = (0, 0);
        wps_repair_pipe::watch(&mut watcher, &state, move |kind, v| {
            match kind {
                EventKind::SyncError => panic!("unexpected latest error {v}"),
                EventKind::SyncSummary => {
                    counts = (v["file_conflicts"].as_u64().unwrap(),
                        v["resolved_file_conflicts"].as_u64().unwrap());
                }
                EventKind::ProviderNotice if v["code"] == "conflict-held-v1" => {
                    assert_eq!(pass, 0, "settled choice was offered again");
                    assert_eq!(v["payload"]["count"], 3);
                    latest = Some(v["payload"]["latest"].as_str().unwrap().to_owned());
                }
                EventKind::SyncLifecycle if v["event"] == "sync_ok" => {
                    let commits = lock(&server).commits.len();
                    eprintln!("Latest round {pass}, conflicts/resolved {counts:?}, commits {commits}");
                    match pass {
                        0 => {
                            assert_eq!((counts, commits), ((3, 0), 0));
                            wps_repair_pipe::signal("KeepLatest", latest.take().as_deref().unwrap());
                        }
                        1 => {
                            assert_eq!((counts, commits), ((0, 3), 1));
                            fs::write(&manual, b"verify copy").unwrap();
                        }
                        _ => {
                            assert_eq!((counts, commits), ((0, 0), 2));
                            if pass == 3 {
                                return true;
                            }
                            fs::write(&manual, b"verify stability").unwrap();
                        }
                    }
                    pass += 1;
                }
                _ => {}
            }
            false
        });
        let checked = (|| -> anyhow::Result<()> {
            for (i, name) in names.iter().enumerate() {
                let file = team.join(name);
                let expected: &[u8] = if i == 0 { b"local version" } else { b"remote version" };
                anyhow::ensure!(fs::read(&file)? == expected && mock.content(ids[i]) == expected);
                anyhow::ensure!(placeholder_clean(&file, &format!("Team/{name}")));
                let flags = cloud::shell_read_sync_flags(&file)?.unwrap_or_default();
                let props = cloud::shell_read_item_properties(&file)?;
                eprintln!("Latest {name}, flags {flags:#x}, state {:?}", props.provider_state);
                anyhow::ensure!(flags & 0x94 == 0 && props.transfer_progress.is_none()
                    && props.custom_states.iter().all(|p| p.id != 2));
            }
            let copies = fs::read_dir(&team)?.filter_map(|d| d.ok().map(|e| e.path()))
                .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("same-second (conflict copy "))
                .collect::<Vec<_>>();
            anyhow::ensure!(copies.len() == 1 && fs::read(&copies[0])? == b"local version");
            let copy = copies[0].file_name().unwrap().to_str().unwrap();
            anyhow::ensure!(lock(&mock.state).nodes.values().any(|n| n.name == copy && n.content == b"local version"));
            anyhow::ensure!(mock.errors().is_empty(), "{:?}", mock.errors());
            Ok(())
        })();
        watcher.detach()?;
        drop(watcher);
        anyhow::ensure!(cloud::file_id(&root)? == root_id && !cloud::owned_root(&root)?
            && !cloud::explorer_registered(&root)?);
        cloud::ensure_plain_tree(temp.path())?;
        checked?;
        temp.disable_cleanup(false);
        eprintln!("Latest choices stayed resolved over two rescans. Clean detach.");
        Ok(())
    }

    #[cfg(feature = "owned-wps-loopback-fixture")]
    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn wps_fod_batch_conflict_keep_remote_replaces_only_after_choice() -> anyhow::Result<()> {
        reviewed_cloud_conflict("wps_fod_batch_conflict_keep_remote_replaces_only_after_choice", "KeepRemote", "remote")
    }

    #[cfg(feature = "owned-wps-loopback-fixture")]
    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn wps_fod_batch_conflict_keep_both_preserves_local_edit() -> anyhow::Result<()> {
        reviewed_cloud_conflict("wps_fod_batch_conflict_keep_both_preserves_local_edit", "KeepBoth", "signal")
    }

    #[cfg(feature = "owned-wps-loopback-fixture")]
    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn wps_fod_batch_conflict_keep_local_updates_once() -> anyhow::Result<()> {
        reviewed_cloud_conflict("wps_fod_batch_conflict_keep_local_updates_once", "KeepLocal", "local")
    }

    #[cfg(feature = "owned-wps-loopback-fixture")]
    fn reviewed_cloud_conflict(name: &str, action: &'static str, key: &'static str) -> anyhow::Result<()> {
        require_cloud_files();
        if !wps_repair_pipe::child(&format!("windows_cloud::{name}")) {
            return Ok(());
        }
        use cloudsync::{cloud,sync_protocol::EventKind};
        let mock = MockWps::start();
        let original = data(31, 131_385);
        let remote = data(32, 131_385);
        let local = data(33, 128_007);
        let id = mock.add_file(0, "conflict.txt", &original);
        let mut temp = retained_cloud_status_temp();
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
        eprintln!("Owned conflict fixture retained on failure: {}", temp.path().display());
        let root = temp.path().join("workspace");
        fs::create_dir(&root)?;
        let state = root.join(cloudsync::model::WORK).join(cloudsync::model::INTERNAL_INDEX);
        let team = root.join("Team");
        let file = root.join("Team/conflict.txt");
        let root_id = cloud::file_id(&root)?;
        anyhow::ensure!(!cloud::owned_root(&root)? && !cloud::explorer_registered(&root)?);
        let mut watcher = WpsSync::open_owned_internal_drive_fixture(&temp,&fixture_family, &mock.fixture_listener)?;
        watcher.sync(true)?;
        anyhow::ensure!(cloud::owned_root(&root)? && cloud::file_id(&root)? == root_id);
        anyhow::ensure!(placeholder_clean(&file, "Team/conflict.txt"));
        assert_eq!(fs::read(&file)?,original);
        mock.fixture_update(id,&remote);
        fs::write(&file,&local)?;
        let check = file.clone();
        let mut offer = Value::Null;
        let mut clicked = false;
        let mut counts = (0,0);
        let callback_team=team.clone();
        wps_repair_pipe::watch(&mut watcher,&state,move |kind,v| {
            match kind {
                EventKind::SyncError => panic!("unexpected failure: {v}"),
                EventKind::ProviderNotice if v["code"]=="conflict-held-v1" => offer=v["payload"].clone(),
                EventKind::SyncSummary => counts=(v["file_conflicts"].as_u64().unwrap(),v["resolved_file_conflicts"].as_u64().unwrap()),
                EventKind::SyncLifecycle if v["event"]=="sync_ok" => {
                    if clicked {assert_eq!(counts,(0,1)); return true;}
                    assert_eq!(counts,(1,0));
                    assert_eq!(offer["items"][0]["path"],"Team/conflict.txt");
                    assert_eq!(fs::read(&check).unwrap(),local);
                    let flags=cloud::shell_read_sync_flags(&check).unwrap().unwrap_or_default();
                    eprintln!("Conflict held, yellow status flags {flags:#x}");
                    assert_eq!(flags & (0x80|0x04),0x80);
                    let parent=cloud::shell_read_item_properties(&callback_team).expect("read selected Team conflict projection");
                    assert_eq!(parent.provider_state,Some(8),"real child conflict must propagate to Team: {parent:?}");
                    wps_repair_pipe::signal(action,offer[key].as_str().unwrap());
                    clicked=true;
                }
                _=>{}
            }
            false
        });
        if action=="KeepBoth" {
            // The copy is a new local file: the next pass uploads it, and only
            // then is nothing left to do in the folder.
            assert_eq!(mock.commits().len(),0);
            watcher.sync(true)?;
            assert_eq!(mock.commits().len(),1);
        }
        let after=cloud::shell_read_sync_flags(&file);
        let progress=cloud::shell_read_transfer_progress(&file);
        let props=cloud::shell_read_item_properties(&file);
        let team_props=cloud::shell_read_item_properties(&team);
        eprintln!("{action} after choice, flags={after:?}, progress={progress:?}");
        let sibling=fs::read_dir(root.join("Team"))?.filter_map(|d|d.ok().map(|e|e.path()))
            .filter(|p|p.file_name().unwrap().to_string_lossy().starts_with("conflict (conflict copy "))
            .collect::<Vec<_>>();
        let applied=fs::read(&file);
        watcher.detach()?;
        drop(watcher);
        anyhow::ensure!(cloud::file_id(&root)?==root_id && !cloud::owned_root(&root)? && !cloud::explorer_registered(&root)?);
        cloud::ensure_plain_tree(temp.path())?;
        assert_eq!(after?.unwrap_or_default() & (0x80|0x10|0x04),0);
        assert!(progress?.is_none());
        let props=props?;
        assert!(props.transfer_progress.is_none()&&props.custom_states.iter().all(|v|v.id!=2));
        let team_props=team_props?;
        assert_eq!(team_props.provider_state,Some(2),"confirmed conflict must clear Team's inherited state: {team_props:?}");
        assert!(team_props.transfer_progress.is_none()&&team_props.custom_states.iter().all(|v|v.id!=2),"resolved Team retains stale child progress/error: {team_props:?}");
        let expected=if action=="KeepLocal"{data(33,128_007)}else{remote};
        assert_eq!(applied?,expected);
        assert_eq!(fs::read(file)?,expected);
        assert_eq!(mock.content(id),expected);
        assert_eq!(mock.commits().len(),usize::from(action!="KeepRemote"));
        assert_eq!(sibling.len(),usize::from(action=="KeepBoth"));
        if let Some(copy)=sibling.first(){assert_eq!(fs::read(copy)?,data(33,128_007));}
        if action=="KeepRemote" {
            let saved=fs::read_dir(root.join(cloudsync::model::WORK))?.filter_map(|d|d.ok().map(|e|e.path()))
                .find(|p|p.file_name().unwrap().to_string_lossy().starts_with("wps-conflict-")).unwrap();
            assert_eq!(fs::read(saved.join("original"))?,data(33,128_007));
        }
        assert!(mock.errors().is_empty(),"{:?}",mock.errors());
        eprintln!("Confirmed {action}, verified both endpoints and recovered bytes, no stale warning, clean detach.");
        temp.disable_cleanup(false);
        Ok(())
    }

    #[cfg(feature = "owned-wps-loopback-fixture")]
    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn wps_fod_ask_for_missing_item_and_restore_without_downloading() -> anyhow::Result<()> {
        require_cloud_files();
        if !wps_repair_pipe::child("windows_cloud::wps_fod_ask_for_missing_item_and_restore_without_downloading") {
            return Ok(());
        }
        use cloudsync::{cloud, sync_protocol::EventKind};
        let mock = MockWps::start();
        let folder = mock.add_folder(0, "Photos");
        let bytes = data(73, 131_385);
        let id = mock.add_file(folder, "photo.jpg", &bytes);
        let mut temp = retained_cloud_status_temp();
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
        eprintln!("Owned recovery fixture retained on failure: {}", temp.path().display());
        let root = temp.path().join("workspace");
        fs::create_dir(&root)?;
        let state = root.join(cloudsync::model::WORK).join(cloudsync::model::INTERNAL_INDEX);
        let dir = root.join("Team/Photos");
        let file = dir.join("photo.jpg");
        let root_id = cloud::file_id(&root)?;
        anyhow::ensure!(!cloud::owned_root(&root)? && !cloud::explorer_registered(&root)?);
        let mut watcher = WpsSync::open_owned_internal_drive_fixture(&temp,&fixture_family, &mock.fixture_listener)?;
        watcher.sync(true)?;
        anyhow::ensure!(cloud::owned_root(&root)? && cloud::file_id(&root)? == root_id);
        anyhow::ensure!(placeholder_clean(&file, "Team/Photos/photo.jpg") && cloud::placeholder_on_disk_bytes(&file)? == Some(0));
        let before = mock.blob_body_downloads();
        // Remove only the named fixture's own offline entry and empty parent.
        fs::remove_file(&file)?;
        anyhow::ensure!(fs::read_dir(&dir)?.next().is_none());
        fs::remove_dir(&dir)?;
        let missing = file.clone();
        let mut offer = Value::Null;
        let mut clicked = false;
        let mut count = None;
        wps_repair_pipe::watch(&mut watcher, &state, move |kind, v| {
            match kind {
                EventKind::SyncError => panic!("unexpected failure: {v}"),
                EventKind::ProviderNotice if v["code"] == "repair-held-v1" => offer = v["payload"].clone(),
                EventKind::SyncSummary => count = v["retained_remote_directories"].as_u64(),
                EventKind::SyncLifecycle if v["event"] == "sync_ok" => {
                    if clicked { assert_eq!(count, Some(0)); return true; }
                    assert_eq!(count, Some(1));
                    assert!(!missing.exists());
                    assert_eq!(offer["items"][0]["path"], "Team/Photos");
                    assert_eq!(offer["items"][0]["online"], true);
                    wps_repair_pipe::signal("Restore", offer["signal"].as_str().unwrap());
                    clicked = true;
                }
                _ => {}
            }
            false
        });
        let clean = placeholder_clean(&file, "Team/Photos/photo.jpg");
        let on_disk = cloud::placeholder_on_disk_bytes(&file);
        let reads = mock.blob_body_downloads() - before;
        let commits = mock.commits().len();
        let retained = mock.content(id);
        watcher.detach()?;
        drop(watcher);
        anyhow::ensure!(cloud::file_id(&root)? == root_id && !cloud::owned_root(&root)? && !cloud::explorer_registered(&root)?);
        cloud::ensure_plain_tree(temp.path())?;
        assert!(clean);
        assert_eq!(on_disk?, Some(0));
        assert_eq!((reads, commits), (0, 0));
        assert_eq!(retained, bytes);
        assert_eq!(fs::read(file)?, bytes);
        assert!(mock.errors().is_empty(), "{:?}", mock.errors());
        eprintln!("Confirmed fresh online-only entry, zero stored bytes, no transfer or commit, detached with original bytes.");
        temp.disable_cleanup(false);
        Ok(())
    }

    #[cfg(feature = "owned-wps-loopback-fixture")]
    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn wps_fod_directory_retention_preserves_hidden_child_and_settles_siblings() -> anyhow::Result<()> {
        check_internal_index_recovery(true)
    }

    #[cfg(feature = "owned-wps-loopback-fixture")]
    fn check_internal_index_recovery(retain_directory: bool) -> anyhow::Result<()> {
        require_cloud_files();
        use cloudsync::cloud;
        let mock = MockWps::start();
        let mut temp = retained_cloud_status_temp();
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
        let hidden = retain_directory.then(|| {
            let folder = mock.add_folder(0, "Protected");
            // Ordinary dot files are synchronized; names starting with .cloudsync stay hidden.
            mock.add_file(folder, ".cloudsync-keep", b"never delete this cloud child")
        });
        eprintln!("Owned internal-index fixture (retained on failure): {}", temp.path().display());
        let root = temp.path().join("workspace");
        fs::create_dir(&root)?;
        let state = root.join(cloudsync::model::WORK).join(cloudsync::model::INTERNAL_INDEX);
        let ids = || -> anyhow::Result<_> {
            Ok((cloud::file_id(temp.path())?, cloud::file_id(&root)?))
        };
        let initial = ids()?;
        anyhow::ensure!(!cloud::owned_root(&root)? && !cloud::explorer_registered(&root)?);
        let open = || WpsSync::open_owned_internal_drive_fixture(&temp,&fixture_family, &mock.fixture_listener);
        let mut sync = open()?;
        sync.sync(true)?;
        anyhow::ensure!(cloud::owned_root(&root)? && ids()? == initial);
        let index_id = cloud::file_id(&state)?;
        let originals = [
            ("a-image.jpg", data(85, 11_518 * 1024)),
            ("b-setup.exe", data(86, 150_003)),
            ("c-setup.exe", data(87, 77_109)),
        ];
        let team = root.join("Team");
        let folder = team.join("Protected");
        if retain_directory {
            // The selected local view is empty. Only the isolated fixture's
            // own empty directory is removed, never a subtree.
            anyhow::ensure!(fs::read_dir(&folder)?.next().is_none());
            fs::remove_dir(&folder)?;
        }
        for (name, bytes) in &originals {
            fs::write(team.join(name), bytes)?;
        }
        let image = team.join(originals[0].0);
        lock(&mock.state).inconsistent_metadata_name = Some(originals[0].0.to_owned());
        let interrupted = sync.sync(true);
        let pending_with_directory = retain_directory.then(|| sync.sync(false));
        let pending_upload_count = rusqlite::Connection::open(state.join("wps-sync.db"))?
            .query_row("SELECT COUNT(*) FROM wps_upload_revision WHERE confirmed_id IS NULL OR confirmed_ver IS NULL", [],
                |row| row.get::<_, i64>(0))?;
        let held_flags = cloud::shell_read_sync_flags(&image);
        let held_progress = cloud::shell_read_transfer_progress(&image);
        let held_properties = cloud::shell_read_item_properties(&image);
        let peer_commits = mock.commits();
        let peers_clean = originals[1..].iter().all(|(name, _)| {
            placeholder_clean(&team.join(name), &format!("Team/{name}"))
        });
        // A failed durable receipt belongs to the image only. Both independent
        // EXE uploads must have completed as clean placeholders, with their
        // real Shell status settled and no error, warning, transfer bit, or
        // byte progress left behind.
        let peer_shell = originals[1..].iter().map(|(name, _)| {
            let path = team.join(name);
            let flags = cloud::shell_read_sync_flags(&path);
            let progress = cloud::shell_read_transfer_progress(&path);
            let properties = cloud::shell_read_item_properties(&path);
            (name, flags, progress, properties)
        }).collect::<Vec<_>>();
        drop(sync);
        {
            let mut st = lock(&mock.state);
            st.inconsistent_metadata_name = None;
            st.omit_current_sha1 = true;
        }
        anyhow::ensure!(ids()? == initial && cloud::file_id(&state)? == index_id);
        let before = mock.blob_body_downloads();
        let mut reopened = open()?;
        let verified = reopened.sync(true);
        let retained = retain_directory && !folder.exists()
            && baseline_paths(&state).iter().any(|path| path == "Team/Protected");
        if retained {
            fs::create_dir(&folder)?;
        }
        lock(&mock.state).omit_current_sha1 = false;
        let stable = reopened.sync(false);
        let reads = mock.blob_body_downloads() - before;
        let actual = mock.commits();
        let unsettled_after_restart = rusqlite::Connection::open(state.join("wps-sync.db"))?
            .query_row("SELECT COUNT(*) FROM wps_upload_revision WHERE confirmed_id IS NULL OR confirmed_ver IS NULL", [],
                |row| row.get::<_, i64>(0))?;
        let flags = cloud::shell_read_sync_flags(&image);
        let clean = cloud::placeholder_at(&image, "Team/a-image.jpg");
        let properties = cloud::shell_read_item_properties(&image);
        let settled_peer_shell = originals[1..].iter().map(|(name, _)| {
            let path = team.join(name);
            let flags = cloud::shell_read_sync_flags(&path);
            let progress = cloud::shell_read_transfer_progress(&path);
            let properties = cloud::shell_read_item_properties(&path);
            (name, flags, progress, properties)
        }).collect::<Vec<_>>();
        let settled_peers_clean = originals[1..].iter().all(|(name, _)| {
            placeholder_clean(&team.join(name), &format!("Team/{name}"))
        });
        anyhow::ensure!(ids()? == initial && cloud::file_id(&state)? == index_id);
        if let Err(error) = reopened.detach() {
            anyhow::bail!("detach failed: {error:#}; first={interrupted:?}, recovery={verified:?}, next={stable:?}");
        }
        drop(reopened);
        assert_eq!(ids()?, initial);
        assert!(!cloud::owned_root(&root)? && !cloud::explorer_registered(&root)?);
        cloud::ensure_plain_tree(temp.path())?;
        let failure = interrupted.expect_err("contradictory metadata cannot confirm the image");
        assert!(format!("{failure:#}").contains("metadata not exact (version)"), "{failure:#}");
        assert_eq!(pending_upload_count, 1, "exactly the image upload receipt remains unconfirmed while siblings settle");
        assert_eq!(unsettled_after_restart, 0, "receipt recovery after restart must settle without another upload");
        assert_eq!(held_flags?.map(|f| f & (0x10 | 0x04)), Some(0x10));
        assert_eq!(held_progress?, None);
        let held_properties = held_properties?;
        eprintln!("held receipt Shell state: {held_properties:?}");
        match held_properties.provider_state {
            Some(7) => assert!(held_properties.custom_states.is_empty(),
                "primary native error must not have a duplicate badge: {held_properties:?}"),
            // A newly created ordinary file may retain the system PENDING_UPLOAD
            // state until it becomes a placeholder. Require the exact red ID 2
            // badge in that case; the failure flags alone are not enough.
            Some(4) => {
                let [badge] = held_properties.custom_states.as_slice() else {
                    anyhow::bail!("pending-upload primary state needs one exact red error badge: {held_properties:?}");
                };
                let desktop = std::env::current_exe()?.with_file_name("CloudSyncDesktop.exe");
                let icon = if desktop.is_file() { "CloudSyncDesktop.exe,-232" } else { "imageres.dll,-98" };
                anyhow::ensure!(badge.id == 2 && badge.value == "同步错误" && badge.icon_reference.ends_with(icon),
                    "pending-upload state lacks the exact red error badge: {held_properties:?}");
            }
            state => anyhow::bail!("durably unconfirmed upload has unexpected primary Shell state {state:?}: {held_properties:?}"),
        }
        assert!(held_properties.transfer_progress.is_none(),
            "durable receipt failure must not leave active byte progress: {held_properties:?}");
        assert!(peers_clean, "the pending image must not block either sibling");
        assert_eq!(peer_shell.len(), 2);
        for (name, flags, progress, properties) in peer_shell {
            let flags = flags?;
            assert_eq!(flags.map(|f| f & (0x10 | 0x80 | 0x04)), Some(0), "{name}: sibling must have no error/warning/transfer flags");
            assert_eq!(progress?, None, "{name}: sibling must not retain active byte progress");
            let properties = properties?;
            assert_eq!(properties.provider_state, Some(2), "{name}: sibling Shell provider state must be in sync");
            assert!(properties.transfer_progress.is_none() && properties.custom_states.is_empty(),
                "{name}: sibling must have neither active progress nor a warning/error badge: {properties:?}");
        }
        assert_eq!(peer_commits.len(), originals.len());
        if let Some(child) = hidden {
            let pending = pending_with_directory.unwrap().expect_err("receipt still inconsistent");
            assert!(format!("{pending:#}").contains("original WPS exact metadata differs"), "{pending:#}");
            let held = verified.expect_err("strict one-shot still reports the retained directory");
            assert!(format!("{held:#}").contains("recursive remote directory deletion"), "{held:#}");
            assert!(retained);
            assert_eq!(mock.content(child), b"never delete this cloud child");
        } else {
            verified?;
        }
        stable?;
        assert_eq!(actual, peer_commits, "restart must not issue another commit");
        assert_eq!(reads, 1, "exactly one full readback for the missing checksum");
        assert!(clean?.is_some());
        assert_eq!(flags?.map(|f| f & (0x10 | 0x80 | 0x04)), Some(0));
        let properties = properties?;
        assert_eq!(properties.provider_state, Some(2));
        assert!(properties.custom_states.is_empty() && properties.transfer_progress.is_none());
        assert_eq!(settled_peer_shell.len(), 2);
        for (name, flags, progress, properties) in settled_peer_shell {
            assert_eq!(flags?.map(|f| f & (0x10 | 0x80 | 0x04)), Some(0), "{name}: recovery must leave no error/warning/transfer flags");
            assert_eq!(progress?, None, "{name}: recovery must leave no active byte progress");
            let properties = properties?;
            assert_eq!(properties.provider_state, Some(2), "{name}: recovery/restart must leave sibling in sync");
            assert!(properties.transfer_progress.is_none() && properties.custom_states.is_empty(),
                "{name}: recovery must not leave a warning/error badge: {properties:?}");
        }
        assert!(settled_peers_clean, "both exe siblings remain clean placeholders after recovery and before detach");
        for (name, bytes) in originals {
            assert_eq!(fs::read(team.join(name))?, bytes);
            let (id, _, _) = actual.iter().find(|(_, n, _)| n == name).expect("missing commit");
            assert_eq!(mock.content(*id), bytes);
        }
        assert!(mock.errors().is_empty(), "{:?}", mock.errors());
        temp.disable_cleanup(false);
        Ok(())
    }

    #[cfg(feature = "owned-wps-loopback-fixture")]
    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn wps_fod_live_observer_deletes_witnessed_items_but_reviews_offline_deletion() -> anyhow::Result<()> {
        require_cloud_files();
        use cloudsync::sync_protocol::EventKind;

        let mock = MockWps::start();
        let live_file_id = mock.add_file(0, "live-delete.exe", &data(121, 12_003));
        let live_folder_id = mock.add_folder(0, "live-folder");
        let live_child_id = mock.add_file(live_folder_id, "inside.exe", &data(122, 8_111));
        let offline_id = mock.add_file(0, "offline-delete.txt", &data(123, 4_201));
        let mut temp = retained_cloud_status_temp();
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
        eprintln!("Owned live-delete fixture (retained on failure): {}", temp.path().display());
        let (root, state) = upload_root(&temp);
        let team = root.join("Team");
        let file = team.join("live-delete.exe");
        let folder = team.join("live-folder");
        let offline = team.join("offline-delete.txt");

        // Run the actual WPS watcher against only this listener and owned root.
        // The first settled summary is the live observer's boundary: only then
        // does this callback perform the two synthetic Explorer deletions.
        let mut sync = open_upload(&temp,&fixture_family, &mock, true);
        let live_prompted = Arc::new(AtomicBool::new(false));
        let callback_prompted = Arc::clone(&live_prompted);
        let callback_error = Arc::new(Mutex::new(None::<String>));
        let callback_error_state = Arc::clone(&callback_error);
        let watched_file = file.clone();
        let watched_folder = folder.clone();
        let mut started = false;
        let mut removed = BTreeSet::new();
        wps_repair_pipe::watch(&mut sync, &state, move |kind, value| {
            if kind == EventKind::SyncSummary && !started {
                started = true;
                if !(watched_file.exists() && watched_folder.join("inside.exe").exists()) {
                    *callback_error_state.lock().unwrap() = Some("initial watcher pass did not materialize the live deletion targets".into());
                    return true;
                }
                if let Err(error) = fs::remove_file(&watched_file).and_then(|()| fs::remove_dir_all(&watched_folder)) {
                    *callback_error_state.lock().unwrap() = Some(format!("live fixture deletion failed: {error}"));
                    return true;
                }
            }
            if kind == EventKind::Activity && value["action"] == "removed" {
                if let Some(path) = value["path"].as_str() {
                    if matches!(path, "Team/live-delete.exe" | "Team/live-folder") {
                        removed.insert(path.to_owned());
                    }
                }
            }
            if kind == EventKind::ProviderNotice && value["code"] == "repair-held-v1" {
                if value["payload"]["items"].as_array().is_some_and(|items| items.iter().any(|item| {
                    matches!(item["path"].as_str(), Some("Team/live-delete.exe" | "Team/live-folder"))
                })) {
                    callback_prompted.store(true, Ordering::SeqCst);
                }
            }
            removed.len() == 2
        });
        sync.detach()?;
        // Drop the exclusive index lease before simulating a fresh watcher
        // process. CFAPI is detached, but the SQLite instance lock belongs to
        // the still-live WpsSync value until it is dropped.
        drop(sync);
        if let Some(error) = callback_error.lock().unwrap().take() {
            anyhow::bail!("{error}");
        }
        assert!(!file.exists() && !folder.exists(), "live observer deletion must remove the local targets");
        assert!(offline.exists(), "unrelated offline candidate must remain local");
        assert!(!live_prompted.load(Ordering::SeqCst), "live observer deletions must not open the missing-item review");
        assert!(!mock.state.lock().unwrap().nodes.contains_key(&live_file_id));
        assert!(!mock.state.lock().unwrap().nodes.contains_key(&live_folder_id));
        assert!(!mock.state.lock().unwrap().nodes.contains_key(&live_child_id));
        assert!(mock.state.lock().unwrap().nodes.contains_key(&offline_id),
            "unrelated offline candidate must remain in WPS");
        assert_eq!(lock(&mock.state).delete_requests, 2,
            "one witnessed file and one witnessed folder are each submitted once");
        assert!(!cloudsync::cloud::owned_root(&root)? && !cloudsync::cloud::explorer_registered(&root)?);
        cloudsync::cloud::ensure_plain_tree(temp.path())?;

        // This second deletion happens while the watcher is stopped. On a new
        // watcher startup, absence alone must produce a reviewed repair offer;
        // it must not replay a remote DELETE or drop the retained baseline.
        fs::remove_file(&offline)?;
        // Detaching recorded ordinary files; on-demand needs the explicit change back.
        fixture_family.request_cloud_mode_transition(true)?;
        let mut reopened = open_upload(&temp,&fixture_family, &mock, true);
        let reviewed = Arc::new(Mutex::new(BTreeSet::new()));
        let callback_reviewed = Arc::clone(&reviewed);
        wps_repair_pipe::watch(&mut reopened, &state, move |kind, value| {
            if kind == EventKind::ProviderNotice && value["code"] == "repair-held-v1" {
                if let Some(items) = value["payload"]["items"].as_array() {
                    for item in items {
                        if item["path"] == "Team/offline-delete.txt" {
                            callback_reviewed.lock().unwrap().insert("Team/offline-delete.txt".to_owned());
                        }
                    }
                }
                return callback_reviewed.lock().unwrap().contains("Team/offline-delete.txt");
            }
            false
        });
        assert!(reviewed.lock().unwrap().contains("Team/offline-delete.txt"), "offline deletion startup must ask for review");
        assert!(lock(&mock.state).nodes.contains_key(&offline_id), "offline deletion must not be sent to WPS before review");
        assert!(baseline_paths(&state).iter().any(|path| path == "Team/offline-delete.txt"),
            "offline deletion must retain its prior baseline for review");
        reopened.detach()?;
        assert!(!cloudsync::cloud::owned_root(&root)? && !cloudsync::cloud::explorer_registered(&root)?);
        cloudsync::cloud::ensure_plain_tree(temp.path())?;
        assert!(mock.errors().is_empty(), "{:?}", mock.errors());
        temp.disable_cleanup(false);
        Ok(())
    }

    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    #[cfg(feature="owned-wps-loopback-fixture")]
    fn wps_fod_internal_index_restart_upload_and_detach(){
        require_cloud_files();
        let mock=MockWps::start();
        mock.add_file(0,"remote.bin",&data(17,4096));
        mock.add_folder(0,"Settled");
        let temp=tempfile::tempdir().unwrap();
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
        let root=temp.path().join("workspace");
        let _cleanup=Cleanup{root:root.clone()};
        let state=root.join(cloudsync::model::WORK).join(cloudsync::model::INTERNAL_INDEX);
        let cfg=config(&mock,true);
        let mut sync=WpsSync::open_owned_internal_drive_fixture(&temp,&fixture_family,&mock.fixture_listener).unwrap();
        sync.sync(true).unwrap();
        let local=root.join("Team").join("CloudSyncShell.dll");
        let bytes=data(18,8192);
        fs::write(&local,&bytes).unwrap();
        sync.sync(false).unwrap();
        assert!(!mock.commits().is_empty());
        assert!(cloudsync::cloud::is_placeholder(&root.join("Team/Settled")));
        drop(sync);
        let mut sync=WpsSync::open_owned_internal_drive_fixture(&temp,&fixture_family,&mock.fixture_listener).unwrap();
        sync.sync(false).unwrap();
        drop(sync);
        fixture_family.detach_registered_fixture(&temp,&root,&state,&cfg).unwrap();
        assert_eq!(fs::read(local).unwrap(),bytes);
        assert!(!cloudsync::cloud::owned_root(&root).unwrap());
    }

    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn wps_fod_internal_index_is_hidden_and_never_synchronized(){
        require_cloud_files();
        use std::os::windows::fs::MetadataExt;
        let mock=MockWps::start();
        let preserved=mock.add_folder(0,".cloudsync-work");
        let preserved_contents=data(70,1024);
        let preserved_file=mock.add_file(preserved,"remote-user-data.bin",&preserved_contents);
        let temp=tempfile::tempdir().unwrap();
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
        let (root,_)=new_root(&temp,"wps-fod-internal-index");
        let work=root.join(cloudsync::model::WORK);
        let state=work.join(cloudsync::model::INTERNAL_INDEX);
        let _cleanup=Cleanup{root:root.clone()};
        assert!(!cloudsync::cloud::owned_root(&root).unwrap());
        let mut sync=WpsSync::open_test_registered(&temp,&fixture_family,&root,&state,&config(&mock,true)).unwrap();
        sync.sync(true).unwrap();
        assert_eq!(fs::metadata(&work).unwrap().file_attributes()&2,2);
        assert_eq!(fs::metadata(&state).unwrap().file_attributes()&2,2);
        // Explorer shows the metadata as excluded. That needs placeholders, but
        // local-only ones: never uploaded, never released from the disk.
        let local_only=|p:&Path|cloudsync::cloud::excluded_placeholder(p).unwrap()
            &&cloudsync::cloud::placeholder_is_excluded(p).unwrap()==Some(true);
        for p in [&work,&state,&state.join("wps-sync.db")]{assert!(local_only(p),"{}",p.display());}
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
        assert!(!cloudsync::cloud::is_placeholder(&sentinel)||local_only(&sentinel));
        assert_eq!(cloudsync::cloud::shell_read_transfer_progress(&state).ok().flatten(),None);
        sync.detach().unwrap();
        assert!(!cloudsync::cloud::owned_root(&root).unwrap());
        for p in [&work,&state,&sentinel]{assert!(!cloudsync::cloud::is_placeholder(p),"{}",p.display());}
        assert_eq!(fs::read(&sentinel).unwrap(),local);
        assert!(mock.errors().is_empty(),"{:?}",mock.errors());
    }

    #[test]
    #[cfg_attr(not(feature = "owned-wps-loopback-fixture"), ignore = "requires an owned loopback upload listener (--features owned-wps-loopback-fixture)")]
    fn wps_fod_retrofits_existing_synced_ordinary_files_without_reupload() {
        require_cloud_files();
        let mock = MockWps::start();
        let temp = tempfile::tempdir().unwrap();
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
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
            let mut old = open_upload(&temp,&fixture_family, &mock, false);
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
            fixture_family.request_cloud_mode_transition(true).unwrap();
            let mut sync = open_upload(&temp,&fixture_family, &mock, true);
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

    #[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
    #[test]
    fn wps_pause_third_party_reads_respect_hydration_policy_and_resident_bytes() {
        require_cloud_files();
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

        let spawn_agent = |policy: &str, first: bool| {
            let mut child = cli(&isolated, "pause-read", first)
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
        let (mut child, rx, reader) = spawn_agent("reject", true);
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
        let (mut child, rx, reader) = spawn_agent("allow", false);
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

    #[cfg(feature = "owned-wps-loopback-fixture")]
    include!("support/wps_large_progress.rs");
    #[cfg(feature = "owned-wps-loopback-fixture")]
    include!("support/wps_hydration_progress.rs");
}
