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

#[cfg(all(windows, feature = "owned-wps-loopback-fixture"))]
#[path = "support/wps_repair_pipe.rs"]
mod wps_repair_pipe;
#[cfg(all(windows, feature = "owned-wps-loopback-fixture"))]
#[path = "support/wps_conflict_review.rs"]
mod wps_conflict_review;

use cloudsync::remote_store::Config;
#[cfg(feature="owned-wps-loopback-fixture")]
use cloudsync::wps::sync::OwnedSyncFixture;
use cloudsync::wps::{ops, WpsClient, WpsSync};
use serde_json::{json, Value};
use protocol_digest::Digest as _;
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
/// Codec and compressed stream of a single stored object, without its self-describing header.
fn stored_frame(stored: &[u8]) -> (wps365_sdk::transform::CompressModeV2, &[u8]) {
    use wps365_sdk::transform::{CompressModeV2, CsCompHeader, CS_COMP_HEADER_SIZE};
    let codec = CsCompHeader::parse(stored).expect("stored object must carry the CSCOMP header").codec;
    let frame = &stored[CS_COMP_HEADER_SIZE..];
    let magic: &[u8] = match codec {
        CompressModeV2::Gzip => &[0x1f, 0x8b],
        CompressModeV2::Zstd => &[0x28, 0xb5, 0x2f, 0xfd],
        CompressModeV2::Off => unreachable!("a stored header always names a codec"),
    };
    assert!(frame.starts_with(magic), "stored stream does not match its header codec");
    (codec, frame)
}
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
    hex(&protocol_digest::Sha1::digest(bytes))
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&protocol_digest::Sha256::digest(bytes))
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
    range: Option<String>,
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TransferRoute { Upload, Download, BlockPart, DownloadRange, MixedUpload, UploadTicketBatch }

#[cfg(feature="owned-wps-loopback-fixture")]
#[derive(Default)]
struct TransferProbeState {
    entered: usize,
    completed: usize,
    names: Vec<String>,
    batch_index: usize,
    batch_count: usize,
    distinct_upload_names: BTreeSet<String>,
    barrier_names: Vec<String>,
    released_batches: BTreeSet<usize>,
    peak_batch: usize,
    after_409: bool,
    active_after_409: usize,
    peak_after_409: usize,
    timed_out: bool,
}

#[cfg(feature="owned-wps-loopback-fixture")]
struct TransferProbe {
    route: TransferRoute,
    batch_limit: usize,
    total_expected: usize,
    timeout: Duration,
    fail_name: Option<String>,
    required_names: Option<BTreeSet<String>>,
    state: Mutex<TransferProbeState>,
    changed: Condvar,
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[derive(Debug)]
struct TransferProbeSnapshot {
    entered: usize,
    completed: usize,
    names: Vec<String>,
    barrier_names: Vec<String>,
    peak_batch: usize,
    peak_after_409: usize,
    timed_out: bool,
}

#[cfg(feature="owned-wps-loopback-fixture")]
struct TransferProbeLease {
    probe: Arc<TransferProbe>,
    fail_response: bool,
    after_409: bool,
}

#[cfg(feature="owned-wps-loopback-fixture")]
impl TransferProbe {
    fn new(route: TransferRoute, batch_limit: usize, total_expected: usize, fail_name: Option<&str>) -> Arc<Self> {
        assert!(batch_limit > 0 && total_expected > 0);
        Arc::new(Self {
            route,
            batch_limit,
            total_expected,
            timeout: Duration::from_secs(3),
            fail_name: fail_name.map(str::to_owned),
            required_names: None,
            state: Mutex::new(TransferProbeState::default()),
            changed: Condvar::new(),
        })
    }

    fn mixed_upload_batch(names: &[&str]) -> Arc<Self> {
        let required_names = names.iter().map(|name| (*name).to_owned()).collect::<BTreeSet<_>>();
        assert!(!required_names.is_empty());
        Arc::new(Self {
            route: TransferRoute::MixedUpload,
            batch_limit: required_names.len(),
            total_expected: required_names.len(),
            timeout: Duration::from_secs(90),
            fail_name: None,
            required_names: Some(required_names),
            state: Mutex::new(TransferProbeState::default()),
            changed: Condvar::new(),
        })
    }

    fn upload_ticket_batch(names: &[&str]) -> Arc<Self> {
        let required_names = names.iter().map(|name| (*name).to_owned()).collect::<BTreeSet<_>>();
        assert!(!required_names.is_empty());
        Arc::new(Self {
            route: TransferRoute::UploadTicketBatch,
            batch_limit: required_names.len(),
            total_expected: required_names.len(),
            timeout: Duration::from_secs(90),
            fail_name: None,
            required_names: Some(required_names),
            state: Mutex::new(TransferProbeState::default()),
            changed: Condvar::new(),
        })
    }

    fn matches(&self, method: &str, path: &str, has_range: bool) -> bool {
        match self.route {
            TransferRoute::Upload => method == "PUT" && path.starts_with("/upload/"),
            TransferRoute::Download => method == "GET" && path.starts_with("/blob/"),
            TransferRoute::BlockPart => method == "PUT" && path.starts_with("/block-storage/") && path.contains("/part/"),
            TransferRoute::DownloadRange => method == "GET" && path.starts_with("/blob/") && has_range,
            TransferRoute::MixedUpload => method == "PUT" && (path.starts_with("/upload/") ||
                (path.starts_with("/block-storage/") && path.contains("/part/"))),
            TransferRoute::UploadTicketBatch => method == "PUT" &&
                matches!(path, "/api/v5/files/upload/create_update" | "/api/v5/files/upload/block"),
        }
    }

    fn enter(self: &Arc<Self>, name: &str) -> TransferProbeLease {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.entered += 1;
        state.names.push(name.to_owned());
        let after_409 = state.after_409;
        if after_409 {
            state.active_after_409 += 1;
            state.peak_after_409 = state.peak_after_409.max(state.active_after_409);
        }
        if let Some(required_names) = &self.required_names {
            if !state.released_batches.contains(&0) {
                state.batch_count += 1;
                state.peak_batch = state.peak_batch.max(state.batch_count);
                let base = if self.route == TransferRoute::UploadTicketBatch { name.to_owned() }
                    else { name.split_once(" part ").map_or(name, |(file, _)| file).to_owned() };
                state.distinct_upload_names.insert(base);
                if required_names.is_subset(&state.distinct_upload_names) {
                    state.barrier_names = state.names.clone();
                    state.released_batches.insert(0);
                    self.changed.notify_all();
                } else {
                    let deadline = Instant::now() + self.timeout;
                    while !state.released_batches.contains(&0) {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            state.timed_out = true;
                            state.released_batches.insert(0);
                            self.changed.notify_all();
                            break;
                        }
                        let (next, wait) = self.changed.wait_timeout(state, remaining).unwrap_or_else(|e| e.into_inner());
                        state = next;
                        if wait.timed_out() && !state.released_batches.contains(&0) {
                            state.timed_out = true;
                            state.released_batches.insert(0);
                            self.changed.notify_all();
                            break;
                        }
                    }
                }
            }
            return TransferProbeLease { probe: Arc::clone(self), fail_response: false, after_409 };
        }
        let batch = state.batch_index;
        let expected = self.total_expected.saturating_sub(batch * self.batch_limit).min(self.batch_limit);
        state.batch_count += 1;
        let batch_count = state.batch_count;
        state.peak_batch = state.peak_batch.max(batch_count);
        if batch_count >= expected {
            state.released_batches.insert(batch);
            state.batch_index += 1;
            state.batch_count = 0;
            self.changed.notify_all();
        } else if !state.released_batches.contains(&batch) {
            let deadline = Instant::now() + self.timeout;
            while !state.released_batches.contains(&batch) {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    state.timed_out = true;
                    state.released_batches.insert(batch);
                    if state.batch_index == batch {
                        state.batch_index += 1;
                        state.batch_count = 0;
                    }
                    self.changed.notify_all();
                    break;
                }
                let (next, wait) = self.changed.wait_timeout(state, remaining).unwrap_or_else(|e| e.into_inner());
                state = next;
                if wait.timed_out() && !state.released_batches.contains(&batch) {
                    state.timed_out = true;
                    state.released_batches.insert(batch);
                    if state.batch_index == batch {
                        state.batch_index += 1;
                        state.batch_count = 0;
                    }
                    self.changed.notify_all();
                    break;
                }
            }
        }
        TransferProbeLease {
            probe: Arc::clone(self),
            fail_response: self.fail_name.as_deref() == Some(name),
            after_409,
        }
    }

    fn mark_after_409(&self) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).after_409 = true;
    }

    fn snapshot(&self) -> TransferProbeSnapshot {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        TransferProbeSnapshot {
            entered: state.entered,
            completed: state.completed,
            names: state.names.clone(),
            barrier_names: state.barrier_names.clone(),
            peak_batch: state.peak_batch,
            peak_after_409: state.peak_after_409,
            timed_out: state.timed_out,
        }
    }
}

#[cfg(feature="owned-wps-loopback-fixture")]
impl Drop for TransferProbeLease {
    fn drop(&mut self) {
        let mut state = self.probe.state.lock().unwrap_or_else(|e| e.into_inner());
        state.completed += 1;
        if self.after_409 { state.active_after_409 = state.active_after_409.saturating_sub(1); }
    }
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
    block_key: Option<String>,
}

#[derive(Clone, Debug)]
struct BlockSession {
    upload_id: String,
    key: String,
    store: String,
    group_id: i64,
    parent_id: i64,
    name: String,
    size: usize,
    max_parts: u64,
    sha1: String,
    parts: BTreeMap<u64, Vec<u8>>,
    part_md5: BTreeMap<u64, String>,
    part_etags: BTreeMap<u64, String>,
    merge_body: Option<String>,
}

#[derive(Clone, Debug)]
struct PrecomputedBlockSample {
    bytes: Arc<Vec<u8>>,
    sha1: String,
    sha256: String,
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
/// How the server answers the question for older versions of a file.
#[derive(Clone, Copy, Debug, PartialEq)]
enum History { Complete, OnlyCurrent, NoEndpoint, Fails, Refused, Repeats }
struct MockState {
    history: History,
    older: BTreeMap<i64, Vec<Node>>,
    rapid_fixture_enabled: bool,
    rapid_fixture_connection_test: bool,
    rapid_fixture_lookup_accepted:bool,
    body_selector_fixture:bool,
    known_header_selector_fixture:bool,
    contradictory_selector_fixture:bool,
    transfer_delay_ms:u64,
    chunked_blob_fixture:Option<(i64,bool)>, // exact owned blob id, optionally short
    interrupt_chunked_once: Option<i64>,
    corrupt_blob_once: Option<i64>,
    #[cfg(feature="owned-wps-loopback-fixture")]
    drift_version_after_blob_once: Option<i64>,
    omit_listing_sha:bool, verification_blob_unavailable:bool, receipt_interrupted_fault:bool, receipt_failed_blobs:Vec<i64>,
    omit_commit_identity_once:Option<String>,
    #[cfg(feature="owned-wps-loopback-fixture")]
    commit_503_after_apply_once:Option<String>,
    #[cfg(feature="owned-wps-loopback-fixture")]
    commit_disconnect_after_apply_once:Option<String>,
    #[cfg(feature="owned-wps-loopback-fixture")]
    commit_disconnect_before_apply_once:Option<String>,
    #[cfg(feature="owned-wps-loopback-fixture")]
    transfer_probe:Option<Arc<TransferProbe>>,
    partial_blob_downloads: Vec<(i64, u64, u64, u64)>,
    empty_checksum_target:Option<String>,
    // This is a test endpoint capability, not a claim about real WPS. The
    // default still requires the old version's checksum for updates.
    checksumless_update_ticket:Option<(i64,i64)>,
    committed_metadata_patch:Option<(String,Value)>,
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
    block_sessions: BTreeMap<String, BlockSession>,
    block_precomputed_samples: BTreeMap<String, Arc<PrecomputedBlockSample>>,
    next_block_session: u64,
    block_create_bodies: Vec<Value>,
    block_part_ticket_bodies: Vec<Value>,
    block_merge_bodies: Vec<Value>,
    block_part_uploads: Vec<(String, u64, usize)>,
    block_merge_uploads: Vec<String>,
    block_merge_in_flight: BTreeSet<String>,
    block_fail_part_ticket_once: Option<(String, u64)>,
    block_disconnect_part_ticket_once: Option<(String, u64)>,
    block_disconnect_part_storage_once: Option<(String, u64)>,
    block_part_409_once: Option<(String, u64)>,
    block_part_409_always: Option<(String, u64)>,
    block_part_409_rejections: Vec<(String, u64)>,
    block_max_parts: u64,
    range_not_supported: bool,
    reject_dotfile_names: bool,
    refuse_uploads: bool,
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
    // Sum of mock blob response payload lengths, not a network delivery claim.
    blob_response_payload_bytes: u64,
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
    lose_folder_delete_ack: bool,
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
    /// Answer "rename" or "move" with this status and reason, and change nothing.
    #[cfg(feature="owned-wps-loopback-fixture")]
    namespace_refusals: BTreeMap<&'static str, (u16, &'static str)>,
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
            history: History::Complete,
            older: BTreeMap::new(),
            addr,
            rapid_fixture_enabled:false,
            rapid_fixture_connection_test:false,
            rapid_fixture_lookup_accepted:false,
            body_selector_fixture:false,
            known_header_selector_fixture:false,
            contradictory_selector_fixture:false,
            transfer_delay_ms:0,
            chunked_blob_fixture:None,
            interrupt_chunked_once: None,
            corrupt_blob_once: None,
            #[cfg(feature="owned-wps-loopback-fixture")]
            drift_version_after_blob_once:None,
            omit_listing_sha:false, verification_blob_unavailable:false, receipt_interrupted_fault:false, receipt_failed_blobs:Vec::new(),
            omit_commit_identity_once:None,
            #[cfg(feature="owned-wps-loopback-fixture")]
            commit_503_after_apply_once:None,
            #[cfg(feature="owned-wps-loopback-fixture")]
            commit_disconnect_after_apply_once:None,
            #[cfg(feature="owned-wps-loopback-fixture")]
            commit_disconnect_before_apply_once:None,
            #[cfg(feature="owned-wps-loopback-fixture")]
            transfer_probe:None,
            partial_blob_downloads:Vec::new(),
            empty_checksum_target:None,
            checksumless_update_ticket:None,
            committed_metadata_patch:None,
            alias_folder_metadata:false,
            multiple_sessions:false,
            issued_kso:BTreeSet::new(),
            race:None,
            nodes,
            next_id: 1000,
            clock: 1_700_001_000,
            pending: BTreeMap::new(),
            next_token: 0,
            block_sessions: BTreeMap::new(),
            block_precomputed_samples: BTreeMap::new(),
            next_block_session: 0,
            block_create_bodies: Vec::new(),
            block_part_ticket_bodies: Vec::new(),
            block_merge_bodies: Vec::new(),
            block_part_uploads: Vec::new(),
            block_merge_uploads: Vec::new(),
            block_merge_in_flight: BTreeSet::new(),
            block_fail_part_ticket_once: None,
            block_disconnect_part_ticket_once: None,
            block_disconnect_part_storage_once: None,
            block_part_409_once: None,
            block_part_409_always: None,
            block_part_409_rejections: Vec::new(),
            block_max_parts: BLOCK_TEST_MAX_PARTS,
            range_not_supported: false,
            reject_dotfile_names: false,
            refuse_uploads: false,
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
            blob_response_payload_bytes: 0,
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
            lose_folder_delete_ack: false,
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
            namespace_refusals: BTreeMap::new(),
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

    #[cfg(feature="owned-wps-loopback-fixture")]
    fn start_empty_concurrent() -> Self { Self::start_mode(true, true) }

    #[cfg(feature="owned-wps-loopback-fixture")]
    fn start_empty_transfer_concurrent() -> Self {
        let server = Self::start_mode(true, true);
        // The owned fixture supplies one fixed, test-only KSO. Keep connection
        // workers concurrent without requiring the multi-session grant flow.
        state_lock(&server.state).multiple_sessions = false;
        server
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

    #[cfg(feature="owned-wps-loopback-fixture")]
    fn refuse_uploads(&self, refuse: bool) {
        state_lock(&self.state).refuse_uploads = refuse;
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
        let older = node.clone();
        node.content = bytes.to_vec();
        node.fver += 1;
        node.mtime = mtime;
        let version = node.fver;
        st.older.entry(id).or_default().insert(0, older);
        version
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

fn read_request(stream: &mut TcpStream,transfer_delay_ms:u64) -> std::io::Result<Option<HttpRequest>> {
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
        if method=="PUT"&&transfer_delay_ms>0{thread::sleep(Duration::from_millis(transfer_delay_ms));}
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "request body ended early"));
        }
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(content_length);
    Ok(Some(HttpRequest { method, path, query, headers, body }))
}

fn write_response(stream: &mut TcpStream, response: HttpResponse, pause: Duration) -> std::io::Result<()> {
    // The handler has consumed the request and applied its synthetic mutation.
    // Close the owned TCP stream before any status line or response bytes.
    if response.disconnect_before_response{
        return stream.shutdown(std::net::Shutdown::Write);
    }
    let reason = match response.status {
        200 => "OK",
        206 => "Partial Content",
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
    }else if pause.is_zero(){out.extend_from_slice(&response.body);}
    stream.write_all(&out)?;
    if !response.chunked&&!pause.is_zero(){
        for part in response.body.chunks(64*1024){stream.write_all(part)?;stream.flush()?;thread::sleep(pause);}
    }
    stream.flush()
}

fn serve_connection(mut stream: TcpStream, state: Arc<Mutex<MockState>>) -> std::io::Result<()> {
    let delay=state_lock(&state).transfer_delay_ms;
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
            range: request.header("range").map(str::to_owned),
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
    let mut response = handle_request(&state, addr, &request);
    let pause=if request.method=="GET"&&request.path.starts_with("/blob/"){Duration::from_millis(delay)}else{Duration::ZERO};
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
    #[cfg(feature="owned-wps-loopback-fixture")]
    let transfer_lease = {
        let (probe, name) = {
            let st = state_lock(&state);
            let name = if request.method == "PUT" && request.path.starts_with("/upload/") {
                request.path.strip_prefix("/upload/").and_then(|token| st.pending.get(token)).map(|p| p.name.clone())
            } else if request.method == "PUT" && request.path == "/api/v5/files/upload/create_update" {
                serde_json::from_slice::<Value>(&request.body).ok().and_then(|body| body.get("name").and_then(Value::as_str).map(str::to_owned))
            } else if request.method == "PUT" && request.path == "/api/v5/files/upload/block" {
                serde_json::from_slice::<Value>(&request.body).ok().and_then(|body| {
                    let upload_id = body.get("upload_id")?.as_str()?;
                    let part = body.get("part_number")?.as_u64()?;
                    st.block_sessions.get(upload_id).map(|session| format!("{} part {part}", session.name))
                })
            } else if request.method == "PUT" && request.path.starts_with("/block-storage/") {
                let parts: Vec<_> = request.path.split('/').collect();
                parts.get(2).and_then(|upload_id| st.block_sessions.get(*upload_id)).map(|s| {
                    format!("{} part {}", s.name, parts.get(4).copied().unwrap_or("?"))
                })
            } else if request.method == "GET" {
                request.path.strip_prefix("/blob/").and_then(|id| id.parse::<i64>().ok()).and_then(|id| st.nodes.get(&id)).map(|n| n.name.clone())
            } else { None };
            let label = if request.method == "GET" {
                request.header("range").map(|range| format!("{} {range}", name.as_deref().unwrap_or(&request.path))).or(name)
            } else { name };
            (st.transfer_probe.clone(), label)
        };
        probe.and_then(|probe| {
            if probe.matches(&request.method, &request.path, request.header("range").is_some()) {
                Some(probe.enter(name.as_deref().unwrap_or(&request.path)))
            } else { None }
        })
    };
    #[cfg(feature="owned-wps-loopback-fixture")]
    if response.status == 409 {
        if let Some(lease) = transfer_lease.as_ref() { lease.probe.mark_after_409(); }
    }
    #[cfg(feature="owned-wps-loopback-fixture")]
    if transfer_lease.as_ref().is_some_and(|lease| lease.fail_response) {
        response.status = 400;
        response.headers = vec![("Content-Type".into(), "application/json".into())];
        response.body = json!({"result":"badRequest","fixture":"one in-flight transfer failed"}).to_string().into_bytes();
    }
    #[cfg(feature="owned-wps-loopback-fixture")]
    let range_ignored = request.header("range").is_some() && response.status == 200;
    let result = write_response(&mut stream, response, pause);
    // A client that asked for a range drops a whole-object reply unread.
    #[cfg(feature="owned-wps-loopback-fixture")]
    let result = result.or_else(|error| match error.kind() {
        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
            if range_ignored => Ok(()),
        _ => Err(error),
    });
    #[cfg(feature="owned-wps-loopback-fixture")]
    drop(transfer_lease);
    result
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
    if req.method == "POST" {
        let parts: Vec<_> = req.path.trim_start_matches('/').split('/').collect();
        if let ["block-storage", upload_id, "merge"] = parts.as_slice() {
            return match handle_block_merge_storage_concurrent(state, req, upload_id) {
                Ok(response) => response,
                Err(message) => {
                    state_lock(state).protocol_errors.push(format!("{} {}: {}", req.method, req.path, message));
                    HttpResponse::json(400, json!({"result":"InvalidArgument","msg":message}))
                }
            };
        }
    }
    let mut st = state_lock(state);
    let auth_kind = if req.path.starts_with("/blob/") || req.path.starts_with("/upload/") || req.path.starts_with("/block-storage/") {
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
        ("GET", ["api", "v3", "files", file_id, "histories"]) => parse_id(file_id).and_then(|id| handle_histories(&mut st, req, id)),
        ("GET", ["blob", file_id]) => parse_id(file_id).and_then(|file_id| handle_blob(&mut st, req, file_id)),
        ("GET", ["api", "v5", "files", "rapidupload"]) => handle_rapid_lookup(&mut st, req),
        ("PUT", ["api", "v5", "files", "upload", "create_update"]) => handle_create_update(&mut st, req),
        ("POST", ["api", "v5", "files", "upload", "block"]) => handle_block_create(&mut st, req),
        ("PUT", ["api", "v5", "files", "upload", "block"]) => handle_block_part_ticket(&mut st, req),
        ("POST", ["api", "v5", "files", "upload", "block", "merge"]) => handle_block_merge_ticket(&mut st, req),
        ("PUT", ["upload", token]) => handle_upload(&mut st, req, token),
        ("PUT", ["block-storage", upload_id, "part", part_number]) => {
            parse_id(part_number).and_then(|part| handle_block_part_storage(&mut st, req, upload_id, part as u64))
        }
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

fn handle_histories(st: &mut MockState, req: &HttpRequest, id: i64) -> Result<HttpResponse, String> {
    let number = |key: &str| req.query(key).and_then(|v| v.parse::<usize>().ok()).ok_or(format!("histories needs {key}"));
    let (offset, count) = (number("offset")?, number("count")?);
    let node = st.nodes.get(&id).ok_or("histories of an unknown file")?;
    match st.history {
        History::NoEndpoint => return Ok(HttpResponse::json(404, json!({"result": "NotFound", "msg": "no such endpoint"}))),
        History::Fails => return Ok(HttpResponse::json(500, json!({"result": "InternalError", "msg": "try later"}))),
        History::Refused => return Ok(HttpResponse::json(403, json!({"result": "PermissionDenied", "msg": "not allowed"}))),
        _ => {}
    }
    let mut versions = vec![node.clone()];
    if st.history != History::OnlyCurrent { versions.extend(st.older.get(&id).into_iter().flatten().cloned()); }
    // A server may send fewer entries than asked for.
    let offset = if st.history == History::Repeats { 0 } else { offset };
    let count = if st.history == History::Repeats { 1 } else { count.min(2) };
    let list: Vec<_> = versions.iter().enumerate().skip(offset).take(count).map(|(i, v)| json!({
        "id": if i == 0 { 0 } else { 1000 + v.fver }, "fileid": id, "groupid": v.group_id, "parentid": v.parent_id,
        "fname": v.name, "fsize": v.fsize(), "mtime": v.mtime, "ctime": v.ctime, "fver": v.fver, "fsha": v.fsha(), "deleted": false,
    })).collect();
    Ok(HttpResponse::json(200, json!({"result": "ok", "histories": list})))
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
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\\') {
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
    if let Some((name,patch))=&st.committed_metadata_patch {
        if &node.name==name && st.commits.iter().any(|commit|commit.id==file_id) {
            for (key,value) in patch.as_object().unwrap() {
                if value.is_null() { info.as_object_mut().unwrap().remove(key); }
                else { info[key]=value.clone(); }
            }
        }
    }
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

fn handle_blob(st: &mut MockState, req: &HttpRequest, file_id: i64) -> Result<HttpResponse, String> {
    if st.verification_blob_unavailable{return Ok(HttpResponse::json(503,json!({"result":"temporarily unavailable"})))}
    let node = st.nodes.get(&file_id).ok_or_else(|| format!("blob for unknown file {file_id}"))?;
    if node.is_folder {
        return Err(format!("blob requested for folder {file_id}"));
    }
    if st.receipt_interrupted_fault&&node.parent_id==ROOT_ID&&node.name=="receipt-interrupted.txt"{st.receipt_failed_blobs.push(file_id);return Ok(HttpResponse::json(503,json!({"result":"temporarily unavailable"})))}
    st.blob_downloads.push(file_id);
    let fixture=st.chunked_blob_fixture.filter(|(id,_)|*id==file_id);
    let mut body=node.content.clone();
    if let Some(range) = req.header("range") {
        if st.range_not_supported {
            st.blob_response_payload_bytes+=body.len() as u64;
            return Ok(HttpResponse {
                disconnect_before_response:false,
                chunked:false,
                interrupt_chunked:false,
                status:200,
                headers:vec![("Content-Type".into(), "application/octet-stream".into())],
                body,
            });
        }
        let spec = range.strip_prefix("bytes=").ok_or_else(|| format!("unsupported byte range {range:?}"))?;
        let (first, last) = spec.split_once('-').ok_or_else(|| format!("invalid byte range {range:?}"))?;
        let start = first.parse::<u64>().map_err(|_| format!("invalid byte-range start {first:?}"))?;
        let end = last.parse::<u64>().map_err(|_| format!("invalid byte-range end {last:?}"))?;
        let total = body.len() as u64;
        if start > end || end >= total { return Err(format!("byte range {start}-{end} exceeds object size {total}")); }
        let sliced = body[start as usize..=end as usize].to_vec();
        st.partial_blob_downloads.push((file_id, start, end, total));
        st.blob_response_payload_bytes+=sliced.len() as u64;
        return Ok(HttpResponse {
            disconnect_before_response:false,
            chunked:false,
            interrupt_chunked:false,
            status:206,
            headers:vec![
                ("Content-Type".into(), "application/octet-stream".into()),
                ("Content-Range".into(), format!("bytes {start}-{end}/{total}")),
                ("Accept-Ranges".into(), "bytes".into()),
            ],
            body:sliced,
        });
    }
    if fixture.is_some_and(|(_,short)|short){body.pop();}
    if st.corrupt_blob_once == Some(file_id) {
        st.corrupt_blob_once = None;
        *body.last_mut().ok_or("empty corrupt blob fixture")? ^= 1;
    }
    #[cfg(feature="owned-wps-loopback-fixture")]
    if st.drift_version_after_blob_once==Some(file_id){
        st.drift_version_after_blob_once=None;
        let node=st.nodes.get_mut(&file_id).ok_or("fixture version-drift file missing")?;
        node.fver+=1;
    }
    let interrupted = fixture.is_some() && st.interrupt_chunked_once == Some(file_id);
    if interrupted {
        st.interrupt_chunked_once = None;
        body.truncate(1024 * 1024);
    }
    st.blob_response_payload_bytes+=body.len() as u64;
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
            // Only the explicitly configured exact checksumless synthetic
            // version accepts an omitted previous-version SHA1. If supplied,
            // it must still match actual prior bytes. The new upload's SHA1
            // and SHA256, scope, ID, version and later body proof are unchanged.
            let accepts_missing_prior=st.checksumless_update_ticket==Some((file.id,file.fver))
                &&st.empty_checksum_target.as_deref()==Some(file.name.as_str());
            if !accepts_missing_prior||body.get("file_sha1").is_some(){
                let file_sha1 = req_json_str(body, "file_sha1")?;
                if file_sha1 != file.fsha() {
                    return Err(format!("update file_sha1 {file_sha1} does not match existing fsha {}", file.fsha()));
                }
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
    if st.refuse_uploads || st.reject_dotfile_names && ticket.name.starts_with('.') {
        return Ok(HttpResponse::json(403, json!({"result":"permissionDenied","msg":"leading-dot name rejected"})));
    }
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
            block_key: None,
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

const BLOCK_TEST_MIN_PART: u64 = 5 * 1024 * 1024;
const BLOCK_TEST_MAX_PART: u64 = 16 * 1024 * 1024;
const BLOCK_TEST_MAX_PARTS: u64 = 2;

fn block_test_geometry(size: u64) -> Result<(u64, u64), String> {
    block_test_geometry_with_max_parts(size, BLOCK_TEST_MAX_PARTS)
}

fn block_test_geometry_with_max_parts(size: u64, max_parts: u64) -> Result<(u64, u64), String> {
    if size == 0 { return Err("block object size must be positive".into()); }
    if max_parts == 0 { return Err("block session must permit at least one part".into()); }
    let part_size = BLOCK_TEST_MIN_PART.max(10 * 1024 * 1024).max(size.div_ceil(max_parts));
    if part_size > BLOCK_TEST_MAX_PART { return Err("block object exceeds synthetic part limit".into()); }
    Ok((part_size, size.div_ceil(part_size)))
}

fn md5_hex(bytes: &[u8]) -> String {
    ::hex::encode(protocol_digest::Md5::digest(bytes))
}

fn md5_base64(bytes: &[u8]) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    STANDARD.encode(protocol_digest::Md5::digest(bytes))
}

fn handle_block_create(st: &mut MockState, req: &HttpRequest) -> Result<HttpResponse, String> {
    let body = json_object(req)?;
    st.block_create_bodies.push(body.clone());
    if req_json_str(&body, "file_id")? != "0" { return Err("block create must be a new file".into()); }
    let group_id = req_str_int(&body, "group_id")?;
    let parent_id = req_str_int(&body, "parent_id")?;
    let name = req_json_str(&body, "name")?;
    let sha1 = req_json_str(&body, "hash")?;
    let size = req_str_int(&body, "size")?;
    if group_id != GROUP_ID || parent_id != ROOT_ID || size <= 20 * 1024 * 1024 {
        return Err("block create scope or threshold differs from owned fixture".into());
    }
    if sha1.len() != 40 || !sha1.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("block create SHA1 is malformed".into());
    }
    validate_file_name(&name)?;
    if body.get("tried_store").and_then(Value::as_array).is_none_or(|v| !v.is_empty()) {
        return Err("block create tried_store must be an empty array".into());
    }
    if st.nodes.values().any(|n| !n.is_folder && n.group_id == group_id && n.parent_id == parent_id && n.name == name) {
        return Err("block create fixture only accepts a new object".into());
    }
    let size = usize::try_from(size).map_err(|_| "block size does not fit this host")?;
    let max_parts = st.block_max_parts;
    let _ = block_test_geometry_with_max_parts(size as u64, max_parts)?;
    st.next_block_session += 1;
    let upload_id = format!("block-session-{}", st.next_block_session);
    let key = format!("block-object-{}", st.next_block_session);
    let store = "ks3".to_owned();
    st.block_sessions.insert(upload_id.clone(), BlockSession {
        upload_id: upload_id.clone(), key: key.clone(), store: store.clone(), group_id, parent_id,
        name, size, max_parts, sha1, parts: BTreeMap::new(), part_md5: BTreeMap::new(), part_etags: BTreeMap::new(), merge_body: None,
    });
    Ok(HttpResponse::json(200, json!({
        "result":"ok", "key":key, "store":store, "upload_id":upload_id,
        "min_part_size":BLOCK_TEST_MIN_PART, "max_part_size":BLOCK_TEST_MAX_PART,
        "max_parts":max_parts,
    })))
}

fn handle_block_part_ticket(st: &mut MockState, req: &HttpRequest) -> Result<HttpResponse, String> {
    let body = json_object(req)?;
    st.block_part_ticket_bodies.push(body.clone());
    let key = req_json_str(&body, "key")?;
    let store = req_json_str(&body, "store")?;
    let upload_id = req_json_str(&body, "upload_id")?;
    let part = req_json_i64(&body, "part_number")?;
    let part = u64::try_from(part).map_err(|_| "negative block part number")?;
    let size = req_json_i64(&body, "part_size")?;
    let size = u64::try_from(size).map_err(|_| "negative block part size")?;
    let md5 = req_json_str(&body, "md5")?;
    if md5.len() != 32 || !md5.bytes().all(|b| b.is_ascii_hexdigit()) { return Err("block part MD5 is malformed".into()); }
    let session = st.block_sessions.get(&upload_id).cloned().ok_or("unknown block session")?;
    if key != session.key || store != session.store { return Err("block part ticket session identity differs".into()); }
    let (part_size, count) = block_test_geometry_with_max_parts(session.size as u64, session.max_parts)?;
    if part == 0 || part > count { return Err("block part number outside session".into()); }
    let offset = (part - 1).checked_mul(part_size).ok_or("block part offset overflow")?;
    let expected = (session.size as u64 - offset).min(part_size);
    if size != expected { return Err("block part ticket size differs from session geometry".into()); }
    if st.block_fail_part_ticket_once.as_ref().is_some_and(|(name, n)| name == &session.name && *n == part) {
        st.block_fail_part_ticket_once.take();
        return Ok(HttpResponse::json(503, json!({"result":"serviceUnavailable"})));
    }
    if st.block_disconnect_part_ticket_once.as_ref().is_some_and(|(name, n)| name == &session.name && *n == part) {
        st.block_disconnect_part_ticket_once.take();
        let mut response = HttpResponse::ok();
        response.disconnect_before_response = true;
        return Ok(response);
    }
    let url = format!("http://{}/block-storage/{}/part/{}", st.addr, upload_id, part);
    let md5_raw = (0..16).map(|i| u8::from_str_radix(&md5[i*2..i*2+2], 16).map_err(|e| e.to_string())).collect::<Result<Vec<_>,_>>()?;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let md5_b64 = STANDARD.encode(md5_raw);
    Ok(HttpResponse::json(200, json!({
        "result":"ok", "url":url, "method":"PUT", "store":store,
        "request":{"body_type":"file","headers":{"Content-Type":"application/octet-stream","Content-Length":size.to_string(),"Content-MD5":md5_b64}},
        "response":{"expect_code":[200],"arg_etag":"header.ETag"},
    })))
}

fn handle_block_part_storage(st: &mut MockState, req: &HttpRequest, upload_id: &str, part: u64) -> Result<HttpResponse, String> {
    let session = st.block_sessions.get(upload_id).cloned().ok_or("unknown block storage session")?;
    let (part_size, count) = block_test_geometry_with_max_parts(session.size as u64, session.max_parts)?;
    if part == 0 || part > count { return Err("block storage part number outside session".into()); }
    let offset = (part - 1).checked_mul(part_size).ok_or("block storage part offset overflow")?;
    let expected_size = (session.size as u64 - offset).min(part_size) as usize;
    if req.body.len() != expected_size { return Err("block storage part body size differs from ticket".into()); }
    if req.header("content-type") != Some("application/octet-stream") { return Err("block storage part content type differs".into()); }
    if req.header("content-length").and_then(|v| v.parse::<usize>().ok()) != Some(expected_size) { return Err("block storage part content length differs".into()); }
    let got_md5 = md5_hex(&req.body);
    let got_md5_b64 = md5_base64(&req.body);
    if req.header("content-md5") != Some(got_md5_b64.as_str()) { return Err("block storage part Content-MD5 differs".into()); }
    let always_409 = st.block_part_409_always.as_ref().is_some_and(|(name, n)| name == &session.name && *n == part);
    let once_409 = st.block_part_409_once.as_ref().is_some_and(|(name, n)| name == &session.name && *n == part);
    if always_409 || once_409 {
        if once_409 { st.block_part_409_once.take(); }
        st.block_part_409_rejections.push((session.name.clone(), part));
        return Ok(HttpResponse::json(409, json!({"result":"conflict","fixture":"synthetic part conflict"})));
    }
    if session.parts.contains_key(&part) { return Err("block storage part was uploaded twice".into()); }
    let etag = format!("part-{part}-{got_md5}");
    let saved = st.block_sessions.get_mut(upload_id).ok_or("block storage session disappeared")?;
    saved.parts.insert(part, req.body.clone());
    saved.part_md5.insert(part, got_md5);
    saved.part_etags.insert(part, etag.clone());
    st.block_part_uploads.push((upload_id.to_owned(), part, req.body.len()));
    let mut response = HttpResponse::ok().with_header("ETag", format!("\"{etag}\""));
    if st.block_disconnect_part_storage_once.as_ref().is_some_and(|(name, n)| name == &session.name && *n == part) {
        st.block_disconnect_part_storage_once.take();
        response.disconnect_before_response = true;
    }
    Ok(response)
}

fn handle_block_merge_ticket(st: &mut MockState, req: &HttpRequest) -> Result<HttpResponse, String> {
    let body = json_object(req)?;
    st.block_merge_bodies.push(body.clone());
    let group_id = req_str_int(&body, "group_id")?;
    let parent_id = req_str_int(&body, "parent_id")?;
    let upload_id = req_json_str(&body, "upload_id")?;
    let key = req_json_str(&body, "key")?;
    let store = req_json_str(&body, "store")?;
    let count = body.get("part_number").and_then(Value::as_u64).ok_or("merge part_number missing")?;
    let last_size = body.get("part_size").and_then(Value::as_u64).ok_or("merge part_size missing")?;
    let parts = body.get("part_infos").and_then(Value::as_array).ok_or("merge part_infos missing")?;
    let session = st.block_sessions.get(&upload_id).cloned().ok_or("unknown merge block session")?;
    let (part_size, expected_count) = block_test_geometry_with_max_parts(session.size as u64, session.max_parts)?;
    let expected_last = session.size as u64 - part_size * (expected_count - 1);
    if group_id != session.group_id || parent_id != session.parent_id || key != session.key || store != session.store ||
        count != expected_count || last_size != expected_last || parts.len() as u64 != expected_count {
        return Err("merge request identity or geometry differs from session".into());
    }
    if session.parts.len() as u64 != expected_count { return Err("merge requested before all storage parts arrived".into()); }
    let mut xml = String::from("<CompleteMultipartUpload>");
    for (index, part) in parts.iter().enumerate() {
        let number = index as u64 + 1;
        let part_number = part.get("part_number").and_then(Value::as_u64).ok_or("part_info number missing")?;
        let etag = part.get("etag").and_then(Value::as_str).ok_or("part_info etag missing")?;
        let md5 = part.get("md5").and_then(Value::as_str).ok_or("part_info md5 missing")?;
        if part_number != number || session.part_etags.get(&number).map(String::as_str) != Some(etag) ||
            session.part_md5.get(&number).map(String::as_str) != Some(md5) {
            return Err("merge part metadata differs from uploaded storage bytes".into());
        }
        xml.push_str(&format!("<Part><PartNumber>{number}</PartNumber><ETag>{etag}</ETag></Part>"));
    }
    xml.push_str("</CompleteMultipartUpload>");
    st.block_sessions.get_mut(&upload_id).ok_or("merge session disappeared")?.merge_body = Some(xml.clone());
    let url = format!("http://{}/block-storage/{upload_id}/merge", st.addr);
    let md5_b64 = md5_base64(xml.as_bytes());
    Ok(HttpResponse::json(200, json!({
        "result":"ok", "url":url, "method":"POST", "store":store,
        "request":{"body_type":"data","body_data":xml,"headers":{"Content-Type":"application/xml","Content-Length":xml.len().to_string(),"Content-MD5":md5_b64}},
        "response":{"expect_code":[200],"arg_etag":"body.CompleteMultipartUploadResult.ETag"},
    })))
}

fn handle_block_merge_storage_concurrent(state: &Arc<Mutex<MockState>>, req: &HttpRequest, upload_id: &str) -> Result<HttpResponse, String> {
    let (group_id, parent_id, name, size, sha1, store, key, parts, precomputed) = {
        let mut st = state_lock(state);
        let session = st.block_sessions.get(upload_id).ok_or("unknown block merge storage session")?;
        let xml = session.merge_body.as_deref().ok_or("merge storage request had no issued ticket")?;
        if req.body != xml.as_bytes() { return Err("merge storage body differs from issued ticket".into()); }
        if req.header("content-type") != Some("application/xml") || req.header("content-length").and_then(|v| v.parse::<usize>().ok()) != Some(xml.len()) ||
            req.header("content-md5") != Some(md5_base64(xml.as_bytes()).as_str()) {
            return Err("merge storage headers differ from issued ticket".into());
        }
        if st.block_merge_uploads.iter().any(|seen| seen == upload_id) || st.block_merge_in_flight.contains(upload_id) {
            return Err("block merge was submitted twice".into());
        }
        let session_name = session.name.clone();
        let metadata = (session.group_id, session.parent_id, session.name.clone(), session.size,
            session.sha1.clone(), session.store.clone(), session.key.clone());
        let precomputed = st.block_precomputed_samples.get(&session_name).cloned();
        let session = st.block_sessions.get_mut(upload_id).ok_or("merge session disappeared")?;
        let parts = std::mem::take(&mut session.parts);
        st.block_merge_in_flight.insert(upload_id.to_owned());
        (metadata.0, metadata.1, metadata.2, metadata.3, metadata.4, metadata.5, metadata.6, parts, precomputed)
    };

    // Move the part buffers out before full-object assembly and hashing so
    // other fixture workers do not wait on the shared state mutex.
    let checked = (|| -> Result<(Vec<u8>, String, String), String> {
        let mut bytes = Vec::with_capacity(size);
        for part in 1..=parts.len() as u64 {
            bytes.extend_from_slice(parts.get(&part).ok_or("block merge part gap")?);
        }
        if bytes.len() != size {
            return Err("merged object differs from block create identity".into());
        }
        if let Some(sample) = &precomputed {
            if bytes.as_slice() != sample.bytes.as_slice() || sample.sha1 != sha1 {
                return Err("merged object differs from precomputed synthetic identity".into());
            }
            Ok((bytes, sample.sha1.clone(), sample.sha256.clone()))
        } else {
            if sha1_hex(&bytes) != sha1 {
                return Err("merged object differs from block create identity".into());
            }
            let sha256 = sha256_hex(&bytes);
            Ok((bytes, sha1.clone(), sha256))
        }
    })();
    let (bytes, sha1, sha256) = match checked {
        Ok(checked) => checked,
        Err(message) => {
            let mut st = state_lock(state);
            if let Some(session) = st.block_sessions.get_mut(upload_id) { session.parts = parts; }
            st.block_merge_in_flight.remove(upload_id);
            return Err(message);
        }
    };

    let mut st = state_lock(state);
    let session = st.block_sessions.get_mut(upload_id).ok_or("merge session disappeared")?;
    session.parts = parts;
    st.block_merge_in_flight.remove(upload_id);
    if st.block_merge_uploads.iter().any(|seen| seen == upload_id) {
        return Err("block merge was submitted twice".into());
    }
    let etag = format!("merged-{upload_id}");
    st.pending.insert(upload_id.to_owned(), PendingUpload {
        requester_kso: None,
        token: upload_id.to_owned(),
        group_id,
        parent_id,
        name,
        size,
        sha1,
        sha256,
        existing_id: None,
        etag: etag.clone(),
        store,
        uploaded: Some(bytes),
        block_key: Some(key),
    });
    st.block_merge_uploads.push(upload_id.to_owned());
    let body = format!("<CompleteMultipartUploadResult><ETag>\"{etag}\"</ETag></CompleteMultipartUploadResult>");
    Ok(HttpResponse { status: 200, headers: vec![("Content-Type".into(), "application/xml".into())], body: body.into_bytes(), chunked: false, interrupt_chunked: false, disconnect_before_response: false })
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
    if let Some(block_key)=pending.block_key.as_deref(){
        if key!=pending.token||storekey!=block_key{
            return Err("block commit key or storekey differs from merged session".into());
        }
    }else if key != pending.sha1 || storekey != pending.sha1 {
        return Err(format!("commit key/storekey ({key:?}, {storekey:?}) should both be ticket sha1 {}", pending.sha1));
    }
    let bytes = pending.uploaded.clone().ok_or("uploaded bytes missing from completed ticket")?;
    #[cfg(feature="owned-wps-loopback-fixture")]
    if st.commit_disconnect_before_apply_once.as_deref()==Some(name.as_str()){
        st.commit_disconnect_before_apply_once.take();
        let mut response=HttpResponse::ok();
        response.disconnect_before_response=true;
        return Ok(response);
    }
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
    #[cfg(feature="owned-wps-loopback-fixture")]
    if let Some((status, reason)) = st.namespace_refusals.get("rename") {
        return Ok(HttpResponse::json(*status, json!({"result":reason})));
    }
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
    #[cfg(feature="owned-wps-loopback-fixture")]
    if let Some((status, reason)) = st.namespace_refusals.get("move") {
        return Ok(HttpResponse::json(*status, json!({"result":reason})));
    }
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
    #[cfg(feature="owned-wps-loopback-fixture")]
    if std::mem::take(&mut st.lose_folder_delete_ack) {
        return Ok(HttpResponse::json(503, json!({"result":"serviceUnavailable"})));
    }
    Ok(HttpResponse::ok())
}

// ---------------------------------------------------------------------------
// Test harness and helpers
// ---------------------------------------------------------------------------

struct Harness {
    family:cloudsync::wps::sync::OwnedWpsFixtureFamily,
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
        let config = Config { processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync, restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None, backend: "wps".into(), options, credentials: BTreeMap::new() };
        let family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).expect("explicit isolated WPS fixture registry");
        Self { family, server, temp, root, state, config }
    }

    fn config_with_folders(&self, folders: &str) -> Config {
        let mut config = self.config.clone();
        config.options.insert("folders".into(), folders.into());
        config
    }

    fn open(&self) -> WpsSync {
        WpsSync::open_test_registered(&self.temp,&self.family,&self.root,&self.state,&self.config).expect("WpsSync::open with local mock server")
    }

    #[cfg(feature="owned-wps-loopback-fixture")]
    fn open_parallel_no_rapid(&self) -> WpsSync {
        state_lock(&self.server.state).current_kso = Some("fixture-fixed".into());
        WpsSync::open_owned_sync_fixture(&self.temp, &self.family, &self.server.fixture_listener, OwnedSyncFixture::OrdinaryNoRapid)
            .expect("open owned parallel-transfer WPS fixture without rapid lookup")
    }

    fn open_upload(&self)->WpsSync{
        #[cfg(feature="owned-wps-loopback-fixture")]
        {open_fixed_owned_deletion_fixture(self)}
        #[cfg(not(feature="owned-wps-loopback-fixture"))]
        {self.open()}
    }

    fn try_open(&self, config: &Config) -> anyhow::Result<WpsSync> {
        WpsSync::open_test_registered(&self.temp,&self.family,&self.root,&self.state,config)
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
#[ignore = "needs the desktop program: CLOUDSYNC_DESKTOP_TEST_EXE"]
#[test]
fn desktop_first_use_wps_loopback_downloads_real_bytes() {
    desktop_first_use_wps(false);
}

/// The same first use with Files On-Demand. The desktop then keeps the files
/// locally and connects again without any change of the settings.
#[cfg(windows)]
#[ignore = "needs the desktop program: CLOUDSYNC_DESKTOP_TEST_EXE"]
#[test]
fn desktop_connects_again_after_keeping_wps_files_locally() {
    desktop_first_use_wps(true);
}

#[cfg(windows)]
fn desktop_first_use_wps(on_demand: bool) {
    use std::process::{Command, Stdio};
    use std::time::Instant;
    let exe = std::env::var_os("CLOUDSYNC_DESKTOP_TEST_EXE").expect("CLOUDSYNC_DESKTOP_TEST_EXE");
    let exe = PathBuf::from(exe);
    assert!(exe.is_absolute() && exe.is_file());
    let h = Harness::empty();
    {let mut state=state_lock(&h.server.state);state.transfer_delay_ms=4;state.alias_folder_metadata=true;} // only this synthetic real GUI fixture
    let profile = format!("dot-first-use-test-wps-{}{}", if on_demand { "ondemand-" } else { "" }, h.temp.path().file_name().unwrap().to_string_lossy().trim_start_matches('.').to_ascii_lowercase());
    assert!(profile.len() <= 64 && profile.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'));
    let appdata = h.temp.path().join("appdata");
    let storage = appdata.join("CloudSync").join("Storage").join(&profile);
    fs::create_dir_all(&storage).unwrap();
    let config_path = storage.join("wps-fixture.json");
    let mut config = h.config.clone();
    for name in ["delete_remote", "delete_local"] { config.options.insert(name.into(), "false".into()); }
    config.options.insert("cloud_files".into(), on_demand.to_string());
    fs::write(&config_path, serde_json::to_vec(&config).unwrap()).unwrap();
    // The program sends uploads to the real service only, so this one downloads.
    let bytes: Vec<u8> = (0..8*1024*1024).map(|i| ((i*31usize+i/251)%256) as u8).collect();
    h.server.fixture_add_file(ROOT_ID, "first-wps-download.bin", &bytes);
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
            // A program left running would keep the output of this test open.
            let _ = child.kill();
            let _ = child.wait();
            eprintln!("isolated desktop profile timed out; retaining fixture at {}\n{}", h.temp.path().display(), fs::read_to_string(&trace).unwrap_or_default());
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
    assert_eq!(h.read_local("Root/first-wps-download.bin"), bytes);
    assert!(h.server.mutations().is_empty() && h.server.commits().is_empty(), "connecting must not change the cloud");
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
    let reopened = WpsSync::open_owned_loopback_fixture(&h.temp, &h.family, &h.server.fixture_listener);
    #[cfg(not(feature="owned-wps-loopback-fixture"))]
    let reopened = h.try_open(&h.config);
    let error = match reopened {
        Err(error) => format!("{error:#}"),
        Ok(mut wrong) => {
            let pass = wrong.sync(true);
            panic!("replacement accepted: {pass:?}, remote deletes: {:?}", h.server.delete_requests());
        }
    };
    assert!(
        (error.contains("local folder") && error.contains("new index directory"))
            || error.contains("registered family physical owner mismatch"),
        "{error}"
    );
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
    assert!(WpsSync::open_test_registered(&h.temp,&h.family,&moved,&h.state,&h.config).is_err(),
        "a different registered path needs explicit owner requalification");
    assert_eq!(binding()["identity"], first["identity"]);
    assert_eq!(binding()["path"], first["path"]);
    assert_eq!(fs::read(moved.join("Root/a.txt")).unwrap(), b"first");
    assert_eq!(h.server.blob_downloads(), vec![id]);
    assert_no_remote_write(&h);
}

#[test]
fn wps_host_root_cli_rejects_replacement_even_with_lock_and_tracked_names() {
    let h = Harness::new();
    let local_app_data = h.temp.path().join("isolated-localappdata");
    fs::create_dir_all(&local_app_data).unwrap();
    let storage = h.temp.path().join("storage.json");
    fs::write(&storage, serde_json::to_vec(&h.config).unwrap()).unwrap();
    let first = std::process::Command::new(env!("CARGO_BIN_EXE_cloudsync"))
        .args(["--processor-family", "cloudsync", "--desktop-profile", "wps-host-root-cli", "--enroll-processor-family"])
        .arg("wps").arg("--root").arg(&h.root).arg("--state").arg(&h.state)
        .arg("--storage").arg(&storage).arg("--once")
        .env("LOCALAPPDATA", &local_app_data)
        .env_remove("CLOUDSYNC_WPS_COOKIE").output().unwrap();
    assert!(first.status.success(), "initial CLI enrollment failed: {}", String::from_utf8_lossy(&first.stderr));
    fs::rename(&h.root, h.temp.path().join("original")).unwrap();
    h.write_local(".cloudsync-work/instance.lock", b"");
    h.write_local("Root/hello.txt", b"hello from remote\n");
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_cloudsync"))
        .args(["--processor-family", "cloudsync", "--desktop-profile", "wps-host-root-cli"])
        .arg("wps").arg("--root").arg(&h.root).arg("--state").arg(&h.state)
        .arg("--storage").arg(&storage).arg("--once")
        .env("LOCALAPPDATA", &local_app_data)
        .env_remove("CLOUDSYNC_WPS_COOKIE").output().unwrap();
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(!result.status.success());
    assert!(
        (stderr.contains("binding-invalid") && stderr.contains("Nothing was changed") && stderr.contains("new index directory"))
            || stderr.contains("registered family physical owner mismatch"),
        "{stderr}"
    );
    assert!(!stderr.contains(h.temp.path().file_name().unwrap().to_str().unwrap()));
    assert_no_remote_write(&h);
}

#[test]
fn wps_host_root_write_failure_rolls_back_first_binding() {
    let h = Harness::empty();
    let registry = cloudsync::workspaces::Registry::owned_fixture(&h.temp).unwrap();
    let route = cloudsync::processor_family_gate::RegisteredWorkspaceRoute::preflight_in(
        registry.clone(),
        "fixture",
        &h.root,
        &h.state,
        "wps",
        false,
        cloudsync::processor_family::ProcessorFamily::CloudSync,
        &h.config,
        true,
    )
    .unwrap();
    drop(route.open(&h.config).unwrap());
    let db = rusqlite::Connection::open(h.state.join("wps-sync.db")).unwrap();
    db.execute_batch("CREATE TABLE wps_meta(key TEXT PRIMARY KEY CHECK(key!='local_root_v1'),value TEXT NOT NULL)").unwrap();
    let route = cloudsync::processor_family_gate::RegisteredWorkspaceRoute::preflight_in(
        registry,
        "fixture",
        &h.root,
        &h.state,
        "wps",
        false,
        cloudsync::processor_family::ProcessorFamily::CloudSync,
        &h.config,
        false,
    )
    .unwrap();
    let error = WpsSync::open_registered(
        &h.root,
        &h.state,
        &h.config,
        None,
        route,
        false,
        cloudsync::pause_hydration::Policy::Allow,
    )
    .err()
    .expect("root binding insert must fail");
    assert!(format!("{error:#}").contains("CHECK constraint failed"), "{error:#}");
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
    let run = |first: bool| {
        let mut cmd = Command::new(exe);
        cmd.args(["--processor-family", "cloudsync", "--desktop-profile", &profile]);
        if first {
            cmd.arg("--enroll-processor-family");
        }
        cmd.args(["wps", "--root"])
            .arg(&h.root)
            .arg("--state").arg(&h.state)
            .arg("--storage").arg(&storage)
            .args(["--once"])
            .env("LOCALAPPDATA", &local_app_data)
            .env_remove("CLOUDSYNC_WPS_COOKIE")
            .stdout(Stdio::piped()).stderr(Stdio::piped()).output().unwrap()
    };

    let first = run(true);
    assert!(first.status.success(), "first desktop-profile sync failed: {}", String::from_utf8_lossy(&first.stderr));
    assert_eq!(local_files(&h.root), initial_remote_files());
    // A second scan records the local file ID for a freshly downloaded directory.
    assert!(run(false).status.success(), "ordinary reconnect must settle directory IDs");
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

    let refused = run(false);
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
    let restored = run(false);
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
        let local_app_data=h.temp.path().join("isolated-localappdata");
        fs::create_dir_all(&local_app_data).unwrap();
        let output=Command::new(env!("CARGO_BIN_EXE_cloudsync"))
            .args(["--processor-family","cloudsync","--desktop-profile","startup-negative","--enroll-processor-family"])
            .arg("wps").arg("--root").arg(&h.root).arg("--state").arg(&h.state)
            .arg("--storage").arg(&storage).arg("--once")
            .env("LOCALAPPDATA",&local_app_data)
            .env_remove("CLOUDSYNC_WPS_COOKIE").output().unwrap();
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
    let b_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&b_temp).unwrap();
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
            let family=if temp.path()==b_temp.path(){&b_family}else{&h.family};
            return WpsSync::open_owned_sync_fixture(temp,family,&h.server.fixture_listener,mode)?.sync(true);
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
    // Uploading leaves no second copy. The record of the exact acknowledged
    // bytes must be durable before the next reconciliation.
    let receipt_a=baseline_rows(&h.state)["Root/hello.txt"]["upload_revision"].clone();
    let receipt_b=baseline_rows(&b_state)["Root/hello.txt"]["upload_revision"].clone();
    assert_upload_recorded(&h.state,receipt_a["id"].as_str().expect("durable upload id"),a_data);
    assert_upload_recorded(&b_state,receipt_b["id"].as_str().expect("durable upload id"),b_data);
    // Ordinary reconciling clients must not silently erase the previously
    // acknowledged A revision when they observe B's later canonical update.
    if !cfg!(windows){
        // The provider lacks the old A version and this platform lacks the
        // identity-bound local retention move. A must HOLD with its exact
        // original, while B can converge quietly. This is not a successful
        // replacement or a relaxation of the native publication guard.
        let path="Root/hello.txt";
        let a_path=h.root.join(path);let b_path=b_root.join(path);
        let witness=|file:&Path|{
            let bytes=fs::read(file).unwrap();
            let key=cloudsync::model::file_key(file,&fs::metadata(file).unwrap());
            assert!(!key.is_empty(),"expected native identity for owned original");
            (key,blake3::hash(&bytes),bytes)
        };
        let a_original=witness(&a_path);let b_original=witness(&b_path);
        assert_eq!(a_original.2,a_data);assert_eq!(b_original.2,b_data);
        assert_eq!(a_original.1,blake3::hash(a_data));assert_eq!(b_original.1,blake3::hash(b_data));
        let a_baseline=baseline_rows(&h.state)[path].clone();
        let b_baseline=baseline_rows(&b_state)[path].clone();
        assert_eq!(a_baseline["upload_revision"],receipt_a);assert_eq!(b_baseline["upload_revision"],receipt_b);
        assert_eq!(a_baseline["hash"],a_original.1.to_hex().to_string());
        assert_eq!(b_baseline["hash"],b_original.1.to_hex().to_string());
        assert_eq!(a_baseline["local_file_key"],a_original.0);assert_eq!(b_baseline["local_file_key"],b_original.0);
        let remote_node=h.server.node(201).unwrap();
        assert_eq!(remote_node.content,b_data);
        assert_eq!(a_baseline["remote_id"].as_i64(),Some(remote_node.id));
        assert_eq!(b_baseline["remote_id"].as_i64(),Some(remote_node.id));
        assert!(a_baseline["fver"].as_i64().unwrap()<remote_node.fver,"A must still name its earlier acknowledged version");
        assert_eq!(b_baseline["fver"].as_i64(),Some(remote_node.fver));
        let remote_before=h.server.remote_tree(ROOT_ID,"Root");
        let local_a_before=local_files(&h.root);let local_b_before=local_files(&b_root);
        assert_eq!(local_a_before.values().chain(local_b_before.values()).chain(remote_before.values())
            .filter(|bytes|bytes.as_slice()==a_data).count(),1,"the last acknowledged A version starts with exactly one local original");
        let commit_count=h.server.commits().len();let mutations=h.server.mutations();let deletes=h.server.delete_requests();
        let tickets=h.server.create_updates();let renames=h.server.rename_requests();
        let (urls,gets,body_bytes)={let st=state_lock(&h.server.state);
            (st.download_urls.clone(),st.blob_downloads.clone(),st.blob_response_payload_bytes)};
        for _ in 0..2{
            // once reopens the same owner against the same retained loopback
            // listener; each failure must name the actual download action.
            let error=format!("{:#}",once(&h.temp).expect_err("A's last local revision must HOLD without native retention"));
            assert!(error.contains(r#"DownloadFile { path: "Root/hello.txt" }"#)&&
                error.contains("retained local version HOLD: identity-bound native rename unavailable"),"{error}");
            once(&b_temp).expect("B's already-current revision must remain quiet");
            assert_eq!(witness(&a_path),a_original);assert_eq!(witness(&b_path),b_original);
            assert_eq!(baseline_rows(&h.state)[path],a_baseline);assert_eq!(baseline_rows(&b_state)[path],b_baseline);
            assert_upload_recorded(&h.state,receipt_a["id"].as_str().unwrap(),a_data);
            assert_upload_recorded(&b_state,receipt_b["id"].as_str().unwrap(),b_data);
            let now=h.server.node(remote_node.id).unwrap();
            assert_eq!((now.id,now.group_id,now.parent_id,now.name,now.fver,now.content),
                (remote_node.id,remote_node.group_id,remote_node.parent_id,remote_node.name.clone(),remote_node.fver,remote_node.content.clone()));
            assert_eq!(h.server.remote_tree(ROOT_ID,"Root"),remote_before);
            assert_eq!(local_files(&h.root),local_a_before);assert_eq!(local_files(&b_root),local_b_before);
            assert!(cloudsync::wps::sync::replaced_versions(&h.state).unwrap().is_empty());
            assert!(cloudsync::wps::sync::replaced_versions(&b_state).unwrap().is_empty());
            assert_eq!(h.server.commits().len(),commit_count);assert_eq!(h.server.mutations(),mutations);
            assert_eq!(h.server.delete_requests(),deletes);assert_eq!(h.server.create_updates(),tickets);assert_eq!(h.server.rename_requests(),renames);
            {let st=state_lock(&h.server.state);assert_eq!(st.download_urls,urls,"no speculative download URL");
                assert_eq!(st.blob_downloads,gets,"no speculative blob GET");
                assert_eq!(st.blob_response_payload_bytes,body_bytes,"no speculative response payload");}
            assert!(h.server.protocol_errors().is_empty(),"{:?}",h.server.protocol_errors());
        }
        eprintln!("no-CAS actual two clients: paired checks={}, commits={}, A retained-local HOLD twice, B quiet, both original identities/digests/baselines preserved, no additional copies or downloads",race.prechecks(),h.server.commits().len()-prior);
        return;
    }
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
    for _ in 0..2{once(&h.temp).unwrap();once(&b_temp).unwrap();}
    let final_remote=h.server.remote_tree(ROOT_ID,"Root");assert_eq!(final_remote.get("Root/hello.txt").map(Vec::as_slice),Some(b_data.as_slice()));assert_eq!(h.server.commits().len(),prior+2,"retained historical copy is local-only, never an echo upload");assert_eq!(local_files(&h.root).values().filter(|data|data.as_slice()==a_data).count(),1,"exactly one visible retained revision after convergence");
    let quiet=h.server.commits().len();once(&h.temp).unwrap();once(&b_temp).unwrap();assert_eq!(h.server.commits().len(),quiet,"stable reconciliation must not repeat uploads");
}
#[cfg(windows)]
#[ignore = "needs the desktop program: CLOUDSYNC_DESKTOP_DIAGNOSTIC_TEST_EXE"]
#[test]
fn desktop_wps_diagnostic_preserves_invalid_pending_scope_and_local_bytes(){
    use std::process::{Command,Stdio};
    use std::time::Instant;
    let exe=std::env::var_os("CLOUDSYNC_DESKTOP_DIAGNOSTIC_TEST_EXE").expect("CLOUDSYNC_DESKTOP_DIAGNOSTIC_TEST_EXE");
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
            if Instant::now()>=deadline{let _=child.kill();let _=child.wait();std::mem::forget(h);panic!("diagnostic desktop did not stop itself; keeping isolated fixture\n{}",fs::read_to_string(&trace).unwrap_or_default());}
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

/// An upload keeps its identity and exact digest, never a second copy of the file
/// (docs/WPS-LIVE-UPLOAD-NO-COPY-P0-ZH.md).
fn assert_upload_recorded(state: &Path, id: &str, data: &[u8]) {
    let db = rusqlite::Connection::open_with_flags(state.join("wps-sync.db"), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let source: String = db.query_row("SELECT value FROM wps_meta WHERE key=?1", [format!("upload_source_v2_{id}")], |r| r.get(0)).unwrap();
    let source: Value = serde_json::from_str(&source).unwrap();
    assert_eq!(source["metadata_only"], true);
    assert_eq!(source["revision"]["hash"], *blake3::hash(data).to_hex().to_string());
    assert_eq!(source["revision"]["size"], data.len());
    assert!(!state.join("wps-upload-history-v1").join(format!("{id}.revision")).exists(), "upload left a second copy");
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

fn launch_wps_watch(root: &Path, state: &Path, storage: &Path, appdata: &Path, first: bool) -> watch::Watch {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_cloudsync"));
    cmd.args(["--processor-family", "cloudsync", "--desktop-profile", "wps-pause-watch"]);
    if first {
        cmd.arg("--enroll-processor-family");
    }
    cmd.arg("wps").arg("--root").arg(root).arg("--state").arg(state)
        .arg("--storage").arg(storage).args(["--interval", "10"])
        .env("LOCALAPPDATA", appdata)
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
    let appdata = h.temp.path().join("isolated-localappdata");
    fs::create_dir_all(&appdata).unwrap();
    let mut watch = launch_wps_watch(&h.root, &h.state, &storage, &appdata, true);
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

    let mut restarted = launch_wps_watch(&h.root, &h.state, &storage, &appdata, false);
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

/// Both files of the fixture, each downloaded once. Downloads run concurrently,
/// so their order is not fixed.
fn initial_downloads(h: &Harness) -> Vec<i64> {
    let downloads = h.server.blob_downloads();
    let mut sorted = downloads.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, [201, 203]);
    downloads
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
    let downloads = initial_downloads(&h);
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
    assert_eq!(h.server.blob_downloads(), downloads);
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
    assert_eq!(h.server.blob_downloads(), downloads);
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
        WpsSync::open_owned_loopback_fixture(&h.temp,&h.family,&h.server.fixture_listener).expect("open explicit owned loopback fixture")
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
/// A change of the same size that could not be stored is still missing. It must
/// come again, and a later local edit must not replace it.
#[cfg(feature="owned-wps-loopback-fixture")]
#[cfg(debug_assertions)]
#[test]
fn a_same_size_change_that_failed_locally_is_not_taken_as_received() {
    use cloudsync_transfer_io::fault::{arm, Fault};
    same_size_change_fails(|h| {
        let disk = arm(h.temp.path(), Fault::Full(0));
        Box::new(move || assert!(disk.hits() > 0, "the disk fault did not happen"))
    });
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[cfg(debug_assertions)]
#[cfg(windows)]
#[test]
fn a_change_refused_by_another_program_arrives_once_it_closes_the_file() {
    same_size_change_fails(|h| {
        let held = cloudsync_transfer_io::fault::hold_open(&h.root.join("Root/hello.txt")).unwrap();
        Box::new(move || drop(held))
    });
}

/// What another computer stores for these bytes.
#[cfg(feature="owned-wps-loopback-fixture")]
fn stored_gzip(key: &str, plain: &[u8]) -> Vec<u8> {
    use wps365_sdk::transform::{CompressMode, TransformConfig};
    wps365_sdk::Transform::new(TransformConfig {
        compress: CompressMode::Gzip, encrypt: !key.is_empty(), crypt_password: key.into(), ..Default::default()
    }).unwrap().encode_bytes(plain).unwrap()
}

/// Another computer encrypted the change. It arrives decoded, and with a
/// different key the local file stays as it is.
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn changed_cloud_file_is_decrypted_and_a_wrong_key_keeps_the_local_file() {
    let h = Harness::new();
    for id in [201, 203] { h.server.fixture_update(id, &stored_gzip("shared-key", b"first version")); }
    let mut config = h.config.clone();
    config.options.insert("transform_encrypt".into(), "true".into());
    config.options.insert("transform_crypt_password".into(), "shared-key".into());
    state_lock(&h.server.state).current_kso = Some("fixture-fixed".into());
    let mut sync = WpsSync::open_owned_sync_fixture(&h.temp, &h.family, &h.server.fixture_listener, OwnedSyncFixture::Transform(&config)).unwrap();
    sync_ok(&h, &mut sync);
    let plain = b"changed on another computer; ".repeat(400);
    h.server.fixture_update(203, &stored_gzip("shared-key", &plain));
    sync_ok(&h, &mut sync);
    assert!(h.read_local("Root/docs/nested.txt") == plain, "not decrypted");

    let before = local_files(&h.root);
    h.server.fixture_update(203, &stored_gzip("other-key", b"not readable here"));
    let error = format!("{:#}", sync.sync(false).expect_err("a wrong key must be refused"));
    assert!(error.contains("nested.txt"), "{error}");
    assert!(local_files(&h.root) == before, "the local files changed: {error}");
    assert_no_remote_write(&h);
}

/// A custom WPS address has no exact metadata and uses the other replacement.
#[test]
fn a_changed_cloud_file_arrives_from_a_custom_address() {
    let h = Harness::new();
    let mut sync = h.open();
    sync_ok(&h, &mut sync);
    h.server.fixture_update(201, b"second version, longer");
    sync_ok(&h, &mut sync);
    assert_eq!(h.read_local("Root/hello.txt"), b"second version, longer");
    assert_no_remote_write(&h);
}

/// The program ends at every step of replacing a changed file. The next start
/// finishes it. Without that, the file refused every later change.
#[cfg(all(windows, debug_assertions, feature="owned-wps-loopback-fixture"))]
#[test]
fn an_interrupted_replacement_is_finished_by_the_next_start() {
    for phase in -1..=8 {
        let h = Harness::new();
        let mut sync = h.open_upload();
        sync_ok(&h, &mut sync);
        h.server.fixture_update(201, b"second version, longer");
        cloudsync::wps::sync::stop_replacement_after(phase);
        let error = format!("{:#}", sync.sync(false).expect_err("the replacement must stop"));
        assert!(error.contains("stopped by the test"), "phase {phase}: {error}");
        drop(sync);
        let mut sync = h.open_upload();
        sync_ok(&h, &mut sync);
        assert_eq!(h.read_local("Root/hello.txt"), b"second version, longer", "phase {phase}");
        // The file takes part in the synchronization again, in both directions.
        h.server.fixture_update(201, b"third version");
        sync_ok(&h, &mut sync);
        assert_eq!(h.read_local("Root/hello.txt"), b"third version", "phase {phase}");
        assert_eq!(local_files(&h.root).len(), 2, "phase {phase}: {:?}", local_files(&h.root).keys());
        assert_no_remote_write(&h);
    }
}

/// A program that holds the new file is not an edit: the entry waits for it.
#[cfg(all(windows, debug_assertions, feature="owned-wps-loopback-fixture"))]
#[test]
fn an_interrupted_replacement_waits_for_a_file_in_use() {
    let h = Harness::new();
    let mut sync = h.open_upload();
    sync_ok(&h, &mut sync);
    h.server.fixture_update(201, b"second version, longer");
    cloudsync::wps::sync::stop_replacement_after(7);
    sync.sync(false).expect_err("the replacement must stop");
    drop(sync);
    let open = || rusqlite::Connection::open_with_flags(h.state.join("state.db"), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap()
        .query_row("SELECT count(*) FROM native_replacement_intent WHERE phase BETWEEN -2 AND 7", [], |r| r.get::<_, i64>(0)).unwrap();
    use std::os::windows::fs::OpenOptionsExt;
    let held = fs::OpenOptions::new().read(true).share_mode(0).open(h.root.join("Root/hello.txt")).unwrap();
    let mut sync = h.open_upload();
    let _ = sync.sync(false);
    assert_eq!(open(), 1, "the entry was settled without reading the file");
    drop(held);
    sync_ok(&h, &mut sync);
    assert_eq!(open(), 0);
    assert_eq!(h.read_local("Root/hello.txt"), b"second version, longer");
    assert_no_remote_write(&h);
}

/// The user edits the file between the stop and the next start: before the old
/// file was moved, and after the new version was in place. The edit survives.
#[cfg(all(windows, debug_assertions, feature="owned-wps-loopback-fixture"))]
#[test]
fn an_edit_after_an_interrupted_replacement_survives() {
    for phase in [-1, 0, 1, 7, 8] {
        let h = Harness::new();
        let mut sync = h.open_upload();
        sync_ok(&h, &mut sync);
        h.server.fixture_update(201, b"second version, longer");
        cloudsync::wps::sync::stop_replacement_after(phase);
        sync.sync(false).expect_err("the replacement must stop");
        drop(sync);
        h.write_local("Root/hello.txt", b"edited after the stop");
        let mut sync = h.open_upload();
        for _ in 0..2 { sync_ok(&h, &mut sync); }
        let files = local_files(&h.root);
        assert!(files.values().any(|bytes| bytes == b"edited after the stop"), "phase {phase}: {:?}", files.keys());
        if phase >= 7 {
            assert_eq!(h.server.node(201).unwrap().content, b"edited after the stop", "phase {phase}");
        } else {
            assert_eq!(files["Root/hello.txt"], b"second version, longer", "phase {phase}");
        }
    }
}

/// A compression rule for one folder must not stop changes in any folder.
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn changed_cloud_files_arrive_while_a_transform_rule_is_active() {
    let h = Harness::new();
    let files = [(201, "Root/hello.txt"), (203, "Root/docs/nested.txt")];
    let mut sync = h.open_upload();
    let config = h.temp.path().join("rules.json");
    let mut rules = h.config.clone();
    rules.options.insert("transform_rules".into(), json!([{"kind":"directory","path":"Root/docs","patch":{"compress":"zstd"}}]).to_string());
    write_storage_json(&config, &rules);
    sync.set_storage_config_path(config);
    fs::write(h.state.join("policy.reload"), b"1").unwrap();
    sync_ok(&h, &mut sync);
    h.server.fixture_update(201, b"second version, longer");
    h.server.fixture_update(203, &stored_gzip("", b"second version, longer"));
    sync_ok(&h, &mut sync);
    for (_, path) in files { assert_eq!(h.read_local(path), b"second version, longer", "{path}"); }
    assert_no_remote_write(&h);
    let names: Vec<_> = local_files(&h.root).into_keys().filter(|name| name.contains("localapply") || name.contains("wps-replace")).collect();
    assert!(names.is_empty(), "left behind: {names:?}");
}

#[cfg(feature="owned-wps-loopback-fixture")]
/// `fail` keeps the change from being stored until its result is called.
fn same_size_change_fails(fail: impl Fn(&Harness) -> Box<dyn FnOnce()>) {
    for edited in [false, true] {
        let h = Harness::new();
        let mut sync = h.open_upload();
        sync_ok(&h, &mut sync);
        let old = h.read_local("Root/hello.txt");
        let (new, mine) = (vec![b'n'; old.len()], vec![b'm'; old.len()]);
        h.server.fixture_update(201, &new);
        let recover = fail(&h);
        sync.sync(false).expect_err("the failure must be reported");
        assert_eq!(h.read_local("Root/hello.txt"), old);
        recover();
        if edited { h.write_local("Root/hello.txt", &mine); }
        let results = [sync.sync(false), sync.sync(false)];
        if !edited {
            assert_eq!(h.read_local("Root/hello.txt"), new, "{results:?}");
            continue;
        }
        let mut kept: Vec<_> = local_files(&h.root).into_values().collect();
        kept.extend(h.server.remote_tree(ROOT_ID, "Root").into_values());
        assert!(kept.contains(&new), "the remote change was lost: {results:?}");
        assert!(kept.contains(&mine), "the local edit was lost: {results:?}");
    }
}

/// The file system clock moves in steps. An edit right after a scan can leave
/// size and time as they were. It must be uploaded, and a remote change must
/// not replace it, also if the upload fails until the time is long past.
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn an_edit_with_the_same_time_as_the_last_scan_is_kept() {
    for (remote, refused) in [(false, false), (false, true), (true, false)] {
        let h = Harness::new();
        let mut sync = h.open_upload();
        sync_ok(&h, &mut sync);
        let old = h.read_local("Root/hello.txt");
        let (first, mine, new) = (vec![b'1'; old.len()], vec![b'2'; old.len()], vec![b'n'; old.len()]);
        let time = std::time::SystemTime::now() - Duration::from_millis(1500);
        let edit = |bytes: &[u8]| {
            h.write_local("Root/hello.txt", bytes);
            fs::File::options().write(true).open(h.root.join("Root/hello.txt")).unwrap().set_modified(time).unwrap();
        };
        edit(&first);
        sync_ok(&h, &mut sync);
        assert_eq!(h.server.remote_tree(ROOT_ID, "Root")["Root/hello.txt"], first);
        edit(&mine);
        if remote { h.server.fixture_update(201, &new); }
        let mut results = Vec::new();
        if refused {
            // Later scans start more than 2 s after the time of the edit.
            std::thread::sleep(Duration::from_millis(700));
            h.server.refuse_uploads(true);
            for _ in 0..2 { results.push(sync.sync(false)); }
            assert!(results.iter().all(Result::is_err), "the refused upload must be reported: {results:?}");
            h.server.refuse_uploads(false);
        }
        for _ in 0..2 { results.push(sync.sync(false)); }
        let mut kept: Vec<_> = local_files(&h.root).into_values().collect();
        let uploaded: Vec<_> = h.server.remote_tree(ROOT_ID, "Root").into_values().collect();
        if !remote { assert!(uploaded.contains(&mine), "the edit was not uploaded: {results:?}"); }
        kept.extend(uploaded);
        assert!(kept.contains(&mine), "the edit was lost: {results:?}");
        assert!(!remote || kept.contains(&new), "the remote change was lost: {results:?}");
    }
}

/// The same, but the scans that come too late for the time do not see the file:
/// another name outside the folder puts it on hold, or it is excluded.
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn an_edit_during_a_hold_or_an_exclusion_is_found_afterwards() {
    for excluded in [false, true] {
        let h = Harness::new();
        let mut sync = h.open_upload();
        sync_ok(&h, &mut sync);
        let path = h.root.join("Root/hello.txt");
        let size = h.read_local("Root/hello.txt").len();
        let (first, mine) = (vec![b'1'; size], vec![b'2'; size]);
        let time = std::time::SystemTime::now() - Duration::from_millis(1500);
        let edit = |bytes: &[u8]| {
            h.write_local("Root/hello.txt", bytes);
            fs::File::options().write(true).open(&path).unwrap().set_modified(time).unwrap();
        };
        edit(&first);
        sync_ok(&h, &mut sync);
        edit(&mine);
        let other = h.temp.path().join("other-name");
        let exclude = |on| cloudsync::exclusions::set_manual(&h.state, "Root/hello.txt", on).unwrap();
        if excluded { exclude(true) } else { fs::hard_link(&path, &other).unwrap() }
        std::thread::sleep(Duration::from_millis(700));
        let mut results = vec![sync.sync(false), sync.sync(false)];
        assert_eq!(h.server.remote_tree(ROOT_ID, "Root")["Root/hello.txt"], first, "{results:?}");
        if excluded { exclude(false) } else { fs::remove_file(&other).unwrap() }
        results.extend([sync.sync(false), sync.sync(false)]);
        let uploaded: Vec<_> = h.server.remote_tree(ROOT_ID, "Root").into_values().collect();
        assert!(uploaded.contains(&mine), "excluded={excluded}: the edit was not uploaded: {results:?}");
    }
}

/// A download that the disk stops halfway: the error is reported, a new file does
/// not appear, a changed one keeps its old content, and the next attempt works.
#[cfg(feature="owned-wps-loopback-fixture")]
#[cfg(debug_assertions)]
#[test]
fn a_disk_fault_during_a_download_leaves_no_partial_file() {
    use cloudsync_transfer_io::fault::{arm, Fault};
    let noise = |seed: u8| {
        let mut bytes = vec![0u8; 300_000];
        blake3::Hasher::new().update(&[seed]).finalize_xof().fill(&mut bytes);
        bytes
    };
    let (old, new) = (noise(1), noise(2));
    for existing in [false, true] {
        for fault in [Fault::Full(0), Fault::Full(100_000), Fault::NoProgress] {
            let what = format!("existing={existing} {fault:?}");
            let h = Harness::new();
            let mut sync = h.open_upload();
            if existing { h.server.fixture_update(201, &old); }
            sync_ok(&h, &mut sync);
            if existing { h.server.fixture_update(201, &new); } else { h.server.fixture_add_file(ROOT_ID, "new.bin", &new); }
            let name = if existing { "Root/hello.txt" } else { "Root/new.bin" };
            let before = local_files(&h.root);
            let disk = arm(h.temp.path(), fault);
            let error = sync.sync(false).expect_err(&what);
            assert!(disk.hits() > 0, "{what} did not happen: {error:#}");
            drop(disk);
            assert!(local_files(&h.root) == before, "{what} changed the local files");
            let results = [sync.sync(false), sync.sync(false)];
            assert!(h.read_local(name) == new, "{what}: {results:?}");
        }
    }
}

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
    #[cfg(feature="owned-wps-loopback-fixture")]
    if !sync_remote_deletion(&h, &mut sync, "Root/docs/nested.txt") { return; }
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
    let other_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&h.temp).unwrap();
    let mut other = WpsSync::open_test_registered(&h.temp,&other_family,&other_root,&other_state,&other_config).expect("fresh state accepts the other folder selection");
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
    let downloads = initial_downloads(&h);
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
    assert_eq!(h.server.blob_downloads(), downloads);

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
    use wps365_sdk::transform::{gzip_decompress, CompressMode, CompressModeV2, RcloneCrypt, TransformConfig, CRYPT_MAGIC};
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
        WpsSync::open_owned_sync_fixture(&h.temp,&h.family,&h.server.fixture_listener,OwnedSyncFixture::Transform(&config)).unwrap()
    };
    #[cfg(not(feature="owned-wps-loopback-fixture"))]
    let mut up = WpsSync::open_test_registered(&h.temp,&h.family,&h.root,&h.state,&config).expect("open transformed WPS sync");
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
    // New writes must use the self-describing header and matching gzip
    // frame; headerless legacy decoding is covered by its own compatibility tests.
    let (codec, compressed) = stored_frame(&inner);
    assert_eq!(codec, CompressModeV2::Gzip, "after decrypting, the stored body must be gzip (compress first)");
    assert!(compressed.starts_with(&[0x1f,0x8b]), "stored header/body mismatch");
    let mut recovered = Vec::new();
    gzip_decompress(compressed, &mut recovered).unwrap();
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
    let temp2_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp2).unwrap();
    let root2=temp2.path().join("workspace");
    let state2=temp2.path().join("state");
    fs::create_dir_all(&root2).unwrap();
    fs::create_dir_all(&state2).unwrap();
    #[cfg(feature="owned-wps-loopback-fixture")]
    let mut down=WpsSync::open_owned_sync_fixture(&temp2,&temp2_family,&h.server.fixture_listener,OwnedSyncFixture::Transform(&config)).unwrap();
    #[cfg(not(feature="owned-wps-loopback-fixture"))]
    let mut down=WpsSync::open_test_registered(&temp2,&temp2_family,&root2,&state2,&config).unwrap();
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
    // The uploader also converges to the new remote plaintext by downloading
    // it. WPS has dropped the uploaded version, so that one stays as a copy.
    state_lock(&h.server.state).history = History::OnlyCurrent;
    if !cfg!(windows){
        let error=up.sync(false).expect_err("unsupported identity-bound retained rename");
        assert!(format!("{error:#}").contains("retained local version HOLD"));
        assert_eq!(h.read_local("Root/secret.txt"),plain,"old encrypted-upload logical bytes retained");
        assert!(!local_files(&h.root).keys().any(|p|p.starts_with(".cloudsync-retained/")));
        state_lock(&h.server.state).history=History::Complete;
    }
    sync_ok(&h, &mut up);
    assert_eq!(h.read_local("Root/secret.txt"), plain2);
    let mutations = h.server.mutations();
    sync_ok(&h, &mut up);
    assert_eq!(h.server.mutations(), mutations, "remote-update convergence must not echo an upload");
    if cfg!(windows){
        assert!(local_files(&h.root).iter().any(|(p,b)|p.starts_with(".cloudsync-retained/")&&b==&plain),"earlier acknowledged encrypted upload remains recoverable locally without echo upload");
    }

    // Local edit: the upload path compresses then encrypts the replacement.
    let plain3 = b"local edit after remote change; ".repeat(700);
    fs::write(h.root.join("Root/secret.txt"), &plain3).unwrap();
    sync_ok(&h, &mut up);
    let updated = h.server.node(node.id).expect("updated node");
    assert!(updated.content.starts_with(CRYPT_MAGIC));
    assert_ne!(updated.content, plain3);
    let mut inner = Vec::new();
    crypt.decrypt(&updated.content[..], &mut inner).unwrap();
    let (codec, gzip) = stored_frame(&inner);
    assert_eq!(codec, CompressModeV2::Gzip);
    let mut recovered = Vec::new();
    gzip_decompress(gzip, &mut recovered).unwrap();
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
    let temp3_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp3).unwrap();
    let root3=temp3.path().join("workspace");
    let state3=temp3.path().join("state");
    fs::create_dir_all(&root3).unwrap();
    fs::create_dir_all(&state3).unwrap();
    #[cfg(feature="owned-wps-loopback-fixture")]
    let mut bad=WpsSync::open_owned_sync_fixture(&temp3,&temp3_family,&h.server.fixture_listener,OwnedSyncFixture::Transform(&wrong)).unwrap();
    #[cfg(not(feature="owned-wps-loopback-fixture"))]
    let mut bad=WpsSync::open_test_registered(&temp3,&temp3_family,&root3,&state3,&wrong).unwrap();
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

/// Every folder and file below the synchronized folder, here and in the cloud.
#[cfg(feature="owned-wps-loopback-fixture")]
fn both_trees(h: &Harness) -> (Vec<String>, Vec<String>) {
    let team = h.root.join("Root");
    let local = walkdir::WalkDir::new(&team).min_depth(1).sort_by_file_name().into_iter()
        .map(|e| e.unwrap().path().strip_prefix(&team).unwrap().to_str().unwrap().replace('\\', "/")).collect::<BTreeSet<_>>();
    let state = state_lock(&h.server.state);
    let cloud = state.nodes.values().filter_map(|node| {
        let (mut names, mut node) = (Vec::new(), node);
        while node.id != ROOT_ID {
            names.push(node.name.clone());
            node = state.nodes.get(&node.parent_id)?;
        }
        names.reverse();
        (!names.is_empty()).then(|| names.join("/"))
    }).collect::<BTreeSet<_>>();
    (local.into_iter().collect(), cloud.into_iter().collect())
}

/// A synchronized folder with a file, a subfolder and a file in that.
#[cfg(feature="owned-wps-loopback-fixture")]
fn synced_folder(empty: bool) -> (Harness, WpsSync) {
    let h = Harness::empty();
    fs::create_dir_all(h.root.join("Root/target")).unwrap();
    fs::create_dir(h.root.join("Root/folder")).unwrap();
    if !empty {
        h.write_local("Root/folder/a.txt", b"first file");
        h.write_local("Root/folder/sub/b.txt", b"second file");
    }
    let mut sync = h.open_upload();
    sync_ok(&h, &mut sync);
    sync_ok(&h, &mut sync);
    (h, sync)
}

/// A renamed or moved folder is the same folder: the other side follows in one
/// step, without a transfer, and with everything that was in it.
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn renamed_folders_follow_with_everything_inside() {
    for here in [true, false] {
        for state in ["plain", "edited", "extra", "nested", "empty", "case", "existing", "new-parent", "reused"] {
            let (h, mut sync) = synced_folder(state == "empty");
            let team = h.root.join("Root");
            let folder = h.server.child(ROOT_ID, "folder").unwrap().id;
            let ids = |h: &Harness| state_lock(&h.server.state).nodes.keys().copied().collect::<BTreeSet<_>>();
            let before = (ids(&h), h.server.commits().len(), h.server.blob_downloads().len());
            let new = match state { "case" => "Folder", "existing" => "target/new", "new-parent" => "archive/2027/new", _ => "new" };
            let sub = if state == "nested" { "renamed-sub" } else { "sub" };
            if state == "edited" { h.write_local("Root/folder/a.txt", b"my edit"); }
            if state == "extra" { h.write_local("Root/folder/mine.txt", b"not synchronized yet"); }
            if here {
                fs::create_dir_all(team.join(new).parent().unwrap()).unwrap();
                fs::rename(team.join("folder"), team.join(new)).unwrap();
                if state == "nested" { fs::rename(team.join("new/sub"), team.join("new").join(sub)).unwrap(); }
                if state == "reused" { fs::create_dir(team.join("folder")).unwrap(); }
            } else {
                let mut parent = ROOT_ID;
                let (path, name) = new.rsplit_once('/').unwrap_or(("", new));
                for (index, part) in path.split('/').filter(|part| !part.is_empty()).enumerate() {
                    parent = match h.server.child(parent, part) {
                        Some(node) => node.id,
                        None => { let id = 900 + index as i64; add_mock_folder(&h.server.state, id, parent, part); id }
                    };
                }
                h.server.fixture_move(folder, parent);
                h.server.fixture_rename(folder, name);
                if state == "nested" { let id = h.server.child(folder, "sub").unwrap().id; h.server.fixture_rename(id, sub); }
                if state == "reused" { add_mock_folder(&h.server.state, 950, ROOT_ID, "folder"); }
            }
            let case = format!("{state}, renamed {}", if here { "here" } else { "in the cloud" });
            for pass in 0..3 {
                sync.sync(false).unwrap_or_else(|error| panic!("{case}, pass {pass}: {error:#}"));
            }
            let mut expected: BTreeSet<String> = ["target".into(), new.to_owned()].into();
            expected.extend(new.match_indices('/').map(|(at, _)| new[..at].to_owned()));
            if state != "empty" { expected.extend([format!("{new}/a.txt"), format!("{new}/{sub}"), format!("{new}/{sub}/b.txt")]); }
            if state == "extra" { expected.insert(format!("{new}/mine.txt")); }
            if state == "reused" { expected.insert("folder".into()); }
            let expected: Vec<String> = expected.into_iter().collect();
            assert_eq!(both_trees(&h), (expected.clone(), expected), "{case}");
            assert!(ids(&h).is_superset(&before.0), "{case}: a cloud item was replaced");
            let changed = usize::from(matches!(state, "edited" | "extra"));
            assert_eq!((h.server.commits().len() - before.1, h.server.blob_downloads().len() - before.2), (changed, 0), "{case}");
            if state == "edited" {
                assert_eq!(h.read_local(&format!("Root/{new}/a.txt")), b"my edit", "{case}");
                assert_eq!(h.server.child(folder, "a.txt").unwrap().content, b"my edit", "{case}");
            }
            assert!(h.server.delete_requests().is_empty() && h.server.protocol_errors().is_empty(), "{case}: {:?}", h.server.protocol_errors());
            // A restart finds both sides settled.
            drop(sync);
            let requests = h.server.mutations().len();
            sync_ok(&h, &mut h.open_upload());
            assert_eq!(h.server.mutations().len(), requests, "{case}: changed again after a restart");
        }
    }
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn a_folder_renamed_on_both_sides_takes_the_name_of_the_cloud() {
    let (h, mut sync) = synced_folder(false);
    let folder = h.server.child(ROOT_ID, "folder").unwrap().id;
    let before = (h.server.commits().len(), h.server.blob_downloads().len());
    h.write_local("Root/folder/a.txt", b"my edit");
    fs::rename(h.root.join("Root/folder"), h.root.join("Root/mine")).unwrap();
    h.server.fixture_rename(folder, "theirs");
    sync_ok(&h, &mut sync);
    sync_ok(&h, &mut sync);
    let expected: Vec<String> = ["target", "theirs", "theirs/a.txt", "theirs/sub", "theirs/sub/b.txt"].map(String::from).into();
    assert_eq!(both_trees(&h), (expected.clone(), expected));
    assert_eq!(h.read_local("Root/theirs/a.txt"), b"my edit");
    assert_eq!((h.server.commits().len() - before.0, h.server.blob_downloads().len() - before.1), (1, 0));
    assert!(h.server.rename_requests().is_empty());
}

/// Earlier versions moved the files one by one and left the old folder behind.
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn an_emptied_folder_of_an_earlier_rename_goes_but_never_with_content() {
    for unknown in [false, true] {
        let (h, mut sync) = synced_folder(true);
        fs::create_dir(h.root.join("Root/folder/sub")).unwrap();
        sync_ok(&h, &mut sync);
        sync_ok(&h, &mut sync);
        let folder = h.server.child(ROOT_ID, "folder").unwrap().id;
        h.server.fixture_rename(folder, "new");
        fs::create_dir_all(h.root.join("Root/new/sub")).unwrap();
        if unknown { h.write_local("Root/folder/sub/.hidden", b"not synchronized, so nobody knows it"); }
        // The state such a version has saved: both names with the same cloud id.
        drop(sync);
        {
            let db = rusqlite::Connection::open(h.state.join("wps-sync.db")).unwrap();
            for (old, new, name) in [("Root/folder", "Root/new", "new"), ("Root/folder/sub", "Root/new/sub", "sub")] {
                let raw: String = db.query_row("SELECT data FROM wps_base WHERE path=?1", [old], |r| r.get(0)).unwrap();
                let mut row: Value = serde_json::from_str(&raw).unwrap();
                row["remote_name"] = name.into();
                row["local_file_key"] = "".into();
                db.execute("INSERT INTO wps_base(path,data) VALUES(?1,?2)", [new, &row.to_string()]).unwrap();
            }
        }
        sync = h.open_upload();
        let _ = sync.sync(false);
        assert_eq!(h.root.join("Root/folder").exists(), unknown);
        if unknown { assert_eq!(h.read_local("Root/folder/sub/.hidden"), b"not synchronized, so nobody knows it"); }
        assert!(h.server.child(ROOT_ID, "new").is_some() && h.root.join("Root/new/sub").is_dir());
        assert!(h.server.delete_requests().is_empty());
    }
}

/// The answer never arrived, or says that an equal request is still running.
/// Then only the cloud itself can tell whether the folder was renamed.
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn an_unclear_folder_rename_is_looked_up_and_never_sent_again() {
    for answer in ["lost", "running"] {
        let (h, mut sync) = synced_folder(false);
        let folder = h.server.child(ROOT_ID, "folder").unwrap().id;
        let commits = h.server.commits().len();
        fs::rename(h.root.join("Root/folder"), h.root.join("Root/new")).unwrap();
        if answer == "lost" { state_lock(&h.server.state).namespace_rename_503_after_apply = true; }
        else { state_lock(&h.server.state).namespace_refusals.insert("rename", (403, "fileTaskDuplicated")); }
        sync.sync(false).expect_err("the answer is unclear");
        assert_eq!(h.server.rename_requests().len(), 1);
        h.server.fixture_rename(folder, "folder");
        // Also after a restart: it stops, names the folder and the way out.
        for restart in [false, true] {
            if restart { drop(sync); sync = h.open_upload(); }
            let stopped = format!("{:#}", sync.sync(false).expect_err("the cloud still shows the old name"));
            assert!(stopped.contains("folder Root/folder -> Root/new is not confirmed by WPS; rename or move the folder"), "{stopped}");
            assert!(h.server.commits().len() == commits && h.server.child(ROOT_ID, "folder").unwrap().id == folder);
        }
        // Done late by the cloud, or by the user in the cloud: both are fine.
        h.server.fixture_rename(folder, "new");
        drop(sync);
        sync = h.open_upload();
        sync_ok(&h, &mut sync);
        sync_ok(&h, &mut sync);
        let expected: Vec<String> = ["new", "new/a.txt", "new/sub", "new/sub/b.txt", "target"].map(String::from).into();
        assert_eq!(both_trees(&h), (expected.clone(), expected));
        assert_eq!((h.server.child(ROOT_ID, "new").unwrap().id, h.server.commits().len()), (folder, commits));
        assert!(h.server.rename_requests().len() == 1 && h.server.delete_requests().is_empty());
    }
}

/// A refusal is a known result: the folder waits where the user has put it,
/// everything else goes on, and no pass moves it back.
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn a_refused_folder_rename_or_move_holds_back_only_that_folder() {
    for (refused, new) in [("rename", "new"), ("move", "target/folder"), ("rename", "target/new"), ("move", "target/new")] {
        let case = format!("{refused} refused on the way to {new}");
        let (h, mut sync) = synced_folder(false);
        let folder = h.server.child(ROOT_ID, "folder").unwrap().id;
        let commits = h.server.commits().len();
        state_lock(&h.server.state).namespace_refusals.insert(refused, (403, "permissionDenied"));
        fs::rename(h.root.join("Root/folder"), h.root.join("Root").join(new)).unwrap();
        h.write_local("Root/target/other.txt", b"has nothing to do with it");
        let mut seen = None;
        for pass in 0..3 {
            if pass == 2 { drop(sync); sync = h.open_upload(); }
            let error = format!("{:#}", sync.sync(false).expect_err("the cloud refused it"));
            assert!(error.contains("rename WPS folder Root/") && error.contains("permissionDenied (HTTP 403)"), "{case}: {error}");
            assert_eq!(h.server.commits().len() - commits, 1, "{case}: only the other file is uploaded");
            let now = both_trees(&h);
            assert!(now.0.contains(&format!("{new}/sub/b.txt")), "{case}: {now:?}");
            assert_eq!(*seen.get_or_insert(now.clone()), now, "{case}: pass {pass} changed something again");
        }
        let renamed = refused == "move" && new == "target/new";
        assert_eq!(h.server.child(ROOT_ID, if renamed { "new" } else { "folder" }).unwrap().id, folder, "{case}");
        state_lock(&h.server.state).namespace_refusals.clear();
        sync_ok(&h, &mut sync);
        sync_ok(&h, &mut sync);
        let (here, there) = both_trees(&h);
        assert!(here == there && here.contains(&format!("{new}/a.txt")) && !here.contains(&"folder".to_owned()), "{case}: {here:?} {there:?}");
        assert!(h.server.node(folder).is_some() && h.server.delete_requests().is_empty(), "{case}");
        assert_eq!((h.server.commits().len() - commits, h.server.blob_downloads().len()), (1, 0), "{case}");
    }
}

/// The same for a single file.
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn a_refused_file_rename_or_move_holds_back_only_that_file() {
    for (refused, new) in [("rename", "folder/new.txt"), ("move", "target/a.txt"), ("rename", "target/new.txt"), ("move", "target/new.txt")] {
        let case = format!("{refused} refused on the way to {new}");
        let (h, mut sync) = synced_folder(false);
        let file = h.server.child(h.server.child(ROOT_ID, "folder").unwrap().id, "a.txt").unwrap().id;
        let commits = h.server.commits().len();
        state_lock(&h.server.state).namespace_refusals.insert(refused, (403, "permissionDenied"));
        fs::rename(h.root.join("Root/folder/a.txt"), h.root.join("Root").join(new)).unwrap();
        h.write_local("Root/target/other.txt", b"has nothing to do with it");
        let mut seen = None;
        for pass in 0..3 {
            if pass == 2 { drop(sync); sync = h.open_upload(); }
            let error = format!("{:#}", sync.sync(false).expect_err("the cloud refused it"));
            assert!(error.contains("WPS file Root/folder/") && error.contains("permissionDenied (HTTP 403)"), "{case}: {error}");
            assert_eq!(h.server.commits().len() - commits, 1, "{case}: only the other file is uploaded");
            let now = both_trees(&h);
            assert!(now.0.contains(&new.to_owned()), "{case}: {now:?}");
            assert_eq!(*seen.get_or_insert(now.clone()), now, "{case}: pass {pass} changed something again");
        }
        state_lock(&h.server.state).namespace_refusals.clear();
        sync_ok(&h, &mut sync);
        sync_ok(&h, &mut sync);
        let (here, there) = both_trees(&h);
        assert!(here == there && here.contains(&new.to_owned()) && !here.contains(&"folder/a.txt".to_owned()), "{case}: {here:?} {there:?}");
        assert_eq!(h.server.node(file).unwrap().name, new.rsplit('/').next().unwrap(), "{case}");
        assert!(h.server.delete_requests().is_empty(), "{case}");
        assert_eq!((h.server.commits().len() - commits, h.server.blob_downloads().len()), (1, 0), "{case}");
    }
}

/// The program ends after the folder was moved and before its state was saved.
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn a_folder_move_interrupted_before_saving_finishes_after_the_restart() {
    for (fault, here, new) in [
        (OwnedSyncFixture::NamespaceSettlementFailure, false, "new"),
        (OwnedSyncFixture::NamespaceSettlementFailure, true, "new"),
        (OwnedSyncFixture::NamespaceSettlementFailure, true, "target/new"),
        (OwnedSyncFixture::NamespaceArmFailure, true, "new"),
    ] {
        let (h, sync) = synced_folder(false);
        drop(sync);
        let folder = h.server.child(ROOT_ID, "folder").unwrap().id;
        let before = (h.server.commits().len(), h.server.blob_downloads().len());
        let mut sync = WpsSync::open_owned_sync_fixture(&h.temp, &h.family, &h.server.fixture_listener, fault).unwrap();
        if here { fs::rename(h.root.join("Root/folder"), h.root.join("Root").join(new)).unwrap(); }
        else { h.server.fixture_rename(folder, new); }
        let error = format!("{:#}", sync.sync(false).expect_err("interrupted"));
        assert!(error.contains("interrupted"), "{error}");
        drop(sync);
        let mut sync = h.open_upload();
        sync_ok(&h, &mut sync);
        sync_ok(&h, &mut sync);
        let mut expected: Vec<String> = ["a.txt", "sub", "sub/b.txt"].map(|name| format!("{new}/{name}")).into();
        expected.extend([new.to_owned(), "target".into()]);
        expected.sort();
        assert_eq!(both_trees(&h), (expected.clone(), expected));
        assert_eq!((h.server.commits().len(), h.server.blob_downloads().len()), before);
        assert!(h.server.node(folder).is_some() && h.server.delete_requests().is_empty());
        assert_eq!(h.server.rename_requests().len(), usize::from(here));
    }
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn exclusions_written_before_the_first_start_are_used() {
    let h = Harness::empty();
    h.write_local("Root/keep.txt", b"synchronized");
    h.write_local("Root/private.txt", b"stays here");
    fs::write(h.state.join("exclusions.txt"), "path:Root/private.txt\n").unwrap();
    sync_ok(&h, &mut h.open_upload());
    assert!(h.server.child(ROOT_ID, "keep.txt").is_some() && h.server.child(ROOT_ID, "private.txt").is_none());
    // Anything else still shows that this is not a new index folder.
    for name in ["wps-sync.db", "exclusions.txt.bak"] {
        let h = Harness::empty();
        fs::write(h.state.join("exclusions.txt"), "path:Root/private.txt\n").unwrap();
        fs::write(h.state.join(name), b"from somewhere else").unwrap();
        assert!(format!("{:#}", h.try_open(&h.config).err().unwrap()).contains("index directory is not fresh"));
        assert_eq!(fs::read(h.state.join(name)).unwrap(), b"from somewhere else");
    }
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
    let blobs=h.server.blob_downloads();
    assert!(blobs.len()>before,"listing without checksum needs full read-back");
    #[cfg(windows)]{
        let receipt_id=h.server.child(ROOT_ID,"receipt-fixture.txt").unwrap().id;
        assert!(blobs[before..].iter().all(|id|*id==receipt_id),
            "unchanged sibling with exact metadata checksum must not be downloaded or replaced");
    }
    let receipt=baseline_rows(&h.state)[path]["upload_revision"].clone();
    let id=receipt["id"].as_str().expect("confirmed receipt");
    #[cfg(feature="owned-wps-loopback-fixture")]
    assert_upload_recorded(&h.state,id,data);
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
    #[cfg(feature="owned-wps-loopback-fixture")]
    assert_upload_recorded(&h.state,&old.0,data);
    // A restart: an_uncertain_upload_settles_only_when_its_exact_content_is_read_back.
    assert_eq!(h.read_local(path),data);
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
                WpsSync::open_owned_sync_fixture(&h.temp,&h.family,&h.server.fixture_listener,OwnedSyncFixture::Reported).unwrap().sync(true).unwrap();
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
    WpsSync::open_owned_loopback_fixture(&h.temp,&h.family,&h.server.fixture_listener).expect("open owned deletion fixture")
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
fn owned_loopback_partial_upload_metadata_completes_large_image_and_siblings_once() {
    let h=Harness::empty();
    let mut sync=h.open_upload();
    sync_ok(&h,&mut sync);
    let bytes:Vec<u8>=(0..11_518*1024).map(|i|(i%251) as u8).collect();
    let path="Root/a-image.jpg";
    state_lock(&h.server.state).committed_metadata_patch=Some(("a-image.jpg".into(),
        json!({"ftype":"ShareFile","parentid":null,"mtime":null,"fsize":null})));
    h.write_local(path,&bytes);
    h.write_local("Root/b.exe",b"second");
    h.write_local("Root/c.exe",b"third");
    sync_ok(&h,&mut sync);
    let rows=baseline_rows(&h.state);
    assert_eq!(rows.len(),3);
    let id=rows[path]["remote_id"].as_i64().unwrap();
    assert_eq!(h.server.node(id).unwrap().content,bytes);
    assert!(rows[path]["upload_revision"]["id"].is_string());
    assert!(h.server.blob_downloads().is_empty());
    assert_eq!(h.server.commits().len(),3);
    drop(sync);
    let mut reopened=h.open_upload();
    sync_ok(&h,&mut reopened);
    assert_eq!(h.server.commits().len(),3);
    assert_eq!(baseline_rows(&h.state),rows);
}

/// The commit answer names the uploaded version, so once the server agrees and
/// returns the archived bytes, the original revision is settled. A local edit
/// made meanwhile is a separate, later version and never takes over that receipt.
#[cfg(all(windows,feature="owned-wps-loopback-fixture"))]
#[test]
fn owned_loopback_late_commit_settles_original_then_uploads_the_local_edit() {
    let h=Harness::empty();
    let mut sync=h.open_upload();
    sync_ok(&h,&mut sync);
    let path="Root/a-late.bin";
    state_lock(&h.server.state).committed_metadata_patch=Some(("a-late.bin".into(),json!({"fver":99})));
    h.write_local(path,b"original");
    sync.sync(false).expect_err("a conflicting version must not be confirmed");
    let first=h.server.commits()[0].id;
    let db=rusqlite::Connection::open(h.state.join("wps-sync.db")).unwrap();
    let pending:String=db.query_row("SELECT id FROM wps_upload_revision WHERE confirmed_id IS NULL",[],|r|r.get(0)).unwrap();
    h.write_local(path,b"modified");
    sync.sync(false).expect_err("contradiction still present");
    assert_eq!(h.server.node(first).unwrap().content,b"original","an unconfirmed upload must not be overwritten");
    state_lock(&h.server.state).committed_metadata_patch=None;
    sync_ok(&h,&mut sync);
    sync_ok(&h,&mut sync);
    let rows:Vec<(String,String,i64,i64)>={
        let mut q=db.prepare("SELECT id,hash,confirmed_id,confirmed_ver FROM wps_upload_revision WHERE path=?1 ORDER BY confirmed_ver").unwrap();
        let rows=q.query_map([path],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
        rows.collect::<rusqlite::Result<_>>().expect("every revision is confirmed")
    };
    assert_eq!(rows.len(),2,"{rows:?}");
    assert_eq!((&rows[0].0,&rows[0].1,rows[0].2),(&pending,&blake3::hash(b"original").to_hex().to_string(),first));
    assert_eq!((&rows[1].1,rows[1].2),(&blake3::hash(b"modified").to_hex().to_string(),first));
    assert!(rows[1].3>rows[0].3);
    assert_eq!(h.server.commits().len(),2,"the original is never uploaded again");
    assert_eq!(h.server.node(first).unwrap().content,b"modified");
    assert_eq!(h.read_local(path),b"modified");
    assert!(h.server.protocol_errors().is_empty());
}

#[cfg(all(windows,feature="owned-wps-loopback-fixture"))]
#[test]
fn owned_loopback_delayed_commit_metadata_does_not_starve_siblings_or_replay() {
    let h=Harness::empty();
    let mut sync=h.open_upload();
    sync_ok(&h,&mut sync);
    let path="Root/a-late.bin";
    state_lock(&h.server.state).committed_metadata_patch=Some(("a-late.bin".into(),json!({"fver":99})));
    h.write_local(path,b"original");
    h.write_local("Root/b-independent.bin",b"peer");
    let error=sync.sync(false).expect_err("a conflicting version must not be confirmed");
    assert!(format!("{error:#}").contains("reconciliation-required"),"{error:#}");
    assert!(format!("{error:#}").contains("reconciliation-required"),"{error:#}");
    let rows=baseline_rows(&h.state);
    assert!(!rows.contains_key(path));
    assert!(rows.contains_key("Root/b-independent.bin"));
    assert_eq!(h.server.commits().len(),2);
    let db=rusqlite::Connection::open(h.state.join("wps-sync.db")).unwrap();
    let pending:String=db.query_row("SELECT id FROM wps_upload_revision WHERE confirmed_id IS NULL",[],|r|r.get(0)).unwrap();
    drop(sync);
    let before=h.server.requests().len();
    let mut reopened=h.open_upload();
    reopened.sync(false).expect_err("contradiction still present");
    state_lock(&h.server.state).committed_metadata_patch=None;
    // A new file with the exact original bytes settles too, but only because
    // the named version was read back, and never by sending it again.
    let original=h.root.join(path);
    let parked=h.state.join("parked-original.bin");
    fs::rename(&original,&parked).unwrap();
    h.write_local(path,b"original");
    let attempt:String=db.query_row("SELECT value FROM wps_meta WHERE key GLOB 'upload_attempt_v1_*'",[],|r|r.get(0)).unwrap();
    sync_ok(&h,&mut reopened);
    assert_ne!(baseline_rows(&h.state)[path]["local_file_key"],serde_json::from_str::<Value>(&attempt).unwrap()["file_key"]);
    sync_ok(&h,&mut reopened);
    assert_eq!(baseline_rows(&h.state)[path]["upload_revision"]["id"],json!(pending));
    assert_eq!(h.server.commits().len(),2);
    assert!(!h.server.requests()[before..].iter().any(|r|r.method=="PUT" || r.method=="POST"));
    assert_eq!(db.query_row("SELECT count(*) FROM wps_meta WHERE key GLOB 'upload_attempt_v1_*'",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    assert_eq!(h.read_local(path),b"original");
}

// Exercise the actual watcher after a failed startup, including its retry
// loop and success-only event cursor. No sync.request or manual clear.
#[cfg(all(windows, feature = "owned-wps-loopback-fixture"))]
#[test]
fn owned_loopback_watch_rechecks_pending_without_user_intervention() {
    let h = Harness::empty();
    let mut initial = h.open_upload();
    sync_ok(&h, &mut initial);
    let path = "Root/watch.jpg";
    state_lock(&h.server.state).committed_metadata_patch =
        Some(("watch.jpg".into(), json!({"fver":99})));
    h.write_local(path, b"pending image");
    let held = initial.sync(true).expect_err("first upload must be held");
    assert!(format!("{held:#}").contains("reconciliation-required"), "{held:#}");
    drop(initial);

    let id = h.server.commits()[0].id;
    let metadata = format!("/files/{id}/metadata");
    h.write_local("Root/peer.exe", b"independent");
    let mut watch = h.open_upload();
    let start = h.server.requests().len();
    let server = h.server.state.clone();
    let stop = h.state.join("stop.request");
    let supervisor = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(45);
        let mut released = false;
        let success = loop {
            {
                let mut st = state_lock(&server);
                let requests = &st.requests[start..];
                if requests.iter().any(|r| r.path == "/api/v3/events/status_info") {
                    // Seeding a cursor on a held pass would be false success.
                    break released;
                }
                if !released && st.commits.iter().any(|c| c.name == "peer.exe")
                    && requests.iter().filter(|r| r.path.ends_with(&metadata)).count() >= 3
                {
                    st.committed_metadata_patch = None;
                    released = true;
                }
            }
            if Instant::now() >= deadline {
                break false;
            }
            thread::sleep(Duration::from_millis(25));
        };
        fs::write(stop, b"stop").expect("stop the owned watcher");
        success
    });
    let result = watch.run(Duration::from_secs(1));
    let verified = supervisor.join().expect("watch supervisor");
    result.expect("watch stopped normally");
    drop(watch);
    assert!(verified, "success before recheck or watcher did not recover");
    let commits = h.server.commits();
    assert_eq!(h.server.create_updates().len(), 2, "never issue a third upload ticket");
    assert_eq!(commits.len(), 2);
    assert_eq!(commits[0].name, "watch.jpg");
    assert_eq!(commits[1].name, "peer.exe");
    let base = baseline_rows(&h.state);
    assert_eq!(base[path]["remote_id"], json!(id));
    assert!(base.contains_key("Root/peer.exe"));
    assert_eq!(h.read_local(path), b"pending image");
    assert_eq!(h.server.node(id).unwrap().content, b"pending image");
    assert!(!h.state.join("stop.request").exists());
}

#[cfg(all(windows,feature="owned-wps-loopback-fixture"))]
#[test]
fn owned_loopback_legacy_pending_requires_full_bytes_and_archives_unknown_receipt() {
    let h=Harness::empty();
    let mut sync=h.open_upload();
    sync_ok(&h,&mut sync);
    let path="Root/legacy.bin";
    let data=b"legacy upload archive, absent response";
    state_lock(&h.server.state).omit_commit_identity_once=Some("legacy.bin".into());
    h.write_local(path,data);
    sync.sync(false).expect_err("absent receipt must hold");
    drop(sync);
    // Build the actual former ACL-private archive and old metadata shape,
    // under the owned-loopback fixture's exact TempDir and native handle.
    let pending=WpsSync::fixture_make_legacy_unknown_archive(&h.temp,&h.family,&h.server.fixture_listener,path,data).unwrap();
    let db=rusqlite::Connection::open(h.state.join("wps-sync.db")).unwrap();
    let archive=h.state.join("wps-upload-history-v1").join(format!("{pending}.revision"));
    assert_eq!(fs::read(&archive).unwrap(),data);
    let before_stage_census=||fs::read_dir(h.root.join(".cloudsync-work")).unwrap().flatten().filter(|e|
        e.file_name().to_string_lossy().starts_with("wps-commit-readback-")).count();
    assert_eq!(before_stage_census(),0);
    let before=h.server.requests().len();
    let mut reopened=h.open_upload();
    state_lock(&h.server.state).verification_blob_unavailable=true;
    reopened.sync(false).expect_err("a matching list and metadata alone are insufficient");
    assert!(!baseline_rows(&h.state).contains_key(path));
    assert_eq!(fs::read(&archive).unwrap(),data);
    state_lock(&h.server.state).verification_blob_unavailable=false;
    // Fail after evidence is written but before the baseline. The original
    // pending record and its private archive must remain intact.
    // Baseline/meta triggers are rejected before scanning. Abort at the
    // journal row deletion so this test actually exercises the transaction.
    db.execute_batch("CREATE TRIGGER stop_legacy_settlement AFTER DELETE ON wps_upload_revision
        WHEN OLD.path='Root/legacy.bin' BEGIN SELECT RAISE(ABORT,'fixture settlement interrupted'); END;").unwrap();
    let interrupted=reopened.sync(false).expect_err("incomplete settlement must roll back");
    assert!(format!("{interrupted:#}").contains("fixture settlement interrupted"),"{interrupted:#}");
    assert_eq!(h.server.blob_downloads().len(),1,"rollback must follow a full verified GET");
    assert!(!baseline_rows(&h.state).contains_key(path));
    assert_eq!(db.query_row("SELECT count(*) FROM wps_upload_revision WHERE id=?1 AND confirmed_id IS NULL",
        [&pending],|r|r.get::<_,i64>(0)).unwrap(),1);
    assert_eq!(db.query_row("SELECT count(*) FROM wps_meta WHERE key=?1",
        [format!("observed_upload_v1_{pending}")],|r|r.get::<_,i64>(0)).unwrap(),0);
    assert_eq!(fs::read(&archive).unwrap(),data);
    db.execute_batch("DROP TRIGGER stop_legacy_settlement").unwrap();
    sync_ok(&h,&mut reopened);
    assert_eq!(h.server.blob_downloads().len(),2);
    assert_eq!(before_stage_census(),0,"verify-only legacy remote readback must not create a full stage/empty private child");
    assert_eq!(h.server.commits().len(),1);
    assert!(baseline_rows(&h.state)[path]["upload_revision"].is_null());
    let raw:String=db.query_row("SELECT value FROM wps_meta WHERE key=?1",
        [format!("observed_upload_v1_{pending}")],|r|r.get(0)).unwrap();
    let evidence:Value=serde_json::from_str(&raw).unwrap();
    assert_eq!(evidence["provenance"],"observed_content_verified");
    assert!(evidence["confirmed_id"].is_null() && evidence["confirmed_ver"].is_null());
    assert_eq!(evidence["original"]["revision"]["id"],pending);
    assert_eq!(fs::read(archive).unwrap(),data);
    drop(reopened);
    sync_ok(&h,&mut h.open_upload());
    assert_eq!(h.server.blob_downloads().len(),2);
    assert!(!h.server.requests()[before..].iter().any(|r|r.method=="PUT" || r.method=="POST"));
}

#[cfg(all(windows, feature = "owned-wps-loopback-fixture"))]
#[test]
fn owned_loopback_late_checksum_must_match_verified_upload_before_local_edit() {
    for changed in [false, true] {
        let h = Harness::empty();
        let mut sync = h.open_upload();
        sync_ok(&h, &mut sync);
        let name = "late-sha.bin";
        let path = "Root/late-sha.bin";
        state_lock(&h.server.state).empty_checksum_target = Some(name.into());
        h.write_local(path, b"original");
        sync_ok(&h, &mut sync);
        drop(sync);
        let id = h.server.child(ROOT_ID, name).unwrap().id;
        assert_eq!(baseline_rows(&h.state)[path]["fsha"], "");
        assert_eq!(h.server.commits().len(), 1);
        {
            let mut st = state_lock(&h.server.state);
            st.empty_checksum_target = None;
            if changed {
                // All other metadata still agrees. A different digest must win.
                st.nodes.get_mut(&id).unwrap().content = b"contrary".to_vec();
            }
        }
        h.write_local(path, b"modified");
        let mut reopened = h.open_upload();
        if changed {
            // The uploaded bytes exist in neither file, so an ordinary
            // conflict loses nothing. Siblings are not affected.
            h.write_local("Root/healthy-sibling.bin",b"healthy sibling");
        }
        sync_ok(&h,&mut reopened);
        let tree = local_files(&h.root);
        let copies: Vec<_> = tree.iter()
            .filter(|(p, _)| p.starts_with("Root/late-sha (conflict copy "))
            .collect();
        if changed {
            assert_eq!(h.server.node(id).unwrap().content,b"contrary");
            assert_eq!(h.read_local(path),b"contrary");
            assert_eq!(h.server.remote_tree(ROOT_ID,"Root").get("Root/healthy-sibling.bin").map(Vec::as_slice),Some(&b"healthy sibling"[..]));
            assert_eq!(copies.len(),1);assert_eq!(copies[0].1,b"modified","the edit is the copy");
            assert!(!h.root.join(".cloudsync-retained").exists(),"no phantom of the missing original");
        } else {
            assert!(copies.is_empty(), "a late matching digest is not a remote edit");
            sync_ok(&h, &mut reopened);
            assert_eq!(h.read_local(path), b"modified");
            assert_eq!(h.server.node(id).unwrap().content, b"modified");
            assert_eq!(h.server.commits().len(), 2);
            assert_eq!(h.server.commits()[1].id, id);
        }
        assert!(h.server.protocol_errors().is_empty());
    }
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_sdk_checksumless_current_version_compares_exact_b3_not_size_or_old_sha(){
    let h=Harness::new();
    let original=h.server.node(201).expect("owned file");
    {let mut st=state_lock(&h.server.state);st.current_kso=Some("fixture-fixed".into());st.empty_checksum_target=Some(original.name.clone());}
    let client=WpsClient::from_owned_loopback_fixture(&h.server.fixture_listener).unwrap();
    let expected=client.observe_upload_metadata_exact(GROUP_ID,ROOT_ID,original.id,Duration::from_secs(15)).unwrap();
    assert_eq!(expected.sha1.as_deref(),Some(""));assert_eq!(expected.version,original.fver);
    let identity=wps365_sdk::client::LogicalUploadIdentity::new(original.content.len() as u64,blake3::hash(&original.content));
    let before=h.server.blob_downloads().len();
    assert!(client.current_version_matches_b3_without_provider_checksum(&expected,identity).unwrap());
    assert_eq!(&h.server.blob_downloads()[before..],&[original.id]);
    let mut same_size=original.content.clone();same_size[0]^=1;
    let different=wps365_sdk::client::LogicalUploadIdentity::new(same_size.len() as u64,blake3::hash(&same_size));
    assert!(!client.current_version_matches_b3_without_provider_checksum(&expected,different).unwrap());
    assert_eq!(&h.server.blob_downloads()[before..],&[original.id,original.id]);
    state_lock(&h.server.state).chunked_blob_fixture=Some((original.id,true));
    assert!(client.current_version_matches_b3_without_provider_checksum(&expected,identity).is_err());
    state_lock(&h.server.state).chunked_blob_fixture=None;
    // A real supplied provider checksum cannot be suppressed by this API.
    state_lock(&h.server.state).empty_checksum_target=None;
    let with_sha=client.observe_upload_metadata_exact(GROUP_ID,ROOT_ID,original.id,Duration::from_secs(15)).unwrap();
    assert_eq!(with_sha.sha1.as_deref(),Some(sha1_hex(&original.content).as_str()));
    let before_drift=h.server.blob_downloads().len();
    assert!(client.current_version_matches_b3_without_provider_checksum(&with_sha,identity).is_err());
    assert_eq!(h.server.blob_downloads().len(),before_drift);
    {let mut st=state_lock(&h.server.state);st.empty_checksum_target=Some(original.name.clone());st.drift_version_after_blob_once=Some(original.id);}
    // Exact bytes arrive, but the same-object revision changes during receipt.
    // The final metadata fence must reject rather than return equality.
    assert!(client.current_version_matches_b3_without_provider_checksum(&expected,identity).is_err());
    assert_eq!(&h.server.blob_downloads()[before_drift..],&[original.id]);
    assert_eq!(h.server.node(original.id).unwrap().fver,original.fver+1);
    assert!(client.current_version_matches_b3_without_provider_checksum(&expected,identity).is_err());
    assert_eq!(h.server.blob_downloads().len(),before_drift+1,"known stale version must not read body");
    assert!(h.server.commits().is_empty()&&h.server.delete_requests().is_empty()&&h.server.protocol_errors().is_empty());
}

#[cfg(all(windows,feature="owned-wps-loopback-fixture"))]
#[test]
fn owned_loopback_checksumless_equal_candidate_compares_actual_bytes_before_upload(){
    for (equal,accepts_missing_prior) in [(true,false),(false,true),(false,false)]{
        let h=Harness::new();let path="Root/hello.txt";
        let original=h.server.node(201).expect("owned original file");
        {
            let mut state=state_lock(&h.server.state);
            state.empty_checksum_target=Some(original.name.clone());
            if accepts_missing_prior{state.checksumless_update_ticket=Some((original.id,original.fver));}
        }
        let mut sync=open_fixed_owned_deletion_fixture(&h);sync_ok(&h,&mut sync);
        let prior=baseline_rows(&h.state)[path].clone();
        assert_eq!(prior["fsha"],"");assert_eq!(prior["hash"],blake3::hash(&original.content).to_hex().as_str());
        let mut edited=original.content.clone();edited[0]^=1;
        if equal{
            // Synthetic provider bytes can already match the intended update
            // while its same-size checksumless listing is indistinguishable.
            // Never adopt from metadata alone: require exact received B3.
            state_lock(&h.server.state).nodes.get_mut(&original.id).unwrap().content=edited.clone();
        }
        h.write_local(path,&edited);
        let commits=h.server.commits().len();let bodies=h.server.commit_bodies().len();let blobs=h.server.blob_downloads().len();
        let tickets=h.server.create_updates().len();
        let payload_writes=||h.server.requests().iter().filter(|r|r.method=="PUT"&&r.path.starts_with("/upload/")).count();
        let prior_payload_writes=payload_writes();
        if !equal&&!accepts_missing_prior{
            // A distinct synthetic endpoint still requires the old version's
            // unavailable checksum. The request is rejected; no silent retry
            // with guessed checksum, payload dispatch, commit or baseline change.
            assert!(sync.sync(false).is_err());
            let errors=h.server.protocol_errors();
            assert_eq!(errors.len(),1,"{errors:#?}");
            assert!(errors[0].contains("missing string field")&&errors[0].contains("file_sha1"));
            let updates=h.server.create_updates();assert_eq!(updates.len(),tickets+1);
            let rejected=&updates[tickets];
            assert!(rejected.get("file_sha1").is_none());
            assert_eq!(rejected["sha1"],sha1_hex(&edited));assert_eq!(rejected["sha256"],sha256_hex(&edited));
            assert_eq!(payload_writes(),prior_payload_writes);
            assert_eq!(h.server.commits().len(),commits);assert_eq!(h.server.commit_bodies().len(),bodies);
            let actual=h.server.node(original.id).unwrap();assert_eq!(actual.fver,original.fver);assert_eq!(actual.content,original.content);
            assert_eq!(baseline_rows(&h.state)[path],prior);assert_eq!(h.read_local(path),edited);
            let readbacks=h.server.blob_downloads();assert!(!readbacks[blobs..].is_empty());assert!(readbacks[blobs..].iter().all(|id|*id==original.id));
            continue;
        }
        sync_ok(&h,&mut sync);
        let actual=h.server.node(original.id).unwrap();
        assert_eq!(actual.content,edited);
        assert_eq!(h.read_local(path),edited);
        assert_eq!(baseline_rows(&h.state)[path]["hash"],blake3::hash(&edited).to_hex().as_str());
        let readbacks=h.server.blob_downloads();assert!(!readbacks[blobs..].is_empty());
        assert!(readbacks[blobs..].iter().all(|id|*id==original.id));
        if equal{
            assert_eq!(actual.fver,original.fver);
            assert_eq!(h.server.commits().len(),commits);assert_eq!(h.server.commit_bodies().len(),bodies);
            assert_eq!(h.server.create_updates().len(),tickets);assert_eq!(payload_writes(),prior_payload_writes);
            assert_eq!(&readbacks[blobs..],&[original.id],"exact equality needs a single actual comparison body");
        }else{
            assert!(actual.fver>original.fver);
            assert_eq!(h.server.commits().len(),commits+1);assert_eq!(h.server.commit_bodies().len(),bodies+1);
            assert_eq!(h.server.commit_bodies()[bodies]["sha1"],sha1_hex(&edited));
            let updates=h.server.create_updates();assert_eq!(updates.len(),tickets+1);
            let accepted=&updates[tickets];assert!(accepted.get("file_sha1").is_none());
            assert_eq!(accepted["sha1"],sha1_hex(&edited));assert_eq!(accepted["sha256"],sha256_hex(&edited));
            assert_eq!(payload_writes(),prior_payload_writes+1);
        }
        assert!(h.server.protocol_errors().is_empty());
    }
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
    assert!(!h.state.join("wps-upload-history-v1").join(format!("{archive_id}.revision")).exists());
    let db=rusqlite::Connection::open_with_flags(h.state.join("wps-sync.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let evidence:(Option<i64>,Option<i64>,String,u64)=db.query_row("SELECT confirmed_id,confirmed_ver,hash,size FROM wps_upload_revision WHERE id=?1",[archive_id],
        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
    assert_eq!(evidence,(Some(original.id),Some(original.fver),blake3::hash(&data).to_hex().to_string(),data.len() as u64));
    let raw:String=db.query_row("SELECT value FROM wps_meta WHERE key=?1",[format!("upload_source_v2_{archive_id}")],|r|r.get(0)).unwrap();
    let source:Value=serde_json::from_str(&raw).unwrap();assert_eq!(source["metadata_only"],true);assert_eq!(source["revision"]["hash"],blake3::hash(&data).to_hex().as_str());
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
    assert!(!archive.exists());assert_unknown_metadata_only(&h.state,&data);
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
    assert_eq!(h.read_local(path),data);assert!(!archive.exists());assert_unknown_metadata_only(&h.state,&data);
    let after=h.server.node(committed.id).unwrap();
    assert_eq!((after.id,after.fver,after.content),(before.id,before.fver,before.content));
    assert!(h.server.protocol_errors().is_empty());
}
/// Propagates a remote deletion. Only Windows can delete through a held handle;
/// elsewhere the file and its baseline must be kept and the pass must say so.
#[cfg(feature="owned-wps-loopback-fixture")]
fn sync_remote_deletion(h: &Harness, sync: &mut WpsSync, path: &str) -> bool {
    if cfg!(windows) {
        sync_ok(h, sync);
        return true;
    }
    let before = h.read_local(path);
    let error = sync.sync(false).expect_err("local deletion must HOLD without a held handle");
    assert!(format!("{error:#}").contains("WPS local deletion requires supported held-file disposition; file retained"), "{error:#}");
    assert_eq!(h.read_local(path), before);
    assert!(baseline_rows(&h.state).contains_key(path));
    false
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
    if !sync_remote_deletion(&h,&mut sync,"Root/docs/nested.txt"){return;}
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
#[cfg(all(windows, feature = "owned-wps-loopback-fixture"))]
#[test]
fn owned_loopback_directory_retention_keeps_hidden_children_but_allows_verified_empty() {
    let h = Harness::new();
    add_mock_folder(&h.server.state, 270, ROOT_ID, "z-hidden");
    add_mock_folder(&h.server.state, 271, ROOT_ID, "a-empty");
    let hidden = h.server.fixture_add_file(270, ".cloudsync-hidden", b"keep these bytes");
    let mut sync = h.open_upload();
    sync_ok(&h, &mut sync);
    assert!(!baseline_rows(&h.state).contains_key("Root/z-hidden/.cloudsync-hidden"));
    for name in ["docs", "z-hidden", "a-empty"] {
        fs::rename(h.root.join("Root").join(name), h.temp.path().join(name)).unwrap();
    }
    for _ in 0..2 {
        let err = sync.sync(false).expect_err("one-shot must report retained directories");
        assert!(format!("{err:#}").contains("recursive remote directory deletion"), "{err:#}");
        let requests = h.server.delete_requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0]["fileids"], json!([271]));
        assert!(h.server.node(271).is_none());
        assert_eq!(h.server.node(hidden).unwrap().content, b"keep these bytes");
        assert!(h.server.node(203).is_some());
        let rows = baseline_rows(&h.state);
        assert!(rows.contains_key("Root/docs/nested.txt") && rows.contains_key("Root/z-hidden"));
        assert!(!rows.contains_key("Root/a-empty"));
    }
    assert!(h.server.protocol_errors().is_empty());
}

#[cfg(all(windows, feature = "owned-wps-loopback-fixture"))]
#[test]
fn owned_loopback_missing_intent_batch_spans_pages_keeps_unselected_rows() {
    use cloudsync::sync_protocol::EventKind;
    if !wps_repair_pipe::child("owned_loopback_missing_intent_batch_spans_pages_keeps_unselected_rows") { return; }
    let h = Harness::empty();
    for i in 0..66 {
        add_mock_folder(&h.server.state, 270+i, ROOT_ID, &format!("album-{i:02}"));
    }
    let mut watcher = h.open_upload();
    sync_ok(&h, &mut watcher);
    for i in 0..66 {
        fs::remove_dir(h.root.join(format!("Root/album-{i:02}"))).unwrap();
    }
    let mut rows = Vec::new();
    let mut offer = Value::Null;
    let mut step = 0;
    let state = h.server.state.clone();
    wps_repair_pipe::watch(&mut watcher, &h.state, move |kind, v| {
        match kind {
            EventKind::SyncError => panic!("unexpected error {v}"),
            EventKind::SyncLifecycle if v["event"] == "sync_start" => rows.clear(),
            EventKind::ProviderNotice if v["code"] == "repair-items-v1" || v["code"] == "repair-held-v1" => {
                let payload = &v["payload"];
                assert_eq!(payload["offset"], rows.len());
                rows.extend(payload["items"].as_array().unwrap().iter().cloned());
                if v["code"] == "repair-held-v1" {
                    assert_eq!(payload["count"], rows.len());
                    offer = payload.clone();
                }
            }
            EventKind::SyncLifecycle if v["event"] == "sync_ok" => {
                match step {
                    0 | 1 => {
                        assert_eq!(rows.len(), 66);
                        assert_eq!(rows[0]["path"], "Root/album-00");
                        assert_eq!(rows[65]["path"], "Root/album-65");
                        assert!(state_lock(&state).delete_requests.is_empty());
                        let mut mask = vec![0; 66];
                        mask[0] = 2;
                        mask[65] = if step == 0 { 1 } else { 2 };
                        // Reject mixed ops before applying even the first row.
                        wps_repair_pipe::apply(&offer, &mask);
                    }
                    2 => {
                        assert_eq!(rows.len(), 64);
                        assert_eq!(rows[0]["path"], "Root/album-01");
                        assert_eq!(rows[63]["path"], "Root/album-64");
                        wps_repair_pipe::signal("Restore", offer["signal"].as_str().unwrap());
                    }
                    _ => { assert!(rows.is_empty()); return true; }
                }
                step += 1;
            }
            _ => {}
        }
        false
    });
    assert_eq!(h.server.delete_requests(), vec![json!({"fileids":[270]}), json!({"fileids":[335]})]);
    for i in 0..66 {
        let keep = (1..=64).contains(&i);
        assert_eq!(h.root.join(format!("Root/album-{i:02}")).is_dir(), keep);
        assert_eq!(h.server.node(270+i).is_some(), keep);
    }
    assert!(h.server.protocol_errors().is_empty());
}

// All cases use a fresh process for the global CSAE sink. Their listener
// has no connection to an account, a desktop profile or a user sync root.
#[cfg(all(windows, feature = "owned-wps-loopback-fixture"))]
#[test]
fn owned_loopback_missing_intent_dismiss_restore_one_then_delete_one() {
    if !wps_repair_pipe::child("owned_loopback_missing_intent_dismiss_restore_one_then_delete_one") { return; }
    use cloudsync::sync_protocol::EventKind;
    let h = Harness::new();
    let mut watcher = h.open_upload();
    sync_ok(&h, &mut watcher);
    drop(watcher);
    let original = h.read_local("Root/hello.txt");
    fs::rename(h.root.join("Root/docs"), h.temp.path().join("park-docs")).unwrap();
    fs::rename(h.root.join("Root/hello.txt"), h.temp.path().join("park-hello")).unwrap();
    let mut watcher = h.open_upload();
    let state = h.server.state.clone();
    let sync_request = h.state.join("sync.request");
    let root = h.root.clone();
    let mut step = 0;
    let mut offer = Value::Null;
    let mut prior = Value::Null;
    let mut counts = (0, 0);
    wps_repair_pipe::watch(&mut watcher, &h.state, move |kind, v| {
        match kind {
            EventKind::SyncError => panic!("unexpected error {v}"),
            EventKind::ProviderNotice if v["code"] == "repair-held-v1" => offer = v["payload"].clone(),
            EventKind::SyncSummary => counts = (v["retained_remote_directories"].as_u64().unwrap(),
                v["retained_remote_files"].as_u64().unwrap()),
            EventKind::SyncLifecycle if v["event"] == "sync_ok" => {
                let items = &offer["items"];
                if step < 2 {
                    assert_eq!(counts, (1, 1));
                    assert!(!root.join("Root/docs").exists() && !root.join("Root/hello.txt").exists());
                    assert!(state_lock(&state).delete_requests.is_empty());
                    assert_eq!(items[0]["path"], "Root/docs");
                    assert_eq!(items[0]["children"], 1);
                    assert_eq!(items[1]["path"], "Root/hello.txt");
                    assert_eq!(items[1]["file"], true);
                }
                match step {
                    0 => {
                        // Close the question. A manual sync cannot infer an answer.
                        prior = offer.clone();
                        fs::write(&sync_request, b"1").unwrap();
                    }
                    1 => {
                        assert_eq!(offer, prior);
                        wps_repair_pipe::apply(&offer, &[0, 1]);
                    }
                    2 => {
                        assert_eq!(counts, (1, 0));
                        assert!(root.join("Root/hello.txt").is_file());
                        assert!(state_lock(&state).delete_requests.is_empty());
                        assert_ne!(offer["signal"], prior["signal"]);
                        assert_ne!(offer["apply"], prior["apply"]);
                        assert_eq!(items[0]["blocked"], "");
                        wps_repair_pipe::apply(&offer, &[2]);
                    }
                    _ => {
                        assert_eq!(counts, (0, 0));
                        return true;
                    }
                }
                step += 1;
            }
            _ => {}
        }
        false
    });
    assert_eq!(h.read_local("Root/hello.txt"), original);
    assert_eq!(h.server.node(201).unwrap().content, original);
    assert_eq!(h.server.delete_requests(), vec![json!({"fileids":[202]})]);
    assert!(h.server.node(202).is_none() && h.server.node(203).is_none());
    assert!(h.server.node(211).is_some());
    let rows = baseline_rows(&h.state);
    assert!(!rows.keys().any(|k| k.starts_with("Root/docs")));
    assert!(rows.contains_key("Root/hello.txt"));
    assert!(h.server.protocol_errors().is_empty());
}

#[cfg(all(windows, feature = "owned-wps-loopback-fixture"))]
#[test]
fn owned_loopback_missing_intent_changed_folder_is_not_deleted() {
    if !wps_repair_pipe::child("owned_loopback_missing_intent_changed_folder_is_not_deleted") { return; }
    use cloudsync::sync_protocol::EventKind;
    let h = Harness::new();
    let mut watcher = h.open_upload();
    sync_ok(&h, &mut watcher);
    fs::rename(h.root.join("Root/docs"), h.temp.path().join("park-docs")).unwrap();
    let state = h.server.state.clone();
    let mut clicked = false;
    let mut offer = Value::Null;
    wps_repair_pipe::watch(&mut watcher, &h.state, move |kind, v| {
        match kind {
            EventKind::SyncError => panic!("unexpected error {v}"),
            EventKind::ProviderNotice if v["code"] == "repair-held-v1" => offer = v["payload"].clone(),
            EventKind::SyncLifecycle if v["event"] == "sync_ok" => {
                if clicked {
                    assert_eq!(offer["items"][0]["blocked"], "outside-scope");
                    return true;
                }
                add_mock_folder(&state, 270, 202, ".cloudsync-hidden");
                wps_repair_pipe::apply(&offer, &[2]);
                clicked = true;
            }
            _ => {}
        }
        false
    });
    assert!(h.server.delete_requests().is_empty() && h.server.node(270).is_some());
    assert!(h.server.node(202).is_some() && h.server.node(203).is_some());
    assert!(!h.root.join("Root/docs").exists());
    assert!(baseline_rows(&h.state).contains_key("Root/docs/nested.txt"));
}

#[cfg(all(windows, feature = "owned-wps-loopback-fixture"))]
#[test]
fn owned_loopback_missing_intent_file_delete_is_single_use() {
    if !wps_repair_pipe::child("owned_loopback_missing_intent_file_delete_is_single_use") { return; }
    exercise_explicit_deletion(false, false);
}

#[cfg(all(windows, feature = "owned-wps-loopback-fixture"))]
#[test]
fn owned_loopback_missing_intent_deferred_delete_is_not_replayed() {
    if !wps_repair_pipe::child("owned_loopback_missing_intent_deferred_delete_is_not_replayed") { return; }
    exercise_explicit_deletion(false, true);
}

#[cfg(all(windows, feature = "owned-wps-loopback-fixture"))]
#[test]
fn owned_loopback_missing_intent_folder_lost_ack_only_settles_observed_absence() {
    if !wps_repair_pipe::child("owned_loopback_missing_intent_folder_lost_ack_only_settles_observed_absence") { return; }
    exercise_explicit_deletion(true, true);
}

#[cfg(all(windows, feature = "owned-wps-loopback-fixture"))]
fn exercise_explicit_deletion(folder: bool, failure: bool) {
    use cloudsync::sync_protocol::EventKind;
    let h = Harness::new();
    let mut watcher = h.open_upload();
    sync_ok(&h, &mut watcher);
    let path = if folder { "Root/docs" } else { "Root/hello.txt" };
    let id = if folder { 202 } else { 201 };
    fs::rename(h.root.join(path), h.temp.path().join("parked")).unwrap();
    if failure {
        let mut st = state_lock(&h.server.state);
        if folder { st.lose_folder_delete_ack = true; }
        else { st.defer_single_leaf_delete_ack = true; st.sdk_delete_503_once = true; }
    }
    // A lost reply to an applied delete settles on the automatic retry, which
    // only observes that the folder is gone. A file still listed stays held.
    let unresolved = failure && !folder;
    let mut clicked = false;
    let mut offer = Value::Null;
    wps_repair_pipe::watch(&mut watcher, &h.state, move |kind, v| {
        match kind {
            EventKind::ProviderNotice if v["code"] == "repair-held-v1" => offer = v["payload"].clone(),
            EventKind::SyncError => {
                assert!(clicked && unresolved, "{v}");
                assert_eq!(v["category"], "delete-confirm-timeout");
                return true;
            }
            EventKind::SyncLifecycle if v["event"] == "sync_ok" => {
                if clicked { assert!(!unresolved); return true; }
                assert_eq!(offer["items"][0]["path"], path);
                assert_eq!(offer["items"][0]["file"], !folder);
                wps_repair_pipe::apply(&offer, &[2]);
                clicked = true;
            }
            _ => {}
        }
        false
    });
    drop(watcher);
    assert_eq!(baseline_rows(&h.state).contains_key(path), unresolved);
    let mut reopened = h.open_upload();
    for _ in 0..2 {
        let pass = reopened.sync(false);
        assert_eq!(pass.is_err(), unresolved, "{pass:?}");
        assert_eq!(baseline_rows(&h.state).contains_key(path), unresolved);
    }
    if folder { assert!(!baseline_rows(&h.state).contains_key("Root/docs/nested.txt")); }
    assert_eq!(h.server.delete_requests(), vec![json!({"fileids":[id]})]);
    assert_eq!(h.server.node(id).is_some(), unresolved);
    assert!(!h.root.join(path).exists());
    assert!(h.server.protocol_errors().is_empty());
}

// Run the real watcher and the desktop side of its CSAE handshake in an
// isolated process. The global event sink must not escape into other tests.
#[cfg(all(windows, feature = "owned-wps-loopback-fixture"))]
#[test]
fn owned_loopback_one_click_restores_only_missing_items_without_remote_writes() {
    run_one_click_fixture("owned_loopback_one_click_restores_only_missing_items_without_remote_writes", true, false, false);
}

#[cfg(all(windows, feature = "owned-wps-loopback-fixture"))]
#[test]
fn owned_loopback_one_click_recovers_folder_and_unconfirmed_upload() {
    run_one_click_fixture("owned_loopback_one_click_recovers_folder_and_unconfirmed_upload", true, true, false);
}

#[cfg(all(windows, feature = "owned-wps-loopback-fixture"))]
#[test]
fn owned_loopback_one_click_verifies_without_original_receipt() {
    run_one_click_fixture("owned_loopback_one_click_verifies_without_original_receipt", false, true, false);
}

#[cfg(all(windows, feature = "owned-wps-loopback-fixture"))]
#[test]
fn owned_loopback_one_click_rejects_changed_bytes() {
    run_one_click_fixture("owned_loopback_one_click_rejects_changed_bytes", false, true, true);
}

#[cfg(all(windows, feature = "owned-wps-loopback-fixture"))]
fn run_one_click_fixture(test: &str, folder: bool, upload: bool, changed: bool) {
    if !wps_repair_pipe::child(test) { return; }
    use cloudsync::sync_protocol::EventKind;
    let h = Harness::new();
    add_mock_folder(&h.server.state, 270, 202, "more");
    let nested = h.server.fixture_add_file(270, "二.txt", b"more bytes");
    let hidden = h.server.fixture_add_file(202, ".cloudsync-hidden", b"unselected");
    let mut watcher = h.open_upload();
    sync_ok(&h, &mut watcher);
    let path = "Root/receipt-interrupted.txt";
    let data = b"preserve original while verifying a lost reply";
    let db = rusqlite::Connection::open(h.state.join("wps-sync.db")).unwrap();
    let pending = if upload {
        {
            let mut st = state_lock(&h.server.state);
            st.empty_checksum_target = Some("receipt-interrupted.txt".into());
            st.omit_commit_identity_once = Some("receipt-interrupted.txt".into());
        }
        h.write_local(path, data);
        watcher.sync(false).expect_err("response without commit identity must hold");
        let id = h.server.commits().last().unwrap().id;
        let revision: String = db.query_row(
            "SELECT id FROM wps_upload_revision WHERE path=?1 AND confirmed_id IS NULL AND confirmed_ver IS NULL",
            [path], |r| r.get(0)).unwrap();
        let mut current = data.to_vec();
        if changed {
            current[0] ^= 1;
            state_lock(&h.server.state).nodes.get_mut(&id).unwrap().content = current.clone();
        }
        drop(watcher);
        watcher = h.open_upload();
        Some((revision, id, current))
    } else { None };
    let parked = h.temp.path().join("preserved-docs");
    if folder { fs::rename(h.root.join("Root/docs"), &parked).unwrap(); }
    let downloads = h.server.blob_downloads().len();
    let start = h.server.requests().len();
    let mut retained = None;
    let mut offered = None;
    let mut observed = false;
    let mut clicked = false;
    wps_repair_pipe::watch(&mut watcher, &h.state, move |kind, value| {
        match kind {
            EventKind::Activity if value["action"] == "wps-retained-remote-dir" => {
                assert_eq!(value["path"], "Root/docs");
                observed = true;
            }
            EventKind::SyncSummary => retained = value["retained_remote_directories"].as_u64(),
            EventKind::ProviderNotice if value["code"] == "repair-held-v1" => {
                assert_eq!(value["provider"], "wps");
                assert_eq!(value["payload"]["count"], u32::from(folder));
                assert_eq!(value["payload"]["uploads"], u32::from(upload));
                if folder {
                    let item = &value["payload"]["items"][0];
                    assert_eq!(item["path"], "Root/docs");
                    assert_eq!(item["blocked"], "outside-scope");
                    assert_eq!(item["children"], 3);
                }
                offered = Some(value["payload"]["signal"].as_str().unwrap().to_owned());
            }
            EventKind::SyncError | EventKind::SyncLifecycle
                if kind == EventKind::SyncError || value["event"] == "sync_ok" => {
                let failed = kind == EventKind::SyncError;
                if failed { assert_eq!(value["category"], "upload-commit-pending", "{value}"); }
                if clicked {
                    assert_eq!(failed, changed, "wrong repair outcome: {value}");
                    if !failed { assert_eq!(retained, Some(0)); }
                    return true;
                }
                assert_eq!(failed, upload, "unconfirmed upload must not auto-settle");
                assert_eq!(observed, folder);
                if !failed { assert_eq!(retained, Some(1)); }
                wps_repair_pipe::signal("Restore", &offered.take().unwrap());
                clicked = true;
            }
            _ => {}
        }
        false
    });
    if folder {
        assert_eq!(h.read_local("Root/docs/nested.txt"), fs::read(parked.join("nested.txt")).unwrap());
    }
    assert_eq!(h.read_local("Root/docs/more/二.txt"), h.server.node(nested).unwrap().content);
    assert_eq!(h.server.node(hidden).unwrap().content, b"unselected");
    assert!(!h.root.join("Root/docs/.cloudsync-hidden").exists());
    assert!(!h.server.requests()[start..].iter().any(|req| req.method != "GET"));
    assert!(h.server.delete_requests().is_empty() && h.server.protocol_errors().is_empty());
    assert_eq!(db.query_row("SELECT COUNT(*) FROM wps_meta WHERE key='restore_missing_directories_v1'",
        [], |r| r.get::<_, i64>(0)).unwrap(), 0);
    if let Some((revision, id, current)) = pending {
        assert_eq!(h.server.blob_downloads()[downloads..].iter().filter(|&&v| v==id).count(), 1);
        assert_eq!(h.read_local(path), data);
        assert_eq!(h.server.node(id).unwrap().content, current);
        assert_upload_recorded(&h.state, &revision, data);
        assert_eq!(db.query_row("SELECT count(*) FROM wps_upload_revision WHERE id=?1 AND confirmed_id IS NULL",
            [&revision], |r| r.get::<_, i64>(0)).unwrap(), i64::from(changed));
        assert_eq!(db.query_row("SELECT count(*) FROM wps_meta WHERE key=?1",
            [format!("upload_attempt_v1_{revision}")], |r| r.get::<_, i64>(0)).unwrap(), i64::from(changed));
        let observed = format!("observed_upload_v1_{revision}");
        if changed {
            assert!(!baseline_rows(&h.state).contains_key(path));
            assert_eq!(db.query_row("SELECT count(*) FROM wps_meta WHERE key=?1",
                [observed], |r| r.get::<_, i64>(0)).unwrap(), 0);
        } else {
            let base = baseline_rows(&h.state);
            assert_eq!(base[path]["remote_id"], id);
            assert!(base[path]["upload_revision"].is_null());
            let raw: String = db.query_row("SELECT value FROM wps_meta WHERE key=?1", [observed], |r| r.get(0)).unwrap();
            let evidence: Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(evidence["provenance"], "observed_content_verified");
            assert!(evidence["confirmed_id"].is_null() && evidence["confirmed_ver"].is_null());
            assert_eq!(evidence["original"]["revision"]["id"], revision);
            assert!(evidence["original"]["attempt"].is_string());
        }
    }
}

#[cfg(all(windows, feature = "owned-wps-loopback-fixture"))]
#[test]
fn owned_loopback_mid_restore_restart_preserves_existing_local_and_missing_remote_children() {
    let h = Harness::new();
    let mut initial = h.open_upload();
    let second = h.server.fixture_add_file(202, "sibling.txt", b"keep this sibling");
    sync_ok(&h, &mut initial);
    drop(initial);
    let before = h.server.requests().len();
    let retained = h.root.join("Root/docs/nested.txt");
    let parked = h.temp.path().join("nested-preserved");
    fs::rename(&retained, &parked).unwrap();
    let sibling_path = h.root.join("Root/docs/sibling.txt");
    let sibling_key = cloudsync::cloud::file_id(&sibling_path).unwrap();
    assert!(!sibling_key.is_empty());
    let db = rusqlite::Connection::open(h.state.join("wps-sync.db")).unwrap();
    // Simulate agent termination after restoring the parent and one child.
    let intent = json!({"Root/docs":{"group":GROUP_ID,"id":202,"parent":ROOT_ID,"name":"docs"}});
    db.execute("INSERT INTO wps_meta(key,value) VALUES('restore_missing_directories_v1',?1)",
        [intent.to_string()]).unwrap();
    let mut next = h.open_upload();
    sync_ok(&h, &mut next);
    assert_eq!(fs::read(&retained).unwrap(), fs::read(&parked).unwrap());
    assert_eq!(cloudsync::cloud::file_id(&sibling_path).unwrap(), sibling_key);
    assert_eq!(h.server.node(second).unwrap().content, b"keep this sibling");
    assert!(h.server.node(203).is_some());
    assert!(!h.server.requests()[before..].iter().any(|r| r.method != "GET"));
    assert_eq!(db.query_row("SELECT COUNT(*) FROM wps_meta WHERE key='restore_missing_directories_v1'",
        [], |r| r.get::<_, i64>(0)).unwrap(), 0);
    assert!(h.server.protocol_errors().is_empty());
}

// Keep the strict one-shot test above. A desktop watcher must instead
// complete the rest of the pass, publish the held folder, seed its cursor,
// and release the warning after the original local directory returns.
#[cfg(all(windows, feature = "owned-wps-loopback-fixture"))]
#[test]
fn owned_loopback_watch_retains_directory_and_settles_unrelated_files() {
    let h = Harness::new();
    let mut sync = h.open_upload();
    sync_ok(&h, &mut sync);
    let before = baseline_rows(&h.state);
    let source = h.root.join("Root/docs");
    let parked = h.temp.path().join("own-docs-preserved");
    fs::rename(&source, &parked).unwrap();
    h.write_local("Root/peer.exe", b"independent bytes");
    let start = h.server.requests().len();
    let state = h.server.state.clone();
    let stop = h.state.join("stop.request");
    let supervisor = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(35);
        let seeded = loop {
            if state_lock(&state).requests[start..].iter()
                .any(|r| r.path == "/api/v3/events/status_info") {
                break true;
            }
            if Instant::now() >= deadline {
                break false;
            }
            thread::sleep(Duration::from_millis(25));
        };
        fs::write(stop, b"stop").unwrap();
        seeded
    });
    let result = sync.run(Duration::from_secs(1));
    let seeded = supervisor.join().unwrap();
    result.expect("watcher stopped normally");
    assert!(seeded, "retention must not put the watcher into error backoff");
    assert!(!source.exists());
    let held = baseline_rows(&h.state);
    assert_eq!(held["Root/docs"], before["Root/docs"]);
    assert_eq!(held["Root/docs/nested.txt"], before["Root/docs/nested.txt"]);
    assert!(held.contains_key("Root/peer.exe"));
    assert_eq!(h.server.child(ROOT_ID, "peer.exe").unwrap().content, b"independent bytes");
    assert_eq!(h.server.node(203).unwrap().content, fs::read(parked.join("nested.txt")).unwrap());
    assert!(h.server.delete_requests().is_empty());
    drop(sync);
    fs::rename(&parked, &source).unwrap();
    let mut restarted = h.open_upload();
    sync_ok(&h, &mut restarted);
    assert_eq!(h.server.commits().len(), 1);
    assert!(h.server.delete_requests().is_empty());
    assert!(h.server.protocol_errors().is_empty());
}

#[cfg(all(windows, feature = "owned-wps-loopback-fixture"))]
#[test]
fn owned_loopback_directory_retention_never_masks_pending_upload_or_replays_it() {
    let h = Harness::new();
    let mut sync = h.open_upload();
    sync_ok(&h, &mut sync);
    let path = "Root/pending.jpg";
    state_lock(&h.server.state).committed_metadata_patch =
        Some(("pending.jpg".into(), json!({"fver":99})));
    h.write_local(path, b"original image");
    let error = sync.sync(false).expect_err("hold the mismatched receipt");
    assert!(format!("{error:#}").contains("reconciliation-required"), "{error:#}");
    drop(sync);
    let source = h.root.join("Root/docs");
    let parked = h.temp.path().join("own-docs-preserved");
    fs::rename(&source, &parked).unwrap();
    h.write_local("Root/peer.exe", b"independent");
    let mut restarted = h.open_upload();
    let error = restarted.sync(false).expect_err("upload still unconfirmed");
    let detail = format!("{error:#}");
    assert!(detail.contains("reconciliation-required"), "{detail}");
    assert!(!detail.contains("recursive remote directory deletion"));
    let rows = baseline_rows(&h.state);
    assert!(!rows.contains_key(path));
    assert!(rows.contains_key("Root/peer.exe") && rows.contains_key("Root/docs/nested.txt"));
    state_lock(&h.server.state).committed_metadata_patch = None;
    let start = h.server.requests().len();
    let held = restarted.sync(false).expect_err("one-shot still reports the protected directory");
    assert!(format!("{held:#}").contains("recursive remote directory deletion"));
    assert!(baseline_rows(&h.state).contains_key(path));
    fs::rename(parked, source).unwrap();
    sync_ok(&h, &mut restarted);
    assert_eq!(h.server.commits().len(), 2);
    assert!(!h.server.requests()[start..].iter().any(|r| r.method == "PUT" || r.method == "POST"));
    assert_eq!(h.read_local(path), b"original image");
    assert!(h.server.delete_requests().is_empty());
    assert!(h.server.protocol_errors().is_empty());
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_remote_folder_delete_removes_synced_leaf_and_retains_unsynced_entry(){
    let h=Harness::new();
    let mut sync=open_fixed_owned_deletion_fixture(&h);
    sync_ok(&h,&mut sync);
    let docs=h.server.child(200,"docs").expect("own docs fixture");
    let before=fs::read(h.root.join("Root/docs/nested.txt")).unwrap();
    h.write_local("Root/docs/.cloudsync-owned-sentinel",b"own hidden retained bytes");
    let deletes=h.server.delete_requests().len();
    h.server.fixture_delete(docs.id); // in-memory mock only
    // An unchanged synced file follows its remote deletion where it can be
    // deleted through a held handle. The folder and its unsynced entry stay.
    let err=sync.sync(false).expect_err("recursive local deletion must HOLD");
    let hold=if cfg!(windows){"WPS recursive local directory deletion requires held physical identities; folder retained"}
        else{"WPS local deletion requires supported held-file disposition; file retained"};
    assert!(format!("{err:#}").contains(hold),"{err:#}");
    assert!(h.server.protocol_errors().is_empty());
    assert_eq!(h.server.delete_requests().len(),deletes);
    assert!(h.root.join("Root/docs").is_dir());
    let nested=h.root.join("Root/docs/nested.txt");
    if cfg!(windows){assert!(!nested.exists());}else{assert_eq!(fs::read(&nested).unwrap(),before);}
    assert_eq!(fs::read(h.root.join("Root/docs/.cloudsync-owned-sentinel")).unwrap(),b"own hidden retained bytes");
    assert_eq!(fs::read(h.root.join("Root/hello.txt")).unwrap(),b"hello from remote\n");
    let rows=baseline_rows(&h.state);
    assert!(rows.contains_key("Root/docs"));
    assert_eq!(rows.contains_key("Root/docs/nested.txt"),!cfg!(windows));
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
    let hidden=h.server.fixture_add_file(docs.id,".cloudsync-reserved",b"not part of the sync plan");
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
    assert_eq!(polling.len(),8,"one own terminal page for each bounded confirmation poll");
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
    let durable=||{
        let db=rusqlite::Connection::open_with_flags(h.state.join("state.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        db.query_row("SELECT phase,source,outcome,projection FROM transfer_intent WHERE op=?1",[&old.0],
            |r|Ok((r.get::<_,i64>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,Vec<u8>>(2)?,r.get::<_,Option<String>>(3)?))).unwrap()
    };
    let (phase,source_raw,outcome_raw,projection)=durable();
    let source:Value=serde_json::from_slice(&source_raw).unwrap();
    let outcome:Value=serde_json::from_slice(&outcome_raw).unwrap();
    assert_eq!(phase,2,"actual durable positive response, not unknown");
    assert!(projection.is_none());
    assert_eq!(source["revision"]["id"],old.0);assert_eq!(source["revision"]["hash"],hash);
    assert_eq!(source["revision"]["size"],data.len() as u64);
    assert_eq!(source["schema"],2);
    assert!(source.get("sha1").is_none(),"new logical source must not retain a legacy SHA1");
    assert!(source["prior_baseline_b3"].is_null());
    let admitted=cloudsync_transfer_io::source::StableSource::open(&h.root.join(path)).unwrap();
    assert_eq!(source["native_generation"].as_str(),Some(admitted.generation_fingerprint().unwrap().as_str()));
    assert_eq!(source["file_key"].as_str(),Some(admitted.legacy_file_key()));
    drop(admitted);
    assert_eq!(outcome["kind"],"positive-response");
    assert_eq!(outcome["file_id"],actual.id);assert_eq!(outcome["version"],actual.fver);
    assert_eq!(outcome["size"],data.len() as u64);
    assert_eq!(outcome["stored_sha1"],digest);assert_eq!(outcome["codec"],"plain");
    assert_eq!(h.server.commit_bodies()[prior_bodies]["sha1"],digest);
    assert_eq!((old.1,old.2,old.3.as_str(),old.4,old.5),(GROUP_ID,ROOT_ID,name,0,0));
    assert_eq!((old.8,old.9),(None,None));
    assert_eq!(old.6,hash);assert_eq!(old.7,data.len() as u64);
    assert!(old.0.len()==32&&old.0.bytes().all(|v|v.is_ascii_hexdigit()));
    assert_upload_recorded(&h.state,&old.0,&data);
    drop(sync);
    // Restart while the independent readback still fails: no projection,
    // no retry upload, and no inferred remote adoption.
    let mut still_pending=open_fixed_owned_deletion_fixture(&h);
    assert!(still_pending.sync(false).is_err());
    drop(still_pending);
    assert_eq!(pending(),old);
    let (phase,source_after,outcome_after,projection_after)=durable();
    assert_eq!(phase,2);assert_eq!(source_after,source_raw);assert_eq!(outcome_after,outcome_raw);assert!(projection_after.is_none());
    assert!(!baseline_rows(&h.state).contains_key(path));
    assert_eq!(h.server.commits().len(),prior_commits+1);
    assert_eq!(h.server.commit_bodies().len(),prior_bodies+1);
    assert_eq!(h.server.blob_downloads().len(),prior_blobs);
    // Only now the original positive commit is independently readable again.
    state_lock(&h.server.state).receipt_interrupted_fault=false;
    let observer=WpsClient::from_owned_loopback_fixture(&h.server.fixture_listener).unwrap();
    let m=observer.observe_commit_metadata_exact(GROUP_ID,actual.id).unwrap();
    assert_eq!((m.file_id,m.version,m.group_id,m.parent_id),(actual.id,actual.fver,GROUP_ID,Some(ROOT_ID)));
    assert_eq!(m.name.as_deref(),Some(name));assert_eq!(m.size,Some(data.len() as u64));
    assert_eq!(m.sha1.as_deref(),Some(""));assert_eq!(m.kind.as_deref(),Some("file"));assert_eq!(m.deleted,Some(false));
    let readback=tempfile::tempdir_in(h.temp.path()).unwrap();
    let downloaded=observer.download_ordinary_b3_with_listing_progress(GROUP_ID,actual.id,readback.path(),data.len() as u64,None).unwrap();
    assert_eq!(downloaded.size,data.len() as u64);assert_eq!(downloaded.hash,hash);
    assert_eq!(downloaded.stored_size,data.len() as u64);assert_eq!(downloaded.stored_sha1,digest);
    assert_eq!(fs::read(downloaded.file.path()).unwrap(),data);
    assert_eq!(&h.server.blob_downloads()[prior_blobs..],&[actual.id]);
    assert_eq!(observer.observe_commit_metadata_exact(GROUP_ID,actual.id).unwrap(),m);
    drop(downloaded);drop(observer);
    let verified_before=h.server.blob_downloads().len();
    let mut restarted=open_fixed_owned_deletion_fixture(&h);
    sync_ok(&h,&mut restarted);
    let verified_blobs=h.server.blob_downloads();
    assert!(verified_blobs.len()>verified_before,"restart must independently read actual committed bytes");
    assert!(verified_blobs[verified_before..].iter().all(|id|*id==actual.id));
    assert_eq!(h.server.commits().len(),prior_commits+1);
    assert_eq!(h.server.commit_bodies().len(),prior_bodies+1);
    assert_eq!(h.server.delete_requests().len(),prior_deletes);
    let after=pending();assert_eq!((&after.0,after.1,after.2,&after.3,after.4,after.5,&after.6,after.7),
        (&old.0,old.1,old.2,&old.3,old.4,old.5,&old.6,old.7));
    assert_eq!((after.8,after.9),(Some(actual.id),Some(actual.fver)));
    assert_eq!(baseline_rows(&h.state)[path]["upload_revision"]["id"],old.0);
    let (phase,final_source,final_outcome,projection)=durable();assert_eq!(phase,5);
    assert_eq!(final_source,source_raw);assert_eq!(final_outcome,outcome_raw);
    assert!(projection.is_some_and(|s|s.len()==64));
    assert_eq!(h.read_local(path),data);assert_upload_recorded(&h.state,&old.0,&data);
    let final_node=h.server.node(actual.id).unwrap();
    assert_eq!((final_node.id,final_node.fver,final_node.content),(node.id,node.fver,node.content));
    assert!(h.server.protocol_errors().is_empty());
}
// docs/WPS-LIVE-UPLOAD-NO-COPY-P0-ZH.md, line 12: a pending upload settles only with
// the saved server answer, the unchanged version in the cloud and its exact content.
// Everything else stays pending, and nothing is sent again.
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn an_uncertain_upload_settles_only_when_its_exact_content_is_read_back(){
    const DATA:&[u8]=b"synthetic pending receipt bytes";
    const OTHER:&[u8]=b"synthetic PENDING receipt bytes";
    let path="Root/receipt-interrupted.txt";let name="receipt-interrupted.txt";
    // Reads on Windows for the two passes together; None means one or more.
    for (case,settles,reads) in [
        ("the exact upload",true,Some(1)),
        ("the exact upload without a checksum",true,Some(1)),
        ("other bytes under the same version",false,Some(0)),
        ("other bytes under the same version without a checksum",false,None),
        ("a newer version of another client",false,Some(0)),
        ("the upload, edited here meanwhile",true,Some(1)),
        ("nothing",false,Some(0)),
    ]{
        let h=Harness::new();let mut sync=h.open_upload();sync_ok(&h,&mut sync);
        {let mut st=state_lock(&h.server.state);st.empty_checksum_target=Some(name.into());st.receipt_interrupted_fault=true;}
        h.write_local(path,DATA);
        sync.sync(false).expect_err("the result must be uncertain");drop(sync);
        let commit=h.server.commits().pop().unwrap();
        // A raw checksumless positive result has the original stored protocol
        // digest as authority. Read the actual state.db receipt, not just the
        // derived baseline that could otherwise make a skipped GET look valid.
        let durable=||{
            let index=rusqlite::Connection::open_with_flags(h.state.join("wps-sync.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
            let op:String=index.query_row("SELECT id FROM wps_upload_revision WHERE path=?1",[path],|r|r.get(0)).unwrap();
            let state=rusqlite::Connection::open_with_flags(h.state.join("state.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
            state.query_row("SELECT phase,source,outcome,verified,projection FROM transfer_intent WHERE op=?1",[&op],|r|
                Ok((r.get::<_,i64>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,Vec<u8>>(2)?,r.get::<_,Option<Vec<u8>>>(3)?,r.get::<_,Option<String>>(4)?))).unwrap()
        };
        let prior=if cfg!(windows)&&case=="the exact upload without a checksum"{
            let row=durable();
            assert_eq!(row.0,2,"original positive response, not inferred from bytes");
            assert!(row.3.is_none()&&row.4.is_none());
            let outcome:Value=serde_json::from_slice(&row.2).unwrap();
            assert_eq!(outcome["kind"],"positive-response");
            assert_eq!(outcome["file_id"],commit.id);
            assert_eq!(outcome["version"],commit.fver);
            assert_eq!(outcome["size"],DATA.len());
            assert_eq!(outcome["stored_sha1"],sha1_hex(DATA));
            assert_eq!(outcome["codec"],"plain");
            Some(row)
        }else{None};
        {
            let mut st=state_lock(&h.server.state);
            st.receipt_interrupted_fault=false;
            if !case.ends_with("without a checksum"){st.empty_checksum_target=None;}
            if case.starts_with("other bytes"){st.nodes.get_mut(&commit.id).unwrap().content=OTHER.to_vec();}
            if case.starts_with("a newer"){let n=st.nodes.get_mut(&commit.id).unwrap();n.content=b"newer".to_vec();n.fver+=1;}
            if case=="nothing"{st.nodes.remove(&commit.id);}
        }
        let edited=case.ends_with("edited here meanwhile");
        let local:&[u8]=if edited{b"edited after the upload"}else{DATA};
        if edited{h.write_local(path,local);}
        let cloud=h.server.node(commit.id).map(|n|(n.fver,n.content));
        let (commits,bodies,deletes,blobs)=(h.server.commits().len(),h.server.commit_bodies().len(),h.server.delete_requests().len(),h.server.blob_downloads().len());
        // Only Windows holds the local file while it compares.
        let settles=settles&&cfg!(windows);
        let mut reopened=h.open_upload();
        for pass in 0..2{
            let result=reopened.sync(false);
            assert_eq!(result.is_ok(),settles,"{case}, pass {pass}: {result:?}");
            if let Err(error)=result{assert!(format!("{error:#}").contains("reconciliation-required"),"{case}: {error:#}");}
        }
        let db=rusqlite::Connection::open(h.state.join("wps-sync.db")).unwrap();
        let confirmed:Vec<(Option<i64>,Option<i64>)>=db.prepare("SELECT confirmed_id,confirmed_ver FROM wps_upload_revision WHERE path=?1 ORDER BY confirmed_ver").unwrap()
            .query_map([path],|r|Ok((r.get(0)?,r.get(1)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        // An edit made here is a new version and goes out once, after the original settled.
        let sent=usize::from(settles&&edited);
        let expected:Vec<_>=if settles{(0..=sent as i64).map(|n|(Some(commit.id),Some(commit.fver+n))).collect()}else{vec![(None,None)]};
        assert_eq!(confirmed,expected,"{case}");
        assert_eq!((h.server.commits().len()-commits,h.server.commit_bodies().len()-bodies),(sent,sent),"{case}: never sent twice");
        assert_eq!(h.server.delete_requests().len(),deletes,"{case}");
        let read=h.server.blob_downloads().len()-blobs;
        if cfg!(windows){assert!(reads.map_or(read>0,|n|read==n),"{case}: {read} reads");}
        assert_eq!(h.read_local(path),local,"{case}");
        assert_eq!(baseline_rows(&h.state).contains_key(path),settles,"{case}");
        let now=h.server.node(commit.id).map(|n|(n.fver,n.content));
        assert_eq!(now,if sent==1{Some((commit.fver+1,local.to_vec()))}else{cloud},"{case}");
        assert!(local_files(&h.root).keys().all(|p|p==path||!p.contains("receipt")),"{case}: no duplicate");
        assert!(h.server.protocol_errors().is_empty(),"{case}: {:?}",h.server.protocol_errors());
        if let Some(prior)=prior{
            assert_eq!(&h.server.blob_downloads()[blobs..],&[commit.id],"single complete exact-object readback");
            let row=durable();
            assert_eq!(row.0,5,"durable Projected receipt");
            assert_eq!(row.1,prior.1,"original source must not change");
            assert_eq!(row.2,prior.2,"original positive response must not change");
            assert!(row.4.is_some());
            let verification:Value=serde_json::from_slice(row.3.as_ref().unwrap()).unwrap();
            assert_eq!(verification["kind"],"historical-exact-original-confirmed");
            assert_eq!(verification["file_id"],commit.id);
            assert_eq!(verification["version"],commit.fver);
            assert_eq!(verification["group"],GROUP_ID);
            assert_eq!(verification["parent"],ROOT_ID);
            assert_eq!(verification["name"],name);
            assert_eq!(verification["size"],DATA.len());
            assert_eq!(verification["stored_sha1"],sha1_hex(DATA));
            let b3=blake3::hash(DATA).to_hex().to_string();
            assert_eq!(verification["logical_b3"],b3);
            assert_eq!(verification["stored_b3"],b3);
            drop(db);
            drop(reopened);
            let mut restart=h.open_upload();
            sync_ok(&h,&mut restart);
            assert_eq!(durable(),row,"reopen preserves exact source/receipt/projection bytes");
            assert_eq!(&h.server.blob_downloads()[blobs..],&[commit.id],"verified receipt must not read the body again");
            assert_eq!((h.server.commits().len(),h.server.commit_bodies().len(),h.server.delete_requests().len()),(commits,bodies,deletes));
            assert_eq!(h.read_local(path),DATA);
            assert!(h.server.protocol_errors().is_empty());
        }
    }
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
    assert_upload_recorded(&h.state,&old.0,data);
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
    assert_eq!(pending(),old);assert_eq!(h.read_local(path),data);assert_upload_recorded(&h.state,&old.0,data);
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
    assert_upload_recorded(&h.state,&old.0,data);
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
    assert_eq!(pending(),old);assert_eq!(h.read_local(path),data);assert_upload_recorded(&h.state,&old.0,data);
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
    let mut sync=WpsSync::open_owned_sync_fixture(&h.temp,&h.family,&h.server.fixture_listener,OwnedSyncFixture::RemoteDeleteSettlementFailure)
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
    let mut sync=WpsSync::open_owned_sync_fixture(&h.temp,&h.family,&h.server.fixture_listener,OwnedSyncFixture::RemoteDeleteArmFailure)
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
    let mut sync=WpsSync::open_owned_sync_fixture(&h.temp,&h.family,&h.server.fixture_listener,OwnedSyncFixture::RemoteLocalSettlementFailure).unwrap();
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
    let mut restarted=WpsSync::open_owned_loopback_fixture(&h.temp,&h.family,&h.server.fixture_listener).unwrap();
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
    let mut sync=WpsSync::open_owned_sync_fixture(&h.temp,&h.family,&h.server.fixture_listener,OwnedSyncFixture::NamespaceSettlementFailure).unwrap();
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
    assert!(WpsSync::open_owned_loopback_fixture(&h.temp,&h.family,&h.server.fixture_listener).is_err(),"restart must hold unresolved namespace journal");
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
    let mut sync=WpsSync::open_owned_sync_fixture(&h.temp,&h.family,&h.server.fixture_listener,OwnedSyncFixture::NamespaceArmFailure).unwrap();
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
    assert!(WpsSync::open_owned_loopback_fixture(&h.temp,&h.family,&h.server.fixture_listener).is_err());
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
        let open=||WpsSync::open_owned_sync_fixture(&h.temp,&h.family,&h.server.fixture_listener,OwnedSyncFixture::OrdinaryNoRapid).unwrap();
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
        assert_upload_recorded(&h.state,&row.0,RAPID_FIXTURE_BYTES);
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
    let mut sync=WpsSync::open_owned_sync_fixture(&h.temp,&h.family,&h.server.fixture_listener,OwnedSyncFixture::OrdinaryNoRapid).unwrap();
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
    let mut sync=WpsSync::open_owned_sync_fixture(&h.temp,&h.family,&h.server.fixture_listener,OwnedSyncFixture::OrdinaryNoRapid).unwrap();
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
    //     Remote version change MUST prevent remote deletion and restore newer remote
    //     bytes. The uploaded version was deleted here: there is nothing to keep.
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
    assert!(retained.is_empty(), "no copy of a version that is not on this computer");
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
        // Every pass records the time of its scan and the files too new for it.
        ["SELECT path,data FROM wps_base ORDER BY path",
         "SELECT key,value FROM wps_meta WHERE key NOT IN ('last_scan','scan_unproven') ORDER BY key",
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

#[cfg(feature="owned-wps-loopback-fixture")]
fn owned_block_sync(h: &Harness) -> WpsSync {
    state_lock(&h.server.state).current_kso = Some("fixture-fixed".into());
    WpsSync::open_owned_loopback_fixture(&h.temp, &h.family, &h.server.fixture_listener)
        .expect("open owned multipart WPS loopback fixture")
}

#[cfg(feature="owned-wps-loopback-fixture")]
fn synthetic_block_bytes(size: usize, salt: u8) -> Vec<u8> {
    (0..size).map(|i| ((i.wrapping_mul(37) + i / 97 + salt as usize) % 251) as u8).collect()
}

// Read-only receipt inspection in synthetic owned-loopback state. Never
// truncate an actual commit-armed receipt to manufacture replay permission.
#[cfg(feature="owned-wps-loopback-fixture")]
fn owned_fixture_block_receipt(state:&Path,name:&str)->(String,Vec<u8>,wps365_sdk::client::BlockPublication){
    let db=rusqlite::Connection::open_with_flags(state.join("state.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let (id,disposition,group,parent,size,sha,b3,next_seq,event_bytes):(String,String,i64,i64,u64,String,String,i64,i64)=db.query_row(
        "SELECT a.id,a.disposition,t.group_id,t.parent_id,a.wire_size,a.wire_sha1,a.wire_b3,a.next_seq,a.event_bytes FROM wps_block_attempt a JOIN wps_block_target t ON t.id=a.target_id WHERE a.name=?1",
        [name],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?))).unwrap();
    let mut q=db.prepare("SELECT seq,phase,record FROM wps_block_event WHERE attempt_id=?1 ORDER BY seq").unwrap();
    let rows=q.query_map([&id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,Vec<u8>>(2)?))).unwrap();
    let mut raw=Vec::new();let mut seq=0;
    for row in rows{
        let (n,phase,line)=row.unwrap();
        let v:Value=serde_json::from_slice(&line).unwrap();
        assert_eq!(n,seq);assert_eq!(v["phase"],phase);assert_eq!(v["sequence"],seq);
        raw.extend_from_slice(&line);seq+=1;
    }
    assert_eq!(seq,next_seq);assert_eq!(raw.len() as i64,event_bytes);
    let parsed=wps365_sdk::client::inspect_block_journal(&raw,group,parent,name,size,&sha,&b3).unwrap();
    (disposition,raw,parsed)
}
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_large_block_upload_splits_merges_and_commits_siblings() {
    let h = Harness::empty();
    let large = synthetic_block_bytes(21_309 * 1024, 17);
    let medium = synthetic_block_bytes(11_518 * 1024, 41);
    let small = synthetic_block_bytes(5_888 * 1024, 83);
    h.write_local("Root/a-large.exe", &large);
    h.write_local("Root/b-medium.jpg", &medium);
    h.write_local("Root/c-small.exe", &small);

    let mut sync = owned_block_sync(&h);
    sync_ok(&h, &mut sync);

    let state = state_lock(&h.server.state);
    assert_eq!(state.block_create_bodies.len(), 1, "only the >20 MiB new file uses block create");
    assert_eq!(state.block_create_bodies[0]["name"], "a-large.exe");
    assert_eq!(state.block_create_bodies[0]["size"], json!(large.len().to_string()));
    assert_eq!(state.block_part_ticket_bodies.len(), 2, "large sample must require at least two parts");
    assert_eq!(state.block_part_uploads.len(), 2, "every issued part ticket reaches the local storage fixture");
    assert_eq!(state.block_merge_bodies.len(), 1);
    assert_eq!(state.block_merge_uploads.len(), 1);
    assert_eq!(state.create_update_bodies.len(), 2, "both below-threshold siblings retain the direct upload path");
    assert_eq!(state.commits.len(), 3, "large block object and both siblings commit exactly once");
    drop(state);

    assert_eq!(h.server.child(ROOT_ID, "a-large.exe").unwrap().content, large);
    assert_eq!(h.server.child(ROOT_ID, "b-medium.jpg").unwrap().content, medium);
    assert_eq!(h.server.child(ROOT_ID, "c-small.exe").unwrap().content, small);
    assert!(h.server.protocol_errors().is_empty(), "block storage must accept only the exact issued ticket body/headers");
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_block_part_ticket_failure_allows_retry_and_small_sibling() {
    let h = Harness::empty();
    let large = synthetic_block_bytes(21_309 * 1024, 29);
    let small = synthetic_block_bytes(5_888 * 1024, 113);
    h.write_local("Root/a-large.exe", &large);
    h.write_local("Root/z-small.exe", &small);
    {
        let mut st = state_lock(&h.server.state);
        st.block_fail_part_ticket_once = Some(("a-large.exe".into(), 2));
    }
    let mut sync = owned_block_sync(&h);
    assert!(sync.sync(false).is_err(), "one part-ticket failure must be visible to the caller");
    assert!(h.server.child(ROOT_ID, "a-large.exe").is_none(), "pre-commit failure cannot create a remote object");
    assert_eq!(h.server.child(ROOT_ID, "z-small.exe").unwrap().content, small, "a later small sibling can independently commit after the large upload holds");
    assert_eq!(h.server.commits().iter().filter(|c| c.name == "a-large.exe").count(), 0);
    assert_eq!(h.server.commits().iter().filter(|c| c.name == "z-small.exe").count(), 1);
    assert_eq!(state_lock(&h.server.state).block_part_uploads.len(), 1, "only part one was sent before part two's ticket failed");

    drop(sync);
    let mut restarted = owned_block_sync(&h);
    let deferred=restarted.sync(false).expect_err("the first safe failure uses a short allocation cooldown across restart");
    assert!(wps365_sdk::client::is_allocation_retry_deferred(&deferred),"{deferred:#}");
    let earliest=deferred.downcast_ref::<cloudsync_workspace_state::allocation_retry::RetryDeferred>()
        .expect("typed allocation cooldown").earliest_unix;
    assert_eq!(state_lock(&h.server.state).block_create_bodies.len(),1,"cooldown cannot allocate a second remote session");
    assert_eq!(h.server.child(ROOT_ID,"z-small.exe").unwrap().content,small);
    let now:i64=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs().try_into().unwrap();
    let wait=earliest.saturating_sub(now).max(0) as u64;
    assert!(wait<=10,"a single transient failure must not impose a long or permanent hold");
    thread::sleep(Duration::from_secs(wait+1));
    sync_ok(&h, &mut restarted);
    assert_eq!(h.server.child(ROOT_ID, "a-large.exe").unwrap().content, large, "a safe pre-commit failure can retry from a new multipart session after the short deadline");
    assert_eq!(h.server.child(ROOT_ID, "z-small.exe").unwrap().content, small);
    let st = state_lock(&h.server.state);
    assert_eq!(st.block_create_bodies.len(), 2, "retry starts a fresh block session rather than reusing the incomplete session");
    assert_eq!(st.block_merge_uploads.len(), 1, "only the complete retry is merged");
    assert_eq!(st.commits.iter().filter(|c| c.name == "a-large.exe").count(), 1);
    assert_eq!(st.commits.iter().filter(|c| c.name == "z-small.exe").count(), 1, "the sibling is not uploaded again");
    assert!(st.pending.is_empty(), "successful retry leaves no outstanding commit ticket");
    assert!(st.protocol_errors.is_empty());
}

#[cfg(feature="owned-wps-loopback-fixture")]
fn assert_unknown_metadata_only(state:&Path,logical:&[u8]) {
    let db=rusqlite::Connection::open_with_flags(state.join("wps-sync.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let (id,hash):(String,String)=db.query_row(
        "SELECT id,hash FROM wps_upload_revision WHERE confirmed_id IS NULL AND confirmed_ver IS NULL",
        [],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
    assert_eq!(blake3::hash(logical).to_hex().as_str(),hash);
    assert!(!state.join("wps-upload-history-v1").join(format!("{id}.revision")).exists(),
        "unknown commit preserves metadata, not a new user payload copy");
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_block_commit_response_loss_verifies_without_replay() {
    let h = Harness::empty();
    let large = synthetic_block_bytes(21_309 * 1024, 71);
    h.write_local("Root/lost-response-large.exe", &large);
    {
        let mut st = state_lock(&h.server.state);
        st.commit_disconnect_after_apply_once = Some("lost-response-large.exe".into());
    }
    let mut sync = owned_block_sync(&h);
    assert!(sync.sync(false).is_err(), "server applies the commit but drops its one response");
    assert_eq!(h.server.commits().len(), 1);
    assert_eq!(h.server.child(ROOT_ID, "lost-response-large.exe").unwrap().content, large);
    assert_eq!(h.server.requests().iter().filter(|r| r.method == "POST" && r.path == "/api/v5/files/file").count(), 1);

    drop(sync);
    let before = owned_fixture_block_receipt(&h.state,"lost-response-large.exe");
    assert_eq!(before.0,"active");
    assert_eq!(before.2,wps365_sdk::client::BlockPublication::CommitAttempted);
    let durable=rusqlite::Connection::open_with_flags(h.state.join("state.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let op:String=durable.query_row("SELECT op FROM transfer_intent WHERE phase IN (1,3)",[],|r|r.get(0)).unwrap();
    drop(durable);
    let derived=rusqlite::Connection::open(h.state.join("wps-sync.db")).unwrap();
    derived.execute("DELETE FROM wps_upload_revision WHERE id=?1",[&op]).unwrap();
    for prefix in ["upload_source_v2_","upload_wire_v2_","upload_attempt_v1_"]{
        derived.execute("DELETE FROM wps_meta WHERE key=?1",[format!("{prefix}{op}")]).unwrap();
    }
    drop(derived);
    // Matching bytes in the current namespace do not identify the original
    // operation/version whose positive response was lost. Never infer it.
    for _ in 0..2 {
        let mut restarted = owned_block_sync(&h);
        let error = restarted.sync(false).expect_err("unconfirmed upload must remain pending");
        assert!(format!("{error:#}").contains("reconciliation-required"), "{error:#}");
        drop(restarted);
        assert!(!baseline_rows(&h.state).contains_key("Root/lost-response-large.exe"));
        assert_eq!(h.read_local("Root/lost-response-large.exe"), large);
        assert_eq!(owned_fixture_block_receipt(&h.state,"lost-response-large.exe"),before);
        assert_unknown_metadata_only(&h.state,&large);
    }
    let durable=rusqlite::Connection::open_with_flags(h.state.join("state.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert!(matches!(durable.query_row("SELECT phase FROM transfer_intent WHERE op=?1",[&op],|r|r.get::<_,i64>(0)).unwrap(),1|3));
    assert!(!h.state.join("wps-upload-source-v2").exists());
    assert_eq!(h.server.commits().len(), 1, "recovery must settle or hold the receipt without replaying commit");
    assert_eq!(h.server.requests().iter().filter(|r| r.method == "POST" && r.path == "/api/v5/files/file").count(), 1);
    {
        let st = state_lock(&h.server.state);
        assert_eq!(st.block_create_bodies.len(), 1, "recovery must not create another block session");
        assert_eq!(st.block_part_uploads.len(), 2, "recovery must not retransmit parts");
        assert_eq!(st.block_merge_uploads.len(), 1, "recovery must not issue another merge");
    }
    assert_eq!(h.server.child(ROOT_ID, "lost-response-large.exe").unwrap().content, large);
    assert!(h.server.protocol_errors().is_empty());
}

#[cfg(all(windows, feature="owned-wps-loopback-fixture"))]
#[test]
fn owned_loopback_verify_of_applied_commit_response_loss_does_not_reupload_or_emit_progress() {
    const TEST: &str = "owned_loopback_verify_of_applied_commit_response_loss_does_not_reupload_or_emit_progress";
    const CHILD_ENV: &str = "CLOUDSYNC_WPS_VERIFY_APPLIED_COMMIT_CHILD";
    const PATH: &str = "Root/verify-committed-large.exe";

    if std::env::var_os(CHILD_ENV).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
            .env(CHILD_ENV, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).expect("UTF-8 applied-commit Verify output");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "applied-commit Verify child failed: {stderr}\n{stdout}");
        let events = |text: &str| {
            text.lines()
                .filter_map(|line| line.strip_prefix("TRANSFER "))
                .map(|line| serde_json::from_str::<Value>(line).expect("typed transfer event"))
                .collect::<Vec<_>>()
        };
        let first = events(marked_output_section(&stdout, "BEGIN_APPLIED_COMMIT_FIRST", "END_APPLIED_COMMIT_FIRST"));
        let verify_output = marked_output_section(&stdout, "BEGIN_APPLIED_COMMIT_VERIFY", "END_APPLIED_COMMIT_VERIFY");
        for line in verify_output.lines().filter(|line| line.starts_with("VERIFY EVENT ")) {
            eprintln!("{line}");
        }
        let verify = events(verify_output);
        let first_path = first.iter().filter(|event| event["path"].as_str().is_some_and(|value| value.replace('\\', "/") == PATH)).collect::<Vec<_>>();
        assert!(first_path.iter().any(|event| event["phase"] == "start"), "missing initial upload progress: {first_path:?}");
        assert!(first_path.iter().any(|event| event["phase"] == "error"),
            "lost commit response must end as an error; Verify cannot invent the original receipt: {first_path:?}");
        assert!(!first_path.iter().any(|event| event["phase"] == "complete"),
            "the unconfirmed first attempt must not publish complete: {first_path:?}");
        assert!(verify.is_empty(), "upload confirmation Verify must not report a new transfer: {verify:?}\n{stdout}");
        return;
    }

    use cloudsync::sync_protocol::EventKind;
    let h = Harness::empty();
    state_lock(&h.server.state).current_kso = Some("fixture-fixed".into());
    let large = synthetic_block_bytes(21_309 * 1024, 193);
    h.write_local(PATH, &large);
    {
        let mut state = state_lock(&h.server.state);
        state.commit_disconnect_after_apply_once = Some("verify-committed-large.exe".into());
    }

    println!("BEGIN_APPLIED_COMMIT_FIRST");
    let mut interrupted = WpsSync::open_owned_sync_fixture(&h.temp, &h.family, &h.server.fixture_listener, OwnedSyncFixture::Reported)
        .expect("open owned reported WPS fixture");
    assert!(interrupted.sync(false).is_err(), "applied commit with lost response must remain pending without an original receipt");
    println!("END_APPLIED_COMMIT_FIRST");
    drop(interrupted);
    assert_eq!(h.server.child(ROOT_ID, "verify-committed-large.exe").unwrap().content, large);
    assert_eq!(h.server.commits().iter().filter(|commit| commit.name == "verify-committed-large.exe").count(), 1);
    let before=owned_fixture_block_receipt(&h.state,"verify-committed-large.exe");
    assert_eq!(before.0,"active");
    assert_eq!(before.2,wps365_sdk::client::BlockPublication::CommitAttempted);
    assert_unknown_metadata_only(&h.state,&large);
    let mut watcher = WpsSync::open_owned_sync_fixture(&h.temp, &h.family, &h.server.fixture_listener, OwnedSyncFixture::Reported)
        .expect("open reported watcher for applied-commit Verify");
    let state = h.server.state.clone();
    let expected = large.clone();
    let mut verify_id = None;
    let mut saw_offer = false;
    let mut clicked = false;
    let remained_held = Arc::new(AtomicBool::new(false));
    let remained_held_event = remained_held.clone();
    let verify_clicked = Arc::new(AtomicBool::new(false));
    let verify_clicked_event = verify_clicked.clone();
    println!("BEGIN_APPLIED_COMMIT_VERIFY");
    wps_repair_pipe::watch_with_timeout(&mut watcher, &h.state, Duration::from_secs(180), move |kind, value| {
        println!("VERIFY EVENT kind={kind:?} code={} category={} event={} state={}",
            value["code"].as_str().unwrap_or(""), value["category"].as_str().unwrap_or(""),
            value["event"].as_str().unwrap_or(""), value["state"].as_str().unwrap_or(""));
        match kind {
            EventKind::ProviderNotice if value["code"] == "repair-held-v1" && !clicked => {
                assert_eq!(value["provider"], "wps");
                assert_eq!(value["payload"]["count"], 0, "no missing-item rows are required for upload-only Verify");
                assert_eq!(value["payload"]["uploads"], 1);
                assert!(value["payload"]["items"].as_array().is_some_and(|items| items.is_empty()));
                verify_id = Some(value["payload"]["verify"].as_str().expect("dedicated Verify signal").to_owned());
                saw_offer = true;
            }
            EventKind::SyncError if saw_offer && !clicked => {
                assert!(matches!(value["category"].as_str(), Some("upload-commit-pending" | "upload-metadata-mismatch")),
                    "unexpected applied-commit diagnostic: {value}");
                assert_eq!(value["state"], "permanent-error", "unconfirmed upload must remain visible before Verify: {value}");
                let state = state_lock(&state);
                assert_eq!(state.commits.iter().filter(|commit| commit.name == "verify-committed-large.exe").count(), 1);
                assert_eq!(state.block_create_bodies.len(), 1);
                assert_eq!(state.block_part_uploads.len(), 2);
                assert_eq!(state.block_merge_uploads.len(), 1);
                drop(state);
                wps_repair_pipe::signal("Verify", verify_id.as_deref().unwrap());
                clicked = true;
                verify_clicked_event.store(true, Ordering::SeqCst);
            }
            EventKind::SyncLifecycle if value["event"] == "sync_ok" => {
                panic!("unknown original commit must not be reported settled: {value}");
            }
            EventKind::SyncError if clicked => {
                assert!(matches!(value["category"].as_str(), Some("upload-commit-pending" | "upload-metadata-mismatch" | "reconciliation-required")), "{value}");
                let state = state_lock(&state);
                assert_eq!(state.commits.iter().filter(|commit| commit.name == "verify-committed-large.exe").count(), 1,
                    "Verify must not replay the already applied business commit");
                assert_eq!(state.block_create_bodies.len(), 1, "Verify must not create a new block session");
                assert_eq!(state.block_part_uploads.len(), 2, "Verify must not retransmit block parts");
                assert_eq!(state.block_merge_uploads.len(), 1, "Verify must not merge again");
                assert_eq!(state.create_update_bodies.len(), 0, "Verify must not send a direct upload ticket");
                assert_eq!(state.nodes.values().find(|node| node.name == "verify-committed-large.exe").unwrap().content, expected);
                assert!(state.delete_requests.is_empty(), "Verify must not choose a missing-item deletion");
                remained_held_event.store(true, Ordering::SeqCst);
                return true;
            }
            _ => {}
        }
        false
    });
    println!("END_APPLIED_COMMIT_VERIFY");

    assert!(verify_clicked.load(Ordering::SeqCst) && remained_held.load(Ordering::SeqCst),
        "explicit Verify must retain the unknown commit rather than replay or settle it");
    assert_eq!(h.server.child(ROOT_ID, "verify-committed-large.exe").unwrap().content, large);
    assert_eq!(h.server.commits().iter().filter(|commit| commit.name == "verify-committed-large.exe").count(), 1);
    assert!(!baseline_rows(&h.state).contains_key(PATH), "Verify cannot establish the missing original receipt");
    assert_eq!(h.read_local(PATH),large);
    assert_eq!(owned_fixture_block_receipt(&h.state,"verify-committed-large.exe"),before);
    assert_unknown_metadata_only(&h.state,&large);
    assert!(h.server.protocol_errors().is_empty());
}

#[cfg(all(windows, feature="owned-wps-loopback-fixture"))]
#[test]
fn owned_loopback_mixed_missing_and_block_verify_does_not_restore_missing_item() {
    const TEST:&str="owned_loopback_mixed_missing_and_block_verify_does_not_restore_missing_item";
    if !wps_repair_pipe::child(TEST){return;}
    let h=Harness::empty();
    let missing_id=h.server.fixture_add_file(ROOT_ID,"missing-by-verify.txt",b"remote item waits for a decision");
    let mut initial=owned_block_sync(&h);sync_ok(&h,&mut initial);drop(initial);
    let large=synthetic_block_bytes(21_309*1024,97);
    h.write_local("Root/a-large.exe",&large);
    state_lock(&h.server.state).commit_disconnect_before_apply_once=Some("a-large.exe".into());
    let mut interrupted=owned_block_sync(&h);assert!(interrupted.sync(false).is_err());drop(interrupted);
    let before=owned_fixture_block_receipt(&h.state,"a-large.exe");
    assert_eq!(before.0,"active");
    assert_eq!(before.2,wps365_sdk::client::BlockPublication::CommitAttempted);
    fs::remove_file(h.root.join("Root/missing-by-verify.txt")).unwrap();
    let mut watcher=owned_block_sync(&h);
    let state=h.server.state.clone();let mut verify=None;let mut clicked=false;
    use cloudsync::sync_protocol::EventKind;
    wps_repair_pipe::watch_with_timeout(&mut watcher,&h.state,Duration::from_secs(180),move|kind,value|{
        match kind{
            EventKind::ProviderNotice if value["code"]=="repair-held-v1"&&!clicked=>{
                let offer=&value["payload"];assert_eq!(offer["count"],1);assert_eq!(offer["uploads"],1);
                verify=Some(offer["verify"].as_str().expect("real Verify offer").to_owned());
            }
            EventKind::SyncError if !clicked&&verify.is_some()=>{
                assert!(state_lock(&state).commits.is_empty());
                wps_repair_pipe::signal("Verify",verify.as_deref().unwrap());clicked=true;
            }
            EventKind::SyncError|EventKind::SyncLifecycle if clicked=>{
                let st=state_lock(&state);assert!(st.commits.is_empty());assert_eq!(st.block_create_bodies.len(),1);
                if kind==EventKind::SyncError||value["event"]=="sync_ok"{return true;}
            }
            _=>{}
        }false
    });
    assert_eq!(owned_fixture_block_receipt(&h.state,"a-large.exe"),before);
    let st=state_lock(&h.server.state);
    assert!(st.commits.is_empty());assert_eq!(st.block_create_bodies.len(),1);
    assert_eq!(st.block_part_uploads.len(),2);assert_eq!(st.block_merge_uploads.len(),1);
    assert!(st.delete_requests.is_empty());assert!(st.protocol_errors.is_empty());drop(st);
    assert!(!h.root.join("Root/missing-by-verify.txt").exists());
    assert_eq!(h.server.child(ROOT_ID,"missing-by-verify.txt").unwrap().id,missing_id);
    assert!(h.server.child(ROOT_ID,"a-large.exe").is_none());
}

#[cfg(all(windows, feature="owned-wps-loopback-fixture"))]
#[test]
fn owned_loopback_commit_armed_original_pending_never_retries_or_rearchives() {
    let h=Harness::empty();
    let large=synthetic_block_bytes(21_309*1024,131);
    h.write_local("Root/a-large.exe",&large);
    state_lock(&h.server.state).commit_disconnect_before_apply_once=Some("a-large.exe".into());
    let mut interrupted=owned_block_sync(&h);assert!(interrupted.sync(false).is_err());drop(interrupted);
    let before=owned_fixture_block_receipt(&h.state,"a-large.exe");
    assert_eq!(before.0,"active");
    assert_eq!(before.2,wps365_sdk::client::BlockPublication::CommitAttempted);
    let db=rusqlite::Connection::open(h.state.join("wps-sync.db")).unwrap();
    let (id,hash):(String,String)=db.query_row("SELECT id,hash FROM wps_upload_revision WHERE confirmed_id IS NULL AND confirmed_ver IS NULL",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
    assert_eq!(blake3::hash(&large).to_hex().as_str(),hash);
    assert!(!h.state.join("wps-upload-history-v1").join(format!("{id}.revision")).exists());
    for _ in 0..2{
        let mut restarted=owned_block_sync(&h);
        assert!(restarted.sync(false).is_err());drop(restarted);
        assert_eq!(owned_fixture_block_receipt(&h.state,"a-large.exe"),before);
        assert_eq!(h.read_local("Root/a-large.exe"),large);
        assert!(h.server.child(ROOT_ID,"a-large.exe").is_none());
        let pending:i64=db.query_row("SELECT count(*) FROM wps_upload_revision WHERE id=?1 AND confirmed_id IS NULL AND confirmed_ver IS NULL",[&id],|r|r.get(0)).unwrap();
        assert_eq!(pending,1);
    }
    let st=state_lock(&h.server.state);
    assert!(st.commits.is_empty());assert_eq!(st.block_create_bodies.len(),1);
    assert_eq!(st.block_part_uploads.len(),2);assert_eq!(st.block_merge_uploads.len(),1);
    assert_eq!(st.commit_bodies.len(),1);assert!(st.protocol_errors.is_empty());
}

#[cfg(feature="owned-wps-loopback-fixture")]
fn install_transfer_probe(h: &Harness, route: TransferRoute, batch_limit: usize, total_expected: usize,
    fail_name: Option<&str>) -> Arc<TransferProbe> {
    let probe = TransferProbe::new(route, batch_limit, total_expected, fail_name);
    state_lock(&h.server.state).transfer_probe = Some(probe.clone());
    probe
}

#[cfg(feature="owned-wps-loopback-fixture")]
fn assert_three_transfer_names(snapshot: &TransferProbeSnapshot, want: &[&str]) {
    assert_eq!(snapshot.entered, 3, "unexpected HTTP transfer route count: {snapshot:?}");
    assert_eq!(snapshot.completed, 3, "a request remained in flight after sync returned: {snapshot:?}");
    let got: BTreeSet<_> = snapshot.names.iter().map(String::as_str).collect();
    let expected: BTreeSet<_> = want.iter().copied().collect();
    assert_eq!(got, expected, "the gate must observe three distinct file requests");
    assert!(!snapshot.timed_out, "requests did not meet at the in-flight barrier: {snapshot:?}");
}

#[cfg(feature="owned-wps-loopback-fixture")]
fn assert_transfer_names(snapshot: &TransferProbeSnapshot, want: &[&str]) {
    assert_eq!(snapshot.entered, want.len(), "unexpected HTTP transfer route count: {snapshot:?}");
    assert_eq!(snapshot.completed, want.len(), "a request remained in flight after sync returned: {snapshot:?}");
    let got: BTreeSet<_> = snapshot.names.iter().map(String::as_str).collect();
    let expected: BTreeSet<_> = want.iter().copied().collect();
    assert_eq!(got, expected, "the in-flight barrier saw unexpected routes");
    assert!(!snapshot.timed_out, "requests did not meet at the in-flight barrier: {snapshot:?}");
}

#[cfg(feature="owned-wps-loopback-fixture")]
fn marked_output_section<'a>(stdout: &'a str, begin: &str, end: &str) -> &'a str {
    stdout.split_once(begin)
        .and_then(|(_, after)| after.split_once(end).map(|(body, _)| body))
        .unwrap_or_else(|| panic!("missing child output markers {begin:?}/{end:?}: {stdout}"))
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_parallel_block_part_409_retries_one_then_serializes_remaining_parts() {
    let h = Harness::with_server(MockWps::start_empty_transfer_concurrent());
    let large = synthetic_block_bytes(21_309 * 1024, 227);
    h.write_local("Root/part-409-once.exe", &large);
    {
        let mut st = state_lock(&h.server.state);
        st.block_max_parts = 3;
        st.block_part_409_once = Some(("part-409-once.exe".into(), 1));
    }
    let (_, part_count) = block_test_geometry_with_max_parts(large.len() as u64, 3).unwrap();
    assert_eq!(part_count, 3);
    let probe = install_transfer_probe(&h, TransferRoute::BlockPart, 2, 2, None);

    let mut sync = owned_block_sync(&h);
    sync.set_transfer_limits(cloudsync::transfer::Limits { files: 1, threads_per_file: 2, threshold_mib: 4, growth: 2 }).unwrap();
    sync.sync(false).expect("one 409 part response retries once and then continues serially");

    let snapshot = probe.snapshot();
    assert_eq!(snapshot.entered, 4, "three parts plus exactly one retry: {snapshot:?}");
    assert_eq!(snapshot.completed, 4);
    assert_eq!(snapshot.peak_batch, 2, "the first two part PUTs must overlap before the 409 response");
    assert_eq!(snapshot.peak_after_409, 1, "only one part request may be in flight after recovering the 409");
    assert!(!snapshot.timed_out, "the initial parallel batch must reach the barrier: {snapshot:?}");
    let mut names = snapshot.names.clone();
    names.sort();
    assert_eq!(names, vec![
        "part-409-once.exe part 1".to_owned(), "part-409-once.exe part 1".to_owned(),
        "part-409-once.exe part 2".to_owned(), "part-409-once.exe part 3".to_owned(),
    ]);

    let st = state_lock(&h.server.state);
    assert_eq!(st.block_part_409_rejections, vec![("part-409-once.exe".into(), 1)]);
    assert_eq!(st.block_part_ticket_bodies.iter().filter(|body| body["part_number"] == 1).count(), 2,
        "only the rejected part receives a fresh ticket");
    for part in [2, 3] {
        assert_eq!(st.block_part_ticket_bodies.iter().filter(|body| body["part_number"] == part).count(), 1,
            "part {part} is not retried");
    }
    assert_eq!(st.block_part_uploads.len(), 3, "the 409 body is not accepted as a part");
    assert_eq!(st.block_merge_uploads.len(), 1);
    assert_eq!(st.commits.iter().filter(|commit| commit.name == "part-409-once.exe").count(), 1);
    assert!(st.protocol_errors.is_empty());
    drop(st);
    assert_eq!(h.server.child(ROOT_ID, "part-409-once.exe").unwrap().content, large,
        "the merged and committed bytes must remain exact after the retry");
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_parallel_block_409_reports_partial_bytes_and_commits_once() {
    const TEST: &str = "owned_loopback_parallel_block_409_reports_partial_bytes_and_commits_once";
    const CHILD_ENV: &str = "CLOUDSYNC_WPS_BLOCK_PROGRESS_409_CHILD";
    const PATH: &str = "Root/block-progress-retry.exe";
    const NAME: &str = "block-progress-retry.exe";
    let size = 21_309usize * 1024;
    let (first_part_len, part_count) = block_test_geometry_with_max_parts(size as u64, 3).unwrap();
    assert_eq!(part_count, 3);

    if std::env::var_os(CHILD_ENV).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
            .env(CHILD_ENV, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).expect("UTF-8 multipart progress output");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "multipart progress child failed: {stderr}\n{stdout}");
        let section = marked_output_section(&stdout, "BEGIN_BLOCK_PROGRESS_409", "END_BLOCK_PROGRESS_409");
        let events = section.lines().filter_map(|line| line.strip_prefix("TRANSFER "))
            .map(|line| serde_json::from_str::<Value>(line).expect("typed multipart transfer event"))
            .filter(|event| event["path"].as_str().is_some_and(|path| path.replace('\\', "/") == PATH))
            .collect::<Vec<_>>();
        assert!(!events.is_empty(), "missing multipart transfer events: {section}");
        assert_eq!(events[0]["phase"], "start");
        assert_eq!(events[0]["direction"], "upload");
        assert_eq!(events[0]["completed_bytes"], 0);
        assert_eq!(events[0]["total_bytes"], json!(size as u64));
        let mut previous = 0u64;
        let mut partial_before_first_part_end = false;
        let mut partial_after_first_part = false;
        for event in events.iter().filter(|event| event["phase"] == "progress") {
            let done = event["completed_bytes"].as_u64().expect("observed WPS bytes");
            let total = event["total_bytes"].as_u64().expect("observed WPS total");
            assert_eq!(total, size as u64);
            assert!(done > previous, "retry must not regress or double count byte progress: {events:?}");
            assert!(done <= total, "multipart retry must never count more than the complete source: {events:?}");
            if done > 0 && done < first_part_len { partial_before_first_part_end = true; }
            if done > first_part_len && done < total { partial_after_first_part = true; }
            previous = done;
        }
        assert!(partial_before_first_part_end,
            "expected a real intermediate callback before first part length {first_part_len}: {events:?}");
        assert!(partial_after_first_part,
            "retry/window progress must stay visible at an intermediate position after part one: {events:?}");
        let terminal = events.iter().find(|event| event["phase"] == "complete")
            .expect("verified upload completion event");
        assert_eq!(terminal["completed_bytes"], json!(size as u64));
        assert_eq!(terminal["total_bytes"], json!(size as u64));
        assert!(!events.iter().any(|event| event["phase"] == "error"));
        return;
    }

    let h = Harness::with_server(MockWps::start_empty_transfer_concurrent());
    state_lock(&h.server.state).current_kso = Some("fixture-fixed".into());
    let large = synthetic_block_bytes(size, 211);
    h.write_local(PATH, &large);
    {
        let mut state = state_lock(&h.server.state);
        state.block_max_parts = 3;
        state.block_part_409_once = Some((NAME.into(), 1));
        state.transfer_delay_ms = 1;
    }
    let probe = install_transfer_probe(&h, TransferRoute::BlockPart, 2, 2, None);

    println!("BEGIN_BLOCK_PROGRESS_409");
    let mut sync = WpsSync::open_owned_sync_fixture(&h.temp, &h.family, &h.server.fixture_listener, OwnedSyncFixture::Reported)
        .expect("open owned reported multipart progress fixture");
    sync.set_transfer_limits(cloudsync::transfer::Limits {
        files: 1,
        threads_per_file: 2,
        threshold_mib: 4,
        growth: 2,
    }).unwrap();
    sync.sync(false).expect("one 409 part is retried without replaying its progress count");
    println!("END_BLOCK_PROGRESS_409");

    let snapshot = probe.snapshot();
    assert_eq!(snapshot.entered, 4, "three logical parts plus exactly one retry: {snapshot:?}");
    assert_eq!(snapshot.completed, 4);
    assert_eq!(snapshot.peak_batch, 2, "the first two PUTs must overlap: {snapshot:?}");
    assert_eq!(snapshot.peak_after_409, 1, "fresh retry and remaining window stay serial: {snapshot:?}");
    assert!(!snapshot.timed_out, "the multipart PUT barrier must be reached: {snapshot:?}");
    assert_eq!(h.server.child(ROOT_ID, NAME).unwrap().content, large);
    let state = state_lock(&h.server.state);
    assert_eq!(state.block_part_409_rejections, vec![(NAME.into(), 1)]);
    assert_eq!(state.block_part_ticket_bodies.iter().filter(|body| body["part_number"] == 1).count(), 2,
        "only rejected part one receives a fresh ticket");
    for part in [2, 3] {
        assert_eq!(state.block_part_ticket_bodies.iter().filter(|body| body["part_number"] == part).count(), 1);
    }
    assert_eq!(state.block_part_uploads.len(), 3, "one rejected body plus three acknowledged part bodies");
    assert_eq!(state.block_merge_uploads.len(), 1);
    assert_eq!(state.commits.iter().filter(|commit| commit.name == NAME).count(), 1,
        "the retry publishes one final business commit");
    assert!(state.protocol_errors.is_empty());
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_parallel_single_file_multipart_puts_overlap_and_merge_exact_bytes() {
    let h = Harness::with_server(MockWps::start_empty_transfer_concurrent());
    let large = synthetic_block_bytes(21_309 * 1024, 151);
    h.write_local("Root/parallel-block.exe", &large);
    state_lock(&h.server.state).block_max_parts = 3;
    let (_, part_count) = block_test_geometry_with_max_parts(large.len() as u64, 3).unwrap();
    let expected_names: Vec<String> = (1..=part_count).map(|part| format!("parallel-block.exe part {part}")).collect();
    let expected_name_refs: Vec<&str> = expected_names.iter().map(String::as_str).collect();
    let probe = install_transfer_probe(&h, TransferRoute::BlockPart, 2, part_count as usize, None);

    let mut sync = owned_block_sync(&h);
    sync.set_transfer_limits(cloudsync::transfer::Limits { files: 2, threads_per_file: 2, threshold_mib: 4, growth: 2 }).unwrap();
    sync.sync(false).unwrap();

    let snapshot = probe.snapshot();
    assert_transfer_names(&snapshot, &expected_name_refs);
    assert_eq!(snapshot.peak_batch, 2, "both multipart storage PUTs must be in flight at once");
    let st = state_lock(&h.server.state);
    assert_eq!(st.block_part_uploads.len(), part_count as usize, "every issued multipart part reaches storage");
    assert_eq!(st.block_merge_uploads.len(), 1);
    assert_eq!(st.commits.iter().filter(|commit| commit.name == "parallel-block.exe").count(), 1);
    drop(st);
    assert_eq!(h.server.child(ROOT_ID, "parallel-block.exe").unwrap().content, large,
        "the server's independently validated part merge must equal the original source bytes");
    assert!(h.server.protocol_errors().is_empty());
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_parallel_206_ranges_overlap_and_reassemble_exact_bytes() {
    let h = Harness::with_server(MockWps::start_empty_transfer_concurrent());
    let large = synthetic_block_bytes(11_518 * 1024, 173);
    let file_id = h.server.fixture_add_file(ROOT_ID, "parallel-range.jpg", &large);
    let probe = install_transfer_probe(&h, TransferRoute::DownloadRange, 3, 3, None);

    let mut sync = h.open();
    sync.set_transfer_limits(cloudsync::transfer::Limits { files: 2, threads_per_file: 3, threshold_mib: 4, growth: 2 }).unwrap();
    sync.sync(false).unwrap();

    let snapshot = probe.snapshot();
    assert_eq!(snapshot.entered, 3, "the 11.5 MiB object must use three <=4 MiB range reads: {snapshot:?}");
    assert_eq!(snapshot.completed, 3);
    assert!(!snapshot.timed_out, "multiple 206 responses did not overlap: {snapshot:?}");
    assert_eq!(snapshot.peak_batch, 3, "all three partial GET requests must be in flight together");
    let got: BTreeSet<_> = snapshot.names.iter().cloned().collect();
    assert_eq!(got.len(), 3, "each range request must cover a distinct byte range");
    assert!(got.iter().all(|name| name.starts_with("parallel-range.jpg bytes=")), "unexpected range labels: {got:?}");
    let st = state_lock(&h.server.state);
    assert_eq!(st.partial_blob_downloads.len(), 3);
    assert!(st.partial_blob_downloads.iter().all(|(id, _, _, total)| *id == file_id && *total == large.len() as u64));
    let mut ranges = st.partial_blob_downloads.iter().map(|(_, start, end, _)| (*start, *end)).collect::<Vec<_>>();
    ranges.sort_unstable();
    assert_eq!(ranges.first().map(|range| range.0), Some(0));
    assert_eq!(ranges.last().map(|range| range.1), Some(large.len() as u64 - 1));
    assert!(ranges.windows(2).all(|pair| pair[0].1 + 1 == pair[1].0), "partial responses must cover the object once without gaps or overlaps: {ranges:?}");
    drop(st);
    assert_eq!(h.read_local("Root/parallel-range.jpg"), large, "reassembled local bytes must exactly match the mock object");
    assert!(h.server.protocol_errors().is_empty());
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_range_rejection_falls_back_to_one_complete_stream() {
    let h = Harness::with_server(MockWps::start_empty_transfer_concurrent());
    let large = synthetic_block_bytes(11_518 * 1024, 181);
    h.server.fixture_add_file(ROOT_ID, "range-fallback.jpg", &large);
    state_lock(&h.server.state).range_not_supported = true;

    let mut sync = h.open();
    sync.set_transfer_limits(cloudsync::transfer::Limits { files: 2, threads_per_file: 3, threshold_mib: 4, growth: 2 }).unwrap();
    sync.sync(false).unwrap();

    assert_eq!(h.read_local("Root/range-fallback.jpg"), large, "a server that ignores Range must still deliver the complete object exactly");
    let st = state_lock(&h.server.state);
    assert!(st.partial_blob_downloads.is_empty(), "the fixture did not send a valid 206 response");
    let blob_requests: Vec<_> = st.requests.iter().filter(|request| request.path.starts_with("/blob/")).collect();
    assert!(blob_requests.iter().any(|request| request.range.is_some()), "the test must encounter a server that ignores Range");
    assert_eq!(blob_requests.iter().filter(|request| request.range.is_none()).count(), 1,
        "after the 200 response rejects segmentation, exactly one full-object stream must be used");
    assert!(st.protocol_errors.is_empty());
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_parallel_block_part_persistent_409_stops_before_merge() {
    let h = Harness::with_server(MockWps::start_empty_transfer_concurrent());
    let large = synthetic_block_bytes(21_309 * 1024, 239);
    h.write_local("Root/part-409-always.exe", &large);
    {
        let mut st = state_lock(&h.server.state);
        st.block_max_parts = 3;
        st.block_part_409_always = Some(("part-409-always.exe".into(), 1));
    }
    let probe = install_transfer_probe(&h, TransferRoute::BlockPart, 2, 2, None);

    let mut sync = owned_block_sync(&h);
    sync.set_transfer_limits(cloudsync::transfer::Limits { files: 1, threads_per_file: 2, threshold_mib: 4, growth: 2 }).unwrap();
    assert!(sync.sync(false).is_err(), "a repeated 409 must stop the block upload");

    let snapshot = probe.snapshot();
    assert_eq!(snapshot.entered, 3, "the initial pair plus one retry must be the only requests: {snapshot:?}");
    assert_eq!(snapshot.completed, 3);
    assert_eq!(snapshot.peak_batch, 2);
    assert_eq!(snapshot.peak_after_409, 1);
    assert!(!snapshot.timed_out);
    let st = state_lock(&h.server.state);
    assert_eq!(st.block_part_409_rejections, vec![
        ("part-409-always.exe".into(), 1), ("part-409-always.exe".into(), 1),
    ]);
    assert_eq!(st.block_part_ticket_bodies.iter().filter(|body| body["part_number"] == 1).count(), 2,
        "persistent 409 gets one refreshed ticket, not an unbounded retry loop");
    assert_eq!(st.block_part_ticket_bodies.iter().filter(|body| body["part_number"] == 2).count(), 1);
    assert_eq!(st.block_part_uploads.len(), 1, "only the other first-batch part can be accepted");
    assert!(st.block_merge_bodies.is_empty(), "a persistent 409 cannot request merge");
    assert!(st.block_merge_uploads.is_empty());
    assert!(st.commits.is_empty());
    assert!(st.pending.is_empty());
    assert!(st.nodes.values().all(|node| node.name != "part-409-always.exe"));
    assert!(st.protocol_errors.is_empty());
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_parallel_block_part_disconnect_never_merges_or_commits() {
    let h = Harness::with_server(MockWps::start_empty_transfer_concurrent());
    let large = synthetic_block_bytes(21_309 * 1024, 191);
    h.write_local("Root/interrupted-block.exe", &large);
    state_lock(&h.server.state).block_max_parts = 3;
    let (_, part_count) = block_test_geometry_with_max_parts(large.len() as u64, 3).unwrap();
    assert!(part_count >= 2, "fixture needs at least two parts to overlap");
    state_lock(&h.server.state).block_disconnect_part_storage_once = Some(("interrupted-block.exe".into(), 2));
    let probe = install_transfer_probe(&h, TransferRoute::BlockPart, 2, 2, None);

    let mut sync = owned_block_sync(&h);
    sync.set_transfer_limits(cloudsync::transfer::Limits { files: 2, threads_per_file: 2, threshold_mib: 4, growth: 2 }).unwrap();
    assert!(sync.sync(false).is_err(), "one part storage disconnect must stop multipart publication");

    let snapshot = probe.snapshot();
    assert_eq!(snapshot.entered, 2, "two part PUTs should have been sent together before the interruption: {snapshot:?}");
    assert_eq!(snapshot.completed, 2);
    assert!(!snapshot.timed_out);
    assert_eq!(snapshot.peak_batch, 2);
    let st = state_lock(&h.server.state);
    assert!(st.block_merge_bodies.is_empty(), "interrupted parts must never request merge");
    assert!(st.block_merge_uploads.is_empty(), "interrupted parts must never publish merged storage");
    assert!(st.commits.is_empty(), "an incomplete block object must never reach commit");
    assert!(st.nodes.values().all(|node| node.name != "interrupted-block.exe"));
    assert!(st.protocol_errors.is_empty());
    drop(st);

    let (disposition,journal,publication)=owned_fixture_block_receipt(&h.state,"interrupted-block.exe");
    assert_eq!(disposition,"known_unpublished");
    assert_eq!(publication,wps365_sdk::client::BlockPublication::BeforeCommit);
    let mut records = Vec::new();
    for line in journal.split(|byte| *byte == b'\n').filter(|line| !line.is_empty()) {
        records.push(serde_json::from_slice::<Value>(line).expect("complete durable block journal record"));
    }
    assert!(!records.is_empty());
    assert!(records.iter().any(|record| record["phase"] == "parts-armed"
        || record["phase"] == "part-send-armed" || record["phase"] == "part-observed"),
        "the journal must preserve the interrupted pre-merge attempt");
    assert!(records.iter().all(|record| record["phase"] != "merge-ticket-armed" && record["phase"] != "merge-send-armed"),
        "an interrupted part journal cannot claim merge started");
    assert!(records.iter().any(|record| record["phase"] == "created"
        && record["session"]["upload_id"].as_str().is_some_and(|value| !value.is_empty())),
        "the retained receipt must identify its local block session");
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_small_file_upload_stays_single_direct_put() {
    let h = Harness::with_server(MockWps::start_empty_transfer_concurrent());
    let small = synthetic_block_bytes(32 * 1024, 197);
    h.write_local("Root/small-direct.txt", &small);
    let probe = install_transfer_probe(&h, TransferRoute::Upload, 1, 1, None);

    let mut sync = owned_block_sync(&h);
    sync.set_parallelism(4).unwrap();
    sync.sync(false).unwrap();

    let snapshot = probe.snapshot();
    assert_transfer_names(&snapshot, &["small-direct.txt"]);
    assert_eq!(snapshot.peak_batch, 1, "a small file must remain one direct PUT, not fan out into parts");
    let st = state_lock(&h.server.state);
    assert!(st.block_create_bodies.is_empty());
    assert!(st.block_part_uploads.is_empty());
    assert_eq!(st.create_update_bodies.len(), 1);
    assert_eq!(st.commits.iter().filter(|commit| commit.name == "small-direct.txt").count(), 1);
    drop(st);
    assert_eq!(h.server.child(ROOT_ID, "small-direct.txt").unwrap().content, small);
    assert!(h.server.protocol_errors().is_empty());
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_parallel_uploads_are_in_flight_and_one_failure_does_not_starve_siblings() {
    let h = Harness::with_server(MockWps::start_empty_transfer_concurrent());
    let files = [
        ("Root/parallel-a.txt", b"parallel upload alpha".to_vec()),
        ("Root/parallel-b-fails.txt", b"parallel upload bravo".to_vec()),
        ("Root/parallel-c.txt", b"parallel upload charlie".to_vec()),
    ];
    for (path, bytes) in &files { h.write_local(path, bytes); }
    let probe = install_transfer_probe(&h, TransferRoute::Upload, 3, 3, Some("parallel-b-fails.txt"));
    let mut sync = h.open_parallel_no_rapid();
    sync.set_parallelism(3).unwrap();
    let result = sync.sync(false);
    assert!(result.is_err(), "one explicit upload HTTP 400 must remain visible after sibling work finishes");
    let snapshot = probe.snapshot();
    assert_three_transfer_names(&snapshot, &["parallel-a.txt", "parallel-b-fails.txt", "parallel-c.txt"]);
    assert_eq!(snapshot.peak_batch, 3, "all three PUT /upload requests must be open together");
    assert!(h.server.child(ROOT_ID, "parallel-a.txt").is_some());
    assert!(h.server.child(ROOT_ID, "parallel-b-fails.txt").is_none(), "the rejected file must not commit");
    assert!(h.server.child(ROOT_ID, "parallel-c.txt").is_some());
    assert_eq!(h.server.commits().len(), 2, "the two successful siblings commit despite one file error");
    assert!(h.server.protocol_errors().is_empty());
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_equal_size_parallel_partial_failure_reopens_only_unsettled_file() {
    const TEST: &str = "owned_loopback_equal_size_parallel_partial_failure_reopens_only_unsettled_file";
    const CHILD_ENV: &str = "CLOUDSYNC_EQUAL_SIZE_PARTIAL_FAILURE_CHILD";
    let paths = [
        "Root/equal-a.bin",
        "Root/equal-b-fails.bin",
        "Root/equal-c.bin",
    ];
    let failed_path = paths[1];
    let size = 2 * 1024 * 1024 + 137;

    if std::env::var_os(CHILD_ENV).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
            .env(CHILD_ENV, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).expect("UTF-8 equal-size partial failure output");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "equal-size partial failure child failed: {stderr}\n{stdout}");
        let parse_events = |text: &str| {
            text.lines()
                .filter_map(|line| line.strip_prefix("TRANSFER "))
                .map(|line| serde_json::from_str::<Value>(line).expect("typed transfer event"))
                .collect::<Vec<_>>()
        };
        let first = parse_events(marked_output_section(&stdout, "BEGIN_EQUAL_SIZE_PARTIAL_FIRST", "END_EQUAL_SIZE_PARTIAL_FIRST"));
        let reopened = parse_events(marked_output_section(&stdout, "BEGIN_EQUAL_SIZE_PARTIAL_REOPEN", "END_EQUAL_SIZE_PARTIAL_REOPEN"));
        for path in paths {
            let events = first.iter().filter(|event| event["path"].as_str().is_some_and(|value| value.replace('\\', "/") == path)).collect::<Vec<_>>();
            assert!(!events.is_empty(), "missing first-pass transfer for {path}: {first:?}");
            assert_eq!(events[0]["phase"], "start", "missing start for {path}: {events:?}");
            assert_eq!(events[0]["direction"], "upload");
            assert_eq!(events[0]["total_bytes"], json!(size as u64), "equal-size request plan drifted for {path}");
            assert!(events.iter().any(|event| event["phase"] == "progress"
                && event["completed_bytes"].as_u64().is_some_and(|done| done > 0)),
                "missing real byte progress for {path}: {events:?}");
            if path == failed_path {
                assert!(events.iter().any(|event| event["phase"] == "error"), "failed file was not reported as an error: {events:?}");
                assert!(!events.iter().any(|event| event["phase"] == "complete"), "failed file must not be reported as complete: {events:?}");
            } else {
                let complete = events.iter().find(|event| event["phase"] == "complete")
                    .unwrap_or_else(|| panic!("successful sibling did not settle: {events:?}"));
                assert_eq!(complete["completed_bytes"], json!(size as u64));
                assert_eq!(complete["total_bytes"], json!(size as u64));
            }
        }
        let retried = reopened.iter().filter(|event| event["path"].as_str().is_some_and(|value| value.replace('\\', "/") == failed_path)).collect::<Vec<_>>();
        assert!(!retried.is_empty(), "the unresolved file did not retry after reopen: {reopened:?}");
        assert!(retried.iter().any(|event| event["phase"] == "complete"
            && event["completed_bytes"] == json!(size as u64)
            && event["total_bytes"] == json!(size as u64)), "retry did not complete with exact byte totals: {retried:?}");
        for path in [paths[0], paths[2]] {
            assert!(!reopened.iter().any(|event| event["path"].as_str().is_some_and(|value| value.replace('\\', "/") == path)),
                "settled sibling was falsely reported as a new upload after reopen: {reopened:?}");
        }
        return;
    }

    let h = Harness::with_server(MockWps::start_empty_transfer_concurrent());
    state_lock(&h.server.state).current_kso = Some("fixture-fixed".into());
    let contents = [
        synthetic_block_bytes(size, 17),
        synthetic_block_bytes(size, 43),
        synthetic_block_bytes(size, 89),
    ];
    assert!(contents.iter().all(|bytes| bytes.len() == size));
    for (path, bytes) in paths.iter().zip(&contents) { h.write_local(path, bytes); }
    let probe = install_transfer_probe(&h, TransferRoute::Upload, 3, 3, Some("equal-b-fails.bin"));

    println!("BEGIN_EQUAL_SIZE_PARTIAL_FIRST");
    let mut sync = WpsSync::open_owned_sync_fixture(&h.temp, &h.family, &h.server.fixture_listener, OwnedSyncFixture::Reported)
        .expect("open owned reported equal-size WPS fixture");
    sync.set_parallelism(3).unwrap();
    assert!(sync.sync(false).is_err(), "the explicit HTTP 400 must remain visible after all siblings drain");
    println!("END_EQUAL_SIZE_PARTIAL_FIRST");

    let snapshot = probe.snapshot();
    assert_eq!(snapshot.entered, 3, "all same-size files must issue one upload request: {snapshot:?}");
    assert_eq!(snapshot.completed, 3);
    assert_eq!(snapshot.peak_batch, 3, "all three equal-size uploads must overlap: {snapshot:?}");
    assert!(!snapshot.timed_out, "equal-size uploads missed the in-flight barrier: {snapshot:?}");
    assert_eq!(snapshot.names.iter().cloned().collect::<BTreeSet<_>>(), BTreeSet::from([
        "equal-a.bin".to_owned(), "equal-b-fails.bin".to_owned(), "equal-c.bin".to_owned(),
    ]));
    for index in [0usize, 2] {
        let name = paths[index].rsplit('/').next().unwrap();
        assert_eq!(h.server.child(ROOT_ID, name).unwrap().content, contents[index], "successful equal-size sibling content drifted: {name}");
    }
    assert!(h.server.child(ROOT_ID, "equal-b-fails.bin").is_none(), "failed equal-size item must not commit");
    let initial_rows = baseline_rows(&h.state);
    assert!(initial_rows.contains_key(paths[0]) && initial_rows.contains_key(paths[2]));
    assert!(!initial_rows.contains_key(failed_path), "failed item must not acquire a settled baseline");
    assert_eq!(h.server.commits().iter().map(|commit| commit.name.as_str()).collect::<BTreeSet<_>>(),
        BTreeSet::from(["equal-a.bin", "equal-c.bin"]));

    drop(sync);
    state_lock(&h.server.state).transfer_probe = None;
    println!("BEGIN_EQUAL_SIZE_PARTIAL_REOPEN");
    let mut reopened = WpsSync::open_owned_sync_fixture(&h.temp, &h.family, &h.server.fixture_listener, OwnedSyncFixture::Reported)
        .expect("reopen owned reported equal-size WPS fixture");
    reopened.set_parallelism(3).unwrap();
    reopened.sync(false).expect("retry only the unresolved equal-size file");
    println!("END_EQUAL_SIZE_PARTIAL_REOPEN");

    for (path, bytes) in paths.iter().zip(&contents) {
        assert_eq!(h.server.child(ROOT_ID, path.rsplit('/').next().unwrap()).unwrap().content, *bytes,
            "reopened equal-size batch content mismatch for {path}");
    }
    let rows = baseline_rows(&h.state);
    assert!(paths.iter().all(|path| rows.contains_key(*path)), "all files must have settled baselines after the retry");
    let state = state_lock(&h.server.state);
    assert_eq!(state.create_update_bodies.iter().filter(|body| body["name"] == "equal-a.bin").count(), 1,
        "successful first-pass sibling must not be ticketed again");
    assert_eq!(state.create_update_bodies.iter().filter(|body| body["name"] == "equal-c.bin").count(), 1,
        "successful first-pass sibling must not be ticketed again");
    assert_eq!(state.create_update_bodies.iter().filter(|body| body["name"] == "equal-b-fails.bin").count(), 2,
        "only the unresolved item receives a fresh retry ticket");
    assert_eq!(state.commits.iter().filter(|commit| commit.name == "equal-a.bin").count(), 1);
    assert_eq!(state.commits.iter().filter(|commit| commit.name == "equal-c.bin").count(), 1);
    assert_eq!(state.commits.iter().filter(|commit| commit.name == "equal-b-fails.bin").count(), 1);
    assert!(state.protocol_errors.is_empty());
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_parallel_downloads_are_in_flight_for_three_remote_siblings() {
    let h = Harness::with_server(MockWps::start_empty_concurrent());
    let files = [
        ("parallel-a.txt", b"parallel download alpha".to_vec()),
        ("parallel-b.txt", b"parallel download bravo".to_vec()),
        ("parallel-c.txt", b"parallel download charlie".to_vec()),
    ];
    for (name, bytes) in &files { h.server.fixture_add_file(ROOT_ID, name, bytes); }
    let probe = install_transfer_probe(&h, TransferRoute::Download, 3, 3, None);
    let mut sync = h.open();
    sync.set_parallelism(3).unwrap();
    sync.sync(false).unwrap();
    let snapshot = probe.snapshot();
    assert_three_transfer_names(&snapshot, &["parallel-a.txt", "parallel-b.txt", "parallel-c.txt"]);
    assert_eq!(snapshot.peak_batch, 3, "all three GET /blob requests must remain in flight together");
    for (name, bytes) in files { assert_eq!(h.read_local(&format!("Root/{name}")), bytes); }
    assert_eq!(h.server.blob_downloads().len(), 3);
    assert!(h.server.protocol_errors().is_empty());
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_parallel_transfer_limit_two_caps_in_flight_http_batches() {
    let h = Harness::with_server(MockWps::start_empty_transfer_concurrent());
    let files = [
        ("Root/limit-a.txt", b"parallel cap alpha".to_vec()),
        ("Root/limit-b.txt", b"parallel cap bravo".to_vec()),
        ("Root/limit-c.txt", b"parallel cap charlie".to_vec()),
    ];
    for (path, bytes) in &files { h.write_local(path, bytes); }
    let probe = install_transfer_probe(&h, TransferRoute::Upload, 2, 3, None);
    let mut sync = h.open_parallel_no_rapid();
    sync.set_parallelism(2).unwrap();
    sync.sync(false).unwrap();
    let snapshot = probe.snapshot();
    assert_three_transfer_names(&snapshot, &["limit-a.txt", "limit-b.txt", "limit-c.txt"]);
    assert_eq!(snapshot.peak_batch, 2, "the configured two-worker limit must cap HTTP requests in flight");
    assert_eq!(h.server.commits().len(), 3);
    assert!(h.server.protocol_errors().is_empty());
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_three_synthetic_exe_batch_parallel_progress_reopens_quietly() {
    const TEST: &str = "owned_loopback_three_synthetic_exe_batch_parallel_progress_reopens_quietly";
    const CHILD_ENV: &str = "CLOUDSYNC_SYNTHETIC_EXE_BATCH_CHILD";
    let sizes = [21_309usize * 1024, 5_888usize * 1024, 60_231usize * 1024];
    let paths = [
        "Root/arke-0.15.1-setup.exe",
        "Root/VisualStudioSetup.exe",
        "Root/webmux-0.24.1-dev.46-setup-windows.exe",
    ];

    if std::env::var_os(CHILD_ENV).is_none() {
        use std::process::Command;
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
            .env(CHILD_ENV, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).expect("UTF-8 synthetic EXE test output");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "owned synthetic EXE child failed: {stderr}\n{stdout}");
        let events = |text: &str| text.lines().filter_map(|line| line.strip_prefix("TRANSFER "))
            .map(|line| serde_json::from_str::<Value>(line).expect("typed transfer progress event"))
            .collect::<Vec<_>>();
        let first = events(marked_output_section(&stdout, "BEGIN_SYNTHETIC_EXE_FIRST", "END_SYNTHETIC_EXE_FIRST"));
        let reopened_output = marked_output_section(&stdout, "BEGIN_SYNTHETIC_EXE_REOPEN", "END_SYNTHETIC_EXE_REOPEN");
        let reopen = events(reopened_output);
        for (path, size) in paths.iter().zip(sizes) {
            let own = first.iter().filter(|event| event["path"].as_str().is_some_and(|value|
                value.replace('\\', "/") == *path)).collect::<Vec<_>>();
            assert!(!own.is_empty(), "missing upload progress for {path}: {first:?}");
            assert_eq!(own[0]["phase"], "start", "missing start event for {path}: {own:?}");
            assert_eq!(own[0]["direction"], "upload");
            assert_eq!(own[0]["completed_bytes"], 0);
            assert_eq!(own[0]["total_bytes"], json!(size as u64));
            assert!(own.iter().any(|event| event["phase"] == "progress"
                && event["completed_bytes"].as_u64().is_some_and(|done| done > 0)
                && event["total_bytes"] == json!(size as u64)),
                "missing positive actual byte progress for {path}: {own:?}");
            let complete = own.iter().find(|event| event["phase"] == "complete")
                .unwrap_or_else(|| panic!("upload did not settle for {path}: {own:?}"));
            assert_eq!(complete["completed_bytes"], json!(size as u64));
            assert_eq!(complete["total_bytes"], json!(size as u64));
        }
        assert!(reopen.is_empty(), "unchanged reopen must not emit upload progress: {reopen:?}");
        assert!(reopened_output.contains("SYNC OK") || reopened_output.contains("SYNC SUMMARY"),
            "unchanged reopen did not settle cleanly: {stdout}");
        return;
    }

    // These are inert, deterministic byte arrays with .exe filenames only;
    // nothing is downloaded, parsed, or executed as a Windows program.
    let h = Harness::with_server(MockWps::start_empty_transfer_concurrent());
    let contents = [
        synthetic_block_bytes(sizes[0], 31),
        synthetic_block_bytes(sizes[1], 47),
        synthetic_block_bytes(sizes[2], 59),
    ];
    for (path, bytes) in paths.iter().zip(&contents) { h.write_local(path, bytes); }
    {
        let mut state = state_lock(&h.server.state);
        state.block_max_parts = 4;
        state.current_kso = Some("fixture-fixed".into());
        for index in [0usize, 2] {
            let name = paths[index].rsplit('/').next().unwrap().to_owned();
            let bytes = Arc::new(contents[index].clone());
            state.block_precomputed_samples.insert(name, Arc::new(PrecomputedBlockSample {
                sha1: sha1_hex(bytes.as_slice()),
                sha256: sha256_hex(bytes.as_slice()),
                bytes,
            }));
        }
    }
    let (_, arke_parts) = block_test_geometry_with_max_parts(sizes[0] as u64, 4).unwrap();
    let (_, webmux_parts) = block_test_geometry_with_max_parts(sizes[2] as u64, 4).unwrap();
    assert_eq!(arke_parts, 3);
    assert_eq!(webmux_parts, 4);
    let probe = TransferProbe::upload_ticket_batch(&[
        "arke-0.15.1-setup.exe part 1",
        "VisualStudioSetup.exe",
        "webmux-0.24.1-dev.46-setup-windows.exe part 1",
        "webmux-0.24.1-dev.46-setup-windows.exe part 2",
    ]);
    state_lock(&h.server.state).transfer_probe = Some(probe.clone());
    let defaults = cloudsync::transfer::limits();
    assert_eq!(defaults.files, 4, "the test intentionally exercises default file parallelism");
    assert_eq!(defaults.threads_for(sizes[0] as u64), 1);
    assert_eq!(defaults.threads_for(sizes[2] as u64), 2,
        "60,231 KiB uses the unmodified default per-file worker schedule");

    println!("BEGIN_SYNTHETIC_EXE_FIRST");
    let mut sync = WpsSync::open_owned_sync_fixture(&h.temp, &h.family, &h.server.fixture_listener, OwnedSyncFixture::Reported)
        .expect("open owned reported WPS loopback fixture");
    sync.sync(false).expect("first synthetic EXE batch upload");
    println!("END_SYNTHETIC_EXE_FIRST");

    let snapshot = probe.snapshot();
    let expected_names = [
        "arke-0.15.1-setup.exe part 1", "arke-0.15.1-setup.exe part 2", "arke-0.15.1-setup.exe part 3",
        "VisualStudioSetup.exe",
        "webmux-0.24.1-dev.46-setup-windows.exe part 1", "webmux-0.24.1-dev.46-setup-windows.exe part 2",
        "webmux-0.24.1-dev.46-setup-windows.exe part 3", "webmux-0.24.1-dev.46-setup-windows.exe part 4",
    ].into_iter().map(str::to_owned).collect::<BTreeSet<_>>();
    assert_eq!(snapshot.entered, expected_names.len(), "every direct/multipart request was observed: {snapshot:?}");
    assert_eq!(snapshot.completed, expected_names.len(), "all in-flight uploads drained: {snapshot:?}");
    assert_eq!(snapshot.names.iter().cloned().collect::<BTreeSet<_>>(), expected_names,
        "the request paths must map to all three exact EXE names and expected part numbers");
    assert!(!snapshot.timed_out, "upload ticket requests did not overlap in one batch: {snapshot:?}");
    assert_eq!(snapshot.peak_batch, 4, "three file tickets plus two webmux part tickets must overlap: {snapshot:?}");
    let barrier_names = snapshot.barrier_names.iter().map(String::as_str).collect::<BTreeSet<_>>();
    assert_eq!(barrier_names, BTreeSet::from([
        "arke-0.15.1-setup.exe part 1", "VisualStudioSetup.exe",
        "webmux-0.24.1-dev.46-setup-windows.exe part 1", "webmux-0.24.1-dev.46-setup-windows.exe part 2",
    ]), "the first simultaneous control-plane batch must include both webmux parts and both sibling files");

    for (path, bytes) in paths.iter().zip(&contents) {
        assert_eq!(h.server.child(ROOT_ID, path.rsplit('/').next().unwrap()).unwrap().content, *bytes,
            "remote content must equal the deterministic local bytes for {path}");
        assert_eq!(h.read_local(path), *bytes);
    }
    {
        let state = state_lock(&h.server.state);
        assert_eq!(state.block_create_bodies.len(), 2);
        let created = state.block_create_bodies.iter().map(|body| body["name"].as_str().unwrap()).collect::<BTreeSet<_>>();
        assert_eq!(created, BTreeSet::from(["arke-0.15.1-setup.exe", "webmux-0.24.1-dev.46-setup-windows.exe"]));
        for name in ["arke-0.15.1-setup.exe", "webmux-0.24.1-dev.46-setup-windows.exe"] {
            let body = state.block_create_bodies.iter().find(|body| body["name"] == name).unwrap();
            let expected = state.block_precomputed_samples.get(name).unwrap();
            assert_eq!(body["hash"], expected.sha1, "block create source digest must match the precomputed synthetic bytes for {name}");
        }
        assert_eq!(state.block_part_uploads.len(), arke_parts as usize + webmux_parts as usize);
        assert_eq!(state.block_merge_uploads.len(), 2);
        assert_eq!(state.create_update_bodies.len(), 1, "5,888 KiB VisualStudioSetup.exe stays on direct upload");
        assert_eq!(state.commits.len(), 3);
        for (path, bytes) in paths.iter().zip(&contents) {
            assert_eq!(state.commits.iter().filter(|commit| commit.name == path.rsplit('/').next().unwrap()).count(), 1);
            assert!(baseline_rows(&h.state).get(*path).is_some_and(|row| row["size"] == json!(bytes.len() as u64)),
                "verified baseline must settle the exact byte count for {path}");
        }
        assert!(state.protocol_errors.is_empty(), "synthetic upload protocol errors: {:?}", state.protocol_errors);
    }
    let prior = {
        let state = state_lock(&h.server.state);
        (state.block_create_bodies.len(), state.block_part_uploads.len(), state.block_merge_uploads.len(),
            state.create_update_bodies.len(), state.commits.len())
    };
    drop(sync);
    println!("BEGIN_SYNTHETIC_EXE_REOPEN");
    let mut reopened = WpsSync::open_owned_sync_fixture(&h.temp, &h.family, &h.server.fixture_listener, OwnedSyncFixture::Reported)
        .expect("reopen owned reported WPS loopback fixture");
    reopened.sync(false).expect("unchanged synthetic EXE batch reopen");
    println!("END_SYNTHETIC_EXE_REOPEN");
    let state = state_lock(&h.server.state);
    assert_eq!((state.block_create_bodies.len(), state.block_part_uploads.len(), state.block_merge_uploads.len(),
        state.create_update_bodies.len(), state.commits.len()), prior,
        "reopen must not re-ticket, re-upload, merge, or commit unchanged EXEs");
    assert_eq!(probe.snapshot().entered, expected_names.len(), "reopen must issue no further upload requests");
    assert!(state.protocol_errors.is_empty());
}

#[cfg(feature = "owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_extension_rules_map_file_names_only_and_survive_rename_reopen() {
    use cloudsync::extension_rules::SuffixRules;

    let h = Harness::with_server(MockWps::start_empty_transfer_concurrent());
    state_lock(&h.server.state).current_kso = Some("fixture-fixed".into());
    h.write_local("Root/Package.EXE/inside.txt", b"folder stays literal");
    h.write_local("Root/x.EXE", b"extension mapped content");
    h.write_local("Root/setup.MSI", b"second mapped extension");

    let mut sync = h.open_parallel_no_rapid();
    sync.set_extension_rules(SuffixRules::parse("exe=csy,msi=csy").unwrap()).unwrap();
    sync.sync(false).expect("upload through extension mapping");

    let folder = h.server.child(ROOT_ID, "Package.EXE").expect("folder name must stay literal");
    assert!(folder.is_folder);
    assert_eq!(h.server.child(folder.id, "inside.txt").unwrap().content, b"folder stays literal");
    assert_eq!(h.server.child(ROOT_ID, "x.EXE.csy").unwrap().content, b"extension mapped content");
    assert_eq!(h.server.child(ROOT_ID, "setup.MSI.csy").unwrap().content, b"second mapped extension");
    assert!(h.server.child(ROOT_ID, "x.EXE").is_none());

    std::fs::rename(h.root.join("Root/x.EXE"), h.root.join("Root/y.EXE")).unwrap();
    sync.sync(false).expect("renamed mapped file should settle");
    assert!(h.server.child(ROOT_ID, "x.EXE.csy").is_none(), "old mapped name should be removed after a local rename");
    assert_eq!(h.server.child(ROOT_ID, "y.EXE.csy").unwrap().content, b"extension mapped content");
    let creates_before_reopen = state_lock(&h.server.state).create_update_bodies.len();
    drop(sync);

    let mut reopened = h.open_parallel_no_rapid();
    reopened.set_extension_rules(SuffixRules::parse("exe=csy,msi=csy").unwrap()).unwrap();
    reopened.sync(false).expect("unchanged mapped name should settle on reopen");
    assert_eq!(state_lock(&h.server.state).create_update_bodies.len(), creates_before_reopen,
        "reopen must not issue another upload ticket for the mapped file");

    let escaped = Harness::with_server(MockWps::start_empty_transfer_concurrent());
    state_lock(&escaped.server.state).current_kso = Some("fixture-fixed".into());
    escaped.write_local("Root/x.EXE", b"mapped file");
    escaped.write_local("Root/x.EXE.csy", b"literal extension-like name");
    let mut mapped = escaped.open_parallel_no_rapid();
    mapped.set_extension_rules(SuffixRules::parse("exe=csy").unwrap()).unwrap();
    mapped.sync(false).expect("literal extension-like names should escape reversibly");
    assert_eq!(escaped.server.child(ROOT_ID, "x.EXE.csy").unwrap().content, b"mapped file");
    assert_eq!(escaped.server.child(ROOT_ID, "x.EXE.csy.csy").unwrap().content, b"literal extension-like name");
    let escaped_tickets = state_lock(&escaped.server.state).create_update_bodies.len();
    drop(mapped);
    let mut escaped_reopen = escaped.open_parallel_no_rapid();
    escaped_reopen.set_extension_rules(SuffixRules::parse("exe=csy").unwrap()).unwrap();
    escaped_reopen.sync(false).expect("both escaped names should remain stable on reopen");
    assert_eq!(state_lock(&escaped.server.state).create_update_bodies.len(), escaped_tickets,
        "reopen must not resubmit either escaped file");

    let conflicting_remote = Harness::with_server(MockWps::start_empty_transfer_concurrent());
    state_lock(&conflicting_remote.server.state).current_kso = Some("fixture-fixed".into());
    conflicting_remote.server.fixture_add_file(ROOT_ID, "x.EXE", b"unmapped remote name");
    conflicting_remote.server.fixture_add_file(ROOT_ID, "x.EXE.csy", b"mapped remote name");
    let mut blocked = conflicting_remote.open_parallel_no_rapid();
    blocked.set_extension_rules(SuffixRules::parse("exe=csy").unwrap()).unwrap();
    assert!(blocked.sync(false).is_err(), "remote names that project to one logical path must be rejected");
    assert_eq!(conflicting_remote.server.child(ROOT_ID, "x.EXE").unwrap().content, b"unmapped remote name");
    assert_eq!(conflicting_remote.server.child(ROOT_ID, "x.EXE.csy").unwrap().content, b"mapped remote name");
    assert!(conflicting_remote.server.commits().is_empty(), "remote projection conflict must not publish a write");
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn wps_shorthand_clsy_extension_rules_and_extension_only_dotfiles_sync() {
    let h = Harness::with_server(MockWps::start_empty_transfer_concurrent());
    state_lock(&h.server.state).current_kso = Some("fixture-fixed".into());
    h.write_local("Root/.config", b"dot config bytes");
    h.write_local("Root/.jpg", b"dot jpg bytes");
    h.write_local("Root/.cloudsync-tmp", b"internal staging stays local");
    h.write_local("Root/tool.EXE", b"shorthand clsy payload");
    h.write_local("Root/新建文件夹/29_2022级研究生新生入学同意报到通知.pdf", b"cjk folder bytes");
    let mut sync = h.open_parallel_no_rapid();
    sync.set_extension_rules(cloudsync::extension_rules::SuffixRules::parse("exe").unwrap()).unwrap();
    sync.sync(false).expect("sync shorthand clsy and extension-only dotfiles");
    assert_eq!(h.server.child(ROOT_ID, "_csdot_.config").unwrap().content, b"dot config bytes");
    assert_eq!(h.server.child(ROOT_ID, "_csdot_.jpg").unwrap().content, b"dot jpg bytes");
    assert!(h.server.child(ROOT_ID, ".config").is_none());
    assert!(h.server.child(ROOT_ID, ".jpg").is_none());
    assert!(h.server.child(ROOT_ID, ".cloudsync-tmp").is_none(), "reserved .cloudsync-* must stay excluded");
    assert_eq!(h.server.child(ROOT_ID, "tool.EXE.clsy").unwrap().content, b"shorthand clsy payload");
    assert!(h.server.child(ROOT_ID, "tool.EXE").is_none());
    let cjk_dir = h.server.child(ROOT_ID, "新建文件夹").expect("cjk folder synced");
    assert_eq!(h.server.child(cjk_dir.id, "29_2022级研究生新生入学同意报到通知.pdf").unwrap().content, b"cjk folder bytes");

    // Rename an extension-only dotfile and confirm it settles cleanly.
    std::fs::rename(h.root.join("Root/.config"), h.root.join("Root/.env")).unwrap();
    sync.sync(false).expect("rename dotfile");
    assert!(h.server.child(ROOT_ID, "_csdot_.config").is_none());
    assert_eq!(h.server.child(ROOT_ID, "_csdot_.env").unwrap().content, b"dot config bytes");
    let creates_before = state_lock(&h.server.state).create_update_bodies.len();
    drop(sync);
    let mut reopened = h.open_parallel_no_rapid();
    reopened.set_extension_rules(cloudsync::extension_rules::SuffixRules::parse("exe").unwrap()).unwrap();
    reopened.sync(false).expect("reopen dotfile + clsy must stay settled");
    assert_eq!(state_lock(&h.server.state).create_update_bodies.len(), creates_before);
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn wps_dynamic_preprocessor_toggle_preserves_existing_files() {
    use wps365_sdk::transform::{zstd_decompress, CompressModeV2, RcloneCrypt, CRYPT_MAGIC};
    let h = Harness::with_server(MockWps::start_empty_transfer_concurrent());
    state_lock(&h.server.state).current_kso = Some("fixture-fixed".into());

    // Phase 1: sync plaintext files (including extension-only dotfile).
    let plain_a = b"legacy plaintext file a".to_vec();
    let plain_dot = b"legacy dotfile config".to_vec();
    h.write_local("Root/a.txt", &plain_a);
    h.write_local("Root/.config", &plain_dot);
    {
        let mut s = h.open_parallel_no_rapid();
        s.sync(false).expect("phase 1 plaintext sync");
    }
    assert_eq!(h.server.child(ROOT_ID, "a.txt").unwrap().content, plain_a);
    assert_eq!(h.server.child(ROOT_ID, "_csdot_.config").unwrap().content, plain_dot);

    // Phase 2: enable zstd + crypt on the SAME workspace & existing wps-sync.db.
    let mut on_cfg = h.config.clone();
    on_cfg.options.insert("transform_compress".into(), "zstd".into());
    on_cfg.options.insert("transform_encrypt".into(), "true".into());
    on_cfg.options.insert("transform_crypt_password".into(), "dynamic-toggle-key-1234".into());
    let plain_b = b"dynamic encrypted zstd payload; ".repeat(200);
    h.write_local("Root/b.txt", &plain_b);
    let creates_before_b = state_lock(&h.server.state).create_update_bodies.len();
    {
        let mut s = WpsSync::open_owned_sync_fixture(
            &h.temp,
            &h.family,
            &h.server.fixture_listener,
            OwnedSyncFixture::Transform(&on_cfg),
        )
        .expect("reopen existing workspace with transforms enabled must NOT fail TransformMismatch");
        s.sync(false).expect("phase 2 encrypted upload");
    }
    let node_b = h.server.child(ROOT_ID, "b.txt").expect("uploaded b.txt");
    assert!(node_b.content.starts_with(CRYPT_MAGIC), "b.txt must be encrypted on WPS");
    let crypt = RcloneCrypt::new("dynamic-toggle-key-1234", None).unwrap();
    let mut inner = Vec::new();
    crypt.decrypt(&node_b.content[..], &mut inner).unwrap();
    let (codec, inner_zstd) = stored_frame(&inner);
    assert_eq!(codec, CompressModeV2::Zstd);
    let mut dec_b = Vec::new();
    zstd_decompress(inner_zstd, &mut dec_b).unwrap();
    assert_eq!(dec_b, plain_b);
    assert_eq!(
        state_lock(&h.server.state).create_update_bodies.len(),
        creates_before_b + 1,
        "only b.txt should upload; a.txt and .config must stay untouched"
    );

    // Phase 3: toggle transforms OFF (keeping crypt key) on the SAME workspace.
    let mut off_cfg = h.config.clone();
    off_cfg.options.insert("transform_compress".into(), "off".into());
    off_cfg.options.insert("transform_encrypt".into(), "false".into());
    off_cfg.options.insert("transform_crypt_password".into(), "dynamic-toggle-key-1234".into());
    let plain_c = b"post-toggle plaintext file c".to_vec();
    h.write_local("Root/c.txt", &plain_c);
    {
        let mut s = WpsSync::open_owned_sync_fixture(
            &h.temp,
            &h.family,
            &h.server.fixture_listener,
            OwnedSyncFixture::Transform(&off_cfg),
        )
        .expect("reopen with transforms toggled OFF (key kept) must succeed");
        s.sync(false).expect("phase 3 plaintext upload");
    }
    assert_eq!(h.server.child(ROOT_ID, "c.txt").unwrap().content, plain_c);
    assert!(h.server.child(ROOT_ID, "b.txt").unwrap().content.starts_with(CRYPT_MAGIC));

    // Phase 4: changing to a DIFFERENT crypt password while encrypted rows exist MUST fail closed.
    let mut bad_key_cfg = on_cfg.clone();
    bad_key_cfg.options.insert("transform_crypt_password".into(), "WRONG-different-key-9999".into());
    {
        let res = WpsSync::open_owned_sync_fixture(
            &h.temp,
            &h.family,
            &h.server.fixture_listener,
            OwnedSyncFixture::Transform(&bad_key_cfg),
        );
        assert!(res.is_err(), "changing active encryption key with existing encrypted rows must fail closed");
    }
}

#[cfg(feature = "owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_dotfile_compat_escapes_and_bypasses_403() {
    let h = Harness::with_server(MockWps::start_empty_transfer_concurrent());
    {
        let mut st = state_lock(&h.server.state);
        st.current_kso = Some("fixture-fixed".into());
        st.reject_dotfile_names = true;
    }
    h.write_local("Root/.config", b"dot config 403 bypass");
    h.write_local("Root/.jpg", b"dot jpg 403 bypass");
    h.write_local("Root/_csdot_.jpg", b"literal prefixed dotfile");

    let mut sync = h.open_parallel_no_rapid();
    sync.sync(false).expect("dotfiles must upload cleanly under _csdot_ prefix even when server returns 403 for leading dots");

    assert!(h.server.child(ROOT_ID, ".config").is_none());
    assert!(h.server.child(ROOT_ID, ".jpg").is_none());
    assert_eq!(h.server.child(ROOT_ID, "_csdot_.config").unwrap().content, b"dot config 403 bypass");
    assert_eq!(h.server.child(ROOT_ID, "_csdot_.jpg").unwrap().content, b"dot jpg 403 bypass");
    assert_eq!(h.server.child(ROOT_ID, "_csdot__csdot_.jpg").unwrap().content, b"literal prefixed dotfile");

    // Reopen and confirm zero duplicate uploads and exact logical restoration.
    let creates_before = state_lock(&h.server.state).create_update_bodies.len();
    drop(sync);
    let mut reopened = h.open_parallel_no_rapid();
    reopened.sync(false).expect("reopen dotfile compat workspace");
    assert_eq!(state_lock(&h.server.state).create_update_bodies.len(), creates_before);

    // Deleting local file and re-downloading from server restores exact logical names.
    std::fs::remove_file(h.root.join("Root/.config")).unwrap();
    let h2 = Harness::with_server(MockWps::start_empty_transfer_concurrent());
    {
        let mut st = state_lock(&h2.server.state);
        st.current_kso = Some("fixture-fixed".into());
        st.reject_dotfile_names = true;
    }
    h2.server.fixture_add_file(ROOT_ID, "_csdot_.config", b"remote dot config");
    h2.server.fixture_add_file(ROOT_ID, "_csdot__csdot_.jpg", b"remote literal prefixed");
    let mut dl = h2.open_parallel_no_rapid();
    dl.sync(false).expect("download escaped dotfiles");
    assert_eq!(std::fs::read(h2.root.join("Root/.config")).unwrap(), b"remote dot config");
    assert_eq!(std::fs::read(h2.root.join("Root/_csdot_.jpg")).unwrap(), b"remote literal prefixed");
}

#[cfg(feature = "owned-wps-loopback-fixture")]
fn write_storage_json(path: &Path, cfg: &Config) {
    let json = serde_json::json!({
        "backend": cfg.backend,
        "processor_family":cfg.processor_family,
        "options": cfg.options,
        "credentials": cfg.credentials,
    });
    std::fs::write(path, serde_json::to_vec_pretty(&json).unwrap()).unwrap();
}

#[cfg(feature = "owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_live_hot_reload_folder_rule_existing_and_empty() {
    use wps365_sdk::transform::{zstd_decompress, CompressModeV2};

    let h = Harness::with_server(MockWps::start_empty_transfer_concurrent());
    state_lock(&h.server.state).current_kso = Some("fixture-fixed".into());

    let cfg_path = h.temp.path().join("wps-storage.json");
    let mut cfg = h.config.clone();
    write_storage_json(&cfg_path, &cfg);

    let legacy_plain = b"existing plaintext before rule ".repeat(40);
    h.write_local("Root/Existing/old.txt", &legacy_plain);
    std::fs::create_dir_all(h.root.join("Root/Empty")).unwrap();

    let mut sync = h.open_parallel_no_rapid();
    sync.set_storage_config_path(cfg_path.clone());
    sync.sync(false).expect("initial plaintext sync");
    let existing_dir = h.server.child(ROOT_ID, "Existing").expect("Existing dir");
    let empty_dir = h.server.child(ROOT_ID, "Empty").expect("Empty dir");
    assert_eq!(h.server.child(existing_dir.id, "old.txt").unwrap().content, legacy_plain);
    let creates_before = state_lock(&h.server.state).create_update_bodies.len();

    // Hot-reload zstd folder rules on BOTH existing non-empty and initially empty folders WITHOUT reopening.
    let rules = serde_json::json!([
        {"kind":"directory","path":"Root/Existing","patch":{"compress":"zstd"}},
        {"kind":"directory","path":"Root/Empty","patch":{"compress":"zstd"}}
    ]);
    cfg.options.insert("transform_rules".into(), rules.to_string());
    write_storage_json(&cfg_path, &cfg);
    std::fs::write(h.state.join("policy.reload"), b"1").unwrap();

    let new_existing = b"new file in existing folder after hot-reload; ".repeat(60);
    let new_empty = b"new file in empty folder after hot-reload; ".repeat(60);
    h.write_local("Root/Existing/new.txt", &new_existing);
    h.write_local("Root/Empty/first.txt", &new_empty);

    sync.sync(false).expect("hot-reloaded sync without reconnect");

    // Pre-existing file MUST NOT be automatically re-uploaded.
    assert_eq!(h.server.child(existing_dir.id, "old.txt").unwrap().content, legacy_plain);
    assert_eq!(
        state_lock(&h.server.state).create_update_bodies.len(),
        creates_before + 2,
        "only the 2 new files should upload; old.txt must stay untouched"
    );

    let uploaded_existing = h.server.child(existing_dir.id, "new.txt").unwrap().content;
    let uploaded_empty = h.server.child(empty_dir.id, "first.txt").unwrap().content;
    let (codec, frame_existing) = stored_frame(&uploaded_existing);
    assert_eq!(codec, CompressModeV2::Zstd, "new file in existing folder must be zstd-compressed");
    let (codec, frame_empty) = stored_frame(&uploaded_empty);
    assert_eq!(codec, CompressModeV2::Zstd, "new file in empty folder must be zstd-compressed");

    let mut dec1 = Vec::new();
    zstd_decompress(frame_existing, &mut dec1).unwrap();
    assert_eq!(dec1, new_existing);
    let mut dec2 = Vec::new();
    zstd_decompress(frame_empty, &mut dec2).unwrap();
    assert_eq!(dec2, new_empty);
}

#[cfg(feature = "owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_file_reconcile_debounce_and_undo_cancel() {
    use std::time::{SystemTime, UNIX_EPOCH};
    use wps365_sdk::transform::{zstd_decompress, CompressModeV2};

    let h = Harness::with_server(MockWps::start_empty_transfer_concurrent());
    state_lock(&h.server.state).current_kso = Some("fixture-fixed".into());
    let cfg_path = h.temp.path().join("wps-storage.json");
    let mut cfg = h.config.clone();
    write_storage_json(&cfg_path, &cfg);

    let payload = b"single file debounced preprocessor payload; ".repeat(60);
    h.write_local("Root/target.txt", &payload);

    let mut sync = h.open_parallel_no_rapid();
    sync.set_storage_config_path(cfg_path.clone());
    sync.sync(false).expect("initial plaintext sync");
    assert_eq!(h.server.child(ROOT_ID, "target.txt").unwrap().content, payload);
    let creates_after_init = state_lock(&h.server.state).create_update_bodies.len();

    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    // Step 1: enable zstd on Root/target.txt with a future deadline (+30s) -> MUST NOT re-upload yet.
    cfg.options.insert(
        "transform_rules".into(),
        serde_json::json!([{"kind":"file","path":"Root/target.txt","patch":{"compress":"zstd"}}]).to_string(),
    );
    write_storage_json(&cfg_path, &cfg);
    std::fs::write(h.state.join("policy.reload"), b"1").unwrap();
    std::fs::write(
        h.state.join("preprocessor-reconcile.json"),
        serde_json::json!([{"path":"Root/target.txt","kind":"file","not_before_unix":now + 30,"requested_at_unix":1}]).to_string(),
    ).unwrap();
    sync.sync(false).expect("sync before debounce deadline");
    assert_eq!(state_lock(&h.server.state).create_update_bodies.len(), creates_after_init,
        "must not re-upload before 30s debounce deadline");

    // Step 2: undo rule back to off and mark job due -> MUST NOT re-upload (no codec mismatch).
    cfg.options.remove("transform_rules");
    write_storage_json(&cfg_path, &cfg);
    std::fs::write(h.state.join("policy.reload"), b"2").unwrap();
    std::fs::write(
        h.state.join("preprocessor-reconcile.json"),
        serde_json::json!([{"path":"Root/target.txt","kind":"file","not_before_unix":0,"requested_at_unix":2}]).to_string(),
    ).unwrap();
    sync.sync(false).expect("sync after undo");
    assert_eq!(state_lock(&h.server.state).create_update_bodies.len(), creates_after_init,
        "reverting rule before deadline must cancel re-upload");
    assert_eq!(h.server.child(ROOT_ID, "target.txt").unwrap().content, payload);

    // Step 3: re-enable zstd and let job expire -> MUST re-upload with zstd magic.
    cfg.options.insert(
        "transform_rules".into(),
        serde_json::json!([{"kind":"file","path":"Root/target.txt","patch":{"compress":"zstd"}}]).to_string(),
    );
    write_storage_json(&cfg_path, &cfg);
    std::fs::write(h.state.join("policy.reload"), b"3").unwrap();
    std::fs::write(
        h.state.join("preprocessor-reconcile.json"),
        serde_json::json!([{"path":"Root/target.txt","kind":"file","not_before_unix":0,"requested_at_unix":3}]).to_string(),
    ).unwrap();
    sync.sync(false).expect("sync when debounced file job is due");
    assert_eq!(state_lock(&h.server.state).create_update_bodies.len(), creates_after_init + 1,
        "due mismatched file job must trigger exactly one re-upload");
    let compressed = h.server.child(ROOT_ID, "target.txt").unwrap().content;
    let (codec, frame) = stored_frame(&compressed);
    assert_eq!(codec, CompressModeV2::Zstd, "re-uploaded blob must be zstd-compressed");
    let mut dec = Vec::new();
    zstd_decompress(frame, &mut dec).unwrap();
    assert_eq!(dec, payload);
}

#[cfg(feature = "owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_directory_reconcile_now_only_mismatched() {
    use wps365_sdk::transform::{zstd_decompress, CompressModeV2};

    let h = Harness::with_server(MockWps::start_empty_transfer_concurrent());
    state_lock(&h.server.state).current_kso = Some("fixture-fixed".into());
    let cfg_path = h.temp.path().join("wps-storage.json");
    let mut cfg = h.config.clone();
    write_storage_json(&cfg_path, &cfg);

    let legacy_bytes = b"legacy uncompressed doc inside folder; ".repeat(60);
    let fresh_bytes = b"fresh already compressed doc inside folder; ".repeat(60);
    h.write_local("Root/Docs/old.txt", &legacy_bytes);

    let mut sync = h.open_parallel_no_rapid();
    sync.set_storage_config_path(cfg_path.clone());
    sync.sync(false).expect("initial sync of legacy file");
    let docs_dir = h.server.child(ROOT_ID, "Docs").expect("Docs folder");
    assert_eq!(h.server.child(docs_dir.id, "old.txt").unwrap().content, legacy_bytes);

    // Enable zstd on Root/Docs and add fresh.txt (old.txt stays plaintext).
    cfg.options.insert(
        "transform_rules".into(),
        serde_json::json!([{"kind":"directory","path":"Root/Docs","patch":{"compress":"zstd"}}]).to_string(),
    );
    write_storage_json(&cfg_path, &cfg);
    std::fs::write(h.state.join("policy.reload"), b"1").unwrap();
    h.write_local("Root/Docs/fresh.txt", &fresh_bytes);
    sync.sync(false).expect("sync fresh file under zstd rule");
    assert_eq!(stored_frame(&h.server.child(docs_dir.id, "fresh.txt").unwrap().content).0, CompressModeV2::Zstd);
    assert_eq!(h.server.child(docs_dir.id, "old.txt").unwrap().content, legacy_bytes);

    // Enqueue immediate directory reconcile-now -> ONLY old.txt must re-upload.
    let creates_before = state_lock(&h.server.state).create_update_bodies.len();
    std::fs::write(
        h.state.join("preprocessor-reconcile.json"),
        serde_json::json!([{"path":"Root/Docs","kind":"directory","not_before_unix":0,"requested_at_unix":10}]).to_string(),
    ).unwrap();
    sync.sync(false).expect("directory reconcile-now pass");
    assert_eq!(
        state_lock(&h.server.state).create_update_bodies.len(),
        creates_before + 1,
        "reconcile-now must re-upload ONLY mismatched old.txt, never fresh.txt"
    );
    let old_after = h.server.child(docs_dir.id, "old.txt").unwrap().content;
    let (codec, frame) = stored_frame(&old_after);
    assert_eq!(codec, CompressModeV2::Zstd, "reconciled old.txt must be zstd-compressed");
    let mut dec = Vec::new();
    zstd_decompress(frame, &mut dec).unwrap();
    assert_eq!(dec, legacy_bytes);
}

#[cfg(feature = "owned-wps-loopback-fixture")]
#[test]
fn owned_loopback_reopen_with_transform_rules_and_options_valid() {
    use wps365_sdk::transform::{zstd_decompress, CompressModeV2};

    let h = Harness::with_server(MockWps::start_empty_transfer_concurrent());
    state_lock(&h.server.state).current_kso = Some("fixture-fixed".into());
    let cfg_path = h.temp.path().join("wps-storage.json");
    let mut cfg = h.config.clone();
    write_storage_json(&cfg_path, &cfg);
    let rules = serde_json::json!([
        {"kind":"directory","path":"Root/Compressed","patch":{"compress":"zstd"}}
    ]);
    cfg.options.insert("transform_rules".into(), rules.to_string());

    // Cold option parsing MUST accept valid non-empty transform_rules (regression for options-invalid loop).
    let parsed_opts = cloudsync::wps::WpsSyncOptions::from_config(&cfg)
        .expect("WPS Options::from_config must accept valid non-empty transform_rules");
    assert_eq!(parsed_opts.scope, "folders");

    // Step 1: Open, hot-reload transform_rules from disk, sync one compressed and one plain file.
    let compressed_payload = b"compressed across reopen payload; ".repeat(60);
    let plain_payload = b"plain sibling payload; ".repeat(30);
    h.write_local("Root/Compressed/a.txt", &compressed_payload);
    h.write_local("Root/plain.txt", &plain_payload);

    let mut sync = h.open_parallel_no_rapid();
    sync.set_storage_config_path(cfg_path.clone());
    write_storage_json(&cfg_path, &cfg);
    std::fs::write(h.state.join("policy.reload"), b"1").unwrap();
    sync.sync(false).expect("first sync with active transform_rules");
    let comp_dir = h.server.child(ROOT_ID, "Compressed").expect("Compressed dir");
    let remote_a = h.server.child(comp_dir.id, "a.txt").unwrap().content;
    let (codec, body_a) = stored_frame(&remote_a);
    assert_eq!(codec, CompressModeV2::Zstd, "a.txt must be zstd-compressed");
    let mut dec = Vec::new();
    zstd_decompress(body_a, &mut dec).unwrap();
    assert_eq!(dec, compressed_payload);
    assert_eq!(h.server.child(ROOT_ID, "plain.txt").unwrap().content, plain_payload);

    let creates_after_first = state_lock(&h.server.state).create_update_bodies.len();
    drop(sync);

    // Step 2: Reopen WpsSync cleanly with transform_rules persisted on disk; unchanged files must NOT re-upload.
    let mut base_cfg = h.config.clone();
    base_cfg.options.remove("transform_rules");
    write_storage_json(&cfg_path, &base_cfg);
    let mut reopened = h.open_parallel_no_rapid();
    reopened.set_storage_config_path(cfg_path.clone());
    write_storage_json(&cfg_path, &cfg);
    std::fs::write(h.state.join("policy.reload"), b"1").unwrap();
    reopened.sync(false).expect("reopen sync with persisted transform_rules");
    assert_eq!(
        state_lock(&h.server.state).create_update_bodies.len(),
        creates_after_first,
        "reopen must not re-upload unchanged files"
    );

    // Step 3: Download a new compressed file into a fresh local path after deleting locally (Wait: disable delete_remote in Harness? Harness sets delete_remote=false).
    let comp_payload_2 = b"second compressed file after reopen; ".repeat(60);
    h.write_local("Root/Compressed/b.txt", &comp_payload_2);
    reopened.sync(false).expect("upload second compressed file after reopen");
    let remote_b = h.server.child(comp_dir.id, "b.txt").unwrap().content;
    let (codec, body_b) = stored_frame(&remote_b);
    assert_eq!(codec, CompressModeV2::Zstd, "b.txt must also be zstd-compressed after reopen");
    dec.clear();
    zstd_decompress(body_b, &mut dec).unwrap();
    assert_eq!(dec, comp_payload_2);

    // Step 4: Verify auto_repair_storage_config leaves valid transform_rules untouched.
    let mut cfg_copy = cfg.clone();
    let repairs = cloudsync::sync_autorepair::auto_repair_storage_config(&cfg_path, Some(&h.state), &mut cfg_copy).unwrap();
    assert!(repairs.is_empty(), "valid transform_rules must not be modified by auto_repair: {repairs:?}");
}

#[cfg(all(windows, feature = "owned-wps-loopback-fixture"))]
#[test]
fn owned_loopback_plain_upload_no_fsha_and_flexible_verify_with_transforms() {
    use cloudsync::sync_protocol::EventKind;
    const TEST: &str = "owned_loopback_plain_upload_no_fsha_and_flexible_verify_with_transforms";
    if !wps_repair_pipe::child(TEST) {
        return;
    }
    let h = Harness::with_server(MockWps::start_empty_transfer_concurrent());
    state_lock(&h.server.state).current_kso = Some("fixture-fixed".into());
    state_lock(&h.server.state).empty_checksum_target = Some("plain-no-fsha.txt".into());

    let cfg_path = h.temp.path().join("wps-storage-v11.json");
    let mut cfg = h.config.clone();
    let rules = serde_json::json!([
        {"kind":"directory","path":"Root/Compressed","patch":{"compress":"zstd"}}
    ]);
    cfg.options.insert("transform_rules".into(), rules.to_string());
    write_storage_json(&cfg_path, &cfg);

    let plain_bytes = b"plain file uploaded when another folder compresses and fsha omitted";
    h.write_local("Root/plain-no-fsha.txt", plain_bytes);
    let comp_bytes = b"compressed folder keeps transform_active true; ".repeat(40);
    h.write_local("Root/Compressed/item.txt", &comp_bytes);

    // 1. Plain upload MUST succeed via bounded readback even though WPS omits fsha
    //    and `transform_active()` is true for the client.
    let mut sync = h.open_parallel_no_rapid();
    sync.set_storage_config_path(cfg_path.clone());
    std::fs::write(h.state.join("policy.reload"), b"1").unwrap();
    sync.sync(false).expect("plain upload without fsha with transform_active must succeed");
    assert_eq!(h.server.child(ROOT_ID, "plain-no-fsha.txt").unwrap().content, plain_bytes);
    {
        let db = rusqlite::Connection::open(h.state.join("wps-sync.db")).unwrap();
        let pending: i64 = db
            .query_row(
                "SELECT count(*) FROM wps_upload_revision WHERE confirmed_id IS NULL AND confirmed_ver IS NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(pending, 0, "plain upload without fsha must not strand pending revision");

        // 2. Inject a synthetic unconfirmed `wps_upload_revision` whose remote target is
        //    absent AND whose local file was deleted (simulating user clicking delete after
        //    an interrupted upload while another folder has compression enabled).
        let ghost_id = "0123456789abcdef0123456789abcdef";
        let ghost_hash = blake3::hash(b"ghost-deleted-pending").to_hex().to_string();
        db.execute(
            "INSERT INTO wps_upload_revision(id,path,group_id,parent_id,remote_name,expected_id,expected_ver,hash,size,confirmed_id,confirmed_ver)
             VALUES(?1,'Root/ghost-deleted.pdf',?2,?3,'ghost-deleted.pdf',0,0,?4,21,NULL,NULL)",
            rusqlite::params![ghost_id, GROUP_ID, ROOT_ID, ghost_hash],
        ).unwrap();
        let attempt = serde_json::json!({
            "file_key": "",
            "receipt": null,
        });
        db.execute(
            "INSERT OR REPLACE INTO wps_meta(key,value) VALUES(?1,?2)",
            rusqlite::params![format!("upload_attempt_v1_{ghost_id}"), attempt.to_string()],
        ).unwrap();
    }
    drop(sync);

    // 3. Watch with `transform_active() == true`, wait for Verify offer, click Verify,
    //    and confirm the unconfirmed row is archived to `unpublished_upload_v1_*` and cleared.
    let mut watcher = h.open_parallel_no_rapid();
    watcher.set_storage_config_path(cfg_path);
    std::fs::write(h.state.join("policy.reload"), b"1").unwrap();
    let mut verify_id: Option<String> = None;
    let mut clicked = false;
    wps_repair_pipe::watch_with_timeout(&mut watcher, &h.state, Duration::from_secs(60), move |kind, value| {
        match kind {
            EventKind::ProviderNotice if value["code"] == "repair-held-v1" && !clicked => {
                if let Some(v) = value["payload"]["verify"].as_str() {
                    verify_id = Some(v.to_owned());
                    wps_repair_pipe::signal("Verify", verify_id.as_deref().unwrap());
                    clicked = true;
                }
            }
            EventKind::SyncLifecycle if value["event"] == "sync_ok" && clicked => {
                return true;
            }
            _ => {}
        }
        false
    });
    let db = rusqlite::Connection::open(h.state.join("wps-sync.db")).unwrap();
    let pending: i64 = db
        .query_row(
            "SELECT count(*) FROM wps_upload_revision WHERE confirmed_id IS NULL AND confirmed_ver IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(pending, 0, "explicit Verify must clear absent deleted pending revision");
    let archived: String = db
        .query_row(
            "SELECT value FROM wps_meta WHERE key='unpublished_upload_v1_0123456789abcdef0123456789abcdef'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(archived.contains("verified_unpublished"), "archive provenance missing: {archived}");
}

#[cfg(all(windows,feature="owned-wps-loopback-fixture"))]
struct UploadScratchWitness {
    stop:std::sync::Arc<std::sync::atomic::AtomicBool>,
    peak:std::sync::Arc<std::sync::atomic::AtomicU64>,
    worker:Option<std::thread::JoinHandle<()>>
}
#[cfg(all(windows,feature="owned-wps-loopback-fixture"))]
impl UploadScratchWitness{
    fn start(h:&Harness)->Self{
        use std::sync::atomic::{AtomicBool,AtomicU64,Ordering};
        let stop=std::sync::Arc::new(AtomicBool::new(false));let peak=std::sync::Arc::new(AtomicU64::new(0));
        let (signal,result)=(stop.clone(),peak.clone());let dirs=[h.state.clone(),h.root.join(cloudsync::model::WORK)];
        let worker=std::thread::spawn(move||{
            while !signal.load(Ordering::Acquire){
                for dir in &dirs{for item in walkdir::WalkDir::new(dir).follow_links(false).into_iter().flatten(){
                    if item.file_type().is_file(){if let Ok(m)=item.metadata(){result.fetch_max(m.len(),Ordering::Relaxed);}}
                }}
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        });
        Self{stop,peak,worker:Some(worker)}
    }
    fn finish(mut self)->u64{self.stop.store(true,std::sync::atomic::Ordering::Release);self.worker.take().unwrap().join().unwrap();self.peak.load(std::sync::atomic::Ordering::Acquire)}
}
#[cfg(all(windows,feature="owned-wps-loopback-fixture"))]
impl Drop for UploadScratchWitness{
    fn drop(&mut self){self.stop.store(true,std::sync::atomic::Ordering::Release);if let Some(w)=self.worker.take(){let _=w.join();}}
}
#[cfg(all(windows,feature="owned-wps-loopback-fixture"))]
#[test]
fn wps_busy_scan_does_not_delete_held_item_or_starve_healthy_upload() {
    use std::os::windows::fs::OpenOptionsExt;
    let h=Harness::new();
    let mut sync=h.open_upload();sync_ok(&h,&mut sync);
    let held_name="Root/hello.txt";let healthy_name="Root/healthy-independent.txt";
    let before=h.server.child(ROOT_ID,"hello.txt").unwrap();
    let edited=b"changed local source held by other file opener";
    let healthy=b"independent healthy local source";
    h.write_local(held_name,edited);h.write_local(healthy_name,healthy);
    let held=fs::OpenOptions::new().read(true).share_mode(0).open(h.root.join(held_name)).unwrap();
    let prior=baseline_rows(&h.state)[held_name].clone();
    let removed=h.server.delete_requests().len();
    let failure=sync.sync(false).expect_err("occupied source must defer");
    assert!(format!("{failure:#}").contains("deferred"),"{failure:#}");
    assert_eq!(baseline_rows(&h.state)[held_name],prior);
    assert_eq!(h.server.child(ROOT_ID,"hello.txt").unwrap().content,before.content);
    assert_eq!(h.server.child(ROOT_ID,"healthy-independent.txt").unwrap().content,healthy);
    assert_eq!(h.server.delete_requests().len(),removed);
    drop(held);
    sync_ok(&h,&mut sync);
    assert_eq!(h.server.child(ROOT_ID,"hello.txt").unwrap().content,edited);
    assert!(h.server.protocol_errors().is_empty());
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn wps_generated_projection_checks_live_link_guard_before_commit() {
    let h=Harness::empty();
    state_lock(&h.server.state).current_kso=Some("fixture-fixed".into());
    let client=WpsClient::from_owned_loopback_fixture_with_rapid(&h.server.fixture_listener,false).unwrap();
    let bytes=b"relative/target.xyz\n";
    let hash=blake3::hash(bytes).to_hex().to_string();let sha=sha1_hex(bytes);
    let calls=std::cell::Cell::new(0usize);
    let verify=|| -> anyhow::Result<()> {
        let count=calls.get()+1;calls.set(count);
        anyhow::ensure!(count<3,"synthetic link retarget before final commit");
        Ok(())
    };
    let err=client.upload_generated_memory_observed_with_codec(GROUP_ID,ROOT_ID,"link.strm","link.strm",bytes,&hash,&sha,None,None,&verify).unwrap_err();
    assert_eq!(calls.get(),3);
    assert!(wps365_sdk::client::is_unpublished_upload_error(&err));
    assert!(h.server.commits().is_empty());assert!(h.server.child(ROOT_ID,"link.strm").is_none());
    let (out,codec)=client.upload_generated_memory_observed_with_codec(GROUP_ID,ROOT_ID,"other.strm","other.strm",bytes,&hash,&sha,None,None,&||Ok(())).unwrap();
    assert_eq!(codec,"plain");assert!(out.commit_identity_hint.is_some());
    assert_eq!(h.server.child(ROOT_ID,"other.strm").unwrap().content,bytes);
    assert_eq!(h.server.commits().len(),1);
}
#[cfg(all(windows,feature="owned-wps-loopback-fixture"))]
#[test]
fn wps_sdk_public_hardlink_path_and_memory_upload_remain_compatible() {
    let h=Harness::empty();
    state_lock(&h.server.state).current_kso=Some("fixture-fixed".into());
    let client=WpsClient::from_owned_loopback_fixture_with_rapid(&h.server.fixture_listener,false).unwrap();
    let first=h.temp.path().join("legacy-sdk-source.bin");
    let second=h.temp.path().join("legacy-sdk-hardlink.bin");
    let bytes=b"public caller hardlink source, one physical object";
    fs::write(&first,bytes).unwrap();
    fs::hard_link(&first,&second).unwrap();
    let outcome=client.upload_file_observed_with_stats(GROUP_ID,ROOT_ID,"legacy-hardlink.bin",&second,None).unwrap();
    assert!(outcome.commit_identity_hint.is_some());
    assert_eq!(h.server.child(ROOT_ID,"legacy-hardlink.bin").unwrap().content,bytes);
    assert_eq!(fs::read(first).unwrap(),bytes);assert_eq!(fs::read(second).unwrap(),bytes);
    let memory=b"public caller memory source, no disk stage needed";
    client.upload_bytes(GROUP_ID,ROOT_ID,"legacy-memory.bin",memory).unwrap();
    assert_eq!(h.server.child(ROOT_ID,"legacy-memory.bin").unwrap().content,memory);
    assert_eq!(h.server.commits().len(),2);
    assert!(h.server.protocol_errors().is_empty());
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn a_foreign_hard_link_never_deletes_the_cloud_copy() {
    let h=Harness::empty();
    let mut sync=h.open_upload();
    h.write_local("Root/linked.txt",b"first");h.write_local("Root/beside.txt",b"first");
    sync_ok(&h,&mut sync);
    let link=h.root.parent().unwrap().join("foreign-link");
    fs::hard_link(h.root.join("Root/linked.txt"),&link).unwrap();
    h.write_local("Root/linked.txt",b"second linked");h.write_local("Root/beside.txt",b"second beside");
    for _ in 0..2{
        let error=sync.sync(false).unwrap_err();
        assert!(format!("{error:#}").contains("another hard link"),"{error:#}");
    }
    let cloud=||h.server.remote_tree(ROOT_ID,"Root");
    assert_eq!(cloud()["Root/linked.txt"],b"first");assert_eq!(cloud()["Root/beside.txt"],b"second beside");
    assert!(h.server.delete_requests().is_empty());
    fs::remove_file(&link).unwrap();
    sync_ok(&h,&mut sync);
    assert_eq!(cloud()["Root/linked.txt"],b"second linked");assert!(h.server.delete_requests().is_empty());
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn without_a_checksum_only_a_plain_upload_is_proved_by_reading_it_back() {
    for (path,name,settles) in [("Root/plain.txt","plain.txt",true),("Root/Compressed/item.txt","item.txt",false)]{
        let h=Harness::empty();
        let mut sync=h.open_upload();
        let config=h.temp.path().join("wps-storage-v11.json");
        let mut rules=h.config.clone();
        rules.options.insert("transform_rules".into(),json!([{"kind":"directory","path":"Root/Compressed","patch":{"compress":"zstd"}}]).to_string());
        write_storage_json(&config,&rules);
        sync.set_storage_config_path(config);
        fs::write(h.state.join("policy.reload"),b"1").unwrap();
        state_lock(&h.server.state).empty_checksum_target=Some(name.into());
        h.write_local(path,&b"no checksum for this one ".repeat(40));
        let result=sync.sync(false);
        assert_eq!(result.is_ok(),settles,"{path}: {result:?}");
        assert_eq!(!h.server.blob_downloads().is_empty(),settles,"{path}");
        assert_eq!(baseline_rows(&h.state).contains_key(path),settles,"{path}");
        assert_eq!(h.server.commits().len(),1);
    }
}

#[cfg(feature="owned-wps-loopback-fixture")]
fn own_upload_then_newer(h: &Harness, sync: &mut WpsSync, history: History) -> i64 {
    h.write_local("Root/shared.txt", b"uploaded from here");
    sync_ok(h, sync);
    let id = baseline_rows(&h.state)["Root/shared.txt"]["remote_id"].as_i64().unwrap();
    h.server.fixture_update(id, b"newer version from another client");
    state_lock(&h.server.state).history = history;
    id
}
#[cfg(feature="owned-wps-loopback-fixture")]
fn replaced(h: &Harness) -> Vec<Value> {
    let Value::Array(rows) = serde_json::to_value(cloudsync::wps::sync::replaced_versions(&h.state).unwrap()).unwrap() else { panic!("no list") };
    rows
}

/// WPS still has the uploaded version: the newer one arrives, and the entry
/// names the version in WPS.
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn a_newer_version_replaces_an_own_upload_that_wps_still_has() {
    let h = Harness::empty();
    let mut sync = h.open_upload();
    let id = own_upload_then_newer(&h, &mut sync, History::Complete);
    // More versions than one page of the history.
    for n in 0..4 { h.server.fixture_update(id, format!("edit {n}").as_bytes()); }
    sync_ok(&h, &mut sync);
    assert_eq!(h.read_local("Root/shared.txt"), b"edit 3");
    assert_eq!(local_files(&h.root).len(), 1, "no copy is needed");
    let rows = replaced(&h);
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!((&row["path"], &row["in_wps_history"], &row["finished"]), (&json!("Root/shared.txt"), &json!(true), &json!(true)));
    assert_eq!(row["size"], b"uploaded from here".len());
    assert_eq!(row["blake3"], blake3::hash(b"uploaded from here").to_hex().to_string());
    assert!(row["wps_version"].as_i64().unwrap() > 0 && row["replaced_at"].as_u64().unwrap() > 0 && row["modified"].as_u64().unwrap() > 0);
    if cfg!(windows) { assert_eq!(fs::read(h.root.join(row["kept_at"].as_str().unwrap())).unwrap(), b"uploaded from here"); }
    sync_ok(&h, &mut sync);
    assert_eq!(replaced(&h).len(), 1);
}

/// WPS no longer has it: the local file stays as a visible copy.
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn an_own_upload_that_only_exists_here_stays_as_a_visible_copy() {
    for history in [History::OnlyCurrent, History::NoEndpoint] {
        let h = Harness::empty();
        let mut sync = h.open_upload();
        own_upload_then_newer(&h, &mut sync, history);
        if cfg!(windows){
            for _ in 0..2 { sync_ok(&h, &mut sync); }
            assert_kept_copy(&h, &format!("{history:?}"));
        }else{
            use notify::{EventKind,RecursiveMode,Watcher};
            let before=h.server.blob_downloads();
            let (before_urls,before_body)={let st=state_lock(&h.server.state);(st.download_urls.clone(),st.blob_response_payload_bytes)};
            let path="Root/shared.txt";let original=h.root.join(path);
            let before_key=cloudsync::model::file_key(&original,&fs::metadata(&original).unwrap());
            assert!(!before_key.is_empty());
            let before_b3=blake3::hash(&fs::read(&original).unwrap());
            let before_baseline=baseline_rows(&h.state)[path].clone();
            let work=h.root.join(".cloudsync-work").canonicalize().unwrap();
            // The plain/range download stages use NamedTempFile::new_in(work).
            // Watch even transient default-prefix creations, not just leftovers.
            let stages=||fs::read_dir(&work).unwrap().map(|e|e.unwrap().file_name())
                .filter(|n|n.to_string_lossy().starts_with(".tmp")).collect::<BTreeSet<_>>();
            let before_stages=stages();
            let (tx,rx)=std::sync::mpsc::channel();
            let mut watcher=notify::recommended_watcher(move |event:notify::Result<notify::Event>|{let _=tx.send(event);}).unwrap();
            watcher.watch(&work,RecursiveMode::NonRecursive).unwrap();
            for _ in 0..2{
                let error=sync.sync(false).expect_err("no native identity-bound source rename");
                assert!(format!("{error:#}").contains("retained local version HOLD"));
            }
            // Positive observer control after both passes, on the same directory
            // and with the same actual stage constructor. Wait for its event.
            let probe=tempfile::NamedTempFile::new_in(&work).unwrap();
            let deadline=std::time::Instant::now()+std::time::Duration::from_secs(5);
            let mut other_creates=Vec::new();let mut probe_seen=false;
            while !probe_seen{
                let remaining=deadline.checked_duration_since(std::time::Instant::now()).expect("stage observer probe timed out");
                let event=rx.recv_timeout(remaining).expect("stage observer probe unavailable").expect("stage observer lost evidence");
                assert!(!event.need_rescan(),"stage observer overflowed");
                if matches!(event.kind,EventKind::Create(_)){
                    for created in event.paths{
                        if created==probe.path(){probe_seen=true;}
                        else if created.file_name().is_some_and(|n|n.to_string_lossy().starts_with(".tmp")){other_creates.push(created);}
                    }
                }
            }
            drop(probe);drop(watcher);
            assert!(other_creates.is_empty(),"speculative payload stages were created: {other_creates:?}");
            assert_eq!(stages(),before_stages,"no speculative replacement stage left behind");
            assert_eq!(h.read_local(path),b"uploaded from here");
            assert_eq!(cloudsync::model::file_key(&original,&fs::metadata(&original).unwrap()),before_key);
            assert_eq!(blake3::hash(&fs::read(&original).unwrap()),before_b3);
            assert_eq!(baseline_rows(&h.state)[path],before_baseline);
            assert_eq!(h.server.blob_downloads(),before,"no speculative replacement download");
            {let st=state_lock(&h.server.state);assert_eq!(st.download_urls,before_urls,"no speculative download URL");
                assert_eq!(st.blob_response_payload_bytes,before_body,"zero speculative mock response payload bytes");}
            assert!(replaced(&h).is_empty());assert!(h.server.delete_requests().is_empty());
        }
    }
}
#[cfg(feature="owned-wps-loopback-fixture")]
fn assert_kept_copy(h: &Harness, what: &str) {
    assert_eq!(h.read_local("Root/shared.txt"), b"newer version from another client", "{what}");
    let rows = replaced(h);
    assert_eq!(rows.len(), 1, "{what}: {rows:?}");
    let copy = rows[0]["kept_at"].as_str().unwrap();
    assert!(copy.starts_with(".cloudsync-retained/Root/shared (conflict copy upload "), "{what}: {copy}");
    assert_eq!(rows[0]["finished"], true, "{what}");
    let files = local_files(&h.root);
    assert_eq!(files.len(), 2, "{what}: {:?}", files.keys());
    assert_eq!(files[copy], b"uploaded from here", "{what}");
    assert_eq!(h.server.commits().len(), 1, "{what}: the copy is not uploaded");
}

/// An unclear answer replaces nothing, transfers nothing, and stops only this
/// file. The next clear answer finishes it.
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn an_unclear_history_keeps_the_own_upload_and_does_not_stop_others() {
    for history in [History::Fails, History::Refused, History::Repeats] {
        let h = Harness::empty();
        let mut sync = h.open_upload();
        let id = own_upload_then_newer(&h, &mut sync, history);
        let transfers = || h.server.blob_downloads().iter().filter(|blob| **blob == id).count();
        let before = transfers();
        // Actions run in name order.
        for name in ["a-before.txt", "z-after.txt"] { h.server.fixture_add_file(ROOT_ID, name, name.as_bytes()); }
        h.write_local("Root/b-local.txt", b"local before");
        h.write_local("Root/y-local.txt", b"local after");
        for _ in 0..2 {
            let error = format!("{:#}", sync.sync(false).unwrap_err());
            assert!(error.contains("Root/shared.txt") && error.contains("the local file is kept"), "{history:?}: {error}");
            assert_eq!(error.contains("WPS refuses access to the version history: HTTP 403"), history == History::Refused, "{error}");
        }
        assert_eq!(h.read_local("Root/shared.txt"), b"uploaded from here");
        assert_eq!(transfers(), before, "{history:?}: the newer version was transferred for nothing");
        assert!(replaced(&h).is_empty());
        for name in ["a-before.txt", "z-after.txt"] { assert_eq!(h.read_local(&format!("Root/{name}")), name.as_bytes()); }
        let cloud = h.server.remote_tree(ROOT_ID, "Root");
        assert_eq!(cloud["Root/b-local.txt"], b"local before");
        assert_eq!(cloud["Root/y-local.txt"], b"local after");
        assert!(h.server.delete_requests().is_empty());
        state_lock(&h.server.state).history = History::Complete;
        sync_ok(&h, &mut sync);
        assert_eq!(h.read_local("Root/shared.txt"), b"newer version from another client");
        assert_eq!(replaced(&h).len(), 1);
    }
}

/// The program ends at every step. The next start ends with both versions and
/// one entry, and never takes the empty place for a deletion.
#[cfg(all(windows, debug_assertions, feature="owned-wps-loopback-fixture"))]
#[test]
fn an_interrupted_replacement_of_an_own_upload_keeps_both_versions() {
    let steps: Vec<i64> = if cfg!(windows) { (-1..=8).chain([13]).collect() } else { vec![10, 11, 12, 13] };
    for step in steps {
        let h = Harness::empty();
        let mut sync = h.open_upload();
        own_upload_then_newer(&h, &mut sync, History::OnlyCurrent);
        cloudsync::wps::sync::stop_replacement_after(step);
        let error = format!("{:#}", sync.sync(false).expect_err("the replacement must stop"));
        assert!(error.contains("stopped by the test"), "step {step}: {error}");
        drop(sync);
        let mut sync = h.open_upload();
        for _ in 0..2 { sync_ok(&h, &mut sync); }
        assert_kept_copy(&h, &format!("step {step}"));
        assert!(h.server.delete_requests().is_empty(), "step {step}");
    }
}


/// Real local native replacement already projected the remote new baseline,
/// then the presentation row stopped before the archive-to-copy rename.
#[cfg(all(windows,debug_assertions,feature="owned-wps-loopback-fixture"))]
#[test]
fn retained_version_restart_holds_foreign_same_bytes_archive_or_copy_and_legacy_row(){
    use cloudsync_base::managed_local_security::full_file_identity_handle;
    for mode in ["foreign-archive","foreign-copy","legacy-proof"]{
        let h=Harness::empty();let mut sync=h.open_upload();
        // Establish a real registered private retained root through an
        // independent successful old-version retirement.
        h.write_local("Root/prior.txt",b"prior original upload");
        sync_ok(&h,&mut sync);
        let prior=baseline_rows(&h.state)["Root/prior.txt"]["remote_id"].as_i64().unwrap();
        h.server.fixture_update(prior,b"prior newer");
        state_lock(&h.server.state).history=History::OnlyCurrent;
        sync_ok(&h,&mut sync);
        own_upload_then_newer(&h,&mut sync,History::OnlyCurrent);
        cloudsync::wps::sync::stop_replacement_after(13);
        let err=sync.sync(false).expect_err("actual native replacement must stop before visible copy");
        assert!(format!("{err:#}").contains("stopped by the test"));
        drop(sync);
        let db=rusqlite::Connection::open(h.state.join("wps-sync.db")).unwrap();
        let(id,kept,copy):(i64,String,String)=db.query_row(
            "SELECT id,kept,copy FROM wps_replaced_version WHERE path='Root/shared.txt' AND done=0",[],
            |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        let archive=h.root.join(kept);let copy=h.root.join(copy);
        assert_eq!(fs::read(&archive).unwrap(),b"uploaded from here");
        let original=full_file_identity_handle(&fs::File::open(&archive).unwrap()).unwrap();
        let preserved=h.temp.path().join("actual-original");
        let foreign=match mode{
            "foreign-archive"|"foreign-copy"=>{
                fs::rename(&archive,&preserved).unwrap();
                let imposter=if mode=="foreign-archive"{&archive}else{&copy};
                fs::write(imposter,b"uploaded from here").unwrap();
                let id=full_file_identity_handle(&fs::File::open(imposter).unwrap()).unwrap();
                assert_ne!(id,original);Some((imposter.clone(),id))
            }
            "legacy-proof"=>{
                assert_eq!(db.execute("DELETE FROM wps_replaced_version_proof WHERE id=?1",[id]).unwrap(),1);
                None
            }
            _=>unreachable!(),
        };
        drop(db);
        let committed=h.server.commits().len();let downloads=h.server.blob_downloads();
        let mut sync=h.open_upload();
        for _ in 0..2{
            if let Err(error)=sync.sync(false){assert!(format!("{error:#}").contains("retained"),"{error:#}");}
        }
        let rows=replaced(&h);let row=rows.iter().find(|r|r["path"]=="Root/shared.txt").unwrap();
        assert_eq!(row["finished"],false,"{mode}: {rows:?}");
        assert_eq!(h.read_local("Root/shared.txt"),b"newer version from another client");
        assert_eq!(h.server.commits().len(),committed);assert_eq!(h.server.blob_downloads(),downloads);
        assert!(h.server.delete_requests().is_empty());
        if let Some((file,identity))=foreign{
            assert_eq!(full_file_identity_handle(&fs::File::open(&file).unwrap()).unwrap(),identity);
            assert_eq!(full_file_identity_handle(&fs::File::open(&preserved).unwrap()).unwrap(),original);
            assert_eq!(fs::read(&preserved).unwrap(),b"uploaded from here");
            if mode=="foreign-archive"{assert!(!copy.exists());}else{assert!(!archive.exists());}
        }else{
            assert_eq!(full_file_identity_handle(&fs::File::open(&archive).unwrap()).unwrap(),original);
            assert!(!copy.exists());
        }
    }
}

/// Edited here and newer in the cloud: an ordinary conflict, whatever the
/// history says. The uploaded version is no longer on this computer.
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn an_edited_own_upload_becomes_an_ordinary_conflict() {
    for history in [History::Complete, History::OnlyCurrent, History::Fails] {
        let h = Harness::empty();
        let mut sync = h.open_upload();
        own_upload_then_newer(&h, &mut sync, history);
        h.write_local("Root/shared.txt", b"edited here after the upload");
        for _ in 0..2 { sync_ok(&h, &mut sync); }
        assert_eq!(h.read_local("Root/shared.txt"), b"newer version from another client", "{history:?}");
        let files = local_files(&h.root);
        let copies: Vec<_> = files.iter().filter(|(name, _)| name.starts_with("Root/shared (conflict copy ")).collect();
        assert_eq!(copies.len(), 1, "{history:?}: {:?}", files.keys());
        assert_eq!(copies[0].1, b"edited here after the upload", "{history:?}");
        assert_eq!(h.server.remote_tree(ROOT_ID, "Root").get(copies[0].0), Some(copies[0].1), "the copy is uploaded");
        assert!(replaced(&h).is_empty(), "{history:?}");
    }
}

/// Deleted here: a newer cloud version arrives, the deleted version does not
/// come back.
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn a_deleted_own_upload_returns_only_as_a_newer_version() {
    for newer in [true, false] {
        let h = Harness::empty();
        let mut sync = h.open_upload();
        h.write_local("Root/shared.txt", b"uploaded from here");
        sync_ok(&h, &mut sync);
        let id = baseline_rows(&h.state)["Root/shared.txt"]["remote_id"].as_i64().unwrap();
        if newer { h.server.fixture_update(id, b"newer version from another client"); }
        fs::remove_file(h.root.join("Root/shared.txt")).unwrap();
        for _ in 0..2 { sync_ok(&h, &mut sync); }
        let files = local_files(&h.root);
        if newer {
            assert_eq!(files.len(), 1, "{:?}", files.keys());
            assert_eq!(files["Root/shared.txt"], b"newer version from another client");
            assert!(h.server.delete_requests().is_empty());
        } else {
            assert!(files.is_empty(), "the deleted file came back: {:?}", files.keys());
            assert!(h.server.node(id).is_none(), "the deletion did not reach the cloud");
        }
    }
}

/// WPS knows the stored bytes of an encrypted file, not the local ones.
#[cfg(feature="owned-wps-loopback-fixture")]
#[test]
fn an_encrypted_own_upload_is_found_by_its_stored_bytes() {
    let h = Harness::empty();
    let mut config = h.config.clone();
    config.options.insert("transform_encrypt".into(), "true".into());
    config.options.insert("transform_crypt_password".into(), "shared-key".into());
    state_lock(&h.server.state).current_kso = Some("fixture-fixed".into());
    let mut sync = WpsSync::open_owned_sync_fixture(&h.temp, &h.family, &h.server.fixture_listener, OwnedSyncFixture::Transform(&config)).unwrap();
    let id = own_upload_then_newer(&h, &mut sync, History::Complete);
    h.server.fixture_update(id, &stored_gzip("shared-key", b"newer and encrypted"));
    sync_ok(&h, &mut sync);
    assert_eq!(h.read_local("Root/shared.txt"), b"newer and encrypted");
    let rows = replaced(&h);
    assert_eq!((rows.len(), &rows[0]["in_wps_history"]), (1, &json!(true)));
}

#[test]
fn a_confirmed_upload_leaves_no_evidence_of_an_unfinished_one() {
    let h=Harness::empty();
    let mut sync=h.open_upload();
    h.write_local("Root/finished.txt",b"finished upload");
    if !cfg!(feature="owned-wps-loopback-fixture"){
        assert_custom_upload_denied(&h,&mut sync,"Root/finished.txt",b"finished upload");
        return;
    }
    sync_ok(&h,&mut sync);
    assert_eq!(h.server.remote_tree(ROOT_ID,"Root").get("Root/finished.txt").map(Vec::as_slice),Some(&b"finished upload"[..]));
    let evidence=h.state.join("wps-upload-source-v2");
    assert!(!evidence.exists(),"new upload must not create a per-attempt source journal directory");
    let id=baseline_rows(&h.state)["Root/finished.txt"]["upload_revision"]["id"].as_str().unwrap().to_owned();
    let state=rusqlite::Connection::open_with_flags(h.state.join("state.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let (phase,source,projection):(i64,Vec<u8>,String)=state.query_row("SELECT phase,source,projection FROM transfer_intent WHERE op=?1",[&id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
    assert_eq!(phase,5);assert!(source.len()<64*1024);assert_eq!(projection.len(),64);
    drop(state);drop(sync);

    // A same-name source file created separately after a new transfer is not
    // one of our artifacts, even if its bytes happen to equal the derived
    // marker. Existing old JSON cleanup remains only for its old schema.
    #[cfg(windows)]
    cloudsync_base::managed_local_security::create_private(&evidence).unwrap();
    #[cfg(unix)]
    {
        fs::create_dir(&evidence).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&evidence, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let db=rusqlite::Connection::open(h.state.join("wps-sync.db")).unwrap();
    let raw:String=db.query_row("SELECT value FROM wps_meta WHERE key=?1",[format!("upload_source_v2_{id}")],|r|r.get(0)).unwrap();
    let foreign=evidence.join(format!("{id}.json"));write_private(&foreign,raw.as_bytes());
    drop(h.open_upload());assert_eq!(fs::read(&foreign).unwrap(),raw.as_bytes());

    // Authentic old-schema synthetic metadata + exact old private file.
    // A completed old witness may be disposed, but pending or modified old
    // evidence must remain. This fixture must not relabel the new state row.
    let old_id="1".repeat(32);
    let old_raw=serde_json::to_string(&json!({"schema":"wps-upload-source-v2","revision":{"id":old_id,"hash":"a".repeat(64),"size":1},
        "path":"Root/legacy.txt","file_key":"legacy-fixture","group_id":GROUP_ID,"parent_id":ROOT_ID,"remote_name":"legacy.txt",
        "expected_id":0,"expected_ver":0,"sha1":"b".repeat(40),"metadata_only":true})).unwrap();
    db.execute("INSERT INTO wps_meta(key,value) VALUES(?1,?2)",rusqlite::params![format!("upload_source_v2_{old_id}"),old_raw]).unwrap();
    db.execute("INSERT INTO wps_upload_revision(id,path,group_id,parent_id,remote_name,expected_id,expected_ver,hash,size,confirmed_id,confirmed_ver) VALUES(?1,'Root/legacy.txt',?2,?3,'legacy.txt',0,0,?4,1,123456,1)",
        rusqlite::params![old_id,GROUP_ID,ROOT_ID,"a".repeat(64)]).unwrap();
    let witness=evidence.join(format!("{old_id}.json"));
    write_private(&witness,old_raw.as_bytes());drop(h.open_upload());assert!(!witness.exists());
    #[cfg(unix)]{
        let interrupted=evidence.join(format!("{old_id}.json.removing"));
        write_private(&interrupted,old_raw.as_bytes());drop(h.open_upload());assert!(!interrupted.exists());
    }
    write_private(&witness,b"changed");drop(h.open_upload());assert_eq!(fs::read(&witness).unwrap(),b"changed");
    write_private(&witness,old_raw.as_bytes());
    db.execute("UPDATE wps_upload_revision SET confirmed_id=NULL,confirmed_ver=NULL WHERE id=?1",[&old_id]).unwrap();
    drop(h.open_upload());assert_eq!(fs::read(&witness).unwrap(),old_raw.as_bytes());
    assert_eq!(fs::read(&foreign).unwrap(),raw.as_bytes());
}

#[cfg(all(windows,feature="owned-wps-loopback-fixture"))]
#[test]
fn owned_loopback_shared_intent_recovers_missing_derived_positive_without_replay(){
    let h=Harness::empty();let path="Root/durable-positive.bin";
    let mut sync=h.open_upload();sync_ok(&h,&mut sync);
    state_lock(&h.server.state).committed_metadata_patch=Some(("durable-positive.bin".into(),json!({"fver":99})));
    h.write_local(path,b"actual positive then interrupted projection");
    assert!(sync.sync(false).is_err());drop(sync);
    assert_eq!(h.server.commits().len(),1);
    let state=rusqlite::Connection::open_with_flags(h.state.join("state.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let id:String=state.query_row("SELECT op FROM transfer_intent WHERE phase=2",[],|r|r.get(0)).unwrap();
    assert!(!h.state.join("wps-upload-source-v2").exists());
    // Test only the reconstructable index projection, not the sole durable
    // state or actual remote receipt. Simulate exit before its mirror existed.
    let db=rusqlite::Connection::open(h.state.join("wps-sync.db")).unwrap();
    db.execute("DELETE FROM wps_upload_revision WHERE id=?1",[&id]).unwrap();
    for prefix in ["upload_source_v2_","upload_wire_v2_","upload_attempt_v1_"]{
        db.execute("DELETE FROM wps_meta WHERE key=?1",[format!("{prefix}{id}")]).unwrap();
    }
    drop(db);drop(state);
    state_lock(&h.server.state).committed_metadata_patch=None;
    let before=h.server.commits().len();
    let mut restarted=h.open_upload();sync_ok(&h,&mut restarted);
    assert_eq!(h.server.commits().len(),before);
    assert_eq!(baseline_rows(&h.state)[path]["upload_revision"]["id"],json!(id));
    let state=rusqlite::Connection::open_with_flags(h.state.join("state.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert_eq!(state.query_row("SELECT phase FROM transfer_intent WHERE op=?1",[&id],|r|r.get::<_,i64>(0)).unwrap(),5);
    assert_eq!(h.read_local(path),b"actual positive then interrupted projection");
    assert!(h.server.protocol_errors().is_empty());
    assert!(!h.state.join("wps-upload-source-v2").exists());
}

/// Evidence files keep the protected permissions of their folder's own files.
fn write_private(path:&Path,bytes:&[u8]){
    let _=fs::remove_file(path);
    #[cfg(windows)] {
        // A file moved in from elsewhere would keep that folder's permissions.
        fs::write(path,bytes).unwrap();
        let user=format!("{}:F",std::env::var("USERNAME").unwrap());
        assert!(std::process::Command::new("icacls").arg(path).args(["/inheritance:r","/grant:r"]).arg(user).output().unwrap().status.success());
    }
    #[cfg(not(windows))] {
        use std::{io::Write,os::unix::fs::OpenOptionsExt};
        fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).unwrap().write_all(bytes).unwrap();
    }
}

#[cfg(all(windows,feature="owned-wps-loopback-fixture"))]
#[test]
fn wps_existing_remote_replacement_one_native_final_512mib_preserves_prior_inode(){
    use std::sync::{Arc,atomic::{AtomicBool,AtomicU64,Ordering}};
    let h=Harness::empty();let path="Root/replace-native-512mib.bin";
    let old=b"actual prior confirmed local bytes";
    h.write_local(path,old);let mut sync=h.open_upload();sync_ok(&h,&mut sync);
    let target=h.root.join(path);let parent=target.parent().unwrap().to_owned();
    let old_id=cloudsync_transfer_io::source::full_file_identity_handle(&fs::File::open(&target).unwrap()).unwrap();
    let remote=h.server.child(ROOT_ID,"replace-native-512mib.bin").unwrap();
    let mut incoming=vec![0u8;512*1024*1024];
    for (i,chunk) in incoming.chunks_mut(1024*1024).enumerate(){chunk.fill((i%251) as u8);}
    let digest=blake3::hash(&incoming);
    h.server.fixture_update(remote.id,&incoming);
    let work_witness=UploadScratchWitness::start(&h);
    // The only allowed >8MiB leaf in the destination parent is either the
    // reserved final candidate or its published target. A second full
    // intermediate, even in the same parent, is a test failure.
    let stop=Arc::new(AtomicBool::new(false));let peak=Arc::new(AtomicU64::new(0));let foreign=Arc::new(AtomicBool::new(false));
    let (s,p,f)=(stop.clone(),peak.clone(),foreign.clone());let target_name=target.file_name().unwrap().to_owned();
    let worker=std::thread::spawn(move||{while !s.load(Ordering::Acquire){
        let mut large=0u64;
        if let Ok(entries)=fs::read_dir(&parent){for entry in entries.flatten(){
            let name=entry.file_name();let Ok(meta)=entry.metadata() else{continue};
            if meta.is_file()&&meta.len()>8*1024*1024{
                large+=1;let expected=name==target_name||name.to_str().is_some_and(|v|v.starts_with(".cloudsync-localapply-stage-")&&v.ends_with(".tmp"));
                if !expected{f.store(true,Ordering::Release);}
            }
        }}
        p.fetch_max(large,Ordering::Relaxed);std::thread::sleep(Duration::from_millis(5));
    }});
    let result=sync.sync(false);stop.store(true,Ordering::Release);worker.join().unwrap();
    let work_peak=work_witness.finish();result.expect("existing target WPS direct final publication");
    assert!(!foreign.load(Ordering::Acquire));assert!(peak.load(Ordering::Acquire)<=1);
    assert!(work_peak<8*1024*1024,"work/index contained a full replacement payload");
    assert_eq!(blake3::hash(&h.read_local(path)),digest);
    let new_id=cloudsync_transfer_io::source::full_file_identity_handle(&fs::File::open(&target).unwrap()).unwrap();
    assert_ne!(old_id,new_id);
    let state=rusqlite::Connection::open_with_flags(h.state.join("state.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let (phase,reserved,bound,projection):(i64,Vec<u8>,Vec<u8>,String)=state.query_row(
        "SELECT phase,reserved,bound,projection FROM native_replacement_intent WHERE target=?1",[path],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
    assert_eq!(phase,8);assert_eq!(projection.len(),64);
    let reserved:Value=serde_json::from_slice(&reserved).unwrap();let bound:Value=serde_json::from_slice(&bound).unwrap();
    assert_eq!(bound["physical"],new_id);assert_eq!(reserved["old"]["full_id"],old_id);
    let archive=h.root.join(cloudsync::model::WORK).join(reserved["history_leaf"].as_str().unwrap());
    assert_eq!(fs::read(&archive).unwrap(),old);
    assert_eq!(cloudsync_transfer_io::source::full_file_identity_handle(&fs::File::open(&archive).unwrap()).unwrap(),old_id);
    assert!(!target.parent().unwrap().join(reserved["stage_leaf"].as_str().unwrap()).exists());
    assert!(!target.parent().unwrap().join(reserved["quarantine_leaf"].as_str().unwrap()).exists());
    assert!(!h.root.join(".cloudsync-retained").exists(),"native same-old-inode retention must not create another payload copy");
    assert_eq!(h.server.commits().len(),1,"download replacement must not replay local upload");
    assert!(h.server.protocol_errors().is_empty());
}

#[cfg(all(windows,feature="owned-wps-loopback-fixture"))]
#[test]
fn wps_live_upload_no_plain_or_wire_snapshot_512mib() {
    // Actual ordinary host-to-loopback WPS multipart upload, no real account.
    let h=Harness::new();
    state_lock(&h.server.state).block_max_parts=64;
    let mut sync=h.open_upload();
    sync_ok(&h,&mut sync);
    let path="Root/live-no-copy-512mib.bin";
    let mut data=vec![0u8;512*1024*1024];
    // Distinct deterministic blocks; no external payload or real user data.
    for (i,chunk) in data.chunks_mut(1024*1024).enumerate(){
        chunk.fill((i%251) as u8);
    }
    let expected=blake3::hash(&data);
    h.write_local(path,&data);
    let witness=UploadScratchWitness::start(&h);
    sync_ok(&h,&mut sync);
    let peak=witness.finish();eprintln!("512MiB no-copy scratch max file bytes={peak}");assert!(peak<8*1024*1024,"full-size scratch observed");
    let remote=h.server.remote_tree(ROOT_ID,"Root");
    assert_eq!(remote.get(path).map(|b|blake3::hash(b)),Some(expected));
    assert_eq!(blake3::hash(&h.read_local(path)),expected);
    let history=h.state.join("wps-upload-history-v1");
    assert!(!history.exists()||fs::read_dir(&history).unwrap().all(|entry|entry.unwrap().path().extension().and_then(|x|x.to_str())!=Some("revision")),
        "ordinary upload created an obsolete full-file archive");
    let receipt=baseline_rows(&h.state)[path]["upload_revision"].clone();
    let id=receipt["id"].as_str().expect("metadata-only upload identity");
    let journal=h.state.join("wps-upload-source-v2").join(format!("{id}.json"));
    assert!(!journal.exists(),"completed metadata journal was not retired");
    assert!(!h.state.join("wps-upload-source-v2").exists(),"new 512MiB upload emitted an obsolete JSON witness");
    let authority=rusqlite::Connection::open_with_flags(h.state.join("state.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let (phase,source):(i64,Vec<u8>)=authority.query_row("SELECT phase,source FROM transfer_intent WHERE op=?1",[id],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
    assert_eq!(phase,5);assert!(source.len()<64*1024);

    let db=rusqlite::Connection::open(h.state.join("wps-sync.db")).unwrap();
    let raw:String=db.query_row("SELECT value FROM wps_meta WHERE key=?1",[format!("upload_source_v2_{id}")],|r|r.get(0)).unwrap();
    assert!(raw.len()<16*1024,"upload metadata receipt became payload");
    let value:Value=serde_json::from_str(&raw).unwrap();
    assert_eq!(value["metadata_only"],true);
    assert_eq!(value["revision"]["size"],data.len() as u64);
    assert!(h.server.protocol_errors().is_empty(),"{:?}",h.server.protocol_errors());
}

#[cfg(all(windows,feature="owned-wps-loopback-fixture"))]
#[test]
fn wps_live_upload_no_plain_or_wire_snapshot_transformed_512mib() {
    use wps365_sdk::transform::{gzip_decompress,RcloneCrypt,CRYPT_MAGIC};
    let h=Harness::empty();
    state_lock(&h.server.state).block_max_parts=64;
    let mut config=h.config.clone();
    config.options.insert("transform_encrypt".into(),"true".into());
    config.options.insert("transform_compress".into(),"gzip".into());
    config.options.insert("transform_crypt_password".into(),"synthetic-no-copy-password".into());
    config.options.insert("transform_crypt_password2".into(),"synthetic-no-copy-salt".into());
    state_lock(&h.server.state).current_kso=Some("fixture-fixed".into());
    let mut up=WpsSync::open_owned_sync_fixture(&h.temp,&h.family,&h.server.fixture_listener,OwnedSyncFixture::LargeTransform(&config)).unwrap();
    let path="Root/live-transform-no-copy-512mib.txt";
    let mut plain=vec![0u8;512*1024*1024];let mut random=0xd1b54a32d192ed03u64;
    for (i,chunk) in plain.chunks_mut(1024*1024).enumerate(){
        if i%2==1{for cell in chunk.chunks_exact_mut(8){random^=random<<13;random^=random>>7;random^=random<<17;cell.copy_from_slice(&random.to_le_bytes());}}
    }
    let plain=plain.as_slice();
    let expected=blake3::hash(plain);
    h.write_local(path,plain);
    let witness=UploadScratchWitness::start(&h);
    sync_ok(&h,&mut up);
    let peak=witness.finish();eprintln!("512MiB transformed scratch max file bytes={peak}");assert!(peak<8*1024*1024,"full-size transformed scratch observed");
    let node=h.server.child(ROOT_ID,"live-transform-no-copy-512mib.txt").expect("transformed object committed");
    assert!(node.content.starts_with(CRYPT_MAGIC));
    let crypt=RcloneCrypt::new("synthetic-no-copy-password",Some("synthetic-no-copy-salt")).unwrap();
    let mut inner=Vec::new();crypt.decrypt(&node.content[..],&mut inner).unwrap();
    assert_eq!(&inner[..8],b"CSCOMP\0\x01");
    assert_eq!(&inner[24..26],&[0x1f,0x8b]);
    let mut recovered=Vec::new();gzip_decompress(&inner[24..],&mut recovered).unwrap();
    assert_eq!(recovered.len(),plain.len());assert_eq!(blake3::hash(&recovered),expected);
    let base=&baseline_rows(&h.state)[path];
    assert_eq!(base["size"],plain.len() as u64);assert_eq!(base["fsha"],sha1_hex(&node.content));
    let id=base["upload_revision"]["id"].as_str().expect("transformed metadata-only upload identity");
    assert!(!h.state.join("wps-upload-source-v2").exists(),"transformed upload emitted obsolete JSON witness");
    let authority=rusqlite::Connection::open_with_flags(h.state.join("state.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let (phase,source,projection):(i64,Vec<u8>,String)=authority.query_row(
        "SELECT phase,source,projection FROM transfer_intent WHERE op=?1",[id],
        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
    assert_eq!(phase,5);assert!(source.len()<64*1024);assert_eq!(projection.len(),64);
    let history=h.state.join("wps-upload-history-v1");
    assert!(!history.exists()||fs::read_dir(&history).unwrap().all(|entry|entry.unwrap().path().extension().and_then(|x|x.to_str())!=Some("revision")));
    assert!(h.server.protocol_errors().is_empty(),"{:?}",h.server.protocol_errors());
}

#[cfg(feature="owned-wps-loopback-fixture")]
#[path="support/wps_transformed_range_no_spool.rs"]
mod transformed_range_no_spool;

#[test]
fn ordinary_wps_requires_explicit_family_before_workspace_or_network(){
    let h=Harness::new();
    let before=h.server.requests().len();
    assert!(WpsSync::open(&h.root,&h.state,&h.config).is_err());
    assert_eq!(h.server.requests().len(),before);
    assert!(!h.state.join("state.db").exists()&&!h.state.join("wps-sync.db").exists());
    let sync=h.open();drop(sync);
    let conn=rusqlite::Connection::open_with_flags(h.state.join("state.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let family:String=conn.query_row("SELECT family FROM processor_family_binding WHERE id=1",[],|r|r.get(0)).unwrap();
    assert_eq!(family,"cloudsync");drop(conn);
    let mut wrong=h.config.clone();wrong.processor_family=cloudsync::processor_family::ProcessorFamily::Restic;
    let requests=h.server.requests().len();assert!(h.try_open(&wrong).is_err());
    assert_eq!(h.server.requests().len(),requests);
    let sync=h.open();drop(sync);
}
