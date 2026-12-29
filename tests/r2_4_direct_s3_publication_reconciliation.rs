//! R2-4 Real Integration Acceptance Suite:
//! Direct S3 Remote Publication / Logical Head Namespace Separation /
//! Conditional CAS / Crash & Restart Read-Only Reconciliation / Cold-Read Verification.
//!
//! Test infrastructure (strictly test-only fixtures, NEVER production SQLite schema):
//! - `SqliteDurableOwnerCatalogFixture`: Real on-disk WAL+FULL SQLite database
//!   implementing `LocalDurablePublicationStore` (simulating Internal E's durable
//!   owner/intent/catalog SQLite CAS across real process restarts).
//! - `ControlledS3Server`: Real loopback HTTP/1.1 S3 server enforcing SigV4 header
//!   shape, strong MD5 ETags, atomic `If-None-Match: *` & `If-Match` (HTTP 412),
//!   strict `206 Partial Content` + `Content-Range`, concurrency race barrier, and
//!   true zero-byte TCP socket drop before/after commit.

use anyhow::{bail, ensure, Context, Result};
use cloudsync::direct_s3_namespace_cas::{
    blake3_hex, canonicalize_logical_path, is_strong_etag, sha256_hex, LogicalHeadDomain,
    LogicalHeadIdentity, NamespaceKeyLayout, OpenDalS3PublicationAdapter, OwnerAuthoritySnapshot,
};
use cloudsync::direct_s3_reconciliation::{
    BeginIntentRequest, CatalogCasAckRequest, CatalogEntryRecord, CatalogStateSnapshot,
    CommittedGenerationRecord, DirectS3ColdReader, DirectS3PublicationCoordinator,
    DirectS3Reconciler, DirectoryMutationKind, DirectoryMutationOutcome, DirectoryMutationRequest,
    DurableIntentOutcome, DurableIntentPhase, DurableIntentRecord, ImmutableObjectPayload,
    LocalCommitAck, LocalCommitReceipt, LocalDurablePublicationStore, LocalSideConclusion,
    NetworkSideConclusion, PhaseEvidenceUpdate, PublishRequest, PublishStatus, ReconcileResolution,
    ReconcileVerdict,
};
use cloudsync::remote_store::{Config, Store};
use md5::{Digest as _, Md5};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TEST_BUCKET: &str = "r2-4-direct-s3-bucket";
const TEST_ROOT: &str = "/r2-4-owned-prefix/";

fn hex64(c: char) -> String {
    c.to_string().repeat(64)
}

fn ensure_test_s3_env() {
    std::env::set_var("R2_4_S3_SYNTHETIC_AK", "r2-4-synthetic-ak-only");
    std::env::set_var("R2_4_S3_SYNTHETIC_SK", "r2-4-synthetic-sk-only");
    cloudsync::remote_store::initialize_tls();
}

fn build_s3_store(endpoint: &str) -> Result<Store> {
    ensure_test_s3_env();
    let cfg = Config {
        backend: "s3".into(),
        options: BTreeMap::from([
            ("endpoint".into(), endpoint.to_owned()),
            ("bucket".into(), TEST_BUCKET.into()),
            ("root".into(), TEST_ROOT.into()),
            ("region".into(), "us-east-1".into()),
            ("enable_virtual_host_style".into(), "false".into()),
            ("disable_config_load".into(), "true".into()),
            ("disable_ec2_metadata".into(), "true".into()),
        ]),
        credentials: BTreeMap::from([
            ("access_key_id".into(), "R2_4_S3_SYNTHETIC_AK".into()),
            ("secret_access_key".into(), "R2_4_S3_SYNTHETIC_SK".into()),
        ]),
    };
    cfg.open()
}

fn default_owner() -> OwnerAuthoritySnapshot {
    OwnerAuthoritySnapshot {
        backend_scheme: "s3".into(),
        operator_name: TEST_BUCKET.into(),
        operator_root: TEST_ROOT.into(),
        binding_digest: hex64('a'),
        destination_digest: hex64('b'),
        root_identity_digest: hex64('c'),
        state_identity_digest: hex64('d'),
        owner_record_digest: hex64('e'),
        index_epoch_digest: hex64('f'),
        repo_id: hex64('1'),
        qualification_digest: hex64('2'),
        selection_revision: 10,
        policy_revision: 20,
        domain_revision: 30,
    }
}

// ============================================================================
// Controlled Real HTTP/1.1 S3 Server with Wire-Level Fault Injection
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WireEvent {
    seq: usize,
    method: String,
    key: String,
    if_match: Option<String>,
    if_none_match: Option<String>,
    range: Option<String>,
    status: u16,
    etag: Option<String>,
    fault_applied: Option<String>,
}

#[derive(Clone)]
struct S3Obj {
    bytes: Vec<u8>,
    etag: String,
}

#[derive(Clone)]
enum ServerFault {
    DropBeforeCommit { key_suffix: String, remaining: usize },
    DropAfterCommit { key_suffix: String, remaining: usize },
    CorruptNextGet { key_suffix: String, remaining: usize },
}

#[derive(Default)]
struct ControlledS3State {
    objects: BTreeMap<String, S3Obj>,
    events: Vec<WireEvent>,
    fault: Option<ServerFault>,
    head_race_barrier: Option<(String, Arc<Barrier>)>,
}

fn md5_strong_etag(bytes: &[u8]) -> String {
    let mut h = Md5::new();
    h.update(bytes);
    format!("\"{:x}\"", h.finalize())
}

struct ControlledS3Server {
    endpoint: String,
    state: Arc<Mutex<ControlledS3State>>,
    _runtime: tokio::runtime::Runtime,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
}

impl ControlledS3Server {
    fn start() -> Result<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()?;
        let state = Arc::new(Mutex::new(ControlledS3State::default()));
        let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
        let st_accept = state.clone();
        let addr = rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let local_addr = listener.local_addr()?;
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = &mut rx => break,
                        res = listener.accept() => {
                            if let Ok((stream, _)) = res {
                                let st = st_accept.clone();
                                tokio::spawn(async move {
                                    let _ = handle_http1_connection(stream, st).await;
                                });
                            }
                        }
                    }
                }
            });
            Ok::<_, anyhow::Error>(local_addr)
        })?;
        Ok(Self {
            endpoint: format!("http://127.0.0.1:{}", addr.port()),
            state,
            _runtime: rt,
            shutdown: Some(tx),
        })
    }

    fn set_fault(&self, fault: Option<ServerFault>) {
        self.state.lock().unwrap().fault = fault;
    }

    fn set_head_race_barrier(&self, key_suffix: &str, participants: usize) {
        self.state.lock().unwrap().head_race_barrier =
            Some((key_suffix.to_owned(), Arc::new(Barrier::new(participants))));
    }

    fn clear_head_race_barrier(&self) {
        self.state.lock().unwrap().head_race_barrier = None;
    }

    fn seed_raw_object(&self, rel_key: &str, bytes: &[u8]) -> String {
        let full_key = format!("{}{}", TEST_ROOT.trim_start_matches('/'), rel_key);
        let etag = md5_strong_etag(bytes);
        self.state.lock().unwrap().objects.insert(
            full_key,
            S3Obj {
                bytes: bytes.to_vec(),
                etag: etag.clone(),
            },
        );
        etag
    }

    fn read_object_direct(&self, rel_key: &str) -> Option<Vec<u8>> {
        let full_key = format!("{}{}", TEST_ROOT.trim_start_matches('/'), rel_key);
        self.state
            .lock()
            .unwrap()
            .objects
            .get(&full_key)
            .map(|o| o.bytes.clone())
    }

    fn remove_object_out_of_band(&self, rel_key: &str) -> bool {
        let full_key = format!("{}{}", TEST_ROOT.trim_start_matches('/'), rel_key);
        self.state
            .lock()
            .unwrap()
            .objects
            .remove(&full_key)
            .is_some()
    }

    fn all_keys(&self) -> Vec<String> {
        let prefix = TEST_ROOT.trim_start_matches('/');
        self.state
            .lock()
            .unwrap()
            .objects
            .keys()
            .map(|k| k.strip_prefix(prefix).unwrap_or(k).to_owned())
            .collect()
    }

    fn events(&self) -> Vec<WireEvent> {
        self.state.lock().unwrap().events.clone()
    }
}

impl Drop for ControlledS3Server {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

async fn read_http_request(
    stream: &mut TcpStream,
) -> Result<Option<(String, String, BTreeMap<String, String>, Vec<u8>)>> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
        ensure!(buf.len() <= 256 * 1024, "HTTP header too large");
    };
    let head_str = std::str::from_utf8(&buf[..header_end])?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().context("missing request line")?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().context("missing method")?.to_owned();
    let target = parts.next().context("missing target")?.to_owned();
    let mut headers = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let mut body = buf[header_end..].to_vec();
    if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        // Decode HTTP/1.1 chunked body.
        let mut raw = body;
        let mut decoded = Vec::new();
        loop {
            let crlf = loop {
                if let Some(p) = raw.windows(2).position(|w| w == b"\r\n") {
                    break p;
                }
                let n = stream.read(&mut tmp).await?;
                ensure!(n > 0, "unexpected EOF in chunked header");
                raw.extend_from_slice(&tmp[..n]);
            };
            let size_hex = std::str::from_utf8(&raw[..crlf])?
                .split(';')
                .next()
                .unwrap_or("0")
                .trim();
            let chunk_len = usize::from_str_radix(size_hex, 16)?;
            raw.drain(..crlf + 2);
            if chunk_len == 0 {
                break;
            }
            while raw.len() < chunk_len + 2 {
                let n = stream.read(&mut tmp).await?;
                ensure!(n > 0, "unexpected EOF in chunked body");
                raw.extend_from_slice(&tmp[..n]);
            }
            decoded.extend_from_slice(&raw[..chunk_len]);
            raw.drain(..chunk_len + 2);
        }
        body = decoded;
    } else if let Some(cl) = headers.get("content-length") {
        let want: usize = cl.parse()?;
        while body.len() < want {
            let n = stream.read(&mut tmp).await?;
            ensure!(n > 0, "unexpected EOF reading Content-Length body");
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(want);
    }
    Ok(Some((method, target, headers, body)))
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    extra_headers: &[(&str, String)],
    body: &[u8],
    send_body: bool,
) -> Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    if send_body && !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;
    Ok(())
}

async fn handle_http1_connection(
    mut stream: TcpStream,
    state: Arc<Mutex<ControlledS3State>>,
) -> Result<()> {
    let Some((method, target, headers, body)) = read_http_request(&mut stream).await? else {
        return Ok(());
    };
    let (raw_path, _query) = target.split_once('?').unwrap_or((&target, ""));
    let decoded_path = percent_encoding::percent_decode_str(raw_path)
        .decode_utf8_lossy()
        .into_owned();
    let bucket_prefix = format!("/{TEST_BUCKET}/");
    let obj_key = decoded_path
        .strip_prefix(&bucket_prefix)
        .unwrap_or("")
        .to_owned();
    let if_match = headers.get("if-match").cloned();
    let if_none_match = headers.get("if-none-match").cloned();
    let range_hdr = headers.get("range").cloned();
    let auth_ok = headers
        .get("authorization")
        .is_some_and(|v| v.starts_with("AWS4-HMAC-SHA256 "));

    if !auth_ok {
        write_http_response(&mut stream, 403, "Forbidden", &[], b"", true).await?;
        return Ok(());
    }

    // If this is a PUT matching the head race barrier, synchronize both concurrent writers
    // OUTSIDE the state mutex so both threads hit the atomic CAS simultaneously.
    if method == "PUT" {
        let maybe_barrier = {
            let g = state.lock().unwrap();
            g.head_race_barrier
                .as_ref()
                .filter(|(suffix, _)| obj_key.ends_with(suffix))
                .map(|(_, b)| b.clone())
        };
        if let Some(barrier) = maybe_barrier {
            tokio::task::spawn_blocking(move || {
                barrier.wait();
            })
            .await?;
        }
    }

    // Execute request atomically under state lock.
    enum Action {
        DropSocket,
        Send {
            status: u16,
            reason: &'static str,
            headers: Vec<(&'static str, String)>,
            body: Vec<u8>,
            send_body: bool,
        },
    }

    let action = {
        let mut g = state.lock().unwrap();
        let record = |g: &mut ControlledS3State,
                      status: u16,
                      etag: Option<String>,
                      fault_applied: Option<String>| {
            let seq = g.events.len() + 1;
            g.events.push(WireEvent {
                seq,
                method: method.clone(),
                key: obj_key.clone(),
                if_match: if_match.clone(),
                if_none_match: if_none_match.clone(),
                range: range_hdr.clone(),
                status,
                etag,
                fault_applied,
            });
        };

        match method.as_str() {
            "PUT" => {
                // Fault: DropBeforeCommit -> drop TCP socket without mutating S3 state!
                let drop_before = match g.fault.as_mut() {
                    Some(ServerFault::DropBeforeCommit {
                        key_suffix,
                        remaining,
                    }) if *remaining > 0 && obj_key.ends_with(key_suffix.as_str()) => {
                        *remaining -= 1;
                        true
                    }
                    _ => false,
                };
                if drop_before {
                    record(&mut g, 0, None, Some("drop_before_commit".into()));
                    Action::DropSocket
                } else {
                    let existing_etag = g.objects.get(&obj_key).map(|o| o.etag.clone());
                    let cond_ok = match (if_none_match.as_deref(), if_match.as_deref()) {
                        (Some("*"), None) => existing_etag.is_none(),
                        (None, Some(want)) => existing_etag.as_deref() == Some(want),
                        (None, None) => true,
                        _ => false,
                    };
                    if !cond_ok {
                        record(&mut g, 412, existing_etag, None);
                        let xml = b"<Error><Code>PreconditionFailed</Code><Message>Conditional PUT failed</Message></Error>".to_vec();
                        Action::Send {
                            status: 412,
                            reason: "Precondition Failed",
                            headers: vec![("Content-Type", "application/xml".into())],
                            body: xml,
                            send_body: true,
                        }
                    } else {
                        let new_etag = md5_strong_etag(&body);
                        g.objects.insert(
                            obj_key.clone(),
                            S3Obj {
                                bytes: body,
                                etag: new_etag.clone(),
                            },
                        );
                        // Fault: DropAfterCommit -> object IS durably committed in S3,
                        // now drop TCP socket with ZERO response bytes!
                        let drop_after = match g.fault.as_mut() {
                            Some(ServerFault::DropAfterCommit {
                                key_suffix,
                                remaining,
                            }) if *remaining > 0 && obj_key.ends_with(key_suffix.as_str()) => {
                                *remaining -= 1;
                                true
                            }
                            _ => false,
                        };
                        if drop_after {
                            record(&mut g, 0, Some(new_etag), Some("drop_after_commit".into()));
                            Action::DropSocket
                        } else {
                            record(&mut g, 200, Some(new_etag.clone()), None);
                            Action::Send {
                                status: 200,
                                reason: "OK",
                                headers: vec![("ETag", new_etag)],
                                body: Vec::new(),
                                send_body: true,
                            }
                        }
                    }
                }
            }
            "HEAD" => match g.objects.get(&obj_key).cloned() {
                None => {
                    record(&mut g, 404, None, None);
                    Action::Send {
                        status: 404,
                        reason: "Not Found",
                        headers: vec![],
                        body: Vec::new(),
                        send_body: false,
                    }
                }
                Some(obj) => {
                    if let Some(want) = if_match.as_deref() {
                        if obj.etag != want {
                            record(&mut g, 412, Some(obj.etag), None);
                            Action::Send {
                                status: 412,
                                reason: "Precondition Failed",
                                headers: vec![],
                                body: Vec::new(),
                                send_body: false,
                            }
                        } else {
                            record(&mut g, 200, Some(obj.etag.clone()), None);
                            Action::Send {
                                status: 200,
                                reason: "OK",
                                headers: vec![
                                    ("ETag", obj.etag),
                                    ("Content-Type", "application/octet-stream".into()),
                                ],
                                body: obj.bytes,
                                send_body: false,
                            }
                        }
                    } else {
                        record(&mut g, 200, Some(obj.etag.clone()), None);
                        Action::Send {
                            status: 200,
                            reason: "OK",
                            headers: vec![
                                ("ETag", obj.etag),
                                ("Content-Type", "application/octet-stream".into()),
                            ],
                            body: obj.bytes,
                            send_body: false,
                        }
                    }
                }
            },
            "GET" => match g.objects.get(&obj_key).cloned() {
                None => {
                    record(&mut g, 404, None, None);
                    let xml = b"<Error><Code>NoSuchKey</Code></Error>".to_vec();
                    Action::Send {
                        status: 404,
                        reason: "Not Found",
                        headers: vec![("Content-Type", "application/xml".into())],
                        body: xml,
                        send_body: true,
                    }
                }
                Some(mut obj) => {
                    if if_match.as_deref().is_some_and(|want| obj.etag != want) {
                        record(&mut g, 412, Some(obj.etag), None);
                        let xml = b"<Error><Code>PreconditionFailed</Code></Error>".to_vec();
                        Action::Send {
                            status: 412,
                            reason: "Precondition Failed",
                            headers: vec![("Content-Type", "application/xml".into())],
                            body: xml,
                            send_body: true,
                        }
                    } else {
                        let corrupt = match g.fault.as_mut() {
                            Some(ServerFault::CorruptNextGet {
                                key_suffix,
                                remaining,
                            }) if *remaining > 0 && obj_key.ends_with(key_suffix.as_str()) => {
                                *remaining -= 1;
                                true
                            }
                            _ => false,
                        };
                        if corrupt && !obj.bytes.is_empty() {
                            obj.bytes[0] ^= 0xff;
                        }
                        if let Some(ref rh) = range_hdr {
                            if let Some(spec) = rh.strip_prefix("bytes=") {
                                if let Some((s, e)) = spec.split_once('-') {
                                    let start: usize = s.parse().unwrap_or(0);
                                    let end: usize = e.parse().unwrap_or(obj.bytes.len().saturating_sub(1));
                                    if start <= end && end < obj.bytes.len() {
                                        let slice = obj.bytes[start..=end].to_vec();
                                        let cr = format!("bytes {start}-{end}/{}", obj.bytes.len());
                                        record(
                                            &mut g,
                                            206,
                                            Some(obj.etag.clone()),
                                            corrupt.then(|| "corrupt_get".into()),
                                        );
                                        Action::Send {
                                            status: 206,
                                            reason: "Partial Content",
                                            headers: vec![
                                                ("ETag", obj.etag),
                                                ("Content-Range", cr),
                                                ("Content-Type", "application/octet-stream".into()),
                                            ],
                                            body: slice,
                                            send_body: true,
                                        }
                                    } else {
                                        record(&mut g, 416, Some(obj.etag), None);
                                        Action::Send {
                                            status: 416,
                                            reason: "Range Not Satisfiable",
                                            headers: vec![],
                                            body: Vec::new(),
                                            send_body: true,
                                        }
                                    }
                                } else {
                                    record(&mut g, 400, None, None);
                                    Action::Send {
                                        status: 400,
                                        reason: "Bad Request",
                                        headers: vec![],
                                        body: Vec::new(),
                                        send_body: true,
                                    }
                                }
                            } else {
                                record(&mut g, 400, None, None);
                                Action::Send {
                                    status: 400,
                                    reason: "Bad Request",
                                    headers: vec![],
                                    body: Vec::new(),
                                    send_body: true,
                                }
                            }
                        } else {
                            record(
                                &mut g,
                                200,
                                Some(obj.etag.clone()),
                                corrupt.then(|| "corrupt_get".into()),
                            );
                            Action::Send {
                                status: 200,
                                reason: "OK",
                                headers: vec![
                                    ("ETag", obj.etag),
                                    ("Content-Type", "application/octet-stream".into()),
                                ],
                                body: obj.bytes,
                                send_body: true,
                            }
                        }
                    }
                }
            },
            _ => {
                record(&mut g, 405, None, None);
                Action::Send {
                    status: 405,
                    reason: "Method Not Allowed",
                    headers: vec![],
                    body: Vec::new(),
                    send_body: true,
                }
            }
        }
    };

    match action {
        Action::DropSocket => {
            // Abruptly drop TCP socket with zero response bytes sent.
            drop(stream);
        }
        Action::Send {
            status,
            reason,
            headers,
            body,
            send_body,
        } => {
            write_http_response(&mut stream, status, reason, &headers, &body, send_body).await?;
        }
    }
    Ok(())
}

// ============================================================================
// Real On-Disk Persistent SQLite Test Fixture (Test-Only Internal E Simulator)
// ============================================================================

struct SqliteDurableOwnerCatalogFixture {
    db_path: PathBuf,
    conn: Mutex<Connection>,
}

impl SqliteDurableOwnerCatalogFixture {
    fn open_or_init(db_path: &Path, initial_owner: Option<&OwnerAuthoritySnapshot>) -> Result<Self> {
        let mut conn = Connection::open(db_path)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS fixture_owner_meta (
                 id INTEGER PRIMARY KEY CHECK(id = 1),
                 owner_json TEXT NOT NULL,
                 owner_scope_digest TEXT NOT NULL,
                 catalog_generation INTEGER NOT NULL,
                 catalog_digest TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS fixture_durable_intents (
                 attempt_id TEXT PRIMARY KEY,
                 proposal_id TEXT NOT NULL UNIQUE,
                 domain TEXT NOT NULL,
                 logical_head_id TEXT NOT NULL,
                 canonical_path TEXT NOT NULL,
                 phase TEXT NOT NULL,
                 intent_json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS fixture_catalog_entries (
                 canonical_path TEXT PRIMARY KEY,
                 domain TEXT NOT NULL,
                 logical_head_id TEXT NOT NULL,
                 tombstoned INTEGER NOT NULL,
                 entry_json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS fixture_catalog_history (
                 domain TEXT NOT NULL,
                 logical_head_id TEXT NOT NULL,
                 generation INTEGER NOT NULL,
                 attempt_id TEXT NOT NULL UNIQUE,
                 record_json TEXT NOT NULL,
                 PRIMARY KEY (domain, logical_head_id, generation)
             );
             CREATE TABLE IF NOT EXISTS fixture_commit_receipts (
                 operation TEXT PRIMARY KEY,
                 receipt_json TEXT NOT NULL
             ) WITHOUT ROWID;",
        )?;
        let exists: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM fixture_owner_meta WHERE id = 1)",
            [],
            |r| r.get(0),
        )?;
        if !exists {
            let owner = initial_owner.context("initial_owner required for fresh fixture DB")?;
            let scope = owner.stable_owner_scope_digest()?;
            let empty_digest = compute_catalog_digest(&scope, 0, &BTreeMap::new(), &[])?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "INSERT INTO fixture_owner_meta (id, owner_json, owner_scope_digest, catalog_generation, catalog_digest)
                 VALUES (1, ?1, ?2, 0, ?3)",
                params![serde_json::to_string(owner)?, scope, empty_digest],
            )?;
            tx.commit()?;
        }
        Ok(Self {
            db_path: db_path.to_path_buf(),
            conn: Mutex::new(conn),
        })
    }

    /// Reopen the exact same on-disk SQLite database to simulate a fresh process restart.
    fn reopen_after_restart(db_path: &Path) -> Result<Self> {
        Self::open_or_init(db_path, None)
    }

    fn update_owner_authority(&self, new_owner: &OwnerAuthoritySnapshot) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let scope = new_owner.stable_owner_scope_digest()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE fixture_owner_meta SET owner_json = ?1, owner_scope_digest = ?2 WHERE id = 1",
            params![serde_json::to_string(new_owner)?, scope],
        )?;
        tx.commit()?;
        Ok(())
    }

    #[allow(dead_code)]
    fn db_path(&self) -> &Path {
        &self.db_path
    }
}

fn compute_catalog_digest(
    owner_scope_digest: &str,
    catalog_generation: u64,
    entries: &BTreeMap<String, CatalogEntryRecord>,
    history: &[CommittedGenerationRecord],
) -> Result<String> {
    let bytes = serde_json::to_vec(&(
        "r2-4-fixture-catalog-v1",
        owner_scope_digest,
        catalog_generation,
        entries,
        history,
    ))?;
    Ok(blake3_hex(&bytes))
}

fn read_catalog_in_tx(tx: &rusqlite::Transaction<'_>) -> Result<(OwnerAuthoritySnapshot, CatalogStateSnapshot)> {
    let (owner_json, owner_scope_digest, cat_gen, cat_digest): (String, String, i64, String) =
        tx.query_row(
            "SELECT owner_json, owner_scope_digest, catalog_generation, catalog_digest
             FROM fixture_owner_meta WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
    let owner: OwnerAuthoritySnapshot = serde_json::from_str(&owner_json)?;
    let mut entries = BTreeMap::new();
    {
        let mut stmt = tx.prepare(
            "SELECT canonical_path, entry_json FROM fixture_catalog_entries ORDER BY canonical_path",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (k, j) = row?;
            let rec: CatalogEntryRecord = serde_json::from_str(&j)?;
            entries.insert(k, rec);
        }
    }
    let mut history = Vec::new();
    {
        let mut stmt = tx.prepare(
            "SELECT record_json FROM fixture_catalog_history ORDER BY domain, logical_head_id, generation",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for row in rows {
            history.push(serde_json::from_str::<CommittedGenerationRecord>(&row?)?);
        }
    }
    Ok((
        owner,
        CatalogStateSnapshot {
            owner_scope_digest,
            catalog_generation: cat_gen as u64,
            catalog_digest: cat_digest,
            entries,
            historical_generations: history,
        },
    ))
}

fn phase_str(p: DurableIntentPhase) -> &'static str {
    match p {
        DurableIntentPhase::Prepared => "prepared",
        DurableIntentPhase::ObjectsPublished => "objects_published",
        DurableIntentPhase::HeadDispatchArmed => "head_dispatch_armed",
        DurableIntentPhase::HeadObserved => "head_observed",
        DurableIntentPhase::Committed => "committed",
        DurableIntentPhase::Conflict412Retained => "conflict_412_retained",
        DurableIntentPhase::UncommittedRetained => "uncommitted_retained",
        DurableIntentPhase::UnknownRetained => "unknown_retained",
        DurableIntentPhase::Rejected => "rejected",
    }
}

impl LocalDurablePublicationStore for SqliteDurableOwnerCatalogFixture {
    fn current_owner(&self) -> Result<OwnerAuthoritySnapshot> {
        let conn = self.conn.lock().unwrap();
        let owner_json: String = conn.query_row(
            "SELECT owner_json FROM fixture_owner_meta WHERE id = 1",
            [],
            |r| r.get(0),
        )?;
        Ok(serde_json::from_str(&owner_json)?)
    }

    fn load_catalog_state(&self) -> Result<CatalogStateSnapshot> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let (_, snap) = read_catalog_in_tx(&tx)?;
        Ok(snap)
    }

    fn begin_durable_intent(&self, req: &BeginIntentRequest) -> Result<DurableIntentRecord> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (owner, catalog) = read_catalog_in_tx(&tx)?;
        ensure!(
            owner == req.expected_owner,
            "SQLite CAS begin_durable_intent: owner/revision mismatch"
        );
        ensure!(
            catalog.catalog_generation == req.expected_catalog_generation
                && catalog.catalog_digest == req.expected_catalog_digest,
            "SQLite CAS begin_durable_intent: expected catalog token mismatch"
        );
        let canonical = canonicalize_logical_path(&req.identity.logical_path)?;
        let attempt_id = format!("att-{}", uuid::Uuid::new_v4());
        let record = DurableIntentRecord {
            attempt_id: attempt_id.clone(),
            operation: req.operation.clone(),
            proposal_id: req.proposal_id.clone(),
            owner: req.expected_owner.clone(),
            identity: req.identity.clone(),
            generation: req.generation,
            expected_catalog_generation: req.expected_catalog_generation,
            expected_catalog_digest: req.expected_catalog_digest.clone(),
            expected_predecessor_head_etag: req.expected_predecessor_head_etag.clone(),
            expected_predecessor_manifest_digest: req.expected_predecessor_manifest_digest.clone(),
            head_key: req.head_key.clone(),
            manifest_key: String::new(),
            manifest_digest: String::new(),
            manifest_bytes: 0,
            manifest_etag: None,
            head_pointer_digest: None,
            head_pointer_bytes: None,
            observed_head_etag: None,
            logical_bytes: req.logical_bytes,
            logical_blake3: req.logical_blake3.clone(),
            logical_sha256: req.logical_sha256.clone(),
            planned_objects: req.planned_objects.clone(),
            verified_objects: Vec::new(),
            phase: DurableIntentPhase::Prepared,
            last_note: None,
        };
        tx.execute(
            "INSERT INTO fixture_durable_intents
             (attempt_id, proposal_id, domain, logical_head_id, canonical_path, phase, intent_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                &attempt_id,
                &req.proposal_id,
                req.identity.domain.namespace_root(),
                &req.identity.logical_head_id,
                &canonical,
                phase_str(DurableIntentPhase::Prepared),
                serde_json::to_string(&record)?,
            ],
        )?;
        tx.commit()?;
        Ok(record)
    }

    fn record_phase_evidence(
        &self,
        attempt_id: &str,
        expected_owner: &OwnerAuthoritySnapshot,
        update: PhaseEvidenceUpdate,
    ) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (owner, _) = read_catalog_in_tx(&tx)?;
        ensure!(owner == *expected_owner, "owner drifted during phase update");
        let raw: String = tx.query_row(
            "SELECT intent_json FROM fixture_durable_intents WHERE attempt_id = ?1",
            [attempt_id],
            |r| r.get(0),
        )?;
        let mut rec: DurableIntentRecord = serde_json::from_str(&raw)?;
        ensure!(
            rec.phase != DurableIntentPhase::Committed,
            "cannot mutate committed intent"
        );
        match update {
            PhaseEvidenceUpdate::ObjectsAndManifestPublished {
                verified_objects,
                manifest_key,
                manifest_digest,
                manifest_bytes,
                manifest_etag,
            } => {
                rec.verified_objects = verified_objects;
                rec.manifest_key = manifest_key;
                rec.manifest_digest = manifest_digest;
                rec.manifest_bytes = manifest_bytes;
                rec.manifest_etag = Some(manifest_etag);
                rec.phase = DurableIntentPhase::ObjectsPublished;
            }
            PhaseEvidenceUpdate::HeadDispatchArmed {
                head_pointer_digest,
                head_pointer_bytes,
            } => {
                rec.head_pointer_digest = Some(head_pointer_digest);
                rec.head_pointer_bytes = Some(head_pointer_bytes);
                rec.phase = DurableIntentPhase::HeadDispatchArmed;
            }
            PhaseEvidenceUpdate::HeadObserved { observed_head_etag } => {
                ensure!(is_strong_etag(&observed_head_etag), "weak head ETag refused");
                rec.observed_head_etag = Some(observed_head_etag);
                rec.phase = DurableIntentPhase::HeadObserved;
            }
        }
        tx.execute(
            "UPDATE fixture_durable_intents SET phase = ?1, intent_json = ?2 WHERE attempt_id = ?3",
            params![phase_str(rec.phase), serde_json::to_string(&rec)?, attempt_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn commit_catalog_cas_and_ack(&self, req: &CatalogCasAckRequest) -> Result<LocalCommitAck> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (owner, mut catalog) = read_catalog_in_tx(&tx)?;
        ensure!(
            owner == req.expected_owner,
            "SQLite CAS commit: owner/revision drifted"
        );
        ensure!(
            catalog.catalog_generation == req.expected_catalog_generation
                && catalog.catalog_digest == req.expected_catalog_digest,
            "SQLite CAS commit: expected catalog token mismatch (expected gen={}, actual gen={})",
            req.expected_catalog_generation,
            catalog.catalog_generation
        );
        let raw_intent: String = tx.query_row(
            "SELECT intent_json FROM fixture_durable_intents WHERE attempt_id = ?1",
            [&req.attempt_id],
            |r| r.get(0),
        )?;
        let mut intent: DurableIntentRecord = serde_json::from_str(&raw_intent)?;
        ensure!(
            intent.phase != DurableIntentPhase::Committed,
            "single local ack violation: attempt '{}' already committed",
            req.attempt_id
        );
        ensure!(
            intent.proposal_id == req.proposal_id
                && intent.identity.domain == req.committed.domain
                && intent.identity.logical_head_id == req.committed.logical_head_id
                && intent.generation == req.committed.generation
                && intent.manifest_digest == req.committed.manifest_digest,
            "SQLite CAS commit: intent and committed record disagree"
        );

        let canonical = canonicalize_logical_path(&req.committed.logical_path)?;
        let entry = CatalogEntryRecord {
            canonical_path: canonical.clone(),
            display_path: req.committed.logical_path.clone(),
            domain: req.committed.domain,
            logical_head_id: req.committed.logical_head_id.clone(),
            source_identity_digest: req.committed.source_identity_digest.clone(),
            current_generation: req.committed.generation,
            current_logical_revision: req.committed.logical_revision,
            tombstoned: false,
            current: req.committed.clone(),
        };

        tx.execute(
            "INSERT INTO fixture_catalog_entries (canonical_path, domain, logical_head_id, tombstoned, entry_json)
             VALUES (?1, ?2, ?3, 0, ?4)
             ON CONFLICT(canonical_path) DO UPDATE SET
                 domain = excluded.domain,
                 logical_head_id = excluded.logical_head_id,
                 tombstoned = 0,
                 entry_json = excluded.entry_json",
            params![
                &canonical,
                req.committed.domain.namespace_root(),
                &req.committed.logical_head_id,
                serde_json::to_string(&entry)?,
            ],
        )?;
        tx.execute(
            "INSERT INTO fixture_catalog_history (domain, logical_head_id, generation, attempt_id, record_json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                req.committed.domain.namespace_root(),
                &req.committed.logical_head_id,
                req.committed.generation as i64,
                &req.attempt_id,
                serde_json::to_string(&req.committed)?,
            ],
        )?;

        catalog.entries.insert(canonical, entry);
        catalog.historical_generations.push(req.committed.clone());
        catalog.historical_generations.sort_by(|a, b| {
            (a.domain.namespace_root(), &a.logical_head_id, a.generation)
                .cmp(&(b.domain.namespace_root(), &b.logical_head_id, b.generation))
        });
        let next_cat_gen = catalog.catalog_generation + 1;
        let next_digest = compute_catalog_digest(
            &catalog.owner_scope_digest,
            next_cat_gen,
            &catalog.entries,
            &catalog.historical_generations,
        )?;

        intent.phase = DurableIntentPhase::Committed;
        intent.observed_head_etag = Some(req.committed.head_etag.clone());
        intent.last_note = Some("single local ack committed".into());

        let receipt = LocalCommitReceipt {
            operation: req.operation.clone(),
            owner_digest: blake3_hex(&serde_json::to_vec(&owner)?),
            draft_digest: blake3_hex(&serde_json::to_vec(&intent)?),
            prior_catalog_digest: req.expected_catalog_digest.clone(),
            prior_generation: req.expected_catalog_generation,
            next_catalog_digest: next_digest.clone(),
            next_generation: next_cat_gen,
            observed_digest: blake3_hex(&serde_json::to_vec(&req.committed)?),
        };

        tx.execute(
            "INSERT INTO fixture_commit_receipts (operation, receipt_json) VALUES (?1, ?2)",
            params![&req.operation, serde_json::to_string(&receipt)?],
        )?;
        tx.execute(
            "UPDATE fixture_durable_intents SET phase = 'committed', intent_json = ?1 WHERE attempt_id = ?2",
            params![serde_json::to_string(&intent)?, &req.attempt_id],
        )?;
        tx.execute(
            "UPDATE fixture_owner_meta SET catalog_generation = ?1, catalog_digest = ?2 WHERE id = 1",
            params![next_cat_gen as i64, &next_digest],
        )?;
        tx.commit()?;

        Ok(LocalCommitAck {
            attempt_id: req.attempt_id.clone(),
            operation: req.operation.clone(),
            catalog_generation: next_cat_gen,
            new_catalog_digest: next_digest,
            acknowledged_generation: req.committed.generation,
            receipt,
        })
    }

    fn mark_intent_outcome(
        &self,
        attempt_id: &str,
        expected_owner: &OwnerAuthoritySnapshot,
        outcome: DurableIntentOutcome,
    ) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (owner, _) = read_catalog_in_tx(&tx)?;
        ensure!(owner == *expected_owner, "owner mismatch on mark_intent_outcome");
        let raw: String = tx.query_row(
            "SELECT intent_json FROM fixture_durable_intents WHERE attempt_id = ?1",
            [attempt_id],
            |r| r.get(0),
        )?;
        let mut rec: DurableIntentRecord = serde_json::from_str(&raw)?;
        ensure!(
            rec.phase != DurableIntentPhase::Committed,
            "cannot downgrade committed intent"
        );
        match outcome {
            DurableIntentOutcome::Rejected { reason } => {
                rec.phase = DurableIntentPhase::Rejected;
                rec.last_note = Some(reason);
            }
            DurableIntentOutcome::UncommittedRetained { reason } => {
                rec.phase = DurableIntentPhase::UncommittedRetained;
                rec.last_note = Some(reason);
            }
            DurableIntentOutcome::Conflict412Retained { reason, .. } => {
                rec.phase = DurableIntentPhase::Conflict412Retained;
                rec.last_note = Some(reason);
            }
            DurableIntentOutcome::UnknownRetained { reason } => {
                rec.phase = DurableIntentPhase::UnknownRetained;
                rec.last_note = Some(reason);
            }
        }
        tx.execute(
            "UPDATE fixture_durable_intents SET phase = ?1, intent_json = ?2 WHERE attempt_id = ?3",
            params![phase_str(rec.phase), serde_json::to_string(&rec)?, attempt_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn load_intent(&self, attempt_id: &str) -> Result<Option<DurableIntentRecord>> {
        let conn = self.conn.lock().unwrap();
        let raw: Option<String> = conn
            .query_row(
                "SELECT intent_json FROM fixture_durable_intents WHERE attempt_id = ?1",
                [attempt_id],
                |r| r.get(0),
            )
            .optional()?;
        raw.map(|s| serde_json::from_str(&s).map_err(Into::into))
            .transpose()
    }

    fn load_unresolved_intents(&self) -> Result<Vec<DurableIntentRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT intent_json FROM fixture_durable_intents
             WHERE phase NOT IN ('committed', 'rejected', 'uncommitted_retained')
             ORDER BY attempt_id",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str::<DurableIntentRecord>(&row?)?);
        }
        Ok(out)
    }

    fn inspect_committed_receipt(&self, operation: &str) -> Result<Option<LocalCommitReceipt>> {
        let conn = self.conn.lock().unwrap();
        let raw: Option<String> = conn
            .query_row(
                "SELECT receipt_json FROM fixture_commit_receipts WHERE operation = ?1",
                [operation],
                |r| r.get(0),
            )
            .optional()?;
        raw.map(|s| serde_json::from_str(&s).map_err(Into::into))
            .transpose()
    }

    fn apply_directory_mutation(
        &self,
        req: &DirectoryMutationRequest,
    ) -> Result<DirectoryMutationOutcome> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (owner, mut catalog) = read_catalog_in_tx(&tx)?;
        let total_hist_objs: usize = catalog
            .historical_generations
            .iter()
            .map(|g| g.objects.len())
            .sum();

        if owner != req.expected_owner {
            return Ok(DirectoryMutationOutcome::Rejected {
                reason: "owner authority or revision drifted".into(),
            });
        }
        if catalog.catalog_generation != req.expected_catalog_generation
            || catalog.catalog_digest != req.expected_catalog_digest
        {
            return Ok(DirectoryMutationOutcome::Rejected {
                reason: "expected catalog CAS token mismatch".into(),
            });
        }

        // Load all blocking/unresolved intents first!
        let mut blocking_intents = Vec::new();
        {
            let mut stmt = tx.prepare(
                "SELECT intent_json FROM fixture_durable_intents
                 WHERE phase NOT IN ('committed', 'rejected', 'uncommitted_retained')",
            )?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            for r in rows {
                let rec: DurableIntentRecord = serde_json::from_str(&r?)?;
                if rec.phase.blocks_mutation_or_cleanup() {
                    blocking_intents.push(rec);
                }
            }
        }

        let path_matches_dir = |canon: &str, dir_canon: &str| -> bool {
            canon == dir_canon || canon.starts_with(&format!("{dir_canon}/"))
        };

        // Determine affected entries & validate unknown-state & conflict guards.
        match &req.mutation {
            DirectoryMutationKind::RenamePath { from_path, to_path } => {
                let from_c = canonicalize_logical_path(from_path)?;
                let to_c = canonicalize_logical_path(to_path)?;
                let blockers: Vec<String> = blocking_intents
                    .iter()
                    .filter(|b| {
                        let bc = canonicalize_logical_path(&b.identity.logical_path).unwrap_or_default();
                        bc == from_c || bc == to_c
                    })
                    .map(|b| b.attempt_id.clone())
                    .collect();
                if !blockers.is_empty() {
                    return Ok(DirectoryMutationOutcome::UnknownStateHeld {
                        reason: "unresolved/unknown intent blocks path rename; historical objects preserved".into(),
                        blocking_attempt_ids: blockers,
                        historical_objects_preserved: total_hist_objs,
                    });
                }
                let Some(mut entry) = catalog.entries.get(&from_c).cloned() else {
                    return Ok(DirectoryMutationOutcome::Rejected {
                        reason: format!("source path '{from_path}' not found"),
                    });
                };
                if entry.tombstoned {
                    return Ok(DirectoryMutationOutcome::Rejected {
                        reason: format!("source path '{from_path}' is tombstoned"),
                    });
                }
                if from_c == to_c
                    || catalog
                        .entries
                        .get(&to_c)
                        .is_some_and(|e| !e.tombstoned)
                {
                    return Ok(DirectoryMutationOutcome::ConflictHeld {
                        reason: format!("rename destination '{to_path}' conflicts with existing active path"),
                        conflicting_paths: vec![to_c],
                        historical_objects_preserved: total_hist_objs,
                    });
                }
                catalog.entries.remove(&from_c);
                entry.canonical_path = to_c.clone();
                entry.display_path = to_path.clone();
                let affected = vec![entry.logical_head_id.clone()];
                catalog.entries.insert(to_c.clone(), entry.clone());

                tx.execute(
                    "DELETE FROM fixture_catalog_entries WHERE canonical_path = ?1",
                    [&from_c],
                )?;
                tx.execute(
                    "INSERT INTO fixture_catalog_entries (canonical_path, domain, logical_head_id, tombstoned, entry_json)
                     VALUES (?1, ?2, ?3, 0, ?4)
                     ON CONFLICT(canonical_path) DO UPDATE SET
                         domain = excluded.domain,
                         logical_head_id = excluded.logical_head_id,
                         tombstoned = 0,
                         entry_json = excluded.entry_json",
                    params![
                        &to_c,
                        entry.domain.namespace_root(),
                        &entry.logical_head_id,
                        serde_json::to_string(&entry)?,
                    ],
                )?;
                let next_gen = catalog.catalog_generation + 1;
                let next_digest = compute_catalog_digest(
                    &catalog.owner_scope_digest,
                    next_gen,
                    &catalog.entries,
                    &catalog.historical_generations,
                )?;
                tx.execute(
                    "UPDATE fixture_owner_meta SET catalog_generation = ?1, catalog_digest = ?2 WHERE id = 1",
                    params![next_gen as i64, &next_digest],
                )?;
                tx.commit()?;
                Ok(DirectoryMutationOutcome::Applied {
                    new_catalog_generation: next_gen,
                    new_catalog_digest: next_digest,
                    affected_heads: affected,
                    historical_objects_preserved: total_hist_objs,
                })
            }
            DirectoryMutationKind::RenameDirectory { from_dir, to_dir } => {
                let from_c = canonicalize_logical_path(from_dir)?;
                let to_c = canonicalize_logical_path(to_dir)?;
                let blockers: Vec<String> = blocking_intents
                    .iter()
                    .filter(|b| {
                        let bc = canonicalize_logical_path(&b.identity.logical_path).unwrap_or_default();
                        path_matches_dir(&bc, &from_c) || path_matches_dir(&bc, &to_c)
                    })
                    .map(|b| b.attempt_id.clone())
                    .collect();
                if !blockers.is_empty() {
                    return Ok(DirectoryMutationOutcome::UnknownStateHeld {
                        reason: "unresolved/unknown intent blocks directory rename; historical objects preserved".into(),
                        blocking_attempt_ids: blockers,
                        historical_objects_preserved: total_hist_objs,
                    });
                }
                let src_entries: Vec<(String, CatalogEntryRecord)> = catalog
                    .entries
                    .iter()
                    .filter(|(k, e)| !e.tombstoned && path_matches_dir(k, &from_c))
                    .map(|(k, e)| (k.clone(), e.clone()))
                    .collect();
                if src_entries.is_empty() {
                    return Ok(DirectoryMutationOutcome::Rejected {
                        reason: format!("source directory '{from_dir}' has no active entries"),
                    });
                }
                let mut conflicts = Vec::new();
                let mut remapped = Vec::new();
                let mut seen_dest = BTreeSet::new();
                for (old_c, mut entry) in src_entries {
                    let suffix = old_c
                        .strip_prefix(&from_c)
                        .unwrap_or("")
                        .trim_start_matches('/');
                    let new_display = if suffix.is_empty() {
                        to_dir.clone()
                    } else {
                        format!("{to_dir}/{suffix}")
                    };
                    let new_c = canonicalize_logical_path(&new_display)?;
                    if !seen_dest.insert(new_c.clone())
                        || catalog
                            .entries
                            .get(&new_c)
                            .is_some_and(|existing| !existing.tombstoned)
                    {
                        conflicts.push(new_c);
                    } else {
                        entry.canonical_path = new_c.clone();
                        entry.display_path = new_display;
                        remapped.push((old_c, new_c, entry));
                    }
                }
                if !conflicts.is_empty() {
                    return Ok(DirectoryMutationOutcome::ConflictHeld {
                        reason: format!("directory rename '{from_dir}' -> '{to_dir}' collides with existing active paths"),
                        conflicting_paths: conflicts,
                        historical_objects_preserved: total_hist_objs,
                    });
                }
                let mut affected = Vec::new();
                for (old_c, new_c, entry) in remapped {
                    affected.push(entry.logical_head_id.clone());
                    catalog.entries.remove(&old_c);
                    catalog.entries.insert(new_c.clone(), entry.clone());
                    tx.execute(
                        "DELETE FROM fixture_catalog_entries WHERE canonical_path = ?1",
                        [&old_c],
                    )?;
                    tx.execute(
                        "INSERT INTO fixture_catalog_entries (canonical_path, domain, logical_head_id, tombstoned, entry_json)
                         VALUES (?1, ?2, ?3, 0, ?4)
                         ON CONFLICT(canonical_path) DO UPDATE SET
                             domain = excluded.domain,
                             logical_head_id = excluded.logical_head_id,
                             tombstoned = 0,
                             entry_json = excluded.entry_json",
                        params![
                            &new_c,
                            entry.domain.namespace_root(),
                            &entry.logical_head_id,
                            serde_json::to_string(&entry)?,
                        ],
                    )?;
                }
                let next_gen = catalog.catalog_generation + 1;
                let next_digest = compute_catalog_digest(
                    &catalog.owner_scope_digest,
                    next_gen,
                    &catalog.entries,
                    &catalog.historical_generations,
                )?;
                tx.execute(
                    "UPDATE fixture_owner_meta SET catalog_generation = ?1, catalog_digest = ?2 WHERE id = 1",
                    params![next_gen as i64, &next_digest],
                )?;
                tx.commit()?;
                Ok(DirectoryMutationOutcome::Applied {
                    new_catalog_generation: next_gen,
                    new_catalog_digest: next_digest,
                    affected_heads: affected,
                    historical_objects_preserved: total_hist_objs,
                })
            }
            DirectoryMutationKind::DeletePath { path } => {
                let target_c = canonicalize_logical_path(path)?;
                let blockers: Vec<String> = blocking_intents
                    .iter()
                    .filter(|b| {
                        canonicalize_logical_path(&b.identity.logical_path).ok().as_deref()
                            == Some(target_c.as_str())
                    })
                    .map(|b| b.attempt_id.clone())
                    .collect();
                if !blockers.is_empty() {
                    return Ok(DirectoryMutationOutcome::UnknownStateHeld {
                        reason: "unresolved/unknown intent blocks delete; historical objects preserved without cleanup".into(),
                        blocking_attempt_ids: blockers,
                        historical_objects_preserved: total_hist_objs,
                    });
                }
                let Some(entry) = catalog.entries.get_mut(&target_c) else {
                    return Ok(DirectoryMutationOutcome::Rejected {
                        reason: format!("delete path '{path}' not found"),
                    });
                };
                if entry.tombstoned {
                    return Ok(DirectoryMutationOutcome::Rejected {
                        reason: format!("delete path '{path}' already tombstoned"),
                    });
                }
                entry.tombstoned = true;
                let entry_clone = entry.clone();
                tx.execute(
                    "UPDATE fixture_catalog_entries SET tombstoned = 1, entry_json = ?1 WHERE canonical_path = ?2",
                    params![serde_json::to_string(&entry_clone)?, &target_c],
                )?;
                let next_gen = catalog.catalog_generation + 1;
                let next_digest = compute_catalog_digest(
                    &catalog.owner_scope_digest,
                    next_gen,
                    &catalog.entries,
                    &catalog.historical_generations,
                )?;
                tx.execute(
                    "UPDATE fixture_owner_meta SET catalog_generation = ?1, catalog_digest = ?2 WHERE id = 1",
                    params![next_gen as i64, &next_digest],
                )?;
                tx.commit()?;
                Ok(DirectoryMutationOutcome::Applied {
                    new_catalog_generation: next_gen,
                    new_catalog_digest: next_digest,
                    affected_heads: vec![entry_clone.logical_head_id],
                    historical_objects_preserved: total_hist_objs,
                })
            }
            DirectoryMutationKind::DeleteDirectory { dir } => {
                let dir_c = canonicalize_logical_path(dir)?;
                let blockers: Vec<String> = blocking_intents
                    .iter()
                    .filter(|b| {
                        let bc = canonicalize_logical_path(&b.identity.logical_path).unwrap_or_default();
                        path_matches_dir(&bc, &dir_c)
                    })
                    .map(|b| b.attempt_id.clone())
                    .collect();
                if !blockers.is_empty() {
                    return Ok(DirectoryMutationOutcome::UnknownStateHeld {
                        reason: "unresolved/unknown intent blocks directory delete; historical objects preserved without cleanup".into(),
                        blocking_attempt_ids: blockers,
                        historical_objects_preserved: total_hist_objs,
                    });
                }
                let keys: Vec<String> = catalog
                    .entries
                    .iter()
                    .filter(|(k, e)| !e.tombstoned && path_matches_dir(k, &dir_c))
                    .map(|(k, _)| k.clone())
                    .collect();
                if keys.is_empty() {
                    return Ok(DirectoryMutationOutcome::Rejected {
                        reason: format!("directory '{dir}' has no active entries"),
                    });
                }
                let mut affected = Vec::new();
                for k in keys {
                    if let Some(entry) = catalog.entries.get_mut(&k) {
                        entry.tombstoned = true;
                        affected.push(entry.logical_head_id.clone());
                        tx.execute(
                            "UPDATE fixture_catalog_entries SET tombstoned = 1, entry_json = ?1 WHERE canonical_path = ?2",
                            params![serde_json::to_string(entry)?, &k],
                        )?;
                    }
                }
                let next_gen = catalog.catalog_generation + 1;
                let next_digest = compute_catalog_digest(
                    &catalog.owner_scope_digest,
                    next_gen,
                    &catalog.entries,
                    &catalog.historical_generations,
                )?;
                tx.execute(
                    "UPDATE fixture_owner_meta SET catalog_generation = ?1, catalog_digest = ?2 WHERE id = 1",
                    params![next_gen as i64, &next_digest],
                )?;
                tx.commit()?;
                Ok(DirectoryMutationOutcome::Applied {
                    new_catalog_generation: next_gen,
                    new_catalog_digest: next_digest,
                    affected_heads: affected,
                    historical_objects_preserved: total_hist_objs,
                })
            }
        }
    }
}

// ============================================================================
// Helper to Emit Per-Test Network/Local Conclusion Evidence
// ============================================================================

#[derive(Serialize)]
struct AcceptanceCaseSummary {
    case_id: &'static str,
    passed: bool,
    network_side_conclusion: serde_json::Value,
    local_side_conclusion: serde_json::Value,
    notes: String,
}

fn log_case_summary(summary: &AcceptanceCaseSummary) {
    println!(
        "[R2-4-ACCEPTANCE] {}",
        serde_json::to_string(summary).unwrap_or_default()
    );
}

// ============================================================================
// Test 1: Independent Logical Head Domains Coexist Without Interference
//         (DataPack vs DataSplit vs Preview vs Ordinary Raw)
// ============================================================================

#[test]
fn t1_two_logical_head_domains_coexist_disjoint_and_preserve_raw() -> Result<()> {
    let server = ControlledS3Server::start()?;
    let raw_body = b"ordinary-direct-raw-sync-file-must-never-be-touched";
    let _raw_etag = server.seed_raw_object("files/legacy/ordinary.txt", raw_body);

    let tmp = tempfile::tempdir()?;
    let db_path = tmp.path().join("r2_4_t1_catalog.sqlite");
    let owner = default_owner();
    let local = SqliteDurableOwnerCatalogFixture::open_or_init(&db_path, Some(&owner))?;
    let store = build_s3_store(&server.endpoint)?;
    let remote = OpenDalS3PublicationAdapter::from_store(&store)?;
    let coord = DirectS3PublicationCoordinator::new(&remote, &local);

    // Publish 1: DataPack domain logical head
    let cat0 = local.load_catalog_state()?;
    let pack_head_id = hex64('3');
    let pack_rep = coord.publish(&PublishRequest {
        expected_owner: owner.clone(),
        identity: LogicalHeadIdentity {
            domain: LogicalHeadDomain::DataPack,
            logical_head_id: pack_head_id.clone(),
            logical_path: "docs/pack-bundle.bin".into(),
            source_identity_digest: blake3_hex(b"src-pack-1"),
            logical_revision: 1,
        },
        expected_catalog_generation: cat0.catalog_generation,
        expected_catalog_digest: cat0.catalog_digest.clone(),
        objects: vec![ImmutableObjectPayload {
            bytes: b"data-pack-payload-001".to_vec(),
        }],
        metadata: BTreeMap::from([("layout".into(), "pack".into())]),
    })?;
    assert_eq!(pack_rep.status, PublishStatus::Committed);
    assert!(!pack_rep.downgraded_to_raw);
    assert!(matches!(
        pack_rep.network_conclusion,
        NetworkSideConclusion::HeadCommittedAndVerified { .. }
    ));
    assert!(matches!(
        pack_rep.local_conclusion,
        LocalSideConclusion::CatalogCasCommittedSingleAck {
            catalog_generation: 1,
            ..
        }
    ));

    // Publish 2: DataSplit domain logical head (even using identical logical_head_id hex!)
    let cat1 = local.load_catalog_state()?;
    let split_rep = coord.publish(&PublishRequest {
        expected_owner: owner.clone(),
        identity: LogicalHeadIdentity {
            domain: LogicalHeadDomain::DataSplit,
            logical_head_id: pack_head_id.clone(),
            logical_path: "video/split-movie.bin".into(),
            source_identity_digest: blake3_hex(b"src-split-1"),
            logical_revision: 1,
        },
        expected_catalog_generation: cat1.catalog_generation,
        expected_catalog_digest: cat1.catalog_digest.clone(),
        objects: vec![
            ImmutableObjectPayload {
                bytes: b"split-part-001-AAAA".to_vec(),
            },
            ImmutableObjectPayload {
                bytes: b"split-part-002-BBBB".to_vec(),
            },
        ],
        metadata: BTreeMap::from([("layout".into(), "split-v4".into())]),
    })?;
    assert_eq!(split_rep.status, PublishStatus::Committed);
    assert!(matches!(
        split_rep.local_conclusion,
        LocalSideConclusion::CatalogCasCommittedSingleAck {
            catalog_generation: 2,
            ..
        }
    ));

    // Publish 3: Preview domain logical head
    let cat2 = local.load_catalog_state()?;
    let preview_rep = coord.publish(&PublishRequest {
        expected_owner: owner.clone(),
        identity: LogicalHeadIdentity {
            domain: LogicalHeadDomain::Preview,
            logical_head_id: pack_head_id.clone(),
            logical_path: "thumbs/preview-item.bin".into(),
            source_identity_digest: blake3_hex(b"src-preview-1"),
            logical_revision: 1,
        },
        expected_catalog_generation: cat2.catalog_generation,
        expected_catalog_digest: cat2.catalog_digest.clone(),
        objects: vec![ImmutableObjectPayload {
            bytes: b"preview-thumb-bytes".to_vec(),
        }],
        metadata: BTreeMap::from([("layout".into(), "preview".into())]),
    })?;
    assert_eq!(preview_rep.status, PublishStatus::Committed);

    // Negative check: Processor publisher MUST refuse LogicalHeadDomain::Raw!
    let cat3 = local.load_catalog_state()?;
    let raw_attempt = coord.publish(&PublishRequest {
        expected_owner: owner.clone(),
        identity: LogicalHeadIdentity {
            domain: LogicalHeadDomain::Raw,
            logical_head_id: hex64('9'),
            logical_path: "legacy/raw.bin".into(),
            source_identity_digest: blake3_hex(b"src-raw"),
            logical_revision: 1,
        },
        expected_catalog_generation: cat3.catalog_generation,
        expected_catalog_digest: cat3.catalog_digest.clone(),
        objects: vec![ImmutableObjectPayload {
            bytes: b"must-not-write-raw".to_vec(),
        }],
        metadata: BTreeMap::new(),
    })?;
    assert_eq!(raw_attempt.status, PublishStatus::Rejected);
    assert_eq!(
        raw_attempt.network_conclusion,
        NetworkSideConclusion::NotDispatched
    );

    // Verify complete S3 namespace disjointness and ordinary Raw preservation.
    let keys = server.all_keys();
    assert!(keys.iter().any(|k| k.starts_with("data-pack/") && k.ends_with("/head")));
    assert!(keys.iter().any(|k| k.starts_with("data-split/") && k.ends_with("/head")));
    assert!(keys.iter().any(|k| k.starts_with("preview/") && k.ends_with("/head")));
    assert_eq!(
        server.read_object_direct("files/legacy/ordinary.txt").as_deref(),
        Some(raw_body.as_slice())
    );
    assert_eq!(
        keys.iter().filter(|k| k.starts_with("files/")).count(),
        1,
        "processor domains must never create keys under files/"
    );

    // Cold-read all three domains independently.
    let reader = DirectS3ColdReader::new(&remote);
    let r_pack = reader.cold_read_generation(&owner, pack_rep.committed_record.as_ref().unwrap())?;
    let r_split = reader.cold_read_generation(&owner, split_rep.committed_record.as_ref().unwrap())?;
    let r_prev = reader.cold_read_generation(&owner, preview_rep.committed_record.as_ref().unwrap())?;
    assert_eq!(r_pack.payload, b"data-pack-payload-001");
    assert_eq!(r_split.payload, b"split-part-001-AAAAsplit-part-002-BBBB");
    assert_eq!(r_prev.payload, b"preview-thumb-bytes");

    log_case_summary(&AcceptanceCaseSummary {
        case_id: "T1_disjoint_logical_head_domains_and_raw_isolation",
        passed: true,
        network_side_conclusion: serde_json::json!({
            "data_pack": pack_rep.network_conclusion,
            "data_split": split_rep.network_conclusion,
            "preview": preview_rep.network_conclusion,
            "raw_rejected": raw_attempt.network_conclusion,
        }),
        local_side_conclusion: serde_json::json!({
            "data_pack": pack_rep.local_conclusion,
            "data_split": split_rep.local_conclusion,
            "preview": preview_rep.local_conclusion,
            "raw_preserved": true,
        }),
        notes: "DataPack, DataSplit, Preview coexist under disjoint prefixes; Raw refused & legacy files/ untouched".into(),
    });
    Ok(())
}

// ============================================================================
// Test 2: Concurrent Competing Writers Trigger Real HTTP 412 & Safe Retention
// ============================================================================

#[test]
fn t2_concurrent_race_triggers_real_412_and_safe_retention() -> Result<()> {
    let server = ControlledS3Server::start()?;
    let tmp = tempfile::tempdir()?;
    let db_a_path = tmp.path().join("writer_a.sqlite");
    let db_b_path = tmp.path().join("writer_b.sqlite");
    let owner = default_owner();
    let local_a = Arc::new(SqliteDurableOwnerCatalogFixture::open_or_init(
        &db_a_path,
        Some(&owner),
    )?);
    let local_b = Arc::new(SqliteDurableOwnerCatalogFixture::open_or_init(
        &db_b_path,
        Some(&owner),
    )?);

    let head_id = hex64('4');
    let layout = NamespaceKeyLayout::new(&owner, LogicalHeadDomain::DataSplit, &head_id)?;
    let head_key = layout.head_key()?;

    // Arm concurrency barrier on S3 server so BOTH writers reach the atomic
    // conditional head PUT (`If-None-Match: *`) simultaneously.
    server.set_head_race_barrier(&head_key, 2);

    let ep_a = server.endpoint.clone();
    let ep_b = server.endpoint.clone();
    let owner_a = owner.clone();
    let owner_b = owner.clone();
    let head_a = head_id.clone();
    let head_b = head_id.clone();
    let la = local_a.clone();
    let lb = local_b.clone();

    let t_a = std::thread::spawn(move || -> Result<_> {
        let store = build_s3_store(&ep_a)?;
        let remote = OpenDalS3PublicationAdapter::from_store(&store)?;
        let coord = DirectS3PublicationCoordinator::new(&remote, la.as_ref());
        let cat = la.load_catalog_state()?;
        coord.publish(&PublishRequest {
            expected_owner: owner_a,
            identity: LogicalHeadIdentity {
                domain: LogicalHeadDomain::DataSplit,
                logical_head_id: head_a,
                logical_path: "shared/race-target.bin".into(),
                source_identity_digest: blake3_hex(b"race-src-A"),
                logical_revision: 1,
            },
            expected_catalog_generation: cat.catalog_generation,
            expected_catalog_digest: cat.catalog_digest,
            objects: vec![ImmutableObjectPayload {
                bytes: b"writer-A-winning-or-losing-payload".to_vec(),
            }],
            metadata: BTreeMap::from([("writer".into(), "A".into())]),
        })
    });
    let t_b = std::thread::spawn(move || -> Result<_> {
        let store = build_s3_store(&ep_b)?;
        let remote = OpenDalS3PublicationAdapter::from_store(&store)?;
        let coord = DirectS3PublicationCoordinator::new(&remote, lb.as_ref());
        let cat = lb.load_catalog_state()?;
        coord.publish(&PublishRequest {
            expected_owner: owner_b,
            identity: LogicalHeadIdentity {
                domain: LogicalHeadDomain::DataSplit,
                logical_head_id: head_b,
                logical_path: "shared/race-target.bin".into(),
                source_identity_digest: blake3_hex(b"race-src-B"),
                logical_revision: 1,
            },
            expected_catalog_generation: cat.catalog_generation,
            expected_catalog_digest: cat.catalog_digest,
            objects: vec![ImmutableObjectPayload {
                bytes: b"writer-B-winning-or-losing-payload".to_vec(),
            }],
            metadata: BTreeMap::from([("writer".into(), "B".into())]),
        })
    });

    let rep_a = t_a.join().expect("thread A panicked")?;
    let rep_b = t_b.join().expect("thread B panicked")?;
    server.clear_head_race_barrier();

    let (winner, loser, loser_db_path) = match (rep_a.status, rep_b.status) {
        (PublishStatus::Committed, PublishStatus::Conflict412Retained) => (rep_a, rep_b, &db_b_path),
        (PublishStatus::Conflict412Retained, PublishStatus::Committed) => (rep_b, rep_a, &db_a_path),
        other => bail!("expected exactly 1 Committed and 1 Conflict412Retained, got {other:?}"),
    };

    // Verify genuine wire HTTP 412 was sent by S3 server.
    let head_puts: Vec<WireEvent> = server
        .events()
        .into_iter()
        .filter(|e| e.method == "PUT" && e.key.ends_with(&head_key))
        .collect();
    assert_eq!(head_puts.len(), 2, "must execute exactly 2 one-shot PUTs with zero retries");
    assert!(head_puts.iter().any(|e| e.status == 200));
    assert!(head_puts.iter().any(|e| e.status == 412));

    assert!(matches!(
        loser.network_conclusion,
        NetworkSideConclusion::PreconditionFailed412 {
            http_status: 412,
            observed_remote_generation: Some(1),
            ..
        }
    ));
    assert!(matches!(
        loser.local_conclusion,
        LocalSideConclusion::RetainedConflict412 {
            catalog_generation: 0,
            ..
        }
    ));
    assert!(!loser.downgraded_to_raw);
    assert!(loser.historical_objects_preserved);

    // Reopen loser's SQLite DB after simulated restart and run read-only reconciliation:
    // must classify as RetainedConflict and never overwrite winner!
    drop(local_a);
    drop(local_b);
    let reopened_loser = SqliteDurableOwnerCatalogFixture::reopen_after_restart(loser_db_path)?;
    let store = build_s3_store(&server.endpoint)?;
    let remote = OpenDalS3PublicationAdapter::from_store(&store)?;
    let reconciler = DirectS3Reconciler::new(&remote, &reopened_loser);
    let loser_attempt = loser.attempt_id.as_deref().unwrap();
    let res = reconciler.reconcile_attempt_after_restart(loser_attempt)?;
    assert!(matches!(
        res,
        ReconcileResolution::RetainedConflict {
            network_conclusion: NetworkSideConclusion::ReadOnlyConfirmedRivalCommitted {
                rival_generation: 1,
                ..
            },
            local_conclusion: LocalSideConclusion::RetainedConflict412 {
                catalog_generation: 0,
                ..
            },
            downgraded_to_raw: false,
            historical_objects_preserved: true,
            ..
        }
    ));

    // Winner's object & head remain completely intact and cold-readable.
    let reader = DirectS3ColdReader::new(&remote);
    let verified = reader.cold_read_generation(&owner, winner.committed_record.as_ref().unwrap())?;
    assert!(
        verified.payload == b"writer-A-winning-or-losing-payload"
            || verified.payload == b"writer-B-winning-or-losing-payload"
    );

    log_case_summary(&AcceptanceCaseSummary {
        case_id: "T2_concurrent_race_real_412_and_safe_retention",
        passed: true,
        network_side_conclusion: serde_json::json!({
            "winner": winner.network_conclusion,
            "loser": loser.network_conclusion,
            "wire_head_put_statuses": head_puts.iter().map(|e| e.status).collect::<Vec<_>>(),
        }),
        local_side_conclusion: serde_json::json!({
            "winner": winner.local_conclusion,
            "loser": loser.local_conclusion,
            "loser_post_restart_reconcile": res,
        }),
        notes: "Two concurrent writers raced with barrier; 1 won (200+CAS+ack), 1 received genuine HTTP 412 and stayed Conflict412Retained with zero retry/overwrite".into(),
    });
    Ok(())
}

// ============================================================================
// Test 3: Lost Reply BEFORE Remote Head Commit + Process Restart Read-Only Reconcile
// ============================================================================

#[test]
fn t3_lost_reply_before_publish_and_restart_readonly_reconcile() -> Result<()> {
    let server = ControlledS3Server::start()?;
    let tmp = tempfile::tempdir()?;
    let db_path = tmp.path().join("r2_4_t3_before_publish.sqlite");
    let owner = default_owner();
    let head_id = hex64('5');
    let layout = NamespaceKeyLayout::new(&owner, LogicalHeadDomain::DataPack, &head_id)?;
    let head_key = layout.head_key()?;

    // Arm wire-level fault: drop TCP connection BEFORE committing the head PUT!
    server.set_fault(Some(ServerFault::DropBeforeCommit {
        key_suffix: head_key.clone(),
        remaining: 1,
    }));

    let attempt_id = {
        let local = SqliteDurableOwnerCatalogFixture::open_or_init(&db_path, Some(&owner))?;
        let store = build_s3_store(&server.endpoint)?;
        let remote = OpenDalS3PublicationAdapter::from_store(&store)?;
        let coord = DirectS3PublicationCoordinator::new(&remote, &local);
        let cat = local.load_catalog_state()?;
        let rep = coord.publish(&PublishRequest {
            expected_owner: owner.clone(),
            identity: LogicalHeadIdentity {
                domain: LogicalHeadDomain::DataPack,
                logical_head_id: head_id.clone(),
                logical_path: "crash/before-publish.bin".into(),
                source_identity_digest: blake3_hex(b"before-publish-src"),
                logical_revision: 1,
            },
            expected_catalog_generation: cat.catalog_generation,
            expected_catalog_digest: cat.catalog_digest,
            objects: vec![ImmutableObjectPayload {
                bytes: b"orphan-object-before-head-commit".to_vec(),
            }],
            metadata: BTreeMap::new(),
        })?;
        assert_eq!(rep.status, PublishStatus::UnknownRetained);
        assert!(matches!(
            rep.network_conclusion,
            NetworkSideConclusion::TransportUncertain { .. }
        ));
        assert!(matches!(
            rep.local_conclusion,
            LocalSideConclusion::UnknownRetained {
                catalog_generation: 0,
                ..
            }
        ));
        assert!(!rep.downgraded_to_raw);
        // Simulate abrupt process exit: drop coordinator, store, and SQLite connection!
        rep.attempt_id.unwrap()
    };

    // Process restart: reopen on-disk SQLite DB and run read-only reconciliation!
    let reopened = SqliteDurableOwnerCatalogFixture::reopen_after_restart(&db_path)?;
    let store = build_s3_store(&server.endpoint)?;
    let remote = OpenDalS3PublicationAdapter::from_store(&store)?;
    let reconciler = DirectS3Reconciler::new(&remote, &reopened);

    let events_before = server.events().len();
    let inspection = reconciler.inspect_attempt_readonly(&attempt_id)?;
    assert_eq!(inspection.verdict, ReconcileVerdict::ConfirmedUncommittedRetained);
    assert!(matches!(
        inspection.network_conclusion,
        NetworkSideConclusion::ReadOnlyConfirmedUncommitted {
            observed_remote_generation: None,
            ..
        }
    ));
    // Verify inspection issued ZERO PUT requests!
    let puts_during_inspect = server.events()[events_before..]
        .iter()
        .filter(|e| e.method == "PUT")
        .count();
    assert_eq!(puts_during_inspect, 0, "read-only inspection must never PUT");

    let resolution = reconciler.reconcile_attempt_after_restart(&attempt_id)?;
    assert!(matches!(
        resolution,
        ReconcileResolution::RetainedUncommitted {
            downgraded_to_raw: false,
            historical_objects_preserved: true,
            ..
        }
    ));
    let cat_after = reopened.load_catalog_state()?;
    assert_eq!(cat_after.catalog_generation, 0);
    assert!(cat_after.entries.is_empty());
    // Remote head still absent (no blind replay!) and no files/ Raw fallback!
    assert!(server.read_object_direct(&head_key).is_none());
    assert!(server.all_keys().iter().all(|k| !k.starts_with("files/")));

    log_case_summary(&AcceptanceCaseSummary {
        case_id: "T3_lost_reply_before_publish_restart_readonly_reconcile",
        passed: true,
        network_side_conclusion: serde_json::to_value(&inspection.network_conclusion)?,
        local_side_conclusion: serde_json::to_value(&resolution)?,
        notes: "TCP dropped before head commit; post-restart read-only reconcile confirmed uncommitted and retained without blind replay or Raw downgrade".into(),
    });
    Ok(())
}

// ============================================================================
// Test 4: Lost Reply AFTER Remote Head Commit + Process Restart Read-Only Reconcile
// ============================================================================

#[test]
fn t4_lost_reply_after_publish_and_restart_readonly_reconcile() -> Result<()> {
    let server = ControlledS3Server::start()?;
    let tmp = tempfile::tempdir()?;
    let db_path = tmp.path().join("r2_4_t4_after_publish.sqlite");
    let owner = default_owner();
    let head_id = hex64('6');
    let layout = NamespaceKeyLayout::new(&owner, LogicalHeadDomain::DataSplit, &head_id)?;
    let head_key = layout.head_key()?;
    let payload_bytes = b"committed-on-s3-but-tcp-dropped-before-200-reply";

    // Arm wire-level fault: S3 server COMMITS head atomically, THEN drops TCP socket!
    server.set_fault(Some(ServerFault::DropAfterCommit {
        key_suffix: head_key.clone(),
        remaining: 1,
    }));

    let attempt_id = {
        let local = SqliteDurableOwnerCatalogFixture::open_or_init(&db_path, Some(&owner))?;
        let store = build_s3_store(&server.endpoint)?;
        let remote = OpenDalS3PublicationAdapter::from_store(&store)?;
        let coord = DirectS3PublicationCoordinator::new(&remote, &local);
        let cat = local.load_catalog_state()?;
        let rep = coord.publish(&PublishRequest {
            expected_owner: owner.clone(),
            identity: LogicalHeadIdentity {
                domain: LogicalHeadDomain::DataSplit,
                logical_head_id: head_id.clone(),
                logical_path: "crash/after-publish.bin".into(),
                source_identity_digest: blake3_hex(b"after-publish-src"),
                logical_revision: 1,
            },
            expected_catalog_generation: cat.catalog_generation,
            expected_catalog_digest: cat.catalog_digest,
            objects: vec![ImmutableObjectPayload {
                bytes: payload_bytes.to_vec(),
            }],
            metadata: BTreeMap::from([("case".into(), "drop_after_commit".into())]),
        })?;
        assert_eq!(rep.status, PublishStatus::UnknownRetained);
        assert!(matches!(
            rep.network_conclusion,
            NetworkSideConclusion::TransportUncertain { .. }
        ));
        assert!(matches!(
            rep.local_conclusion,
            LocalSideConclusion::UnknownRetained {
                catalog_generation: 0,
                ..
            }
        ));
        // Confirm head WAS committed on S3 while local SQLite catalog is STILL at generation 0!
        assert!(server.read_object_direct(&head_key).is_some());
        assert_eq!(local.load_catalog_state()?.catalog_generation, 0);
        rep.attempt_id.unwrap()
    };

    // Process restart: reopen on-disk SQLite DB from scratch!
    let reopened = SqliteDurableOwnerCatalogFixture::reopen_after_restart(&db_path)?;
    let store = build_s3_store(&server.endpoint)?;
    let remote = OpenDalS3PublicationAdapter::from_store(&store)?;
    let reconciler = DirectS3Reconciler::new(&remote, &reopened);

    // Pure read-only inspection first: proves head + manifest + every immutable object!
    let events_before = server.events().len();
    let inspection = reconciler.inspect_attempt_readonly(&attempt_id)?;
    assert_eq!(
        inspection.verdict,
        ReconcileVerdict::ProvenCommittedNeedsLocalAck
    );
    assert!(inspection.manifest_verified);
    assert_eq!(inspection.objects_verified, 1);
    assert_eq!(inspection.objects_expected, 1);
    assert_eq!(
        server.events()[events_before..]
            .iter()
            .filter(|e| e.method == "PUT")
            .count(),
        0,
        "read-only reconcile inspection must perform ZERO writes"
    );

    // Now settle proven commit: executes expected-catalog CAS + single local ack!
    let resolution = reconciler.reconcile_attempt_after_restart(&attempt_id)?;
    let committed_rec = match &resolution {
        ReconcileResolution::SettledCommitted {
            ack,
            committed_record,
            network_conclusion,
            local_conclusion,
            downgraded_to_raw,
            historical_objects_preserved,
            ..
        } => {
            assert!(!downgraded_to_raw);
            assert!(historical_objects_preserved);
            assert_eq!(ack.catalog_generation, 1);
            assert!(matches!(
                network_conclusion,
                NetworkSideConclusion::ReadOnlyConfirmedCommitted {
                    generation: 1,
                    manifest_verified: true,
                    objects_verified: 1,
                    ..
                }
            ));
            assert!(matches!(
                local_conclusion,
                LocalSideConclusion::CatalogCasCommittedSingleAck {
                    catalog_generation: 1,
                    ..
                }
            ));
            committed_record.clone()
        }
        other => bail!("expected SettledCommitted, got {other:?}"),
    };

    // Single local ack idempotency: running reconciliation a second time returns AlreadySettled
    // and NEVER double-advances catalog_generation! Also verify durable receipt (`ba36e7e` aligned).
    let settled_intent = reopened.load_intent(&attempt_id)?.unwrap();
    let durable_receipt = reopened
        .inspect_committed_receipt(&settled_intent.operation)?
        .context("missing durable commit receipt aligned with ba36e7e")?;
    assert_eq!(durable_receipt.operation, settled_intent.operation);
    assert_eq!(durable_receipt.prior_generation, 0);
    assert_eq!(durable_receipt.next_generation, 1);

    let second = reconciler.reconcile_attempt_after_restart(&attempt_id)?;
    assert!(matches!(second, ReconcileResolution::AlreadySettled { .. }));
    assert_eq!(reopened.load_catalog_state()?.catalog_generation, 1);

    // Cold-read verify the settled record.
    let reader = DirectS3ColdReader::new(&remote);
    let cold = reader.cold_read_generation(&owner, &committed_rec)?;
    assert_eq!(cold.payload, payload_bytes);
    assert_eq!(cold.logical_blake3, blake3_hex(payload_bytes));
    assert_eq!(cold.logical_sha256, sha256_hex(payload_bytes));

    log_case_summary(&AcceptanceCaseSummary {
        case_id: "T4_lost_reply_after_publish_restart_readonly_reconcile",
        passed: true,
        network_side_conclusion: serde_json::to_value(&inspection.network_conclusion)?,
        local_side_conclusion: serde_json::to_value(&resolution)?,
        notes: "TCP dropped after S3 head commit; post-restart read-only reconcile verified head+manifest+objects and settled single local CAS ack idempotently".into(),
    });
    Ok(())
}

// ============================================================================
// Test 5: Wrong Owner / Wrong Revision / Object Existence Proof Failure Rejected
// ============================================================================

#[test]
fn t5_wrong_owner_wrong_revision_and_object_existence_proof_rejection() -> Result<()> {
    let server = ControlledS3Server::start()?;
    let tmp = tempfile::tempdir()?;
    let db_path = tmp.path().join("r2_4_t5_rejections.sqlite");
    let owner = default_owner();
    let local = SqliteDurableOwnerCatalogFixture::open_or_init(&db_path, Some(&owner))?;
    let store = build_s3_store(&server.endpoint)?;
    let remote = OpenDalS3PublicationAdapter::from_store(&store)?;
    let coord = DirectS3PublicationCoordinator::new(&remote, &local);
    let cat0 = local.load_catalog_state()?;

    // 5a) Wrong owner_record_digest rejected BEFORE any remote write.
    let mut bad_owner = owner.clone();
    bad_owner.owner_record_digest = hex64('9');
    let rep_bad_owner = coord.publish(&PublishRequest {
        expected_owner: bad_owner,
        identity: LogicalHeadIdentity {
            domain: LogicalHeadDomain::DataPack,
            logical_head_id: hex64('7'),
            logical_path: "neg/wrong-owner.bin".into(),
            source_identity_digest: blake3_hex(b"neg-1"),
            logical_revision: 1,
        },
        expected_catalog_generation: cat0.catalog_generation,
        expected_catalog_digest: cat0.catalog_digest.clone(),
        objects: vec![ImmutableObjectPayload {
            bytes: b"must-not-upload".to_vec(),
        }],
        metadata: BTreeMap::new(),
    })?;
    assert_eq!(rep_bad_owner.status, PublishStatus::Rejected);
    assert_eq!(
        rep_bad_owner.network_conclusion,
        NetworkSideConclusion::NotDispatched
    );

    // 5b) Wrong selection_revision / policy_revision / domain_revision rejected BEFORE remote write.
    let mut bad_rev_owner = owner.clone();
    bad_rev_owner.policy_revision += 1;
    let rep_bad_rev = coord.publish(&PublishRequest {
        expected_owner: bad_rev_owner,
        identity: LogicalHeadIdentity {
            domain: LogicalHeadDomain::DataPack,
            logical_head_id: hex64('7'),
            logical_path: "neg/wrong-rev.bin".into(),
            source_identity_digest: blake3_hex(b"neg-2"),
            logical_revision: 1,
        },
        expected_catalog_generation: cat0.catalog_generation,
        expected_catalog_digest: cat0.catalog_digest.clone(),
        objects: vec![ImmutableObjectPayload {
            bytes: b"must-not-upload".to_vec(),
        }],
        metadata: BTreeMap::new(),
    })?;
    assert_eq!(rep_bad_rev.status, PublishStatus::Rejected);
    assert_eq!(
        rep_bad_rev.network_conclusion,
        NetworkSideConclusion::NotDispatched
    );

    // 5c) Wrong logical_revision (fresh head claiming revision=2) rejected BEFORE remote write.
    let rep_bad_logical_rev = coord.publish(&PublishRequest {
        expected_owner: owner.clone(),
        identity: LogicalHeadIdentity {
            domain: LogicalHeadDomain::DataPack,
            logical_head_id: hex64('7'),
            logical_path: "neg/wrong-logical-rev.bin".into(),
            source_identity_digest: blake3_hex(b"neg-3"),
            logical_revision: 2,
        },
        expected_catalog_generation: cat0.catalog_generation,
        expected_catalog_digest: cat0.catalog_digest.clone(),
        objects: vec![ImmutableObjectPayload {
            bytes: b"must-not-upload".to_vec(),
        }],
        metadata: BTreeMap::new(),
    })?;
    assert_eq!(rep_bad_logical_rev.status, PublishStatus::Rejected);
    assert!(server.all_keys().is_empty(), "rejected requests must leave S3 completely empty");

    // 5d) Object existence proof failure during publish (corrupted object readback):
    // must halt BEFORE writing head!
    let obj_bytes = b"corrupted-on-readback-object";
    let obj_digest = blake3_hex(obj_bytes);
    let head_id_corrupt = hex64('8');
    let layout_corrupt =
        NamespaceKeyLayout::new(&owner, LogicalHeadDomain::DataPack, &head_id_corrupt)?;
    let obj_key_corrupt = layout_corrupt.immutable_object_key(&obj_digest)?;
    server.set_fault(Some(ServerFault::CorruptNextGet {
        key_suffix: obj_key_corrupt.clone(),
        remaining: 1,
    }));
    let rep_corrupt = coord.publish(&PublishRequest {
        expected_owner: owner.clone(),
        identity: LogicalHeadIdentity {
            domain: LogicalHeadDomain::DataPack,
            logical_head_id: head_id_corrupt.clone(),
            logical_path: "neg/corrupt-readback.bin".into(),
            source_identity_digest: blake3_hex(b"neg-corrupt"),
            logical_revision: 1,
        },
        expected_catalog_generation: cat0.catalog_generation,
        expected_catalog_digest: cat0.catalog_digest.clone(),
        objects: vec![ImmutableObjectPayload {
            bytes: obj_bytes.to_vec(),
        }],
        metadata: BTreeMap::new(),
    })?;
    assert_eq!(rep_corrupt.status, PublishStatus::UnknownRetained);
    assert!(matches!(
        rep_corrupt.network_conclusion,
        NetworkSideConclusion::ReadOnlyObjectProofFailed { .. }
    ));
    assert!(
        server
            .read_object_direct(&layout_corrupt.head_key()?)
            .is_none(),
        "head MUST NOT be written when object existence/integrity proof fails"
    );

    // 5e) Object existence proof failure during post-restart reconciliation:
    // Head committed after lost reply, but underlying immutable data object vanished on S3 ->
    // reconciler MUST refuse commit confirmation and retain UnknownRetained!
    let head_id_missing = hex64('9');
    let layout_missing =
        NamespaceKeyLayout::new(&owner, LogicalHeadDomain::DataSplit, &head_id_missing)?;
    let head_key_missing = layout_missing.head_key()?;
    let missing_obj_bytes = b"vanishing-immutable-object";
    let missing_obj_key = layout_missing.immutable_object_key(&blake3_hex(missing_obj_bytes))?;
    server.set_fault(Some(ServerFault::DropAfterCommit {
        key_suffix: head_key_missing.clone(),
        remaining: 1,
    }));
    let rep_lost = coord.publish(&PublishRequest {
        expected_owner: owner.clone(),
        identity: LogicalHeadIdentity {
            domain: LogicalHeadDomain::DataSplit,
            logical_head_id: head_id_missing.clone(),
            logical_path: "neg/missing-object.bin".into(),
            source_identity_digest: blake3_hex(b"neg-missing"),
            logical_revision: 1,
        },
        expected_catalog_generation: cat0.catalog_generation,
        expected_catalog_digest: cat0.catalog_digest.clone(),
        objects: vec![ImmutableObjectPayload {
            bytes: missing_obj_bytes.to_vec(),
        }],
        metadata: BTreeMap::new(),
    })?;
    assert_eq!(rep_lost.status, PublishStatus::UnknownRetained);
    // Out-of-band delete the immutable data object on S3 so existence proof MUST fail!
    assert!(server.remove_object_out_of_band(&missing_obj_key));

    let attempt_missing = rep_lost.attempt_id.unwrap();
    drop(local);
    let reopened = SqliteDurableOwnerCatalogFixture::reopen_after_restart(&db_path)?;
    let reconciler = DirectS3Reconciler::new(&remote, &reopened);
    let inspect_missing = reconciler.inspect_attempt_readonly(&attempt_missing)?;
    assert_eq!(inspect_missing.verdict, ReconcileVerdict::UnknownRetained);
    assert!(matches!(
        inspect_missing.network_conclusion,
        NetworkSideConclusion::ReadOnlyObjectProofFailed { .. }
    ));
    let res_missing = reconciler.reconcile_attempt_after_restart(&attempt_missing)?;
    assert!(matches!(
        res_missing,
        ReconcileResolution::RetainedUnknown { .. }
    ));
    assert_eq!(
        reopened.load_catalog_state()?.catalog_generation,
        0,
        "missing object must prevent local catalog advancement"
    );

    // 5f) Owner drift detected on restart -> reconciliation refuses settlement!
    let mut drifted_owner = owner.clone();
    drifted_owner.owner_record_digest = hex64('d');
    reopened.update_owner_authority(&drifted_owner)?;
    let inspect_drifted = reconciler.inspect_attempt_readonly(&attempt_missing)?;
    assert_eq!(inspect_drifted.verdict, ReconcileVerdict::UnknownRetained);

    log_case_summary(&AcceptanceCaseSummary {
        case_id: "T5_wrong_owner_revision_and_object_existence_proof_rejection",
        passed: true,
        network_side_conclusion: serde_json::json!({
            "bad_owner": rep_bad_owner.network_conclusion,
            "bad_revision": rep_bad_rev.network_conclusion,
            "corrupt_readback": rep_corrupt.network_conclusion,
            "missing_object_reconcile": inspect_missing.network_conclusion,
        }),
        local_side_conclusion: serde_json::json!({
            "bad_owner": rep_bad_owner.local_conclusion,
            "bad_revision": rep_bad_rev.local_conclusion,
            "missing_object_reconcile": res_missing,
            "catalog_generation_unchanged": reopened.load_catalog_state()?.catalog_generation,
        }),
        notes: "Wrong owner, wrong policy/logical revision, corrupted object readback, and missing object existence proof all explicitly rejected/held".into(),
    });
    Ok(())
}

// ============================================================================
// Test 6: Old & New Version Cold-Read Digest Verification (Strict 206 Range)
// ============================================================================

#[test]
fn t6_old_and_new_generation_cold_read_digest_verification() -> Result<()> {
    let server = ControlledS3Server::start()?;
    let tmp = tempfile::tempdir()?;
    let db_path = tmp.path().join("r2_4_t6_versions.sqlite");
    let owner = default_owner();
    let local = SqliteDurableOwnerCatalogFixture::open_or_init(&db_path, Some(&owner))?;
    let store = build_s3_store(&server.endpoint)?;
    let remote = OpenDalS3PublicationAdapter::from_store(&store)?;
    let coord = DirectS3PublicationCoordinator::new(&remote, &local);
    let head_id = hex64('a');

    // Generation 1 (Old Version)
    let v1_part1 = vec![0x11u8; 4096];
    let v1_part2 = vec![0x22u8; 2048];
    let mut v1_full = Vec::new();
    v1_full.extend_from_slice(&v1_part1);
    v1_full.extend_from_slice(&v1_part2);
    let cat0 = local.load_catalog_state()?;
    let rep_v1 = coord.publish(&PublishRequest {
        expected_owner: owner.clone(),
        identity: LogicalHeadIdentity {
            domain: LogicalHeadDomain::DataSplit,
            logical_head_id: head_id.clone(),
            logical_path: "archive/versioned.bin".into(),
            source_identity_digest: blake3_hex(b"ver-src-1"),
            logical_revision: 1,
        },
        expected_catalog_generation: cat0.catalog_generation,
        expected_catalog_digest: cat0.catalog_digest,
        objects: vec![
            ImmutableObjectPayload { bytes: v1_part1 },
            ImmutableObjectPayload { bytes: v1_part2 },
        ],
        metadata: BTreeMap::from([("version".into(), "v1".into())]),
    })?;
    assert_eq!(rep_v1.status, PublishStatus::Committed);
    let rec_v1 = rep_v1.committed_record.clone().unwrap();

    // Generation 2 (New Version via conditional `If-Match` on generation 1 ETag!)
    let v2_part1 = vec![0x33u8; 5000];
    let v2_part2 = vec![0x44u8; 3000];
    let mut v2_full = Vec::new();
    v2_full.extend_from_slice(&v2_part1);
    v2_full.extend_from_slice(&v2_part2);
    let cat1 = local.load_catalog_state()?;
    let rep_v2 = coord.publish(&PublishRequest {
        expected_owner: owner.clone(),
        identity: LogicalHeadIdentity {
            domain: LogicalHeadDomain::DataSplit,
            logical_head_id: head_id.clone(),
            logical_path: "archive/versioned.bin".into(),
            source_identity_digest: blake3_hex(b"ver-src-2"),
            logical_revision: 2,
        },
        expected_catalog_generation: cat1.catalog_generation,
        expected_catalog_digest: cat1.catalog_digest,
        objects: vec![
            ImmutableObjectPayload { bytes: v2_part1 },
            ImmutableObjectPayload { bytes: v2_part2 },
        ],
        metadata: BTreeMap::from([("version".into(), "v2".into())]),
    })?;
    assert_eq!(rep_v2.status, PublishStatus::Committed);
    let rec_v2 = rep_v2.committed_record.clone().unwrap();
    assert_ne!(rec_v1.head_etag, rec_v2.head_etag);

    // Verify generation 2 PUT used exact If-Match(gen1_etag).
    let gen2_put = server
        .events()
        .into_iter()
        .find(|e| {
            e.method == "PUT"
                && e.key.ends_with(&rec_v2.head_key)
                && e.if_match.as_deref() == Some(rec_v1.head_etag.as_str())
        })
        .context("generation 2 PUT did not send exact If-Match(gen1_etag)")?;
    assert_eq!(gen2_put.status, 200);

    // Cold-read BOTH old generation 1 AND new generation 2 from persisted catalog history!
    let cat2 = local.load_catalog_state()?;
    let hist_v1 = cat2
        .find_generation(LogicalHeadDomain::DataSplit, &head_id, 1)
        .context("old generation 1 missing from catalog history")?;
    let hist_v2 = cat2
        .find_generation(LogicalHeadDomain::DataSplit, &head_id, 2)
        .context("new generation 2 missing from catalog history")?;

    let reader = DirectS3ColdReader::new(&remote);
    let cold_v1 = reader.cold_read_generation(&owner, hist_v1)?;
    let cold_v2 = reader.cold_read_generation(&owner, hist_v2)?;

    assert_eq!(cold_v1.payload, v1_full);
    assert_eq!(cold_v1.logical_blake3, blake3_hex(&v1_full));
    assert_eq!(cold_v1.logical_sha256, sha256_hex(&v1_full));
    assert!(cold_v1.range_proofs.len() == 2 && cold_v1.range_proofs.iter().all(|p| p.http_status == 206));

    assert_eq!(cold_v2.payload, v2_full);
    assert_eq!(cold_v2.logical_blake3, blake3_hex(&v2_full));
    assert_eq!(cold_v2.logical_sha256, sha256_hex(&v2_full));
    assert!(cold_v2.range_proofs.len() == 2 && cold_v2.range_proofs.iter().all(|p| p.http_status == 206));

    log_case_summary(&AcceptanceCaseSummary {
        case_id: "T6_old_and_new_generation_cold_read_digest_verification",
        passed: true,
        network_side_conclusion: serde_json::json!({
            "gen1_publish": rep_v1.network_conclusion,
            "gen2_publish": rep_v2.network_conclusion,
            "gen1_cold_read_206_ranges": cold_v1.range_proofs.len(),
            "gen2_cold_read_206_ranges": cold_v2.range_proofs.len(),
        }),
        local_side_conclusion: serde_json::json!({
            "gen1_ack": rep_v1.local_conclusion,
            "gen2_ack": rep_v2.local_conclusion,
            "gen1_blake3": cold_v1.logical_blake3,
            "gen2_blake3": cold_v2.logical_blake3,
        }),
        notes: "Both old generation 1 and new generation 2 cold-read via strict HTTP 206 conditional ranges with exact BLAKE3/SHA-256 verification".into(),
    });
    Ok(())
}

// ============================================================================
// Test 7: Directory Rename / Delete / Conflict & Unknown State Preserves History
// ============================================================================

#[test]
fn t7_directory_rename_delete_conflict_and_unknown_state_preserves_history() -> Result<()> {
    let server = ControlledS3Server::start()?;
    let tmp = tempfile::tempdir()?;
    let db_path = tmp.path().join("r2_4_t7_directory_ops.sqlite");
    let owner = default_owner();
    let local = SqliteDurableOwnerCatalogFixture::open_or_init(&db_path, Some(&owner))?;
    let store = build_s3_store(&server.endpoint)?;
    let remote = OpenDalS3PublicationAdapter::from_store(&store)?;
    let coord = DirectS3PublicationCoordinator::new(&remote, &local);

    // Seed three committed entries: docs/a.bin, docs/b.bin, archive/a.bin
    let publish_one = |head_char: char, path: &str, data: &[u8]| -> Result<CommittedGenerationRecord> {
        let cat = local.load_catalog_state()?;
        let rep = coord.publish(&PublishRequest {
            expected_owner: owner.clone(),
            identity: LogicalHeadIdentity {
                domain: LogicalHeadDomain::DataPack,
                logical_head_id: hex64(head_char),
                logical_path: path.into(),
                source_identity_digest: blake3_hex(path.as_bytes()),
                logical_revision: 1,
            },
            expected_catalog_generation: cat.catalog_generation,
            expected_catalog_digest: cat.catalog_digest,
            objects: vec![ImmutableObjectPayload {
                bytes: data.to_vec(),
            }],
            metadata: BTreeMap::new(),
        })?;
        assert_eq!(rep.status, PublishStatus::Committed);
        Ok(rep.committed_record.unwrap())
    };

    let rec_a = publish_one('1', "docs/a.bin", b"dir-test-file-a")?;
    let rec_b = publish_one('2', "docs/b.bin", b"dir-test-file-b")?;
    let _rec_arch = publish_one('3', "archive/a.bin", b"dir-test-archive-a")?;

    // 7a) Conflict: rename directory `docs` -> `archive` collides with `archive/a.bin`!
    let cat = local.load_catalog_state()?;
    let conflict_out = coord.apply_directory_mutation(&DirectoryMutationRequest {
        expected_owner: owner.clone(),
        expected_catalog_generation: cat.catalog_generation,
        expected_catalog_digest: cat.catalog_digest.clone(),
        mutation: DirectoryMutationKind::RenameDirectory {
            from_dir: "docs".into(),
            to_dir: "archive".into(),
        },
    })?;
    assert!(matches!(
        conflict_out,
        DirectoryMutationOutcome::ConflictHeld {
            historical_objects_preserved: 3,
            ..
        }
    ));
    assert_eq!(local.load_catalog_state()?.catalog_generation, cat.catalog_generation);

    // 7b) Explicit directory rename: `docs` -> `renamed-docs` via expected-catalog CAS.
    let rename_out = coord.apply_directory_mutation(&DirectoryMutationRequest {
        expected_owner: owner.clone(),
        expected_catalog_generation: cat.catalog_generation,
        expected_catalog_digest: cat.catalog_digest,
        mutation: DirectoryMutationKind::RenameDirectory {
            from_dir: "docs".into(),
            to_dir: "renamed-docs".into(),
        },
    })?;
    assert!(matches!(
        rename_out,
        DirectoryMutationOutcome::Applied {
            historical_objects_preserved: 3,
            ..
        }
    ));
    let cat_after_rename = local.load_catalog_state()?;
    assert!(cat_after_rename.entries.contains_key("renamed-docs/a.bin"));
    assert!(cat_after_rename.entries.contains_key("renamed-docs/b.bin"));
    assert!(!cat_after_rename.entries.contains_key("docs/a.bin"));

    // 7c) Explicit delete (tombstone): delete `renamed-docs/b.bin`; historical objects preserved!
    let del_out = coord.apply_directory_mutation(&DirectoryMutationRequest {
        expected_owner: owner.clone(),
        expected_catalog_generation: cat_after_rename.catalog_generation,
        expected_catalog_digest: cat_after_rename.catalog_digest,
        mutation: DirectoryMutationKind::DeletePath {
            path: "renamed-docs/b.bin".into(),
        },
    })?;
    assert!(matches!(
        del_out,
        DirectoryMutationOutcome::Applied {
            historical_objects_preserved: 3,
            ..
        }
    ));
    let cat_after_del = local.load_catalog_state()?;
    assert!(cat_after_del.entries.get("renamed-docs/b.bin").unwrap().tombstoned);

    // 7d) Inject an UNKNOWN/unresolved intent on `renamed-docs/a.bin` (generation 2 lost reply),
    // then attempt to rename or delete `renamed-docs` -> MUST return UnknownStateHeld and NEVER
    // auto-clean any historical remote objects!
    let layout_a = NamespaceKeyLayout::new(&owner, LogicalHeadDomain::DataPack, &hex64('1'))?;
    server.set_fault(Some(ServerFault::DropBeforeCommit {
        key_suffix: layout_a.head_key()?,
        remaining: 1,
    }));
    let rep_unknown = coord.publish(&PublishRequest {
        expected_owner: owner.clone(),
        identity: LogicalHeadIdentity {
            domain: LogicalHeadDomain::DataPack,
            logical_head_id: hex64('1'),
            logical_path: "renamed-docs/a.bin".into(),
            source_identity_digest: blake3_hex(b"docs/a.bin-v2"),
            logical_revision: 2,
        },
        expected_catalog_generation: cat_after_del.catalog_generation,
        expected_catalog_digest: cat_after_del.catalog_digest.clone(),
        objects: vec![ImmutableObjectPayload {
            bytes: b"dir-test-file-a-v2-uncertain".to_vec(),
        }],
        metadata: BTreeMap::new(),
    })?;
    assert_eq!(rep_unknown.status, PublishStatus::UnknownRetained);

    let keys_before_blocked_mutation = server.all_keys();
    let held_rename = coord.apply_directory_mutation(&DirectoryMutationRequest {
        expected_owner: owner.clone(),
        expected_catalog_generation: cat_after_del.catalog_generation,
        expected_catalog_digest: cat_after_del.catalog_digest.clone(),
        mutation: DirectoryMutationKind::RenameDirectory {
            from_dir: "renamed-docs".into(),
            to_dir: "should-be-blocked".into(),
        },
    })?;
    let held_delete = coord.apply_directory_mutation(&DirectoryMutationRequest {
        expected_owner: owner.clone(),
        expected_catalog_generation: cat_after_del.catalog_generation,
        expected_catalog_digest: cat_after_del.catalog_digest,
        mutation: DirectoryMutationKind::DeleteDirectory {
            dir: "renamed-docs".into(),
        },
    })?;
    assert!(matches!(
        held_rename,
        DirectoryMutationOutcome::UnknownStateHeld { .. }
    ));
    assert!(matches!(
        held_delete,
        DirectoryMutationOutcome::UnknownStateHeld { .. }
    ));

    // Verify ZERO historical objects were auto-cleaned on S3, and BOTH renamed `a.bin`
    // AND tombstoned `b.bin` historical versions remain 100% cold-readable!
    assert_eq!(server.all_keys(), keys_before_blocked_mutation);
    let reader = DirectS3ColdReader::new(&remote);
    let cold_a = reader.cold_read_generation(&owner, &rec_a)?;
    let cold_b = reader.cold_read_generation(&owner, &rec_b)?;
    assert_eq!(cold_a.payload, b"dir-test-file-a");
    assert_eq!(cold_b.payload, b"dir-test-file-b");

    log_case_summary(&AcceptanceCaseSummary {
        case_id: "T7_directory_rename_delete_conflict_and_unknown_state_preserves_history",
        passed: true,
        network_side_conclusion: serde_json::json!({
            "remote_keys_preserved_count": server.all_keys().len(),
            "historical_a_cold_read_ok": true,
            "historical_b_tombstoned_cold_read_ok": true,
        }),
        local_side_conclusion: serde_json::json!({
            "conflict_rename": conflict_out,
            "applied_rename": rename_out,
            "applied_delete_tombstone": del_out,
            "unknown_state_held_rename": held_rename,
            "unknown_state_held_delete": held_delete,
        }),
        notes: "Directory conflict, rename, delete tombstone, and unknown-state guard all handled explicitly with zero automatic historical object cleanup".into(),
    });
    Ok(())
}
