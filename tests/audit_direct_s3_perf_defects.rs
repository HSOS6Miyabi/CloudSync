//! Targeted Audit Regression & Micro-Benchmark Suite (Taskforce A):
//! Verifies every confirmed performance bottleneck and design/safety defect fixed
//! across R2-3 (Direct S3 auto-route runtime), R2-4 (namespace CAS & reconciliation),
//! P6 (Data Pack / Split V4 sessions), and R3-9 (SQLite durable owner/catalog CAS).

#![cfg(windows)]

use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::Request,
    http::{Method, Response, StatusCode, header},
};
use cloudsync::direct::Direct;
use cloudsync::direct_s3_host_catalog_contract::{
    FreshSplit, HoldDisposition, HoldKind, HostSnapshot, ObservedSplitHead, extract_hold,
};
use cloudsync::direct_s3_host_catalog_sqlite::{
    RemoteObservation, StoreConfig, begin, initialize, inspect_catalog_generation,
    inspect_current_catalog, inspect_evidence_index, inspect_pending, open_readonly, open_writer,
    reconcile_readonly, settle,
};
use cloudsync::direct_s3_namespace_cas::{
    CasCondition, LogicalHeadDomain, LogicalHeadIdentity, NamespaceKeyLayout,
    OpenDalS3PublicationAdapter, OwnerAuthoritySnapshot, RemoteHeadPointer,
    RemoteS3PublicationPort, blake3_hex,
};
use cloudsync::direct_s3_processor_route::{
    DIRECT_S3_ROUTE_STATE_DIR, DirectS3DurableCatalogAdapter, DirectS3RouteConfig,
    DirectS3RouteEnableRequest, FileRouteOutcome, Hold, P6SessionCatalogAdapter, RouteLimitsConfig,
    disable_workspace_route, inspect_workspace_route_status,
};
use cloudsync::direct_s3_reconciliation::{
    BeginIntentRequest, CatalogCasAckRequest, CatalogEntryRecord, CatalogStateSnapshot,
    DirectS3ColdReader, DirectS3PublicationCoordinator, DirectS3Reconciler,
    DirectoryMutationOutcome, DirectoryMutationRequest, DurableIntentOutcome, DurableIntentPhase,
    DurableIntentRecord, ImmutableObjectPayload, LocalCommitAck, LocalCommitReceipt,
    LocalDurablePublicationStore, PhaseEvidenceUpdate, PublishRequest, PublishStatus,
    ReconcileVerdict,
};
use cloudsync::large_file_chunk_policy::{
    LargeFileSplitPolicyV2, SplitFormatV2, SplitRuleV2, SplitSettingV2,
};
use cloudsync::processor_policy::{
    Compression, Effective, Kind, Patch, Policy as ProcessorPolicy, Rule,
};
use cloudsync::remote_store::Config;
use cloudsync::repository_key_codec::PublicParameters;
use md5::{Digest as _, Md5};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::Instant;

const AUDIT_AK_ENV: &str = "AUDIT_DIRECT_S3_TEST_AK";
const AUDIT_SK_ENV: &str = "AUDIT_DIRECT_S3_TEST_SK";

fn ensure_audit_s3_env() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        std::env::set_var(AUDIT_AK_ENV, "audit-direct-s3-ak");
        std::env::set_var(AUDIT_SK_ENV, "audit-direct-s3-sk");
        cloudsync::remote_store::initialize_tls();
    });
}

fn md5_etag(bytes: &[u8]) -> String {
    let mut h = Md5::new();
    h.update(bytes);
    format!("\"{:x}\"", h.finalize())
}

fn sha256_str(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

fn hex64(c: char) -> String {
    c.to_string().repeat(64)
}

#[derive(Clone, Debug, Default)]
struct AuditWireStats {
    total_requests: usize,
    tcp_accepts: usize,
    probe_puts: usize,
    raw_files_puts: usize,
    data_pack_puts: usize,
    data_split_puts: usize,
    manifest_gets: usize,
    range_206_gets: usize,
}

struct AuditS3State {
    bucket: String,
    prefix: String,
    objects: BTreeMap<String, (Vec<u8>, String)>,
    stats: AuditWireStats,
    corrupt_next_get_suffix: Option<String>,
}

struct CountingListener {
    inner: tokio::net::TcpListener,
    accepts: Arc<AtomicUsize>,
}

impl axum::serve::Listener for CountingListener {
    type Io = tokio::net::TcpStream;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            if let Ok(pair) = self.inner.accept().await {
                self.accepts.fetch_add(1, Ordering::SeqCst);
                return pair;
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

struct AuditHttpS3Server {
    endpoint: String,
    bucket: String,
    prefix: String,
    state: Arc<Mutex<AuditS3State>>,
    tcp_accepts: Arc<AtomicUsize>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl AuditHttpS3Server {
    fn start(bucket: &str, root_prefix: &str) -> Result<Self> {
        let normalized_prefix = format!("{}/", root_prefix.trim_matches('/'));
        let state = Arc::new(Mutex::new(AuditS3State {
            bucket: bucket.to_owned(),
            prefix: normalized_prefix.clone(),
            objects: BTreeMap::new(),
            stats: AuditWireStats::default(),
            corrupt_next_get_suffix: None,
        }));
        let tcp_accepts = Arc::new(AtomicUsize::new(0));
        let st_clone = state.clone();
        let acc_clone = tcp_accepts.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let (stop, done) = tokio::sync::oneshot::channel::<()>();

        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let router = Router::new().fallback(move |req: Request| {
                    let st = st_clone.clone();
                    async move { handle_audit_s3(st, req).await }
                });
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                tx.send(format!("http://{addr}")).unwrap();

                let counting = CountingListener {
                    inner: listener,
                    accepts: acc_clone,
                };
                axum::serve(counting, router)
                    .with_graceful_shutdown(async {
                        let _ = done.await;
                    })
                    .await
                    .unwrap();
            });
        });

        let endpoint = rx.recv().context("AuditHttpS3Server bind failed")?;
        Ok(Self {
            endpoint,
            bucket: bucket.to_owned(),
            prefix: normalized_prefix,
            state,
            tcp_accepts,
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    fn config(&self) -> Config {
        ensure_audit_s3_env();
        Config {
            backend: "s3".into(),
            options: BTreeMap::from([
                ("endpoint".into(), self.endpoint.clone()),
                ("bucket".into(), self.bucket.clone()),
                ("root".into(), format!("/{}", self.prefix)),
                ("region".into(), "us-east-1".into()),
                ("enable_virtual_host_style".into(), "false".into()),
                ("disable_config_load".into(), "true".into()),
                ("disable_ec2_metadata".into(), "true".into()),
            ]),
            credentials: BTreeMap::from([
                ("access_key_id".into(), AUDIT_AK_ENV.into()),
                ("secret_access_key".into(), AUDIT_SK_ENV.into()),
            ]),
        }
    }

    fn stats(&self) -> AuditWireStats {
        let mut s = self.state.lock().unwrap().stats.clone();
        s.tcp_accepts = self.tcp_accepts.load(Ordering::SeqCst);
        s
    }

    fn reset_stats(&self) {
        self.state.lock().unwrap().stats = AuditWireStats::default();
        self.tcp_accepts.store(0, Ordering::SeqCst);
    }

    fn corrupt_next_get(&self, suffix: &str) {
        self.state.lock().unwrap().corrupt_next_get_suffix = Some(suffix.to_owned());
    }
}

impl Drop for AuditHttpS3Server {
    fn drop(&mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

fn parse_range(hdr: &str, total: usize) -> Option<(usize, usize)> {
    let spec = hdr.trim().strip_prefix("bytes=")?;
    let (s, e) = spec.split_once('-')?;
    let start: usize = s.parse().ok()?;
    let end: usize = e.parse::<usize>().ok()?.min(total.checked_sub(1)?);
    (start <= end && end < total).then_some((start, end))
}

async fn handle_audit_s3(state: Arc<Mutex<AuditS3State>>, req: Request) -> Response<Body> {
    let auth_ok = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("AWS4-HMAC-SHA256 "));
    if !auth_ok {
        return Response::builder()
            .status(StatusCode::FORBIDDEN)
            .body(Body::empty())
            .unwrap();
    }
    let method = req.method().clone();
    let raw_path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or("").to_owned();
    let trimmed = raw_path.strip_prefix('/').unwrap_or(&raw_path);
    let (bucket, key_opt) = match trimmed.split_once('/') {
        Some((b, k)) if !k.is_empty() => (
            b,
            Some(
                percent_encoding::percent_decode_str(k)
                    .decode_utf8_lossy()
                    .into_owned(),
            ),
        ),
        Some((b, _)) => (b, None),
        None => (trimmed, None),
    };
    {
        let mut g = state.lock().unwrap();
        g.stats.total_requests += 1;
        if bucket != g.bucket {
            return Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Body::empty())
                .unwrap();
        }
    }

    let Some(key) = key_opt else {
        if method == Method::GET {
            let prefix = query
                .split('&')
                .find_map(|p| p.strip_prefix("prefix="))
                .map(|v| {
                    percent_encoding::percent_decode_str(v)
                        .decode_utf8_lossy()
                        .into_owned()
                })
                .unwrap_or_default();
            let delimiter = query
                .split('&')
                .find_map(|p| p.strip_prefix("delimiter="))
                .map(|v| {
                    percent_encoding::percent_decode_str(v)
                        .decode_utf8_lossy()
                        .into_owned()
                })
                .unwrap_or_default();
            let g = state.lock().unwrap();
            let mut contents = Vec::new();
            let mut common_prefixes = std::collections::BTreeSet::new();
            for (k, (b, etag)) in &g.objects {
                if !k.starts_with(&prefix) {
                    continue;
                }
                let rest = &k[prefix.len()..];
                if !delimiter.is_empty() && !rest.is_empty() {
                    if let Some(pos) = rest.find(&delimiter) {
                        common_prefixes.insert(format!("{prefix}{}{delimiter}", &rest[..pos]));
                        continue;
                    }
                }
                contents.push((k.clone(), b.len(), etag.clone()));
            }
            let mut xml = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>{}</Name><Prefix>{}</Prefix><KeyCount>{}</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>",
                g.bucket,
                prefix,
                contents.len() + common_prefixes.len()
            );
            for (k, len, etag) in contents {
                xml.push_str(&format!(
                    "<Contents><Key>{k}</Key><LastModified>2026-12-26T12:00:00.000Z</LastModified><ETag>{etag}</ETag><Size>{len}</Size></Contents>"
                ));
            }
            for cp in common_prefixes {
                xml.push_str(&format!("<CommonPrefixes><Prefix>{cp}</Prefix></CommonPrefixes>"));
            }
            xml.push_str("</ListBucketResult>");
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/xml")
                .body(Body::from(xml))
                .unwrap();
        }
        return Response::builder()
            .status(StatusCode::OK)
            .body(Body::empty())
            .unwrap();
    };

    match method {
        Method::HEAD => {
            let g = state.lock().unwrap();
            let Some((b, etag)) = g.objects.get(&key) else {
                return Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Body::empty())
                    .unwrap();
            };
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_LENGTH, b.len().to_string())
                .header(header::ETAG, etag.clone())
                .header(header::ACCEPT_RANGES, "bytes")
                .body(Body::empty())
                .unwrap()
        }
        Method::PUT => {
            let inm = req
                .headers()
                .get(header::IF_NONE_MATCH)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let im = req
                .headers()
                .get(header::IF_MATCH)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let body = to_bytes(req.into_body(), 128 * 1024 * 1024)
                .await
                .unwrap_or_default()
                .to_vec();
            let mut g = state.lock().unwrap();
            let rel = key.strip_prefix(&g.prefix).unwrap_or(&key);
            if rel.starts_with(".cloudsync-direct/pack-split-probe/") {
                g.stats.probe_puts += 1;
            } else if rel.starts_with("files/") {
                g.stats.raw_files_puts += 1;
            } else if rel.starts_with("data-pack/") {
                g.stats.data_pack_puts += 1;
            } else if rel.starts_with("data-split/") {
                g.stats.data_split_puts += 1;
            }
            if inm.as_deref() == Some("*") && g.objects.contains_key(&key) {
                return Response::builder()
                    .status(StatusCode::PRECONDITION_FAILED)
                    .body(Body::from("<Error><Code>PreconditionFailed</Code></Error>"))
                    .unwrap();
            }
            if let Some(want) = im.as_deref() {
                if g.objects.get(&key).map(|(_, e)| e.as_str()) != Some(want) {
                    return Response::builder()
                        .status(StatusCode::PRECONDITION_FAILED)
                        .body(Body::from("<Error><Code>PreconditionFailed</Code></Error>"))
                        .unwrap();
                }
            }
            let etag = md5_etag(&body);
            g.objects.insert(key, (body, etag.clone()));
            Response::builder()
                .status(StatusCode::OK)
                .header(header::ETAG, etag)
                .header(header::CONTENT_LENGTH, "0")
                .body(Body::empty())
                .unwrap()
        }
        Method::GET => {
            let im = req
                .headers()
                .get(header::IF_MATCH)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let range = req
                .headers()
                .get(header::RANGE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let mut g = state.lock().unwrap();
            let Some((mut bytes, etag)) = g.objects.get(&key).cloned() else {
                return Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Body::empty())
                    .unwrap();
            };
            if im.as_deref().is_some_and(|want| want != etag) {
                return Response::builder()
                    .status(StatusCode::PRECONDITION_FAILED)
                    .body(Body::from("<Error><Code>PreconditionFailed</Code></Error>"))
                    .unwrap();
            }
            if key.contains("/generations/") {
                g.stats.manifest_gets += 1;
            }
            if let Some(ref suf) = g.corrupt_next_get_suffix {
                if key.ends_with(suf.as_str()) && !bytes.is_empty() {
                    bytes[0] ^= 0xff;
                    g.corrupt_next_get_suffix = None;
                }
            }
            if let Some(rh) = range.as_deref() {
                let Some((s, e)) = parse_range(rh, bytes.len()) else {
                    return Response::builder()
                        .status(StatusCode::RANGE_NOT_SATISFIABLE)
                        .body(Body::empty())
                        .unwrap();
                };
                g.stats.range_206_gets += 1;
                let total = bytes.len();
                let slice = bytes[s..=e].to_vec();
                return Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header(header::CONTENT_RANGE, format!("bytes {s}-{e}/{total}"))
                    .header(header::CONTENT_LENGTH, slice.len().to_string())
                    .header(header::ETAG, etag)
                    .body(Body::from(slice))
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_LENGTH, bytes.len().to_string())
                .header(header::ETAG, etag)
                .body(Body::from(bytes))
                .unwrap()
        }
        Method::DELETE => {
            let im = req
                .headers()
                .get(header::IF_MATCH)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let mut g = state.lock().unwrap();
            if let Some(want) = im.as_deref() {
                if g.objects.get(&key).map(|(_, e)| e.as_str()) != Some(want) {
                    return Response::builder()
                        .status(StatusCode::PRECONDITION_FAILED)
                        .body(Body::empty())
                        .unwrap();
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

// ============================================================================
// Test 1: FIX-1 & FIX-2 — Shared HTTP Client Pool Reuse, O(1) Streaming Verify,
//         and Streaming Zero-Extra-Buffer Cold Read
// ============================================================================

#[test]
fn audit_fix1_fix2_http_client_reuse_o1_verify_and_streaming_cold_read() -> Result<()> {
    let srv = AuditHttpS3Server::start("audit-bucket", "/audit-prefix/")?;
    let store = srv.config().open()?;
    let adapter = OpenDalS3PublicationAdapter::from_store(&store)?;
    let owner = OwnerAuthoritySnapshot {
        backend_scheme: "s3".into(),
        operator_name: "audit-bucket".into(),
        operator_root: "/audit-prefix/".into(),
        binding_digest: hex64('a'),
        destination_digest: hex64('b'),
        root_identity_digest: hex64('c'),
        state_identity_digest: hex64('d'),
        owner_record_digest: hex64('e'),
        index_epoch_digest: hex64('f'),
        repo_id: hex64('1'),
        qualification_digest: hex64('2'),
        selection_revision: 1,
        policy_revision: 1,
        domain_revision: 1,
    };
    let layout = NamespaceKeyLayout::new(&owner, LogicalHeadDomain::DataSplit, &hex64('3'))?;

    // Upload a 3 MiB immutable object (exceeds 1 MiB COLD_READ_RANGE_CHUNK_BYTES -> 3x 206 ranges).
    let payload: Vec<u8> = (0usize..(3 * 1024 * 1024))
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xff) as u8)
        .collect();
    let digest = blake3_hex(&payload);
    let obj_key = layout.immutable_object_key(&digest)?;
    let etag = match adapter.put_conditional_once(
        LogicalHeadDomain::DataSplit,
        &obj_key,
        &payload,
        &CasCondition::IfNoneMatchStar,
    )? {
        cloudsync::direct_s3_namespace_cas::RemotePutOutcome::Committed { etag, .. } => etag,
        other => panic!("expected Committed, got {other:?}"),
    };

    // O(1) streaming verify succeeds on valid object.
    adapter.verify_full_readonly_once(
        LogicalHeadDomain::DataSplit,
        &obj_key,
        &etag,
        64 * 1024 * 1024,
        payload.len() as u64,
        &digest,
    )?;

    // O(1) streaming verify MUST still catch a 1-bit wire corruption!
    srv.corrupt_next_get(&digest);
    let corrupt_err = adapter.verify_full_readonly_once(
        LogicalHeadDomain::DataSplit,
        &obj_key,
        &etag,
        64 * 1024 * 1024,
        payload.len() as u64,
        &digest,
    );
    assert!(
        corrupt_err.is_err(),
        "O(1) verify_full_readonly_once must reject 1-bit wire corruption"
    );

    // Run 40 sequential 206 Range GETs and verify shared HTTP/1.1 connection pool reuse.
    srv.reset_stats();
    let t0 = Instant::now();
    for i in 0..40usize {
        let offset = ((i % 40) * 65_536) as u64;
        let (slice, proof) = adapter.get_range_206_verified_once(
            LogicalHeadDomain::DataSplit,
            &obj_key,
            &etag,
            offset,
            65_536,
            payload.len() as u64,
            None,
        )?;
        assert_eq!(proof.http_status, 206);
        assert_eq!(slice.len(), 65_536);
        assert_eq!(
            proof.blake3_digest,
            blake3_hex(&payload[offset as usize..offset as usize + 65_536])
        );
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let stats = srv.stats();
    assert_eq!(stats.range_206_gets, 40);
    assert!(
        stats.tcp_accepts <= 4,
        "expected HTTP/1.1 keep-alive connection reuse across 40 range GETs, got {} TCP accepts",
        stats.tcp_accepts
    );
    eprintln!(
        "[AUDIT-BENCH] 40x 64KiB conditional 206 range GETs: {:.2} ms, tcp_accepts={} (vs 40 without shared pool)",
        elapsed_ms, stats.tcp_accepts
    );

    // End-to-end DirectS3ColdReader streaming verification across multi-object 3.5 MiB generation.
    let local_store = InMemoryLocalStore::new(owner.clone())?;
    let coord = DirectS3PublicationCoordinator::new(&adapter, &local_store);
    let obj_a: Vec<u8> = (0..(2 * 1024 * 1024 + 13)).map(|i| (i % 251) as u8).collect();
    let obj_b: Vec<u8> = (0..(1536 * 1024 + 7)).map(|i| ((i * 7) % 241) as u8).collect();
    let cat0 = local_store.load_catalog_state()?;
    let report = coord.publish(&PublishRequest {
        expected_owner: owner.clone(),
        identity: LogicalHeadIdentity {
            domain: LogicalHeadDomain::DataSplit,
            logical_head_id: hex64('4'),
            logical_path: "large/stream.bin".into(),
            source_identity_digest: hex64('5'),
            logical_revision: 1,
        },
        expected_catalog_generation: cat0.catalog_generation,
        expected_catalog_digest: cat0.catalog_digest,
        objects: vec![
            ImmutableObjectPayload {
                bytes: obj_a.clone(),
            },
            ImmutableObjectPayload {
                bytes: obj_b.clone(),
            },
        ],
        metadata: BTreeMap::new(),
    })?;
    assert_eq!(report.status, PublishStatus::Committed);
    let committed = report.committed_record.context("missing committed record")?;

    let cold_reader = DirectS3ColdReader::new(&adapter);
    let cold = cold_reader.cold_read_generation(&owner, &committed)?;
    let mut expected_all = Vec::with_capacity(obj_a.len() + obj_b.len());
    expected_all.extend_from_slice(&obj_a);
    expected_all.extend_from_slice(&obj_b);
    assert_eq!(cold.payload, expected_all);
    assert_eq!(cold.logical_blake3, blake3_hex(&expected_all));
    assert_eq!(cold.logical_sha256, sha256_str(&expected_all));
    assert!(cold.range_proofs.len() >= 5);
    Ok(())
}

// ============================================================================
// Test 2: FIX-3 & FIX-5 — Directory With 129 Files (No Hold::BatchLimit Livelock),
//         Zero Redundant S3 Wire Probes, O(1) Manifest Reuse, Zero-Stage Re-Sync
// ============================================================================

#[test]
fn audit_fix3_fix5_129_file_directory_packs_cleanly_without_batch_limit_or_probe_storm()
-> Result<()> {
    let tmp = tempfile::tempdir()?;
    let srv = AuditHttpS3Server::start("audit-129-bucket", "/audit-129/")?;
    let cfg = srv.config();
    let root = tmp.path().join("root");
    let state = tmp.path().join("state");
    let cold_dir = tmp.path().join("cold");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(&cold_dir)?;

    let mut originals = BTreeMap::new();
    for i in 0..129usize {
        let rel = format!("bulk/item_{i:03}.txt");
        let body = format!("CloudSync audit 129-file batch payload #{i:03} — deterministic data\n")
            .repeat(64)
            .into_bytes();
        let full = root.join(rel.replace('/', "\\"));
        fs::create_dir_all(full.parent().unwrap())?;
        fs::write(&full, &body)?;
        originals.insert(rel, body);
    }

    let mut direct = Direct::open(&root, &state, &cfg, true, false, false)?;
    let binding = direct.selection_binding().clone();
    let policy = ProcessorPolicy::new(
        binding.clone(),
        Effective::default(),
        vec![Rule {
            kind: Kind::Directory,
            path: "bulk".into(),
            patch: Patch {
                content_crypt: Some(true),
                compress: Some(Compression::Zstd),
                pack: Some(true),
                ..Patch::default()
            },
        }],
    )?;
    let limits = RouteLimitsConfig::custom_bounded(
        64 * 1024 * 1024,
        65 * 1024 * 1024,
        32_768,
        8 * 1024 * 1024,
        64,
        1024 * 1024,
    )?;

    direct.enable_s3_processor_route(DirectS3RouteEnableRequest {
        expected_selection_revision: 0,
        policy,
        split: LargeFileSplitPolicyV2::off(binding),
        pack_target_bytes: 8 * 1024 * 1024,
        limits,
        key_params: Some(PublicParameters::generate(1)?),
        master_key_env: None,
        master_key_override: Some("audit-129-master-key".into()),
        repo_id: None,
        owner_incarnation: None,
        remote_epoch: None,
    })?;

    // Reset wire stats AFTER enable qualification to verify 0 redundant probes during sync + cold-read!
    srv.reset_stats();
    let t_pass1 = Instant::now();
    direct.sync(true)?;
    let pass1_ms = t_pass1.elapsed().as_secs_f64() * 1000.0;

    let report1 = direct
        .last_s3_processor_route_report()
        .context("missing pass 1 report")?
        .clone();
    assert_eq!(
        report1.packed_files, 129,
        "all 129 files in bulk/ must pack cleanly (no Hold::BatchLimit or artificial trailing singleton): {report1:?}"
    );
    assert_eq!(report1.held_singletons, 0);
    assert_eq!(report1.held_other, 0);
    assert_eq!(report1.raw_fallback_count, 0);

    let stats_p1 = srv.stats();
    assert_eq!(stats_p1.raw_files_puts, 0);
    assert_eq!(
        stats_p1.probe_puts, 0,
        "expected ZERO redundant S3 live wire probes during publish_pack_group after enable"
    );
    // 2 sub-batches (127 + 2): manifest GETs must be O(batches), NOT O(129 files)!
    assert!(
        stats_p1.manifest_gets <= 10,
        "expected O(1) manifest GETs per batch (not 129+!), got {}",
        stats_p1.manifest_gets
    );

    // Cold-read boundary files (index 0, 126, 127, 128) across both sub-batches.
    for rel in [
        "bulk/item_000.txt",
        "bulk/item_126.txt",
        "bulk/item_127.txt",
        "bulk/item_128.txt",
    ] {
        let out = cold_dir.join(rel.replace('/', "_"));
        let receipt = direct.cold_read_s3_routed_file(rel, &out, None)?;
        assert_eq!(receipt.range_206_count, 1);
        assert_eq!(fs::read(&out)?, originals[rel]);
    }
    assert_eq!(
        srv.stats().probe_puts,
        0,
        "cold_read_s3_routed_file must not re-run 8-request S3 live probe"
    );

    // Pass 2: unchanged re-sync of all 129 files must hit zero-staging fast path + cached catalog!
    srv.reset_stats();
    let t_pass2 = Instant::now();
    direct.sync(true)?;
    let pass2_ms = t_pass2.elapsed().as_secs_f64() * 1000.0;
    let report2 = direct
        .last_s3_processor_route_report()
        .context("missing pass 2 report")?;
    assert_eq!(report2.already_committed_files, 129);
    assert_eq!(report2.packed_files, 0);
    assert_eq!(report2.held_other, 0);
    assert_eq!(srv.stats().data_pack_puts, 0);
    assert_eq!(srv.stats().probe_puts, 0);
    eprintln!(
        "[AUDIT-BENCH] 129-file dir pass1={:.2} ms (manifest_gets={}, probe_puts=0), unchanged pass2={:.2} ms",
        pass1_ms, stats_p1.manifest_gets, pass2_ms
    );
    Ok(())
}

// ============================================================================
// Test 3: FIX-6 — Fail-Closed Unresolved Active Journal Blocks Disable
//         Even When Offline (`store = None`) or Missing Master Key
// ============================================================================

#[test]
fn audit_fix6_unresolved_active_journal_fails_closed_offline_and_without_master_key() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let srv = AuditHttpS3Server::start("audit-hold-bucket", "/audit-hold/")?;
    let cfg = srv.config();
    let root = tmp.path().join("root");
    let state = tmp.path().join("state");
    fs::create_dir_all(&root)?;

    let mut direct = Direct::open(&root, &state, &cfg, true, false, false)?;
    let binding = direct.selection_binding().clone();
    let policy = ProcessorPolicy::new(binding.clone(), Effective::default(), vec![])?;
    let limits = RouteLimitsConfig::custom_bounded(
        64 * 1024 * 1024,
        65 * 1024 * 1024,
        32_768,
        8 * 1024 * 1024,
        64,
        1024 * 1024,
    )?;

    let route_cfg = direct.enable_s3_processor_route(DirectS3RouteEnableRequest {
        expected_selection_revision: 0,
        policy,
        split: LargeFileSplitPolicyV2::off(binding),
        pack_target_bytes: 8 * 1024 * 1024,
        limits,
        key_params: Some(PublicParameters::generate(1)?),
        master_key_env: None,
        master_key_override: Some("audit-hold-master-key".into()),
        repo_id: None,
        owner_incarnation: None,
        remote_epoch: None,
    })?;
    drop(direct);

    // Simulate crash right after writing active-intent.json (runtime-status.json still shows unresolved_hold=None).
    let pack_intent = state
        .join(DIRECT_S3_ROUTE_STATE_DIR)
        .join("pack-session")
        .join("s3-data-pack-journal")
        .join("active-intent.json");
    fs::create_dir_all(pack_intent.parent().unwrap())?;
    fs::write(&pack_intent, br#"{"schema":1,"simulated":"unresolved"}"#)?;

    // 1. Offline status & disable (store = None) MUST detect hold and REFUSE disable!
    let offline_status = inspect_workspace_route_status(&state, None, None)?;
    assert!(
        offline_status.unresolved_hold.is_some(),
        "offline inspect_workspace_route_status must fail-closed on active-intent.json"
    );
    assert!(
        disable_workspace_route(&state, None, None).is_err(),
        "disable_workspace_route(store=None) must refuse while active-intent.json exists"
    );
    assert!(
        DirectS3RouteConfig::config_path(&state).exists(),
        "opt-in config file must NOT be deleted when disable is refused"
    );

    // 2. Online status & disable WITHOUT master key MUST fail-closed (never swallow codec Err)!
    let s3_store = cfg.open()?;
    let nokey_status = inspect_workspace_route_status(&state, Some(&s3_store), None)?;
    assert!(
        nokey_status.unresolved_hold.is_some(),
        "online inspect_workspace_route_status without master key must fail-closed"
    );
    assert!(
        disable_workspace_route(&state, Some(&s3_store), None).is_err(),
        "disable_workspace_route without master key must refuse while active-intent.json exists"
    );
    assert!(DirectS3RouteConfig::config_path(&state).exists());

    // 3. P6SessionCatalogAdapter on a non-S3 store (Local) with active journal MUST still report hold!
    let local_store = cloudsync::remote_store::Store::Local(tmp.path().join("local-dest"));
    let adapter = P6SessionCatalogAdapter::new(local_store, route_cfg, &state, None)?;
    assert!(
        adapter.inspect_unresolved_hold()?.is_some(),
        "non-S3 store must not silently clear an active on-disk Direct S3 journal hold"
    );

    // After journal is cleanly resolved/removed, disable succeeds cleanly.
    fs::remove_file(&pack_intent)?;
    let disabled = disable_workspace_route(&state, None, None)?;
    assert!(disabled);
    assert!(!DirectS3RouteConfig::config_path(&state).exists());
    Ok(())
}

// ============================================================================
// Test 4: FIX-4 — SQLite O(1) Hot-Path Commit Scaling & Tamper Detection Invariants
// ============================================================================

#[test]
fn audit_fix4_sqlite_o1_hot_path_throughput_and_full_tamper_invariants() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let db_path = tmp.path().join("audit-sqlite-perf.sqlite");
    let host = HostSnapshot {
        binding_digest: hex64('a'),
        destination_digest: hex64('b'),
        root_identity_digest: hex64('c'),
        state_identity_digest: hex64('d'),
        owner_record_digest: hex64('e'),
        index_epoch_digest: hex64('f'),
        repo_id: hex64('1'),
        qualification_digest: hex64('2'),
        operator_root: "/audit-sqlite-prefix/".into(),
        selection_revision: 1,
        policy_revision: 2,
        split_revision: 3,
    };

    let mut db = open_writer(&db_path, StoreConfig::default())?;
    let mut cat = initialize(&mut db, &host)?;

    let mut early_ms = 0.0f64;
    let mut late_ms = 0.0f64;
    let total_commits = 150usize;

    for i in 0..total_commits {
        let t0 = Instant::now();
        let path = format!("perf/dir_{:02}/file_{:04}.bin", i / 25, i);
        let logical_id = blake3_hex(format!("logical-id-{i}").as_bytes());
        let source_id = blake3_hex(format!("source-id-{i}").as_bytes());
        let fresh = FreshSplit {
            path: path.clone(),
            logical_id: logical_id.clone(),
            source_identity_digest: source_id.clone(),
            logical_digest: blake3_hex(format!("content-{i}").as_bytes()),
            logical_bytes: 65_536 + i as u64,
            prepared_manifest_digest: blake3_hex(format!("manifest-{i}").as_bytes()),
            prepared_head_digest: blake3_hex(format!("head-{i}").as_bytes()),
        };
        let op = blake3_hex(format!("op-{i}").as_bytes());
        let prior_seal = cat.sealed_digest(&host)?;
        let rev = begin(&mut db, &host, &host, &cat, &prior_seal, &fresh, None, &op)?;
        let obs = ObservedSplitHead {
            key: host.split_head_key(&logical_id)?,
            generation: 1,
            path,
            logical_id,
            source_identity_digest: source_id,
            logical_digest: fresh.logical_digest.clone(),
            logical_bytes: fresh.logical_bytes,
            manifest_digest: fresh.prepared_manifest_digest.clone(),
            head_digest: fresh.prepared_head_digest.clone(),
            etag: format!("\"etag-{i:04}\""),
            policy_revision: host.policy_revision,
            split_revision: host.split_revision,
        };
        let (next_cat, _receipt) = settle(&mut db, &host, &cat, &fresh, &rev, &obs, || Ok(()), || Ok(()))?;
        cat = next_cat;
        let dt = t0.elapsed().as_secs_f64() * 1000.0;
        if i < 25 {
            early_ms += dt;
        } else if i >= total_commits - 25 {
            late_ms += dt;
        }
    }

    assert_eq!(cat.generation(), total_commits as u64);
    eprintln!(
        "[AUDIT-BENCH] SQLite 150 WAL+FULL commits: first-25={:.2} ms, last-25={:.2} ms (ratio={:.2}x)",
        early_ms,
        late_ms,
        late_ms / early_ms.max(0.01)
    );

    // Verify cold read-only history & full evidence chain.
    {
        let ro = open_readonly(&db_path)?;
        assert_eq!(inspect_current_catalog(&ro, &host)?.generation(), 150);
        assert_eq!(inspect_catalog_generation(&ro, &host, 0)?.unwrap().generation(), 0);
        assert_eq!(inspect_catalog_generation(&ro, &host, 75)?.unwrap().generation(), 75);
        assert_eq!(inspect_catalog_generation(&ro, &host, 150)?.unwrap().generation(), 150);
        let ev = inspect_evidence_index(&ro, &host)?;
        assert_eq!(ev.len(), 1 + total_commits * 2);
    }

    // Tamper invariant A: tampering tip evidence row (seq = 301) is caught by hot-path inspect_current_catalog.
    {
        db.execute(
            "UPDATE main.cs_s3_evidence_v1 SET kind='hold_recorded' WHERE seq=301",
            [],
        )?;
        let err = inspect_current_catalog(&db, &host).unwrap_err();
        let hold = extract_hold(&err).context("expected typed hold")?;
        assert_eq!(hold.kind, HoldKind::StorageIntegrityDrift);
        assert_eq!(hold.disposition, HoldDisposition::HoldNoReplay);
        // Restore tip row for next check.
        db.execute(
            "UPDATE main.cs_s3_evidence_v1 SET kind='cas_committed' WHERE seq=301",
            [],
        )?;
    }

    // Tamper invariant B: tampering seq=1 is caught by inspect_evidence_index AND reconcile_readonly.
    {
        db.execute(
            "UPDATE main.cs_s3_evidence_v1 SET kind='cas_committed' WHERE seq=1",
            [],
        )?;
        let err_ev = inspect_evidence_index(&db, &host).unwrap_err();
        assert_eq!(
            extract_hold(&err_ev).map(|h| h.kind),
            Some(HoldKind::StorageIntegrityDrift)
        );
        let err_rec = reconcile_readonly(&db, &host, None, RemoteObservation::Unknown).unwrap_err();
        assert_eq!(
            extract_hold(&err_rec).map(|h| h.kind),
            Some(HoldKind::StorageIntegrityDrift)
        );
        db.execute(
            "UPDATE main.cs_s3_evidence_v1 SET kind='initialized' WHERE seq=1",
            [],
        )?;
    }

    // Tamper invariant C: tampering catalog_raw BLOB is still classified as StorageIntegrityDrift
    // (NOT CatalogCasConflict!) even with fast-path exact_baseline comparison.
    {
        let mut raw: Vec<u8> = db.query_row(
            "SELECT catalog_raw FROM main.cs_s3_catalog_v1 WHERE slot=1",
            [],
            |r| r.get(0),
        )?;
        raw[0] ^= 0x01;
        db.execute(
            "UPDATE main.cs_s3_catalog_v1 SET catalog_raw=?1 WHERE slot=1",
            [raw],
        )?;
        let err = inspect_pending(&db, &host, &cat).unwrap_err();
        assert_eq!(
            extract_hold(&err).map(|h| h.kind),
            Some(HoldKind::StorageIntegrityDrift)
        );
    }

    Ok(())
}

// ============================================================================
// Test 5: FIX-8 — Reconciler Fail-Closed When Receipt Disagrees With Catalog
//         & Manifest ETag / Predecessor Verification
// ============================================================================

#[test]
fn audit_fix8_reconciler_fails_closed_on_receipt_mismatch_and_forged_manifest_etag() -> Result<()> {
    let srv = AuditHttpS3Server::start("audit-rec-bucket", "/audit-rec/")?;
    let store = srv.config().open()?;
    let adapter = OpenDalS3PublicationAdapter::from_store(&store)?;
    let owner = OwnerAuthoritySnapshot {
        backend_scheme: "s3".into(),
        operator_name: "audit-rec-bucket".into(),
        operator_root: "/audit-rec/".into(),
        binding_digest: hex64('a'),
        destination_digest: hex64('b'),
        root_identity_digest: hex64('c'),
        state_identity_digest: hex64('d'),
        owner_record_digest: hex64('e'),
        index_epoch_digest: hex64('f'),
        repo_id: hex64('1'),
        qualification_digest: hex64('2'),
        selection_revision: 1,
        policy_revision: 1,
        domain_revision: 1,
    };

    let local = InMemoryLocalStore::new(owner.clone())?;
    let cat0 = local.load_catalog_state()?;
    let layout = NamespaceKeyLayout::new(&owner, LogicalHeadDomain::DataPack, &hex64('8'))?;
    let head_key = layout.head_key()?;
    let op = hex64('9');
    let intent = local.begin_durable_intent(&BeginIntentRequest {
        operation: op.clone(),
        proposal_id: hex64('7'),
        expected_owner: owner.clone(),
        identity: LogicalHeadIdentity {
            domain: LogicalHeadDomain::DataPack,
            logical_head_id: hex64('8'),
            logical_path: "docs/receipt-check.bin".into(),
            source_identity_digest: hex64('6'),
            logical_revision: 1,
        },
        generation: 1,
        expected_catalog_generation: cat0.catalog_generation,
        expected_catalog_digest: cat0.catalog_digest.clone(),
        expected_predecessor_head_etag: None,
        expected_predecessor_manifest_digest: None,
        head_key: head_key.clone(),
        logical_bytes: 16,
        logical_blake3: blake3_hex(b"0123456789abcdef"),
        logical_sha256: sha256_str(b"0123456789abcdef"),
        planned_objects: vec![],
    })?;

    // Plant an orphan receipt for `op` while catalog has NO matching generation!
    local.insert_orphan_receipt(LocalCommitReceipt {
        operation: op,
        owner_digest: owner.stable_owner_scope_digest()?,
        draft_digest: hex64('5'),
        prior_catalog_digest: cat0.catalog_digest.clone(),
        prior_generation: 0,
        next_catalog_digest: hex64('4'),
        next_generation: 1,
        observed_digest: hex64('3'),
    });

    let reconciler = DirectS3Reconciler::new(&adapter, &local);
    let insp = reconciler.inspect_attempt_readonly(&intent.attempt_id)?;
    assert_eq!(
        insp.verdict,
        ReconcileVerdict::UnknownRetained,
        "reconciler must fail closed when receipt exists without matching catalog generation"
    );

    // Case 2: Manifest ETag mismatch on observed remote head pointer -> must NOT prove committed!
    let local2 = InMemoryLocalStore::new(owner.clone())?;
    let cat2 = local2.load_catalog_state()?;
    let layout2 = NamespaceKeyLayout::new(&owner, LogicalHeadDomain::DataPack, &hex64('b'))?;
    let head_key2 = layout2.head_key()?;
    let manifest_digest = hex64('c');
    let manifest_key = layout2.manifest_key(1, &manifest_digest)?;
    let intent2 = local2.begin_durable_intent(&BeginIntentRequest {
        operation: hex64('d'),
        proposal_id: hex64('e'),
        expected_owner: owner.clone(),
        identity: LogicalHeadIdentity {
            domain: LogicalHeadDomain::DataPack,
            logical_head_id: hex64('b'),
            logical_path: "docs/etag-check.bin".into(),
            source_identity_digest: hex64('f'),
            logical_revision: 1,
        },
        generation: 1,
        expected_catalog_generation: cat2.catalog_generation,
        expected_catalog_digest: cat2.catalog_digest,
        expected_predecessor_head_etag: None,
        expected_predecessor_manifest_digest: None,
        head_key: head_key2.clone(),
        logical_bytes: 16,
        logical_blake3: blake3_hex(b"0123456789abcdef"),
        logical_sha256: sha256_str(b"0123456789abcdef"),
        planned_objects: vec![],
    })?;
    local2.record_phase_evidence(
        &intent2.attempt_id,
        &owner,
        PhaseEvidenceUpdate::ObjectsAndManifestPublished {
            verified_objects: vec![],
            manifest_key: manifest_key.clone(),
            manifest_digest: manifest_digest.clone(),
            manifest_bytes: 128,
            manifest_etag: "\"expected-manifest-etag\"".into(),
        },
    )?;

    // Upload a forged remote head pointer carrying a DIFFERENT manifest_etag!
    let forged_ptr = RemoteHeadPointer {
        schema: 1,
        domain_tag: LogicalHeadDomain::DataPack.schema_tag().into(),
        domain: LogicalHeadDomain::DataPack,
        proposal_id: intent2.proposal_id.clone(),
        attempt_id: intent2.attempt_id.clone(),
        binding_digest: owner.binding_digest.clone(),
        repo_id: owner.repo_id.clone(),
        owner_record_digest: owner.owner_record_digest.clone(),
        index_epoch_digest: owner.index_epoch_digest.clone(),
        logical_head_id: intent2.identity.logical_head_id.clone(),
        logical_path: intent2.identity.logical_path.clone(),
        source_identity_digest: intent2.identity.source_identity_digest.clone(),
        generation: 1,
        logical_revision: 1,
        selection_revision: owner.selection_revision,
        policy_revision: owner.policy_revision,
        domain_revision: owner.domain_revision,
        manifest_key,
        manifest_digest,
        manifest_bytes: 128,
        manifest_etag: "\"forged-different-etag\"".into(),
        predecessor_head_etag: None,
        predecessor_manifest_digest: None,
        object_digests: vec![hex64('1')],
    };
    let forged_bytes = serde_json::to_vec(&forged_ptr)?;
    let _ = adapter.put_conditional_once(
        LogicalHeadDomain::DataPack,
        &head_key2,
        &forged_bytes,
        &CasCondition::IfNoneMatchStar,
    )?;

    let reconciler2 = DirectS3Reconciler::new(&adapter, &local2);
    let insp2 = reconciler2.inspect_attempt_readonly(&intent2.attempt_id)?;
    assert_eq!(
        insp2.verdict,
        ReconcileVerdict::Conflict412Retained,
        "remote head with mismatched manifest_etag must never match exact proposal"
    );
    Ok(())
}

// ============================================================================
// Test 6: Boundary Input — 0-Byte File Held Cleanly (0 Raw Fallback), Peers Still Pack
// ============================================================================

#[test]
fn audit_zero_byte_file_held_without_raw_fallback_while_peers_pack() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let srv = AuditHttpS3Server::start("audit-zero-bucket", "/audit-zero/")?;
    let cfg = srv.config();
    let root = tmp.path().join("root");
    let state = tmp.path().join("state");
    fs::create_dir_all(root.join("docs"))?;

    fs::write(root.join("docs/empty.bin"), b"")?;
    let a = b"non-empty peer a payload for zero-byte neighbor test".repeat(32);
    let b = b"non-empty peer b payload for zero-byte neighbor test".repeat(32);
    fs::write(root.join("docs/peer_a.txt"), &a)?;
    fs::write(root.join("docs/peer_b.txt"), &b)?;

    let mut direct = Direct::open(&root, &state, &cfg, true, false, false)?;
    let binding = direct.selection_binding().clone();
    let policy = ProcessorPolicy::new(
        binding.clone(),
        Effective::default(),
        vec![Rule {
            kind: Kind::Directory,
            path: "docs".into(),
            patch: Patch {
                content_crypt: Some(true),
                compress: Some(Compression::Zstd),
                pack: Some(true),
                ..Patch::default()
            },
        }],
    )?;
    let split = LargeFileSplitPolicyV2::new(
        binding.clone(),
        0,
        SplitSettingV2::Off,
        vec![SplitRuleV2 {
            kind: Kind::Directory,
            path: "docs".into(),
            setting: SplitSettingV2::Configured {
                format: SplitFormatV2::OpenListFolder,
                threshold_bytes: 131_072,
                part_bytes: 65_536,
            },
        }],
    )?;
    let limits = RouteLimitsConfig::custom_bounded(
        64 * 1024 * 1024,
        65 * 1024 * 1024,
        32_768,
        8 * 1024 * 1024,
        64,
        1024 * 1024,
    )?;

    direct.enable_s3_processor_route(DirectS3RouteEnableRequest {
        expected_selection_revision: 0,
        policy,
        split,
        pack_target_bytes: 8 * 1024 * 1024,
        limits,
        key_params: Some(PublicParameters::generate(1)?),
        master_key_env: None,
        master_key_override: Some("audit-zero-master-key".into()),
        repo_id: None,
        owner_incarnation: None,
        remote_epoch: None,
    })?;

    direct.sync(true)?;
    let rep = direct
        .last_s3_processor_route_report()
        .context("missing report")?;
    assert_eq!(rep.packed_files, 2);
    assert_eq!(rep.held_other, 1);
    assert_eq!(rep.raw_fallback_count, 0);
    assert_eq!(srv.stats().raw_files_puts, 0);
    assert!(rep.file_outcomes.iter().any(|o| matches!(
        o,
        FileRouteOutcome::Held {
            relative_path,
            hold: Hold::IneligiblePack,
            ..
        } if relative_path == "docs/empty.bin"
    )));
    Ok(())
}

// ============================================================================
// Minimal In-Memory LocalDurablePublicationStore Helper for R2-4 Unit/Audit Tests
// ============================================================================

struct InMemoryLocalStore {
    inner: Mutex<InMemoryInner>,
}

struct InMemoryInner {
    owner: OwnerAuthoritySnapshot,
    catalog: CatalogStateSnapshot,
    intents: BTreeMap<String, DurableIntentRecord>,
    receipts: BTreeMap<String, LocalCommitReceipt>,
    next_attempt: u64,
}

impl InMemoryLocalStore {
    fn new(owner: OwnerAuthoritySnapshot) -> Result<Self> {
        let scope = owner.stable_owner_scope_digest()?;
        let digest = blake3_hex(format!("empty:{scope}").as_bytes());
        Ok(Self {
            inner: Mutex::new(InMemoryInner {
                owner,
                catalog: CatalogStateSnapshot {
                    owner_scope_digest: scope,
                    catalog_generation: 0,
                    catalog_digest: digest,
                    entries: BTreeMap::new(),
                    historical_generations: Vec::new(),
                },
                intents: BTreeMap::new(),
                receipts: BTreeMap::new(),
                next_attempt: 1,
            }),
        })
    }

    fn insert_orphan_receipt(&self, receipt: LocalCommitReceipt) {
        self.inner
            .lock()
            .unwrap()
            .receipts
            .insert(receipt.operation.clone(), receipt);
    }
}

impl LocalDurablePublicationStore for InMemoryLocalStore {
    fn current_owner(&self) -> Result<OwnerAuthoritySnapshot> {
        Ok(self.inner.lock().unwrap().owner.clone())
    }

    fn load_catalog_state(&self) -> Result<CatalogStateSnapshot> {
        Ok(self.inner.lock().unwrap().catalog.clone())
    }

    fn begin_durable_intent(&self, req: &BeginIntentRequest) -> Result<DurableIntentRecord> {
        let mut g = self.inner.lock().unwrap();
        let id = format!("attempt-{:04}", g.next_attempt);
        g.next_attempt += 1;
        let rec = DurableIntentRecord {
            attempt_id: id.clone(),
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
        g.intents.insert(id, rec.clone());
        Ok(rec)
    }

    fn record_phase_evidence(
        &self,
        attempt_id: &str,
        expected_owner: &OwnerAuthoritySnapshot,
        update: PhaseEvidenceUpdate,
    ) -> Result<()> {
        let mut g = self.inner.lock().unwrap();
        ensure!(&g.owner == expected_owner, "owner mismatch");
        let rec = g.intents.get_mut(attempt_id).context("intent missing")?;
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
                rec.observed_head_etag = Some(observed_head_etag);
                rec.phase = DurableIntentPhase::HeadObserved;
            }
        }
        Ok(())
    }

    fn commit_catalog_cas_and_ack(&self, req: &CatalogCasAckRequest) -> Result<LocalCommitAck> {
        let mut g = self.inner.lock().unwrap();
        ensure!(
            &g.owner == &req.expected_owner
                && g.catalog.catalog_generation == req.expected_catalog_generation
                && g.catalog.catalog_digest == req.expected_catalog_digest,
            "CAS mismatch"
        );
        let prior_gen = g.catalog.catalog_generation;
        let prior_digest = g.catalog.catalog_digest.clone();
        let canonical = req.committed.logical_path.to_ascii_lowercase();
        g.catalog.entries.insert(
            canonical.clone(),
            CatalogEntryRecord {
                canonical_path: canonical,
                display_path: req.committed.logical_path.clone(),
                domain: req.committed.domain,
                logical_head_id: req.committed.logical_head_id.clone(),
                source_identity_digest: req.committed.source_identity_digest.clone(),
                current_generation: req.committed.generation,
                current_logical_revision: req.committed.logical_revision,
                tombstoned: false,
                current: req.committed.clone(),
            },
        );
        g.catalog.historical_generations.push(req.committed.clone());
        g.catalog.catalog_generation += 1;
        g.catalog.catalog_digest = blake3_hex(
            format!(
                "gen:{}:{}",
                g.catalog.catalog_generation, req.committed.manifest_digest
            )
            .as_bytes(),
        );
        if let Some(i) = g.intents.get_mut(&req.attempt_id) {
            i.phase = DurableIntentPhase::Committed;
        }
        let receipt = LocalCommitReceipt {
            operation: req.operation.clone(),
            owner_digest: g.owner.stable_owner_scope_digest()?,
            draft_digest: req.committed.manifest_digest.clone(),
            prior_catalog_digest: prior_digest,
            prior_generation: prior_gen,
            next_catalog_digest: g.catalog.catalog_digest.clone(),
            next_generation: g.catalog.catalog_generation,
            observed_digest: req.committed.head_pointer_digest.clone(),
        };
        g.receipts.insert(req.operation.clone(), receipt.clone());
        Ok(LocalCommitAck {
            attempt_id: req.attempt_id.clone(),
            operation: req.operation.clone(),
            catalog_generation: g.catalog.catalog_generation,
            new_catalog_digest: g.catalog.catalog_digest.clone(),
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
        let mut g = self.inner.lock().unwrap();
        ensure!(&g.owner == expected_owner, "owner mismatch");
        if let Some(i) = g.intents.get_mut(attempt_id) {
            match outcome {
                DurableIntentOutcome::Rejected { reason } => {
                    i.phase = DurableIntentPhase::Rejected;
                    i.last_note = Some(reason);
                }
                DurableIntentOutcome::UncommittedRetained { reason } => {
                    i.phase = DurableIntentPhase::UncommittedRetained;
                    i.last_note = Some(reason);
                }
                DurableIntentOutcome::Conflict412Retained { reason, .. } => {
                    i.phase = DurableIntentPhase::Conflict412Retained;
                    i.last_note = Some(reason);
                }
                DurableIntentOutcome::UnknownRetained { reason } => {
                    i.phase = DurableIntentPhase::UnknownRetained;
                    i.last_note = Some(reason);
                }
            }
        }
        Ok(())
    }

    fn load_intent(&self, attempt_id: &str) -> Result<Option<DurableIntentRecord>> {
        Ok(self.inner.lock().unwrap().intents.get(attempt_id).cloned())
    }

    fn load_unresolved_intents(&self) -> Result<Vec<DurableIntentRecord>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .intents
            .values()
            .filter(|i| i.phase.is_unresolved_for_reconcile())
            .cloned()
            .collect())
    }

    fn inspect_committed_receipt(&self, operation: &str) -> Result<Option<LocalCommitReceipt>> {
        Ok(self.inner.lock().unwrap().receipts.get(operation).cloned())
    }

    fn apply_directory_mutation(
        &self,
        _req: &DirectoryMutationRequest,
    ) -> Result<DirectoryMutationOutcome> {
        Ok(DirectoryMutationOutcome::Rejected {
            reason: "unused in audit test".into(),
        })
    }
}
