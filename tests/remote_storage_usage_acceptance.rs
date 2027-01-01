//! Acceptance tests for remote storage capacity reporting across all CloudSync modes:
//! 1. CloudSync Server (`GET /v1/storage/usage` auth + real volume/workspace + CLI `--server`).
//! 2. Direct S3 (`storage-usage --storage <s3.json> --json` bounded prefix sum, `total_bytes: null`).
//! 3. Restic (`storage-usage --restic-repo <dir|s3-uri|config.json> --json` & `--storage <local-restic.json>`).
//! 4. Existing `--root` local volume compatibility.

use anyhow::{Context, Result};
use axum::{
    body::Body,
    extract::Request,
    http::{header, Method, Response, StatusCode},
    Router,
};
use cloudsync::{server::Server, vfs_mount::capacity::UsageReport};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::SocketAddr;
use std::process::Command;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

const SERVER_TOKEN: &str = "squad8a-remote-capacity-test-token-0123456789";

fn cloudsync_bin() -> &'static str {
    env!("CARGO_BIN_EXE_cloudsync")
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn parse_query(query: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let dk = percent_encoding::percent_decode_str(k)
            .decode_utf8_lossy()
            .into_owned();
        let dv = percent_encoding::percent_decode_str(v)
            .decode_utf8_lossy()
            .into_owned();
        out.insert(dk, dv);
    }
    out
}

#[derive(Clone, Default)]
struct MockS3State {
    objects: BTreeMap<String, Vec<u8>>,
    page_size: usize,
    reject_forbidden: bool,
    list_requests: usize,
}

async fn spawn_mock_s3(
    bucket: String,
    state: Arc<Mutex<MockS3State>>,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let bucket_root = format!("/{bucket}");
    let app = Router::new().fallback(move |req: Request| {
        let state = state.clone();
        let bucket = bucket.clone();
        let bucket_root = bucket_root.clone();
        async move {
            let method = req.method().clone();
            let path = req.uri().path().to_owned();
            let qmap = parse_query(req.uri().query().unwrap_or(""));
            let mut guard = state.lock().unwrap();
            if guard.reject_forbidden {
                return Response::builder()
                    .status(StatusCode::FORBIDDEN)
                    .body(Body::from(
                        r#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>"#,
                    ))
                    .unwrap();
            }
            if method == Method::GET
                && (path == bucket_root || path == format!("{bucket_root}/"))
            {
                guard.list_requests += 1;
                let prefix = qmap.get("prefix").cloned().unwrap_or_default();
                let start_idx: usize = qmap
                    .get("continuation-token")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                let matching: Vec<(String, usize)> = guard
                    .objects
                    .iter()
                    .filter(|(k, _)| k.starts_with(&prefix))
                    .map(|(k, v)| (k.clone(), v.len()))
                    .collect();
                let page_size = if guard.page_size == 0 { 1000 } else { guard.page_size };
                let end_idx = (start_idx + page_size).min(matching.len());
                let slice = &matching[start_idx.min(matching.len())..end_idx];
                let is_truncated = end_idx < matching.len();
                let mut contents = String::new();
                for (key, size) in slice {
                    contents.push_str(&format!(
                        "<Contents><Key>{}</Key><LastModified>2026-12-29T00:00:00Z</LastModified><ETag>\"deadbeef\"</ETag><Size>{}</Size></Contents>",
                        xml_escape(key),
                        size
                    ));
                }
                let next_token_xml = if is_truncated {
                    format!("<NextContinuationToken>{end_idx}</NextContinuationToken>")
                } else {
                    String::new()
                };
                let xml = format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>{}</Name><Prefix>{}</Prefix><KeyCount>{}</KeyCount><MaxKeys>{}</MaxKeys><IsTruncated>{}</IsTruncated>{}{}</ListBucketResult>",
                    xml_escape(&bucket),
                    xml_escape(&prefix),
                    slice.len(),
                    page_size,
                    is_truncated,
                    next_token_xml,
                    contents
                );
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/xml")
                    .body(Body::from(xml))
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Body::empty())
                .unwrap()
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        let _ = axum::serve(cloudsync::listener::low_latency(listener), app).await;
    });
    Ok((addr, handle))
}

#[test]
fn cloudsync_server_remote_storage_usage_auth_and_cli() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("server-root");
    let state = tmp.path().join("server-state");
    fs::create_dir_all(root.join("nested"))?;
    fs::write(root.join("alpha.bin"), vec![0x11u8; 12_345])?;
    fs::write(root.join("nested").join("beta.bin"), vec![0x22u8; 6_789])?;
    let expected_workspace = 12_345u64 + 6_789u64;

    let server = Server::open(&root, &state, SERVER_TOKEN.to_string())?;
    let app = server.router();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()?;
    let (addr, server_handle) = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let handle = tokio::spawn(async move {
            let _ = axum::serve(cloudsync::listener::low_latency(listener), app).await;
        });
        Ok::<_, anyhow::Error>((addr, handle))
    })?;
    let base_url = format!("http://{addr}");

    let http = reqwest::blocking::Client::builder().no_proxy().build()?;

    // 1. Snapshot seq before calling /v1/storage/usage (verify read-only, no index mutation).
    let snap_before: serde_json::Value = http
        .get(format!("{base_url}/v1/snapshot"))
        .header("Authorization", format!("Bearer {SERVER_TOKEN}"))
        .send()?
        .error_for_status()?
        .json()?;

    // 2. Unauthenticated GET /v1/storage/usage must return 401 and leak no usage JSON.
    let unauth = http.get(format!("{base_url}/v1/storage/usage")).send()?;
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    let unauth_text = unauth.text()?;
    assert!(!unauth_text.contains("total_bytes"));
    assert!(!unauth_text.contains("workspace_bytes"));

    // 3. Wrong token must also return 401.
    let wrong = http
        .get(format!("{base_url}/v1/storage/usage"))
        .header("Authorization", "Bearer wrong-token-0123456789")
        .send()?;
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

    // 4. Valid Bearer token returns 200 with real volume + workspace bytes.
    let ok_resp = http
        .get(format!("{base_url}/v1/storage/usage"))
        .header("Authorization", format!("Bearer {SERVER_TOKEN}"))
        .send()?;
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let api_report: UsageReport = ok_resp.json()?;
    assert_eq!(api_report.version, 1);
    assert_eq!(api_report.state, "ok");
    assert_eq!(api_report.backend, "cloudsync-server");
    assert_eq!(api_report.source, "remote-volume");
    let total = api_report.total_bytes.context("missing total_bytes")?;
    let used = api_report.used_bytes.context("missing used_bytes")?;
    let free = api_report.free_bytes.context("missing free_bytes")?;
    assert!(total > 0 && used <= total && free <= total);
    assert_eq!(api_report.workspace_bytes, Some(expected_workspace));
    assert!(api_report.error.is_none());

    // 5. Verify index seq did not change (read-only guarantee).
    let snap_after: serde_json::Value = http
        .get(format!("{base_url}/v1/snapshot"))
        .header("Authorization", format!("Bearer {SERVER_TOKEN}"))
        .send()?
        .error_for_status()?
        .json()?;
    assert_eq!(snap_before["seq"], snap_after["seq"]);

    // 6. CLI `cloudsync storage-usage --server <url> --token <token> --json`
    let out = Command::new(cloudsync_bin())
        .args([
            "storage-usage",
            "--server",
            &base_url,
            "--token",
            SERVER_TOKEN,
            "--json",
        ])
        .env_remove("CLOUDSYNC_TOKEN")
        .output()?;
    assert!(
        out.status.success(),
        "CLI --server --token failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let cli_report: UsageReport = serde_json::from_slice(&out.stdout)?;
    assert_eq!(cli_report.state, "ok");
    assert_eq!(cli_report.backend, "cloudsync-server");
    assert_eq!(cli_report.source, "remote-volume");
    assert_eq!(cli_report.workspace_bytes, Some(expected_workspace));
    assert!(cli_report.total_bytes.is_some_and(|v| v > 0));
    assert!(cli_report.used_bytes.is_some());
    assert!(cli_report.free_bytes.is_some());

    // 7. CLI `CLOUDSYNC_TOKEN=<token> cloudsync storage-usage --server <url> --json`
    let out_env = Command::new(cloudsync_bin())
        .args(["storage-usage", "--server", &base_url, "--json"])
        .env("CLOUDSYNC_TOKEN", SERVER_TOKEN)
        .output()?;
    assert!(
        out_env.status.success(),
        "CLI --server with CLOUDSYNC_TOKEN failed: stderr={}",
        String::from_utf8_lossy(&out_env.stderr)
    );
    let env_report: UsageReport = serde_json::from_slice(&out_env.stdout)?;
    assert_eq!(env_report.state, "ok");
    assert_eq!(env_report.backend, "cloudsync-server");
    assert_eq!(env_report.source, "remote-volume");
    assert_eq!(env_report.workspace_bytes, Some(expected_workspace));

    // 8. CLI with invalid token reports honest unknown/auth-failed without fabricating numbers.
    let out_bad = Command::new(cloudsync_bin())
        .args([
            "storage-usage",
            "--server",
            &base_url,
            "--token",
            "invalid-token-0123456789",
            "--json",
        ])
        .env_remove("CLOUDSYNC_TOKEN")
        .output()?;
    assert!(out_bad.status.success());
    let bad_report: UsageReport = serde_json::from_slice(&out_bad.stdout)?;
    assert_eq!(bad_report.state, "unknown");
    assert_eq!(bad_report.detail, "quota-auth-failed");
    assert_eq!(bad_report.total_bytes, None);
    assert_eq!(bad_report.used_bytes, None);
    assert_eq!(bad_report.free_bytes, None);

    server_handle.abort();
    Ok(())
}

#[test]
fn direct_s3_storage_usage_reports_exact_used_bytes_and_null_quota() -> Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()?;

    let mut objects = BTreeMap::new();
    objects.insert("sync-prefix/files/doc1.txt".into(), vec![b'a'; 1024]);
    objects.insert("sync-prefix/files/sub/doc2.bin".into(), vec![b'b'; 8192]);
    objects.insert("sync-prefix/files/sub/".into(), Vec::new());
    objects.insert("sync-prefix/.cloudsync-direct/meta.json".into(), vec![b'c'; 512]);
    objects.insert("other-prefix/outside.bin".into(), vec![b'z'; 99_999]);
    let expected_bytes = 1024u64 + 8192u64 + 512u64;

    let state = Arc::new(Mutex::new(MockS3State {
        objects,
        page_size: 2, // Force multi-page ListObjectsV2 continuation token handling.
        reject_forbidden: false,
        list_requests: 0,
    }));

    let (addr, handle) = rt.block_on(spawn_mock_s3("test-bucket".into(), state.clone()))?;
    let endpoint = format!("http://{addr}");

    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("s3-storage.json");
    let cfg_json = serde_json::json!({
        "backend": "s3",
        "processor_family":"cloudsync",
        "options": {
            "endpoint": endpoint,
            "bucket": "test-bucket",
            "root": "sync-prefix",
            "region": "us-east-1",
            "enable_virtual_host_style": "false"
        },
        "credentials": {
            "access_key_id": "CS_TEST_S3_AK",
            "secret_access_key": "CS_TEST_S3_SK"
        }
    });
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg_json)?)?;

    let out = Command::new(cloudsync_bin())
        .args([
            "storage-usage",
            "--storage",
            cfg_path.to_str().unwrap(),
            "--json",
        ])
        .env("CS_TEST_S3_AK", "test-ak")
        .env("CS_TEST_S3_SK", "test-sk")
        .output()?;
    assert!(
        out.status.success(),
        "S3 storage-usage failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: UsageReport = serde_json::from_slice(&out.stdout)?;
    assert_eq!(report.version, 1);
    assert_eq!(report.state, "ok");
    assert_eq!(report.backend, "s3");
    assert_eq!(report.source, "workspace-usage");
    assert_eq!(report.used_bytes, Some(expected_bytes));
    assert_eq!(report.workspace_bytes, Some(expected_bytes));
    assert_eq!(report.total_bytes, None, "S3 must never fabricate total_bytes");
    assert_eq!(report.free_bytes, None, "S3 must never fabricate free_bytes");
    assert_eq!(report.percent_used, None);
    assert_eq!(
        report.detail,
        "Remote object storage used bytes (total account quota not reported by S3)"
    );
    assert!(report.error.is_none());
    assert!(
        state.lock().unwrap().list_requests >= 2,
        "expected paginated ListObjectsV2 requests"
    );

    // Also test Restic URI pointing to the same S3 endpoint (`s3:http://host:port/bucket/prefix`).
    let restic_s3_uri = format!("s3:http://{addr}/test-bucket/sync-prefix");
    let out_uri = Command::new(cloudsync_bin())
        .args(["storage-usage", "--restic-repo", &restic_s3_uri, "--json"])
        .env("AWS_ACCESS_KEY_ID", "test-ak")
        .env("AWS_SECRET_ACCESS_KEY", "test-sk")
        .env("AWS_REGION", "us-east-1")
        .output()?;
    assert!(
        out_uri.status.success(),
        "Restic S3 URI failed: stderr={}",
        String::from_utf8_lossy(&out_uri.stderr)
    );
    let uri_report: UsageReport = serde_json::from_slice(&out_uri.stdout)?;
    assert_eq!(uri_report.state, "ok");
    assert_eq!(uri_report.backend, "s3");
    assert_eq!(uri_report.source, "workspace-usage");
    assert_eq!(uri_report.used_bytes, Some(expected_bytes));
    assert_eq!(uri_report.workspace_bytes, Some(expected_bytes));
    assert_eq!(uri_report.total_bytes, None);
    assert_eq!(uri_report.free_bytes, None);

    // Verify 403 Forbidden returns honest unknown/quota-access-denied with null bytes.
    state.lock().unwrap().reject_forbidden = true;
    let out_denied = Command::new(cloudsync_bin())
        .args([
            "storage-usage",
            "--storage",
            cfg_path.to_str().unwrap(),
            "--json",
        ])
        .env("CS_TEST_S3_AK", "test-ak")
        .env("CS_TEST_S3_SK", "test-sk")
        .output()?;
    assert!(out_denied.status.success());
    let denied_report: UsageReport = serde_json::from_slice(&out_denied.stdout)?;
    assert_eq!(denied_report.state, "unknown");
    assert_eq!(denied_report.backend, "s3");
    assert_eq!(denied_report.detail, "quota-access-denied");
    assert_eq!(denied_report.total_bytes, None);
    assert_eq!(denied_report.used_bytes, None);
    assert_eq!(denied_report.free_bytes, None);

    handle.abort();
    Ok(())
}

#[test]
fn restic_local_repo_storage_usage_reports_volume_and_repo_size() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let repo_dir = tmp.path().join("restic-repo");
    fs::create_dir_all(repo_dir.join("data").join("ab"))?;
    fs::create_dir_all(repo_dir.join("keys"))?;
    fs::create_dir_all(repo_dir.join("snapshots"))?;
    fs::create_dir_all(repo_dir.join("index"))?;

    fs::write(repo_dir.join("config"), vec![0x01u8; 155])?;
    fs::write(repo_dir.join("keys").join("k1"), vec![0x02u8; 400])?;
    fs::write(repo_dir.join("data").join("ab").join("pack1"), vec![0x03u8; 16_384])?;
    fs::write(repo_dir.join("snapshots").join("s1"), vec![0x04u8; 512])?;
    fs::write(repo_dir.join("index").join("i1"), vec![0x05u8; 1024])?;
    let expected_repo_bytes = 155u64 + 400 + 16_384 + 512 + 1024;

    // 1. Direct `--restic-repo <dir> --json`
    let out = Command::new(cloudsync_bin())
        .args([
            "storage-usage",
            "--restic-repo",
            repo_dir.to_str().unwrap(),
            "--json",
        ])
        .output()?;
    assert!(
        out.status.success(),
        "CLI --restic-repo failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: UsageReport = serde_json::from_slice(&out.stdout)?;
    assert_eq!(report.version, 1);
    assert_eq!(report.state, "ok");
    assert_eq!(report.backend, "restic");
    assert_eq!(report.source, "local-volume");
    let total = report.total_bytes.context("missing total_bytes")?;
    let used = report.used_bytes.context("missing used_bytes")?;
    let free = report.free_bytes.context("missing free_bytes")?;
    assert!(total > 0 && used <= total && free <= total);
    assert_eq!(report.workspace_bytes, Some(expected_repo_bytes));
    assert!(report.error.is_none());

    // 2. `--storage <local-restic.json> --json` (auto-detects restic repo for workspace_bytes)
    let local_cfg = tmp.path().join("restic-local.json");
    fs::write(
        &local_cfg,
        serde_json::to_vec_pretty(&serde_json::json!({
            "backend": "local",
            "processor_family":"cloudsync",
            "options": {
                "root": repo_dir.to_str().unwrap()
            }
        }))?,
    )?;
    let out_cfg = Command::new(cloudsync_bin())
        .args([
            "storage-usage",
            "--storage",
            local_cfg.to_str().unwrap(),
            "--json",
        ])
        .output()?;
    assert!(out_cfg.status.success());
    let cfg_report: UsageReport = serde_json::from_slice(&out_cfg.stdout)?;
    assert_eq!(cfg_report.state, "ok");
    assert_eq!(cfg_report.backend, "local");
    assert_eq!(cfg_report.source, "local-volume");
    assert!(cfg_report.total_bytes.is_some_and(|v| v > 0));
    assert_eq!(cfg_report.workspace_bytes, Some(expected_repo_bytes));

    // 3. Backwards compatibility: existing `--root <dir> --json` remains unchanged.
    let out_root = Command::new(cloudsync_bin())
        .args([
            "storage-usage",
            "--root",
            repo_dir.to_str().unwrap(),
            "--json",
        ])
        .output()?;
    assert!(out_root.status.success());
    let root_report: UsageReport = serde_json::from_slice(&out_root.stdout)?;
    assert_eq!(root_report.state, "ok");
    assert_eq!(root_report.backend, "local");
    assert_eq!(root_report.source, "local-volume");
    assert_eq!(root_report.workspace_bytes, Some(expected_repo_bytes));

    Ok(())
}
