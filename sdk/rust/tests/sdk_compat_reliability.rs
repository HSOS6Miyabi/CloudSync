use std::io::{ErrorKind, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use wps365_sdk::{Config, WpsClient, WpsRecycleTarget};

fn temp_work_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "wps365-sdk-compat-{label}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn read_http_request_full(stream: &mut std::net::TcpStream) -> (String, String, String) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    let mut content_len = 0usize;
    loop {
        let n = stream.read(&mut chunk).unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if header_end.is_none() {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos + 4);
                let headers_str = String::from_utf8_lossy(&buf[..pos]);
                for line in headers_str.lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
            }
        }
        if let Some(end) = header_end {
            if buf.len() >= end + content_len {
                break;
            }
        }
    }
    if let Some(end) = header_end {
        let head = String::from_utf8_lossy(&buf[..end - 4]).into_owned();
        let req_line = head.lines().next().unwrap_or("").to_owned();
        let body_end = (end + content_len).min(buf.len());
        let body = String::from_utf8_lossy(&buf[end..body_end]).into_owned();
        (req_line, head, body)
    } else {
        let text = String::from_utf8_lossy(&buf);
        (text.lines().next().unwrap_or("").to_owned(), text.into_owned(), String::new())
    }
}

fn read_http_request(stream: &mut std::net::TcpStream) -> String {
    read_http_request_full(stream).0
}

struct TestServer {
    base: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl TestServer {
    fn spawn<F>(handler: F) -> Self
    where
        F: Fn(&str, &str) -> Vec<u8> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let base_srv = base.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_srv.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let req_line = read_http_request(&mut stream);
                        let resp = handler(&req_line, &base_srv);
                        let _ = stream.write_all(&resp);
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            base,
            stop,
            handle: Some(handle),
        }
    }

    fn spawn_with_body<F>(handler: F) -> Self
    where
        F: Fn(&str, &str, &str, &str) -> Vec<u8> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let base_srv = base.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_srv.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let (req_line, head, body) = read_http_request_full(&mut stream);
                        let resp = handler(&req_line, &head, &body, &base_srv);
                        let _ = stream.write_all(&resp);
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            base,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn make_client(base: &str) -> WpsClient {
    let cfg = Config::wps()
        .with_option("cookie", "wps_sid=synthetic-compat-test-sid")
        .with_option("drive_base", base)
        .with_option("account_base", base)
        .with_option("plus_base", base);
    WpsClient::from_config(&cfg, None).unwrap()
}

fn http_json(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
    .into_bytes()
}

#[test]
fn download_retry_requests_fresh_signed_url_after_http_403() {
    let url_requests = Arc::new(AtomicUsize::new(0));
    let url_requests_srv = Arc::clone(&url_requests);

    let srv = TestServer::spawn(move |req_line, base| {
        if req_line.contains("/download") {
            let n = url_requests_srv.fetch_add(1, Ordering::SeqCst);
            let path = if n == 0 {
                "/storage/expired"
            } else {
                "/storage/fresh"
            };
            http_json(&format!(r#"{{"result":"ok","url":"{base}{path}"}}"#))
        } else if req_line.contains("/storage/expired") {
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 7\r\nConnection: close\r\n\r\nexpired"
                .to_vec()
        } else if req_line.contains("/storage/fresh") {
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello".to_vec()
        } else {
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
        }
    });

    let client = make_client(&srv.base);
    let work = temp_work_dir("fresh-url-retry");
    let dl = client.download_to(100, 200, &work).unwrap();
    assert_eq!(std::fs::read(dl.file.path()).unwrap(), b"hello");
    assert_eq!(dl.size, 5);
    assert_eq!(
        url_requests.load(Ordering::SeqCst),
        2,
        "download retry must request a fresh signed download URL"
    );
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn download_rejects_malformed_and_duplicate_content_length() {
    for (label, bad_headers) in [
        ("malformed", "Content-Length: not-a-number\r\n"),
        ("duplicate", "Content-Length: 5\r\nContent-Length: 6\r\n"),
    ] {
        let bad_headers = bad_headers.to_owned();
        let srv = TestServer::spawn(move |req_line, base| {
            if req_line.contains("/download") {
                http_json(&format!(
                    r#"{{"result":"ok","url":"{base}/storage/bad"}}"#
                ))
            } else {
                format!("HTTP/1.1 200 OK\r\n{bad_headers}Connection: close\r\n\r\nhello")
                    .into_bytes()
            }
        });

        let client = make_client(&srv.base);
        let work = temp_work_dir(&format!("bad-cl-{label}"));
        let err = client
            .download_to(100, 200, &work)
            .expect_err(&format!("{label} Content-Length must be rejected"));
        let _ = format!("{err:#}");
        let _ = std::fs::remove_dir_all(&work);
    }
}

#[test]
fn read_range_rejects_malformed_and_duplicate_content_length() {
    for (label, status_and_headers) in [
        (
            "206-malformed",
            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-4/5\r\nContent-Length: abc\r\n",
        ),
        (
            "206-duplicate",
            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-4/5\r\nContent-Length: 5\r\nContent-Length: 9\r\n",
        ),
        ("200-malformed", "HTTP/1.1 200 OK\r\nContent-Length: xyz\r\n"),
    ] {
        let status_and_headers = status_and_headers.to_owned();
        let srv = TestServer::spawn(move |req_line, base| {
            if req_line.contains("/download") {
                http_json(&format!(
                    r#"{{"result":"ok","url":"{base}/storage/range"}}"#
                ))
            } else {
                format!("{status_and_headers}Connection: close\r\n\r\nhello").into_bytes()
            }
        });

        let client = make_client(&srv.base);
        let err = client
            .read_range(100, 200, 0, 5)
            .expect_err(&format!("{label} must be rejected by read_range"));
        let _ = format!("{err:#}");
    }
}

#[test]
fn move_node_rejects_batch_partial_failures_and_accepts_moved() {
    let cases: &[(&str, bool)] = &[
        (
            r#"{"result":"ok","failed":[{"fileid":200,"msg":"locked"}]}"#,
            false,
        ),
        (r#"{"result":"ok","failed_count":1}"#, false),
        (r#"{"result":"ok","fileinfo":[{"id":200,"success":false}]}"#, false),
        (r#"{"result":"ok","fileinfo":[{"id":200,"status":"error"}]}"#, false),
        (r#"{"result":"ok","fileinfo":[{"id":200,"code":403}]}"#, false),
        (r#"{"result":"ok","fileinfo":[{"id":200,"status":"moved"}]}"#, true),
        (r#"{"result":"ok"}"#, true),
    ];

    for (idx, (body, should_ok)) in cases.iter().enumerate() {
        let body_owned = (*body).to_owned();
        let srv = TestServer::spawn(move |_req, _base| http_json(&body_owned));
        let client = make_client(&srv.base);
        let res = client.move_node(100, 200, 100, 300);
        if *should_ok {
            res.unwrap_or_else(|e| panic!("case {idx} should succeed: {e:#}"));
        } else {
            assert!(
                res.is_err(),
                "case {idx} ({body}) must be rejected as batch move failure"
            );
        }
    }
}

#[test]
fn download_history_accepts_uppercase_sha1() {
    // SHA-1("hello") = aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d
    let upper_sha1 = "AAF4C61DDCC5E8A2DABEDE0F3B482CD9AEA9434D";
    let srv = TestServer::spawn(move |req_line, base| {
        if req_line.contains("/histories/77/download") {
            http_json(&format!(
                r#"{{"result":"ok","fileinfo":{{"url":"{base}/storage/hist77"}}}}"#
            ))
        } else if req_line.contains("/histories") {
            http_json(&format!(
                r#"{{"result":"ok","histories":[{{"id":77,"fileid":200,"groupid":100,"fname":"doc.txt","fsize":5,"fver":2,"fsha":"{upper_sha1}","ctime":1700000000,"mtime":1700000000}}]}}"#
            ))
        } else if req_line.contains("/storage/hist77") {
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello".to_vec()
        } else {
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
        }
    });

    let client = make_client(&srv.base);
    let work = temp_work_dir("hist-upper-sha1");
    let out = work.join("restored.txt");
    let entry = client.download_history_to(100, 200, 77, &out).unwrap();
    assert_eq!(entry.id, 77);
    assert_eq!(std::fs::read(&out).unwrap(), b"hello");
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn cross_sdk_serialization_batch_status_and_restart_session_matrix() {
    use wps365_sdk::client::{WpsHistoryEntry, WpsIdentity};
    use wps365_sdk::WpsFile;

    // 1. Cross-SDK 64-bit decimal string identity & fileid alias vector (shared with Java test)
    let raw_file = r#"{
        "fileid": "9007199254740991",
        "groupid": "1000000000001",
        "parentid": "2000000000002",
        "fname": "cross-sdk-vector.txt",
        "fsize": 5,
        "ftype": "file",
        "ctime": 1700000000,
        "mtime": 1700000123,
        "fver": 3,
        "fsha": "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d",
        "deleted": false
    }"#;
    let parsed: WpsFile = serde_json::from_str(raw_file).unwrap();
    assert_eq!(parsed.id, 9_007_199_254_740_991);
    assert_eq!(parsed.groupid, 1_000_000_000_001);
    assert_eq!(parsed.parentid, 2_000_000_000_002);
    assert_eq!(parsed.fname, "cross-sdk-vector.txt");
    assert_eq!(parsed.fver, 3);

    let hist_raw = r#"{
        "id": 77,
        "fileid": 9007199254740991,
        "groupid": 1000000000001,
        "fname": "cross-sdk-vector.txt",
        "fsize": 5,
        "fver": 2,
        "fsha": "AAF4C61DDCC5E8A2DABEDE0F3B482CD9AEA9434D"
    }"#;
    let hist: WpsHistoryEntry = serde_json::from_str(hist_raw).unwrap();
    assert_eq!(hist.id, 77);
    assert_eq!(hist.fileid, 9_007_199_254_740_991);

    // Deterministic placeholder identity invariant across rename/move
    let id_a = WpsIdentity::new(
        "Docs/a.txt",
        parsed.groupid,
        parsed.id,
        parsed.fver,
        parsed.fsize as u64,
        parsed.mtime,
        &parsed.fsha,
    );
    let id_b = WpsIdentity::new(
        "Archive/renamed.txt",
        parsed.groupid,
        parsed.id,
        parsed.fver,
        parsed.fsize as u64,
        parsed.mtime + 999,
        &parsed.fsha,
    );
    assert_eq!(id_a.hash(), id_b.hash());

    // 2. Operation-specific batch status cross-check (move vs delete)
    {
        let srv = TestServer::spawn(|_req, _base| {
            http_json(r#"{"result":"ok","fileinfo":[{"id":200,"status":"deleted"}]}"#)
        });
        let client = make_client(&srv.base);
        assert!(
            client.move_node(100, 200, 100, 300).is_err(),
            "move_node must not accept 'deleted' item status"
        );
        client.delete_node(100, 200).unwrap();
    }
    {
        let srv = TestServer::spawn(|_req, _base| {
            http_json(r#"{"result":"ok","fileinfo":[{"id":200,"status":"moved"}]}"#)
        });
        let client = make_client(&srv.base);
        assert!(
            client.delete_node(100, 200).is_err(),
            "delete_node must not accept 'moved' item status"
        );
        client.move_node(100, 200, 100, 300).unwrap();
    }

    // 3. Restart session cache reuse and mismatched-seed isolation
    let state_dir = temp_work_dir("restart-session-matrix");
    let seed_a = "wps_sid=synthetic-seed-a";
    let rotated_a = "wps_sid=synthetic-rotated-a; kso_sid=synthetic-kso";
    let seed_b = "wps_sid=synthetic-seed-b";
    let session_path = state_dir.join("wps-session.json");
    let fixture = serde_json::to_vec(&serde_json::json!({
        "source_hash": blake3::hash(seed_a.as_bytes()).to_hex().to_string(),
        "cookie": rotated_a,
    }))
    .unwrap();
    std::fs::write(&session_path, &fixture).unwrap();

    // Restart #1 with matching seed_a reuses rotated_a
    let cfg_a = Config::wps().with_option("cookie", seed_a);
    let client_a = WpsClient::from_config(&cfg_a, Some(&state_dir)).unwrap();
    assert!(client_a.cookie_header().contains("wps_sid=synthetic-rotated-a"));

    // Restart #2 with different seed_b ignores rotated_a and does not overwrite session file before rotation
    let cfg_b = Config::wps().with_option("cookie", seed_b);
    let client_b = WpsClient::from_config(&cfg_b, Some(&state_dir)).unwrap();
    assert_eq!(client_b.cookie_header(), seed_b);
    assert_eq!(std::fs::read(&session_path).unwrap(), fixture);
    let _ = std::fs::remove_dir_all(&state_dir);
}

#[test]
#[ignore = "synthetic benchmark; run explicitly with --release -- --ignored --nocapture"]
fn streaming_transform_synthetic_benchmark_8mib_24mib() {
    use std::io::Cursor;
    use std::time::Instant;
    use wps365_sdk::transform::{CompressModeV2, TransformConfigV2, TransformV2};

    for size in [8 * 1024 * 1024usize, 24 * 1024 * 1024usize] {
        let mut plain = Vec::with_capacity(size);
        let mut state = 0x9E37_79B9u32;
        while plain.len() < size {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            let chunk = format!("row-{state:08x}-payload-{:08x}\n", state.rotate_left(11));
            plain.extend_from_slice(chunk.as_bytes());
        }
        plain.truncate(size);

        for (mode_label, compress) in [
            ("gzip+crypt", CompressModeV2::Gzip),
            ("zstd+crypt", CompressModeV2::Zstd),
        ] {
            let transform = TransformV2::new(TransformConfigV2 {
                encrypt: true,
                compress,
                crypt_password: "synthetic-bench-pw".into(),
                crypt_password2: Some("synthetic-bench-salt".into()),
                gzip_level: 6,
            })
            .unwrap();

            let mut encoded = Vec::new();
            let t0 = Instant::now();
            let stored_len = transform
                .encode_reader(&mut Cursor::new(&plain), &mut encoded)
                .unwrap();
            let encode_us = t0.elapsed().as_micros();
            assert_eq!(stored_len as usize, encoded.len());

            let t1 = Instant::now();
            let decoded = transform.decode_bytes(&encoded).unwrap();
            let decode_us = t1.elapsed().as_micros();
            assert_eq!(decoded.len(), plain.len());
            assert_eq!(blake3::hash(&decoded), blake3::hash(&plain));

            eprintln!(
                "SYNTHETIC_RUST_TRANSFORM_BENCH mode={mode_label} plain_bytes={size} stored_bytes={stored_len} encode_us={encode_us} decode_us={decode_us}"
            );
        }
    }
}

#[test]
fn history_refreshes_after_expiry_and_short_read_with_a_three_ticket_limit() {
    for succeeds in [true, false] {
        let count = Arc::new(AtomicUsize::new(0));
        let issued = count.clone();
        let srv = TestServer::spawn(move |req, base| {
            if req.contains("/histories/77/download") {
                let n = issued.fetch_add(1, Ordering::SeqCst);
                http_json(&format!(
                    r#"{{"result":"ok","fileinfo":{{"url":"{base}/storage/rev-{n}"}}}}"#
                ))
            } else if req.contains("/histories") {
                http_json(r#"{"result":"ok","histories":[{"id":77,"fileid":200,"groupid":100,"fname":"doc.txt","fsize":5,"fver":2,"fsha":"aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d","ctime":1,"mtime":1}]}"#)
            } else if req.contains("/storage/rev-1") {
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhe".to_vec()
            } else if !succeeds && req.contains("/storage/rev-2") {
                b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhe".to_vec()
            } else if req.contains("/storage/rev-2") {
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello".to_vec()
            } else {
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
            }
        });
        let work = tempfile::tempdir().unwrap();
        let out = work.path().join("restored.txt");
        let result = make_client(&srv.base).download_history_to(100, 200, 77, &out);
        assert_eq!(count.load(Ordering::SeqCst), 3);
        if succeeds {
            assert_eq!(result.unwrap().id, 77);
            assert_eq!(std::fs::read(&out).unwrap(), b"hello");
        } else {
            assert!(result.unwrap_err().to_string().contains("size mismatch"));
            assert!(!out.exists());
        }
    }
}

#[test]
fn recycle_page_preserves_metadata_and_rejects_ambiguous_empty_results() {
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let srv = TestServer::spawn(move |line, _| {
        seen.fetch_add(1, Ordering::SeqCst);
        match line.split_whitespace().take(2).collect::<Vec<_>>().as_slice() {
            ["GET", "/api/v5/recycles?corpid=7&offset=20&count=20&withgroup=true"] =>
                http_json(r#"{"result":"ok","expire":30,"recycles":[{"opaque":"001"}]}"#),
            ["GET", "/api/v5/recycles?offset=0&count=20&withgroup=true"] =>
                http_json(r#"{"result":"ok","recycles":[]}"#),
            ["GET", "/api/v5/recycles?offset=1&count=20&withgroup=true"] =>
                http_json(r#"{"result":"ok"}"#),
            _ => http_json(r#"{"result":"ok","recycles":[null]}"#),
        }
    });
    let client = make_client(&srv.base);
    let page = client.list_recycles_page(Some(7), 20, 20).unwrap();
    assert_eq!(page["expire"], 30);
    assert_eq!(page["recycles"][0]["opaque"], "001");
    let empty = client.list_recycles_page(None, 0, 20).unwrap();
    assert!(empty["recycles"].as_array().unwrap().is_empty());
    assert!(client.list_recycles_page(None, 1, 20).is_err());
    assert!(client.list_recycles_page(None, 2, 20).is_err());
    assert!(client.list_recycles_page(Some(0), 0, 20).is_err());
    assert!(client.list_recycles_page(None, 0, 0).is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 4);
}

#[test]
fn recycle_scan_pagination_expiry_duplicates_raw_retention_and_target_qualification() {
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    let now = 1_700_000_000i64;
    let sha_ok = "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d";
    let srv = TestServer::spawn(move |line, _| {
        seen.fetch_add(1, Ordering::SeqCst);
        match line.split_whitespace().take(2).collect::<Vec<_>>().as_slice() {
            ["GET", "/api/v5/recycles?corpid=42&offset=0&count=2&withgroup=true"] => http_json(
                r#"{"result":"ok","expire":30,"audit_tag":"page-0","recycles":[
                    {"fileid":201,"groupid":100,"parentid":300,"fname":"report.txt","ftype":"file","fver":3,"fsize":5,"fsha":"aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d","ctime":1699990000,"mtime":1699999900,"deleted":true,"operator":{"id":9,"name":"alice"},"group_name":"Team A"},
                    {"fileid":202,"groupid":100,"parentid":300,"fname":"expired-by-window.txt","ftype":"file","fver":1,"fsize":5,"fsha":"aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d","mtime":1697000000,"deleted":true}
                ]}"#,
            ),
            ["GET", "/api/v5/recycles?corpid=42&offset=2&count=2&withgroup=true"] => http_json(
                r#"{"result":"ok","expire":30,"audit_tag":"page-1","recycles":[
                    {"id":"rec-dup-a","fileid":203,"groupid":100,"parentid":300,"fname":"dup.txt","ftype":"file","fver":2,"fsize":5,"fsha":"aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d","mtime":1699999800,"deleted":true},
                    {"fileid":204,"groupid":100,"parentid":300,"fname":"expired-by-remaining.txt","ftype":"file","fver":1,"fsize":5,"fsha":"aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d","remainingDays":0,"mtime":1699999950,"deleted":true}
                ]}"#,
            ),
            ["GET", "/api/v5/recycles?corpid=42&offset=4&count=2&withgroup=true"] => http_json(
                r#"{"result":"ok","expire":30,"audit_tag":"page-2","recycles":[
                    {"id":"rec-dup-b","fileid":203,"groupid":100,"parentid":300,"fname":"dup.txt","ftype":"file","fver":4,"fsize":5,"fsha":"aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d","mtime":1699999850,"deleted":true}
                ]}"#,
            ),
            _ => http_json(r#"{"result":"unexpected"}"#),
        }
    });

    let client = make_client(&srv.base);
    let scan = client.scan_recycles(Some(42), 2, 10, Some(now)).unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert!(scan.terminal);
    assert_eq!(scan.expire, Some(30));
    assert_eq!(scan.pages.len(), 3);
    assert_eq!(scan.pages[0]["audit_tag"], "page-0");
    assert_eq!(scan.entries.len(), 5);
    assert_eq!(scan.active_entries.len(), 1);
    assert_eq!(scan.expired_entries.len(), 2);
    assert_eq!(scan.duplicate_entries.len(), 2);
    assert_eq!(scan.active_entries[0].file_id, Some(201));
    assert_eq!(scan.active_entries[0].raw["operator"]["name"], "alice");
    assert_eq!(scan.active_entries[0].raw["group_name"], "Team A");
    assert_eq!(scan.same_path_candidate_count(100, 300, "report.txt"), 1);

    let qualified = scan
        .find_unique_recoverable(
            &WpsRecycleTarget::new(100, 201, 300, "report.txt", "file", 3, 5, Some(sha_ok.to_uppercase())).unwrap(),
        )
        .unwrap();
    assert_eq!(qualified.file_id, Some(201));

    // Missing, expired, duplicate, and mismatched attributes must all fail closed.
    assert!(scan
        .find_unique_recoverable(&WpsRecycleTarget::new(100, 999, 300, "report.txt", "file", 3, 5, Some(sha_ok.into())).unwrap())
        .is_err());
    assert!(scan
        .find_unique_recoverable(&WpsRecycleTarget::new(100, 202, 300, "expired-by-window.txt", "file", 1, 5, Some(sha_ok.into())).unwrap())
        .is_err());
    assert!(scan
        .find_unique_recoverable(&WpsRecycleTarget::new(100, 204, 300, "expired-by-remaining.txt", "file", 1, 5, Some(sha_ok.into())).unwrap())
        .is_err());
    assert!(scan
        .find_unique_recoverable(&WpsRecycleTarget::new(100, 203, 300, "dup.txt", "file", 2, 5, Some(sha_ok.into())).unwrap())
        .is_err());
    assert!(scan
        .find_unique_recoverable(&WpsRecycleTarget::new(100, 201, 300, "report.txt", "file", 99, 5, Some(sha_ok.into())).unwrap())
        .is_err());
    assert!(scan
        .find_unique_recoverable(&WpsRecycleTarget::new(100, 201, 300, "report.txt", "file", 3, 5, Some("0000000000000000000000000000000000000000".into())).unwrap())
        .is_err());
    // max_pages exhaustion before terminal page must fail closed.
    assert!(client.scan_recycles(Some(42), 2, 2, Some(now)).is_err());
}

#[test]
fn recycle_qualification_accepts_live_delfile_and_delfolder_ftypes_without_cross_kind_confusion() {
    let now = 1_700_000_000i64;
    let sha_v2 = "2c174b27b7df2351ae7508fc692092d25064b10e";
    let sha_v1 = "ad2d3fd4442a9ae7012df9ff841b70fca02c1408";
    let srv = TestServer::spawn(move |line, _| match line.split_whitespace().take(2).collect::<Vec<_>>().as_slice() {
        ["GET", "/api/v5/recycles?offset=0&count=20&withgroup=true"] => http_json(
            r#"{"result":"ok","expire":7776000,"recycles":[
                {"fileid":601,"groupid":100,"parentid":300,"fname":"same.txt","ftype":"delfile","fver":2,"fsize":65,"fsha":"2c174b27b7df2351ae7508fc692092d25064b10e","mtime":1699999900,"deleted":true},
                {"fileid":602,"groupid":100,"parentid":300,"fname":"same.txt","ftype":"delfile","fver":1,"fsize":66,"fsha":"ad2d3fd4442a9ae7012df9ff841b70fca02c1408","mtime":1699999910,"deleted":true},
                {"fileid":701,"groupid":100,"parentid":300,"fname":"same-dir","ftype":"delfolder","fver":1,"fsize":0,"fsha":"","mtime":1699999920,"deleted":true},
                {"fileid":702,"groupid":100,"parentid":300,"fname":"same-dir","ftype":"delfolder","fver":1,"fsize":0,"fsha":"","mtime":1699999930,"deleted":true}
            ]}"#,
        ),
        _ => http_json(r#"{"result":"unexpected"}"#),
    });

    let client = make_client(&srv.base);
    let scan = client.scan_recycles(None, 20, 5, Some(now)).unwrap();
    assert_eq!(scan.same_path_candidate_count(100, 300, "same.txt"), 2);
    assert_eq!(scan.same_path_candidate_count(100, 300, "same-dir"), 2);

    let f_gen1 = scan
        .find_unique_recoverable(
            &WpsRecycleTarget::new(100, 601, 300, "same.txt", "file", 2, 65, Some(sha_v2.into())).unwrap(),
        )
        .unwrap();
    assert_eq!(f_gen1.file_id, Some(601));
    assert_eq!(f_gen1.version, Some(2));

    let f_gen2 = scan
        .find_unique_recoverable(
            &WpsRecycleTarget::new(100, 602, 300, "same.txt", "delfile", 1, 66, Some(sha_v1.into())).unwrap(),
        )
        .unwrap();
    assert_eq!(f_gen2.file_id, Some(602));

    // Cross-generation attribute mix (id=601 with gen2 version/sha) and cross-kind ("folder" for delfile) must fail closed.
    assert!(scan
        .find_unique_recoverable(
            &WpsRecycleTarget::new(100, 601, 300, "same.txt", "file", 1, 66, Some(sha_v1.into())).unwrap(),
        )
        .is_err());
    assert!(scan
        .find_unique_recoverable(
            &WpsRecycleTarget::new(100, 601, 300, "same.txt", "folder", 2, 65, None).unwrap(),
        )
        .is_err());

    // Both fver=0 (from create_folder listing) and fver=1 (from live metadata/recycles) qualify exact folder ID.
    let d_gen1_from_zero = scan
        .find_unique_recoverable(&WpsRecycleTarget::new(100, 701, 300, "same-dir", "folder", 0, 0, None).unwrap())
        .unwrap();
    assert_eq!(d_gen1_from_zero.file_id, Some(701));
    let d_gen1_from_one = scan
        .find_unique_recoverable(&WpsRecycleTarget::new(100, 701, 300, "same-dir", "delfolder", 1, 0, None).unwrap())
        .unwrap();
    assert_eq!(d_gen1_from_one.file_id, Some(701));
    assert!(scan
        .find_unique_recoverable(&WpsRecycleTarget::new(100, 701, 300, "same-dir", "file", 1, 0, Some(sha_v1.into())).unwrap())
        .is_err());
}

#[test]
fn recycle_listing_rejects_duplicate_keys_oversized_pages_and_bad_envelopes() {
    let bad_pages = [
        r#"{"result":"error","result":"ok","recycles":[]}"#,
        r#"{"result":"ok","recycles":[{"fileid":1,"fileid":2}]}"#,
        r#"{"result":"ok","expire":-1,"recycles":[]}"#,
        r#"{"result":"ok","expire":"thirty","recycles":[]}"#,
        r#"{"result":"ok","recycles":[{},{},{}]}"#,
        r#"{"result":"ok","failed":[1],"recycles":[]}"#,
        r#"{"result":"ok","has_more":true,"recycles":[]}"#,
        r#"{"result":"ok","recycles":[{"fileid":10,"fileId":11,"groupid":1}]}"#,
    ];
    for payload in bad_pages {
        let body = payload.to_owned();
        let srv = TestServer::spawn(move |_, _| http_json(&body));
        let client = make_client(&srv.base);
        assert!(
            client.scan_recycles(None, 2, 4, Some(1_700_000_000)).is_err(),
            "malformed recycle payload should fail closed: {payload}"
        );
    }
}

#[test]
fn recycle_recover_once_verifies_native_payload_retains_raw_and_never_replays() {
    let sha_ok = "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d";
    let post_calls = Arc::new(AtomicUsize::new(0));
    let post_seen = Arc::clone(&post_calls);
    let captured_body = Arc::new(std::sync::Mutex::new(String::new()));
    let captured_body_srv = Arc::clone(&captured_body);

    let srv = TestServer::spawn_with_body(move |req_line, head, body, _| {
        match req_line.split_whitespace().take(2).collect::<Vec<_>>().as_slice() {
            ["GET", "/api/v5/recycles?offset=0&count=10&withgroup=true"] => http_json(
                r#"{"result":"ok","expire":2592000,"recycles":[
                    {"fileid":"9007199254740991","groupid":"1000000000001","parentid":0,"fname":"exact.bin","ftype":"file","fver":7,"fsize":5,"fsha":"aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d","mtime":1699999900,"deleted":true}
                ]}"#,
            ),
            ["POST", "/api/v3/recycles/batch/recover"] => {
                post_seen.fetch_add(1, Ordering::SeqCst);
                assert!(head.to_ascii_lowercase().contains("origin: https://365.kdocs.cn"));
                *captured_body_srv.lock().unwrap() = body.to_owned();
                http_json(
                    r#"{"result":"ok","recover_trace":"trace-001","fileinfo":[{"id":9007199254740991,"status":"recovered"}]}"#,
                )
            }
            _ => http_json(r#"{"result":"unexpected"}"#),
        }
    });

    let client = make_client(&srv.base);
    let scan = client.scan_recycles(None, 10, 5, Some(1_700_000_000)).unwrap();
    let entry = scan
        .find_unique_recoverable(
            &WpsRecycleTarget::new(
                1_000_000_000_001,
                9_007_199_254_740_991,
                0,
                "exact.bin",
                "file",
                7,
                5,
                Some(sha_ok.into()),
            )
            .unwrap(),
        )
        .unwrap();
    let raw_ack = client.recover_recycle_entry_once(entry).unwrap();
    assert_eq!(post_calls.load(Ordering::SeqCst), 1);
    assert_eq!(raw_ack["recover_trace"], "trace-001");
    let sent_json: serde_json::Value = serde_json::from_str(&captured_body.lock().unwrap()).unwrap();
    assert_eq!(sent_json, serde_json::json!({"fileids":[9_007_199_254_740_991i64],"groupids":[]}));

    // Expired or duplicate entries and duplicate batch pairs must fail locally with 0 network calls.
    let mut expired_clone = entry.clone();
    expired_clone.expired = true;
    assert!(client.recover_recycle_entry_once(&expired_clone).is_err());
    let mut dup_clone = entry.clone();
    dup_clone.duplicate = true;
    assert!(client.recover_recycle_entry_once(&dup_clone).is_err());
    assert!(client.recover_recycle_entries_once(&[(100, 200), (100, 200)]).is_err());
    assert_eq!(post_calls.load(Ordering::SeqCst), 1);

    // Non-replay & partial-failure rejection: each failure mode must issue at most 1 POST.
    let failure_responses: Vec<Vec<u8>> = vec![
        format!(
            "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            r#"{"result":"fileTaskDuplicated","msg":"task running"}"#.len(),
            r#"{"result":"fileTaskDuplicated","msg":"task running"}"#
        )
        .into_bytes(),
        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy".to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 60\r\nConnection: close\r\n\r\n{\"result\":\"ok\"".to_vec(),
        http_json(r#"{"result":"fileTaskDuplicated","result":"ok"}"#),
        http_json(r#"{"result":"ok","failed":[200]}"#),
        http_json(r#"{"result":"ok","faillist":[{"fileid":200,"fname":"","msg":"文件(夹)不存在","result":"fileNotExists"}]}"#),
        http_json(r#"{"result":"ok","faillist":{}}"#),
        http_json(r#"{"result":"ok","failed":{}}"#),
        http_json(r#"{"result":"ok","failed_count":1}"#),
        http_json(r#"{"result":"ok","failed_count":-1}"#),
        http_json(r#"{"result":"ok","fileinfo":[{"id":200,"status":"failed"}]}"#),
        http_json(r#"{"result":"ok","fileinfo":[{"id":200,"status":{}}]}"#),
        http_json(r#"{"result":"ok","fileinfo":[{"id":999,"status":"recovered"}]}"#),
    ];
    for raw_resp in failure_responses {
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_srv = Arc::clone(&attempts);
        let srv_fail = TestServer::spawn(move |_, _| {
            attempts_srv.fetch_add(1, Ordering::SeqCst);
            raw_resp.clone()
        });
        let c = make_client(&srv_fail.base);
        assert!(c.recover_recycle_entries_once(&[(100, 200)]).is_err());
        assert_eq!(attempts.load(Ordering::SeqCst), 1, "recover_recycle_entries_once must never replay");
    }
}

#[test]
fn batch_mutation_accepts_null_or_empty_status_and_rejects_malformed_types() {
    let payload_ref = Arc::new(std::sync::Mutex::new(
        r#"{"result":"ok","fileinfo":[{"id":200,"result":null,"status":"","state":"deleted"}]}"#.to_owned(),
    ));
    let payload_srv = Arc::clone(&payload_ref);
    let srv = TestServer::spawn(move |_, _| http_json(&payload_srv.lock().unwrap()));
    let client = make_client(&srv.base);

    client.delete_node(100, 200).unwrap();

    for bad in [
        r#"{"result":"ok","failed":{}}"#,
        r#"{"result":"ok","failed_count":-1}"#,
        r#"{"result":"ok","failed_count":"bad"}"#,
        r#"{"result":"ok","fileinfo":123}"#,
        r#"{"result":"ok","fileinfo":[null]}"#,
        r#"{"result":"ok","fileinfo":[{"id":200,"status":{}}]}"#,
        r#"{"result":"ok","fileinfo":[{"id":200,"success":"no"}]}"#,
        r#"{"result":"ok","fileinfo":[{"id":200,"code":"bad"}]}"#,
    ] {
        *payload_ref.lock().unwrap() = bad.to_owned();
        assert!(client.delete_node(100, 200).is_err(), "malformed batch ack should fail: {bad}");
    }
}
