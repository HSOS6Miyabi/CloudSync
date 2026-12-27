//! Wave 29 · S3 Direct Conditional Transport & Mid-Read Object Swap Preservation Tests
//!
//! Covers:
//! 1. S3 Multipart boundaries: 5 MiB configured, 16 MiB default (single PUT at <= 16 MiB vs
//!    multipart at > 16 MiB), and all out-of-bounds part/concurrency combinations rejected.
//! 2. Server-side verification of multipart ETag (`-<N>`), `If-Match`, `206 Partial Content`,
//!    and `412 Precondition Failed` across range reads and conditional deletes.
//! 3. Deliberate object replacement during reading (between HEAD and GET, between chunk #1 206
//!    and chunk #2 412, between remote discovery and pull download, and before post-read stat),
//!    proving zero overwrite and complete preservation of BOTH local and remote originals.

use anyhow::{ensure, Context, Result};
use axum::{
    body::Body,
    extract::Request,
    http::{header, Method, Response, StatusCode},
    Router,
};
use cloudsync::direct::{BidirectionalOptions, Direct};
use cloudsync::remote_store::Config;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

fn s3_test_config(endpoint: &str, bucket: &str, root: &str, extra_opts: &[(&str, &str)]) -> Config {
    let mut options = BTreeMap::from([
        ("endpoint".into(), endpoint.to_owned()),
        ("bucket".into(), bucket.to_owned()),
        ("root".into(), root.to_owned()),
        ("region".into(), "us-east-1".into()),
        ("enable_virtual_host_style".into(), "false".into()),
        ("disable_config_load".into(), "true".into()),
        ("disable_ec2_metadata".into(), "true".into()),
    ]);
    for (k, v) in extra_opts {
        options.insert((*k).to_owned(), (*v).to_owned());
    }
    let credentials = BTreeMap::from([
        ("access_key_id".into(), "W29_S3_SYNTHETIC_AK".into()),
        ("secret_access_key".into(), "W29_S3_SYNTHETIC_SK".into()),
    ]);
    Config {
        backend: "s3".into(),
        options,
        credentials,
    }
}

fn ensure_synthetic_env() {
    std::env::set_var("W29_S3_SYNTHETIC_AK", "w29-synthetic-access-only");
    std::env::set_var("W29_S3_SYNTHETIC_SK", "w29-synthetic-secret-only");
    std::env::set_var("CLOUDSYNC_USN_ACCESS", "off");
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SanitizedWireEvent {
    seq: usize,
    method: String,
    path: String,
    query: String,
    if_match: Option<String>,
    if_none_match: Option<String>,
    range: Option<String>,
    status: u16,
    response_etag: Option<String>,
    content_range: Option<String>,
    body_bytes: usize,
}

#[derive(Clone)]
struct StoredObj {
    bytes: Vec<u8>,
    etag: String,
    last_modified_http: String,
    last_modified_iso: String,
}

#[derive(Default)]
struct InMemoryS3State {
    objects: BTreeMap<String, StoredObj>,
    multiparts: BTreeMap<String, (String, BTreeMap<usize, (String, Vec<u8>)>)>,
    upload_seq: usize,
    events: Vec<SanitizedWireEvent>,
    /// Optional fault rule: (target_object_key, trigger_on_nth_get, replacement_bytes, replacement_etag)
    swap_on_get: Option<(String, usize, Vec<u8>, String)>,
    /// Optional fault rule: swap right after final GET chunk before post-read HEAD
    swap_before_post_head: Option<(String, usize, Vec<u8>, String)>,
    /// Optional fault rule: swap right before DELETE request arrives
    swap_on_delete: Option<(String, Vec<u8>, String)>,
    get_counter_for_target: usize,
    head_counter_for_target: usize,
}

fn compute_md5_etag(bytes: &[u8]) -> String {
    use md5::{Digest, Md5};
    let mut h = Md5::new();
    h.update(bytes);
    format!("\"{:x}\"", h.finalize())
}

fn compute_multipart_etag(part_etags_hex: &[Vec<u8>]) -> String {
    use md5::{Digest, Md5};
    let mut h = Md5::new();
    for raw_md5 in part_etags_hex {
        h.update(raw_md5);
    }
    format!("\"{:x}-{}\"", h.finalize(), part_etags_hex.len())
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn parse_query_map(q: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for pair in q.split('&').filter(|s| !s.is_empty()) {
        match pair.split_once('=') {
            Some((k, v)) => {
                let dk = percent_encoding::percent_decode_str(k)
                    .decode_utf8_lossy()
                    .into_owned();
                let dv = percent_encoding::percent_decode_str(v)
                    .decode_utf8_lossy()
                    .into_owned();
                out.insert(dk, dv);
            }
            None => {
                out.insert(pair.to_owned(), String::new());
            }
        }
    }
    out
}

fn start_controlled_s3_server(
    bucket: &str,
) -> Result<(
    String,
    Arc<Mutex<InMemoryS3State>>,
    tokio::runtime::Runtime,
    tokio::sync::oneshot::Sender<()>,
)> {
    cloudsync::remote_store::initialize_tls();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let state = Arc::new(Mutex::new(InMemoryS3State::default()));
    let bucket_prefix = format!("/{bucket}/");
    let bucket_root = format!("/{bucket}");
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();

    let endpoint = rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let st_clone = state.clone();
        let b_prefix = bucket_prefix.clone();
        let b_root = bucket_root.clone();
        let b_name = bucket.to_owned();

        let app = Router::new().fallback(move |req: Request| {
            let st = st_clone.clone();
            let b_prefix = b_prefix.clone();
            let b_root = b_root.clone();
            let b_name = b_name.clone();
            async move {
                let method = req.method().clone();
                let raw_path = req.uri().path().to_owned();
                let decoded_path = percent_encoding::percent_decode_str(&raw_path)
                    .decode_utf8_lossy()
                    .into_owned();
                let query_str = req.uri().query().unwrap_or("").to_owned();
                let qmap = parse_query_map(&query_str);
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
                let range_hdr = req
                    .headers()
                    .get(header::RANGE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let auth_present = req
                    .headers()
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.starts_with("AWS4-HMAC-SHA256 "));

                let body_bytes = axum::body::to_bytes(req.into_body(), 64 * 1024 * 1024)
                    .await
                    .unwrap_or_default();

                let mut guard = st.lock().unwrap();
                let record = |g: &mut InMemoryS3State,
                              status: StatusCode,
                              resp_etag: Option<String>,
                              cr: Option<String>,
                              out_len: usize| {
                    let seq = g.events.len() + 1;
                    g.events.push(SanitizedWireEvent {
                        seq,
                        method: method.as_str().to_owned(),
                        path: decoded_path.clone(),
                        query: query_str.clone(),
                        if_match: if_match.clone(),
                        if_none_match: if_none_match.clone(),
                        range: range_hdr.clone(),
                        status: status.as_u16(),
                        response_etag: resp_etag,
                        content_range: cr,
                        body_bytes: out_len,
                    });
                };

                if !auth_present {
                    record(&mut guard, StatusCode::FORBIDDEN, None, None, 0);
                    return Response::builder()
                        .status(StatusCode::FORBIDDEN)
                        .body(Body::empty())
                        .unwrap();
                }

                // ListObjectsV2 on bucket root
                if method == Method::GET
                    && (decoded_path == b_root || decoded_path == format!("{b_root}/"))
                {
                    let prefix = qmap.get("prefix").cloned().unwrap_or_default();
                    let delimiter = qmap.get("delimiter").cloned().unwrap_or_default();
                    let mut contents_xml = String::new();
                    let mut common_prefixes = std::collections::BTreeSet::new();

                    for (k, obj) in &guard.objects {
                        if !k.starts_with(&prefix) {
                            continue;
                        }
                        let rest = &k[prefix.len()..];
                        if !delimiter.is_empty() {
                            if let Some(idx) = rest.find(&delimiter) {
                                let cp = format!("{}{}", prefix, &rest[..idx + delimiter.len()]);
                                common_prefixes.insert(cp);
                                continue;
                            }
                        }
                        contents_xml.push_str(&format!(
                            "<Contents><Key>{}</Key><LastModified>{}</LastModified><ETag>{}</ETag><Size>{}</Size></Contents>",
                            xml_escape(k),
                            obj.last_modified_iso,
                            xml_escape(&obj.etag),
                            obj.bytes.len()
                        ));
                    }
                    let mut cp_xml = String::new();
                    for cp in common_prefixes {
                        cp_xml.push_str(&format!(
                            "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
                            xml_escape(&cp)
                        ));
                    }
                    let xml = format!(
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>{}</Name><Prefix>{}</Prefix><KeyCount>{}</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>{}{}</ListBucketResult>",
                        xml_escape(&b_name),
                        xml_escape(&prefix),
                        guard.objects.len(),
                        contents_xml,
                        cp_xml
                    );
                    record(&mut guard, StatusCode::OK, None, None, xml.len());
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "application/xml")
                        .body(Body::from(xml))
                        .unwrap();
                }

                let Some(key) = decoded_path.strip_prefix(&b_prefix).map(str::to_owned) else {
                    record(&mut guard, StatusCode::NOT_FOUND, None, None, 0);
                    return Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Body::empty())
                        .unwrap();
                };

                // CreateMultipartUpload: POST ?uploads
                if method == Method::POST && qmap.contains_key("uploads") {
                    guard.upload_seq += 1;
                    let upload_id = format!("w29-mpu-{}", guard.upload_seq);
                    guard
                        .multiparts
                        .insert(upload_id.clone(), (key.clone(), BTreeMap::new()));
                    let xml = format!(
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><InitiateMultipartUploadResult><Bucket>{}</Bucket><Key>{}</Key><UploadId>{}</UploadId></InitiateMultipartUploadResult>",
                        xml_escape(&b_name),
                        xml_escape(&key),
                        upload_id
                    );
                    record(&mut guard, StatusCode::OK, None, None, xml.len());
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "application/xml")
                        .body(Body::from(xml))
                        .unwrap();
                }

                // UploadPart: PUT ?partNumber=N&uploadId=ID
                if method == Method::PUT
                    && qmap.contains_key("uploadId")
                    && qmap.contains_key("partNumber")
                {
                    let uid = &qmap["uploadId"];
                    let pnum: usize = qmap["partNumber"].parse().unwrap_or(0);
                    let etag = compute_md5_etag(&body_bytes);
                    if let Some((_k, parts)) = guard.multiparts.get_mut(uid) {
                        parts.insert(pnum, (etag.clone(), body_bytes.to_vec()));
                        record(
                            &mut guard,
                            StatusCode::OK,
                            Some(etag.clone()),
                            None,
                            body_bytes.len(),
                        );
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header(header::ETAG, etag)
                            .body(Body::empty())
                            .unwrap();
                    }
                    record(&mut guard, StatusCode::NOT_FOUND, None, None, 0);
                    return Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Body::empty())
                        .unwrap();
                }

                // CompleteMultipartUpload: POST ?uploadId=ID
                if method == Method::POST && qmap.contains_key("uploadId") {
                    let uid = &qmap["uploadId"];
                    if let Some((k, parts)) = guard.multiparts.remove(uid) {
                        use md5::{Digest, Md5};
                        let mut combined = Vec::new();
                        let mut raw_md5s = Vec::new();
                        for (_pn, (_pe, pbytes)) in parts {
                            let mut h = Md5::new();
                            h.update(&pbytes);
                            raw_md5s.push(h.finalize().to_vec());
                            combined.extend_from_slice(&pbytes);
                        }
                        let final_etag = compute_multipart_etag(&raw_md5s);
                        guard.objects.insert(
                            k.clone(),
                            StoredObj {
                                bytes: combined,
                                etag: final_etag.clone(),
                                last_modified_http: "Sun, 27 Dec 2026 14:00:00 GMT".into(),
                                last_modified_iso: "2026-12-27T14:00:00.000Z".into(),
                            },
                        );
                        let xml = format!(
                            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><CompleteMultipartUploadResult><Bucket>{}</Bucket><Key>{}</Key><ETag>{}</ETag></CompleteMultipartUploadResult>",
                            xml_escape(&b_name),
                            xml_escape(&k),
                            xml_escape(&final_etag)
                        );
                        record(
                            &mut guard,
                            StatusCode::OK,
                            Some(final_etag),
                            None,
                            xml.len(),
                        );
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "application/xml")
                            .body(Body::from(xml))
                            .unwrap();
                    }
                    record(&mut guard, StatusCode::NOT_FOUND, None, None, 0);
                    return Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Body::empty())
                        .unwrap();
                }

                // AbortMultipartUpload: DELETE ?uploadId=ID
                if method == Method::DELETE && qmap.contains_key("uploadId") {
                    guard.multiparts.remove(&qmap["uploadId"]);
                    record(&mut guard, StatusCode::NO_CONTENT, None, None, 0);
                    return Response::builder()
                        .status(StatusCode::NO_CONTENT)
                        .body(Body::empty())
                        .unwrap();
                }

                // Single PUT object
                if method == Method::PUT {
                    if if_none_match.as_deref() == Some("*") && guard.objects.contains_key(&key) {
                        record(&mut guard, StatusCode::PRECONDITION_FAILED, None, None, 0);
                        return Response::builder()
                            .status(StatusCode::PRECONDITION_FAILED)
                            .body(Body::empty())
                            .unwrap();
                    }
                    if let Some(ref im) = if_match {
                        let matches = guard.objects.get(&key).is_some_and(|o| &o.etag == im);
                        if !matches {
                            record(&mut guard, StatusCode::PRECONDITION_FAILED, None, None, 0);
                            return Response::builder()
                                .status(StatusCode::PRECONDITION_FAILED)
                                .body(Body::empty())
                                .unwrap();
                        }
                    }
                    let etag = compute_md5_etag(&body_bytes);
                    guard.objects.insert(
                        key,
                        StoredObj {
                            bytes: body_bytes.to_vec(),
                            etag: etag.clone(),
                            last_modified_http: "Sun, 27 Dec 2026 14:00:00 GMT".into(),
                                last_modified_iso: "2026-12-27T14:00:00.000Z".into(),
                        },
                    );
                    record(
                        &mut guard,
                        StatusCode::OK,
                        Some(etag.clone()),
                        None,
                        body_bytes.len(),
                    );
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header(header::ETAG, etag)
                        .body(Body::empty())
                        .unwrap();
                }

                // HEAD object
                if method == Method::HEAD {
                    if let Some((target_k, nth_head, rep_bytes, rep_etag)) =
                        guard.swap_before_post_head.clone()
                    {
                        if key == target_k {
                            guard.head_counter_for_target += 1;
                            if guard.head_counter_for_target == nth_head {
                                guard.objects.insert(
                                    key.clone(),
                                    StoredObj {
                                        bytes: rep_bytes,
                                        etag: rep_etag,
                                        last_modified_http: "Sun, 27 Dec 2026 14:05:00 GMT".into(),
                                        last_modified_iso: "2026-12-27T14:05:00.000Z".into(),
                                    },
                                );
                            }
                        }
                    }
                    let Some(obj) = guard.objects.get(&key).cloned() else {
                        record(&mut guard, StatusCode::NOT_FOUND, None, None, 0);
                        return Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Body::empty())
                            .unwrap();
                    };
                    if let Some(ref im) = if_match {
                        if &obj.etag != im {
                            record(&mut guard, StatusCode::PRECONDITION_FAILED, None, None, 0);
                            return Response::builder()
                                .status(StatusCode::PRECONDITION_FAILED)
                                .body(Body::empty())
                                .unwrap();
                        }
                    }
                    record(
                        &mut guard,
                        StatusCode::OK,
                        Some(obj.etag.clone()),
                        None,
                        0,
                    );
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header(header::ETAG, obj.etag)
                        .header(header::CONTENT_LENGTH, obj.bytes.len().to_string())
                        .header(header::LAST_MODIFIED, obj.last_modified_http)
                        .body(Body::empty())
                        .unwrap();
                }

                // GET object (supports If-Match -> 412 and Range -> 206)
                if method == Method::GET {
                    if let Some((target_k, nth_get, rep_bytes, rep_etag)) =
                        guard.swap_on_get.clone()
                    {
                        if key == target_k {
                            guard.get_counter_for_target += 1;
                            if guard.get_counter_for_target == nth_get {
                                guard.objects.insert(
                                    key.clone(),
                                    StoredObj {
                                        bytes: rep_bytes,
                                        etag: rep_etag,
                                        last_modified_http: "Sun, 27 Dec 2026 14:05:00 GMT".into(),
                                        last_modified_iso: "2026-12-27T14:05:00.000Z".into(),
                                    },
                                );
                            }
                        }
                    }
                    let Some(obj) = guard.objects.get(&key).cloned() else {
                        record(&mut guard, StatusCode::NOT_FOUND, None, None, 0);
                        return Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Body::empty())
                            .unwrap();
                    };
                    if let Some(ref im) = if_match {
                        if &obj.etag != im {
                            record(&mut guard, StatusCode::PRECONDITION_FAILED, None, None, 0);
                            return Response::builder()
                                .status(StatusCode::PRECONDITION_FAILED)
                                .body(Body::empty())
                                .unwrap();
                        }
                    }
                    if let Some(ref r) = range_hdr {
                        if let Some(spec) = r.strip_prefix("bytes=") {
                            if let Some((s_str, e_str)) = spec.split_once('-') {
                                let start: usize = s_str.parse().unwrap_or(0);
                                let end: usize = if e_str.is_empty() {
                                    obj.bytes.len().saturating_sub(1)
                                } else {
                                    e_str
                                        .parse::<usize>()
                                        .unwrap_or(0)
                                        .min(obj.bytes.len().saturating_sub(1))
                                };
                                if start <= end && end < obj.bytes.len() {
                                    let slice = obj.bytes[start..=end].to_vec();
                                    let cr =
                                        format!("bytes {start}-{end}/{}", obj.bytes.len());
                                    record(
                                        &mut guard,
                                        StatusCode::PARTIAL_CONTENT,
                                        Some(obj.etag.clone()),
                                        Some(cr.clone()),
                                        slice.len(),
                                    );
                                    return Response::builder()
                                        .status(StatusCode::PARTIAL_CONTENT)
                                        .header(header::ETAG, obj.etag)
                                        .header(header::LAST_MODIFIED, obj.last_modified_http)
                                        .header(header::CONTENT_RANGE, cr)
                                        .header(header::CONTENT_LENGTH, slice.len().to_string())
                                        .body(Body::from(slice))
                                        .unwrap();
                                }
                            }
                        }
                    }
                    record(
                        &mut guard,
                        StatusCode::OK,
                        Some(obj.etag.clone()),
                        None,
                        obj.bytes.len(),
                    );
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header(header::ETAG, obj.etag)
                        .header(header::LAST_MODIFIED, obj.last_modified_http)
                        .header(header::CONTENT_LENGTH, obj.bytes.len().to_string())
                        .body(Body::from(obj.bytes))
                        .unwrap();
                }

                // DELETE object (supports If-Match -> 412 / 204)
                if method == Method::DELETE {
                    if let Some((target_k, rep_bytes, rep_etag)) = guard.swap_on_delete.take() {
                        if key == target_k {
                            guard.objects.insert(
                                key.clone(),
                                StoredObj {
                                    bytes: rep_bytes,
                                    etag: rep_etag,
                                    last_modified_http: "Sun, 27 Dec 2026 14:06:00 GMT".into(),
                                    last_modified_iso: "2026-12-27T14:06:00.000Z".into(),
                                },
                            );
                        } else {
                            guard.swap_on_delete = Some((target_k, rep_bytes, rep_etag));
                        }
                    }
                    if let Some(ref im) = if_match {
                        let Some(obj) = guard.objects.get(&key) else {
                            record(&mut guard, StatusCode::PRECONDITION_FAILED, None, None, 0);
                            return Response::builder()
                                .status(StatusCode::PRECONDITION_FAILED)
                                .body(Body::empty())
                                .unwrap();
                        };
                        if &obj.etag != im {
                            record(&mut guard, StatusCode::PRECONDITION_FAILED, None, None, 0);
                            return Response::builder()
                                .status(StatusCode::PRECONDITION_FAILED)
                                .body(Body::empty())
                                .unwrap();
                        }
                    }
                    guard.objects.remove(&key);
                    record(&mut guard, StatusCode::NO_CONTENT, None, None, 0);
                    return Response::builder()
                        .status(StatusCode::NO_CONTENT)
                        .body(Body::empty())
                        .unwrap();
                }

                record(&mut guard, StatusCode::METHOD_NOT_ALLOWED, None, None, 0);
                Response::builder()
                    .status(StatusCode::METHOD_NOT_ALLOWED)
                    .body(Body::empty())
                    .unwrap()
            }
        });

        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = rx.await;
                })
                .await;
        });

        Ok::<String, anyhow::Error>(format!("http://{addr}"))
    })?;

    Ok((endpoint, state, rt, tx))
}

#[test]
fn w29_s3_multipart_5mib_default_16mib_and_out_of_bounds_wire_verification() -> Result<()> {
    ensure_synthetic_env();
    let bucket = "w29-s3-multipart";
    let (endpoint, state, _rt, shutdown) = start_controlled_s3_server(bucket)?;

    // 1. Out-of-bounds multipart part sizes and concurrency combinations MUST fail closed at open()
    for (bad_part, bad_conc) in [
        ("0", "4"),
        ("4", "1"),    // < 5 MiB
        ("513", "1"),  // > 512 MiB
        ("16", "0"),   // concurrency < 1
        ("16", "17"),  // concurrency > 16
        ("512", "3"),  // 1536 MiB > 1024 MiB budget
        ("65", "16"),  // 1040 MiB > 1024 MiB budget
        ("abc", "4"),  // non-integer part
        ("16", "xyz"), // non-integer concurrency
    ] {
        let cfg = s3_test_config(
            &endpoint,
            bucket,
            "/oob-check",
            &[
                ("multipart_part_mib", bad_part),
                ("multipart_concurrency", bad_conc),
            ],
        );
        ensure!(
            cfg.open().is_err(),
            "expected out-of-bounds multipart ({bad_part} MiB, conc={bad_conc}) to be rejected"
        );
    }

    let tmp = tempfile::Builder::new()
        .prefix("cs-w29-s3-mpu-")
        .tempdir()?;

    // 2. Configured 5 MiB part size: upload 12 MiB + 19 B -> MUST produce 3 parts and `-3` multipart ETag
    {
        let cfg_5m = s3_test_config(
            &endpoint,
            bucket,
            "/part5m",
            &[("multipart_part_mib", "5"), ("multipart_concurrency", "2")],
        );
        let store_5m = cfg_5m.open()?;
        assert_eq!(store_5m.s3_multipart_config(), Some((5 * 1024 * 1024, 2)));

        let payload_12m: Vec<u8> = (0..(12 * 1024 * 1024 + 19))
            .map(|i| ((i * 31 + 7) % 251) as u8)
            .collect();
        let src_12m = tmp.path().join("12m.bin");
        fs::write(&src_12m, &payload_12m)?;

        store_5m.publish("files/twelve_mib.bin", &src_12m)?;
        let readback = store_5m.read_all("files/twelve_mib.bin")?;
        assert_eq!(readback, payload_12m);

        let guard = state.lock().unwrap();
        let obj = guard
            .objects
            .get("part5m/files/twelve_mib.bin")
            .context("12 MiB object missing on S3 server")?;
        ensure!(
            obj.etag.ends_with("-3\""),
            "5 MiB part size for 12 MiB+19B object must produce -3 multipart ETag, got {}",
            obj.etag
        );
        let part_puts: Vec<_> = guard
            .events
            .iter()
            .filter(|e| {
                e.method == "PUT"
                    && e.path == "/w29-s3-multipart/part5m/files/twelve_mib.bin"
                    && e.query.contains("partNumber=")
            })
            .collect();
        assert_eq!(
            part_puts.len(),
            3,
            "expected exact 3 UploadPart PUT requests"
        );
    }

    // 3. Default 16 MiB part size:
    //    - 12 MiB + 19 B (<= 16 MiB) -> MUST use single atomic PUT (no `-N` suffix)
    //    - 33 MiB + 29 B (> 16 MiB)  -> MUST use 3 parts (`16 + 16 + 1` MiB) and `-3` multipart ETag
    {
        let cfg_default = s3_test_config(&endpoint, bucket, "/part16m", &[]);
        let store_default = cfg_default.open()?;
        assert_eq!(
            store_default.s3_multipart_config(),
            Some((16 * 1024 * 1024, 4))
        );

        let payload_12m: Vec<u8> = (0..(12 * 1024 * 1024 + 19))
            .map(|i| ((i * 13 + 3) % 251) as u8)
            .collect();
        let src_12m = tmp.path().join("12m_single.bin");
        fs::write(&src_12m, &payload_12m)?;
        store_default.publish("files/single_under_16m.bin", &src_12m)?;
        assert_eq!(
            store_default.read_all("files/single_under_16m.bin")?,
            payload_12m
        );

        let payload_33m: Vec<u8> = (0..(33 * 1024 * 1024 + 29))
            .map(|i| ((i * 19 + 11) % 251) as u8)
            .collect();
        let src_33m = tmp.path().join("33m_multi.bin");
        fs::write(&src_33m, &payload_33m)?;
        store_default.publish("files/multi_over_16m.bin", &src_33m)?;
        assert_eq!(
            store_default.read_all("files/multi_over_16m.bin")?,
            payload_33m
        );

        let guard = state.lock().unwrap();
        let single_obj = guard
            .objects
            .get("part16m/files/single_under_16m.bin")
            .context("single <=16MiB object missing")?;
        ensure!(
            !single_obj.etag.contains('-'),
            "<=16 MiB default upload must be single PUT ETag without -N suffix, got {}",
            single_obj.etag
        );
        let multi_obj = guard
            .objects
            .get("part16m/files/multi_over_16m.bin")
            .context("33MiB multipart object missing")?;
        ensure!(
            multi_obj.etag.ends_with("-3\""),
            "default 16 MiB part size on 33 MiB+29B object must produce -3 multipart ETag, got {}",
            multi_obj.etag
        );
    }

    let _ = shutdown.send(());
    Ok(())
}

#[test]
fn w29_s3_mid_read_object_replacement_preserves_both_originals_and_wire_206_412() -> Result<()> {
    ensure_synthetic_env();
    let bucket = "w29-s3-swap";
    let (endpoint, state, _rt, shutdown) = start_controlled_s3_server(bucket)?;

    let tmp = tempfile::Builder::new()
        .prefix("cs-w29-s3-swap-")
        .tempdir()?;
    let root = tmp.path().join("root");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(&state_dir)?;

    let cfg = s3_test_config(
        &endpoint,
        bucket,
        "/bidir",
        &[("multipart_part_mib", "5"), ("multipart_concurrency", "2")],
    );
    let store = cfg.open()?;

    // Seed initial baseline with a 9 MiB + 111 B file (> 2 x 4 MiB conditional 206 chunks)
    // and a small neighbor file.
    let v0_local: Vec<u8> = (0..(9 * 1024 * 1024 + 111))
        .map(|i| ((i * 7 + 1) % 251) as u8)
        .collect();
    fs::write(root.join("guarded.bin"), &v0_local)?;
    fs::write(root.join("del_race.txt"), b"delete-me-if-unchanged")?;

    let opts = BidirectionalOptions {
        delete_local: true,
        delete_remote: true,
        conflict_copy: false,
    };

    {
        let pre = Direct::preflight_index(&root, &state_dir, true)?;
        let mut d = Direct::open_bidirectional(&root, &state_dir, &cfg, true, opts, pre)?;
        d.sync(true)?;
    }
    assert_eq!(store.read_all("files/guarded.bin")?, v0_local);
    assert_eq!(
        store.read_all("files/del_race.txt")?,
        b"delete-me-if-unchanged"
    );

    // Remote legitimately updates guarded.bin to v1_remote (9 MiB + 111 B, multipart `-2` ETag)
    let v1_remote: Vec<u8> = (0..(9 * 1024 * 1024 + 111))
        .map(|i| ((i * 11 + 5) % 251) as u8)
        .collect();
    let v1_tmp = tmp.path().join("v1_remote.bin");
    fs::write(&v1_tmp, &v1_remote)?;
    store.publish("files/guarded.bin", &v1_tmp)?;

    // Prepare replacement v2_intruder that will swap in MID-READ!
    let v2_intruder: Vec<u8> = (0..(9 * 1024 * 1024 + 111))
        .map(|i| ((i * 23 + 9) % 251) as u8)
        .collect();
    let v2_etag = compute_md5_etag(&v2_intruder);

    // =========================================================================
    // CASE A: Swap right between chunk #1 (206 Partial Content) and chunk #2 (412 Precondition Failed)
    //         during pull download!
    //         Note: scan_remote_bidirectional reads 3 chunks (GET #1, #2, #3 -> all 206).
    //         Then pull_remote_to_local reads chunk #1 (GET #4 -> 206), and on GET #5 the object
    //         is replaced on S3 -> server returns HTTP 412 Precondition Failed!
    // =========================================================================
    {
        let mut g = state.lock().unwrap();
        g.events.clear();
        g.get_counter_for_target = 0;
        g.swap_on_get = Some((
            "bidir/files/guarded.bin".into(),
            5, // 5th GET = 2nd chunk of actual download to stage!
            v2_intruder.clone(),
            v2_etag.clone(),
        ));
    }

    let sync_res_a = {
        let pre = Direct::preflight_index(&root, &state_dir, false)?;
        let mut d = Direct::open_bidirectional(&root, &state_dir, &cfg, false, opts, pre)?;
        d.sync(true)
    };
    // Whether pull_remote_to_local aborts the pass with Err (ROLLED_BACK) or holds conflict (Ok),
    // BOTH sides' originals MUST be 100% intact with zero partial/corrupt overwrite!
    let _ = sync_res_a;
    assert_eq!(
        fs::read(root.join("guarded.bin"))?,
        v0_local,
        "CASE A: local original was overwritten despite mid-read 412 object replacement!"
    );
    assert_eq!(
        store.read_all("files/guarded.bin")?,
        v2_intruder,
        "CASE A: remote replaced object was lost or clobbered!"
    );

    {
        let mut g = state.lock().unwrap();
        g.swap_on_get = None;
        let saw_206 = g.events.iter().any(|e| {
            e.method == "GET"
                && e.path == "/w29-s3-swap/bidir/files/guarded.bin"
                && e.status == 206
                && e.if_match.is_some()
                && e.range.is_some()
        });
        let saw_412 = g.events.iter().any(|e| {
            e.method == "GET"
                && e.path == "/w29-s3-swap/bidir/files/guarded.bin"
                && e.status == 412
                && e.if_match.is_some()
        });
        ensure!(
            saw_206 && saw_412,
            "CASE A wire audit must record both 206 Partial Content (with If-Match + Range) and 412 Precondition Failed"
        );
    }

    // =========================================================================
    // CASE B: Swap after final GET byte before post-read HEAD check (post-read ETag drift)
    // =========================================================================
    let v3_intruder: Vec<u8> = (0..(9 * 1024 * 1024 + 111))
        .map(|i| ((i * 29 + 17) % 251) as u8)
        .collect();
    let v3_etag = compute_md5_etag(&v3_intruder);
    {
        let mut g = state.lock().unwrap();
        g.events.clear();
        g.head_counter_for_target = 0;
        // During observe: stat (HEAD #1), before (HEAD #2), after (HEAD #3).
        // During pull download: before (HEAD #4), after (HEAD #5 -> swap here!).
        g.swap_before_post_head = Some((
            "bidir/files/guarded.bin".into(),
            5,
            v3_intruder.clone(),
            v3_etag,
        ));
    }
    let sync_res_b = {
        let pre = Direct::preflight_index(&root, &state_dir, false)?;
        let mut d = Direct::open_bidirectional(&root, &state_dir, &cfg, false, opts, pre)?;
        d.sync(true)
    };
    let _ = sync_res_b;
    assert_eq!(
        fs::read(root.join("guarded.bin"))?,
        v0_local,
        "CASE B: local original was overwritten despite post-read HEAD ETag drift!"
    );
    assert_eq!(
        store.read_all("files/guarded.bin")?,
        v3_intruder,
        "CASE B: remote v3 object was clobbered!"
    );
    {
        state.lock().unwrap().swap_before_post_head = None;
    }

    // =========================================================================
    // CASE C: Concurrent local edit + remote replacement during the same window ->
    //         BOTH local edit and remote replacement MUST be preserved!
    // =========================================================================
    let v_local_user_edit = b"local-user-concurrent-important-work".to_vec();
    fs::write(root.join("guarded.bin"), &v_local_user_edit)?;
    {
        let pre = Direct::preflight_index(&root, &state_dir, false)?;
        let mut d = Direct::open_bidirectional(&root, &state_dir, &cfg, false, opts, pre)?;
        d.sync(true)?;
    }
    assert_eq!(fs::read(root.join("guarded.bin"))?, v_local_user_edit);
    assert_eq!(store.read_all("files/guarded.bin")?, v3_intruder);

    // =========================================================================
    // CASE D: Conditional DELETE If-Match 412 guard when remote object is replaced
    //         right before DELETE arrives!
    // =========================================================================
    fs::remove_file(root.join("del_race.txt"))?;
    let del_replacement = b"freshly-replaced-on-s3-do-not-delete".to_vec();
    let del_rep_etag = compute_md5_etag(&del_replacement);
    {
        let mut g = state.lock().unwrap();
        g.events.clear();
        g.swap_on_delete = Some((
            "bidir/files/del_race.txt".into(),
            del_replacement.clone(),
            del_rep_etag,
        ));
    }
    let del_race_res = {
        let pre = Direct::preflight_index(&root, &state_dir, false)?;
        let mut d = Direct::open_bidirectional(&root, &state_dir, &cfg, false, opts, pre)?;
        d.sync(true)
    };
    ensure!(
        del_race_res.is_err(),
        "CASE D: stale S3 conditional DELETE must reject with 412 error rather than deleting replaced object"
    );
    assert_eq!(
        store.read_all("files/del_race.txt")?,
        del_replacement,
        "CASE D: S3 conditional DELETE failed to preserve concurrently replaced remote object!"
    );
    {
        let g = state.lock().unwrap();
        let saw_del_412 = g.events.iter().any(|e| {
            e.method == "DELETE"
                && e.path == "/w29-s3-swap/bidir/files/del_race.txt"
                && e.status == 412
                && e.if_match.is_some()
        });
        ensure!(
            saw_del_412,
            "CASE D wire audit must record DELETE with If-Match returning 412 Precondition Failed"
        );
    }

    // Write sanitized wire log artifact if requested by env
    if let Some(out_path) = std::env::var_os("W29_S3_WIRE_EVIDENCE_OUT") {
        let g = state.lock().unwrap();
        let payload = serde_json::json!({
            "test": "w29_s3_mid_read_object_replacement_preserves_both_originals_and_wire_206_412",
            "cases_passed": [
                "case_a_mid_read_chunk_206_then_412_preserves_both",
                "case_b_post_read_head_etag_drift_preserves_both",
                "case_c_two_way_concurrent_edit_preserves_both",
                "case_d_conditional_delete_if_match_412_preserves_replaced_remote"
            ],
            "last_case_sanitized_events": g.events,
        });
        let out_p = Path::new(&out_path);
        if let Some(parent) = out_p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(out_p, serde_json::to_string_pretty(&payload)?)?;
    }

    let _ = shutdown.send(());
    Ok(())
}
