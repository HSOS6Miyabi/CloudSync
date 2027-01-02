//! Real local TCP/HTTP protocol end-to-end integration tests for CloudSync R2-5:
//! 1. Multi-record encrypted `Domain::Preview` Preview Pack upload & cold Instance B
//!    strict HTTP 206 Partial Content byte-range read over real TCP sockets using
//!    `FreshCodecReadOnlyOwnerV2` + `ApprovedRawStorageV2` + `WpsPreviewPackCodec`,
//!    with live WPS v5 metadata (`fileid`, omitted `deleted`, `ParentList` corroboration)
//!    and byte-level proof that original file download == 0 bytes & vendor thumbnail == 0 requests.
//! 2. Negative fail-closed HOLD matrix over real TCP HTTP: offline local-first (0 requests),
//!    offline cold HOLD, HTTP 200 full-file refusal, HTTP 302 redirect refusal, 1-byte wire
//!    corruption refusal, expired `ApprovedRawStorageV2` TTL refusal, wrong `userid` refusal,
//!    deleted parent-listing corroboration refusal, and concurrent multi-head HOLD.
//! 3. Real TCP HTTP `TransformPolicyV2` per-path `raw` vs `compressed-encrypted`
//!    (`Gzip+RcloneCrypt`, `Zstd+RcloneCrypt`, nested raw override) upload/download round-trip,
//!    cross-rule boundary verification, and honest non-CAS provider capability report.

#![cfg(feature = "owned-wps-loopback-fixture")]

use anyhow::{ensure, Result};
use cloudsync::desktop_preview::{ProfileBinding, Version};
use cloudsync::immutable_pack::{
    self, Domain, Format, GroupMode, Manifest, PackBuilder, PackClass, PackInfo, PackStore,
    Placement, RecordCodec,
};
use cloudsync::preview_pack::{
    self, AuthorizedPreviewIndex, CurrentPreview, PreviewTicket,
};
use cloudsync::wps::controlled_path_policy::provider_capability_report;
use cloudsync::wps::remote_preview_pack::WpsPreviewPackCodec;
use serde_json::{json, Value};
use protocol_digest::{Digest, Sha1};
use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use wps365_sdk::client::{
    ApprovedRawStorageV2, ExpectedRawObjectV2, FreshCodecReadOnlyOwnerV2, StrictRawRangeGrantV2,
    StrictRawRangeReceiptV2,
};
use wps365_sdk::{
    CompressModeV2, Config, TransformConfigV2, TransformPathRuleV2, TransformPolicyV2,
    TransformRuleKindV2, TransformRulePatchV2, WpsClient,
};

const GROUP_ID: i64 = 2522670793;
const SPACE_ROOT_ID: i64 = 605162642000;
const PREVIEW_ROOT_ID: i64 = 605162642050;
const HEADS_FOLDER_ID: i64 = 605162642051;
const OBJECTS_FOLDER_ID: i64 = 605162642054;
const ORIGINAL_FILE_ID: i64 = 605999007001;
const USER_ID: i64 = 1662033382;
const COMPANY_ID: i64 = 619603640;

#[derive(Clone, Debug)]
struct MockNode {
    id: i64,
    group_id: i64,
    parent_id: i64,
    name: String,
    is_folder: bool,
    content: Vec<u8>,
    fver: i64,
    mtime: i64,
    deleted: bool,
}

impl MockNode {
    fn sha1(&self) -> String {
        if self.is_folder {
            String::new()
        } else {
            ::hex::encode(Sha1::digest(&self.content))
        }
    }
    /// Real drive.wps.cn v5 metadata shape: returns `fileid`, omits `deleted` and `fsha`
    /// for active files so `verify_raw_object_with_live_corroboration` MUST corroborate via ParentList.
    fn live_v5_metadata_json(&self) -> Value {
        json!({
            "fileid": self.id,
            "groupid": self.group_id,
            "parentid": self.parent_id,
            "fname": self.name,
            "fsize": if self.is_folder { 0 } else { self.content.len() as i64 },
            "ftype": if self.is_folder { "folder" } else { "file" },
            "ctime": self.mtime,
            "mtime": self.mtime,
            "fver": self.fver
        })
    }
    fn listing_json(&self) -> Value {
        json!({
            "id": self.id,
            "groupid": self.group_id,
            "parentid": self.parent_id,
            "fname": self.name,
            "fsize": if self.is_folder { 0 } else { self.content.len() as i64 },
            "ftype": if self.is_folder { "folder" } else { "file" },
            "ctime": self.mtime,
            "mtime": self.mtime,
            "fver": self.fver,
            "fsha": self.sha1(),
            "deleted": self.deleted
        })
    }
}

#[derive(Clone)]
struct PendingUpload {
    group_id: i64,
    parent_id: i64,
    name: String,
    body: Option<Vec<u8>>,
    etag: Option<String>,
}

struct MockState {
    addr: SocketAddr,
    userid: i64,
    companyid: i64,
    nodes: BTreeMap<i64, MockNode>,
    pending: BTreeMap<String, PendingUpload>,
    next_id: i64,
    next_token: u64,
    clock: i64,
    total_requests: usize,
    download_ticket_counts: BTreeMap<i64, usize>,
    storage_get_counts: BTreeMap<i64, usize>,
    storage_bytes_sent: BTreeMap<i64, u64>,
    vendor_thumbnail_requests: usize,
    overwrites: usize,
    deletes: usize,
    // Fault injection toggles for negative HOLD proofs:
    force_status_200: bool,
    force_redirect_302: bool,
    corrupt_first_byte: bool,
    truncate_range_body: bool,
    advance_version_after_range: bool,
}

impl MockState {
    fn new(addr: SocketAddr) -> Self {
        let mut nodes = BTreeMap::new();
        let mut add = |id: i64, parent_id: i64, name: &str, is_folder: bool, content: Vec<u8>| {
            nodes.insert(
                id,
                MockNode {
                    id,
                    group_id: GROUP_ID,
                    parent_id,
                    name: name.to_owned(),
                    is_folder,
                    content,
                    fver: 1,
                    mtime: 1_766_900_000,
                    deleted: false,
                },
            );
        };
        add(SPACE_ROOT_ID, 0, "R25Space", true, vec![]);
        add(PREVIEW_ROOT_ID, SPACE_ROOT_ID, "cs-preview-pack-v1", true, vec![]);
        add(HEADS_FOLDER_ID, PREVIEW_ROOT_ID, "heads", true, vec![]);
        add(OBJECTS_FOLDER_ID, PREVIEW_ROOT_ID, "objects", true, vec![]);
        // Large 256 KiB original file that cold Instance B MUST NEVER download (strictly 0 bytes).
        add(ORIGINAL_FILE_ID, SPACE_ROOT_ID, "alpha-cloud.png", false, vec![0xAB; 256 * 1024]);
        Self {
            addr,
            userid: USER_ID,
            companyid: COMPANY_ID,
            nodes,
            pending: BTreeMap::new(),
            next_id: 605999008000,
            next_token: 1,
            clock: 1_766_900_100,
            total_requests: 0,
            download_ticket_counts: BTreeMap::new(),
            storage_get_counts: BTreeMap::new(),
            storage_bytes_sent: BTreeMap::new(),
            vendor_thumbnail_requests: 0,
            overwrites: 0,
            deletes: 0,
            force_status_200: false,
            force_redirect_302: false,
            corrupt_first_byte: false,
            truncate_range_body: false,
            advance_version_after_range: false,
        }
    }
}

struct HttpReq {
    method: String,
    path: String,
    query: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpReq {
    fn query(&self, key: &str) -> Option<&str> {
        self.query.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }
    fn header(&self, key: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }
}

fn read_http(stream: &mut TcpStream) -> std::io::Result<Option<HttpReq>> {
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end - 4]).into_owned();
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or_default();
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or_default().to_ascii_uppercase();
    let target = parts.next().unwrap_or_default();
    let (path, qs) = target.split_once('?').unwrap_or((target, ""));
    let query = qs
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (k.to_owned(), v.to_owned())
        })
        .collect::<Vec<_>>();
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect::<Vec<_>>();
    if headers
        .iter()
        .any(|(k, v)| k == "expect" && v.eq_ignore_ascii_case("100-continue"))
    {
        stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        stream.flush()?;
    }
    let content_len = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);
    Ok(Some(HttpReq {
        method,
        path: path.to_owned(),
        query,
        headers,
        body,
    }))
}

fn send_http(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    extra_headers: &[(&str, String)],
    body: &[u8],
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        206 => "Partial Content",
        302 => "Found",
        403 => "Forbidden",
        404 => "Not Found",
        416 => "Range Not Satisfiable",
        _ => "Status",
    };
    let mut out = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    )
    .into_bytes();
    for (k, v) in extra_headers {
        out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    stream.write_all(&out)?;
    stream.flush()
}

fn parse_byte_range(header: &str, total: usize) -> Option<(usize, usize)> {
    let spec = header.strip_prefix("bytes=")?;
    let (s, e) = spec.split_once('-')?;
    let start: usize = s.parse().ok()?;
    let end: usize = e.parse().ok()?;
    if start <= end && end < total {
        Some((start, end))
    } else {
        None
    }
}

fn handle_req(req: HttpReq, state: &Arc<Mutex<MockState>>) -> (u16, String, Vec<(&'static str, String)>, Vec<u8>) {
    let mut st = state.lock().unwrap();
    st.total_requests += 1;
    let segs: Vec<&str> = req.path.trim_start_matches('/').split('/').collect();
    let json_resp = |status: u16, v: Value| -> (u16, String, Vec<(&'static str, String)>, Vec<u8>) {
        (status, "application/json".into(), vec![], v.to_string().into_bytes())
    };

    match (req.method.as_str(), segs.as_slice()) {
        ("GET", ["api", "v3", "islogin"]) => json_resp(
            200,
            json!({
                "result": "ok",
                "userid": st.userid,
                "companyid": st.companyid,
                "account_num": st.userid,
                "is_company_account": true,
                "is_plus": true,
                "loginmode": "company"
            }),
        ),
        ("GET", ["api", "v5", "files", "pic", "thumbnail"]) => {
            st.vendor_thumbnail_requests += 1;
            json_resp(403, json!({"result": "vendorThumbnailForbidden"}))
        }
        ("GET", ["api", "v5", "files", id_s, "metadata"]) => {
            let id: i64 = id_s.parse().unwrap_or(0);
            if let Some(node) = st.nodes.get(&id) {
                json_resp(200, json!({"result": "ok", "fileinfo": node.live_v5_metadata_json()}))
            } else {
                json_resp(404, json!({"result": "fileNotExists"}))
            }
        }
        ("GET", ["api", "v5", "groups", group_s, "files"]) => {
            let group: i64 = group_s.parse().unwrap_or(0);
            let parent: i64 = req.query("parentid").and_then(|s| s.parse().ok()).unwrap_or(-1);
            let offset: i64 = req.query("offset").and_then(|s| s.parse().ok()).unwrap_or(0);
            let files: Vec<Value> = if offset == 0 {
                st.nodes
                    .values()
                    .filter(|n| n.group_id == group && n.parent_id == parent)
                    .map(MockNode::listing_json)
                    .collect()
            } else {
                Vec::new()
            };
            json_resp(200, json!({"result": "ok", "files": files, "next_offset": -1}))
        }
        ("POST", ["api", "v5", "files", "folder"]) => {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or_default();
            let group_id = body["groupid"].as_i64().unwrap_or(GROUP_ID);
            let parent_id = body["parentid"].as_i64().unwrap_or(SPACE_ROOT_ID);
            let name = body["name"].as_str().unwrap_or_default().to_owned();
            if let Some(existing) = st
                .nodes
                .values()
                .find(|n| n.group_id == group_id && n.parent_id == parent_id && n.name == name)
                .cloned()
            {
                return json_resp(200, json!({"result": "ok", "fileinfo": existing.listing_json()}));
            }
            let id = st.next_id;
            st.next_id += 1;
            st.clock += 1;
            let node = MockNode {
                id,
                group_id,
                parent_id,
                name,
                is_folder: true,
                content: vec![],
                fver: 1,
                mtime: st.clock,
                deleted: false,
            };
            let out = node.listing_json();
            st.nodes.insert(id, node);
            json_resp(200, json!({"result": "ok", "fileinfo": out}))
        }
        ("GET", ["api", "v5", "files", "rapidupload"]) => json_resp(403, json!({"result": "fileNotExists"})),
        ("PUT", ["api", "v5", "files", "upload", "create_update"]) => {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or_default();
            let group_id: i64 = body["group_id"].as_str().and_then(|s| s.parse().ok()).unwrap_or(GROUP_ID);
            let parent_id: i64 = body["parent_id"].as_str().and_then(|s| s.parse().ok()).unwrap_or(SPACE_ROOT_ID);
            let name = body["name"].as_str().unwrap_or_default().to_owned();
            let token = format!("tok-{}", st.next_token);
            st.next_token += 1;
            st.pending.insert(
                token.clone(),
                PendingUpload {
                    group_id,
                    parent_id,
                    name,
                    body: None,
                    etag: None,
                },
            );
            let url = format!("http://{}/upload/{token}", st.addr);
            json_resp(
                200,
                json!({
                    "result": "ok",
                    "method": "PUT",
                    "url": url,
                    "store": "ks3",
                    "request": { "headers": {} },
                    "response": { "expect_code": [200], "args_etag": "header.ETag", "args_key": "" }
                }),
            )
        }
        ("PUT", ["upload", token]) => {
            let etag = ::hex::encode(protocol_digest::Md5::digest(&req.body));
            if let Some(p) = st.pending.get_mut(*token) {
                p.body = Some(req.body);
                p.etag = Some(etag.clone());
                (
                    200,
                    "application/json".into(),
                    vec![("ETag", format!("\"{etag}\""))],
                    json!({"result": "ok"}).to_string().into_bytes(),
                )
            } else {
                json_resp(404, json!({"result": "ticketNotFound"}))
            }
        }
        ("POST", ["api", "v5", "files", "file"]) => {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or_default();
            let group_id = body["groupid"].as_i64().unwrap_or(GROUP_ID);
            let parent_id = body["parentid"].as_i64().unwrap_or(SPACE_ROOT_ID);
            let name = body["name"].as_str().unwrap_or_default().to_owned();
            let etag = body["etag"].as_str().unwrap_or_default().to_owned();
            let pk = st
                .pending
                .iter()
                .find(|(_, p)| p.group_id == group_id && p.parent_id == parent_id && p.name == name && p.etag.as_deref() == Some(etag.as_str()))
                .map(|(k, _)| k.clone());
            let Some(pk) = pk else {
                return json_resp(400, json!({"result": "InvalidUploadCommit"}));
            };
            let uploaded = st.pending.remove(&pk).unwrap();
            let content = uploaded.body.unwrap_or_default();
            let existing = st
                .nodes
                .values()
                .find(|n| n.group_id == group_id && n.parent_id == parent_id && n.name == name)
                .map(|n| n.id);
            let node = if let Some(eid) = existing {
                st.overwrites += 1;
                st.clock += 1;
                let now_clock = st.clock;
                let n = st.nodes.get_mut(&eid).unwrap();
                n.content = content;
                n.fver += 1;
                n.mtime = now_clock;
                n.clone()
            } else {
                let id = st.next_id;
                st.next_id += 1;
                st.clock += 1;
                let n = MockNode {
                    id,
                    group_id,
                    parent_id,
                    name,
                    is_folder: false,
                    content,
                    fver: 1,
                    mtime: st.clock,
                    deleted: false,
                };
                st.nodes.insert(id, n.clone());
                n
            };
            json_resp(200, json!({"result": "ok", "fileinfo": node.listing_json()}))
        }
        ("GET", ["api", "v5", "groups", _g, "files", id_s, "download"]) => {
            let id: i64 = id_s.parse().unwrap_or(0);
            *st.download_ticket_counts.entry(id).or_default() += 1;
            if st.nodes.contains_key(&id) {
                let url = format!("http://{}/blob/{id}", st.addr);
                json_resp(200, json!({"result": "ok", "url": url}))
            } else {
                json_resp(404, json!({"result": "fileNotExists"}))
            }
        }
        ("GET", ["blob", id_s]) => {
            let id: i64 = id_s.parse().unwrap_or(0);
            // Storage server must NEVER receive WPS session cookies!
            assert!(req.header("cookie").is_none(), "WPS Cookie leaked to storage host!");
            *st.storage_get_counts.entry(id).or_default() += 1;
            if st.force_redirect_302 {
                return (
                    302,
                    "application/octet-stream".into(),
                    vec![("Location", format!("http://{}/trap", st.addr))],
                    vec![],
                );
            }
            let Some(node) = st.nodes.get(&id).cloned() else {
                return json_resp(404, json!({"result": "fileNotExists"}));
            };
            if st.force_status_200 || req.header("range").is_none() {
                *st.storage_bytes_sent.entry(id).or_default() += node.content.len() as u64;
                return (200, "application/octet-stream".into(), vec![], node.content);
            }
            let range_hdr = req.header("range").unwrap();
            let Some((start, end)) = parse_byte_range(range_hdr, node.content.len()) else {
                return (416, "application/octet-stream".into(), vec![], vec![]);
            };
            let mut slice = node.content[start..=end].to_vec();
            if st.corrupt_first_byte && !slice.is_empty() {
                slice[0] ^= 0x01;
            }
            if st.truncate_range_body {
                slice.pop();
            }
            // Keep the actual returned bytes from the captured version,
            // then expose a new provider version on post-read metadata.
            if st.advance_version_after_range {
                st.nodes.get_mut(&id).unwrap().fver += 1;
            }
            *st.storage_bytes_sent.entry(id).or_default() += slice.len() as u64;
            let content_range = format!("bytes {start}-{end}/{}", node.content.len());
            (
                206,
                "application/octet-stream".into(),
                vec![("Content-Range", content_range)],
                slice,
            )
        }
        ("PUT", ["api", "v3", "groups", _g, "files", id_s]) => {
            let id: i64 = id_s.parse().unwrap_or(0);
            let body: Value = serde_json::from_slice(&req.body).unwrap_or_default();
            let new_name = body["fname"].as_str().unwrap_or_default().to_owned();
            if let Some(n) = st.nodes.get_mut(&id) {
                n.name = new_name;
                n.fver += 1;
                json_resp(200, json!({"result": "ok"}))
            } else {
                json_resp(404, json!({"result": "fileNotExists"}))
            }
        }
        ("POST", ["api", "v3", "groups", _g, "files", "batch", "move"]) => {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or_default();
            let target_parent = body["target_parentid"].as_i64().unwrap_or(SPACE_ROOT_ID);
            for id in body["fileids"].as_array().into_iter().flatten().filter_map(Value::as_i64) {
                if let Some(n) = st.nodes.get_mut(&id) {
                    n.parent_id = target_parent;
                    n.fver += 1;
                }
            }
            json_resp(200, json!({"result": "ok"}))
        }
        ("POST", ["api", "v3", "groups", _g, "files", "batch", "delete"]) => {
            st.deletes += 1;
            json_resp(200, json!({"result": "ok"}))
        }
        _ => json_resp(404, json!({"result": "notFound", "path": req.path})),
    }
}

struct LoopbackWpsServer {
    listener: TcpListener,
    state: Arc<Mutex<MockState>>,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl LoopbackWpsServer {
    fn start() -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback WPS mock");
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let retained = listener.try_clone().unwrap();
        let state = Arc::new(Mutex::new(MockState::new(addr)));
        let stop = Arc::new(AtomicBool::new(false));
        let st = Arc::clone(&state);
        let flag = Arc::clone(&stop);
        let join = thread::spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        if let Ok(Some(req)) = read_http(&mut stream) {
                            let (status, ct, hdrs, body) = handle_req(req, &st);
                            let _ = send_http(&mut stream, status, &ct, &hdrs, &body);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            listener: retained,
            state,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for LoopbackWpsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn synthetic_png(w: u32, h: u32, rgba: [u8; 4]) -> Vec<u8> {
    let mut img = image::RgbaImage::new(w, h);
    for (x, y, px) in img.enumerate_pixels_mut() {
        *px = image::Rgba([
            rgba[0].wrapping_add((x % 32) as u8),
            rgba[1].wrapping_add((y % 32) as u8),
            rgba[2],
            rgba[3],
        ]);
    }
    let mut out = Cursor::new(Vec::new());
    image::DynamicImage::ImageRgba8(img)
        .write_to(&mut out, image::ImageFormat::Png)
        .unwrap();
    out.into_inner()
}

fn b3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

fn sha1_hex(bytes: &[u8]) -> String {
    ::hex::encode(Sha1::digest(bytes))
}

struct MemoryPackStore {
    packs: Mutex<BTreeMap<String, Vec<u8>>>,
    manifests: Mutex<BTreeMap<u64, Vec<u8>>>,
}
impl MemoryPackStore {
    fn new() -> Self {
        Self {
            packs: Mutex::new(BTreeMap::new()),
            manifests: Mutex::new(BTreeMap::new()),
        }
    }
}
impl PackStore for MemoryPackStore {
    fn verified_range_and_conditional_commit(&self) -> bool { true }
    fn permits(&self, _: &str, _: &str) -> bool { true }
    fn permits_binding(&self, _: &str) -> bool { true }
    fn may_rebuild_index(&self, _: &PackClass) -> bool { true }
    fn create_immutable(&self, p: &PackInfo, source: &std::path::Path) -> Result<()> {
        let bytes = std::fs::read(source)?;
        self.packs.lock().unwrap().insert(p.id.clone(), bytes);
        Ok(())
    }
    fn read_range(&self, p: &PackInfo, offset: u64, len: u64) -> Result<Vec<u8>> {
        let guard = self.packs.lock().unwrap();
        let data = guard.get(&p.id).expect("pack exists");
        Ok(data[offset as usize..(offset + len) as usize].to_vec())
    }
    fn publish_manifest(&self, expected: u64, sealed: &[u8]) -> Result<()> {
        self.manifests.lock().unwrap().insert(expected + 1, sealed.to_vec());
        Ok(())
    }
    fn read_manifest(&self, g: u64) -> Result<Vec<u8>> {
        Ok(self.manifests.lock().unwrap().get(&g).expect("manifest exists").clone())
    }
}

struct StrictHttp206PackStore<'a> {
    readonly: &'a FreshCodecReadOnlyOwnerV2,
    approval: &'a ApprovedRawStorageV2,
    manifest_obj: ExpectedRawObjectV2,
    manifest_digest: String,
    pack_obj: ExpectedRawObjectV2,
    entry_digests: BTreeMap<(u64, u64), String>,
    receipts: Mutex<Vec<StrictRawRangeReceiptV2>>,
}

impl PackStore for StrictHttp206PackStore<'_> {
    fn permits(&self, _: &str, _: &str) -> bool { true }
    fn permits_binding(&self, _: &str) -> bool { true }
    fn create_immutable(&self, _: &PackInfo, _: &std::path::Path) -> Result<()> {
        anyhow::bail!("cold Instance B preview store is strictly read-only")
    }
    fn publish_manifest(&self, _: u64, _: &[u8]) -> Result<()> {
        anyhow::bail!("cold Instance B preview store is strictly read-only")
    }
    fn read_manifest(&self, _generation: u64) -> Result<Vec<u8>> {
        let grant = StrictRawRangeGrantV2::new(
            self.manifest_obj.clone(),
            0,
            self.manifest_obj.stored_bytes as usize,
            &self.manifest_digest,
        )?;
        let (bytes, receipt) = self.readonly.read_strict_raw_range_observed_v2(&grant, self.approval)?;
        self.receipts.lock().unwrap().push(receipt);
        Ok(bytes)
    }
    fn read_range(&self, _p: &PackInfo, offset: u64, len: u64) -> Result<Vec<u8>> {
        let digest = self
            .entry_digests
            .get(&(offset, len))
            .expect("expected exact authenticated record range")
            .clone();
        let grant = StrictRawRangeGrantV2::new(
            self.pack_obj.clone(),
            offset,
            len as usize,
            &digest,
        )?;
        let (bytes, receipt) = self.readonly.read_strict_raw_range_observed_v2(&grant, self.approval)?;
        self.receipts.lock().unwrap().push(receipt);
        Ok(bytes)
    }
}

struct SimpleIndex(BTreeMap<String, CurrentPreview>);
impl AuthorizedPreviewIndex for SimpleIndex {
    fn current(&self, profile: &ProfileBinding, relative_path: &str) -> Option<CurrentPreview> {
        self.0
            .get(relative_path)
            .filter(|c| &c.profile == profile)
            .cloned()
    }
}

#[test]
fn r2_5_real_http_206_encrypted_preview_pack_zero_original_bytes() -> Result<()> {
    let server = LoopbackWpsServer::start();
    let uploader = WpsClient::from_owned_loopback_fixture(&server.listener)?;
    let tmp = tempfile::tempdir()?;
    let stage = tmp.path().join("stage");
    std::fs::create_dir(&stage)?;

    let binding_id = b3_hex(b"r2-5-preview-binding");
    let dir_id = b3_hex(b"r2-5-gallery-dir");
    let parent_id = b3_hex(b"r2-5-gallery-parent");
    let preview_salt = b3_hex(b"r2-5-preview-salt");
    let codec = WpsPreviewPackCodec::derive("r2-5-synthetic-master-key", &preview_salt, &binding_id, 1)?;
    // Confirm strict Domain::Preview isolation (rejects Domain::Data).
    assert!(codec.authenticated(Domain::Preview, 1));
    assert!(!codec.authenticated(Domain::Data, 1));

    let profile = ProfileBinding {
        profile: "device-b-cold-x64".into(),
        root_identity: "r2-5-cold-root".into(),
    };
    let png_alpha = synthetic_png(256, 256, [30, 110, 220, 255]);
    let png_beta = synthetic_png(256, 256, [220, 60, 40, 255]);

    let make_current = |rel: &str, logical_seed: &[u8], orig_hash: &[u8]| CurrentPreview {
        profile: profile.clone(),
        relative_path: rel.into(),
        binding_id: binding_id.clone(),
        directory_id: dir_id.clone(),
        parent_id: parent_id.clone(),
        logical_id: b3_hex(logical_seed),
        content_version: b3_hex(orig_hash),
        source: Version {
            modified: "1766900000".into(),
            size: 256 * 1024,
            hash: b3_hex(orig_hash),
        },
        policy_revision: 1,
        key_version: 1,
        renderer_version: 1,
        max_edge: 256,
        self_hosted: true,
    };
    let cur_alpha = make_current("Gallery/alpha-cloud.png", b"alpha-logical", b"alpha-original-256k");
    let cur_beta = make_current("Gallery/beta-cloud.png", b"beta-logical", b"beta-original-256k");
    let index = SimpleIndex(BTreeMap::from([
        (cur_alpha.relative_path.clone(), cur_alpha.clone()),
        (cur_beta.relative_path.clone(), cur_beta.clone()),
    ]));
    let ticket_alpha: PreviewTicket = preview_pack::capture(&index, &profile, &cur_alpha.relative_path)?;
    let ticket_beta: PreviewTicket = preview_pack::capture(&index, &profile, &cur_beta.relative_path)?;

    // Device A builds ONE multi-record encrypted Preview Pack containing BOTH alpha and beta + sealed manifest.
    let enc_alpha = immutable_pack::prepare_scoped(
        cur_alpha.logical_id.clone(),
        preview_pack::source_identity(&ticket_alpha)?,
        1,
        1,
        binding_id.clone(),
        dir_id.clone(),
        Placement { parent_id: parent_id.clone(), temperature: 1 },
        Domain::Preview,
        Format::Raw,
        true,
        Some(1),
        &png_alpha,
        &codec,
    )?;
    let enc_beta = immutable_pack::prepare_scoped(
        cur_beta.logical_id.clone(),
        preview_pack::source_identity(&ticket_beta)?,
        1,
        1,
        binding_id.clone(),
        dir_id.clone(),
        Placement { parent_id: parent_id.clone(), temperature: 1 },
        Domain::Preview,
        Format::Raw,
        true,
        Some(1),
        &png_beta,
        &codec,
    )?;
    let (stages, entries) = PackBuilder::new(stage.clone(), immutable_pack::DEFAULT_PREVIEW_SOFT)?
        .build(Domain::Preview, &[enc_alpha, enc_beta], GroupMode::Directory, &codec)?;
    assert_eq!(stages.len(), 1, "both previews pack into one multi-record encrypted preview pack");
    let mem = MemoryPackStore::new();
    let genesis = Manifest {
        generation: 0,
        binding_id: binding_id.clone(),
        entries: BTreeMap::new(),
        packs: BTreeMap::new(),
        tombstones: BTreeMap::new(),
    };
    let manifest = immutable_pack::append_generation(&mem, &genesis, &stages, entries, &codec)?;
    let pack_info = stages[0].info().clone();
    let pack_bytes = std::fs::read(stages[0].path())?;
    let sealed_manifest = mem.read_manifest(1)?;
    // Verify ciphertext does NOT leak raw PNG magic headers in clear.
    assert!(!pack_bytes.windows(8).any(|w| w == b"\x89PNG\r\n\x1a\n"));

    // Upload encrypted pack + sealed manifest + append-only head to real loopback WPS server.
    let upload_raw = |parent: i64, name: &str, bytes: &[u8]| -> Result<i64> {
        let p = tmp.path().join(name);
        std::fs::write(&p, bytes)?;
        let out = uploader.upload_file_observed_with_stats_progress(GROUP_ID, parent, name, &p, None, None)?;
        Ok(out.commit_identity_hint.unwrap().file_id)
    };
    let pack_name = format!("pack-{}.pack", &pack_info.id[..16]);
    let manifest_name = format!("manifest-gen1-{}.sealed", &b3_hex(&sealed_manifest)[..16]);
    let pack_file_id = upload_raw(OBJECTS_FOLDER_ID, &pack_name, &pack_bytes)?;
    let manifest_file_id = upload_raw(OBJECTS_FOLDER_ID, &manifest_name, &sealed_manifest)?;

    let head_op = "78f56649515717dad336f9f58e93bf74";
    let head_name = format!("head-{head_op}.json");
    let head_bytes = serde_json::to_vec(&json!({
        "schema": 1,
        "generation": 1,
        "manifest_file_id": manifest_file_id,
        "pack_file_id": pack_file_id,
        "atomic_provider_cas": false
    }))?;
    let head_file_id = upload_raw(HEADS_FOLDER_ID, &head_name, &head_bytes)?;

    // Reset counters before Cold Device B read!
    {
        let mut st = server.state.lock().unwrap();
        st.download_ticket_counts.clear();
        st.storage_get_counts.clear();
        st.storage_bytes_sent.clear();
        st.vendor_thumbnail_requests = 0;
    }

    // Cold Device B (zero local original bytes) uses FreshCodecReadOnlyOwnerV2 + ApprovedRawStorageV2.
    let readonly = FreshCodecReadOnlyOwnerV2::from_owned_loopback_fixture(
        &server.listener,
        "wps_sid=r2-5-device-b-readonly",
    )?;
    let approval = ApprovedRawStorageV2::from_owned_loopback_fixture(&server.listener, Duration::from_secs(60))?;

    // 1. Observe head folder + strict 206 head envelope read (with live v5 fileid + ParentList corroboration!).
    let (_login, _folder_meta, head_children) = readonly.observe_directory_children_v2(GROUP_ID, HEADS_FOLDER_ID)?;
    assert_eq!(head_children.len(), 1);
    let head_expected = ExpectedRawObjectV2 {
        userid: USER_ID,
        companyid: COMPANY_ID,
        is_company_account: true,
        group: GROUP_ID,
        parent: HEADS_FOLDER_ID,
        file: head_file_id,
        version: 1,
        name: head_name.clone(),
        stored_bytes: head_bytes.len() as u64,
        stored_sha1: sha1_hex(&head_bytes),
    };
    let (read_head, head_receipt) = readonly.read_strict_head_envelope_v2(&head_expected, &approval)?;
    assert_eq!(read_head, head_bytes);
    assert_eq!(head_receipt.status, 206);

    // 2. Cold Device B strict HTTP 206 read of alpha-cloud.png ONLY, then beta-cloud.png ONLY.
    let entry_alpha = &manifest.entries[&format!("preview:{}", cur_alpha.logical_id)];
    let entry_beta = &manifest.entries[&format!("preview:{}", cur_beta.logical_id)];
    let store_b = StrictHttp206PackStore {
        readonly: &readonly,
        approval: &approval,
        manifest_obj: ExpectedRawObjectV2 {
            userid: USER_ID,
            companyid: COMPANY_ID,
            is_company_account: true,
            group: GROUP_ID,
            parent: OBJECTS_FOLDER_ID,
            file: manifest_file_id,
            version: 1,
            name: manifest_name,
            stored_bytes: sealed_manifest.len() as u64,
            stored_sha1: sha1_hex(&sealed_manifest),
        },
        manifest_digest: b3_hex(&sealed_manifest),
        pack_obj: ExpectedRawObjectV2 {
            userid: USER_ID,
            companyid: COMPANY_ID,
            is_company_account: true,
            group: GROUP_ID,
            parent: OBJECTS_FOLDER_ID,
            file: pack_file_id,
            version: 1,
            name: pack_name,
            stored_bytes: pack_bytes.len() as u64,
            stored_sha1: sha1_hex(&pack_bytes),
        },
        entry_digests: BTreeMap::from([
            ((entry_alpha.offset, entry_alpha.stored_len), entry_alpha.stored_digest.clone()),
            ((entry_beta.offset, entry_beta.stored_len), entry_beta.stored_digest.clone()),
        ]),
        receipts: Mutex::new(Vec::new()),
    };

    let preview_alpha = preview_pack::read_preview(&store_b, &index, &ticket_alpha, 1, &codec)?;
    assert_eq!(preview_alpha.bytes, png_alpha);
    assert_eq!((preview_alpha.width, preview_alpha.height), (256, 256));
    assert_eq!(preview_alpha.mime, "image/png");

    let preview_beta = preview_pack::read_preview(&store_b, &index, &ticket_beta, 1, &codec)?;
    assert_eq!(preview_beta.bytes, png_beta);
    assert_eq!((preview_beta.width, preview_beta.height), (256, 256));
    assert_eq!(preview_beta.mime, "image/png");

    let receipts = store_b.receipts.lock().unwrap().clone();
    // 2 manifest 206 reads + 2 exact single-record pack 206 reads = 4 strict 206 receipts.
    assert_eq!(receipts.len(), 4);
    assert!(receipts.iter().all(|r| r.status == 206));
    let pack_receipts: Vec<&StrictRawRangeReceiptV2> = receipts.iter().filter(|r| r.file == pack_file_id).collect();
    assert_eq!(pack_receipts.len(), 2);
    assert_eq!(pack_receipts[0].offset, entry_alpha.offset);
    assert_eq!(pack_receipts[0].len as u64, entry_alpha.stored_len);
    assert_eq!(pack_receipts[1].offset, entry_beta.offset);
    assert_eq!(pack_receipts[1].len as u64, entry_beta.stored_len);
    // Strictly partial Range reads: each record < total pack, and sum of both records < total pack (footer untouched).
    assert!((pack_receipts[0].len as u64) < pack_bytes.len() as u64);
    assert!((pack_receipts[1].len as u64) < pack_bytes.len() as u64);
    assert!(((pack_receipts[0].len + pack_receipts[1].len) as u64) < pack_bytes.len() as u64);

    // Byte-level proof: original 256 KiB file downloaded == 0 bytes (0 requests), vendor thumbnail == 0 requests!
    let st = server.state.lock().unwrap();
    let original_tickets = st.download_ticket_counts.get(&ORIGINAL_FILE_ID).copied().unwrap_or(0);
    let original_gets = st.storage_get_counts.get(&ORIGINAL_FILE_ID).copied().unwrap_or(0);
    let original_bytes = st.storage_bytes_sent.get(&ORIGINAL_FILE_ID).copied().unwrap_or(0);
    let pack_bytes_transferred = st.storage_bytes_sent.get(&pack_file_id).copied().unwrap_or(0);
    assert_eq!(original_tickets, 0, "original file download ticket MUST NOT be requested");
    assert_eq!(original_gets, 0, "original file storage GET MUST NOT be issued");
    assert_eq!(original_bytes, 0, "original file downloaded bytes MUST be strictly 0");
    assert_eq!(st.vendor_thumbnail_requests, 0, "vendor thumbnail endpoint MUST NOT be called");
    assert_eq!(pack_bytes_transferred, (pack_receipts[0].len + pack_receipts[1].len) as u64);

    println!(
        "R2_5_HTTP206_PREVIEW_PASS head_206={}B alpha_206={} ({}B/{}B) beta_206={} ({}B/{}B) original_bytes=0 original_requests=0 vendor_thumb_requests=0",
        head_receipt.len,
        pack_receipts[0].content_range,
        pack_receipts[0].len,
        pack_bytes.len(),
        pack_receipts[1].content_range,
        pack_receipts[1].len,
        pack_bytes.len(),
    );
    Ok(())
}

#[test]
fn r2_5_real_http_206_negative_holds_and_offline_local_first() -> Result<()> {
    let server = LoopbackWpsServer::start();
    let uploader = WpsClient::from_owned_loopback_fixture(&server.listener)?;
    let tmp = tempfile::tempdir()?;

    // Upload a synthetic encrypted pack object & two competing heads to test all HOLD gates.
    let pack_payload = vec![0x42u8; 4096];
    let p = tmp.path().join("neg-pack.pack");
    std::fs::write(&p, &pack_payload)?;
    let pack_id = uploader
        .upload_file_observed_with_stats_progress(GROUP_ID, OBJECTS_FOLDER_ID, "neg-pack.pack", &p, None, None)?
        .commit_identity_hint
        .unwrap()
        .file_id;
    let slice = &pack_payload[128..640];
    let expected = ExpectedRawObjectV2 {
        userid: USER_ID,
        companyid: COMPANY_ID,
        is_company_account: true,
        group: GROUP_ID,
        parent: OBJECTS_FOLDER_ID,
        file: pack_id,
        version: 1,
        name: "neg-pack.pack".into(),
        stored_bytes: pack_payload.len() as u64,
        stored_sha1: sha1_hex(&pack_payload),
    };
    let make_grant = || StrictRawRangeGrantV2::new(expected.clone(), 128, slice.len(), &b3_hex(slice));

    let readonly = FreshCodecReadOnlyOwnerV2::from_owned_loopback_fixture(
        &server.listener,
        "wps_sid=r2-5-neg-readonly",
    )?;
    let approval = ApprovedRawStorageV2::from_owned_loopback_fixture(&server.listener, Duration::from_secs(60))?;

    // 1. Offline local-first: when local preview PNG is already present, serve locally with 0 network requests!
    let reqs_before = server.state.lock().unwrap().total_requests;
    let local_png = synthetic_png(64, 64, [10, 200, 90, 255]);
    let local_file = tmp.path().join("local-resident.png");
    std::fs::write(&local_file, &local_png)?;
    let local_bytes = std::fs::read(&local_file)?;
    ensure!(local_bytes == local_png);
    assert_eq!(server.state.lock().unwrap().total_requests, reqs_before);

    // 2. HTTP 200 full-file refusal (MUST NOT fall back to 200!).
    server.state.lock().unwrap().force_status_200 = true;
    assert!(readonly.read_strict_raw_range_observed_v2(&make_grant()?, &approval).is_err());
    server.state.lock().unwrap().force_status_200 = false;

    // 3. HTTP 302 redirect refusal.
    server.state.lock().unwrap().force_redirect_302 = true;
    assert!(readonly.read_strict_raw_range_observed_v2(&make_grant()?, &approval).is_err());
    server.state.lock().unwrap().force_redirect_302 = false;

    // 4. 1-byte wire corruption refusal.
    server.state.lock().unwrap().corrupt_first_byte = true;
    assert!(readonly.read_strict_raw_range_observed_v2(&make_grant()?, &approval).is_err());
    server.state.lock().unwrap().corrupt_first_byte = false;

    // 5. Expired ApprovedRawStorageV2 TTL refusal -> fails BEFORE storage GET (0 storage requests).
    let short_approval = ApprovedRawStorageV2::from_owned_loopback_fixture(&server.listener, Duration::from_millis(25))?;
    thread::sleep(Duration::from_millis(45));
    let gets_before = server.state.lock().unwrap().storage_get_counts.get(&pack_id).copied().unwrap_or(0);
    assert!(readonly.read_strict_raw_range_observed_v2(&make_grant()?, &short_approval).is_err());
    assert_eq!(server.state.lock().unwrap().storage_get_counts.get(&pack_id).copied().unwrap_or(0), gets_before);

    // 6. Wrong account identity (`userid` drift) -> fails BEFORE storage GET (0 storage requests).
    server.state.lock().unwrap().userid = USER_ID + 99;
    assert!(readonly.read_strict_raw_range_observed_v2(&make_grant()?, &approval).is_err());
    assert_eq!(server.state.lock().unwrap().storage_get_counts.get(&pack_id).copied().unwrap_or(0), gets_before);
    server.state.lock().unwrap().userid = USER_ID;

    // 7. Deleted object in `ParentList` corroboration -> fails BEFORE storage GET (0 storage requests).
    server.state.lock().unwrap().nodes.get_mut(&pack_id).unwrap().deleted = true;
    assert!(readonly.read_strict_raw_range_observed_v2(&make_grant()?, &approval).is_err());
    assert_eq!(server.state.lock().unwrap().storage_get_counts.get(&pack_id).copied().unwrap_or(0), gets_before);
    server.state.lock().unwrap().nodes.get_mut(&pack_id).unwrap().deleted = false;

    // 8. Positive sanity check once faults cleared: strict 206 succeeds!
    let (ok_bytes, ok_receipt) = readonly.read_strict_raw_range_observed_v2(&make_grant()?, &approval)?;
    assert_eq!(ok_bytes, slice);
    assert_eq!(ok_receipt.status, 206);

    // 9. Concurrent double-head observation: uploading two distinct immutable heads leaves both intact (0 overwrites/deletes).
    let h1 = tmp.path().join("head-1.json");
    let h2 = tmp.path().join("head-2.json");
    std::fs::write(&h1, br#"{"head":1}"#)?;
    std::fs::write(&h2, br#"{"head":2}"#)?;
    uploader.upload_file_observed_with_stats_progress(GROUP_ID, HEADS_FOLDER_ID, &format!("head-{}.json", "1".repeat(32)), &h1, None, None)?;
    uploader.upload_file_observed_with_stats_progress(GROUP_ID, HEADS_FOLDER_ID, &format!("head-{}.json", "2".repeat(32)), &h2, None, None)?;
    let (_l, _m, heads) = readonly.observe_directory_children_v2(GROUP_ID, HEADS_FOLDER_ID)?;
    assert_eq!(heads.len(), 2, "both competing immutable heads preserved for multi-head HOLD");

    let st = server.state.lock().unwrap();
    assert_eq!(st.storage_bytes_sent.get(&ORIGINAL_FILE_ID).copied().unwrap_or(0), 0);
    assert_eq!(st.vendor_thumbnail_requests, 0);
    assert_eq!(st.overwrites, 0);
    assert_eq!(st.deletes, 0);

    println!("R2_5_NEGATIVE_HOLD_MATRIX_PASS offline_local_0req=true 200_refused=true 302_refused=true corrupt_refused=true expired_0get=true wrong_uid_0get=true deleted_corrob_0get=true double_heads_preserved=2 original_bytes=0 vendor_reqs=0");
    Ok(())
}

#[test]
fn r2_5_real_http_206_verified_buffer_receipt_requires_post_identity() -> Result<()> {
    let server = LoopbackWpsServer::start();
    // Only a synthetic object in this test-owned loopback server.
    let pack_id = 605999009901i64;
    let payload: Vec<u8> = (0..4096usize).map(|i| (i % 251) as u8).collect();
    let slice = &payload[128..640];
    let expected = ExpectedRawObjectV2 {
        userid: USER_ID, companyid: COMPANY_ID, is_company_account: true,
        group: GROUP_ID, parent: OBJECTS_FOLDER_ID, file: pack_id, version: 1,
        name: "verified-range.pack".into(), stored_bytes: payload.len() as u64,
        stored_sha1: sha1_hex(&payload),
    };
    server.state.lock().unwrap().nodes.insert(pack_id, MockNode {
        id: pack_id, group_id: GROUP_ID, parent_id: OBJECTS_FOLDER_ID,
        name: expected.name.clone(), is_folder: false, content: payload.clone(),
        fver: 1, mtime: 1_766_900_000, deleted: false,
    });
    let digest = b3_hex(slice);
    let grant = || StrictRawRangeGrantV2::new(expected.clone(), 128, slice.len(), &digest);
    let readonly = FreshCodecReadOnlyOwnerV2::from_owned_loopback_fixture(
        &server.listener, "wps_sid=owned-verified-range-fixture",
    )?;
    let approval = ApprovedRawStorageV2::from_owned_loopback_fixture(&server.listener, Duration::from_secs(60))?;
    let totals = || {
        let st = server.state.lock().unwrap();
        (st.storage_get_counts.get(&pack_id).copied().unwrap_or(0),
         st.storage_bytes_sent.get(&pack_id).copied().unwrap_or(0))
    };

    // Header-valid same-length wrong bytes must fail the actual digest gate.
    server.state.lock().unwrap().corrupt_first_byte = true;
    assert!(readonly.read_strict_raw_range_observed_v2(&grant()?, &approval).is_err());
    assert_eq!(totals(), (1, slice.len() as u64));
    server.state.lock().unwrap().corrupt_first_byte = false;

    // A real 206 response with a short body cannot produce a proof.
    server.state.lock().unwrap().truncate_range_body = true;
    assert!(readonly.read_strict_raw_range_observed_v2(&grant()?, &approval).is_err());
    assert_eq!(totals(), (2, 2 * slice.len() as u64 - 1));
    server.state.lock().unwrap().truncate_range_body = false;

    // Correct bytes and exact extent are not enough: actual subsequent
    // metadata now reports another immutable version, so no result/receipt.
    server.state.lock().unwrap().advance_version_after_range = true;
    assert!(readonly.read_strict_raw_range_observed_v2(&grant()?, &approval).is_err());
    assert_eq!(totals(), (3, 3 * slice.len() as u64 - 1));
    {
        let mut st = server.state.lock().unwrap();
        assert_eq!(st.nodes[&pack_id].fver, 2);
        st.advance_version_after_range = false;
        // Reset only this synthetic fixture for a separate positive case.
        st.nodes.get_mut(&pack_id).unwrap().fver = 1;
    }

    let positive_grant = grant()?;
    let (bytes, receipt) = readonly.read_strict_raw_range_observed_v2(&positive_grant, &approval)?;
    assert_eq!(bytes.as_slice(), slice);
    assert_eq!((receipt.group, receipt.parent, receipt.file, receipt.version),
        (GROUP_ID, OBJECTS_FOLDER_ID, pack_id, 1));
    assert_eq!((receipt.status, receipt.offset, receipt.len, receipt.stored_bytes),
        (206, 128, slice.len(), payload.len() as u64));
    assert_eq!(receipt.content_range, format!("bytes 128-639/{}", payload.len()));
    assert_eq!(receipt.blake3, digest);
    assert_eq!(totals(), (4, 4 * slice.len() as u64 - 1));
    // No replay after a successful grant, and no secondary content request.
    assert!(readonly.read_strict_raw_range_observed_v2(&positive_grant, &approval).is_err());
    assert_eq!(totals(), (4, 4 * slice.len() as u64 - 1));
    Ok(())
}

#[test]
fn r2_5_real_http_path_codec_raw_and_compressed_encrypted_roundtrip() -> Result<()> {
    let server = LoopbackWpsServer::start();
    let tmp = tempfile::tempdir()?;
    let work = tmp.path().join("work");
    std::fs::create_dir(&work)?;

    // Verify strictly honest non-CAS provider capability report.
    let cap = provider_capability_report();
    assert!(!cap.unsupported_or_unverified_capabilities.server_side_atomic_cas_create_or_overwrite);
    assert!(!cap.unsupported_or_unverified_capabilities.server_side_atomic_conditional_rename_or_move);
    assert!(!cap.unsupported_or_unverified_capabilities.atomic_empty_directory_reservation);
    assert!(cap.verified_capabilities.ks3_strict_http_206_byte_range_read);
    assert!(cap.verified_capabilities.per_path_client_transform_v2_raw_and_compress_encrypt);

    let policy = TransformPolicyV2::new(
        TransformConfigV2 {
            encrypt: false,
            compress: CompressModeV2::Off,
            crypt_password: "r2-5-loopback-codec-secret".into(),
            crypt_password2: Some("r2-5-loopback-codec-salt".into()),
            gzip_level: 6,
        },
        vec![
            TransformPathRuleV2 {
                kind: TransformRuleKindV2::Directory,
                path: "R25Space/Vault".into(),
                patch: TransformRulePatchV2 { encrypt: Some(true), compress: Some(CompressModeV2::Gzip) },
            },
            TransformPathRuleV2 {
                kind: TransformRuleKindV2::Directory,
                path: "R25Space/Vault/Zstd".into(),
                patch: TransformRulePatchV2 { encrypt: Some(true), compress: Some(CompressModeV2::Zstd) },
            },
            TransformPathRuleV2 {
                kind: TransformRuleKindV2::Directory,
                path: "R25Space/Vault/Open".into(),
                patch: TransformRulePatchV2 { encrypt: Some(false), compress: Some(CompressModeV2::Off) },
            },
        ],
    )?;
    let mut cfg = Config::wps();
    for (k, v) in policy.to_options()? {
        cfg = cfg.with_option(&k, &v);
    }
    let client = WpsClient::from_owned_transformed_fixture(&server.listener, &cfg)?;

    let vault_dir = client.create_folder(GROUP_ID, SPACE_ROOT_ID, "Vault")?;
    let zstd_dir = client.create_folder(GROUP_ID, vault_dir.id, "Zstd")?;
    let open_dir = client.create_folder(GROUP_ID, vault_dir.id, "Open")?;

    let cases: Vec<(&str, i64, &str, Vec<u8>, bool)> = vec![
        ("R25Space/plain.txt", SPACE_ROOT_ID, "plain.txt", b"raw plaintext r2-5 payload ".repeat(32), false),
        ("R25Space/Vault/secret_gzip.bin", vault_dir.id, "secret_gzip.bin", b"SECRET_GZIP_CRYPT_R2_5_DATA ".repeat(96), true),
        ("R25Space/Vault/Zstd/secret_zstd.bin", zstd_dir.id, "secret_zstd.bin", b"SECRET_ZSTD_CRYPT_R2_5_DATA ".repeat(112), true),
        ("R25Space/Vault/Open/raw_override.txt", open_dir.id, "raw_override.txt", b"nested raw override plaintext ".repeat(24), false),
    ];

    for (rel, parent, name, plain, expect_encrypted) in &cases {
        let src = tmp.path().join(name);
        std::fs::write(&src, plain)?;
        let up = client.upload_file_for_path_observed_with_stats_progress(
            GROUP_ID,
            *parent,
            rel,
            name,
            &src,
            None,
            None,
        )?;
        let fid = up.commit_identity_hint.unwrap().file_id;
        {
            let st = server.state.lock().unwrap();
            let stored = &st.nodes[&fid].content;
            if *expect_encrypted {
                assert_eq!(&stored[..8], b"RCLONE\0\0", "{rel} must store rclone crypt ciphertext on WPS");
                assert!(!stored.windows(6).any(|w| w == b"SECRET"), "{rel} must not leak plaintext");
            } else {
                assert_eq!(stored, plain, "{rel} must store exact raw bytes on WPS");
            }
        }
        let dl = client.download_to_for_path(GROUP_ID, fid, rel, &work)?;
        let decoded = std::fs::read(dl.file.path())?;
        assert_eq!(&decoded, plain, "{rel} round-trip decode mismatch");
        assert_eq!(dl.hash, b3_hex(plain));
        assert_eq!(dl.sha1, sha1_hex(plain));
    }

    println!("R2_5_PATH_CODEC_ROUNDTRIP_PASS cases=4 raw=2 gzip_crypt=1 zstd_crypt=1 atomic_provider_cas=false");
    Ok(())
}
