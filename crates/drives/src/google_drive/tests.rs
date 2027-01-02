//! Drive v3 loopback tests. Each pass reopens the workspace and its on-disk
//! baseline. The fake service accepts only ID-addressed writes and implements
//! Drive v3 multipart, chunked resumable (`uploadType=resumable`, `308`, `Range`,
//! `bytes */total`, `DELETE`), Changes API (`startPageToken` + `changes.list`),
//! `about.storageQuota`, OAuth `/token` refresh, `If-Match` ETags,
//! `modifiedTime`, and rate-limit error envelopes.
use super::*;
use cloudsync_base::model::Workspace;
use axum::{
    body::Bytes,
    extract::{Query, State},
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    Json, Router,
};
use serde_json::{json, Value};
use protocol_digest::{Digest, Sha256};
use std::{
    collections::VecDeque,
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, UNIX_EPOCH},
};

const ROOT: &str = "folder1";
const ACCOUNT: &str = "1234567890";
type Server = Arc<Mutex<Drive>>;

struct ResumableSession {
    method: Method,
    target_id: Option<String>,
    meta: Value,
    total_size: u64,
    buffer: Vec<u8>,
    committed_id: Option<String>,
}

struct InjectedFault {
    path_prefix: String,
    method: Option<Method>,
    status: StatusCode,
    headers: Vec<(String, String)>,
    body: String,
}

#[derive(Default)]
struct Drive {
    base_url: String,
    files: BTreeMap<String, Value>,
    content: BTreeMap<String, Vec<u8>>,
    generated: u32,
    writes: usize,
    upload_md5_mode:u8,
    recycle_scope_requests: Option<Vec<(Method,String)>>,
    list_calls: usize,
    change_calls: usize,
    media_calls: usize,
    #[cfg(unix)]
    symlink_on_media: Option<PathBuf>,
    resumable_inits: usize,
    resumable_puts: usize,
    resumable_probes: usize,
    cancelled_sessions: usize,
    incomplete: bool,
    lose_reply: bool,
    rate_limit_writes: usize,
    move_on_get: Option<String>,
    move_on_nth_get: Option<(String,usize)>,
    edit_on_get: Option<String>,
    storage_quota: Option<Value>,
    expected_token: Option<String>,
    refreshed_token: Option<String>,
    fail_token_refresh: bool,
    reject_after_refresh: bool,
    about_calls: Vec<String>,
    token_requests: Vec<String>,
    changes_snapshots: Vec<BTreeMap<String, Value>>,
    expire_change_token: bool,
    extra_changes: Vec<Value>,
    sessions: BTreeMap<String, ResumableSession>,
    next_session: u32,
    /// When set, each chunk PUT commits at most this many bytes on non-final
    /// chunks to test partial `308 Resume Incomplete` `Range` progression.
    partial_commit_cap: Option<usize>,
    // Simulate one lost 308 after a real non-final partial commit, so the
    // next status probe must acknowledge bytes from the just-sent body.
    lose_partial_ack_once: bool,
    faults: VecDeque<InjectedFault>,
}

impl Drive {
    fn insert(&mut self, id: &str, parent: &str, name: &str, data: Option<&[u8]>) {
        let mime = if data.is_some() {
            "application/octet-stream"
        } else {
            FOLDER
        };
        let mut meta = json!({"id":id,"name":name,"version":"1","trashed":false,"mimeType":mime,"parents":[parent]});
        if id == ROOT {
            meta["parents"] = json!([])
        }
        assert!(self.files.insert(id.to_string(), meta).is_none());
        if let Some(data) = data {
            self.edit(id, data);
        }
    }

    fn edit(&mut self, id: &str, data: &[u8]) {
        let mode=self.upload_md5_mode;
        let meta = self.bump(id);
        meta["size"] = json!(data.len().to_string());
        meta["sha256Checksum"] = json!(::hex::encode(Sha256::digest(data)));
        // Actual binary Drive receipts include the documented MD5; the
        // optional SHA256 is still reported independently for read fixtures.
        match mode{
            1=>{meta.as_object_mut().unwrap().remove("md5Checksum");}
            2=>{meta["md5Checksum"]=json!("0".repeat(32));}
            _=>{meta["md5Checksum"]=json!(::hex::encode(protocol_digest::Md5::digest(data)));}
        }
        if mode==3{meta["parents"]=json!(["foreign-parent"]);}
        self.content.insert(id.into(), data.to_vec());
    }

    fn bump(&mut self, id: &str) -> &mut Value {
        let meta = self.files.get_mut(id).unwrap();
        let version = meta["version"].as_str().unwrap().parse::<u64>().unwrap();
        meta["version"] = json!((version + 1).to_string());
        meta
    }

    fn id(&self, name: &str) -> String {
        let mut matching = self.files.values().filter(|f| f["name"] == name);
        let id = matching.next().unwrap()["id"].as_str().unwrap().to_owned();
        assert!(matching.next().is_none());
        id
    }

    fn commit_write(
        &mut self,
        method: &Method,
        id: &str,
        meta: &Value,
        data: Option<&[u8]>,
        q: &BTreeMap<String, String>,
    ) -> String {
        self.writes += 1;
        if *method == Method::POST {
            assert!(id.is_empty());
            let new = meta["id"].as_str().unwrap().to_owned();
            assert!(new.starts_with("generated"));
            if data.is_none() {
                assert_eq!(meta["mimeType"], FOLDER);
            }
            self.insert(
                &new,
                meta["parents"][0].as_str().unwrap(),
                meta["name"].as_str().unwrap(),
                data,
            );
            if let Some(mt) = meta.get("modifiedTime") {
                self.files.get_mut(&new).unwrap()["modifiedTime"] = mt.clone();
            }
            new
        } else {
            assert_eq!(*method, Method::PATCH);
            if let Some(bytes) = data {
                self.edit(id, bytes);
                if let Some(mt) = meta.get("modifiedTime") {
                    self.files.get_mut(id).unwrap()["modifiedTime"] = mt.clone();
                }
            } else {
                let target = self.bump(id);
                if let Some(name) = meta.get("name") {
                    target["name"] = name.clone();
                }
                if let Some(parent) = q.get("addParents") {
                    assert_eq!(target["parents"][0], q["removeParents"]);
                    target["parents"] = json!([parent]);
                }
                if let Some(trashed) = meta.get("trashed") {
                    target["trashed"] = trashed.clone();
                }
                if let Some(mt) = meta.get("modifiedTime") {
                    target["modifiedTime"] = mt.clone();
                }
            }
            id.to_owned()
        }
    }
}

// Split on MIME boundaries without decoding the binary file part as text.
fn multipart<'a>(headers: &HeaderMap, body: &'a [u8]) -> (Value, &'a [u8]) {
    let content_type = headers["content-type"].to_str().unwrap();
    assert!(content_type.starts_with("multipart/related;"));
    let boundary = content_type
        .split_once("boundary=")
        .unwrap()
        .1
        .trim_matches('"');
    let delimiter = format!("\r\n--{boundary}");
    let after_headers =
        |part: &'a [u8]| &part[part.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4..];
    let first = after_headers(
        body.strip_prefix(format!("--{boundary}").as_bytes())
            .unwrap(),
    );
    let split = first
        .windows(delimiter.len())
        .position(|w| w == delimiter.as_bytes())
        .unwrap();
    let metadata = serde_json::from_slice(&first[..split]).unwrap();
    let data = after_headers(&first[split + delimiter.len()..]);
    let data = data.strip_suffix(b"\r\n").unwrap_or(data);
    (
        metadata,
        data.strip_suffix(format!("{delimiter}--").as_bytes())
            .unwrap(),
    )
}

fn take_fault(d: &mut Drive, method: &Method, path: &str) -> Option<Response> {
    let pos = d.faults.iter().position(|f| {
        path.starts_with(&f.path_prefix) && f.method.as_ref().is_none_or(|m| m == method)
    })?;
    let fault = d.faults.remove(pos)?;
    let mut builder = axum::http::Response::builder().status(fault.status);
    for (k, v) in fault.headers {
        builder = builder.header(k, v);
    }
    Some(builder.body(axum::body::Body::from(fault.body)).unwrap())
}

async fn drive_api(
    State(server): State<Server>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Query(q): Query<BTreeMap<String, String>>,
    body: Bytes,
) -> Response {
    let mut d = server.lock().unwrap();
    let path = uri.path();
    if let Some(log)=d.recycle_scope_requests.as_mut(){log.push((method.clone(),path.to_owned()));}

    if path == "/token" {
        assert_eq!(method, Method::POST);
        d.token_requests
            .push(String::from_utf8(body.to_vec()).unwrap());
        if d.fail_token_refresh {
            return (
                StatusCode::UNAUTHORIZED,
                r#"{"error":"invalid_grant","detail":"sensitive-oauth-body"}"#,
            )
                .into_response();
        }
        let next = d
            .refreshed_token
            .clone()
            .unwrap_or_else(|| "refreshed-token".into());
        if !d.reject_after_refresh {
            d.expected_token = Some(next.clone());
        }
        return Json(json!({
            "access_token": next,
            "token_type": "Bearer",
            "expires_in": 3600
        }))
        .into_response();
    }

    let expected = format!(
        "Bearer {}",
        d.expected_token.as_deref().unwrap_or("test-token")
    );
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if path == "/drive/v3/about" {
        assert_eq!(method, Method::GET);
        d.about_calls.push(auth.to_owned());
    }
    if auth != expected {
        return (
            StatusCode::UNAUTHORIZED,
            r#"{"error":{"message":"invalid-credentials-sensitive-body"}}"#,
        )
            .into_response();
    }

    if let Some(resp) = take_fault(&mut d, &method, path) {
        return resp;
    }

    if path == "/drive/v3/about" {
        return match q.get("fields").map(String::as_str) {
            Some("user(permissionId)") => {
                Json(json!({"user":{"permissionId":ACCOUNT}})).into_response()
            }
            Some("storageQuota") => {
                let payload = d
                    .storage_quota
                    .clone()
                    .unwrap_or_else(|| json!({"storageQuota":{"usage":"0"}}));
                Json(payload).into_response()
            }
            _ => StatusCode::BAD_REQUEST.into_response(),
        };
    }

    if path == "/drive/v3/changes/startPageToken" {
        assert_eq!(method, Method::GET);
        assert_eq!(q["supportsAllDrives"], "true");
        let snapshot = d.files.clone();
        d.changes_snapshots.push(snapshot);
        let token = format!("tok{}", d.changes_snapshots.len());
        return Json(json!({"startPageToken": token})).into_response();
    }

    if path == "/drive/v3/changes" {
        assert_eq!(method, Method::GET);
        assert_eq!(q["supportsAllDrives"], "true");
        assert_eq!(q["spaces"], "drive");
        assert_eq!(q["includeRemoved"], "true");
        d.change_calls += 1;
        if d.expire_change_token {
            d.expire_change_token = false;
            return StatusCode::GONE.into_response();
        }
        let cursor = &q["pageToken"];
        let idx: usize = cursor
            .strip_prefix("tok")
            .and_then(|s| s.parse().ok())
            .unwrap();
        let prev = d.changes_snapshots[idx - 1].clone();
        let mut changes = Vec::new();
        for (id, old_meta) in &prev {
            match d.files.get(id) {
                None => changes.push(json!({
                    "changeType": "file",
                    "fileId": id,
                    "removed": true
                })),
                Some(cur) if cur != old_meta => changes.push(json!({
                    "changeType": "file",
                    "fileId": id,
                    "removed": false,
                    "file": cur.clone()
                })),
                _ => {}
            }
        }
        for (id, cur) in &d.files {
            if !prev.contains_key(id) {
                changes.push(json!({
                    "changeType": "file",
                    "fileId": id,
                    "removed": false,
                    "file": cur.clone()
                }));
            }
        }
        changes.extend(std::mem::take(&mut d.extra_changes));
        let next_token = if changes.is_empty() {
            cursor.clone()
        } else {
            let snap = d.files.clone();
            d.changes_snapshots.push(snap);
            format!("tok{}", d.changes_snapshots.len())
        };
        return Json(json!({
            "changes": changes,
            "newStartPageToken": next_token
        }))
        .into_response();
    }

    // Native Drive v3 resumable session endpoints (`PUT` chunks / status probe, `DELETE` cancel).
    if let Some(sid) = path.strip_prefix("/upload/drive/v3/resumable/") {
        if method == Method::DELETE {
            d.sessions.remove(sid);
            d.cancelled_sessions += 1;
            return StatusCode::from_u16(499).unwrap().into_response();
        }
        assert_eq!(method, Method::PUT);
        let cr = headers["content-range"].to_str().unwrap().to_owned();
        let Some((total, committed_id, current_len)) = d
            .sessions
            .get(sid)
            .map(|s| (s.total_size, s.committed_id.clone(), s.buffer.len()))
        else {
            return StatusCode::NOT_FOUND.into_response();
        };
        if let Some(probe_total) = cr.strip_prefix("bytes */") {
            d.resumable_probes += 1;
            assert_eq!(probe_total.parse::<u64>().unwrap(), total);
            if let Some(committed) = committed_id {
                return Json(d.files[&committed].clone()).into_response();
            }
            if current_len == 0 {
                return StatusCode::PERMANENT_REDIRECT.into_response();
            }
            return (
                StatusCode::PERMANENT_REDIRECT,
                [("range", format!("bytes=0-{}", current_len - 1))],
            )
                .into_response();
        }
        d.resumable_puts += 1;
        let (range_part, total_part) = cr
            .strip_prefix("bytes ")
            .unwrap()
            .split_once('/')
            .unwrap();
        assert_eq!(total_part.parse::<u64>().unwrap(), total);
        let (start_s, end_s) = range_part.split_once('-').unwrap();
        let start: usize = start_s.parse().unwrap();
        let end: usize = end_s.parse().unwrap();
        assert_eq!(end - start + 1, body.len());

        let cap = d.partial_commit_cap;
        let is_final = (end as u64 + 1) == total;
        let lose_partial_ack = !is_final && std::mem::take(&mut d.lose_partial_ack_once);
        let session = d.sessions.get_mut(sid).unwrap();
        assert_eq!(start, session.buffer.len());
        let accept = if !is_final {
            cap.map_or(body.len(), |c| c.min(body.len()))
        } else {
            body.len()
        };
        session.buffer.extend_from_slice(&body[..accept]);
        let committed_len = session.buffer.len() as u64;
        if committed_len < total {
            if lose_partial_ack {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    [("retry-after", "0")],
                    "lost partial acknowledgement",
                )
                    .into_response();
            }
            return (
                StatusCode::PERMANENT_REDIRECT,
                [("range", format!("bytes=0-{}", committed_len - 1))],
            )
                .into_response();
        }
        let method_used = session.method.clone();
        let target_id = session.target_id.clone().unwrap_or_default();
        let meta = session.meta.clone();
        let full_bytes = session.buffer.clone();
        let written = d.commit_write(&method_used, &target_id, &meta, Some(&full_bytes), &q);
        if let Some(s) = d.sessions.get_mut(sid) {
            s.committed_id = Some(written.clone());
        }
        return Json(d.files[&written].clone()).into_response();
    }

    let route = path.strip_prefix("/upload").unwrap_or(path);
    let suffix = route.strip_prefix("/drive/v3/files").unwrap();
    let id = suffix.trim_start_matches('/');
    if method == Method::GET {
        match id {
            "generateIds" => {
                assert_eq!(q["count"], "1");
                d.generated += 1;
                return Json(json!({"ids":[format!("generated{}",d.generated)]})).into_response();
            }
            "" => {
                d.list_calls += 1;
                let query = &q["q"];
                assert!(query.contains("in parents") && query.contains("trashed"));
                let parent = query.split('\'').nth(1).unwrap();
                if let Some(drive_id) = d.files[parent]["driveId"].as_str() {
                    assert_eq!(q["corpora"], "drive");
                    assert_eq!(q["driveId"], drive_id);
                    assert_eq!(q["includeItemsFromAllDrives"], "true");
                    assert_eq!(q["supportsAllDrives"], "true");
                } else {
                    assert_eq!(q["corpora"], "user");
                    assert!(!q.contains_key("driveId"));
                }
                let children: Vec<_> = d
                    .files
                    .values()
                    .filter(|f| f["parents"][0] == parent && f["trashed"] == false)
                    .collect();
                // Force multiple pages even for a very small tree.
                let start = q.get("pageToken").map_or(0, |s| {
                    s.strip_prefix("page").unwrap().parse::<usize>().unwrap()
                });
                let end = (start + 1).min(children.len());
                let mut result =
                    json!({"files":&children[start..end],"incompleteSearch":d.incomplete});
                if end < children.len() {
                    result["nextPageToken"] = json!(format!("page{end}"));
                }
                return Json(result).into_response();
            }
            _ => {
                let move_now=if let Some((wanted,remaining))=d.move_on_nth_get.as_mut(){
                    if wanted.as_str()==id{*remaining-=1;*remaining==0}else{false}
                }else{false};
                if move_now{d.move_on_nth_get=None;d.bump(id)["parents"]=json!(["outside"]);}
                if d.move_on_get.as_deref() == Some(id) {
                    d.move_on_get = None;
                    d.bump(id)["parents"] = json!(["outside"]);
                }
                if d.edit_on_get.as_deref() == Some(id) {
                    d.edit_on_get = None;
                    d.edit(id, b"external update");
                }
                let Some(file) = d.files.get(id) else {
                    return StatusCode::NOT_FOUND.into_response();
                };
                if q.get("alt").is_some_and(|a| a == "media") {
                    if let Some(etag) = headers.get("if-match") {
                        if etag.to_str().unwrap() != file["version"].to_string() {
                            return StatusCode::PRECONDITION_FAILED.into_response();
                        }
                    }
                    if let Some(range) = headers.get("range") {
                        let (a, b) = range
                            .to_str()
                            .unwrap()
                            .strip_prefix("bytes=")
                            .unwrap()
                            .split_once('-')
                            .unwrap();
                        let (a, b) = (a.parse::<usize>().unwrap(), b.parse::<usize>().unwrap());
                        let content = &d.content[id];
                        return (
                            StatusCode::PARTIAL_CONTENT,
                            [("content-range", format!("bytes {a}-{b}/{}", content.len()))],
                            content[a..=b].to_vec(),
                        )
                            .into_response();
                    }
                    d.media_calls += 1;
                    #[cfg(unix)]
                    if let Some(path) = d.symlink_on_media.take() {
                        std::os::unix::fs::symlink("other", path).unwrap();
                    }
                    return d.content[id].clone().into_response();
                }
                return ([("etag", file["version"].to_string())], Json(file.clone()))
                    .into_response();
            }
        }
    }

    // Native Drive v3 resumable upload session initiation.
    if route != path && q.get("uploadType").is_some_and(|t| t == "resumable") {
        if method == Method::PATCH {
            if let Some(etag) = headers.get("if-match") {
                if etag.to_str().unwrap() != d.files[id]["version"].to_string() {
                    return StatusCode::PRECONDITION_FAILED.into_response();
                }
            }
        }
        assert!(headers.contains_key("x-upload-content-type"));
        let total_size: u64 = headers["x-upload-content-length"]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        let meta: Value = serde_json::from_slice(&body).unwrap();
        d.next_session += 1;
        d.resumable_inits += 1;
        let sid = format!("sess{}", d.next_session);
        let location = format!("{}/upload/drive/v3/resumable/{sid}", d.base_url);
        d.sessions.insert(
            sid,
            ResumableSession {
                method: method.clone(),
                target_id: (!id.is_empty()).then(|| id.to_owned()),
                meta,
                total_size,
                buffer: Vec::new(),
                committed_id: None,
            },
        );
        return (StatusCode::OK, [("location", location)]).into_response();
    }

    if method == Method::PATCH {
        if let Some(etag) = headers.get("if-match") {
            if etag.to_str().unwrap() != d.files[id]["version"].to_string() {
                return StatusCode::PRECONDITION_FAILED.into_response();
            }
        }
    }

    let (meta, data) = if route != path {
        assert_eq!(q["uploadType"], "multipart");
        let (meta, bytes) = multipart(&headers, &body);
        (meta, Some(bytes))
    } else {
        (serde_json::from_slice::<Value>(&body).unwrap(), None)
    };
    if d.rate_limit_writes > 0 {
        d.rate_limit_writes -= 1;
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", "0")],
            "rate limited",
        )
            .into_response();
    }
    let written = d.commit_write(&method, id, &meta, data, &q);
    if std::mem::take(&mut d.lose_reply) {
        // The write committed but the client never received the acknowledgement.
        return StatusCode::BAD_GATEWAY.into_response();
    }
    Json(d.files[&written].clone()).into_response()
}

struct Fixture {
    _runtime: tokio::runtime::Runtime,
    temp: tempfile::TempDir,
    root: PathBuf,
    base: String,
    client: Client,
    server: Server,
}
impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("local");
        fs::create_dir(&root).unwrap();
        let server = Server::default();
        server.lock().unwrap().insert(ROOT, "", "My Drive", None);
        let app = Router::new().fallback(drive_api).with_state(server.clone());
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let listener = rt
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        server.lock().unwrap().base_url = base.clone();
        let client = Client::for_test(&base);
        rt.spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            _runtime: rt,
            temp,
            root,
            base,
            client,
            server,
        }
    }
    fn drive(&self) -> std::sync::MutexGuard<'_, Drive> {
        self.server.lock().unwrap()
    }
    fn pass(&self, local: bool, remote: bool) -> Result<()> {
        let w = Workspace::open(&self.root, &self.temp.path().join("state"))?;
        let scope = Scope {
            root_id: ROOT.to_owned(),
            drive_id: None,
        };
        let account = self.client.account_id()?;
        assert_eq!(account, ACCOUNT);
        sync_once(&self.client, &w, &scope, &account, local, remote)
    }
    fn assert_no_pending_download(&self) -> Result<()> {
        let db = rusqlite::Connection::open(self.temp.path().join("state/google-drive.db"))?;
        let pending: i64 = db.query_row("SELECT count(*) FROM journal", [], |r| r.get(0))?;
        assert_eq!(pending, 0);
        for entry in fs::read_dir(self.root.join(cloudsync_base::model::WORK))? {
            let name = entry?.file_name();
            assert!(
                !name.to_string_lossy().starts_with("google-drive-download-"),
                "leaked stage: {name:?}"
            );
        }
        Ok(())
    }
}

#[test]
fn selected_native_trash_member_requires_exact_direct_or_inherited_parent_chain()->Result<()>{
 let f=Fixture::new();
 {
  let mut d=f.drive();
  d.insert("workspace_a",ROOT,"A",None);d.insert("workspace_b",ROOT,"B",None);
  d.insert("deleted_dir","workspace_a","old",None);
  d.insert("inherited","deleted_dir","same.txt",Some(b"nested"));
  d.insert("direct","workspace_a","same.txt",Some(b"direct"));
  d.insert("foreign","workspace_b","same.txt",Some(b"foreign"));
  for id in ["workspace_a","workspace_b"]{d.files.get_mut(id).unwrap()["explicitlyTrashed"]=json!(false);}
  for id in ["deleted_dir","direct","foreign"]{let item=d.bump(id);item["trashed"]=json!(true);item["explicitlyTrashed"]=json!(true);}
  {let item=d.bump("inherited");item["trashed"]=json!(true);item["explicitlyTrashed"]=json!(false);}
 }
 let scope=Scope{root_id:"workspace_a".into(),drive_id:None};
 let version=|id:&str|f.drive().files[id]["version"].as_str().unwrap().to_owned();
 let observed=f.client.observe_native_trash_member(&scope,ACCOUNT,"inherited",&version("inherited"),"deleted_dir")?;
 assert_eq!(observed.first_explicit_trash_id.as_deref(),Some("deleted_dir"));assert_eq!(observed.stored_bytes,Some(6));
 assert_eq!(observed.chain.iter().map(|x|x.object_id.as_str()).collect::<Vec<_>>(),["workspace_a","deleted_dir","inherited"]);
 assert_eq!(observed.chain[2].explicitly_trashed,Some(false));assert!(observed.chain[2].deleted_or_trashed);
 let direct=f.client.observe_native_trash_member(&scope,ACCOUNT,"direct",&version("direct"),"workspace_a")?;
 assert_eq!(direct.first_explicit_trash_id.as_deref(),Some("direct"));
 assert!(f.client.observe_native_trash_member(&scope,ACCOUNT,"foreign",&version("foreign"),"workspace_b").is_err());
 assert!(f.client.observe_native_trash_member(&scope,ACCOUNT,"direct","999","workspace_a").is_err());
 assert!(f.client.observe_native_trash_member(&scope,ACCOUNT,"direct",&version("direct"),"workspace_b").is_err());
 assert!(f.client.observe_native_trash_member(&scope,"other-account","direct",&version("direct"),"workspace_a").is_err());
 // Missing explicit/inherited field must HOLD, never infer direct trash.
 f.drive().files.get_mut("inherited").unwrap().as_object_mut().unwrap().remove("explicitlyTrashed");
 assert!(f.client.observe_native_trash_member(&scope,ACCOUNT,"inherited",&version("inherited"),"deleted_dir").is_err());
 f.drive().files.get_mut("inherited").unwrap()["explicitlyTrashed"]=json!(false);
 // Change the actual ancestor during the bracketed readback.
 f.drive().move_on_nth_get=Some(("deleted_dir".into(),2));
 assert!(f.client.observe_native_trash_member(&scope,ACCOUNT,"inherited",&version("inherited"),"deleted_dir").is_err());
 let d=f.drive();assert_eq!(d.writes,0);assert_eq!(d.media_calls,0);assert_eq!(d.list_calls,0);
 assert_eq!(d.content["inherited"],b"nested");assert_eq!(d.content["direct"],b"direct");assert_eq!(d.content["foreign"],b"foreign");
 Ok(())
}

/// Same account/drive, two distinct selected ordinary workspace roots.
 /// This actual driver advertises native trash but has no scope-qualified
 /// native receipt census/permanent-delete qualification; even a policy
 /// switch back to the old origin must not conjure a clear operation.
#[test]
fn native_recycle_advertisement_cannot_authorize_workspace_empty_trash()->Result<()>{
    use cloudsync_base::remote_recycle as r;
    let f=Fixture::new();
    {
        let mut server=f.drive();
        server.insert("workspace_a",ROOT,"A",None);
        server.insert("workspace_b",ROOT,"B",None);
        server.insert("trashed_a","workspace_a","same.txt",Some(b"A only"));
        server.insert("trashed_b","workspace_b","same.txt",Some(b"B only"));
        for id in ["trashed_a","trashed_b"]{server.bump(id)["trashed"]=json!(true);}
        server.recycle_scope_requests=Some(Vec::new());
    }
    let old=f.drive().files.clone();
    let account=f.client.account_id()?;
    assert_eq!(account,ACCOUNT);
    for(root_id,trash_id)in [("workspace_a","trashed_a"),("workspace_b","trashed_b")]{
        let client=Client::for_test(&f.base);
        let root=client.get(root_id)?;
        let item=client.get(trash_id)?;
        assert!(root.folder()&&!root.trashed&&root.parents==vec![ROOT.to_owned()]);
        assert!(item.trashed&&item.parents==vec![root_id.to_owned()]);
        let adapter=super::store::Drive{client,scope:Scope{root_id:root_id.into(),drive_id:None},account:account.clone(),transforms:None,key_gate:Default::default()};
        let ad=adapter.recycle_advertisement();
        assert_eq!(ad.native_presence,r::NativeRecyclePresence::Present);
        assert_ne!(ad.operations.permanent_delete,r::RecycleOpEvidence::Qualified);
        assert_ne!(ad.operations.purge,r::RecycleOpEvidence::Qualified);
        let scope=*blake3::hash(root_id.as_bytes()).as_bytes(); // fixture label only
        // Attempt old native view, change new-item strategy, then request the
        // old origin again. The actual driver has no scoped qualification at
        // any step, so no inventory preview or destructive dispatch exists.
        for strategy in [r::RecycleStrategy::NativeProvider,r::RecycleStrategy::MoveToOwnedTrash,r::RecycleStrategy::NativeProvider]{
            let status=r::recycle_status_for_strategy(false,scope,ad,None,None,strategy,Some(true),r::RecycleViewOrigin::NativeScopedInventory);
            assert_eq!(status.view,r::RecycleViewOrigin::Unavailable);
            assert!(!status.native_operations.can_purge_scope(true,status.view));
            assert_ne!(status.native_operations.permanent_delete,r::RecycleOpEvidence::Qualified);
            assert_ne!(status.native_operations.restore,r::RecycleOpEvidence::Qualified);
        }
    }
    let server=f.drive();
    assert_eq!(server.files,old);
    assert_eq!(server.content["trashed_a"],b"A only");
    assert_eq!(server.content["trashed_b"],b"B only");
    assert_eq!(server.writes,0);assert_eq!(server.media_calls,0);
    let log=server.recycle_scope_requests.as_ref().unwrap();
    assert!(log.iter().all(|(method,path)|*method==Method::GET&&!path.to_ascii_lowercase().contains("emptytrash")));
    assert_eq!(log.iter().filter(|(_,path)|path.starts_with("/drive/v3/files/")).count(),4);
    Ok(())
}

fn noise(len: usize, seed: u8) -> Vec<u8> {
    let mut bytes = vec![0; len];
    blake3::Hasher::new_keyed(&[seed; 32]).finalize_xof().fill(&mut bytes);
    bytes
}

/// The setting of a workspace and the same codec for the bytes on the service.
fn processor(password: &str) -> Result<(cloudsync_base::storage_transforms::WorkspaceTransforms, wps365_sdk::transform::TransformV2)> {
    use wps365_sdk::transform::{CompressModeV2, TransformConfigV2, TransformV2};
    let options = std::collections::BTreeMap::from([
        ("transform_compress".into(), "gzip".into()),
        ("transform_encrypt".into(), "true".into()),
        ("transform_crypt_password".into(), password.to_owned()),
    ]);
    Ok((
        cloudsync_base::storage_transforms::WorkspaceTransforms::from_config(&options, &Default::default())?.unwrap(),
        TransformV2::new(TransformConfigV2 { encrypt: true, compress: CompressModeV2::Gzip, crypt_password: password.into(), ..Default::default() })?,
    ))
}

fn pass_with(f: &Fixture, transforms: Option<&cloudsync_base::storage_transforms::WorkspaceTransforms>) -> Result<()> {
    let w = Workspace::open(&f.root, &f.temp.path().join("state"))?;
    let scope = Scope { root_id: ROOT.to_owned(), drive_id: None };
    super::sync::sync_with_review_and_transforms(&f.client, &w, &scope, ACCOUNT, transforms, true, true,
        &mut cloudsync_base::sync_decision::Review::default())
}

/// A changed key stops the workspace before anything is transferred.
#[test]
fn a_changed_encryption_key_is_refused_before_any_transfer() -> Result<()> {
    use cloudsync_base::content_key_check::is_mismatch;
    let f = Fixture::new();
    let state = f.temp.path().join("state");
    let open = |password: Option<&str>| -> Result<super::Drive> {
        Ok(super::Drive {
            client: Client::for_test(&f.base),
            scope: Scope { root_id: ROOT.to_owned(), drive_id: None },
            account: ACCOUNT.to_owned(),
            transforms: password.map(processor).transpose()?.map(|(transforms, _)| std::sync::Arc::new(transforms)),
            key_gate: Default::default(),
        })
    };
    fs::write(f.root.join("edited.txt"), b"first version ".repeat(2000))?;
    fs::write(f.root.join("kept.txt"), b"kept ".repeat(2000))?;
    open(Some("synthetic-drive-password"))?.run(&f.root, &state, true, 1, false, false)?;
    assert!(f.drive().content.values().filter(|bytes| bytes.starts_with(wps365_sdk::transform::CRYPT_MAGIC)).count() == 2);
    fs::write(f.root.join("edited.txt"), b"second version, longer ".repeat(2000))?;
    fs::write(f.root.join("new.txt"), b"new ".repeat(2000))?;
    for recorded in [true, false] {
        if !recorded {
            // The state after an upgrade: encrypted files, but no record.
            let db = rusqlite::Connection::open(state.join("state.db"))?;
            db.execute_batch("DROP TABLE content_key; DELETE FROM schema_versions WHERE module='content_key'")?;
        }
        let before = f.drive().content.clone();
        for password in [Some("another-password"), None] {
            // Continuous synchronization ends as well, instead of retrying.
            let error = open(password)?.run(&f.root, &state, false, 1, false, false).expect_err("another key");
            assert!(is_mismatch(&error), "{password:?}, recorded {recorded}: {error:#}");
            assert!(f.drive().content == before, "{password:?}, recorded {recorded}: the service changed");
        }
    }
    open(Some("synthetic-drive-password"))?.run(&f.root, &state, true, 1, false, false)?;
    let (_, codec) = processor("synthetic-drive-password")?;
    let mut stored = f.drive().content.values().map(|bytes| codec.decode_bytes(bytes)).collect::<Result<Vec<_>>>()?;
    stored.sort();
    assert_eq!(stored, [b"kept ".repeat(2000), b"new ".repeat(2000), b"second version, longer ".repeat(2000)]);
    let mut accepted = open(Some("another-password"))?;
    accepted.accept_encryption_key();
    accepted.run(&f.root, &state, true, 1, false, false)?;
    Ok(())
}

/// The limit leaves room for the decoded file and nothing else: not for the
/// stored bytes, not for a second decoded copy.
#[cfg(debug_assertions)]
#[test]
fn a_processed_download_writes_the_file_only_once() -> Result<()> {
    use cloudsync_transfer_io::fault::{arm, Fault};
    let (transforms, codec) = processor("synthetic-drive-password")?;
    let compressed = wps365_sdk::transform::TransformV2::new(wps365_sdk::transform::TransformConfigV2 {
        compress: wps365_sdk::transform::CompressModeV2::Zstd, ..Default::default()
    })?;
    let payload = noise(300_000, 1).repeat(2);
    for (transforms, stored) in [(Some(&transforms), codec.encode_bytes(&payload)?), (None, compressed.encode_bytes(&payload)?), (None, payload.clone())] {
        let f = Fixture::new();
        f.drive().insert("a", ROOT, "report.bin", Some(&stored));
        let disk = arm(&f.root, Fault::Full(payload.len() as u64));
        pass_with(&f, transforms)?;
        assert_eq!(disk.hits(), 0);
        assert!(fs::read(f.root.join("report.bin"))? == payload);
    }
    Ok(())
}

#[cfg(debug_assertions)]
#[test]
fn a_disk_fault_keeps_the_old_file_and_a_retry_succeeds() -> Result<()> {
    use cloudsync_transfer_io::fault::{arm, Fault};
    let (transforms, codec) = processor("synthetic-drive-password")?;
    for transforms in [None, Some(&transforms)] {
        let stored = |bytes: &[u8]| if transforms.is_some() { codec.encode_bytes(bytes) } else { Ok(bytes.to_vec()) };
        let f = Fixture::new();
        let mut old = noise(600_000, 3);
        f.drive().insert("a", ROOT, "report.bin", Some(&stored(&old)?));
        pass_with(&f, transforms)?;
        for (seed, fault) in [(4, Fault::Full(200_000)), (5, Fault::NoProgress), (6, Fault::Sync)] {
            let new = noise(600_000, seed);
            let added = f.root.join(format!("new {seed}.bin"));
            f.drive().edit("a", &stored(&new)?);
            f.drive().insert(&format!("new{seed}"), ROOT, &format!("new {seed}.bin"), Some(&stored(&new)?));
            let disk = arm(&f.root, fault);
            let error = pass_with(&f, transforms).expect_err("a disk fault must be reported");
            assert!(disk.hits() > 0, "{fault:?} {error:#}");
            assert!(fs::read(f.root.join("report.bin"))? == old, "{fault:?} damaged the old file");
            assert!(!added.exists(), "{fault:?} left a partial file");
            f.assert_no_pending_download()?;
            drop(disk);
            pass_with(&f, transforms)?;
            assert!(fs::read(f.root.join("report.bin"))? == new);
            assert!(fs::read(added)? == new);
            old = new;
        }
        let new = noise(600_000, 7);
        f.drive().edit("a", &stored(&new)?);
        let disk = arm(&f.root, Fault::Short);
        pass_with(&f, transforms)?;
        assert!(disk.hits() > 0);
        assert!(fs::read(f.root.join("report.bin"))? == new);
    }
    Ok(())
}

#[test]
fn a_download_without_the_right_key_keeps_the_old_file() -> Result<()> {
    let (_, codec) = processor("synthetic-drive-password")?;
    let (wrong, _) = processor("another-password")?;
    for (transforms, message) in [(None, "requires decryption key"), (Some(&wrong), "")] {
        let f = Fixture::new();
        f.drive().insert("a", ROOT, "report.bin", Some(b"old"));
        pass_with(&f, transforms)?;
        f.drive().edit("a", &codec.encode_bytes(&noise(100_000, 8))?);
        let error = pass_with(&f, transforms).expect_err("the key is missing or wrong");
        assert!(format!("{error:#}").contains(message), "{error:#}");
        assert_eq!(fs::read(f.root.join("report.bin"))?, b"old");
        f.assert_no_pending_download()?;
    }
    Ok(())
}

/// A change of the same size that could not be stored is still missing. It must
/// come again, and a later local edit must not replace it.
#[cfg(debug_assertions)]
#[test]
fn a_same_size_change_that_failed_locally_is_not_taken_as_received() -> Result<()> {
    use cloudsync_transfer_io::fault::{arm, Fault};
    // None: on Windows another program holds the file open.
    for fault in [Some(Fault::Full(0)), Some(Fault::Sync), None] {
        if fault.is_none() && !cfg!(windows) { continue; }
        for edited in [false, true] {
            let f = Fixture::new();
            f.drive().insert("note", ROOT, "note.txt", Some(b"old!"));
            f.pass(true, true)?;
            f.drive().edit("note", b"new!");
            {
                #[cfg(windows)]
                let _held = fault.is_none().then(|| cloudsync_transfer_io::fault::hold_open(&f.root.join("note.txt"))).transpose()?;
                let disk = fault.map(|fault| arm(&f.root, fault));
                let failed = f.pass(true, true);
                assert!(failed.is_err(), "{fault:?} must be reported");
                assert!(disk.is_none_or(|disk| disk.hits() > 0), "{fault:?} did not happen: {failed:?}");
                assert_eq!(fs::read(f.root.join("note.txt"))?, b"old!");
            }
            // A publication that another program refused stays in the journal.
            if fault.is_some() { f.assert_no_pending_download()?; }
            if !edited {
                f.pass(true, true)?;
                assert_eq!(fs::read(f.root.join("note.txt"))?, b"new!");
                continue;
            }
            fs::write(f.root.join("note.txt"), b"mine")?;
            let error = f.pass(true, true).expect_err("the conflict must be shown");
            assert!(format!("{error:#}").contains("both versions retained"), "{error:#}");
            assert_eq!(fs::read(f.root.join("note.txt"))?, b"mine");
            assert_eq!(f.drive().content["note"], b"new!");
        }
    }
    Ok(())
}

#[cfg(windows)]
#[test]
fn occupied_leaf_defers_without_false_delete_and_healthy_upload_continues() -> Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    let f = Fixture::new();
    f.drive().insert("busy", ROOT, "busy.bin", Some(b"original"));
    f.pass(true, true)?;
    let lock = fs::OpenOptions::new().read(true).share_mode(0).open(f.root.join("busy.bin"))?;
    fs::write(f.root.join("healthy.bin"), b"healthy new bytes")?;
    let pending = f.pass(true, true).expect_err("the occupied leaf must remain pending");
    assert!(cloudsync_base::upload_source::is_deferred(pending.as_ref()));
    {
        let drive = f.drive();
        assert_eq!(drive.content["busy"], b"original");
        assert_eq!(drive.files["busy"]["trashed"], false);
        let id = drive.id("healthy.bin");
        assert_eq!(drive.content[&id], b"healthy new bytes");
    }
    drop(lock);
    f.pass(true,true)?;
    assert_eq!(f.drive().content["busy"], b"original");
    assert_eq!(fs::read(f.root.join("busy.bin"))?, b"original");
    Ok(())
}

#[test]
fn transformed_drive_resumable_replays_partial_ack_and_decodes_exact_bytes() -> Result<()> {
    use wps365_sdk::transform::{TransformConfigV2, TransformV2};
    let mut f = Fixture::new();
    f.client.set_resumable_params(1024, 1024);
    f.drive().partial_commit_cap = Some(600);
    f.drive().faults.push_back(InjectedFault {
        path_prefix:"/upload/drive/v3/resumable/".into(), method:Some(Method::PUT),
        status:StatusCode::SERVICE_UNAVAILABLE, headers:vec![("retry-after".into(),"0".into())], body:String::new(),
    });
    let payload: Vec<u8> = (0..3500u32).map(|n| (n%251) as u8).collect();
    fs::write(f.root.join("payload.bin"), &payload)?;
    let options = std::collections::BTreeMap::from([
        ("transform_encrypt".into(),"true".into()),
        ("transform_crypt_password".into(),"synthetic-drive-password".into()),
    ]);
    let transforms = cloudsync_base::storage_transforms::WorkspaceTransforms::from_config(&options, &Default::default())?.unwrap();
    let w = Workspace::open(&f.root,&f.temp.path().join("state"))?;
    let scope = Scope { root_id:ROOT.to_owned(), drive_id:None };
    super::sync::sync_with_review_and_transforms(&f.client,&w,&scope,ACCOUNT,Some(&transforms),false,false,
        &mut cloudsync_base::sync_decision::Review::default())?;
    let wire = {
        let drive = f.drive();
        assert_eq!(drive.resumable_inits,1);
        assert!(drive.resumable_puts>=4);
        assert_eq!(drive.resumable_probes,1);
        drive.content[&drive.id("payload.bin")].clone()
    };
    assert!(wire.starts_with(wps365_sdk::transform::CRYPT_MAGIC));
    let tx=TransformV2::new(TransformConfigV2 {encrypt:true,crypt_password:"synthetic-drive-password".into(),..Default::default()})?;
    assert_eq!(tx.decode_bytes(&wire)?,payload);
    assert_eq!(fs::read(f.root.join("payload.bin"))?,payload);
    Ok(())
}

#[cfg(windows)]
#[test]
fn transformed_drive_download_64mib_uses_one_final_stage_and_same_inode()->Result<()>{transformed_drive_download_at_size(64,25)}
#[cfg(windows)]
#[test]
#[ignore = "explicit production-scale 512 MiB acceptance; excluded from routine unit tests"]
fn transformed_drive_download_512mib_uses_one_final_stage_and_same_inode()->Result<()>{transformed_drive_download_at_size(512,64)}
#[cfg(windows)]
fn transformed_drive_download_at_size(mib:usize,min_wire_mib:usize)->Result<()>{
    use std::sync::atomic::{AtomicBool,AtomicUsize,Ordering};
    use wps365_sdk::transform::{CompressModeV2,TransformConfigV2,TransformV2};
    let f=Fixture::new();
    let path="large-transform.bin";
    let options=BTreeMap::from([
        ("transform_compress".into(),"zstd".into()),
        ("transform_encrypt".into(),"true".into()),
        ("transform_crypt_password".into(),"gd-512-synthetic-password".into()),
    ]);
    let tx=cloudsync_base::storage_transforms::WorkspaceTransforms::from_config(&options,&Default::default())?.unwrap();
    let mut plain=vec![0u8;mib*1024*1024];
    let mut random=0xd1b54a32d192ed03u64;
    for (i,chunk) in plain.chunks_mut(1024*1024).enumerate(){
        if i%2!=0{for cell in chunk.chunks_exact_mut(8){
            random^=random<<13;random^=random>>7;random^=random<<17;
            cell.copy_from_slice(&random.to_le_bytes());
        }}
    }
    let digest=blake3::hash(&plain).to_hex().to_string();
    let wire=TransformV2::new(TransformConfigV2{encrypt:true,compress:CompressModeV2::Zstd,
        crypt_password:"gd-512-synthetic-password".into(),..Default::default()})?.encode_bytes(&plain)?;
    assert!(wire.len()>min_wire_mib*1024*1024&&wire.len()<plain.len(),"fixture requires large stored and logical bodies");
    drop(plain);
    f.drive().insert("large-transform",ROOT,path,Some(&wire));drop(wire);
    let w=Workspace::open(&f.root,&f.temp.path().join("state"))?;
    let stop=Arc::new(AtomicBool::new(false));let peak=Arc::new(AtomicUsize::new(0));
    let keys=Arc::new(std::sync::Mutex::new(std::collections::BTreeSet::new()));
    let (s,p,k)=(stop.clone(),peak.clone(),keys.clone());let work=w.work.clone();
    let monitor=std::thread::spawn(move||{
        while !s.load(Ordering::Acquire){
            let mut large=0;
            if let Ok(entries)=fs::read_dir(&work){for e in entries.flatten(){
                if !e.file_name().to_string_lossy().starts_with("google-drive-download-"){continue}
                let Ok(md)=e.metadata() else{continue};
                if md.is_file()&&md.len()>8*1024*1024{
                    large+=1;
                    let key=cloudsync_base::model::file_key(&e.path(),&md);
                    if !key.is_empty(){k.lock().unwrap().insert(key);}
                }
            }}
            p.fetch_max(large,Ordering::Relaxed);
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    let scope=Scope{root_id:ROOT.into(),drive_id:None};
    let result=super::sync::sync_with_review_and_transforms(&f.client,&w,&scope,ACCOUNT,Some(&tx),false,false,
        &mut cloudsync_base::sync_decision::Review::default());
    stop.store(true,Ordering::Release);monitor.join().unwrap();result?;
    assert_eq!(peak.load(Ordering::Acquire),1,"observe exactly one large unpublished stage");
    let final_entry=w.inspect(path,None,true)?;
    assert_eq!(final_entry.size,(mib as u64)*1024*1024);
    assert_eq!(final_entry.hash,digest);
    assert!(!final_entry.file_key.is_empty()&&keys.lock().unwrap().contains(&final_entry.file_key),
        "published final name must be the exact observed native stage inode");
    assert!(fs::read_dir(&w.work)?.all(|e|!e.unwrap().file_name().to_string_lossy().starts_with("google-drive-download-")));
    Ok(())
}

#[cfg(windows)]
#[test]
fn native_existing_transformed_download_64mib_retains_old_inode_and_projects()->Result<()>{native_existing_transformed_download_at_size(64,25)}
#[cfg(windows)]
#[test]
#[ignore = "explicit production-scale 512 MiB acceptance; excluded from routine unit tests"]
fn native_existing_transformed_download_512mib_retains_old_inode_and_projects()->Result<()>{native_existing_transformed_download_at_size(512,64)}
#[cfg(windows)]
fn native_existing_transformed_download_at_size(mib:usize,min_wire_mib:usize)->Result<()>{
    use std::sync::atomic::{AtomicBool,AtomicUsize,Ordering};
    use wps365_sdk::transform::{CompressModeV2,TransformConfigV2,TransformV2};
    use cloudsync_base::{managed_local_security as sec,owned_workspace_state::open_owned_workspace_state};
    let f=Fixture::new();let path="replacement-large.bin";
    let password="gd-native-owned-512-fixture";
    let options=BTreeMap::from([
        ("transform_compress".into(),"zstd".into()),
        ("transform_encrypt".into(),"true".into()),
        ("transform_crypt_password".into(),password.into())]);
    let tx=cloudsync_base::storage_transforms::WorkspaceTransforms::from_config(&options,&Default::default())?.unwrap();
    let transform=TransformV2::new(TransformConfigV2{encrypt:true,compress:CompressModeV2::Zstd,
        crypt_password:password.into(),..Default::default()})?;
    let old=vec![0x11u8;mib*1024*1024];let old_b3=blake3::hash(&old).to_hex().to_string();
    let old_wire=transform.encode_bytes(&old)?;drop(old);
    f.drive().insert("large-replacement",ROOT,path,Some(&old_wire));drop(old_wire);
    let w=Workspace::open(&f.root,&f.temp.path().join("state"))?;
    let scope=Scope{root_id:ROOT.into(),drive_id:None};
    let pass=||super::sync::sync_with_review_and_transforms(&f.client,&w,&scope,ACCOUNT,Some(&tx),false,false,
        &mut cloudsync_base::sync_decision::Review::default());
    pass()?;
    let old_entry=w.inspect(path,None,true)?;
    assert_eq!(old_entry.size,(mib as u64)*1024*1024);assert_eq!(old_entry.hash,old_b3);
    let old_file=cloudsync_base::model::open_history_read(&w.path(path)?)?;
    let old_id=sec::full_file_identity_handle(&old_file)?;let old_acl=sec::acl_fingerprint_handle(&old_file)?;
    drop(old_file);
    let mut plain=vec![0u8;mib*1024*1024];
    let mut random=0xd1b54a32d192ed03u64;
    for(i,chunk)in plain.chunks_mut(1024*1024).enumerate(){if i%2!=0{
        for cell in chunk.chunks_exact_mut(8){random^=random<<13;random^=random>>7;random^=random<<17;cell.copy_from_slice(&random.to_le_bytes());}
    }}
    let digest=blake3::hash(&plain).to_hex().to_string();
    let wire=transform.encode_bytes(&plain)?;assert!(wire.len()>min_wire_mib*1024*1024&&wire.len()<plain.len());drop(plain);
    let wire_len=wire.len() as u64;
    f.drive().edit("large-replacement",&wire);drop(wire);
    let stop=Arc::new(AtomicBool::new(false));let peak=Arc::new(AtomicUsize::new(0));
    let(s,p)=(stop.clone(),peak.clone());let root=w.root.clone();let work=w.work.clone();
    let watch=std::thread::spawn(move||{
        while !s.load(Ordering::Acquire){
            let candidates=fs::read_dir(&root).into_iter().flatten().flatten()
                .filter(|e|e.file_name().to_string_lossy().starts_with(".cloudsync-localapply-stage-")).count();
            let extra=fs::read_dir(&work).into_iter().flatten().flatten()
                .filter(|e|e.file_name().to_string_lossy().starts_with("google-drive-download-")).count();
            p.fetch_max(candidates+extra,Ordering::Relaxed);
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    let result=pass();stop.store(true,Ordering::Release);watch.join().unwrap();result?;
    assert_eq!(peak.load(Ordering::Acquire),1,"observe sole new candidate; no additional wire/final stage");
    let dest=w.path(path)?;let final_entry=w.inspect(path,None,true)?;
    assert_eq!(final_entry.size,(mib as u64)*1024*1024);assert_eq!(final_entry.hash,digest);
    let final_file=cloudsync_base::model::open_history_read(&dest)?;
    let final_id=sec::full_file_identity_handle(&final_file)?;
    assert_ne!(old_id,final_id);assert_eq!(sec::acl_fingerprint_handle(&final_file)?,old_acl);
    drop(final_file);
    let conn=open_owned_workspace_state(&w,false)?.context("actual shared state unavailable")?;
    let(scope_id,phase,bound_raw,receipt_raw,receipt_digest,projection):(String,i64,Vec<u8>,Vec<u8>,String,String)=conn.query_row(
        "SELECT scope,phase,bound,receipt,receipt_b3,projection FROM native_replacement_intent WHERE target=?1",[path],
        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?)))?;
    assert_eq!(phase,8);assert_eq!(blake3::hash(&receipt_raw).to_hex().as_str(),receipt_digest);
    let bound:Value=serde_json::from_slice(&bound_raw)?;let receipt:Value=serde_json::from_slice(&receipt_raw)?;
    assert_eq!(bound["physical"],final_id);assert_eq!(receipt["new_visible"]["full_id"],final_id);
    assert_eq!(receipt["old_archived"]["full_id"],old_id);
    let archive=w.work.join(receipt["old_history_leaf"].as_str().context("archive receipt leaf")?);
    let old_file=cloudsync_base::model::open_history_read(&archive)?;
    assert_eq!(sec::full_file_identity_handle(&old_file)?,old_id);
    let bytes=cloudsync_base::ordinary_file::copy_checked(&mut cloudsync_transfer_io::file::input(&old_file)?,&mut std::io::sink(),old_entry.size)?;
    assert_eq!(bytes.digest,old_b3);assert_eq!(bytes.size,old_entry.size);drop(old_file);
    let index=super::index::Index::open(&w,&scope,ACCOUNT)?;
    assert_eq!(index.native_replacement_scope(&w)?,scope_id);
    let raw=index.native_prior_raw(path)?.context("actual projected baseline missing")?;
    let row:Record=serde_json::from_str(&raw)?;
    assert_eq!(row.local,final_entry);assert_eq!(row.remote.size.as_deref().unwrap().parse::<u64>()?,wire_len);
    assert_eq!(row.stored_codec.as_deref(),Some("zstd+crypt"));
    assert_eq!(projection,blake3::hash(raw.as_bytes()).to_hex().to_string());
    assert!(fs::read_dir(&w.root)?.all(|e|!e.unwrap().file_name().to_string_lossy().starts_with(".cloudsync-localapply-")));
    f.assert_no_pending_download()?;
    Ok(())
}

#[cfg(windows)]
#[test]
fn native_existing_download_phase7_restart_projects_without_media_replay()->Result<()>{
    use cloudsync_base::owned_workspace_state::open_owned_workspace_state;
    let f=Fixture::new();let path="phase7.bin";
    f.drive().insert("phase7",ROOT,path,Some(b"original"));
    f.pass(false,false)?;
    f.drive().edit("phase7",b"changed remote body");
    let scope=Scope{root_id:ROOT.into(),drive_id:None};
    {
        let w=Workspace::open(&f.root,&f.temp.path().join("state"))?;
        let index=super::index::Index::open(&w,&scope,ACCOUNT)?;
        let binding=index.native_replacement_scope(&w)?;
        let old=w.inspect(path,None,true)?;let prior=index.native_prior_raw(path)?.unwrap();
        let item=f.client.get("phase7")?;
        // Real worker-side common native commit, deliberately interrupt
        // before the owning coordinator's actual baseline transaction.
        let(received,_,_,_)=super::native_replace::receive_existing(&f.client,&w,&scope,&binding,
            path,&old,&item,Some(&prior),None,None,&||{
                let current=f.client.get("phase7")?;
                ensure!(current.same(&item),"fixture selected version changed");
                let rows=f.client.children(&scope,ROOT)?;
                ensure!(rows.iter().filter(|r|r.name==path&&r.same(&item)).count()==1,"fixture selected listing changed");
                Ok(())
            })?;
        assert!(matches!(received,super::native_replace::Received::Pending(_)));
        let conn=open_owned_workspace_state(&w,false)?.unwrap();
        assert_eq!(conn.query_row("SELECT phase FROM native_replacement_intent WHERE target=?1",[path],|r|r.get::<_,i64>(0))?,7);
        assert_eq!(index.native_prior_raw(path)?.as_deref(),Some(prior.as_str()));
    }
    let calls=f.drive().media_calls;
    f.pass(false,false)?;
    assert_eq!(f.drive().media_calls,calls,"positive native receipt must not replay payload");
    assert_eq!(fs::read(f.root.join(path))?,b"changed remote body");
    let w=Workspace::open(&f.root,&f.temp.path().join("state"))?;
    let conn=open_owned_workspace_state(&w,false)?.unwrap();
    assert_eq!(conn.query_row("SELECT phase FROM native_replacement_intent WHERE target=?1",[path],|r|r.get::<_,i64>(0))?,8);
    Ok(())
}

#[cfg(windows)]
#[test]
fn native_existing_download_newer_remote_holds_receipt_but_healthy_sibling_uploads()->Result<()>{
    use cloudsync_base::owned_workspace_state::open_owned_workspace_state;
    let f=Fixture::new();let path="pending.bin";
    f.drive().insert("pending",ROOT,path,Some(b"original"));
    f.pass(false,false)?;
    f.drive().edit("pending",b"confirmed downloaded version");
    let scope=Scope{root_id:ROOT.into(),drive_id:None};
    {
        let w=Workspace::open(&f.root,&f.temp.path().join("state"))?;
        let index=super::index::Index::open(&w,&scope,ACCOUNT)?;
        let binding=index.native_replacement_scope(&w)?;
        let old=w.inspect(path,None,true)?;let prior=index.native_prior_raw(path)?.unwrap();
        let item=f.client.get("pending")?;
        let(received,_,_,_)=super::native_replace::receive_existing(&f.client,&w,&scope,&binding,
            path,&old,&item,Some(&prior),None,None,&||{
                ensure!(f.client.get("pending")?.same(&item),"fixture selected version changed");
                ensure!(f.client.children(&scope,ROOT)?.iter().filter(|r|r.name==path&&r.same(&item)).count()==1,
                    "fixture actual selected listing changed");
                Ok(())
            })?;
        assert!(matches!(received,super::native_replace::Received::Pending(_)));
    }
    f.drive().edit("pending",b"newer remote must remain untouched");
    fs::write(f.root.join("healthy.bin"),b"independent sibling")?;
    let(calls,writes)={let d=f.drive();(d.media_calls,d.writes)};
    let error=f.pass(false,false).expect_err("superseded native receipt must remain held");
    assert!(error.is::<cloudsync_base::native_replacement_journal::PendingReplacementOverlap>());
    {
        let d=f.drive();
        assert_eq!(d.media_calls,calls,"unknown positive receipt must not replay download");
        assert_eq!(d.writes,writes+1,"independent healthy sibling must still commit");
        assert_eq!(d.content[&d.id("healthy.bin")],b"independent sibling");
        assert_eq!(d.content["pending"],b"newer remote must remain untouched");
    }
    assert_eq!(fs::read(f.root.join(path))?,b"confirmed downloaded version");
    let w=Workspace::open(&f.root,&f.temp.path().join("state"))?;
    let conn=open_owned_workspace_state(&w,false)?.unwrap();
    assert_eq!(conn.query_row("SELECT phase FROM native_replacement_intent WHERE target=?1",[path],|r|r.get::<_,i64>(0))?,7);
    Ok(())
}

#[cfg(windows)]
#[test]
fn native_existing_download_busy_projection_keeps_receipt_and_healthy_sibling()->Result<()>{
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE};
    use cloudsync_base::owned_workspace_state::open_owned_workspace_state;
    let f=Fixture::new();let path="busy-projection.bin";
    f.drive().insert("busy-projection",ROOT,path,Some(b"original"));
    f.pass(false,false)?;
    f.drive().edit("busy-projection",b"confirmed downloaded version");
    let scope=Scope{root_id:ROOT.into(),drive_id:None};
    {
        let w=Workspace::open(&f.root,&f.temp.path().join("state"))?;
        let index=super::index::Index::open(&w,&scope,ACCOUNT)?;
        let binding=index.native_replacement_scope(&w)?;
        let old=w.inspect(path,None,true)?;let prior=index.native_prior_raw(path)?.unwrap();
        let item=f.client.get("busy-projection")?;
        let(received,_,_,_)=super::native_replace::receive_existing(&f.client,&w,&scope,&binding,
            path,&old,&item,Some(&prior),None,None,&||{
                ensure!(f.client.get("busy-projection")?.same(&item),"fixture selected version changed");
                ensure!(f.client.children(&scope,ROOT)?.iter().filter(|r|r.name==path&&r.same(&item)).count()==1,
                    "fixture actual selected listing changed");
                Ok(())
            })?;
        assert!(matches!(received,super::native_replace::Received::Pending(_)));
    }
    // Actual NTFS share violation at the short phase7 no-write fence:
    // ordinary scans can still share this handle; projection cannot.
    let held=fs::OpenOptions::new().write(true)
        .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE).open(f.root.join(path))?;
    fs::write(f.root.join("healthy-busy.bin"),b"independent sibling")?;
    let(calls,writes)={let d=f.drive();(d.media_calls,d.writes)};
    let error=f.pass(false,false).expect_err("busy native receipt must remain held");
    assert!(error.is::<cloudsync_base::native_replacement_journal::PendingReplacementOverlap>(),"{error:#}");
    {
        let d=f.drive();
        assert_eq!(d.media_calls,calls,"busy positive receipt must not replay download");
        assert_eq!(d.writes,writes+1,"independent healthy sibling must still commit");
        assert_eq!(d.content[&d.id("healthy-busy.bin")],b"independent sibling");
    }
    assert_eq!(fs::read(f.root.join(path))?,b"confirmed downloaded version");
    {
        let w=Workspace::open(&f.root,&f.temp.path().join("state"))?;
        let conn=open_owned_workspace_state(&w,false)?.unwrap();
        assert_eq!(conn.query_row("SELECT phase FROM native_replacement_intent WHERE target=?1",[path],|r|r.get::<_,i64>(0))?,7);
    }
    drop(held);
    f.pass(false,false)?;
    assert_eq!(f.drive().media_calls,calls,"released exact receipt settles without payload replay");
    let w=Workspace::open(&f.root,&f.temp.path().join("state"))?;
    let conn=open_owned_workspace_state(&w,false)?.unwrap();
    assert_eq!(conn.query_row("SELECT phase FROM native_replacement_intent WHERE target=?1",[path],|r|r.get::<_,i64>(0))?,8);
    Ok(())
}

#[test]
fn multipart_local_digest_failure_preserves_typed_deferred_across_redaction() -> Result<()> {
    let f = Fixture::new();
    let local = f.root.join("planned.bin");
    fs::write(&local,b"actual")?;
    let held = cloudsync_base::upload_source::StableUploadSource::open(&local)?;
    let source = super::writes::UploadSource::from_stable(held,blake3::hash(b"stale!").to_hex().to_string());
    let id = f.client.generate_id()?;
    let result = f.client.upload(&id,ROOT,"planned.bin",None,source,6,None);
    let error = result.expect_err("wrong source digest must stop multipart before completion");
    assert!(cloudsync_base::upload_source::is_deferred(error.as_ref()), "typed local evidence survives redacted HTTP failure");
    assert!(!f.drive().files.contains_key(&id));
    Ok(())
}

#[test]
fn folders_binary_transfers_and_updates_keep_ids_across_restarts() -> Result<()> {
    let f = Fixture::new();
    let source = f.root.join("local/a.bin");
    let target = f.root.join("remote/b.bin");
    fs::create_dir(f.root.join("local"))?;
    fs::write(&source, b"\0\xff\r\n")?;
    f.drive().insert("folder2", ROOT, "remote", None);
    f.drive()
        .insert("file1", "folder2", "b.bin", Some(b"from Drive"));
    f.pass(false, false)?;
    let created = f.drive().id("a.bin");
    {
        let d = f.drive();
        assert_eq!(d.files[&created]["parents"][0], d.id("local"));
        assert_eq!(d.content[&created], b"\0\xff\r\n");
        assert_eq!(fs::read(&target)?, b"from Drive");
    }
    fs::write(&source, b"")?;
    f.drive().edit("file1", b"remote edit");
    f.pass(false, false)?;
    assert!(f.drive().content[&created].is_empty());
    assert_eq!(fs::read(&target)?, b"remote edit");
    let writes = f.drive().writes;
    f.pass(false, false)?;
    assert_eq!(f.drive().writes, writes, "unchanged pass wrote to Drive");
    Ok(())
}

#[test]
fn moves_in_either_direction_preserve_the_original_drive_file() -> Result<()> {
    let f = Fixture::new();
    f.drive().insert("folder2", ROOT, "dir", None);
    f.drive().insert("file1", ROOT, "original", Some(b"data"));
    f.pass(false, false)?;
    fs::rename(f.root.join("original"), f.root.join("dir/moved"))?;
    f.pass(false, false)?;
    {
        let mut d = f.drive();
        assert_eq!(d.files["file1"]["name"], "moved");
        assert_eq!(d.files["file1"]["parents"][0], "folder2");
        assert_eq!(d.writes, 1);
        let meta = d.bump("file1");
        meta["name"] = json!("back");
        meta["parents"] = json!([ROOT]);
    }
    f.pass(false, false)?;
    assert!(!f.root.join("dir/moved").exists());
    assert_eq!(fs::read(f.root.join("back"))?, b"data");
    assert_eq!(f.drive().writes, 1);
    Ok(())
}

#[test]
fn trash_requires_opt_in_and_missing_access_does_not_delete_locally() -> Result<()> {
    let f = Fixture::new();
    f.drive().insert("file1", ROOT, "a", Some(b"a"));
    f.drive().insert("file2", ROOT, "b", Some(b"b"));
    f.pass(false, false)?;
    fs::remove_file(f.root.join("a"))?;
    f.drive().bump("file2")["trashed"] = json!(true);
    f.pass(false, false)?;
    assert_eq!(f.drive().files["file1"]["trashed"], false);
    assert_eq!(fs::read(f.root.join("b"))?, b"b");
    f.pass(true, true)?;
    assert_eq!(f.drive().files["file1"]["trashed"], true);
    assert!(!f.root.join("b").exists());
    f.drive().insert("file3", ROOT, "c", Some(b"keep"));
    f.pass(true, true)?;
    f.drive().files.remove("file3");
    assert!(f.pass(true, true).is_err());
    assert_eq!(fs::read(f.root.join("c"))?, b"keep");
    Ok(())
}

#[test]
fn concurrent_edits_are_not_overwritten() -> Result<()> {
    let f = Fixture::new();
    f.drive().insert("file1", ROOT, "a", Some(b"initial"));
    f.pass(false, false)?;
    fs::write(f.root.join("a"), b"mine")?;
    f.drive().edit("file1", b"theirs");
    for _ in 0..2 {
        assert!(f.pass(true, true).is_err());
        assert_eq!(f.drive().writes, 0);
        assert_eq!(fs::read(f.root.join("a"))?, b"mine");
        assert_eq!(f.drive().content["file1"], b"theirs");
    }
    Ok(())
}

#[test]
fn incomplete_and_ambiguous_listings_abort_before_mutations() -> Result<()> {
    let f = Fixture::new();
    fs::write(f.root.join("upload"), b"local")?;
    f.drive().insert("file1", ROOT, "same", Some(b"a"));
    f.drive().incomplete = true;
    assert!(f.pass(true, true).is_err());
    f.drive().incomplete = false;
    f.drive().insert("file2", ROOT, "same", Some(b"b"));
    assert!(f.pass(true, true).is_err());
    assert_eq!(f.drive().writes, 0);
    assert!(!f.root.join("same").exists());
    Ok(())
}

#[test]
fn shared_drive_listing_stays_in_the_selected_drive() -> Result<()> {
    let f = Fixture::new();
    {
        let mut drive = f.drive();
        drive.insert("file1", ROOT, "shared", Some(b"binary"));
        for meta in drive.files.values_mut() {
            meta["driveId"] = json!("shared-drive");
        }
    }
    let mut scope = Scope {
        root_id: ROOT.into(),
        drive_id: Some("shared-drive".into()),
    };
    assert_eq!(f.client.list_tree(&scope)?["shared"].id, "file1");
    scope.drive_id = None;
    assert!(f.client.list_tree(&scope).is_err());
    Ok(())
}

#[test]
fn corrupt_media_is_never_published_and_can_be_retried() -> Result<()> {
    let f = Fixture::new();
    f.drive().insert("file1", ROOT, "blob", Some(b"old"));
    f.pass(false, false)?;
    f.drive().edit("file1", b"new");
    f.drive().content.insert("file1".into(), b"bad".to_vec());
    assert!(f.pass(false, false).is_err());
    assert_eq!(fs::read(f.root.join("blob"))?, b"old");
    f.drive().content.insert("file1".into(), b"new".to_vec());
    f.pass(false, false)?;
    assert_eq!(fs::read(f.root.join("blob"))?, b"new");
    assert_eq!(f.drive().writes, 0);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn download_rejects_overlong_leaf_before_transfer_on_every_pass() -> Result<()> {
    let f = Fixture::new();
    let name = "文".repeat(90);
    f.drive().insert("file1", ROOT, "a.txt", Some(b"sibling"));
    f.drive().insert("file2", ROOT, &name, Some(b"unpublishable"));
    for _ in 0..2 {
        let err = f.pass(false, false).unwrap_err();
        assert_eq!(err.to_string(), format!("Google Drive sync at {name}"));
        assert_eq!(
            err.downcast_ref::<std::io::Error>().unwrap().raw_os_error(),
            Some(libc::ENAMETOOLONG)
        );
        assert_eq!(fs::read(f.root.join("a.txt"))?, b"sibling");
        f.assert_no_pending_download()?;
        assert_eq!(f.drive().media_calls, 1, "only the sibling should transfer");
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn download_cleans_stage_when_destination_inspection_fails_after_transfer() -> Result<()> {
    let f = Fixture::new();
    f.drive().insert("file1", ROOT, "blob", Some(b"data"));
    f.drive().symlink_on_media = Some(f.root.join("blob"));
    let err = f.pass(false, false).unwrap_err();
    assert!(format!("{err:#}").contains("inspect symbolic link by its projected name"));
    assert_eq!(f.drive().media_calls, 1);
    f.assert_no_pending_download()
}

#[test]
fn download_cleans_stage_when_child_recheck_fails() -> Result<()> {
    let f = Fixture::new();
    f.pass(false, false)?;
    f.drive().insert("file1", ROOT, "blob", Some(b"data"));
    // The change cursor supplies the file; only the post-transfer check lists children.
    f.drive().incomplete = true;
    let err = f.pass(false, false).unwrap_err();
    assert!(format!("{err:#}").contains("incomplete Google Drive listing"));
    assert_eq!(f.drive().media_calls, 1);
    f.assert_no_pending_download()
}

#[test]
fn lost_create_response_does_not_create_a_duplicate_after_restart() -> Result<()> {
    let f = Fixture::new();
    fs::write(f.root.join("new"), b"contents")?;
    f.drive().lose_reply = true;
    assert!(f.pass(false, false).is_err());
    let id = f.drive().id("new");
    f.pass(false, false)?;
    let d = f.drive();
    assert_eq!(d.writes, 1);
    assert_eq!(d.generated, 1);
    assert_eq!(d.content[&id], b"contents");
    Ok(())
}

#[test]
fn folder_renames_move_descendants_without_reuploading() -> Result<()> {
    let f = Fixture::new();
    f.drive().insert("parent", ROOT, "parent", None);
    f.drive().insert("dir", ROOT, "original", None);
    f.drive().insert("child", "dir", "file", Some(b"untouched"));
    f.pass(false, false)?;
    fs::rename(f.root.join("original"), f.root.join("parent/renamed"))?;
    f.pass(false, false)?;
    {
        let mut d = f.drive();
        assert_eq!(d.files["dir"]["name"], "renamed");
        assert_eq!(d.files["dir"]["parents"][0], "parent");
        assert_eq!(d.files["child"]["parents"][0], "dir");
        assert_eq!(d.writes, 1);
        let folder = d.bump("dir");
        folder["name"] = json!("returned");
        folder["parents"] = json!([ROOT]);
    }
    f.pass(false, false)?;
    assert!(!f.root.join("parent/renamed").exists());
    assert_eq!(fs::read(f.root.join("returned/file"))?, b"untouched");
    assert_eq!(f.drive().writes, 1);
    Ok(())
}

#[test]
fn external_edit_before_trash_is_preserved() -> Result<()> {
    let f = Fixture::new();
    f.drive().insert("file1", ROOT, "item", Some(b"original"));
    f.pass(false, false)?;
    fs::remove_file(f.root.join("item"))?;
    f.drive().edit_on_get = Some("file1".into());
    assert!(f.pass(false, true).is_err());
    let d = f.drive();
    assert_eq!(d.files["file1"]["trashed"], false);
    assert_eq!(d.content["file1"], b"external update");
    assert_eq!(d.writes, 0);
    Ok(())
}

#[test]
fn parent_moved_outside_the_scope_cannot_receive_a_new_child() -> Result<()> {
    let f = Fixture::new();
    f.drive().insert("dir", ROOT, "folder", None);
    f.pass(false, false)?;
    fs::write(f.root.join("folder/new"), b"private")?;
    f.drive().move_on_get = Some("dir".into());
    assert!(f.pass(false, false).is_err());
    assert_eq!(f.drive().writes, 0);
    Ok(())
}

#[test]
fn shared_store_reads_keep_native_validation_and_copy_identity() -> Result<()> {
    let f = Fixture::new();
    f.drive().insert("file1", ROOT, "blob", Some(b"abc"));
    f.drive().insert("empty1", ROOT, "empty", Some(b""));
    let drive = super::Drive {
        client: f.client,
        account: ACCOUNT.into(),
        scope: Scope {
            root_id: ROOT.into(),
            drive_id: None,
        },
        transforms: None,
        key_gate: Default::default(),
    };
    assert_eq!(drive.store_read("blob", 1, 2)?, b"bc");
    assert_eq!(drive.store_read("blob", 0, 3)?, b"abc");
    assert!(drive.store_read("missing", u64::MAX, 0)?.is_empty());
    assert!(drive.store_read("blob", 1, 3).is_err());
    assert!(drive.store_read("blob", 0, 128 * 1024 * 1024 + 1).is_err());
    {
        let mut service = f.server.lock().unwrap();
        // The optional stronger digest must win over a wrong weaker digest.
        service.files.get_mut("file1").unwrap()["md5Checksum"] = json!("0".repeat(32));
    }
    assert_eq!(drive.store_read("blob", 0, 3)?, b"abc");
    {
        let mut service = f.server.lock().unwrap();
        let item = service.files.get_mut("file1").unwrap();
        item["sha256Checksum"] = json!("0".repeat(64));
        item["md5Checksum"] = json!("900150983cd24fb0d6963f7d28e17f72");
    }
    assert!(drive.store_read("blob", 0, 3).is_err(), "full read must verify native checksum");
    assert_eq!(drive.store_read("blob", 1, 2)?, b"bc");
    {
        let mut service = f.server.lock().unwrap();
        service.files.get_mut("file1").unwrap().as_object_mut().unwrap().remove("sha256Checksum");
    }
    assert_eq!(drive.store_read("blob", 0, 3)?, b"abc");
    let mut copied = Vec::new();
    let identity = drive.store_copy("blob", 3, &mut copied)?;
    assert_eq!(copied, b"abc");
    assert_eq!(identity.size, 3);
    assert_eq!(identity.digest, cloudsync_base::model::digest(b"abc"));
    assert!(drive.store_copy("blob", 2, &mut Vec::new()).is_err());
    {
        let mut service = f.server.lock().unwrap();
        service.files.get_mut("file1").unwrap().as_object_mut().unwrap().remove("md5Checksum");
    }
    // A partial range does not verify a whole-object checksum, but the
    // existing metadata admission gate still requires one to be published.
    for (offset, len) in [(0, 3), (1, 2)] {
        let err = drive.store_read("blob", offset, len).unwrap_err();
        assert!(format!("{err:#}").contains("missing Google Drive file size or checksum"));
    }
    // Restore valid metadata before the next root listing, which also
    // validates sibling metadata before selecting an object.
    {
        let mut service = f.server.lock().unwrap();
        service.files.get_mut("file1").unwrap()["md5Checksum"] =
            json!("900150983cd24fb0d6963f7d28e17f72");
    }

    let mut empty = Vec::new();
    let empty_identity = drive.store_copy("empty", 0, &mut empty)?;
    assert!(empty.is_empty());
    assert_eq!(empty_identity.size, 0);
    assert_eq!(empty_identity.digest, cloudsync_base::model::digest(b""));
    Ok(())
}

#[test]
fn shared_store_roundtrip_and_boundaries() -> Result<()> {
    let f = Fixture::new();
    let drive = super::Drive {
        client: f.client,
        account: ACCOUNT.into(),
        scope: Scope {
            root_id: ROOT.into(),
            drive_id: None,
        },
        transforms: None,
        key_gate: Default::default(),
    };
    drive.store_mkdir("nest")?;
    let src1 = f.temp.path().join("src1.bin");
    fs::write(&src1, b"abcde")?;
    drive.store_publish("nest/item", &src1)?;
    let id = f.server.lock().unwrap().id("item");
    assert_eq!(drive.store_list("nest")?, [("nest/item".into(), false)]);
    assert_eq!(drive.store_read("nest/item", 1, 3)?, b"bcd");
    assert_eq!(drive.store_read("nest/item", 0, 5)?, b"abcde");
    assert!(drive.store_stat("nest/item")?.unwrap().modified.is_some());
    assert!(drive.store_delete("nest", true).is_err());
    let src2 = f.temp.path().join("src2.bin");
    fs::write(&src2, b"other")?;
    drive.store_publish("nest/item", &src2)?;
    assert_eq!(f.server.lock().unwrap().id("item"), id);
    let mut out = Vec::new();
    let content = drive.store_copy("nest/item", 5, &mut out)?;
    assert_eq!(out, b"other");
    assert_eq!(content.digest, cloudsync_base::model::digest(b"other"));
    drive.store_delete("nest/item", false)?;
    assert!(drive.store_stat("nest/item")?.is_none());
    assert_eq!(f.server.lock().unwrap().files[&id]["trashed"], true);
    Ok(())
}

#[test]
fn google_documents_and_exclusions_are_not_uploaded_over_or_removed() -> Result<()> {
    let f = Fixture::new();
    {
        let mut d = f.drive();
        d.insert("doc", ROOT, "Native", None);
        d.files.get_mut("doc").unwrap()["mimeType"] = json!("application/vnd.google-apps.document");
        d.insert("skip", ROOT, "remote.tmp", Some(b"untouched"));
    }
    fs::write(f.root.join("local.tmp"), b"temporary")?;
    f.pass(true, true)?;
    assert!(!f.root.join("Native").exists());
    assert!(!f.root.join("remote.tmp").exists());
    fs::write(f.root.join("Native"), b"local")?;
    assert!(f.pass(true, true).is_err());
    assert_eq!(f.drive().writes, 0);
    Ok(())
}

#[test]
fn a_new_parent_is_created_before_a_native_move() -> Result<()> {
    let f = Fixture::new();
    f.drive().insert("item", ROOT, "old", Some(b"bytes"));
    f.pass(false, false)?;
    fs::create_dir_all(f.root.join("new/parent"))?;
    fs::rename(f.root.join("old"), f.root.join("new/parent/file"))?;
    f.pass(false, false)?;
    let d = f.drive();
    assert_eq!(d.files["item"]["parents"][0], d.id("parent"));
    assert_eq!(d.files["item"]["name"], "file");
    assert_eq!(d.generated, 2);
    Ok(())
}

#[test]
fn storage_quota_reports_personal_my_drive_and_over_quota_honestly() -> Result<()> {
    let f = Fixture::new();
    f.drive().storage_quota = Some(json!({
        "storageQuota": {
            "limit": "16106127360",
            "usage": "5368709120",
            "usageInDrive": "4294967296",
            "usageInDriveTrash": "1073741824"
        }
    }));
    let quota = f.client.storage_usage(false)?;
    assert_eq!(
        quota,
        QuotaUsage {
            total_bytes: Some(16_106_127_360),
            used_bytes: Some(5_368_709_120),
            free_bytes: Some(16_106_127_360 - 5_368_709_120),
            drive_used_bytes: Some(4_294_967_296),
            trash_bytes: Some(1_073_741_824),
            is_shared_drive: false,
        }
    );

    // Over-quota My Drive: free_bytes saturates to 0 using total `usage`
    // (not `usageInDrive`), preserving `free == total.saturating_sub(used)`.
    f.drive().storage_quota = Some(json!({
        "storageQuota": {
            "limit": "16106127360",
            "usage": "17179869184",
            "usageInDrive": "10000000000",
            "usageInDriveTrash": "500000000"
        }
    }));
    let over = f.client.storage_usage(false)?;
    assert_eq!(
        over,
        QuotaUsage {
            total_bytes: Some(16_106_127_360),
            used_bytes: Some(17_179_869_184),
            free_bytes: Some(0),
            drive_used_bytes: Some(10_000_000_000),
            trash_bytes: Some(500_000_000),
            is_shared_drive: false,
        }
    );
    Ok(())
}

#[test]
fn storage_quota_handles_unlimited_workspace_and_shared_drives_honestly() -> Result<()> {
    let f = Fixture::new();
    // Unlimited Google Workspace My Drive (limit absent).
    f.drive().storage_quota = Some(json!({
        "storageQuota": {
            "usage": "9876543210",
            "usageInDrive": "8000000000",
            "usageInDriveTrash": "123456"
        }
    }));
    let unlimited = f.client.storage_usage(false)?;
    assert_eq!(
        unlimited,
        QuotaUsage {
            total_bytes: None,
            used_bytes: Some(9_876_543_210),
            free_bytes: None,
            drive_used_bytes: Some(8_000_000_000),
            trash_bytes: Some(123_456),
            is_shared_drive: false,
        }
    );

    // Unlimited Google Workspace My Drive (limit == "0").
    f.drive().storage_quota = Some(json!({
        "storageQuota": {
            "limit": "0",
            "usage": "42"
        }
    }));
    let zero_limit = f.client.storage_usage(false)?;
    assert_eq!(
        zero_limit,
        QuotaUsage {
            total_bytes: None,
            used_bytes: Some(42),
            free_bytes: None,
            drive_used_bytes: None,
            trash_bytes: None,
            is_shared_drive: false,
        }
    );

    // Shared Drive must NEVER report the caller's personal My Drive quota.
    let calls_before = f.drive().about_calls.len();
    f.drive().storage_quota = Some(json!({
        "storageQuota": {
            "limit": "16106127360",
            "usage": "5368709120",
            "usageInDrive": "4294967296",
            "usageInDriveTrash": "1073741824"
        }
    }));
    let shared = f.client.storage_usage(true)?;
    assert_eq!(
        shared,
        QuotaUsage {
            total_bytes: None,
            used_bytes: None,
            free_bytes: None,
            drive_used_bytes: None,
            trash_bytes: None,
            is_shared_drive: true,
        }
    );
    assert_eq!(
        f.drive().about_calls.len(),
        calls_before,
        "Shared Drive quota probe must not query personal /about quota"
    );

    // Public storage_usage(config) also returns honest Shared Drive report
    // without touching the network once config/credentials validate.
    let env_key = "CLOUDSYNC_TEST_GDRIVE_SHARED_QUOTA_TOK";
    std::env::set_var(env_key, "dummy-token-value");
    let cfg = Config {
        processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "google-drive".into(),
        options: [
            ("root_id".into(), "folder123".into()),
            ("drive_id".into(), "shared123".into()),
        ]
        .into(),
        credentials: [("access_token".into(), env_key.into())].into(),
    };
    let public_shared = super::storage_usage(&cfg)?;
    std::env::remove_var(env_key);
    assert_eq!(public_shared, shared);
    Ok(())
}

#[test]
fn storage_quota_rejects_invalid_or_oversized_values_fail_closed() {
    let f = Fixture::new();
    let bad_payloads = [
        json!({}),
        json!({"storageQuota": {}}),
        json!({"storageQuota": {"limit": "1000"}}),
        json!({"storageQuota": {"limit": "-1", "usage": "10"}}),
        json!({"storageQuota": {"limit": "1000", "usage": "-5"}}),
        json!({"storageQuota": {"limit": "1000", "usage": "not-a-number"}}),
        json!({"storageQuota": {"limit": "abc", "usage": "10"}}),
        json!({"storageQuota": {"limit": "1000", "usage": ""}}),
        json!({"storageQuota": {"limit": "1000", "usage": " 10 "}}),
        json!({"storageQuota": {"limit": "1000", "usage": "10", "usageInDrive": "-1"}}),
        json!({"storageQuota": {"limit": "1000", "usage": "10", "usageInDriveTrash": "1.5"}}),
        // Exceeds 2^53 - 1 (9_007_199_254_740_991)
        json!({"storageQuota": {"limit": "9007199254740992", "usage": "10"}}),
        json!({"storageQuota": {"limit": "1000", "usage": "9007199254740992"}}),
        json!({"storageQuota": {"limit": 1000, "usage": "10"}}),
    ];
    for payload in bad_payloads {
        f.drive().storage_quota = Some(payload.clone());
        let err = f.client.storage_usage(false).unwrap_err();
        let msg = err.to_string();
        assert!(
            !msg.contains("not-a-number") && !msg.contains("9007199254740992"),
            "error leaked raw server value for payload {payload}: {msg}"
        );
    }
    // Boundary: exactly 2^53 - 1 is accepted.
    f.drive().storage_quota = Some(json!({
        "storageQuota": {
            "limit": "9007199254740991",
            "usage": "9007199254740991"
        }
    }));
    let max_ok = f.client.storage_usage(false).unwrap();
    assert_eq!(max_ok.total_bytes, Some(9_007_199_254_740_991));
    assert_eq!(max_ok.used_bytes, Some(9_007_199_254_740_991));
    assert_eq!(max_ok.free_bytes, Some(0));
}

#[test]
fn storage_quota_retries_once_after_401_token_refresh_without_leaking_secrets() -> Result<()> {
    let f = Fixture::new();
    {
        let mut d = f.drive();
        d.expected_token = Some("fresh-token-v2".into());
        d.refreshed_token = Some("fresh-token-v2".into());
        d.storage_quota = Some(json!({
            "storageQuota": {
                "limit": "10737418240",
                "usage": "2147483648",
                "usageInDrive": "1073741824",
                "usageInDriveTrash": "0"
            }
        }));
    }
    let offline = Client::for_test_offline(&f.base, Some("stale-token-v1"));
    let quota = offline.storage_usage(false)?;
    assert_eq!(
        quota,
        QuotaUsage {
            total_bytes: Some(10_737_418_240),
            used_bytes: Some(2_147_483_648),
            free_bytes: Some(10_737_418_240 - 2_147_483_648),
            drive_used_bytes: Some(1_073_741_824),
            trash_bytes: Some(0),
            is_shared_drive: false,
        }
    );
    {
        let d = f.drive();
        assert_eq!(
            d.about_calls,
            vec![
                "Bearer stale-token-v1".to_string(),
                "Bearer fresh-token-v2".to_string()
            ]
        );
        assert_eq!(d.token_requests.len(), 1);
        assert!(d.token_requests[0].contains("grant_type=refresh_token"));
        assert!(d.token_requests[0].contains("client_secret=test-client-secret"));
        assert!(d.token_requests[0].contains("refresh_token=test-refresh-token"));
    }

    // If token refresh fails, fail closed without leaking secrets or server body.
    {
        let mut d = f.drive();
        d.expected_token = Some("never-matched".into());
        d.fail_token_refresh = true;
    }
    let failing = Client::for_test_offline(&f.base, Some("stale-token-v1"));
    let err = format!("{:#}", failing.storage_usage(false).unwrap_err());
    for secret in [
        "test-client-secret",
        "test-refresh-token",
        "stale-token-v1",
        "sensitive-oauth-body",
        "invalid-credentials-sensitive-body",
    ] {
        assert!(!err.contains(secret), "error leaked {secret}: {err}");
    }

    // If a second 401 happens after refresh, fail closed after exactly 1 retry.
    {
        let mut d = f.drive();
        d.fail_token_refresh = false;
        d.reject_after_refresh = true;
        d.refreshed_token = Some("still-revoked".into());
        d.expected_token = Some("different-server-token".into());
        d.about_calls.clear();
        d.token_requests.clear();
    }
    let double_401 = Client::for_test_offline(&f.base, Some("stale-token-v1"));
    let err = format!("{:#}", double_401.storage_usage(false).unwrap_err());
    assert!(err.contains("HTTP 401"));
    assert!(!err.contains("still-revoked") && !err.contains("test-client-secret"));
    {
        let d = f.drive();
        assert_eq!(d.token_requests.len(), 1);
        assert_eq!(
            d.about_calls,
            vec![
                "Bearer stale-token-v1".to_string(),
                "Bearer still-revoked".to_string()
            ]
        );
    }

    // Static access token never retries on 401.
    f.drive().about_calls.clear();
    let static_client = Client::for_test(&f.base);
    let err = format!("{:#}", static_client.storage_usage(false).unwrap_err());
    assert!(err.contains("HTTP 401"));
    assert!(!err.contains("test-token"));
    assert!(!err.contains("invalid-credentials-sensitive-body"));
    assert_eq!(f.drive().about_calls.len(), 1);
    Ok(())
}

#[test]
fn replacing_a_tracked_destination_is_not_an_upload_and_trash() -> Result<()> {
    let f = Fixture::new();
    f.drive().insert("a", ROOT, "a", Some(b"one"));
    f.drive().insert("b", ROOT, "b", Some(b"two"));
    f.pass(true, true)?;
    fs::remove_file(f.root.join("b"))?;
    fs::rename(f.root.join("a"), f.root.join("b"))?;
    assert!(f.pass(true, true).is_err());
    assert_eq!(f.drive().writes, 0);
    Ok(())
}

#[test]
fn a_file_trashed_outside_the_bound_folder_is_retained() -> Result<()> {
    let f = Fixture::new();
    f.drive().insert("a", ROOT, "a", Some(b"one"));
    f.pass(true, true)?;
    {
        let mut d = f.drive();
        let changed = d.bump("a");
        changed["parents"] = json!(["elsewhere"]);
        changed["trashed"] = json!(true);
    }
    assert!(f.pass(true, true).is_err());
    assert_eq!(fs::read(f.root.join("a"))?, b"one");
    Ok(())
}

#[test]
fn replacing_a_local_folder_does_not_authorize_recursive_deletion() -> Result<()> {
    let f = Fixture::new();
    f.drive().insert("dir", ROOT, "dir", None);
    f.drive().insert("file", "dir", "leaf", Some(b"keep"));
    f.pass(true, true)?;
    fs::rename(f.root.join("dir"), f.temp.path().join("retained"))?;
    fs::create_dir(f.root.join("dir"))?;
    assert!(f.pass(true, true).is_err());
    assert_eq!(f.drive().writes, 0);
    Ok(())
}

#[test]
fn selected_binary_upload_md5_receipt_and_foreign_scope_no_replay()->Result<()>{
    for (mode,ok) in [(0,true),(1,false),(2,false),(3,false)]{
        let f=Fixture::new();
        f.drive().upload_md5_mode=mode;
        let id=f.client.generate_id()?;
        let source=super::writes::UploadSource::from_projection(Bytes::from_static(b"payload"));
        let result=f.client.upload(&id,ROOT,"selected.bin",None,source,7,None);
        assert_eq!(result.is_ok(),ok,"mode {mode}");
        let d=f.drive();
        assert_eq!(d.content[&id],b"payload");
        assert_eq!(d.files[&id]["sha256Checksum"],json!(::hex::encode(Sha256::digest(b"payload"))));
        assert_eq!(d.writes,1,"never replay a published/unknown native receipt");
        assert_eq!(d.generated,1);
    }
    Ok(())
}
#[test]
fn multipart_upload_retries_429_and_streams_cleanly() -> Result<()> {
    let f = Fixture::new();
    fs::write(f.root.join("retried.bin"), b"rate-limited payload")?;
    f.drive().rate_limit_writes = 2;
    f.pass(false, false)?;
    let d = f.drive();
    let id = d.id("retried.bin");
    assert_eq!(d.content[&id], b"rate-limited payload");
    assert_eq!(d.writes, 1);
    assert_eq!(d.generated, 1);
    Ok(())
}

#[test]
fn orphaned_create_reservation_clears_after_local_delete_and_remote_404() -> Result<()> {
    let f = Fixture::new();
    fs::write(f.root.join("draft.txt"), b"ephemeral")?;
    // Simulate a failed upload where reservation persisted but 429 exhausted before commit.
    f.drive().rate_limit_writes = 10;
    assert!(f.pass(false, false).is_err());
    f.drive().rate_limit_writes = 0;
    // User deletes the local file before the next sync pass.
    fs::remove_file(f.root.join("draft.txt"))?;
    f.pass(false, false)?;
    // Another client creates a different Drive object at the same name; sync must succeed.
    f.drive()
        .insert("remote_other", ROOT, "draft.txt", Some(b"from peer"));
    f.pass(false, false)?;
    assert_eq!(fs::read(f.root.join("draft.txt"))?, b"from peer");
    Ok(())
}

#[test]
fn resumable_projection_upload_uses_actual_prefix_after_lost_partial_ack() -> Result<()> {
    let mut f = Fixture::new();
    f.client.set_resumable_params(1024, 1024);
    let payload = Bytes::from((0..3500u32).map(|i| (i % 251) as u8).collect::<Vec<_>>());
    {
        let mut server = f.drive();
        server.partial_commit_cap = Some(600);
        server.lose_partial_ack_once = true;
    }
    let id = f.client.generate_id()?;
    let source = super::writes::UploadSource::from_projection(payload.clone());
    let mut progress = Vec::new();
    let receipt = f.client.upload_observed(
        &id,
        ROOT,
        "projection.bin",
        None,
        source,
        payload.len() as u64,
        None,
        &mut |offset| progress.push(offset),
    )?;
    assert_eq!(receipt.id, id);
    let expected_md5 = ::hex::encode(protocol_digest::Md5::digest(&payload));
    assert_eq!(receipt.md5_checksum.as_deref(), Some(expected_md5.as_str()));
    assert!(progress.starts_with(&[0, 600]), "status probe acknowledged actual partial prefix");
    assert!(progress.windows(2).all(|p| p[0] <= p[1]));
    let server = f.drive();
    assert_eq!(server.content[&id].as_slice(), payload.as_ref());
    assert_eq!(server.resumable_inits, 1);
    assert!(server.resumable_puts >= 4);
    assert_eq!(server.resumable_probes, 1);
    assert_eq!(server.cancelled_sessions, 0);
    assert_eq!(server.writes, 1);
    assert!(!server.lose_partial_ack_once);
    Ok(())
}

#[test]
fn resumable_upload_streams_chunks_with_308_and_resumes_after_503_status_query() -> Result<()> {
    let mut f = Fixture::new();
    // Exercise multi-chunk resumable protocol with small test buffers.
    f.client.set_resumable_params(1024, 1024);
    let payload: Vec<u8> = (0..3500u32).map(|i| (i % 251) as u8).collect();
    fs::write(f.root.join("large.bin"), &payload)?;
    {
        let mut d = f.drive();
        // Force partial chunk acceptance (600 bytes per non-final PUT) + mid-upload 503.
        d.partial_commit_cap = Some(600);
        d.faults.push_back(InjectedFault {
            path_prefix: "/upload/drive/v3/resumable/".into(),
            method: Some(Method::PUT),
            status: StatusCode::SERVICE_UNAVAILABLE,
            headers: vec![("retry-after".into(), "0".into())],
            body: String::new(),
        });
    }
    f.pass(false, false)?;
    let id = f.drive().id("large.bin");
    {
        let d = f.drive();
        assert_eq!(d.content[&id], payload);
        assert_eq!(d.resumable_inits, 1);
        assert!(d.resumable_puts >= 4, "expected chunked 308 PUT stream");
        assert_eq!(d.resumable_probes, 1, "expected bytes */total status probe");
        assert!(d.files[&id].get("modifiedTime").is_some());
    }

    // Now update the same file via resumable PATCH (verifying If-Match + version bump).
    let updated: Vec<u8> = (0..2600u32).map(|i| ((i * 7) % 251) as u8).collect();
    fs::write(f.root.join("large.bin"), &updated)?;
    f.drive().partial_commit_cap = None;
    f.pass(false, false)?;
    {
        let d = f.drive();
        assert_eq!(d.content[&id], updated);
        assert_eq!(d.resumable_inits, 2);
        assert_eq!(d.cancelled_sessions, 0);
    }
    Ok(())
}

#[test]
fn resumable_upload_cancels_session_on_unrecoverable_error() -> Result<()> {
    let mut f = Fixture::new();
    f.client.set_resumable_params(512, 512);
    fs::write(f.root.join("abort.bin"), vec![0x5a; 1600])?;
    f.drive().faults.push_back(InjectedFault {
        path_prefix: "/upload/drive/v3/resumable/".into(),
        method: Some(Method::PUT),
        status: StatusCode::BAD_REQUEST,
        headers: Vec::new(),
        body: String::new(),
    });
    assert!(f.pass(false, false).is_err());
    let d = f.drive();
    assert_eq!(d.resumable_inits, 1);
    assert_eq!(d.cancelled_sessions, 1);
    assert_eq!(d.writes, 0);
    Ok(())
}

#[test]
fn persisted_changes_cursor_avoids_full_tree_scan_and_applies_incremental_file_changes() -> Result<()>
{
    let f = Fixture::new();
    f.drive().insert("dir", ROOT, "sub", None);
    f.drive().insert("file1", "dir", "a.txt", Some(b"v1"));
    // Pass 1: initial bind performs full list_tree and persists startPageToken.
    f.pass(false, false)?;
    let lists_after_bind = f.drive().list_calls;
    assert!(lists_after_bind >= 2);
    assert_eq!(f.drive().change_calls, 0);

    // Pass 2 (idle across Workspace/Index reopen): 0 files.list calls!
    f.pass(false, false)?;
    assert_eq!(f.drive().list_calls, lists_after_bind);
    assert_eq!(f.drive().change_calls, 1);

    // Pass 3: remote file create + edit + unrelated out-of-scope Drive item.
    {
        let mut d = f.drive();
        d.edit("file1", b"v2");
        d.insert("file2", "dir", "b.txt", Some(b"new file"));
        // Out-of-scope change with malformed local filename must be safely ignored.
        d.extra_changes.push(json!({
            "changeType": "file",
            "fileId": "outside-file",
            "removed": false,
            "file": {
                "id": "outside-file",
                "name": "CON/invalid",
                "mimeType": "text/plain",
                "version": "1",
                "trashed": false,
                "parents": ["unrelated-parent"]
            }
        }));
    }
    f.pass(false, false)?;
    assert_eq!(fs::read(f.root.join("sub/a.txt"))?, b"v2");
    assert_eq!(fs::read(f.root.join("sub/b.txt"))?, b"new file");
    assert_eq!(f.drive().change_calls, 2);

    // Pass 4: steady-state after incremental sync does ZERO files.list calls!
    let lists_before_idle = f.drive().list_calls;
    f.pass(false, false)?;
    assert_eq!(f.drive().list_calls, lists_before_idle);
    assert_eq!(f.drive().change_calls, 3);
    Ok(())
}

#[test]
fn changes_sync_falls_back_fail_closed_on_expired_token_and_folder_structure_change() -> Result<()> {
    let f = Fixture::new();
    f.drive().insert("file1", ROOT, "one.txt", Some(b"1"));
    f.pass(false, false)?;
    let lists_after_bind = f.drive().list_calls;

    // 1. Expired change token (410 Gone) triggers fail-closed full list_tree fallback.
    {
        let mut d = f.drive();
        d.expire_change_token = true;
        d.edit("file1", b"after-expire");
    }
    f.pass(false, false)?;
    assert!(f.drive().list_calls > lists_after_bind);
    assert_eq!(fs::read(f.root.join("one.txt"))?, b"after-expire");

    // 2. Subsequent idle pass uses the newly persisted cursor with 0 list_tree calls.
    let lists_after_recovery = f.drive().list_calls;
    f.pass(false, false)?;
    assert_eq!(f.drive().list_calls, lists_after_recovery);

    // 3. New remote folder with pre-existing child triggers fail-closed full tree fallback.
    {
        let mut d = f.drive();
        d.insert("dir2", ROOT, "incoming", None);
        d.insert("child2", "dir2", "nested.txt", Some(b"inside"));
    }
    f.pass(false, false)?;
    assert!(f.drive().list_calls > lists_after_recovery);
    assert_eq!(fs::read(f.root.join("incoming/nested.txt"))?, b"inside");
    Ok(())
}

#[test]
fn modified_time_preserved_natively_on_upload_and_download() -> Result<()> {
    let f = Fixture::new();
    // 1. Download preserves remote modifiedTime on the local file.
    let remote_ts = "2024-05-10T14:22:33.500Z";
    {
        let mut d = f.drive();
        d.insert("rfile", ROOT, "remote.txt", Some(b"from remote"));
        d.files.get_mut("rfile").unwrap()["modifiedTime"] = json!(remote_ts);
    }
    // 2. Upload sends local file's mtime natively as RFC 3339 modifiedTime.
    let local_path = f.root.join("local.txt");
    fs::write(&local_path, b"from local")?;
    let expected_local_mtime = parse_rfc3339("2025-03-15T09:08:07.250Z").unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&local_path)?
        .set_modified(expected_local_mtime)?;

    f.pass(false, false)?;

    // Check downloaded file preserved remote_ts (within millisecond precision).
    let downloaded_mtime = fs::metadata(f.root.join("remote.txt"))?.modified()?;
    let expected_remote_mtime = parse_rfc3339(remote_ts).unwrap();
    let diff = downloaded_mtime
        .duration_since(expected_remote_mtime)
        .or_else(|_| expected_remote_mtime.duration_since(downloaded_mtime))
        .unwrap();
    assert!(
        diff < Duration::from_millis(10),
        "downloaded mtime diverged by {diff:?}"
    );

    // Check uploaded file sent native modifiedTime matching local_mtime.
    let uploaded_id = f.drive().id("local.txt");
    let uploaded_ts = f.drive().files[&uploaded_id]["modifiedTime"]
        .as_str()
        .unwrap()
        .to_owned();
    let uploaded_mtime = parse_rfc3339(&uploaded_ts).unwrap();
    let local_secs = expected_local_mtime.duration_since(UNIX_EPOCH)?.as_secs();
    let remote_secs = uploaded_mtime.duration_since(UNIX_EPOCH)?.as_secs();
    assert_eq!(local_secs, remote_secs);
    Ok(())
}

#[test]
fn retries_429_403_rate_limit_and_503_with_retry_after_but_not_403_forbidden() -> Result<()> {
    let f = Fixture::new();
    f.drive().insert("file1", ROOT, "throttled.txt", Some(b"ok"));
    {
        let mut d = f.drive();
        // 1. 429 Too Many Requests with Retry-After on files.list (Read)
        d.faults.push_back(InjectedFault {
            path_prefix: "/drive/v3/files".into(),
            method: Some(Method::GET),
            status: StatusCode::TOO_MANY_REQUESTS,
            headers: vec![("retry-after".into(), "0".into())],
            body: String::new(),
        });
        // 2. 503 Service Unavailable with Retry-After on files.list (Read)
        d.faults.push_back(InjectedFault {
            path_prefix: "/drive/v3/files".into(),
            method: Some(Method::GET),
            status: StatusCode::SERVICE_UNAVAILABLE,
            headers: vec![("retry-after".into(), "0".into())],
            body: String::new(),
        });
        // 3. 403 userRateLimitExceeded on files.get (Read)
        d.faults.push_back(InjectedFault {
            path_prefix: "/drive/v3/files/file1".into(),
            method: Some(Method::GET),
            status: StatusCode::FORBIDDEN,
            headers: Vec::new(),
            body: r#"{"error":{"code":403,"errors":[{"reason":"userRateLimitExceeded"}]}}"#.into(),
        });
        // 4. 403 userRateLimitExceeded on upload POST (Write)
        d.faults.push_back(InjectedFault {
            path_prefix: "/upload/drive/v3/files".into(),
            method: Some(Method::POST),
            status: StatusCode::FORBIDDEN,
            headers: vec![("retry-after".into(), "0".into())],
            body: r#"{"error":{"code":403,"errors":[{"reason":"userRateLimitExceeded"}]}}"#.into(),
        });
    }
    fs::write(f.root.join("up.txt"), b"upload-after-rate-limit")?;
    f.pass(false, false)?;
    assert_eq!(fs::read(f.root.join("throttled.txt"))?, b"ok");
    let up_id = f.drive().id("up.txt");
    assert_eq!(f.drive().content[&up_id], b"upload-after-rate-limit");

    // 5. Single-shot write MUST NOT blindly replay on 503 Service Unavailable.
    fs::write(f.root.join("no_replay.txt"), b"must-not-replay-503")?;
    f.drive().faults.push_back(InjectedFault {
        path_prefix: "/upload/drive/v3/files".into(),
        method: Some(Method::POST),
        status: StatusCode::SERVICE_UNAVAILABLE,
        headers: vec![("retry-after".into(), "0".into())],
        body: String::new(),
    });
    let err_503 = format!("{:#}", f.pass(false, false).unwrap_err());
    assert!(err_503.contains("HTTP 503"), "expected HTTP 503, got {err_503}");

    // 6. Non-rate-limit 403 insufficientFilePermissions MUST fail immediately without leaking body.
    f.drive().faults.push_back(InjectedFault {
        path_prefix: "/drive/v3/files/file1".into(),
        method: Some(Method::GET),
        status: StatusCode::FORBIDDEN,
        headers: Vec::new(),
        body: r#"{"error":{"code":403,"message":"secret-details","errors":[{"reason":"insufficientFilePermissions"}]}}"#.into(),
    });
    let err = f.client.get("file1").unwrap_err().to_string();
    assert_eq!(err, "Google Drive returned HTTP 403");
    assert!(!err.contains("secret-details"));
    Ok(())
}

#[test]
fn both_deleted_folder_clears_baseline_and_recreates_without_brick() -> Result<()> {
    let f = Fixture::new();
    f.drive().insert("dir1", ROOT, "project", None);
    f.drive()
        .insert("child1", "dir1", "notes.txt", Some(b"v1"));
    f.pass(false, false)?;
    assert_eq!(fs::read(f.root.join("project/notes.txt"))?, b"v1");

    // Delete folder and child on BOTH local and remote.
    fs::remove_dir_all(f.root.join("project"))?;
    {
        let mut d = f.drive();
        d.bump("child1")["trashed"] = json!(true);
        d.bump("dir1")["trashed"] = json!(true);
    }
    // Sync pass must clear the stale folder and child baseline rows.
    f.pass(false, false)?;

    // Recreate folder with the same name and a new file locally; must NOT brick
    // with "synchronized folder was replaced".
    fs::create_dir(f.root.join("project"))?;
    fs::write(f.root.join("project/fresh.txt"), b"v2")?;
    f.pass(false, false)?;

    let d = f.drive();
    let new_dir_id = d
        .files
        .values()
        .find(|v| v["name"] == "project" && v["trashed"] == false)
        .expect("recreated folder missing on Drive")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(new_dir_id, "dir1");
    let fresh_id = d.id("fresh.txt");
    assert_eq!(d.files[&fresh_id]["parents"][0], new_dir_id);
    assert_eq!(d.content[&fresh_id], b"v2");
    Ok(())
}

#[test]
fn empty_folder_deletion_propagates_and_allows_recreate() -> Result<()> {
    let f = Fixture::new();
    f.drive().insert("empty_a", ROOT, "alpha", None);
    f.drive().insert("empty_b", ROOT, "beta", None);
    f.pass(true, true)?;
    assert!(f.root.join("alpha").is_dir());
    assert!(f.root.join("beta").is_dir());

    // Delete empty_a locally and trash empty_b remotely with delete flags enabled.
    fs::remove_dir(f.root.join("alpha"))?;
    f.drive().bump("empty_b")["trashed"] = json!(true);
    f.pass(true, true)?;
    assert_eq!(f.drive().files["empty_a"]["trashed"], true);
    assert!(!f.root.join("beta").exists());

    // Recreating alpha locally must succeed cleanly with no baseline brick.
    fs::create_dir(f.root.join("alpha"))?;
    f.pass(true, true)?;
    let recreated = f
        .drive()
        .files
        .values()
        .find(|v| v["name"] == "alpha" && v["trashed"] == false)
        .expect("recreated empty folder missing on Drive")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(recreated, "empty_a");
    Ok(())
}

#[test]
fn read_401_refreshes_automatically_and_write_401_invalidates_cached_token() -> Result<()> {
    let f = Fixture::new();
    f.drive().insert("file1", ROOT, "doc.txt", Some(b"hello"));
    {
        let mut d = f.drive();
        d.expected_token = Some("fresh-token-v2".into());
        d.refreshed_token = Some("fresh-token-v2".into());
    }
    // 1. Read path (send_with_retry Read + send_optional_read) refreshes on 401 automatically.
    let offline = Client::for_test_offline(&f.base, Some("stale-token-v1"));
    let item = offline.get("file1")?;
    assert_eq!(item.name, "doc.txt");
    assert_eq!(f.drive().token_requests.len(), 1);
    assert!(offline.exists_id("file1")?);

    // 2. Write path returns HTTP 401 without replaying the mutation, AND
    //    invalidates the cached token so the very next call immediately refreshes!
    {
        let mut d = f.drive();
        d.expected_token = Some("fresh-token-v3".into());
        d.refreshed_token = Some("fresh-token-v3".into());
        d.token_requests.clear();
    }
    let write_err = offline
        .create_folder("generated99", ROOT, "blocked_dir")
        .unwrap_err();
    assert!(
        format!("{write_err:#}").contains("HTTP 401"),
        "expected HTTP 401, got {write_err:#}"
    );
    // Write MUST NOT have replayed or refreshed inline.
    assert_eq!(f.drive().token_requests.len(), 0);
    assert_eq!(f.drive().writes, 0);

    // Because 401 invalidated Refresh::cached, the immediate next call
    // refreshes once to fresh-token-v3 and succeeds instead of failing for 59 minutes!
    let created = offline.create_folder("generated99", ROOT, "created_after_401")?;
    assert_eq!(created.name, "created_after_401");
    assert_eq!(f.drive().token_requests.len(), 1);
    assert_eq!(f.drive().writes, 1);
    Ok(())
}

// ---------------------------------------------------------------------------
// Acceptance tests for Google Drive multi-page files/changes pagination,
// startPageToken cursor preservation across pending decisions, native Google
// Docs boundary, parallel overlapping Range downloads + 200 fallback, and
// real Windows named-pipe conflict/missing-item review.
// ---------------------------------------------------------------------------

#[test]
fn multipage_files_and_changes_pagination_with_empty_intermediate_pages() -> Result<()> {
    let f = Fixture::new();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))?;
    let base = format!("http://{}", listener.local_addr()?);

    let sha_hex = |b: &[u8]| ::hex::encode(Sha256::digest(b));
    let f1_data = b"alpha-page-1";
    let f2_data = b"beta-page-3";
    let f3_data = b"gamma-change-page-3";
    let file_obj = |id: &str, name: &str, data: &[u8], version: &str| {
        json!({
            "id": id,
            "name": name,
            "mimeType": "text/plain",
            "version": version,
            "trashed": false,
            "parents": [ROOT],
            "size": data.len().to_string(),
            "sha256Checksum": sha_hex(data)
        })
    };
    let f1 = file_obj("f1", "alpha.txt", f1_data, "1");
    let f2 = file_obj("f2", "beta.txt", f2_data, "1");
    let f3 = file_obj("f3", "gamma.txt", f3_data, "1");
    let root_meta = json!({
        "id": ROOT,
        "name": "My Drive",
        "mimeType": FOLDER,
        "version": "1",
        "trashed": false,
        "parents": []
    });

    let f3_live = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let app = Router::new().fallback({
        let f1 = f1.clone();
        let f2 = f2.clone();
        let f3 = f3.clone();
        let root_meta = root_meta.clone();
        let f3_live = f3_live.clone();
        move |_method: Method, uri: Uri, Query(q): Query<BTreeMap<String, String>>| {
            let f1 = f1.clone();
            let f2 = f2.clone();
            let f3 = f3.clone();
            let root_meta = root_meta.clone();
            let f3_live = f3_live.clone();
            async move {
                match uri.path() {
                    "/drive/v3/about" => {
                        Json(json!({"user":{"permissionId":ACCOUNT}})).into_response()
                    }
                    "/drive/v3/changes/startPageToken" => {
                        Json(json!({"startPageToken": "tok-init"})).into_response()
                    }
                    "/drive/v3/files" => match q.get("pageToken").map(String::as_str) {
                        None => Json(json!({
                            "files": [f1],
                            "nextPageToken": "fp2",
                            "incompleteSearch": false
                        })).into_response(),
                        // Empty intermediate page allowed by Drive v3 API.
                        Some("fp2") => Json(json!({
                            "files": [],
                            "nextPageToken": "fp3",
                            "incompleteSearch": false
                        })).into_response(),
                        Some("fp3") => {
                            let tail = if f3_live.load(std::sync::atomic::Ordering::SeqCst) {
                                vec![f2, f3]
                            } else {
                                vec![f2]
                            };
                            Json(json!({
                                "files": tail,
                                "incompleteSearch": false
                            })).into_response()
                        }
                        other => panic!("unexpected files pageToken: {other:?}"),
                    },
                    "/drive/v3/changes" => match q.get("pageToken").map(String::as_str) {
                        Some("tok-init") => Json(json!({
                            "changes": [],
                            "nextPageToken": "cp2"
                        })).into_response(),
                        Some("cp2") => Json(json!({
                            "changes": [],
                            "nextPageToken": "cp3"
                        })).into_response(),
                        Some("cp3") => {
                            f3_live.store(true, std::sync::atomic::Ordering::SeqCst);
                            Json(json!({
                                "changes": [{
                                    "changeType": "file",
                                    "fileId": "f3",
                                    "removed": false,
                                    "file": f3
                                }],
                                "newStartPageToken": "tok-after-cp3"
                            })).into_response()
                        }
                        other => panic!("unexpected changes pageToken: {other:?}"),
                    },
                    p if p == format!("/drive/v3/files/{ROOT}") => {
                        ([("etag", "\"1\"")], Json(root_meta)).into_response()
                    }
                    "/drive/v3/files/f1" if q.get("alt").map(String::as_str) == Some("media") => {
                        f1_data.as_slice().into_response()
                    }
                    "/drive/v3/files/f2" if q.get("alt").map(String::as_str) == Some("media") => {
                        f2_data.as_slice().into_response()
                    }
                    "/drive/v3/files/f3" if q.get("alt").map(String::as_str) == Some("media") => {
                        f3_data.as_slice().into_response()
                    }
                    "/drive/v3/files/f1" => ([("etag", "\"1\"")], Json(f1)).into_response(),
                    "/drive/v3/files/f2" => ([("etag", "\"1\"")], Json(f2)).into_response(),
                    "/drive/v3/files/f3" => ([("etag", "\"1\"")], Json(f3)).into_response(),
                    other => panic!("unexpected path: {other}"),
                }
            }
        }
    });
    rt.spawn(async move { axum::serve(listener, app).await.unwrap() });

    let client = Client::for_test(&base);
    let tmp = tempfile::tempdir()?;
    let root_dir = tmp.path().join("local");
    fs::create_dir(&root_dir)?;
    let w = Workspace::open(&root_dir, &tmp.path().join("state"))?;
    let scope = Scope {
        root_id: ROOT.into(),
        drive_id: None,
    };

    // Pass 1: 3-page files.list with empty intermediate page.
    sync_once(&client, &w, &scope, ACCOUNT, false, false)?;
    assert_eq!(fs::read(root_dir.join("alpha.txt"))?, f1_data);
    assert_eq!(fs::read(root_dir.join("beta.txt"))?, f2_data);
    assert!(!root_dir.join("gamma.txt").exists());

    // Pass 2: 3-page changes.list with empty intermediate pages.
    sync_once(&client, &w, &scope, ACCOUNT, false, false)?;
    assert_eq!(fs::read(root_dir.join("gamma.txt"))?, f3_data);
    let _ = f;
    Ok(())
}

#[test]
fn native_google_docs_boundary_never_downloads_or_overwrites() -> Result<()> {
    let f = Fixture::new();
    {
        let mut d = f.drive();
        d.insert("plain", ROOT, "ordinary.txt", Some(b"binary-ok"));
        d.files.insert(
            "gdoc1".into(),
            json!({
                "id": "gdoc1",
                "name": "QuarterlyPlan",
                "mimeType": "application/vnd.google-apps.document",
                "version": "1",
                "trashed": false,
                "parents": [ROOT]
            }),
        );
    }
    // Initial pass downloads ordinary.txt and leaves native Google Doc untouched.
    f.pass(false, false)?;
    assert_eq!(fs::read(f.root.join("ordinary.txt"))?, b"binary-ok");
    assert!(!f.root.join("QuarterlyPlan").exists());
    assert_eq!(f.drive().writes, 0);

    // Direct media download attempt on a native Google Doc fails closed.
    let gdoc: Item = serde_json::from_value(f.drive().files["gdoc1"].clone())?;
    let w = Workspace::open(&f.root, &f.temp.path().join("state"))?;
    let dl_err = media::download(&f.client, &w, &gdoc, "QuarterlyPlan", &Entry::default())
        .err()
        .expect("native Google Doc must not be downloaded via alt=media");
    assert!(
        format!("{dl_err:#}").contains("downloadable Google Drive file"),
        "unexpected error: {dl_err:#}"
    );
    drop(w);

    // Local file created with the same name as a native Google Doc fails closed
    // without overwriting or trashing the native Doc.
    fs::write(f.root.join("QuarterlyPlan"), b"local-attempt")?;
    let err = f.pass(true, true).unwrap_err();
    assert!(
        format!("{err:#}").contains("unsupported native Google object collides"),
        "unexpected collision error: {err:#}"
    );
    assert_eq!(f.drive().writes, 0);
    assert_eq!(f.drive().files["gdoc1"]["trashed"], false);
    assert_eq!(fs::read(f.root.join("QuarterlyPlan"))?, b"local-attempt");
    Ok(())
}

#[test]
fn parallel_range_download_overlapping_206_and_200_fallback_with_checksum() -> Result<()> {
    let size: usize = 32 << 20; // Default threshold_mib=32 -> threads_for(32 MiB) == 2.
    assert!(cloudsync_base::transfer::threads_for(size as u64) >= 2);
    let payload: Arc<Vec<u8>> = Arc::new(
        (0..size)
            .map(|i| ((i.wrapping_mul(17) ^ (i >> 7)) & 0xff) as u8)
            .collect(),
    );
    let sha = ::hex::encode(Sha256::digest(payload.as_ref()));
    let meta = json!({
        "id": "big1",
        "name": "big.bin",
        "mimeType": "application/octet-stream",
        "version": "1",
        "trashed": false,
        "parents": [ROOT],
        "size": size.to_string(),
        "sha256Checksum": sha
    });

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;
    let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))?;
    let base = format!("http://{}", listener.local_addr()?);

    let ignore_range = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let corrupt_full = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let overlapped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let range_reqs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let full_reqs = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    let app = Router::new().fallback({
        let payload = payload.clone();
        let meta = meta.clone();
        let ignore_range = ignore_range.clone();
        let corrupt_full = corrupt_full.clone();
        let barrier = barrier.clone();
        let overlapped = overlapped.clone();
        let range_reqs = range_reqs.clone();
        let full_reqs = full_reqs.clone();
        move |uri: Uri, headers: HeaderMap, Query(q): Query<BTreeMap<String, String>>| {
            let payload = payload.clone();
            let meta = meta.clone();
            let ignore_range = ignore_range.clone();
            let corrupt_full = corrupt_full.clone();
            let barrier = barrier.clone();
            let overlapped = overlapped.clone();
            let range_reqs = range_reqs.clone();
            let full_reqs = full_reqs.clone();
            async move {
                assert_eq!(uri.path(), "/drive/v3/files/big1");
                if q.get("alt").map(String::as_str) == Some("media") {
                    assert_eq!(headers["if-match"], "\"1\"");
                    if let Some(range) = headers.get(reqwest::header::RANGE) {
                        let n = range_reqs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        if ignore_range.load(std::sync::atomic::Ordering::SeqCst) {
                            return (StatusCode::OK, payload.as_ref().clone()).into_response();
                        }
                        if n < 2 {
                            let res = tokio::time::timeout(
                                Duration::from_secs(5),
                                barrier.wait(),
                            )
                            .await;
                            assert!(res.is_ok(), "Drive Range requests did not overlap");
                            overlapped.store(true, std::sync::atomic::Ordering::SeqCst);
                        }
                        let (a, b) = range
                            .to_str()
                            .unwrap()
                            .strip_prefix("bytes=")
                            .unwrap()
                            .split_once('-')
                            .unwrap();
                        let (a, b): (usize, usize) = (a.parse().unwrap(), b.parse().unwrap());
                        let slice = payload[a..=b].to_vec();
                        return (
                            StatusCode::PARTIAL_CONTENT,
                            [
                                ("content-range", format!("bytes {a}-{b}/{}", payload.len())),
                                ("content-length", slice.len().to_string()),
                            ],
                            slice,
                        )
                            .into_response();
                    }
                    full_reqs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let mut body = payload.as_ref().clone();
                    if corrupt_full.load(std::sync::atomic::Ordering::SeqCst) {
                        body[0] ^= 0xff;
                    }
                    return (
                        StatusCode::OK,
                        [("content-length", body.len().to_string())],
                        body,
                    )
                        .into_response();
                }
                ([("etag", "\"1\"")], Json(meta)).into_response()
            }
        }
    });
    rt.spawn(async move { axum::serve(listener, app).await.unwrap() });

    let client = Client::for_test(&base);
    let tmp = tempfile::tempdir()?;
    let root_dir = tmp.path().join("local");
    fs::create_dir(&root_dir)?;
    let w = Workspace::open(&root_dir, &tmp.path().join("state"))?;
    let item: Item = serde_json::from_value(meta)?;

    // 1. Overlapping 206 partial content responses + SHA-256 verification.
    let (stage, entry, _) = media::download(&client, &w, &item, "big.bin", &Entry::default())?;
    assert!(overlapped.load(std::sync::atomic::Ordering::SeqCst));
    assert!(range_reqs.load(std::sync::atomic::Ordering::SeqCst) >= 8);
    assert_eq!(entry.size, size as u64);
    assert!(fs::read(w.work.join(&stage.name))? == *payload);
    drop(stage);

    // 2. Range ignored (200 OK) -> falls back to full-body GET and verifies SHA-256.
    ignore_range.store(true, std::sync::atomic::Ordering::SeqCst);
    let (stage2, entry2, _) = media::download(&client, &w, &item, "big.bin", &Entry::default())?;
    assert_eq!(full_reqs.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(entry2.size, size as u64);
    assert!(fs::read(w.work.join(&stage2.name))? == *payload);
    drop(stage2);

    // 3. Corrupted full-body fallback fails checksum verification.
    corrupt_full.store(true, std::sync::atomic::Ordering::SeqCst);
    let err = media::download(&client, &w, &item, "big.bin", &Entry::default())
        .err()
        .expect("corrupted fallback must fail");
    assert!(format!("{err:#}").contains("checksum mismatch"));
    Ok(())
}

#[cfg(windows)]
#[test]
fn review_conflict_cursor_preservation_and_five_choices() -> Result<()> {
    use crate::onedrive::wire_tests::test_pipe;
    use cloudsync_base::sync_decision::Review;

    let session = test_pipe::acquire();
    let f = Fixture::new();
    let t_old = "2026-01-01T00:00:10.000Z";
    let t_new = "2026-01-01T00:01:10.000Z";
    let t_tie = "2026-01-01T00:02:10.000Z";
    {
        let mut d = f.drive();
        d.insert("both", ROOT, "both.txt", Some(b"base-both"));
        d.insert("rem", ROOT, "rem.txt", Some(b"base-rem"));
        d.insert("loc", ROOT, "loc.txt", Some(b"base-loc"));
        d.insert("lat_l", ROOT, "lat_local.txt", Some(b"base-ll"));
        d.insert("lat_r", ROOT, "lat_remote.txt", Some(b"base-lr"));
        d.insert("lat_t", ROOT, "lat_tie.txt", Some(b"base-lt"));
        for id in ["both", "rem", "loc", "lat_l", "lat_r", "lat_t"] {
            d.files.get_mut(id).unwrap()["modifiedTime"] = json!(t_old);
        }
    }
    f.pass(false, false)?;

    let w = Workspace::open(&f.root, &f.temp.path().join("state"))?;
    let scope = Scope {
        root_id: ROOT.into(),
        drive_id: None,
    };
    let set_mtime = |path: &std::path::Path, rfc: &str| -> Result<()> {
        fs::File::options()
            .write(true)
            .open(path)?
            .set_modified(parse_rfc3339(rfc).unwrap())?;
        Ok(())
    };

    // Trigger conflict on both.txt.
    fs::write(f.root.join("both.txt"), b"local-both")?;
    set_mtime(&f.root.join("both.txt"), t_new)?;
    {
        let mut d = f.drive();
        d.edit("both", b"remote-both");
        d.files.get_mut("both").unwrap()["modifiedTime"] = json!(t_old);
    }

    let mut review = Review::default();

    // Pass 1 (changes.list), Pass 2 (idle cursor), Pass 3 (410 expired token rebuild):
    // unresolved conflict MUST stay a conflict and never turn into a one-sided edit.
    for expire in [false, false, true] {
        if expire {
            f.drive().expire_change_token = true;
        }
        session.clear();
        review.begin(&w.root, &w.state, None);
        sync::sync_with_review(&f.client, &w, &scope, ACCOUNT, false, false, &mut review)?;
        let held = session.wait_notice("conflict-held-v1", Duration::from_secs(5))?;
        assert_eq!(held["count"], 1);
        assert_eq!(held["items"][0]["path"], "both.txt");
        assert_eq!(held["items"][0]["can_local"], true);
        assert_eq!(fs::read(f.root.join("both.txt"))?, b"local-both");
        assert_eq!(f.drive().content["both"], b"remote-both");
    }

    // Choose keep_both -> remote preserved in sibling copy, local uploaded to primary.
    session.clear();
    review.begin(&w.root, &w.state, None);
    sync::sync_with_review(&f.client, &w, &scope, ACCOUNT, false, false, &mut review)?;
    let n_both = session.wait_notice("conflict-held-v1", Duration::from_secs(5))?;
    test_pipe::signal_event("KeepBoth", n_both["signal"].as_str().unwrap())?;
    review.begin(&w.root, &w.state, None);
    sync::sync_with_review(&f.client, &w, &scope, ACCOUNT, false, false, &mut review)?;
    assert_eq!(fs::read(f.root.join("both.txt"))?, b"local-both");
    assert_eq!(f.drive().content["both"], b"local-both");
    let has_copy = fs::read_dir(&f.root)?
        .filter_map(Result::ok)
        .any(|e| {
            let n = e.file_name().to_string_lossy().to_string();
            n.starts_with("both (conflict ")
                && fs::read(e.path()).ok().as_deref() == Some(b"remote-both".as_slice())
        });
    assert!(has_copy, "expected preserved remote conflict sibling");

    // Choose keep_remote on rem.txt.
    fs::write(f.root.join("rem.txt"), b"local-rem")?;
    f.drive().edit("rem", b"remote-rem");
    session.clear();
    review.begin(&w.root, &w.state, None);
    sync::sync_with_review(&f.client, &w, &scope, ACCOUNT, false, false, &mut review)?;
    let n_rem = session.wait_notice("conflict-held-v1", Duration::from_secs(5))?;
    test_pipe::signal_event("KeepRemote", n_rem["remote"].as_str().unwrap())?;
    review.begin(&w.root, &w.state, None);
    sync::sync_with_review(&f.client, &w, &scope, ACCOUNT, false, false, &mut review)?;
    assert_eq!(fs::read(f.root.join("rem.txt"))?, b"remote-rem");
    assert_eq!(f.drive().content["rem"], b"remote-rem");

    // Choose keep_local on loc.txt.
    fs::write(f.root.join("loc.txt"), b"local-loc")?;
    f.drive().edit("loc", b"remote-loc");
    session.clear();
    review.begin(&w.root, &w.state, None);
    sync::sync_with_review(&f.client, &w, &scope, ACCOUNT, false, false, &mut review)?;
    let n_loc = session.wait_notice("conflict-held-v1", Duration::from_secs(5))?;
    test_pipe::signal_event("KeepLocal", n_loc["local"].as_str().unwrap())?;
    review.begin(&w.root, &w.state, None);
    sync::sync_with_review(&f.client, &w, &scope, ACCOUNT, false, false, &mut review)?;
    assert_eq!(fs::read(f.root.join("loc.txt"))?, b"local-loc");
    assert_eq!(f.drive().content["loc"], b"local-loc");

    // Choose keep_latest across 3 files: local newer, remote newer, same-second tie (keeps both).
    fs::write(f.root.join("lat_local.txt"), b"ll-local")?;
    set_mtime(&f.root.join("lat_local.txt"), t_new)?;
    {
        let mut d = f.drive();
        d.edit("lat_l", b"ll-remote");
        d.files.get_mut("lat_l").unwrap()["modifiedTime"] = json!(t_old);
    }
    fs::write(f.root.join("lat_remote.txt"), b"lr-local")?;
    set_mtime(&f.root.join("lat_remote.txt"), t_old)?;
    {
        let mut d = f.drive();
        d.edit("lat_r", b"lr-remote");
        d.files.get_mut("lat_r").unwrap()["modifiedTime"] = json!(t_new);
    }
    fs::write(f.root.join("lat_tie.txt"), b"lt-local")?;
    set_mtime(&f.root.join("lat_tie.txt"), t_tie)?;
    {
        let mut d = f.drive();
        d.edit("lat_t", b"lt-remote");
        d.files.get_mut("lat_t").unwrap()["modifiedTime"] = json!(t_tie);
    }

    session.clear();
    review.begin(&w.root, &w.state, None);
    sync::sync_with_review(&f.client, &w, &scope, ACCOUNT, false, false, &mut review)?;
    let n_lat = session.wait_notice("conflict-held-v1", Duration::from_secs(5))?;
    assert_eq!(n_lat["count"], 3);
    test_pipe::signal_event("KeepLatest", n_lat["latest"].as_str().unwrap())?;
    review.begin(&w.root, &w.state, None);
    sync::sync_with_review(&f.client, &w, &scope, ACCOUNT, false, false, &mut review)?;

    assert_eq!(f.drive().content["lat_l"], b"ll-local");
    assert_eq!(fs::read(f.root.join("lat_local.txt"))?, b"ll-local");
    assert_eq!(fs::read(f.root.join("lat_remote.txt"))?, b"lr-remote");
    assert_eq!(f.drive().content["lat_r"], b"lr-remote");
    assert_eq!(fs::read(f.root.join("lat_tie.txt"))?, b"lt-local");
    assert_eq!(f.drive().content["lat_t"], b"lt-local");
    let tie_copy = fs::read_dir(&f.root)?
        .filter_map(Result::ok)
        .any(|e| {
            let n = e.file_name().to_string_lossy().to_string();
            n.starts_with("lat_tie (conflict ")
                && fs::read(e.path()).ok().as_deref() == Some(b"lt-remote".as_slice())
        });
    assert!(tie_copy, "same-second tie must keep both versions");
    Ok(())
}

#[cfg(windows)]
#[test]
fn review_missing_item_restore_remove_and_protected_blocks() -> Result<()> {
    use crate::onedrive::wire_tests::test_pipe;
    use cloudsync_base::sync_decision::Review;

    let session = test_pipe::acquire();
    let f = Fixture::new();
    {
        let mut d = f.drive();
        d.insert("del", ROOT, "delete_me.txt", Some(b"bye"));
        d.insert("res", ROOT, "restore_me.txt", Some(b"back"));
        d.insert("chg", ROOT, "changed_me.txt", Some(b"v1"));
        d.insert("dir", ROOT, "nonempty", None);
        d.insert("child", "dir", "nested.txt", Some(b"keep"));
    }
    f.pass(false, false)?;

    fs::remove_file(f.root.join("delete_me.txt"))?;
    fs::remove_file(f.root.join("restore_me.txt"))?;
    fs::remove_file(f.root.join("changed_me.txt"))?;
    fs::remove_dir_all(f.root.join("nonempty"))?;
    f.drive().edit("chg", b"v2");

    let w = Workspace::open(&f.root, &f.temp.path().join("state"))?;
    let scope = Scope {
        root_id: ROOT.into(),
        drive_id: None,
    };
    let mut review = Review::default();

    session.clear();
    review.begin(&w.root, &w.state, None);
    sync::sync_with_review(&f.client, &w, &scope, ACCOUNT, false, false, &mut review)?;
    let held = session.wait_notice("repair-held-v1", Duration::from_secs(5))?;
    let items = held["items"].as_array().unwrap();
    assert_eq!(items.len(), 4);
    assert_eq!(items[0]["path"], "changed_me.txt");
    assert_eq!(items[0]["blocked"], "changed");
    assert_eq!(items[1]["path"], "delete_me.txt");
    assert_eq!(items[1]["blocked"], "");
    assert_eq!(items[2]["path"], "nonempty");
    assert_eq!(items[2]["blocked"], "nonempty");
    assert_eq!(items[3]["path"], "restore_me.txt");
    assert_eq!(items[3]["blocked"], "");

    // Attempting to remove protected item (2 on changed_me.txt) must be rejected fail-closed.
    test_pipe::signal_selection(held["apply"].as_str().unwrap(), &[2, 0, 0, 0])?;
    session.clear();
    review.begin(&w.root, &w.state, None);
    sync::sync_with_review(&f.client, &w, &scope, ACCOUNT, false, false, &mut review)?;
    assert_eq!(f.drive().files["chg"]["trashed"], false);
    let held2 = session.wait_notice("repair-held-v1", Duration::from_secs(5))?;

    // Explicitly restore restore_me.txt (index 3 -> 1).
    test_pipe::signal_selection(held2["apply"].as_str().unwrap(), &[0, 0, 0, 1])?;
    session.clear();
    review.begin(&w.root, &w.state, None);
    sync::sync_with_review(&f.client, &w, &scope, ACCOUNT, false, false, &mut review)?;
    assert_eq!(fs::read(f.root.join("restore_me.txt"))?, b"back");
    let held3 = session.wait_notice("repair-held-v1", Duration::from_secs(5))?;
    assert_eq!(held3["count"], 3);

    // Explicitly trash delete_me.txt (index 1 -> 2), leaving changed_me.txt and nonempty intact.
    test_pipe::signal_selection(held3["apply"].as_str().unwrap(), &[0, 2, 0])?;
    session.clear();
    review.begin(&w.root, &w.state, None);
    sync::sync_with_review(&f.client, &w, &scope, ACCOUNT, false, false, &mut review)?;
    assert_eq!(f.drive().files["del"]["trashed"], true);
    assert_eq!(f.drive().files["chg"]["trashed"], false);
    assert_eq!(f.drive().files["dir"]["trashed"], false);
    assert_eq!(f.drive().files["child"]["trashed"], false);
    Ok(())
}

#[test]
fn stale_uncreated_reservation_and_local_retained_keep_or_exclude() -> Result<()> {
    // 1. Stale uncreated `creates` reservation must not deadlock when a rival item takes the path.
    #[cfg(windows)]
    let session = crate::onedrive::wire_tests::test_pipe::acquire();
    let f = Fixture::new();
    {
        let w = Workspace::open(&f.root, &f.temp.path().join("state"))?;
        let scope = Scope {
            root_id: ROOT.into(),
            drive_id: None,
        };
        let index = super::index::Index::open(&w, &scope, ACCOUNT)?;
        index.reserve("contested.txt", "never_created_id_123")?;
    }
    f.drive().insert("rival_id_456", ROOT, "contested.txt", Some(b"from-cloud"));
    f.pass(false, false)?;
    assert_eq!(fs::read(f.root.join("contested.txt"))?, b"from-cloud");
    {
        let w = Workspace::open(&f.root, &f.temp.path().join("state"))?;
        let scope = Scope {
            root_id: ROOT.into(),
            drive_id: None,
        };
        let index = super::index::Index::open(&w, &scope, ACCOUNT)?;
        assert!(index.pending()?.is_empty(), "stale uncreated reservation must be cleared");
    }

    // 2. LocalRetainedChoice::KeepAndUpload recreates the folder and re-uploads children cleanly.
    #[cfg(windows)]
    {
        let f2 = Fixture::new();
        f2.drive().insert("dir1", ROOT, "kept", None);
        f2.drive().insert("f1", "dir1", "note.txt", Some(b"keep-me"));
        f2.pass(false, false)?;
        let prev_dir = f2.drive().files.remove("dir1");
        let _ = f2.drive().files.remove("f1");
        assert!(prev_dir.is_some());

        use crate::onedrive::wire_tests::test_pipe;
        let w = Workspace::open(&f2.root, &f2.temp.path().join("state"))?;
        let scope = Scope {
            root_id: ROOT.into(),
            drive_id: None,
        };
        use cloudsync_base::sync_decision::Review;
        let mut review = Review::default();
        session.clear();
        review.begin(&w.root, &w.state, None);
        sync::sync_with_review(&f2.client, &w, &scope, ACCOUNT, false, false, &mut review)?;
        let offer = session.wait_notice("local-retained-v1", Duration::from_secs(5))?;
        // 1 = KeepAndUpload
        test_pipe::signal_local_retained(offer["apply"].as_str().unwrap(), &[1])?;
        session.clear();
        review.begin(&w.root, &w.state, None);
        sync::sync_with_review(&f2.client, &w, &scope, ACCOUNT, false, false, &mut review)?;
        let new_dir_id = f2.drive().id("kept");
        assert_ne!(new_dir_id, "dir1");
        let note_id = f2.drive().id("note.txt");
        assert_eq!(f2.drive().content[&note_id], b"keep-me");
    }
    Ok(())
}

#[test]
fn management_metadata_observation_rejects_duplicate_name_and_stale_version()->Result<()> {
    let f=Fixture::new();
    {let mut d=f.drive();d.insert("nest",ROOT,"nest",None);d.insert("inside","nest","item",Some(b"body"));}
    let drive=super::Drive{client:Client::for_test(&f.base),account:ACCOUNT.into(),scope:Scope{root_id:ROOT.into(),drive_id:None},transforms:None,key_gate:Default::default()};
    let observed=drive.store_observe_existing_object("nest/item")?;
    assert_eq!(observed.root_id,ROOT);assert_eq!(observed.parent_id,"nest");assert_eq!(observed.object_id,"inside");assert_eq!(observed.stored_bytes,4);
    {let d=f.drive();assert_eq!(observed.version,d.files["inside"]["version"].as_str().unwrap());}
    f.drive().edit_on_get=Some("inside".into());
    assert!(drive.store_observe_existing_object("nest/item").is_err());
    f.drive().insert("duplicate","nest","ITEM",Some(b"foreign"));
    assert!(drive.store_observe_existing_object("nest/item").is_err());
    let d=f.drive();assert_eq!(d.writes,0);assert_eq!(d.media_calls,0);
    assert_eq!(d.content["duplicate"],b"foreign");assert_eq!(d.content["inside"],b"external update");
    Ok(())
}
