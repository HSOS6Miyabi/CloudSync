//! Drive v3 loopback tests. Each pass reopens the workspace and its on-disk
//! baseline. The fake service accepts only ID-addressed writes.
use super::*;
use crate::model::Workspace;
use axum::{
    body::Bytes,
    extract::{Query, State},
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    Json, Router,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
};

const ROOT: &str = "folder1";
const ACCOUNT: &str = "1234567890";
type Server = Arc<Mutex<Drive>>;

#[derive(Default)]
struct Drive {
    files: BTreeMap<String, Value>,
    content: BTreeMap<String, Vec<u8>>,
    generated: u32,
    writes: usize,
    incomplete: bool,
    lose_reply: bool,
    move_on_get: Option<String>,
    edit_on_get: Option<String>,
    storage_quota: Option<Value>,
    expected_token: Option<String>,
    refreshed_token: Option<String>,
    fail_token_refresh: bool,
    reject_after_refresh: bool,
    about_calls: Vec<String>,
    token_requests: Vec<String>,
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
        let meta = self.bump(id);
        meta["size"] = json!(data.len().to_string());
        meta["sha256Checksum"] = json!(format!("{:x}", Sha256::digest(data)));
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
                    return d.content[id].clone().into_response();
                }
                return ([("etag", file["version"].to_string())], Json(file.clone()))
                    .into_response();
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
    d.writes += 1;
    let written = if method == Method::POST {
        assert!(id.is_empty());
        let new = meta["id"].as_str().unwrap();
        assert!(new.starts_with("generated"));
        if data.is_none() {
            assert_eq!(meta["mimeType"], FOLDER);
        }
        d.insert(
            new,
            meta["parents"][0].as_str().unwrap(),
            meta["name"].as_str().unwrap(),
            data,
        );
        new
    } else {
        assert_eq!(method, Method::PATCH);
        if let Some(etag) = headers.get("if-match") {
            assert_eq!(etag.to_str().unwrap(), d.files[id]["version"].to_string());
        }
        if let Some(bytes) = data {
            d.edit(id, bytes);
        } else {
            let target = d.bump(id);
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
        }
        id
    };
    if std::mem::take(&mut d.lose_reply) {
        // The write committed but the client never received the acknowledgement.
        return StatusCode::BAD_GATEWAY.into_response();
    }
    Json(d.files[written].clone()).into_response()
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
fn shared_store_roundtrip_and_boundaries() -> Result<()> {
    let f = Fixture::new();
    let drive = super::Drive {
        client: f.client,
        account: ACCOUNT.into(),
        scope: Scope {
            root_id: ROOT.into(),
            drive_id: None,
        },
    };
    drive.store_mkdir("nest")?;
    let src1 = f.temp.path().join("src1.bin");
    fs::write(&src1, b"abcde")?;
    drive.store_publish("nest/item", &src1)?;
    let id = f.server.lock().unwrap().id("item");
    assert_eq!(drive.store_list("nest")?, [("nest/item".into(), false)]);
    assert_eq!(drive.store_read("nest/item", 1, 3)?, b"bcd");
    assert_eq!(drive.store_read("nest/item", 0, 5)?, b"abcde");
    assert!(drive.store_delete("nest", true).is_err());
    let src2 = f.temp.path().join("src2.bin");
    fs::write(&src2, b"other")?;
    drive.store_publish("nest/item", &src2)?;
    assert_eq!(f.server.lock().unwrap().id("item"), id);
    let mut out = Vec::new();
    let content = drive.store_copy("nest/item", 5, &mut out)?;
    assert_eq!(out, b"other");
    assert_eq!(content.digest, crate::model::digest(b"other"));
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
