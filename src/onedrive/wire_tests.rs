//! Exercise the real HTTP, delta, local publication, and durable sync paths together.
//! The fixture only speaks Graph over loopback and uses no environment credentials.
use super::{storage_usage, Drive, QuotaUsage, Sync as OneDriveSync};
use crate::remote_store::Config;
use anyhow::Result;
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode as Status, Uri},
    response::{IntoResponse, Response},
    Json, Router,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard},
};

const DELTA: &str = "/v1.0/drives/drive/root/delta";
const ITEMS: &str = "/v1.0/drives/drive/items/";
const WHEN: &str = "2026-01-02T03:04:05Z";

#[derive(Default)]
enum QuotaMode {
    #[default]
    Default,
    Omitted,
    Custom(Value),
}

#[derive(Default)]
struct Graph {
    origin: String,
    account: &'static str,
    files: BTreeMap<String, (Value, Vec<u8>)>,
    changes: Vec<Value>,
    rev: usize,
    polls: Vec<Option<usize>>,
    downloads: usize,
    delete_requests: usize,
    fail_page: bool,
    expire: bool,
    nested_resync: bool,
    upload_differences: bool,
    reject_write: bool,
    sparse: bool,
    corrupt_download: bool,
    quota: QuotaMode,
    expected_bearer: Option<String>,
    token_refreshes: usize,
    fail_token_refresh: bool,
}

fn root() -> Value {
    json!({"id":"root","name":"root","folder":{},"root":{},"size":0,
           "lastModifiedDateTime":WHEN,"eTag":"\"root-tag\""})
}

impl Graph {
    fn next_etag(&mut self) -> String {
        let tag = format!("\"v{}\"", self.rev);
        self.rev += 1;
        tag
    }

    fn put(&mut self, id: &str, name: &str, data: &[u8]) -> Value {
        self.put_in("root", id, name, data)
    }

    fn put_with_mtime(
        &mut self,
        parent: &str,
        id: &str,
        name: &str,
        data: &[u8],
        mtime: &str,
    ) -> Value {
        let etag = self.next_etag();
        let item = json!({
            "id":id,"name":name,"parentReference":{"id":parent,"driveId":"drive"},
            "eTag":etag,"file":{"hashes":super::hashes::compute_all(data)},"size":data.len(),
            "lastModifiedDateTime":WHEN,
            "fileSystemInfo":{"lastModifiedDateTime":mtime},
            "cTag":format!("\"{}\"",blake3::hash(data)),
        });
        self.changes.push(item.clone());
        self.files
            .insert(id.to_owned(), (item.clone(), data.to_vec()));
        item
    }

    fn put_in(&mut self, parent: &str, id: &str, name: &str, data: &[u8]) -> Value {
        self.put_with_mtime(parent, id, name, data, WHEN)
    }

    fn folder(&mut self, parent: &str, id: &str, name: &str) -> Value {
        let etag = self.next_etag();
        let item = json!({
            "id":id,"name":name,"parentReference":{"id":parent,"driveId":"drive"},
            "eTag":etag,"folder":{},
            "lastModifiedDateTime":WHEN,
        });
        self.changes.push(item.clone());
        self.files.insert(id.to_owned(), (item.clone(), Vec::new()));
        item
    }

    fn child(&self, parent: &str, name: &str) -> Option<&Value> {
        self.files
            .values()
            .map(|(item, _)| item)
            .find(|item| item["name"] == name && item["parentReference"]["id"] == parent)
    }

    fn remove(&mut self, id: &str) {
        assert!(
            !self
                .files
                .values()
                .any(|(item, _)| item["parentReference"]["id"] == id),
            "deleting a nonempty folder"
        );
        self.files.remove(id).unwrap();
        self.changes
            .push(json!({"id":id,"deleted":{"state":"deleted"}}));
    }

    fn delta(&mut self, uri: &Uri) -> Response {
        let query = uri.query().unwrap_or("");
        let link = format!("{}{}", self.origin, DELTA);
        if query == "page=2%2Bopaque" {
            if self.fail_page {
                return Status::BAD_GATEWAY.into_response();
            }
            return Json(json!({"value":[],"@odata.deltaLink":format!("{link}?token={}",self.changes.len())})).into_response();
        }
        let cursor = query
            .strip_prefix("token=")
            .map(|token| token.parse::<usize>().unwrap());
        self.polls.push(cursor);
        let values = if let Some(n) = cursor {
            if std::mem::take(&mut self.expire) {
                let code = if self.upload_differences {
                    "resyncChangesUploadDifferences"
                } else {
                    "resyncChangesApplyDifferences"
                };
                let body = if self.nested_resync {
                    json!({"error":{"code":"resyncRequired","innerError":{"code":code}}})
                } else {
                    json!({"error":{"code":code}})
                };
                return (Status::GONE, Json(body)).into_response();
            }
            self.changes[n..].to_vec()
        } else {
            std::iter::once(root())
                .chain(self.files.values().map(|(item, _)| item.clone()))
                .collect()
        };
        Json(json!({"value":values,"@odata.nextLink":format!("{link}?page=2%2Bopaque")}))
            .into_response()
    }

    fn request(&mut self, method: Method, uri: Uri, headers: HeaderMap, data: Bytes) -> Response {
        if method == Method::DELETE {
            self.delete_requests += 1;
        }
        let decoded = percent_encoding::percent_decode_str(uri.path())
            .decode_utf8()
            .unwrap();
        let path = decoded.as_ref();
        let auth = headers.get("authorization");
        if let Some(id) = path.strip_prefix("/cdn/") {
            assert!(auth.is_none(), "Graph bearer leaked to download URL");
            self.downloads += 1;
            let mut bytes = self.files[id].1.clone();
            if self.corrupt_download && !bytes.is_empty() {
                bytes[0] ^= 0xff;
            }
            return bytes.into_response();
        }
        if path == "/oauth2/v2.0/token" {
            assert_eq!(method, Method::POST);
            assert!(auth.is_none(), "Graph bearer leaked to token endpoint");
            self.token_refreshes += 1;
            if self.fail_token_refresh {
                return (
                    Status::UNAUTHORIZED,
                    Json(json!({"error":"invalid_grant","error_description":"super-secret-oauth-leak"})),
                )
                    .into_response();
            }
            let form = String::from_utf8(data.to_vec()).unwrap();
            assert_eq!(
                form,
                "grant_type=refresh_token&client_id=quota-app&refresh_token=refresh-secret-1"
            );
            return Json(json!({
                "token_type": "Bearer",
                "access_token": "refreshed-access-token",
                "expires_in": 3600,
                "refresh_token": "refresh-secret-2"
            }))
            .into_response();
        }
        if let Some(expected) = &self.expected_bearer {
            if auth.and_then(|v| v.to_str().ok()) != Some(expected.as_str()) {
                return Status::UNAUTHORIZED.into_response();
            }
        } else {
            assert_eq!(auth.unwrap(), "Bearer test");
        }
        match path {
            "/v1.0/me/drive" | "/v1.0/drives/drive" => {
                let mut drive = json!({"id":"drive","driveType":self.account});
                match &self.quota {
                    QuotaMode::Default => {
                        let used: u64 = self.files.values().map(|(_, b)| b.len() as u64).sum();
                        let total: u64 = 1_099_511_627_776;
                        drive["quota"] = json!({
                            "total": total,
                            "used": used,
                            "remaining": total.saturating_sub(used),
                            "deleted": 0,
                            "state": "normal"
                        });
                    }
                    QuotaMode::Omitted => {}
                    QuotaMode::Custom(quota) => {
                        drive["quota"] = quota.clone();
                    }
                }
                return Json(drive).into_response();
            }
            "/v1.0/drives/drive/root" | "/v1.0/drives/drive/items/root" => {
                return Json(root()).into_response()
            }
            DELTA => return self.delta(&uri),
            _ => {}
        }
        let Some(tail) = path.strip_prefix(ITEMS) else {
            panic!("unexpected {method} {uri}")
        };
        if let Some(parent) = tail.strip_suffix("/children") {
            assert!(parent == "root" || self.files[parent].0["folder"].is_object());
            if method == Method::POST {
                let body: Value = serde_json::from_slice(&data).unwrap();
                assert!(body["folder"].is_object());
                assert_eq!(body["@microsoft.graph.conflictBehavior"], "fail");
                let name = body["name"].as_str().unwrap();
                if self.child(parent, name).is_some() {
                    return Status::CONFLICT.into_response();
                }
                let id = format!("dir{}", self.changes.len());
                return (Status::CREATED, Json(self.folder(parent, &id, name))).into_response();
            }
            assert_eq!(method, Method::GET);
            let children: Vec<_> = self
                .files
                .values()
                .map(|(item, _)| item)
                .filter(|item| item["parentReference"]["id"] == parent)
                .collect();
            return Json(json!({"value": children})).into_response();
        }
        if let Some((parent, by_name)) = tail.split_once(":/") {
            if method == Method::PUT {
                assert!(parent == "root" || self.files[parent].0["folder"].is_object());
                let name = by_name.strip_suffix(":/content").unwrap();
                assert_eq!(headers["if-none-match"], "*");
                assert!(uri.query().unwrap().contains("conflictBehavior=fail"));
                if self.child(parent, name).is_some() {
                    return Status::CONFLICT.into_response();
                }
                let id = format!("new{}", self.changes.len());
                let created = self.put_in(parent, &id, name, &data);
                return (
                    Status::CREATED,
                    Json(if self.sparse {
                        json!({"id":id})
                    } else {
                        created
                    }),
                )
                    .into_response();
            }
            assert_eq!(method, Method::GET);
            return self
                .child(parent, by_name)
                .map(|item| Json(item.clone()).into_response())
                .unwrap_or_else(|| Status::NOT_FOUND.into_response());
        }
        let id = tail.strip_suffix("/content").unwrap_or(tail);
        let Some((item, _)) = self.files.get(id) else {
            return Status::NOT_FOUND.into_response();
        };
        if method == Method::GET {
            if id == tail {
                return Json(item.clone()).into_response();
            }
            return (
                Status::FOUND,
                [("location", format!("{}/cdn/{id}?sig=private", self.origin))],
            )
                .into_response();
        }
        assert_eq!(headers["if-match"], item["eTag"].as_str().unwrap());
        if self.reject_write {
            return Status::PRECONDITION_FAILED.into_response();
        }
        match method {
            Method::DELETE => {
                self.remove(id);
                Status::NO_CONTENT.into_response()
            }
            Method::PUT => {
                let name = item["name"].as_str().unwrap().to_owned();
                let parent = item["parentReference"]["id"].as_str().unwrap().to_owned();
                Json(self.put_in(&parent, id, &name, &data)).into_response()
            }
            Method::PATCH => {
                let patch: Value = serde_json::from_slice(&data).unwrap();
                if let Some(mtime) = patch["fileSystemInfo"]["lastModifiedDateTime"].as_str() {
                    let etag = self.next_etag();
                    let entry = self.files.get_mut(id).unwrap();
                    entry.0["eTag"] = json!(etag);
                    entry.0["fileSystemInfo"] = json!({"lastModifiedDateTime": mtime});
                    let updated = entry.0.clone();
                    if self.changes.last().is_some_and(|c| c["id"] == id) {
                        *self.changes.last_mut().unwrap() = updated.clone();
                    } else {
                        self.changes.push(updated.clone());
                    }
                    return Json(if self.sparse {
                        json!({"id":id})
                    } else {
                        updated
                    })
                    .into_response();
                }
                let parent = patch["parentReference"]["id"].as_str().unwrap();
                assert_eq!(patch["@microsoft.graph.conflictBehavior"], "fail");
                let name = patch["name"].as_str().unwrap();
                if item["folder"].is_object() {
                    return Json(self.folder(parent, id, name)).into_response();
                }
                let bytes = self.files[id].1.clone();
                let moved = self.put_in(parent, id, name, &bytes);
                Json(if self.sparse {
                    json!({"id":id,"name":name})
                } else {
                    moved
                })
                .into_response()
            }
            _ => panic!("unexpected {method} {uri}"),
        }
    }
}

type Shared = Arc<Mutex<Graph>>;

async fn handle(
    State(graph): State<Shared>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    data: Bytes,
) -> Response {
    graph.lock().unwrap().request(method, uri, headers, data)
}

struct Fixture {
    _runtime: tokio::runtime::Runtime,
    _tmp: tempfile::TempDir,
    root: PathBuf,
    state: PathBuf,
    config: Config,
    graph: Shared,
}

impl Fixture {
    fn new(account: &'static str) -> Result<Self> {
        crate::remote_store::initialize_tls();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        let socket = runtime.block_on(tokio::net::TcpListener::bind(("127.0.0.1", 0)))?;
        let origin = format!("http://{}", socket.local_addr()?);
        let config = Config {
            backend: "onedrive".into(),
            options: BTreeMap::from([
                ("test_endpoint".into(), format!("{origin}/v1.0")),
                ("access_token".into(), "test".into()),
                ("account_type".into(), account.into()),
            ]),
            credentials: BTreeMap::new(),
        };
        let graph = Arc::new(Mutex::new(Graph {
            origin,
            account,
            ..Graph::default()
        }));
        let router = Router::new().fallback(handle).with_state(graph.clone());
        runtime.spawn(async move { axum::serve(socket, router).await.unwrap() });
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("root");
        let state = tmp.path().join("state");
        fs::create_dir(&root)?;
        fs::create_dir(&state)?;
        Ok(Self {
            _runtime: runtime,
            _tmp: tmp,
            root,
            state,
            config,
            graph,
        })
    }

    fn remote(&self) -> MutexGuard<'_, Graph> {
        self.graph.lock().unwrap()
    }

    fn open(&self, initialize: bool) -> Result<OneDriveSync> {
        OneDriveSync::open(&self.root, &self.state, &self.config, initialize)
    }
}

#[test]
fn personal_delta_survives_reopen_rename_update_and_tombstone() -> Result<()> {
    let f = Fixture::new("personal")?;
    f.remote().put("a", "original.txt", b"first");
    f.open(true)?.sync_once()?;
    let original = f.root.join("original.txt");
    assert_eq!(fs::read(&original)?, b"first");
    let mut sync = f.open(false)?;
    sync.set_deletions(true, true);
    f.remote().put("a", "renamed.txt", b"first");
    sync.sync_once()?;
    let renamed = f.root.join("renamed.txt");
    assert!(!original.exists());
    assert_eq!(fs::read(&renamed)?, b"first");
    assert_eq!(
        f.remote().downloads,
        1,
        "remote rename should use stable ID"
    );
    assert_eq!(f.remote().polls, [None, Some(1)]);
    f.remote().put("a", "renamed.txt", b"second");
    sync.sync_once()?;
    assert_eq!(fs::read(&renamed)?, b"second");
    f.remote().remove("a");
    sync.sync_once()?;
    assert!(!renamed.exists());
    Ok(())
}

#[test]
fn business_conditional_create_edit_and_delete() -> Result<()> {
    let f = Fixture::new("business")?;
    let local = f.root.join("report #1.txt");
    fs::write(&local, b"draft")?;
    let mut sync = f.open(true)?;
    sync.set_deletions(true, true);
    sync.sync_once()?;
    assert_eq!(f.remote().files["new0"].1, b"draft");
    fs::write(&local, b"ready")?;
    f.remote().reject_write = true;
    assert!(sync.sync_once().is_err());
    assert_eq!(f.remote().files["new0"].1, b"draft");
    assert_eq!(fs::read(&local)?, b"ready");
    f.remote().reject_write = false;
    sync.sync_once()?;
    assert_eq!(f.remote().files["new0"].1, b"ready");
    fs::remove_file(&local)?;
    sync.sync_once()?;
    assert!(f.remote().files.is_empty());
    Ok(())
}

#[test]
fn local_rename_preserves_remote_item_id() -> Result<()> {
    let f = Fixture::new("personal")?;
    f.remote().put("stable", "before.txt", b"contents");
    let mut sync = f.open(true)?;
    sync.sync_once()?;
    fs::rename(f.root.join("before.txt"), f.root.join("after.txt"))?;
    sync.sync_once()?;
    sync.sync_once()?;
    let graph = f.remote();
    assert_eq!(graph.files.len(), 1);
    assert_eq!(graph.files["stable"].0["name"], "after.txt");
    assert_eq!(graph.files["stable"].1, b"contents");
    assert!(!f.root.join("before.txt").exists());
    Ok(())
}

#[test]
fn default_policy_retains_baseline_without_resurrecting_deleted_files() -> Result<()> {
    let f = Fixture::new("business")?;
    f.remote().put("saved", "kept.txt", b"important");
    f.remote().put("other", "other.txt", b"stay");
    let mut sync = f.open(true)?;
    sync.sync_once()?;
    let local = f.root.join("kept.txt");
    let other_local = f.root.join("other.txt");
    assert_eq!(fs::read(&local)?, b"important");
    assert_eq!(fs::read(&other_local)?, b"stay");

    // Local delete with delete_remote=false must NOT resurrect locally or delete remotely.
    fs::remove_file(&local)?;
    sync.sync_once()?;
    sync.sync_once()?;
    assert!(!local.exists(), "deleted local file must not be resurrected");
    assert_eq!(f.remote().files["saved"].1, b"important");

    // Remote delete with delete_local=false must NOT resurrect remotely or delete locally.
    f.remote().remove("other");
    sync.sync_once()?;
    // Also survives reopening durable state from disk.
    drop(sync);
    let mut sync = f.open(false)?;
    sync.sync_once()?;
    assert_eq!(fs::read(&other_local)?, b"stay");
    assert!(
        f.remote().child("root", "other.txt").is_none(),
        "deleted remote file must not be resurrected"
    );

    // Deleting the remaining side clears the stale baseline so recreating works cleanly.
    f.remote().remove("saved");
    fs::remove_file(&other_local)?;
    sync.sync_once()?;
    fs::write(&local, b"brand-new")?;
    sync.sync_once()?;
    assert_eq!(fs::read(&local)?, b"brand-new");
    let created = f.remote().child("root", "kept.txt").unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(f.remote().files[&created].1, b"brand-new");
    Ok(())
}

#[test]
fn failed_page_preserves_checkpoint_and_expired_cursor_rebuilds() -> Result<()> {
    let f = Fixture::new("business")?;
    f.remote().put("a", "a.txt", b"initial");
    f.open(true)?.sync_once()?;
    let local = f.root.join("a.txt");
    f.remote().put("a", "a.txt", b"new");
    f.remote().fail_page = true;
    assert!(f.open(false)?.sync_once().is_err());
    assert_eq!(fs::read(&local)?, b"initial");
    f.remote().fail_page = false;
    f.open(false)?.sync_once()?;
    assert_eq!(fs::read(&local)?, b"new");
    assert_eq!(f.remote().polls, [None, Some(1), Some(1)]);
    f.remote().expire = true;
    f.remote().put("a", "a.txt", b"latest");
    f.open(false)?.sync_once()?;
    assert_eq!(fs::read(&local)?, b"latest");
    assert!(f.remote().polls.ends_with(&[Some(2), None]));
    Ok(())
}

#[test]
fn divergent_edits_preserve_both_and_converge() -> Result<()> {
    let f = Fixture::new("personal")?;
    f.remote().put("a", "note.txt", b"common");
    let mut sync = f.open(true)?;
    sync.sync_once()?;
    let local = f.root.join("note.txt");
    fs::write(&local, b"local edit")?;
    f.remote().put("a", "note.txt", b"cloud edit");
    sync.sync_once()?;
    assert_eq!(fs::read(&local)?, b"cloud edit");
    sync.sync_once()?;
    sync.sync_once()?;
    let graph = f.remote();
    assert_eq!(graph.files.len(), 2);
    assert_eq!(graph.files["a"].1, b"cloud edit");
    let (copy, data) = graph
        .files
        .values()
        .find(|(_, data)| data.as_slice() == b"local edit")
        .unwrap();
    assert_eq!(
        fs::read(f.root.join(copy["name"].as_str().unwrap()))?,
        *data
    );
    Ok(())
}

#[test]
fn generic_store_and_connection_probe_use_the_bound_drive() -> Result<()> {
    let mut f = Fixture::new("business")?;
    f.config.options.insert("drive_id".into(), "drive".into());
    let store = f.config.open()?;
    store.put_bytes("a.txt", b"first")?;
    assert_eq!(store.read_all("a.txt")?, b"first");
    store.put_bytes("a.txt", b"second")?;
    super::Drive::open(&f.config)?.connection_test(true)?;
    assert_eq!(store.list("")?, ["a.txt"]);
    assert_eq!(store.read_all("a.txt")?, b"second");
    store.delete_file("a.txt")?;
    assert!(store.stat("a.txt")?.is_none());
    Ok(())
}

#[test]
fn selected_folder_stays_scoped_and_cannot_rebind_to_drive_root() -> Result<()> {
    let mut f = Fixture::new("business")?;
    f.config.options.insert("root".into(), "selected".into());
    {
        let mut graph = f.remote();
        graph.folder("root", "selected-id", "selected");
        graph.put("outside", "other.txt", b"outside");
        graph.put_in("selected-id", "inside", "included.txt", b"inside");
    }
    f.open(true)?.sync_once()?;
    assert_eq!(fs::read(f.root.join("included.txt"))?, b"inside");
    assert!(!f.root.join("other.txt").exists());
    f.config.options.remove("root");
    assert!(f.open(false).is_err());
    assert_eq!(f.remote().polls, [None]);
    Ok(())
}

#[test]
fn parent_only_rename_carries_descendants_without_transferring_again() -> Result<()> {
    let f = Fixture::new("personal")?;
    {
        let mut graph = f.remote();
        graph.folder("root", "parent", "before");
        graph.folder("parent", "child", "inner");
        graph.put_in("child", "file", "document.txt", b"unchanged");
        graph.put_in("parent", "empty", "empty.txt", b"");
    }
    f.open(true)?.sync_once()?;
    assert_eq!(
        fs::read(f.root.join("before/inner/document.txt"))?,
        b"unchanged"
    );
    assert_eq!(fs::metadata(f.root.join("before/empty.txt"))?.len(), 0);
    // Graph only reports the changed ancestor, leaving all child IDs intact.
    f.remote().folder("root", "parent", "after");
    let mut sync = f.open(false)?;
    sync.sync_once()?;
    sync.sync_once()?;
    assert!(!f.root.join("before").exists());
    assert_eq!(
        fs::read(f.root.join("after/inner/document.txt"))?,
        b"unchanged"
    );
    assert_eq!(fs::metadata(f.root.join("after/empty.txt"))?.len(), 0);
    let graph = f.remote();
    assert_eq!(graph.files.len(), 4);
    assert_eq!(graph.polls, [None, Some(4), Some(5)]);
    assert_eq!(graph.changes.len(), 5, "unexpected remote mutation");
    assert_eq!(graph.downloads, 1, "unchanged bytes downloaded twice");
    Ok(())
}

#[test]
fn local_folder_rename_preserves_descendants_and_distinct_equal_files() -> Result<()> {
    let f = Fixture::new("business")?;
    {
        let mut graph = f.remote();
        graph.folder("root", "folder", "before");
        graph.put_in("folder", "child", "report.txt", b"identical");
        graph.put("remove", "old.txt", b"identical");
    }
    f.open(true)?.sync_once()?;
    fs::rename(f.root.join("before"), f.root.join("after"))?;
    fs::copy(f.root.join("old.txt"), f.root.join("new.txt"))?;
    fs::remove_file(f.root.join("old.txt"))?;
    let mut sync = f.open(false)?;
    sync.set_deletions(true, true);
    sync.sync_once()?;
    sync.sync_once()?;
    let graph = f.remote();
    assert_eq!(graph.files["folder"].0["name"], "after");
    assert_eq!(graph.files["child"].0["parentReference"]["id"], "folder");
    assert!(!graph.files.contains_key("remove"));
    assert!(graph.child("root", "new.txt").is_some());
    assert_eq!(graph.downloads, 2);
    Ok(())
}

#[test]
fn sparse_upload_and_move_receipts_recheck_the_bytes() -> Result<()> {
    let f = Fixture::new("personal")?;
    f.remote().sparse = true;
    fs::write(f.root.join("before"), b"data")?;
    let mut sync = f.open(true)?;
    sync.sync_once()?;
    fs::rename(f.root.join("before"), f.root.join("after"))?;
    sync.sync_once()?;
    let graph = f.remote();
    assert_eq!(graph.files["new0"].0["name"], "after");
    assert_eq!(graph.downloads, 2);
    Ok(())
}

#[test]
fn expired_upload_differences_preserves_unchanged_local_version() -> Result<()> {
    let f = Fixture::new("business")?;
    f.remote().put("file", "name", b"local");
    let mut sync = f.open(true)?;
    sync.set_deletions(true, true);
    sync.sync_once()?;
    f.remote().put("file", "name", b"cloud");
    f.remote().expire = true;
    f.remote().upload_differences = true;
    sync.sync_once()?;
    sync.sync_once()?;
    let graph = f.remote();
    assert_eq!(graph.files["file"].1, b"cloud");
    assert!(graph.files.values().any(|(_, data)| data == b"local"));
    Ok(())
}

#[test]
fn folder_move_cannot_recycle_a_newly_excluded_descendant() -> Result<()> {
    let f = Fixture::new("personal")?;
    f.remote().folder("root", "dir", "before");
    f.remote()
        .put_in("dir", "file", "private.txt", b"important");
    fs::write(f.state.join("exclusions.txt"), "path:after/private.txt\n")?;
    let mut sync = f.open(true)?;
    sync.set_deletions(true, true);
    sync.sync_once()?;
    fs::rename(f.root.join("before"), f.root.join("after"))?;
    assert!(sync.sync_once().is_err());
    let graph = f.remote();
    assert_eq!(graph.changes.len(), 2);
    assert_eq!(graph.files["file"].1, b"important");
    Ok(())
}

#[test]
fn pause_stop_and_exclusions_do_not_advance_or_lose_changes() -> Result<()> {
    let f = Fixture::new("business")?;
    f.remote().put("skip", "hidden.txt", b"cloud");
    fs::write(f.root.join("private.txt"), b"local")?;
    fs::write(
        f.state.join("exclusions.txt"),
        "path:hidden.txt\npath:private.txt\n",
    )?;
    fs::write(f.state.join("pause.request"), "0\n")?;
    let mut sync = f.open(true)?;
    assert!(sync.run(true, 1).is_err());
    assert!(f.remote().polls.is_empty());
    fs::remove_file(f.state.join("pause.request"))?;
    fs::write(f.state.join("sync.request"), "1\n")?;
    sync.run(true, 1)?;
    assert!(!f.state.join("sync.request").exists());
    assert!(!f.root.join("hidden.txt").exists());
    assert_eq!(f.remote().files.len(), 1);
    fs::remove_file(f.state.join("exclusions.txt"))?;
    fs::write(f.state.join("stop.request"), "1\n")?;
    sync.run(false, 1)?;
    assert_eq!(f.remote().polls, [None]);
    drop(sync);
    f.open(false)?.sync_once()?;
    assert_eq!(fs::read(f.root.join("hidden.txt"))?, b"cloud");
    assert_eq!(f.remote().files.len(), 2);
    Ok(())
}

#[test]
fn replaced_tracked_directory_cannot_recycle_children() -> Result<()> {
    let f = Fixture::new("business")?;
    f.remote().folder("root", "dir", "reports");
    f.remote().put_in("dir", "a", "a.txt", b"first");
    f.remote().put_in("dir", "b", "b.txt", b"second");
    f.open(true)?.sync_once()?;
    let index = f.state.join("onedrive-v1.json");
    let checkpoint = fs::read(&index)?;
    let dir = f.root.join("reports");
    let original = f._tmp.path().join("retained");
    fs::rename(&dir, &original)?;
    fs::create_dir(&dir)?;

    let mut sync = f.open(false)?;
    // Neither disabling deletion nor a Graph upload-differences resync can adopt the stand-in.
    for (delete_remote, expire) in [(true, false), (false, false), (true, true)] {
        sync.set_deletions(false, delete_remote);
        f.remote().expire = expire;
        f.remote().upload_differences = expire;
        let result = sync.sync_once();
        assert_eq!(f.remote().delete_requests, 0);
        assert_eq!(
            result.unwrap_err().to_string(),
            "OneDrive tracked directory was replaced: reports"
        );
        assert_eq!(fs::read(&index)?, checkpoint);
    }

    fs::remove_dir(&dir)?;
    fs::rename(original, &dir)?;
    sync.sync_once()?;
    let graph = f.remote();
    assert_eq!(graph.delete_requests, 0);
    assert_eq!(graph.changes.len(), 3);
    assert_eq!(graph.downloads, 2);
    Ok(())
}

#[test]
fn local_nested_folders_upload_and_recycle_leaf_first() -> Result<()> {
    let f = Fixture::new("business")?;
    let outer = f.root.join("reports");
    let inner = outer.join("quarter 1");
    fs::create_dir_all(&inner)?;
    fs::write(inner.join("report.txt"), b"ready")?;
    fs::write(inner.join("empty.txt"), b"")?;
    let mut sync = f.open(true)?;
    sync.set_deletions(true, true);
    sync.sync_once()?;
    sync.sync_once()?;
    {
        let graph = f.remote();
        let parent = graph.child("root", "reports").unwrap()["id"]
            .as_str()
            .unwrap();
        let child = graph.child(parent, "quarter 1").unwrap()["id"]
            .as_str()
            .unwrap();
        for (name, expected) in [
            ("report.txt", b"ready".as_slice()),
            ("empty.txt", b"".as_slice()),
        ] {
            let file = graph.child(child, name).unwrap();
            assert!(file["file"].is_object());
            assert_eq!(graph.files[file["id"].as_str().unwrap()].1, expected);
        }
        assert_eq!(graph.changes.len(), 4);
    }
    fs::remove_file(inner.join("report.txt"))?;
    fs::remove_file(inner.join("empty.txt"))?;
    fs::remove_dir(inner)?;
    fs::remove_dir(&outer)?;
    sync.sync_once()?;
    sync.sync_once()?;
    assert!(!outer.exists());
    let graph = f.remote();
    assert!(graph.files.is_empty());
    assert_eq!(graph.changes.len(), 8);
    assert!(graph.changes[4..]
        .iter()
        .all(|item| item["deleted"].is_object()));
    Ok(())
}

#[test]
fn quota_wire_personal_and_business_finite() -> Result<()> {
    // Personal drive via /me/drive (drive_id omitted)
    let personal = Fixture::new("personal")?;
    personal.remote().quota = QuotaMode::Custom(json!({
        "total": 5_368_709_120u64,
        "used": 1_073_741_824u64,
        "remaining": 4_294_967_296u64,
        "state": "normal"
    }));
    let usage = storage_usage(&personal.config)?;
    assert_eq!(
        usage,
        QuotaUsage {
            total_bytes: Some(5_368_709_120),
            used_bytes: Some(1_073_741_824),
            free_bytes: Some(4_294_967_296),
            state: Some("normal".into()),
            drive_type: "personal".into(),
        }
    );

    // Over-quota (`used > total`) reports honestly with `free_bytes = Some(0)`.
    personal.remote().quota = QuotaMode::Custom(json!({
        "total": 1_000_000u64,
        "used": 1_250_000u64,
        "remaining": 0u64,
        "state": "exceeded"
    }));
    assert_eq!(
        storage_usage(&personal.config)?,
        QuotaUsage {
            total_bytes: Some(1_000_000),
            used_bytes: Some(1_250_000),
            free_bytes: Some(0),
            state: Some("exceeded".into()),
            drive_type: "personal".into(),
        }
    );

    // Business drive via /drives/{drive_id} and Drive::quota(), verifying that
    // free_bytes is always computed as total.saturating_sub(used) even when
    // Graph reports a smaller `remaining` (e.g. recycle bin overhead).
    let mut business = Fixture::new("business")?;
    business.config.options.insert("drive_id".into(), "drive".into());
    business.remote().quota = QuotaMode::Custom(json!({
        "total": 1_099_511_627_776u64,
        "used": 250_000_000_000u64,
        "remaining": 800_000_000_000u64,
        "state": "nearing"
    }));
    let expected = QuotaUsage {
        total_bytes: Some(1_099_511_627_776),
        used_bytes: Some(250_000_000_000),
        free_bytes: Some(1_099_511_627_776 - 250_000_000_000),
        state: Some("nearing".into()),
        drive_type: "business".into(),
    };
    assert_eq!(storage_usage(&business.config)?, expected);
    assert_eq!(Drive::open(&business.config)?.quota()?, expected);
    Ok(())
}

#[test]
fn quota_wire_unlimited_or_missing_total_never_fabricates_total() -> Result<()> {
    let f = Fixture::new("business")?;
    // Absent `total`
    f.remote().quota = QuotaMode::Custom(json!({
        "used": 987_654_321u64,
        "state": "normal"
    }));
    assert_eq!(
        storage_usage(&f.config)?,
        QuotaUsage {
            total_bytes: None,
            used_bytes: Some(987_654_321),
            free_bytes: None,
            state: Some("normal".into()),
            drive_type: "business".into(),
        }
    );

    // Zero `total` with bogus `remaining` still yields None total & free
    f.remote().quota = QuotaMode::Custom(json!({
        "total": 0,
        "used": 123_456u64,
        "remaining": 999_999u64
    }));
    assert_eq!(
        storage_usage(&f.config)?,
        QuotaUsage {
            total_bytes: None,
            used_bytes: Some(123_456),
            free_bytes: None,
            state: None,
            drive_type: "business".into(),
        }
    );
    Ok(())
}

#[test]
fn quota_wire_malformed_or_inconsistent_fails_closed() -> Result<()> {
    let f = Fixture::new("personal")?;
    // Missing quota object altogether
    f.remote().quota = QuotaMode::Omitted;
    assert!(storage_usage(&f.config).is_err());

    for bad in [
        json!({"total": 1000, "used": 100, "remaining": 1001}),
        json!({"total": -10, "used": 5}),
        json!({"total": 1000, "used": -5}),
        json!({"total": 1000, "used": "500"}),
        json!({"total": 1000, "used": 12.5}),
        json!({"total": 9_007_199_254_740_992u64, "used": 1}),
        json!({}),
    ] {
        f.remote().quota = QuotaMode::Custom(bad.clone());
        assert!(
            storage_usage(&f.config).is_err(),
            "expected fail-closed for {bad}"
        );
    }
    Ok(())
}

#[test]
fn quota_wire_401_triggers_token_refresh_and_retry_without_leaking_tokens() -> Result<()> {
    let mut f = Fixture::new("personal")?;
    let origin = f.remote().origin.clone();
    {
        let mut graph = f.remote();
        graph.expected_bearer = Some("Bearer refreshed-access-token".into());
        graph.quota = QuotaMode::Custom(json!({
            "total": 10_000_000u64,
            "used": 2_500_000u64,
            "remaining": 7_500_000u64,
            "state": "normal"
        }));
    }
    f.config
        .options
        .insert("access_token".into(), "expired-access-token".into());
    f.config
        .options
        .insert("refresh_token".into(), "refresh-secret-1".into());
    f.config.options.insert("client_id".into(), "quota-app".into());
    f.config.options.insert(
        "test_token_endpoint".into(),
        format!("{origin}/oauth2/v2.0/token"),
    );

    let usage = storage_usage(&f.config)?;
    assert_eq!(f.remote().token_refreshes, 1);
    assert_eq!(
        usage,
        QuotaUsage {
            total_bytes: Some(10_000_000),
            used_bytes: Some(2_500_000),
            free_bytes: Some(7_500_000),
            state: Some("normal".into()),
            drive_type: "personal".into(),
        }
    );

    // If token refresh fails, error must fail closed without leaking secrets.
    f.remote().fail_token_refresh = true;
    let err = storage_usage(&f.config).unwrap_err();
    let rendered = format!("{err:#}");
    for secret in [
        "expired-access-token",
        "refresh-secret-1",
        "refreshed-access-token",
        "super-secret-oauth-leak",
    ] {
        assert!(
            !rendered.contains(secret),
            "error leaked secret {secret:?}: {rendered}"
        );
    }
    Ok(())
}

#[test]
fn case_only_file_rename_converges_both_ways_while_true_collision_fails_closed() -> Result<()> {
    let f = Fixture::new("personal")?;
    f.remote().put("a", "note.txt", b"hello");
    let mut sync = f.open(true)?;
    sync.sync_once()?;
    assert_eq!(f.remote().downloads, 1);

    // Remote case-only rename converges without re-downloading.
    f.remote().put("a", "Note.txt", b"hello");
    sync.sync_once()?;
    assert_eq!(f.remote().downloads, 1);
    assert_eq!(fs::read(f.root.join("Note.txt"))?, b"hello");

    // Local case-only rename preserves remote item ID.
    fs::rename(f.root.join("Note.txt"), f.root.join("NOTE.txt"))?;
    sync.sync_once()?;
    {
        let graph = f.remote();
        assert_eq!(graph.files.len(), 1);
        assert_eq!(graph.files["a"].0["name"], "NOTE.txt");
    }

    // Independent case collision (two distinct new files) still fails closed.
    fs::write(f.root.join("clash.txt"), b"local")?;
    f.remote().put("b", "Clash.txt", b"remote");
    let err = sync.sync_once().unwrap_err();
    assert!(format!("{err:#}").contains("case collision"));
    assert_eq!(fs::read(f.root.join("clash.txt"))?, b"local");
    assert_eq!(f.remote().files["b"].1, b"remote");
    Ok(())
}

#[test]
fn download_verifies_native_hashes_and_rejects_corrupted_cdn_bytes() -> Result<()> {
    let f = Fixture::new("business")?;
    f.remote().put("h1", "verified.txt", b"authentic payload");
    f.remote().corrupt_download = true;
    let mut sync = f.open(true)?;
    let err = sync.sync_once().unwrap_err();
    assert!(
        format!("{err:#}").contains("Hash verification failed"),
        "unexpected error: {err:#}"
    );
    assert!(!f.root.join("verified.txt").exists());
    f.remote().corrupt_download = false;
    sync.sync_once()?;
    assert_eq!(fs::read(f.root.join("verified.txt"))?, b"authentic payload");
    Ok(())
}

#[test]
fn filesysteminfo_timestamps_preserved_across_upload_and_download() -> Result<()> {
    let f = Fixture::new("personal")?;
    let remote_mtime = "2023-11-10T09:08:07Z";
    f.remote()
        .put_with_mtime("root", "r1", "from_cloud.txt", b"cloud", remote_mtime);
    let local_file = f.root.join("from_local.txt");
    fs::write(&local_file, b"local")?;
    let local_mtime = "2022-04-05T06:07:08Z";
    fs::File::options()
        .write(true)
        .open(&local_file)?
        .set_modified(
            super::unix_to_system_time(super::parse_rfc3339(local_mtime)?).unwrap(),
        )?;
    let mut sync = f.open(true)?;
    sync.sync_once()?;
    // Downloaded file restores remote fileSystemInfo.lastModifiedDateTime.
    let downloaded_mtime =
        super::system_time_to_unix(fs::metadata(f.root.join("from_cloud.txt"))?.modified()?)
            .unwrap();
    assert_eq!(super::format_rfc3339(downloaded_mtime)?, remote_mtime);
    // Uploaded file preserves local fileSystemInfo.lastModifiedDateTime on Graph.
    let graph = f.remote();
    let uploaded = graph.child("root", "from_local.txt").unwrap();
    assert_eq!(
        uploaded["fileSystemInfo"]["lastModifiedDateTime"],
        local_mtime
    );
    Ok(())
}

#[test]
fn nested_resync_required_410_gone_recovers_cleanly() -> Result<()> {
    let f = Fixture::new("business")?;
    f.remote().put("a", "a.txt", b"v1");
    let mut sync = f.open(true)?;
    sync.set_deletions(true, true);
    sync.sync_once()?;
    assert_eq!(fs::read(f.root.join("a.txt"))?, b"v1");
    // Simulate Graph's nested resyncRequired -> resyncChangesApplyDifferences.
    f.remote().put("a", "a.txt", b"v2");
    f.remote().expire = true;
    f.remote().nested_resync = true;
    sync.sync_once()?;
    assert_eq!(fs::read(f.root.join("a.txt"))?, b"v2");
    // Because ApplyDifferences was recognized, no spurious conflict copy was created.
    assert_eq!(f.remote().files.len(), 1);
    assert!(f.remote().polls.ends_with(&[Some(1), None]));
    Ok(())
}

#[test]
fn native_quota_reads_graph_drive_quota_facet() -> Result<()> {
    let f = Fixture::new("personal")?;
    f.remote().put("q1", "sample.bin", &[0u8; 4096]);
    let drive = Drive::open(&f.config)?;
    let quota = drive.quota()?;
    assert_eq!(quota.total_bytes, Some(1_099_511_627_776));
    assert_eq!(quota.used_bytes, Some(4096));
    assert_eq!(quota.free_bytes, Some(1_099_511_627_776 - 4096));
    assert_eq!(quota.state.as_deref(), Some("normal"));
    assert_eq!(quota.drive_type, "personal");
    assert_eq!(drive.store_quota()?, Some((4096, 1_099_511_627_776)));
    Ok(())
}
